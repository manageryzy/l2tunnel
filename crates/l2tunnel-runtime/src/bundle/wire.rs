//! One TLS socket per physical generation. Neither half outlives its slot.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

const SLOTS: usize = 16;
const BURST_IDLE: Duration = Duration::from_millis(5);
const COLLECT: Duration = Duration::from_micros(800);
const COLLECT_BYTES: usize = 12 * 1024;
// Wire number, echoed peer wire number, logical sequence, cumulative ACK,
// selective ACK bitmap and payload length. Zero length is a control pulse.
// Each group explicitly encodes the full value of all four counters. There
// is no modulo reconstruction across a late retransmission or slot rejoin.
// CLASS marks a separate control chain on an ordinary predecessor,
// or a count of preceding User records on an otherwise global fence.
const CLASS: u8 = 0x20;
pub(super) const HEADER: usize = 3 + 6 * 8;
const INDEPENDENT: u8 = 8;
const PREVIOUS: u8 = 16;
const EXTENDED: u8 = 24;
const ORDER: u8 = 24;
const SELECTIVE: u8 = 0x04;

fn width(values: &[u64; 4]) -> u8 {
    let combined = values.iter().fold(0, |a, b| a | b);
    match combined {
        0..=65535 => 0,
        65536..=4294967295 => 1,
        _ => 2,
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Dispatch {
    Immediate,
    Batchable,
    // Still a full replay/order fence. A ready successor can share the
    // write, but this never waits for one or changes repair timing.
    FencedPayload,
    Repair,
}

pub(super) struct Frame {
    // Local reservation only. One ticket per transmission, never per sequence.
    pub ticket: Option<super::budget::Ticket>,
    // Local writer hint only. Never serialized or taken from peer bytes.
    pub dispatch: Dispatch,
    pub seq: u64,
    pub dependency: Dependency,
    pub ack: u64,
    pub bits: u64,
    pub payload: Arc<[u8]>,
}
pub(super) enum Event {
    Up(
        usize,
        u64,
        mpsc::Sender<Frame>,
        Option<drive::Assist<&'static str>>,
        Option<(SocketAddr, SocketAddr)>,
    ),
    Down(usize, u64),
    Received(usize, u64, Frame, bool),
    Flushed(usize, u64, u64, usize),
}
struct Slot {
    index: usize,
    epoch: u64,
    events: mpsc::Sender<Event>,
    sent: AtomicU64,
    seen: AtomicU64,
}
// Reserve the notification before publishing Up. Cancellation and panic must
// remove this generation even if the scheduler's normal inbox is currently full.
struct Retire {
    slot: usize,
    epoch: u64,
    down: Option<mpsc::OwnedPermit<Event>>,
    metrics: bool,
    reason: &'static str,
}
impl Drop for Retire {
    fn drop(&mut self) {
        if let Some(permit) = self.down.take() {
            permit.send(Event::Down(self.slot, self.epoch));
            if self.metrics {
                eprintln!("BOND_DOWN {} {} {}", self.slot, self.epoch, self.reason);
            }
        }
    }
}
// A task can run for STALE without proving that the reverse direction
// ever worked. Only advancing echoes spanning an entire second establish
// stability. The supervisor treats cancellation and task failure as unstable.
#[derive(Default)]
struct Stability {
    first: Option<Instant>,
    established: bool,
}

impl Stability {
    fn advanced(&mut self, now: Instant) {
        if !self.established {
            let first = *self.first.get_or_insert(now);
            self.established = now.duration_since(first) >= Duration::from_secs(1);
        }
    }
}

pub(super) async fn lane(io: Conn, slot: usize, epoch: u64, events: mpsc::Sender<Event>) -> bool {
    let Ok(Ok(down)) = timeout(STALE, events.clone().reserve_owned()).await else {
        return false;
    };
    let (tx, rx) = mpsc::channel(SLOTS);
    let state = Arc::new(Slot {
        index: slot,
        epoch,
        events: events.clone(),
        sent: AtomicU64::new(0),
        seen: AtomicU64::new(0),
    });
    let addresses = io.local_addr().ok().zip(io.peer_addr().ok());
    let (local, remote) = addresses.map_or((0, 0), |(a, b)| (a.port(), b.port()));
    let (reader, writer) = tokio::io::split(io);
    let tx_state = state.clone();
    let (transmit, assist) = drive::driven(async move { tx_state.transmit(writer, rx).await });
    if !matches!(
        timeout(
            STALE,
            events.send(Event::Up(slot, epoch, tx, Some(assist), addresses))
        )
        .await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let metrics =
        std::env::var_os("LAB_BOND_METRICS").as_deref() == Some(std::ffi::OsStr::new("1"));
    let mut retire = Retire {
        slot,
        epoch,
        down: Some(down),
        metrics,
        reason: "cancelled",
    };
    if metrics {
        eprintln!("BOND_MAP {slot} {epoch} {} {}", local, remote);
        eprintln!("BOND_UP {slot} {epoch}");
    }
    let mut stability = Stability::default();
    retire.reason = tokio::select! {
        reason = state.receive(reader, &mut stability) => reason,
        reason = transmit => reason,
    };
    stability.established
}

impl Slot {
    async fn receive(
        &self,
        mut reader: impl AsyncRead + Unpin,
        stability: &mut Stability,
    ) -> &'static str {
        let mut buffer = vec![0u8; CHUNK];
        let mut echoed = 0;
        let mut deadline = Instant::now() + STALE;
        loop {
            // Inbound traffic alone cannot prove that the reverse direction
            // works. Only a newer echo extends the deadline on this TLS socket.
            if Instant::now() >= deadline {
                return "echo_timeout";
            }
            let item = timeout_at(deadline, read_frame(&mut reader, &mut buffer)).await;
            let (serial, echo, frame) = match item {
                Err(_) => return "echo_timeout",
                Ok(Err(e)) => {
                    return match e.kind() {
                        io::ErrorKind::UnexpectedEof => "read_eof",
                        io::ErrorKind::ConnectionReset => "read_reset",
                        io::ErrorKind::InvalidData => "invalid_record",
                        _ => "read_failed",
                    };
                }
                Ok(Ok(frame)) => frame,
            };
            if self.seen.load(Ordering::Relaxed).checked_add(1) != Some(serial)
                || echo < echoed
                || echo > self.sent.load(Ordering::Relaxed)
            {
                return "invalid_counter";
            }
            let progress = echo > echoed;
            if progress {
                echoed = echo;
                let now = Instant::now();
                stability.advanced(now);
                deadline = now + STALE;
            }
            let event = Event::Received(self.index, self.epoch, frame, progress);
            match timeout_at(deadline, self.events.send(event)).await {
                Err(_) => return "receive_queue_timeout",
                Ok(Err(_)) => return "owner_closed",
                Ok(Ok(())) => self.seen.store(serial, Ordering::Relaxed),
            }
        }
    }
    async fn transmit(
        &self,
        mut writer: impl AsyncWrite + Unpin,
        mut rx: mpsc::Receiver<Frame>,
    ) -> &'static str {
        let mut batch = Vec::with_capacity(CHUNK + HEADER);
        let mut data = Vec::with_capacity(SLOTS);
        // finish() drains every ticket but keeps the allocation for this slot.
        let mut payment = super::budget::Batch::default();
        let mut serial = 0u64;
        let mut last_bulk: Option<Instant> = None;
        while let Some(first) = rx.recv().await {
            batch.clear();
            data.clear();
            let tracked = first.ticket.is_some();
            let echo = self.seen.load(Ordering::Relaxed);
            // Never wait for an isolated frame. Within a recent Hub burst,
            // collect adjacent MTU-sized data on this writer only. The
            // absolute collection deadline never moves. Only adjacent
            // batchable records may introduce a wait for more input.
            let now = Instant::now();
            let mut coalesce = last_bulk.is_some_and(|t| now.duration_since(t) < BURST_IDLE);
            let until = now + COLLECT;
            let mut frame = first;
            for index in 0..SLOTS {
                // A parent has one immutable limit. Never attribute a
                // partial untracked prefix to a later paid frame.
                if frame.ticket.is_some() != tracked {
                    return "invalid_payment";
                }
                if frame.dispatch == Dispatch::Batchable {
                    last_bulk = Some(now);
                }
                coalesce &= frame.dispatch == Dispatch::Batchable;
                let Some(next) = serial.checked_add(1) else {
                    return "counter_exhausted";
                };
                serial = next;
                let start = batch.len();
                if stage(&mut batch, serial, echo, &frame).is_err() {
                    return "invalid_output";
                }
                if let Some(ticket) = frame.ticket.take()
                    && payment.push(ticket, batch.len() - start).is_err()
                {
                    return "invalid_payment";
                }
                if !frame.payload.is_empty() {
                    data.push((frame.seq, frame.payload.len()))
                }
                // A later jumbo must not hold an urgent prefix hostage to
                // its own flush. Keep the existing FIFO and publish completion
                // only after the actual write and flush both succeed.
                if index + 1 == SLOTS
                    || batch.len() >= CHUNK
                    || frame.payload.is_empty()
                    || frame.dispatch == Dispatch::Repair
                    || !matches!(
                        (frame.dependency, frame.dispatch),
                        (Dependency::After(_), _) | (Dependency::Fence, Dispatch::FencedPayload)
                    )
                {
                    break;
                }
                frame = match rx.try_recv() {
                    Ok(next) => next,
                    Err(mpsc::error::TryRecvError::Empty)
                        if coalesce && batch.len() < COLLECT_BYTES =>
                    {
                        let Ok(Some(next)) = timeout_at(until, rx.recv()).await else {
                            break;
                        };
                        next
                    }
                    Err(_) => break,
                };
            }
            self.sent.store(serial, Ordering::Relaxed);
            let until = Instant::now() + STALE;
            match timeout_at(until, async {
                if payment.is_empty() {
                    writer.write_all(&batch).await?;
                } else {
                    let mut remaining = batch.as_slice();
                    while !remaining.is_empty() {
                        let n = writer.write(remaining).await?;
                        if n == 0 {
                            return Err(io::Error::from(io::ErrorKind::WriteZero));
                        }
                        remaining = remaining.get(n..).ok_or_else(invalid)?;
                        payment.accepted(n);
                    }
                }
                writer.flush().await
            })
            .await
            {
                Err(_) => return "write_timeout",
                Ok(Err(e)) => {
                    return match e.kind() {
                        io::ErrorKind::ConnectionReset => "write_reset",
                        io::ErrorKind::BrokenPipe => "write_closed",
                        _ => "write_failed",
                    };
                }
                Ok(Ok(())) => {}
            }
            // Complete payment before publishing any payload receipts.
            // Empty pulses are physical writes but have no payload receipt.
            if tracked {
                payment.finish();
            }
            for &(seq, bytes) in &data {
                let event = Event::Flushed(self.index, self.epoch, seq, bytes);
                match timeout_at(until, self.events.send(event)).await {
                    Err(_) => return "flush_queue_timeout",
                    Ok(Err(_)) => return "owner_closed",
                    Ok(Ok(())) => {}
                }
            }
        }
        "owner_closed"
    }
}

fn stage(buf: &mut Vec<u8>, serial: u64, echo: u64, frame: &Frame) -> io::Result<()> {
    if frame.payload.len() > CHUNK {
        return Err(invalid());
    }
    let len = u16::try_from(frame.payload.len()).map_err(|_| invalid())?;
    let fields = [serial, echo, frame.seq, frame.ack];
    let code = width(&fields);
    let bytes = 2usize << code;
    let order = match frame.dependency {
        Dependency::Fence => 0,
        _ if len == 0 => return Err(invalid()),
        Dependency::Users(count) if count <= frame.seq => CLASS,
        Dependency::Users(_) => return Err(invalid()),
        Dependency::After(n) | Dependency::Control(n) => {
            if u64::from(n) > frame.seq || usize::from(n) > WINDOW {
                return Err(invalid());
            }
            let tag = match n {
                0 => INDEPENDENT,
                1 => PREVIOUS,
                _ => EXTENDED,
            };
            if matches!(frame.dependency, Dependency::Control(_)) {
                tag | CLASS
            } else {
                tag
            }
        }
    };
    buf.push(code | order | if frame.bits == 0 { 0 } else { SELECTIVE });
    buf.extend_from_slice(&len.to_be_bytes());
    for x in fields {
        buf.extend_from_slice(&x.to_be_bytes()[8 - bytes..]);
    }
    if frame.bits != 0 {
        buf.extend_from_slice(&frame.bits.to_be_bytes());
    }
    match frame.dependency {
        Dependency::After(delta @ 2..) | Dependency::Control(delta @ 2..) => {
            buf.extend_from_slice(&delta.to_be_bytes());
        }
        Dependency::Users(count) => buf.extend_from_slice(&count.to_be_bytes()[8 - bytes..]),
        _ => {}
    }
    buf.extend_from_slice(&frame.payload);
    Ok(())
}
async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
) -> io::Result<(u64, u64, Frame)> {
    let mut header = [0u8; HEADER];
    reader.read_exact(&mut header[..3]).await?;
    let code = header[0] & !(SELECTIVE | ORDER | CLASS);
    let class = header[0] & CLASS != 0;
    let order = header[0] & ORDER;
    let has_bits = header[0] & SELECTIVE != 0;
    if code > 2 {
        return Err(invalid());
    }
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    let body = buf.get_mut(..len).ok_or_else(invalid)?;
    let bytes = 2usize << code;
    let fields_end = 4 * bytes + if has_bits { 8 } else { 0 };
    let rest = fields_end
        + match order {
            EXTENDED => 2,
            0 if class => bytes,
            _ => 0,
        };
    reader.read_exact(&mut header[..rest]).await?;
    let mut values = [0; 4];
    for (value, octets) in values
        .iter_mut()
        .zip(header[..4 * bytes].chunks_exact(bytes))
    {
        let mut full = [0; 8];
        full[8 - bytes..].copy_from_slice(octets);
        *value = u64::from_be_bytes(full);
    }
    if width(&values) != code {
        return Err(invalid());
    }
    let [serial, echo, seq, ack] = values;
    let bits = if has_bits {
        let bits = u64::from_be_bytes(
            header[4 * bytes..fields_end]
                .try_into()
                .map_err(|_| invalid())?,
        );
        if bits == 0 {
            return Err(invalid());
        }
        bits
    } else {
        0
    };
    let dependency = match order {
        0 if !class => Dependency::Fence,
        _ if len == 0 => return Err(invalid()),
        0 => {
            let mut full = [0u8; 8];
            full[8 - bytes..].copy_from_slice(&header[fields_end..rest]);
            let count = u64::from_be_bytes(full);
            if count > seq {
                return Err(invalid());
            }
            Dependency::Users(count)
        }
        _ => {
            let delta = match order {
                INDEPENDENT => 0,
                PREVIOUS if seq > 0 => 1,
                EXTENDED => {
                    let n = u16::from_be_bytes([header[fields_end], header[fields_end + 1]]);
                    if n < 2 || u64::from(n) > seq || usize::from(n) > WINDOW {
                        return Err(invalid());
                    }
                    n
                }
                _ => return Err(invalid()),
            };
            if class {
                Dependency::Control(delta)
            } else {
                Dependency::After(delta)
            }
        }
    };
    reader.read_exact(body).await?;
    Ok((
        serial,
        echo,
        Frame {
            ticket: None,
            dispatch: Dispatch::Immediate,
            seq,
            dependency,
            ack,
            bits,
            payload: Arc::from(&*body),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sustained_echo_progress_establishes_a_stable_generation() {
        let mut progress = Stability::default();
        let first = Instant::now() + STALE;
        assert!(!progress.established);
        progress.advanced(first);
        progress.advanced(first + Duration::from_millis(999));
        assert!(!progress.established);
        progress.advanced(first + Duration::from_secs(1));
        assert!(progress.established);
        assert!(!Stability::default().established);
    }

    fn slot(events: &mpsc::Sender<Event>) -> Slot {
        Slot {
            index: 1,
            epoch: 4,
            events: events.clone(),
            sent: AtomicU64::new(0),
            seen: AtomicU64::new(0),
        }
    }
    fn frame(n: usize) -> Frame {
        Frame {
            ticket: None,
            dispatch: Dispatch::Immediate,
            seq: 3,
            dependency: Dependency::Fence,
            ack: 7,
            bits: 128,
            payload: Arc::from(vec![17; n]),
        }
    }

    #[tokio::test]
    async fn ordering_distances_round_trip_without_aliases() -> io::Result<()> {
        for delta in [0, 1, 2, 63, 64, 4096] {
            for bits in [0, u64::MAX] {
                let mut record = frame(1);
                record.seq = 5000;
                record.bits = bits;
                record.dependency = Dependency::After(delta);
                let mut bytes = Vec::new();
                stage(&mut bytes, 1, 0, &record)?;
                let (_, _, decoded) = read_frame(&mut bytes.as_slice(), &mut [0; 1]).await?;
                assert!(decoded.ticket.is_none());
                assert_eq!(
                    (decoded.dependency, decoded.bits),
                    (record.dependency, bits)
                );
                if delta >= 2 {
                    let len = bytes.len();
                    for bad in [0u16, 1, 4097] {
                        bytes[len - 3..len - 1].copy_from_slice(&bad.to_be_bytes());
                        assert!(
                            read_frame(&mut bytes.as_slice(), &mut [0; 1])
                                .await
                                .is_err()
                        );
                    }
                }
            }
        }
        let mut record = frame(1);
        record.dependency = Dependency::After(4);
        assert!(stage(&mut Vec::new(), 1, 0, &record).is_err());
        record.payload = Arc::from([]);
        record.dependency = Dependency::After(0);
        assert!(stage(&mut Vec::new(), 1, 0, &record).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn control_and_user_barrier_encodings_are_checked() -> io::Result<()> {
        for n in [4096u64, 65536, 1 << 32, u64::MAX - 1] {
            for dep in [
                Dependency::Control(0),
                Dependency::Control(1),
                Dependency::Control(4096),
                Dependency::Users(0),
                Dependency::Users(n),
            ] {
                let mut record = frame(1);
                record.seq = n;
                record.bits = u64::MAX;
                record.dependency = dep;
                let mut wire = vec![];
                stage(&mut wire, n, n - 1, &record)?;
                let mut buffer = [0u8];
                let (_, _, decoded) = read_frame(&mut wire.as_slice(), &mut buffer).await?;
                assert_eq!(decoded.dependency, dep);
                for cut in 0..wire.len() {
                    assert!(read_frame(&mut &wire[..cut], &mut buffer).await.is_err());
                }
            }
        }
        let mut record = frame(1);
        record.dependency = Dependency::Users(4);
        assert!(stage(&mut vec![], 1, 0, &record).is_err());
        record.dependency = Dependency::Users(3);
        let mut wire = vec![];
        stage(&mut wire, 1, 0, &record)?;
        let i = wire.len() - 2;
        wire[i] = 4;
        assert!(read_frame(&mut wire.as_slice(), &mut [0]).await.is_err());
        wire[i] = 3;
        wire[2] = 0;
        assert!(read_frame(&mut wire.as_slice(), &mut [0]).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn counters_are_exact_and_canonical_across_width_changes() -> io::Result<()> {
        for serial in [1, 65535, 65536, u64::from(u32::MAX), 1 << 32, u64::MAX] {
            for mask in [0, 2, u64::MAX] {
                let mut f = frame(1);
                f.bits = mask;
                let mut wire = Vec::new();
                stage(&mut wire, serial, 1, &f)?;
                let (n, e, item) = read_frame(&mut wire.as_slice(), &mut [0; 1]).await?;
                assert_eq!(
                    (n, e, item.seq, item.ack, item.bits),
                    (serial, 1, 3, 7, mask)
                );
                assert_eq!(f.payload, item.payload);
            }
        }
        for tag in [1, 2, 3, SELECTIVE, 0x80] {
            let mut bad = [0; HEADER];
            bad[0] = tag;
            assert!(read_frame(&mut bad.as_slice(), &mut []).await.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn length_is_bounded_before_body_read() -> io::Result<()> {
        let mut wire = Vec::new();
        let mut buf = vec![0; CHUNK];
        stage(&mut wire, 1, 0, &frame(CHUNK))?;
        let (n, e, item) = read_frame(&mut wire.as_slice(), &mut buf).await?;
        assert_eq!((n, e, item.seq, item.ack, item.bits), (1, 0, 3, 7, 128));
        assert_eq!(item.payload.len(), CHUNK);
        assert!(stage(&mut wire, 2, 1, &frame(CHUNK + 1)).is_err());
        let malformed = [0xff; HEADER];
        assert_eq!(
            read_frame(&mut malformed.as_slice(), &mut buf)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        assert!(
            read_frame(&mut &wire[..HEADER - 1], &mut buf)
                .await
                .is_err()
        );
        assert!(
            read_frame(&mut &wire[..HEADER + 1], &mut buf)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_only_cannot_refresh_a_dead_return_path() -> io::Result<()> {
        let (events, _rx) = mpsc::channel(32);
        let state = slot(&events);
        let (mut send, read) = tokio::io::duplex(256);
        let mut serial = 1;
        let mut wire = Vec::new();
        let feeder = async {
            for _ in 0..24 {
                wire.clear();
                stage(&mut wire, serial, 0, &frame(0))?;
                send.write_all(&wire).await?;
                serial += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<(), io::Error>(())
        };
        let mut stability = Stability::default();
        tokio::select! {
            v=state.receive(read, &mut stability)=>assert_eq!(v,"echo_timeout"),
            _=feeder=>return Err(invalid())
        }
        assert!(state.seen.load(Ordering::Relaxed) > 4);
        assert!(!stability.established);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_serial_or_echo_never_reaches_the_scheduler() -> io::Result<()> {
        // After seeing serial 1 echoing the first of two outbound records,
        // reject a duplicate, a gap, a regressing echo and an unsent echo.
        for (serial, echo) in [(1, 1), (3, 1), (2, 0), (2, 3)] {
            let (events, mut rx) = mpsc::channel(4);
            let state = slot(&events);
            state.sent.store(2, Ordering::Relaxed);
            let mut wire = Vec::new();
            stage(&mut wire, 1, 1, &frame(0))?;
            stage(&mut wire, serial, echo, &frame(1))?;
            assert_eq!(
                state
                    .receive(wire.as_slice(), &mut Stability::default())
                    .await,
                "invalid_counter"
            );
            assert_eq!(state.seen.load(Ordering::Relaxed), 1);
            assert!(matches!(
                rx.try_recv(),
                Ok(Event::Received(1, 4, f, true)) if f.payload.is_empty()
            ));
            assert!(rx.try_recv().is_err());
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn no_flush_for_a_stalled_write() -> io::Result<()> {
        let (events, mut receipts) = mpsc::channel(32);
        let state = slot(&events);
        let (send, _read) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(3);
        tx.send(frame(1)).await.map_err(|_| invalid())?;
        assert_eq!(state.transmit(send, rx).await, "write_timeout");
        assert!(receipts.try_recv().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn repeated_data_flushes_and_heartbeat_does_not() -> io::Result<()> {
        let (events, mut receipts) = mpsc::channel(32);
        let state = slot(&events);
        let (tx, rx) = mpsc::channel(3);
        for n in [1, 0, 1] {
            tx.send(frame(n)).await.map_err(|_| invalid())?;
        }
        drop(tx);
        assert_eq!(state.transmit(tokio::io::sink(), rx).await, "owner_closed");
        for _ in 0..2 {
            assert!(matches!(
                receipts.try_recv(),
                Ok(Event::Flushed(1, 4, 3, 1))
            ));
        }
        assert!(receipts.try_recv().is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn busy_hub_train_releases_on_control_or_timer_and_never_delays_first_frame()
    -> io::Result<()> {
        let (events, mut receipts) = mpsc::channel(8);
        let state = slot(&events);
        let (tx, rx) = mpsc::channel(8);
        let bulk = || Frame {
            dispatch: Dispatch::Batchable,
            dependency: Dependency::After(0),
            ..frame(1500)
        };
        let run = state.transmit(tokio::io::sink(), rx);
        tokio::pin!(run);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        tx.try_send(bulk()).map_err(|_| invalid())?;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 3, 1500))
        ));

        tx.try_send(bulk()).map_err(|_| invalid())?;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(receipts.try_recv().is_err());
        tx.try_send(Frame {
            seq: 4,
            dependency: Dependency::Control(0),
            ..frame(32)
        })
        .map_err(|_| invalid())?;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 3, 1500))
        ));
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 4, 32))
        ));

        tx.try_send(bulk()).map_err(|_| invalid())?;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(receipts.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(3)).await;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 3, 1500))
        ));

        tokio::time::advance(BURST_IDLE).await;
        tx.try_send(bulk()).map_err(|_| invalid())?;
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 3, 1500))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn retirement_survives_full_inbox() -> io::Result<()> {
        let (events, mut rx) = mpsc::channel(2);
        let guard = Retire {
            slot: 1,
            epoch: 4,
            down: Some(
                events
                    .clone()
                    .reserve_owned()
                    .await
                    .map_err(|_| invalid())?,
            ),
            metrics: false,
            reason: "cancelled",
        };
        events
            .try_send(Event::Flushed(1, 4, 3, 1))
            .map_err(|_| invalid())?;
        assert_eq!(events.capacity(), 0);
        drop(guard);
        assert!(matches!(rx.try_recv(), Ok(Event::Flushed(1, 4, 3, 1))));
        assert!(matches!(rx.try_recv(), Ok(Event::Down(1, 4))));
        Ok(())
    }
}

#[cfg(test)]
#[path = "flush_tests.rs"]
mod flush_tests;
