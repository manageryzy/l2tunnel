//! Observe physical flushes separately from logical payload receipts.
use super::*;
use crate::bundle::budget::{Class, Limit};

fn slot(events: mpsc::Sender<Event>) -> Slot {
    Slot {
        index: 1,
        epoch: 4,
        events,
        sent: AtomicU64::new(0),
        seen: AtomicU64::new(0),
    }
}

struct Probe {
    stream: tokio::io::DuplexStream,
    written: usize,
    flushes: Vec<usize>,
}

impl AsyncWrite for Probe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.written += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        let n = self.written;
        self.flushes.push(n);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn blocked_successor(dependency: Dependency, len: usize) -> io::Result<()> {
    check_boundary(dependency, len, Dispatch::Immediate).await
}

async fn check_boundary(dependency: Dependency, len: usize, dispatch: Dispatch) -> io::Result<()> {
    let (events, mut receipts) = mpsc::channel(4);
    let state = slot(events);
    let limit = 256.max(HEADER + len + 16);
    let (stream, _unread) = tokio::io::duplex(limit);
    let mut writer = Probe {
        stream,
        written: 0,
        flushes: Vec::new(),
    };
    let first = Frame {
        ticket: None,
        dispatch,
        seq: 0,
        dependency,
        ack: 1,
        bits: 0,
        payload: Arc::from(vec![17; len]),
    };
    let jumbo = Frame {
        ticket: None,
        dispatch: Dispatch::Immediate,
        seq: u64::from(len != 0),
        dependency: Dependency::After(u16::from(
            len != 0 && matches!(dependency, Dependency::Fence | Dependency::Users(_)),
        )),
        payload: Arc::from(vec![29; CHUNK]),
        ack: first.ack,
        bits: first.bits,
    };
    let mut encoded = Vec::new();
    stage(&mut encoded, 1, 0, &first)?;
    let (tx, rx) = mpsc::channel(2);
    // Both entries must be visible to try_recv on the very first poll.
    tx.try_send(first).map_err(|_| invalid())?;
    tx.try_send(jumbo).map_err(|_| invalid())?;
    drop(tx);
    assert_eq!(state.transmit(&mut writer, rx).await, "write_timeout");
    assert_eq!(writer.written, limit);
    assert_eq!(writer.flushes, [encoded.len()]);
    if len != 0 {
        assert!(matches!(
            receipts.try_recv(),
            Ok(Event::Flushed(1, 4, 0, bytes)) if bytes == len
        ));
    }
    // Neither an empty pulse nor the partial jumbo pays payload debt.
    assert!(receipts.try_recv().is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn control_flushes_before_a_queued_jumbo_stalls() -> io::Result<()> {
    blocked_successor(Dependency::Control(0), 32).await
}

#[tokio::test(start_paused = true)]
async fn fences_flush_before_a_queued_jumbo_stalls() -> io::Result<()> {
    blocked_successor(Dependency::Fence, 32).await?;
    blocked_successor(Dependency::Users(0), 32).await
}

#[tokio::test(start_paused = true)]
async fn pulse_flushes_without_payload_credit_before_a_queued_jumbo_stalls() -> io::Result<()> {
    blocked_successor(Dependency::Fence, 0).await
}

#[tokio::test(start_paused = true)]
async fn repair_flushes_before_a_queued_jumbo_stalls() -> io::Result<()> {
    check_boundary(Dependency::After(0), 32, Dispatch::Repair).await
}

#[tokio::test(start_paused = true)]
async fn full_chunk_flushes_before_the_next_full_chunk_stalls() -> io::Result<()> {
    check_boundary(Dependency::After(0), CHUNK, Dispatch::Immediate).await
}

#[tokio::test(start_paused = true)]
async fn fenced_payloads_can_share_a_write_without_crossing_a_management_flush() -> io::Result<()> {
    let (events, mut receipts) = mpsc::channel(4);
    let state = slot(events);
    let (stream, _unread) = tokio::io::duplex(CHUNK);
    let mut writer = Probe {
        stream,
        written: 0,
        flushes: Vec::new(),
    };
    let (tx, rx) = mpsc::channel(4);
    let mut wire = Vec::new();
    for seq in 0..4 {
        let frame = Frame {
            ticket: None,
            dispatch: if seq == 2 {
                Dispatch::Immediate
            } else {
                Dispatch::FencedPayload
            },
            seq,
            dependency: Dependency::Fence,
            ack: 0,
            bits: 0,
            payload: Arc::from(vec![7; if seq == 2 { 32 } else { 8192 }]),
        };
        if seq < 3 {
            stage(&mut wire, seq + 1, 0, &frame)?;
        }
        tx.try_send(frame).map_err(|_| invalid())?;
    }
    drop(tx);
    assert_eq!(state.transmit(&mut writer, rx).await, "owner_closed");
    assert_eq!(writer.flushes, [wire.len(), writer.written]);
    for seq in 0..4 {
        let expected = if seq == 2 { 32 } else { 8192 };
        assert!(
            matches!(receipts.try_recv(), Ok(Event::Flushed(1,4,s,n)) if (s,n)==(seq,expected))
        );
    }
    assert!(receipts.try_recv().is_err());
    Ok(())
}

// A pulse carries no payload, but its wire header is billable. Include a
// selectable data prefix so a short write can straddle two reservations.
fn paid_batch(limit: &Limit, prefix: bool) -> io::Result<(mpsc::Receiver<Frame>, usize)> {
    let (tx, rx) = mpsc::channel(2);
    let mut encoded = Vec::new();
    for (serial, n, class) in [
        (1, 32, Class::Data),
        (1 + u64::from(prefix), 0, Class::Pulse),
    ] {
        if n > 0 && !prefix {
            continue;
        }
        let ticket = limit
            .reserve(1, n, class, Instant::now())
            .ok_or_else(invalid)?;
        let frame = Frame {
            ticket: Some(ticket),
            dispatch: Dispatch::Immediate,
            seq: 0,
            dependency: if n == 0 {
                Dependency::Fence
            } else {
                Dependency::After(0)
            },
            ack: if n == 0 { 65536 } else { 1 },
            bits: if n == 0 { 8 } else { 0 },
            payload: Arc::from(vec![7; n]),
        };
        stage(&mut encoded, serial, 0, &frame)?;
        tx.try_send(frame).map_err(|_| invalid())?;
    }
    Ok((rx, encoded.len()))
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_blocked_write_charges_only_accepted_bytes() -> io::Result<()> {
    for available in [Some(0), Some(7), None] {
        let limit = Limit::new(1_000_000);
        let (rx, len) = paid_batch(&limit, true)?;
        let accepted = available.unwrap_or(len - 3);
        let (mut stream, _unread) = tokio::io::duplex(len);
        stream.write_all(&vec![0; len - accepted]).await?;
        let (events, mut receipts) = mpsc::channel(2);
        let state = slot(events);
        let mut send = Box::pin(state.transmit(stream, rx));
        assert!(
            send.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(limit.snapshot().pending > 0);
        drop(send);
        let s = limit.snapshot();
        assert_eq!((s.pending, s.paid, s.uncertain), (0, 0, accepted as u64));
        assert!(receipts.try_recv().is_err());
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn blocked_writer_resumes_with_one_charge_and_one_payload_receipt() -> io::Result<()> {
    let limit = Limit::new(1_000_000);
    let (rx, len) = paid_batch(&limit, true)?;
    let (stream, mut reader) = tokio::io::duplex(7);
    let (events, mut receipts) = mpsc::channel(2);
    let state = slot(events);
    let mut bytes = vec![0; len];
    let (result, read) = tokio::join!(state.transmit(stream, rx), reader.read_exact(&mut bytes));
    read?;
    assert_eq!(result, "owner_closed");
    let s = limit.snapshot();
    assert_eq!((s.pending, s.paid, s.uncertain), (0, len as u64, 0));
    assert_eq!(s.data, 32 + 3 + 4 * 2);
    assert_eq!(s.pulse, 3 + 4 * 4 + 8);
    assert!(matches!(
        receipts.try_recv(),
        Ok(Event::Flushed(1, 4, 0, 32))
    ));
    assert!(receipts.try_recv().is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pulse_is_paid_even_when_payload_receipt_cannot_be_published() -> io::Result<()> {
    for prefix in [false, true] {
        let limit = Limit::new(1_000_000);
        let (rx, len) = paid_batch(&limit, prefix)?;
        let (events, mut receipts) = mpsc::channel(1);
        events.try_send(Event::Down(0, 0)).map_err(|_| invalid())?;
        let state = slot(events);
        let result = state.transmit(tokio::io::sink(), rx).await;
        assert_eq!(
            result,
            if prefix {
                "flush_queue_timeout"
            } else {
                "owner_closed"
            }
        );
        let s = limit.snapshot();
        assert_eq!((s.pending, s.paid, s.uncertain), (0, len as u64, 0));
        assert!(matches!(receipts.try_recv(), Ok(Event::Down(0, 0))));
        assert!(receipts.try_recv().is_err());
    }
    Ok(())
}

struct StalledFlush {
    zero_write: bool,
}

impl AsyncWrite for StalledFlush {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(if self.zero_write { 0 } else { buf.len().min(7) }))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn zero_write_and_timed_out_flush_never_publish_or_mark_paid() -> io::Result<()> {
    for zero_write in [false, true] {
        let limit = Limit::new(1_000_000);
        let (rx, len) = paid_batch(&limit, true)?;
        let (events, mut receipts) = mpsc::channel(1);
        let result = slot(events).transmit(StalledFlush { zero_write }, rx).await;
        assert_eq!(
            result,
            if zero_write {
                "write_failed"
            } else {
                "write_timeout"
            }
        );
        let s = limit.snapshot();
        assert_eq!((s.pending, s.paid), (0, 0));
        assert_eq!(s.uncertain, if zero_write { 0 } else { len as u64 });
        assert!(receipts.try_recv().is_err());
    }
    Ok(())
}
