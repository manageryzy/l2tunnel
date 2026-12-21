//! Record boundaries are supplied by the authenticated upper-layer owner.
//! Raw writes always fence. No classifier runs on untrusted wire bytes.
use super::*;
use tokio::io::AsyncWriteExt;
pub(crate) const CHANNELS: usize = 1024;
const RESERVED: usize = 8;
// User, Control and one additional User completion frontier. All three
// consume the original single source and receipt window.
pub(super) const TRACKS: usize = 3;
/// A trusted witness from a whole, retained Common Swift emission.
/// A single feedback body can acknowledge several reverse channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserOrder {
    Channel(u16),
    Feedback,
}
/// Ordering for one entire framed record after MUX admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Require the entire prefix. All later records depend on this one.
    Fence,
    /// Ordered authenticated control context independent of normal data.
    Control,
    /// Wait for every earlier user context, leaving independent control live.
    UserBarrier,
    /// Stable data ordering context in 0..1024, independent of physical slot.
    Data(u16),
    /// Ordered Swift feedback, using User credit and the User flush frontier.
    Feedback,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Dependency {
    #[default]
    Fence,
    // Backwards distance to a predecessor. Zero is independent.
    After(u16),
    // Control records form a separate chain. This mark is ordering
    // metadata only and grants no authority to the inner payload.
    Control(u16),
    // Count of earlier non-control records, including bootstrap fences.
    Users(u64),
}
pub(super) struct Submission {
    pub bytes: Arc<[u8]>,
    pub order: Order,
    pub track: usize,
    pub hub_payload: bool,
}
impl Submission {
    // Only the Hub writer queues whole data records without waiting for
    // each individual physical flush. Common and raw stream writes must
    // progress even if the caller cannot submit any later record.
    pub fn hub_bulk(&self) -> bool {
        self.hub_payload && matches!(self.order, Order::Data(_)) && self.bytes.len() >= 1200
    }
    pub fn batchable(&self) -> bool {
        self.hub_bulk() && self.bytes.len() <= 2048
    }
}
pub(super) struct Delivery {
    pub seq: u64,
    pub bytes: Arc<[u8]>,
}
/// One reader for complete records. Partial reads never interleave.
pub struct RecordReader {
    pub(super) incoming: mpsc::Receiver<Delivery>,
    pub(super) consumed: mpsc::Sender<u64>,
    pub(super) current: Option<Delivery>,
    pub(super) pos: usize,
    pub(super) workers: JoinSet<()>,
    pub(super) _lease: Option<join::Lease>,
}
impl AsyncRead for RecordReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let r = &mut *self;
        let record = match r.current.take() {
            Some(d) => d,
            None => std::task::ready!(r.incoming.poll_recv(cx)).ok_or_else(closed)?,
        };
        let end = r.pos + buf.remaining().min(record.bytes.len() - r.pos);
        if end == record.bytes.len() {
            // Exactly one notification per outstanding sequence. Reserve before
            // copying and publish only once all bytes enter the caller's buffer.
            let permit = r.consumed.try_reserve().map_err(|_| closed())?;
            buf.put_slice(&record.bytes[r.pos..end]);
            r.pos = 0;
            permit.send(record.seq);
        } else {
            buf.put_slice(&record.bytes[r.pos..end]);
            r.pos = end;
            r.current = Some(record);
        }
        Poll::Ready(Ok(()))
    }
}
#[derive(Default)]
struct Wait {
    bytes: u64,
    capacity: bool,
    waiter: Option<Waker>,
}
#[derive(Default)]
pub(super) struct Progress {
    writers: [Wait; TRACKS],
    stopped: bool,
    bytes: usize,
    count: usize,
    // Channel permits, the scheduler head and its lookahead all count
    // toward the same source limit until a physical lane accepts them.
    staged: usize,
}
pub(super) struct Owner(pub Arc<Mutex<Progress>>);
impl Owner {
    pub fn publish(&self, flushed: [u64; TRACKS], freed: (usize, usize), issued: bool) {
        let wake = {
            let mut p = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if issued {
                p.staged -= 1;
            }
            p.count -= freed.0;
            p.bytes -= freed.1;
            let mut wakers = [None, None, None];
            for (i, w) in p.writers.iter_mut().enumerate() {
                if flushed[i] > w.bytes || (w.capacity && (issued || freed.0 > 0)) {
                    w.bytes = flushed[i];
                    wakers[i] = w.waiter.take();
                }
            }
            wakers
        };
        for w in wake.into_iter().flatten() {
            w.wake();
        }
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        let wake = {
            let mut p = self.0.lock().unwrap_or_else(|e| e.into_inner());
            p.stopped = true;
            p.writers.each_mut().map(|w| w.waiter.take())
        };
        for w in wake.into_iter().flatten() {
            w.wake();
        }
    }
}
/// Single producer for a Hub session. AsyncWrite remains a strict stream.
/// Only an explicitly identified complete record may bypass a gap.
pub struct RecordWriter {
    outgoing: mpsc::Sender<Submission>,
    progress: Arc<Mutex<Progress>>,
    scheduler: drive::Assist<()>,
    submitted: u64,
    shutdown: bool,
    track: usize,
    assist: bool,
}
impl RecordWriter {
    pub(super) fn new(
        outgoing: mpsc::Sender<Submission>,
        progress: Arc<Mutex<Progress>>,
        scheduler: drive::Assist<()>,
    ) -> Self {
        Self {
            outgoing,
            progress,
            scheduler,
            submitted: 0,
            shutdown: false,
            track: 0,
            assist: false,
        }
    }
    /// Common has independent user and control physical flush frontiers.
    /// Both start fenced until bootstrap permits final records.
    pub fn common(mut self) -> (ClassWriter, ClassWriter) {
        self.assist = true;
        let control = Self {
            outgoing: self.outgoing.clone(),
            progress: self.progress.clone(),
            scheduler: self.scheduler.clone(),
            submitted: 0,
            shutdown: self.shutdown,
            track: 1,
            assist: true,
        };
        (
            ClassWriter {
                writer: self,
                fenced: true,
                channel: None,
            },
            ClassWriter {
                writer: control,
                fenced: true,
                channel: None,
            },
        )
    }
    /// Queue one immutable record. Flush separately for a physical boundary.
    /// Oversized frames preserve byte order through the sole writer. As with
    /// write_all, cancellation of a partial write is terminal.
    pub async fn send_record(&mut self, record: &[u8], order: Order) -> io::Result<()> {
        self.send_hub_frame(record, order, true).await
    }

    /// The local Hub runner knows which fences carry ordinary payload.
    /// This affects opportunistic batching only, never delivery order.
    pub(crate) async fn send_hub_frame(
        &mut self,
        record: &[u8],
        order: Order,
        strong_control: bool,
    ) -> io::Result<()> {
        if record.is_empty() || matches!(order,Order::Data(i) if usize::from(i)>=CHANNELS) {
            return Err(invalid());
        }
        if record.len() > CHUNK {
            return self.write_all(record).await;
        }
        // Tunnel tests use strong protection but stay in their admitted
        // data channel with the same batching and repair policy as before.
        let hub_payload =
            matches!(order, Order::Data(_)) || (order == Order::Fence && !strong_control);
        std::future::poll_fn(|cx| self.submit(cx, record, order, hub_payload))
            .await
            .map(|_| ())
    }
    fn submit(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        order: Order,
        hub_payload: bool,
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(closed()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if data.len() > CHUNK || matches!(order, Order::Data(i) if usize::from(i) >= CHANNELS) {
            return Poll::Ready(Err(invalid()));
        }
        let end = self
            .submitted
            .checked_add(data.len() as u64)
            .ok_or_else(invalid)?;
        let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if p.stopped || self.outgoing.is_closed() {
            return Poll::Ready(Err(closed()));
        }
        // Source queue, staging and transmitted history share one credit
        // window. Keep space for control even while the peer is blocked.
        // A global ordering barrier is not permission to consume control
        // credits. This includes raw writes and split oversized frames.
        let reserve = if order == Order::Control { 0 } else { RESERVED };
        if p.count >= WINDOW - reserve
            || p.bytes > BYTES - reserve * CHUNK - data.len()
            || p.staged + reserve >= self.outgoing.max_capacity()
        {
            let w = &mut p.writers[self.track];
            w.capacity = true;
            w.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let permit = self.outgoing.try_reserve().map_err(|_| closed())?;
        p.staged += 1;
        self.submitted = end;
        p.count += 1;
        p.bytes += data.len();
        // An inline poll may publish a flush right away. Release the
        // credit lock first and retain the actual physical receipt check.
        drop(p);
        let msg = Submission {
            bytes: Arc::from(data),
            order,
            track: self.track,
            hub_payload,
        };
        if self.assist {
            self.scheduler.publish(|| permit.send(msg));
        } else {
            permit.send(msg);
        }
        Poll::Ready(Ok(data.len()))
    }
}
impl AsyncWrite for RecordWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.submit(cx, &data[..data.len().min(CHUNK)], Order::Fence, false)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.assist {
            self.scheduler.poll_once();
        }
        let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if p.stopped {
            return Poll::Ready(Err(closed()));
        }
        let w = &mut p.writers[self.track];
        if w.bytes >= self.submitted {
            return Poll::Ready(Ok(()));
        }
        w.capacity = false;
        w.waiter = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        self.shutdown = true;
        Poll::Ready(Ok(()))
    }
}
/// One Common class. Each call admits a complete framed record or none.
pub struct ClassWriter {
    writer: RecordWriter,
    fenced: bool,
    channel: Option<crate::bundle::UserOrder>,
}
impl ClassWriter {
    /// Construct once, before the first swap. The owner keeps this writer
    /// across uses so its cumulative flush cursor cannot restart at zero.
    pub(crate) fn spare_user(&self) -> Self {
        debug_assert_eq!(self.writer.track, 0);
        Self {
            writer: RecordWriter {
                outgoing: self.writer.outgoing.clone(),
                progress: self.writer.progress.clone(),
                scheduler: self.writer.scheduler.clone(),
                submitted: 0,
                shutdown: self.writer.shutdown,
                track: 2,
                assist: true,
            },
            fenced: true,
            channel: None,
        }
    }

    pub(crate) fn set_channel(&mut self, channel: Option<crate::bundle::UserOrder>) {
        self.channel = channel;
    }

    /// Require strict prefix publication during bootstrap or transitions.
    pub fn set_fenced(&mut self, value: bool) {
        self.fenced = value;
    }
}
impl AsyncWrite for ClassWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let order = if self.fenced {
            Order::Fence
        } else if self.writer.track == 1 {
            Order::Control
        } else {
            match self.channel {
                Some(UserOrder::Channel(i)) => Order::Data(i),
                Some(UserOrder::Feedback) => Order::Feedback,
                None => Order::UserBarrier,
            }
        };
        self.writer.submit(cx, data, order, false)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "records_tests.rs"]
mod tests;
