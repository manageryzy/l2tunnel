//! Keep the existing stream coalescing path. Only a bundle preserves each
//! complete framed message and its local ordering key at the writer boundary.
use super::{flush_stream_batch, stage_stream_frame};
use crate::bundle::{CHUNK, Order, RecordWriter};
use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::sync::Arc;
use tokio::io::AsyncWrite;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub(super) const SLOTS: usize = 4;

/// The old writer could hold one active batch and four queued. A record
/// writer may inspect later batches while one is blocked, so hold the same
/// five credits *until completion*, reserving the last for management.
pub(super) struct Queue {
    tx: mpsc::Sender<Batch>,
    credits: Option<Arc<Semaphore>>,
}
impl Queue {
    pub(super) fn new<W: Writer>() -> (Self, mpsc::Receiver<Batch>) {
        let (tx, rx) = mpsc::channel(SLOTS);
        (
            Self {
                tx,
                credits: W::RECORDS.then(|| Arc::new(Semaphore::new(SLOTS + 1))),
            },
            rx,
        )
    }

    pub(super) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub(super) fn data_slots(&self) -> usize {
        let slots = self.tx.capacity();
        self.credits.as_ref().map_or(slots, |c| {
            slots.min(c.available_permits().saturating_sub(1))
        })
    }

    pub(super) fn batch_limit(&self) -> usize {
        // Preserve the 64-frame clean path with one active write. Batches
        // pulled into lookahead still count as queued for this decision.
        if self.tx.capacity() == SLOTS
            && self
                .credits
                .as_ref()
                .is_none_or(|c| c.available_permits() >= SLOTS)
        {
            64
        } else {
            16
        }
    }

    pub(super) fn management_slot(&self) -> bool {
        self.tx.capacity() > 0
            && self
                .credits
                .as_ref()
                .is_some_and(|c| c.available_permits() > 0)
    }

    pub(super) fn enqueue(&self, mut batch: Batch) -> io::Result<()> {
        // Only the session runner issues batches. Neither capacity can
        // decrease between its check and this enqueue.
        if let Some(c) = &self.credits {
            if c.available_permits() == 1
                && batch
                    .cuts
                    .iter()
                    .any(|(_, o, _)| matches!(o, Order::Data(_)))
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            batch.credit = Some(
                c.clone()
                    .try_acquire_owned()
                    .map_err(|_| io::ErrorKind::WouldBlock)?,
            );
        }
        self.tx
            .try_send(batch)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    pub(super) async fn ready(&self, has_control: bool) -> io::Result<()> {
        if self.tx.capacity() == 0 {
            drop(
                self.tx
                    .reserve()
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?,
            );
        } else if let Some(c) = &self.credits {
            // The request determines how many credits suffice, even when
            // one was released after the session selected its wait branch.
            let need = if has_control { 1 } else { 2 };
            tokio::select! {
                _ = self.tx.closed() => return Err(io::ErrorKind::BrokenPipe.into()),
                permit = c.acquire_many(need) => drop(permit.map_err(|_| io::ErrorKind::BrokenPipe)?),
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Batch {
    bytes: Vec<u8>,
    cuts: VecDeque<(Range<usize>, Order, bool)>,
    credit: Option<OwnedSemaphorePermit>,
}
impl Batch {
    pub(super) fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(64 * 1024),
            cuts: VecDeque::new(),
            credit: None,
        }
    }

    pub(super) fn append<W: Writer>(
        &mut self,
        bytes: &[u8],
        order: Order,
        strong_control: bool,
    ) -> io::Result<()> {
        let start = self.bytes.len();
        stage_stream_frame(&mut self.bytes, bytes)?;
        if W::RECORDS {
            self.cuts
                .push_back((start..self.bytes.len(), order, strong_control));
        }
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn recycle(&mut self) {
        self.credit = None;
        self.cuts.clear();
        if self.bytes.capacity() > 512 * 1024 {
            self.bytes = Vec::with_capacity(64 * 1024);
        } else {
            self.bytes.clear();
        }
    }

    fn record(&self, index: usize) -> io::Result<(&[u8], Order, bool)> {
        let (range, order, strong) = self.cuts.get(index).ok_or(io::ErrorKind::InvalidData)?;
        let bytes = self
            .bytes
            .get(range.clone())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok((bytes, *order, *strong))
    }
}

pub(super) trait Writer: Send + 'static {
    const RECORDS: bool;
    fn run(
        self,
        rx: &mut mpsc::Receiver<Batch>,
        pool: mpsc::Sender<Batch>,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

pub(super) struct Stream<W>(pub W);

impl<W: AsyncWrite + Unpin + Send + 'static> Writer for Stream<W> {
    const RECORDS: bool = false;

    async fn run(
        mut self,
        rx: &mut mpsc::Receiver<Batch>,
        pool: mpsc::Sender<Batch>,
    ) -> io::Result<()> {
        while let Some(mut batch) = rx.recv().await {
            flush_stream_batch(&mut self.0, &mut batch.bytes).await?;
            batch.recycle();
            let _ = pool.try_send(batch);
        }
        Ok(())
    }
}

impl Writer for RecordWriter {
    const RECORDS: bool = true;

    async fn run(
        mut self,
        rx: &mut mpsc::Receiver<Batch>,
        pool: mpsc::Sender<Batch>,
    ) -> io::Result<()> {
        drain_records(&mut self, rx, pool).await
    }
}

trait Sink {
    fn admit(
        &mut self,
        record: &[u8],
        order: Order,
        strong_control: bool,
    ) -> impl Future<Output = io::Result<()>> + Send;
}
impl Sink for RecordWriter {
    fn admit(
        &mut self,
        record: &[u8],
        order: Order,
        strong_control: bool,
    ) -> impl Future<Output = io::Result<()>> + Send {
        self.send_hub_frame(record, order, strong_control)
    }
}

enum Lookahead {
    Control(usize, usize),
    Batch(Batch),
}

/// Invoked lazily only after normal admission polls Pending. A multipart
/// record also fences, even if the pipeline marked the packet as data.
async fn lookahead(pending: &VecDeque<Batch>, rx: &mut mpsc::Receiver<Batch>) -> Lookahead {
    for (i, batch) in pending.iter().enumerate() {
        for (j, (range, order, _)) in batch.cuts.iter().enumerate() {
            if *order == Order::Fence || range.len() > CHUNK {
                return std::future::pending().await;
            }
            if *order == Order::Control {
                return Lookahead::Control(i, j);
            }
        }
    }
    match rx.recv().await {
        Some(batch) => Lookahead::Batch(batch),
        None => std::future::pending().await,
    }
}

async fn drain_records(
    writer: &mut impl Sink,
    rx: &mut mpsc::Receiver<Batch>,
    pool: mpsc::Sender<Batch>,
) -> io::Result<()> {
    let mut pending = VecDeque::with_capacity(SLOTS + 1);
    loop {
        if pending.is_empty() {
            let Some(batch) = rx.recv().await else {
                return Ok(());
            };
            pending.push_back(batch);
        }
        let (record, order, strong) = pending
            .front()
            .ok_or(io::ErrorKind::InvalidData)?
            .record(0)?;
        let (i, j) = if matches!(order, Order::Data(_)) && record.len() <= CHUNK {
            // Single-chunk admission is atomic on Ready. Poll it first, and
            // only cancel a Pending attempt. Never race a partial write.
            let next = tokio::select! {
                biased;
                result = writer.admit(record, order, strong) => {result?; None},
                other = lookahead(&pending, rx) => Some(other),
            };
            match next {
                None => (0, 0),
                Some(Lookahead::Batch(batch)) => {
                    pending.push_back(batch);
                    continue;
                }
                Some(Lookahead::Control(i, j)) => {
                    let (bytes, control, strong) = pending
                        .get(i)
                        .ok_or(io::ErrorKind::InvalidData)?
                        .record(j)?;
                    writer.admit(bytes, control, strong).await?;
                    (i, j)
                }
            }
        } else {
            writer.admit(record, order, strong).await?;
            (0, 0)
        };
        let batch = pending.get_mut(i).ok_or(io::ErrorKind::InvalidData)?;
        batch.cuts.remove(j).ok_or(io::ErrorKind::InvalidData)?;
        if batch.cuts.is_empty() {
            let mut done = pending.remove(i).ok_or(io::ErrorKind::InvalidData)?;
            done.recycle();
            let _ = pool.try_send(done);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn native_and_bundle_batches_preserve_the_same_frame_bytes() -> io::Result<()> {
        let mut stream = Stream(Vec::new());
        let mut native = Batch::new();
        let mut records = Batch::new();
        for (payload, order) in [
            (&b"abc"[..], Order::Data(7)),
            (&b"hello"[..], Order::Control),
            (&b"!"[..], Order::Fence),
        ] {
            native.append::<Stream<Vec<u8>>>(payload, order, !matches!(order, Order::Data(_)))?;
            records.append::<RecordWriter>(payload, order, !matches!(order, Order::Data(_)))?;
        }
        assert_eq!(native.bytes, records.bytes);
        assert!(native.cuts.is_empty());
        assert_eq!(
            records.cuts,
            [
                (0..7, Order::Data(7), false),
                (7..16, Order::Control, true),
                (16..21, Order::Fence, true)
            ]
        );
        flush_stream_batch(&mut stream.0, &mut native.bytes).await?;
        assert_eq!(stream.0, records.bytes);
        records.recycle();
        assert!(records.is_empty() && records.cuts.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn freed_credit_between_guard_and_wait_is_immediately_visible() -> io::Result<()> {
        for control in [true, false] {
            let (out, _rx) = Queue::new::<RecordWriter>();
            let credits = out.credits.as_ref().ok_or(io::ErrorKind::InvalidData)?;
            let held = credits
                .try_acquire_many(SLOTS as u32)
                .map_err(io::Error::other)?;
            let management = credits.try_acquire().map_err(io::Error::other)?;
            let wait = out.data_slots() == 0;
            assert!(wait);
            // Releasing only the reserved slot must wake a waiting
            // management operation without admitting ordinary data.
            drop(management);
            assert_eq!(out.data_slots(), 0);
            if control {
                assert!(out.management_slot());
            } else {
                drop(held);
            }
            let ready = out.ready(control);
            tokio::pin!(ready);
            std::future::poll_fn(|cx| {
                assert!(matches!(
                    ready.as_mut().poll(cx),
                    std::task::Poll::Ready(Ok(()))
                ));
                std::task::Poll::Ready(())
            })
            .await;
        }
        Ok(())
    }

    struct Blocked {
        data: Arc<Semaphore>,
        sent: mpsc::Sender<(u8, Order)>,
    }

    impl Sink for Blocked {
        async fn admit(&mut self, record: &[u8], order: Order, _strong: bool) -> io::Result<()> {
            if matches!(order, Order::Data(_)) {
                self.data
                    .acquire()
                    .await
                    .map_err(io::Error::other)?
                    .forget();
            }
            assert_eq!(record[..4], ((record.len() - 4) as u32).to_be_bytes());
            self.sent
                .send((record[4], order))
                .await
                .map_err(io::Error::other)
        }
    }

    fn stage(out: &Queue, frames: &[(u8, Order)]) -> io::Result<()> {
        let mut batch = Batch::new();
        for &(byte, order) in frames {
            batch.append::<RecordWriter>(&[byte], order, !matches!(order, Order::Data(_)))?;
        }
        out.enqueue(batch)
    }

    #[tokio::test]
    async fn bundle_reserves_management_while_four_data_batches_stall() -> io::Result<()> {
        let (out, mut rx) = Queue::new::<RecordWriter>();
        let (pool, _pool_rx) = mpsc::channel(SLOTS);
        let (sent, mut seen) = mpsc::channel(16);
        let data = Arc::new(Semaphore::new(0));
        let mut sink = Blocked {
            data: data.clone(),
            sent,
        };
        let data_order = Order::Data(3);
        // Include a control in the middle of a blocked batch, followed by
        // three more batches. Lookahead must not free any data credit.
        stage(
            &out,
            &[(0, data_order), (10, Order::Control), (1, data_order)],
        )?;
        for id in 2..=4 {
            stage(&out, &[(id, data_order)])?;
        }
        let writer = tokio::spawn(async move { drain_records(&mut sink, &mut rx, pool).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(seen.recv().await, Some((10, Order::Control)));
            for id in [11, 12] {
                assert_eq!(out.data_slots(), 0);
                assert!(out.management_slot());
                assert_eq!(
                    stage(&out, &[(99, data_order)]).err().map(|e| e.kind()),
                    Some(io::ErrorKind::WouldBlock)
                );
                stage(&out, &[(id, Order::Control)])?;
                assert_eq!(seen.recv().await, Some((id, Order::Control)));
            }
            data.add_permits(5);
            for id in 0..=4 {
                assert_eq!(seen.recv().await, Some((id, data_order)));
            }
            drop(out);
            writer.await.map_err(io::Error::other)?
        })
        .await
        .map_err(io::Error::other)?
    }

    #[tokio::test]
    async fn bundle_control_cannot_pass_a_switch_or_multipart_record() -> io::Result<()> {
        for oversized in [false, true] {
            let (out, mut rx) = Queue::new::<RecordWriter>();
            let (pool, _pool_rx) = mpsc::channel(SLOTS);
            let (sent, mut seen) = mpsc::channel(16);
            let data = Arc::new(Semaphore::new(0));
            let mut sink = Blocked {
                data: data.clone(),
                sent,
            };
            let order = Order::Data(1);
            stage(&out, &[(1, order)])?;
            let fence = if oversized {
                let mut batch = Batch::new();
                batch.append::<RecordWriter>(&vec![2; CHUNK], order, false)?;
                out.enqueue(batch)?;
                order
            } else {
                stage(&out, &[(2, Order::Fence)])?;
                Order::Fence
            };
            stage(&out, &[(3, Order::Control)])?;
            drop(out);
            let task = drain_records(&mut sink, &mut rx, pool);
            tokio::pin!(task);
            // Poll deterministically to the data gate with control already ready.
            std::future::poll_fn(|cx| {
                assert!(task.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert!(seen.is_empty());
            data.add_permits(2);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .map_err(io::Error::other)??;
            for expected in [(1, order), (2, fence), (3, Order::Control)] {
                assert_eq!(seen.try_recv(), Ok(expected));
            }
            assert!(seen.is_empty());
        }
        Ok(())
    }
}
