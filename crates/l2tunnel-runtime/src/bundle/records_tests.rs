use super::*;
use crate::bundle::wire::{Dispatch, Event, Frame};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Wake,
};

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn writer() -> (RecordWriter, mpsc::Receiver<Submission>, Owner) {
    let (tx, rx) = mpsc::channel(64);
    let progress = Arc::new(Mutex::new(Progress::default()));
    let (_runner, assist) = drive::driven(std::future::pending());
    let writer = RecordWriter::new(tx, progress.clone(), assist);
    (writer, rx, Owner(progress))
}

fn submit(w: &mut ClassWriter, cx: &mut Context<'_>, bytes: &[u8]) -> io::Result<()> {
    match Pin::new(w).poll_write(cx, bytes) {
        Poll::Ready(Ok(n)) if n == bytes.len() => Ok(()),
        _ => Err(invalid()),
    }
}

fn flight(rx: &mut mpsc::Receiver<Frame>) -> io::Result<Frame> {
    while let Ok(frame) = rx.try_recv() {
        if !frame.payload.is_empty() {
            return Ok(frame);
        }
    }
    Err(invalid())
}

fn echo(ack: u64) -> Event {
    Event::Received(
        1,
        1,
        Frame {
            ticket: None,
            dispatch: Dispatch::Immediate,
            seq: 0,
            dependency: Dependency::Fence,
            ack,
            bits: 0,
            payload: Arc::from([]),
        },
        true,
    )
}

// Run the real scheduler on a paused clock. Neither an early peer ACK nor a
// successful flush of a different class can pay the stalled record.
#[tokio::test(start_paused = true)]
async fn stalled_class_does_not_own_its_siblings_flush() -> io::Result<()> {
    for first_is_control in [false, true] {
        for fence in [false, true] {
            let (tx, source) = mpsc::channel(64);
            let (dest, _incoming) = mpsc::channel(64);
            let (_consumed, receipts) = mpsc::channel(WINDOW);
            let (events, input) = mpsc::channel(128);
            let progress = Arc::new(Mutex::new(Progress::default()));
            let (runner, assist) = drive::driven(scheduler::run(
                crate::bundle::monitor::Publisher::new(2),
                input,
                source,
                dest,
                receipts,
                Owner(progress.clone()),
            ));
            let mut runner = Box::pin(runner);
            let (mut user, mut control) = RecordWriter::new(tx, progress.clone(), assist).common();
            let (first, second) = if first_is_control {
                (&mut control, &mut user)
            } else {
                (&mut user, &mut control)
            };
            first.set_channel(Some(UserOrder::Channel(0)));
            second.set_channel(Some(UserOrder::Channel(0)));
            first.set_fenced(fence);
            second.set_fenced(false);
            let (a, mut blocked) = mpsc::channel(16);
            let (b, mut healthy) = mpsc::channel(16);
            let emit = |event| events.try_send(event).map_err(|_| invalid());
            emit(Event::Up(0, 0, a, None, None))?;
            emit(Event::Up(1, 1, b, None, None))?;
            emit(echo(0))?;
            let cx = &mut Context::from_waker(Waker::noop());
            assert!(runner.as_mut().poll(cx).is_pending());
            submit(first, cx, b"stalled")?;
            submit(second, cx, b"ok")?;
            assert!(runner.as_mut().poll(cx).is_pending());
            let original = flight(&mut blocked)?;
            let sibling = flight(&mut healthy)?;
            assert_eq!((original.seq, sibling.seq), (0, 1));
            assert_eq!(original.payload.as_ref(), b"stalled");
            assert_eq!(sibling.payload.as_ref(), b"ok");
            let previous = u16::from(fence);
            assert_eq!(
                sibling.dependency,
                if first_is_control {
                    Dependency::After(previous)
                } else {
                    Dependency::Control(previous)
                }
            );
            emit(echo(2))?;
            assert!(runner.as_mut().poll(cx).is_pending());
            assert!(Pin::new(&mut *first).poll_flush(cx).is_pending());
            assert!(Pin::new(&mut *second).poll_flush(cx).is_pending());

            emit(Event::Flushed(1, 1, 1, sibling.payload.len()))?;
            assert!(runner.as_mut().poll(cx).is_pending());
            assert!(Pin::new(&mut *first).poll_flush(cx).is_pending());
            let paid = Pin::new(&mut *second).poll_flush(cx);
            if fence {
                assert!(paid.is_pending());
            } else {
                assert!(matches!(paid, Poll::Ready(Ok(()))));
            }
            {
                let p = progress.lock().map_err(|_| invalid())?;
                assert_eq!((p.count, p.bytes), (2, 9));
            }
            blocked.close();
            emit(Event::Down(0, 0))?;
            tokio::time::advance(Duration::from_millis(8)).await;
            assert!(runner.as_mut().poll(cx).is_pending());
            let repair = flight(&mut healthy)?;
            assert_eq!(repair.seq, original.seq);
            assert_eq!(repair.payload, original.payload);
            assert_eq!(repair.dependency, original.dependency);
            assert!(Pin::new(&mut *first).poll_flush(cx).is_pending());
            emit(Event::Flushed(1, 1, repair.seq, repair.payload.len()))?;
            assert!(runner.as_mut().poll(cx).is_pending());
            assert!(matches!(
                Pin::new(first).poll_flush(cx),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(
                Pin::new(second).poll_flush(cx),
                Poll::Ready(Ok(()))
            ));
            let p = progress.lock().map_err(|_| invalid())?;
            assert_eq!((p.count, p.bytes), (0, 0));
        }
    }
    Ok(())
}

#[test]
fn queue_headroom_wakes_data_only_when_capacity_returns() -> io::Result<()> {
    let (writer, mut source, owner) = writer();
    let (mut user, mut control) = writer.common();
    user.set_fenced(false);
    user.set_channel(Some(UserOrder::Channel(0)));
    control.set_fenced(false);
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    let cx = &mut Context::from_waker(&waker);
    let slots = source.max_capacity();
    for _ in RESERVED..slots {
        submit(&mut user, cx, b"u")?;
    }
    assert!(Pin::new(&mut user).poll_write(cx, b"u").is_pending());
    for _ in 0..RESERVED {
        submit(&mut control, cx, b"c")?;
    }
    assert!(Pin::new(&mut control).poll_write(cx, b"c").is_pending());
    owner.publish([0; TRACKS], (0, 0), false);
    assert_eq!(counter.0.load(Ordering::Relaxed), 0);
    for _ in 0..=RESERVED {
        let item = source.try_recv().map_err(|_| invalid())?;
        assert_eq!((item.order, item.track), (Order::Data(0), 0));
    }
    // Dequeuing into lookahead alone must never free a source credit.
    assert!(Pin::new(&mut user).poll_write(cx, b"u").is_pending());
    for _ in 0..=RESERVED {
        owner.publish([0; TRACKS], (0, 0), true);
    }
    assert_eq!(counter.0.load(Ordering::Relaxed), 2);
    submit(&mut user, cx, b"u")?;
    assert_eq!(user.writer.submitted as usize, slots - RESERVED + 1);
    assert_eq!(control.writer.submitted as usize, RESERVED);
    assert_eq!(owner.0.lock().map_err(|_| invalid())?.count, slots + 1);
    Ok(())
}

#[test]
fn full_history_preserves_a_bounded_control_reserve_until_retirement() -> io::Result<()> {
    for (len, limit) in [(1, WINDOW), (CHUNK, BYTES / CHUNK)] {
        let (writer, mut source, owner) = writer();
        let (mut user, mut control) = writer.common();
        user.set_fenced(false);
        user.set_channel(Some(UserOrder::Channel(0)));
        control.set_fenced(false);
        let cx = &mut Context::from_waker(Waker::noop());
        let body = vec![7; len];
        for _ in RESERVED..limit {
            submit(&mut user, cx, &body)?;
            source.try_recv().map_err(|_| invalid())?;
            owner.publish([0; TRACKS], (0, 0), true);
        }
        assert!(Pin::new(&mut user).poll_write(cx, b"x").is_pending());
        for _ in 0..RESERVED {
            submit(&mut control, cx, &body)?;
            let item = source.try_recv().map_err(|_| invalid())?;
            owner.publish([0; TRACKS], (0, 0), true);
            assert_eq!((item.order, item.track), (Order::Control, 1));
        }
        assert!(Pin::new(&mut control).poll_write(cx, b"x").is_pending());
        owner.publish(
            [user.writer.submitted, control.writer.submitted, 0],
            (0, 0),
            false,
        );
        assert!(Pin::new(&mut control).poll_write(cx, b"x").is_pending());
        owner.publish(
            [user.writer.submitted, control.writer.submitted, 0],
            (1, len),
            false,
        );
        assert!(Pin::new(&mut user).poll_write(cx, b"x").is_pending());
        submit(&mut control, cx, &body)?;
        let p = owner.0.lock().map_err(|_| invalid())?;
        assert_eq!((p.count, p.bytes), (limit, limit * len));
    }
    Ok(())
}

fn reader() -> (RecordReader, mpsc::Sender<Delivery>, mpsc::Receiver<u64>) {
    let (send, incoming) = mpsc::channel(64);
    let (consumed, receipts) = mpsc::channel(WINDOW);
    let receiver = RecordReader {
        incoming,
        consumed,
        current: None,
        pos: 0,
        workers: JoinSet::new(),
        _lease: None,
    };
    (receiver, send, receipts)
}

#[test]
fn partial_and_zero_reads_do_not_acknowledge_or_interleave() -> io::Result<()> {
    let (mut reader, send, mut notices) = reader();
    for (seq, data) in [(1, b"abc"), (0, b"xyz")] {
        send.try_send(Delivery {
            seq,
            bytes: Arc::from(data.as_slice()),
        })
        .map_err(|_| invalid())?;
    }
    let mut read = |buffer: &mut [u8], expected: &[u8]| {
        let mut buf = ReadBuf::new(buffer);
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut reader).poll_read(cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), expected);
    };
    read(&mut [0; 2], b"ab");
    read(&mut [], b"");
    assert!(notices.try_recv().is_err());
    read(&mut [0; 8], b"c");
    assert_eq!(notices.try_recv().ok(), Some(1));
    read(&mut [0; 8], b"xyz");
    assert_eq!(notices.try_recv().ok(), Some(0));
    assert!(notices.try_recv().is_err());
    Ok(())
}

#[test]
fn full_unconsumed_window_has_exactly_enough_notifications() -> io::Result<()> {
    let (mut reader, send, mut notices) = reader();
    let cx = &mut Context::from_waker(Waker::noop());
    for seq in (0..WINDOW as u64).rev() {
        send.try_send(Delivery {
            seq,
            bytes: Arc::from([seq as u8]),
        })
        .map_err(|_| invalid())?;
        let mut storage = [0];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), &[seq as u8]);
    }
    assert_eq!(notices.len(), WINDOW);
    for seq in (0..WINDOW as u64).rev() {
        assert_eq!(notices.try_recv().ok(), Some(seq));
    }
    Ok(())
}

#[test]
fn fenced_writes_cannot_borrow_control_credit() -> io::Result<()> {
    let (mut writer, _receiver, owner) = writer();
    let cx = &mut Context::from_waker(Waker::noop());
    owner.0.lock().map_err(|_| invalid())?.count = WINDOW - RESERVED;
    assert!(
        Pin::new(&mut writer)
            .poll_write(cx, &[0; CHUNK + 1])
            .is_pending()
    );
    assert!(writer.submit(cx, &[1], Order::Control, false).is_ready());
    Ok(())
}

#[tokio::test]
async fn only_hub_segment_sized_data_may_wait_for_a_batch() -> io::Result<()> {
    let (mut hub, mut rx, _owner) = writer();
    for (len, order, allowed) in [
        (1199, Order::Data(3), false),
        (1200, Order::Data(3), true),
        (2048, Order::Data(3), true),
        (2049, Order::Data(3), false),
        (1500, Order::Fence, false),
        (1500, Order::UserBarrier, false),
        (1500, Order::Control, false),
        (1500, Order::Feedback, false),
    ] {
        hub.send_record(&vec![1; len], order).await?;
        let item = rx.try_recv().map_err(|_| invalid())?;
        assert_eq!((item.order, item.batchable()), (order, allowed));
        assert_eq!(item.hub_bulk(), allowed || len == 2049);
    }

    for (order, strong, payload, bulk) in [
        (Order::Data(3), true, true, true),
        (Order::Fence, false, true, false),
        (Order::Fence, true, false, false),
        (Order::Control, true, false, false),
    ] {
        hub.send_hub_frame(&[3; 1200], order, strong).await?;
        let item = rx.try_recv().map_err(|_| invalid())?;
        assert_eq!((item.order, item.hub_payload), (order, payload));
        assert_eq!((item.hub_bulk(), item.batchable()), (bulk, bulk));
    }

    let (writer, mut rx, _owner) = writer();
    let (mut user, mut control) = writer.common();
    let mut cx = Context::from_waker(Waker::noop());
    user.set_fenced(false);
    user.set_channel(Some(crate::bundle::UserOrder::Channel(3)));
    control.set_fenced(false);
    for (writer, order) in [(&mut user, Order::Data(3)), (&mut control, Order::Control)] {
        submit(writer, &mut cx, &[0; 1500])?;
        let item = rx.try_recv().map_err(|_| invalid())?;
        assert_eq!((item.order, item.batchable()), (order, false));
        assert!(!item.hub_bulk());
    }
    Ok(())
}

#[test]
fn budget_lookahead_cannot_multiply_admission_or_consume_control_reserve() -> io::Result<()> {
    let (mut writer, mut source, owner) = writer();
    let mut cx = Context::from_waker(Waker::noop());
    let mut held = Vec::new();
    for _ in 0..64 - RESERVED {
        assert!(matches!(
            writer.submit(&mut cx, &[1], Order::Data(0), true),
            Poll::Ready(Ok(1))
        ));
        held.push(source.try_recv().map_err(|_| invalid())?);
    }
    assert!(
        writer
            .submit(&mut cx, &[1], Order::Data(0), true)
            .is_pending()
    );
    for _ in 0..RESERVED {
        assert!(matches!(
            writer.submit(&mut cx, &[2], Order::Control, false),
            Poll::Ready(Ok(1))
        ));
        held.push(source.try_recv().map_err(|_| invalid())?);
    }
    assert!(
        writer
            .submit(&mut cx, &[2], Order::Control, false)
            .is_pending()
    );
    assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
    // Only actual dispatch releases a source place. A control issued first
    // cannot complete the aggregate flush or create extra user space.
    owner.publish([1, 0, 0], (0, 0), true);
    assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
    assert!(
        writer
            .submit(&mut cx, &[1], Order::Data(0), true)
            .is_pending()
    );
    for n in 2..=64 {
        owner.publish([n, 0, 0], (0, 0), true);
    }
    assert!(matches!(
        Pin::new(&mut writer).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    Ok(())
}
// Keep every authenticated writer full until all submissions have arrived.
// No budget refusal, timeout or extra vacancy can accidentally
// give the scheduler a second chance to pick the right first record.
async fn check_one_admission(
    width: usize,
    common: bool,
    capped: bool,
    fence: bool,
) -> io::Result<()> {
    use crate::bundle::{budget, monitor::Publisher};
    let (tx, source) = mpsc::channel(64);
    let (dest, _incoming) = mpsc::channel(64);
    let (_consumed, receipts) = mpsc::channel(WINDOW);
    let (events, input) = mpsc::channel(128);
    let progress = Arc::new(Mutex::new(Progress::default()));
    let mut publisher = Publisher::new(width);
    let limit = capped.then(|| budget::Limit::new(1_000_000));
    publisher.0.limit = limit.clone();
    let (runner, assist) = drive::driven(scheduler::run(
        publisher,
        input,
        source,
        dest,
        receipts,
        Owner(progress.clone()),
    ));
    let mut runner = Box::pin(runner);
    let mut cx = Context::from_waker(Waker::noop());
    let emit = |e| events.try_send(e).map_err(|_| invalid());
    // Consume the immediate maintenance tick before installing any slot.
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    let mut lanes = Vec::new();
    for i in 0..width {
        let (send, queue) = mpsc::channel(1);
        let held = send.clone().try_reserve_owned().map_err(|_| invalid())?;
        let epoch = u64::from(i != 0);
        emit(Event::Up(i, epoch, send.clone(), None, None))?;
        let Event::Received(_, _, pulse, _) = echo(0) else {
            return Err(invalid());
        };
        emit(Event::Received(i, epoch, pulse, true))?;
        lanes.push((send, queue, held));
    }
    let (send, mut queue, mut held) = lanes.swap_remove(1);
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    const DATA: &[u8] = b"d";
    const FENCE: &[u8] = b"fence";
    const CONTROL: &[u8] = b"larger control";
    let mut writer = RecordWriter::new(tx, progress.clone(), assist);
    let (mut main, mut separate) = if common {
        let (mut user, mut control) = writer.common();
        user.set_fenced(false);
        user.set_channel(Some(UserOrder::Channel(0)));
        control.set_fenced(false);
        submit(&mut user, &mut cx, DATA)?;
        if fence {
            user.set_fenced(true);
            submit(&mut user, &mut cx, FENCE)?;
        }
        submit(&mut control, &mut cx, CONTROL)?;
        (user.writer, Some(control.writer))
    } else {
        writer.send_hub_frame(DATA, Order::Data(0), false).await?;
        if fence {
            writer.send_record(FENCE, Order::Fence).await?;
        }
        writer.send_record(CONTROL, Order::Control).await?;
        (writer, None)
    };
    let expected: &[(&[u8], Dependency)] = if fence {
        &[
            (DATA, Dependency::After(0)),
            (FENCE, Dependency::Fence),
            (CONTROL, Dependency::Control(1)),
        ]
    } else {
        &[
            (CONTROL, Dependency::Control(0)),
            (DATA, Dependency::After(0)),
        ]
    };
    let check_flush = |w: &mut RecordWriter, ready: bool| {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(w).poll_flush(&mut cx) {
            Poll::Ready(Ok(())) => assert!(ready),
            Poll::Pending => assert!(!ready),
            Poll::Ready(Err(e)) => return Err(e),
        }
        Ok(())
    };
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    check_flush(&mut main, false)?;
    if let Some(w) = &mut separate {
        check_flush(w, false)?;
    }
    assert_eq!(
        progress.lock().map_err(|_| invalid())?.staged,
        expected.len()
    );
    let (mut main_done, mut control_done) = (false, false);
    for (n, &(payload, dependency)) in expected.iter().enumerate() {
        // Release exactly one place. An incoming echo wakes the scheduler.
        // Reoccupy that place before polling any writer or receipt.
        drop(held);
        assert_eq!(send.capacity(), 1);
        emit(echo(0))?;
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        let mut frame = queue.try_recv().map_err(|_| invalid())?;
        held = send.clone().try_reserve_owned().map_err(|_| invalid())?;
        assert_eq!(frame.seq, n as u64);
        assert_eq!(
            frame.payload.as_ref(),
            payload,
            "width={width} common={common} capped={capped} fence={fence}"
        );
        assert_eq!(frame.dependency, dependency);
        assert_eq!(frame.ticket.is_some(), capped);
        assert_eq!(
            progress.lock().map_err(|_| invalid())?.staged,
            expected.len() - n - 1
        );
        let last = n + 1 == expected.len();
        if last {
            // Even a cumulative ACK cannot substitute for this last flush.
            emit(echo(expected.len() as u64))?;
            assert!(runner.as_mut().poll(&mut cx).is_pending());
            assert_eq!(progress.lock().map_err(|_| invalid())?.count, 1);
        }
        check_flush(&mut main, main_done)?;
        if let Some(w) = &mut separate {
            check_flush(w, control_done)?;
        }
        if let Some(ticket) = frame.ticket.take() {
            let mut payment = budget::Batch::default();
            let encoded = payload.len() + 11;
            payment.push(ticket, encoded)?;
            payment.accepted(encoded);
            payment.finish();
        }
        emit(Event::Flushed(1, 1, frame.seq, payload.len()))?;
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        // Common can complete either track independently. Hub sees only
        // a single cumulative frontier, even when control is larger.
        main_done = last || (common && payload == FENCE);
        control_done |= payload == CONTROL;
        check_flush(&mut main, main_done)?;
        if let Some(w) = &mut separate {
            check_flush(w, control_done)?;
        }
    }
    let p = progress.lock().map_err(|_| invalid())?;
    assert_eq!((p.staged, p.count, p.bytes), (0, 0, 0));
    if let Some(limit) = limit {
        assert_eq!(limit.snapshot().pending, 0);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn one_vacancy_respects_control_priority_fences_and_physical_flush() -> io::Result<()> {
    for width in [2, 4] {
        for common in [false, true] {
            for capped in [false, true] {
                for fence in [false, true] {
                    tokio::task::yield_now().await;
                    check_one_admission(width, common, capped, fence).await?;
                }
            }
        }
    }
    Ok(())
}

// A healthy survivor with no capacity or receipt debt has exhausted only
// bulk credit. One control is not enough to show that reserved service
// remains available while a full-sized original waits for the next refill.
async fn check_control_pair_during_refill(common: bool) -> io::Result<()> {
    use crate::bundle::{budget, monitor::Publisher};
    let (tx, source) = mpsc::channel(64);
    let (dest, _incoming) = mpsc::channel(64);
    let (_consumed, receipts) = mpsc::channel(WINDOW);
    let (events, input) = mpsc::channel(128);
    let progress = Arc::new(Mutex::new(Progress::default()));
    let limit = budget::Limit::new(1_000_000);
    let mut publisher = Publisher::new(2);
    publisher.0.limit = Some(limit.clone());
    let (runner, assist) = drive::driven(scheduler::run(
        publisher,
        input,
        source,
        dest,
        receipts,
        Owner(progress.clone()),
    ));
    let mut runner = Box::pin(runner);
    let mut cx = Context::from_waker(Waker::noop());
    let emit = |e| events.try_send(e).map_err(|_| invalid());
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    let (send, mut queue) = mpsc::channel(16);
    emit(Event::Up(1, 1, send, None, None))?;
    emit(echo(0))?;
    assert!(runner.as_mut().poll(&mut cx).is_pending());

    let flush = |mut frame: Frame| -> io::Result<()> {
        // All four counters fit u16, no SACK or extended dependency.
        assert_eq!(frame.bits, 0);
        let encoded = frame.payload.len() + 11;
        let mut batch = budget::Batch::default();
        batch.push(frame.ticket.take().ok_or_else(invalid)?, encoded)?;
        batch.accepted(encoded);
        batch.finish();
        if !frame.payload.is_empty() {
            emit(Event::Flushed(1, 1, frame.seq, frame.payload.len()))?;
        }
        Ok(())
    };
    let writer = RecordWriter::new(tx, progress.clone(), assist);
    let (mut data, mut separate) = if common {
        let (user, control) = writer.common();
        (user.writer, Some(control.writer))
    } else {
        (writer, None)
    };
    let jumbo = vec![7; CHUNK];
    // The shared writer's submission path takes the class and immutable
    // Hub hint after classification by the respective upper layer.
    let send_data = |writer: &mut RecordWriter| {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            writer.submit(&mut cx, &jumbo, Order::Data(0), !common),
            Poll::Ready(Ok(CHUNK))
        ));
    };
    // Pay, flush and retire two full records before submitting D. No held
    // ticket or socket backlog can explain a delay in either control.
    for seq in 0..2 {
        send_data(&mut data);
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        let f = queue.try_recv().map_err(|_| invalid())?;
        assert_eq!(f.seq, seq);
        assert_eq!(f.payload.as_ref(), jumbo.as_slice());
        assert_eq!(f.dependency, Dependency::After(0));
        flush(f)?;
        emit(echo(seq + 1))?;
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            Pin::new(&mut data).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    let before = limit.snapshot();
    assert_eq!(before.data, 2 * (CHUNK as u64 + 11));
    assert_eq!((before.pending, before.uncertain), (0, 0));
    assert_eq!(progress.lock().map_err(|_| invalid())?.count, 0);

    const C1: &[u8] = b"control one";
    const C2: &[u8] = b"control two";
    send_data(&mut data);
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    assert!(limit.snapshot().throttled > before.throttled);
    assert!(queue.is_empty());
    let control = separate.as_mut().unwrap_or(&mut data);
    control.send_record(C1, Order::Control).await?;
    control.send_record(C2, Order::Control).await?;
    let mut seen = 0;
    // Local scheduling guard, not a wire deadline. Allow a 55 ms probe
    // interval plus two 4 ms ticks. D needs about 263 ms to regain credit.
    let mut advanced = false;
    for tick in 0..=80 {
        if tick != 0 {
            tokio::time::advance(Duration::from_millis(4)).await;
        }
        // Keep C1 in history until C2 issues to check its dependency.
        let mut receipt = echo(if seen < 2 { 2 } else { 4 });
        if let Event::Received(_, _, _, fresh) = &mut receipt {
            *fresh = std::mem::take(&mut advanced);
        }
        emit(receipt)?;
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        while let Ok(frame) = queue.try_recv() {
            if !frame.payload.is_empty() {
                let (expected, dependency) = match seen {
                    0 => (C1, Dependency::Control(0)),
                    1 => (C2, Dependency::Control(1)),
                    2 => {
                        assert!(tick >= 66, "jumbo issued before sufficient credit");
                        (jumbo.as_slice(), Dependency::After(0))
                    }
                    _ => return Err(invalid()),
                };
                assert_eq!(frame.seq, 2 + seen);
                assert_eq!(frame.payload.as_ref(), expected);
                assert_eq!(frame.dependency, dependency);
                seen += 1;
            }
            flush(frame)?;
            advanced = true;
        }
        assert!(runner.as_mut().poll(&mut cx).is_pending());
        if tick == 16 {
            assert_eq!(seen, 2, "C2 blocked behind bulk refill, common={common}");
            assert!(Pin::new(&mut data).poll_flush(&mut cx).is_pending());
            if let Some(w) = &mut separate {
                assert!(matches!(
                    Pin::new(w).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
            }
        }
        if seen == 3 {
            break;
        }
    }
    assert_eq!(seen, 3, "control service starved D, common={common}");
    emit(echo(5))?;
    assert!(runner.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(
        Pin::new(&mut data).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let after = limit.snapshot();
    assert_eq!((after.pending, after.uncertain, after.repair), (0, 0, 0));
    assert_eq!(after.control, (C1.len() + C2.len() + 22) as u64);
    assert_eq!(after.data, 3 * (CHUNK as u64 + 11));
    let p = progress.lock().map_err(|_| invalid())?;
    assert_eq!((p.staged, p.count, p.bytes), (0, 0, 0));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn control_pair_still_uses_reserved_credit_during_bulk_refill() -> io::Result<()> {
    for common in [false, true] {
        check_control_pair_during_refill(common).await?;
    }
    Ok(())
}
