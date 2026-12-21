use super::*;

fn payload(b: u8) -> Arc<[u8]> {
    Arc::from([b])
}
impl Window {
    fn push(
        &mut self,
        bytes: Arc<[u8]>,
        route: Key,
        now: Instant,
        dependency: Dependency,
        track: usize,
    ) {
        self.store(
            Submission {
                bytes,
                order: Order::Fence,
                track,
                hub_payload: false,
            },
            route,
            now,
            dependency,
        );
    }
}
fn bulk() -> Submission {
    Submission {
        bytes: Arc::from([9; 1500]),
        order: Order::Data(0),
        track: 0,
        hub_payload: true,
    }
}

fn fixture(n: usize, now: Instant) -> io::Result<(State, Vec<mpsc::Receiver<Frame>>)> {
    let mut s = State::new(Publisher::new(n));
    let mut queues = Vec::new();
    for i in 0..n {
        let (tx, rx) = mpsc::channel(16);
        s.event(Event::Up(i, 0, tx, None, None), now)?;
        queues.push(rx);
    }
    Ok((s, queues))
}
#[test]
fn selective_receipt_cannot_release_a_hole_or_create_credit() -> io::Result<()> {
    let now = Instant::now();
    let mut w = Window::default();
    for i in 0..3 {
        w.push(payload(i), (0, 0), now, Dependency::Fence, 0)
    }
    assert!(w.acknowledge(4, 0).is_err());
    assert!(w.acknowledge(0, 8).is_err());
    w.acknowledge(0, 6)?;
    w.flushed(2)?;
    w.flushed(1)?;
    assert_eq!((w.paid, w.flushed[0], w.base, w.bytes), (0, 0, 0, 3));
    w.flushed(0)?;
    assert_eq!((w.paid, w.flushed[0], w.base, w.bytes), (3, 3, 0, 3));
    w.acknowledge(2, 0)?;
    w.acknowledge(0, 0)?;
    assert_eq!((w.base, w.bytes), (2, 1));
    w.acknowledge(3, 0)?;
    assert!(w.tx.is_empty());
    Ok(())
}
#[test]
fn no_later_packet_needed_for_quiet_tail_repair() -> io::Result<()> {
    for n in [2, 4] {
        for victim in 0..n {
            let now = Instant::now();
            let (mut s, mut rx) = fixture(n, now)?;
            let key = s
                .dispatch(
                    victim,
                    0,
                    payload(7),
                    now,
                    Dispatch::Immediate,
                    Dependency::Fence,
                )
                .ok_or_else(invalid)?;
            s.out.push(payload(7), key, now, Dependency::Fence, 0);
            let original = rx[victim].try_recv().map_err(|_| invalid())?;
            assert_eq!(original.payload, payload(7));
            s.event(Event::Flushed(victim, 0, 0, 1), now)?;
            s.maintain(now + RETRY)?;
            let mut repairs = Vec::new();
            for (i, q) in rx.iter_mut().enumerate() {
                while let Ok(f) = q.try_recv() {
                    if !f.payload.is_empty() {
                        repairs.push((i, f.seq, f.payload))
                    }
                }
            }
            assert_eq!(repairs.len(), 1);
            assert_ne!(repairs[0].0, victim);
            assert_eq!(repairs[0].1, 0);
            assert_eq!(repairs[0].2, payload(7));
        }
    }
    Ok(())
}
#[test]
fn stale_tasks_cannot_retire_or_mutate_rejoined_lane() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, _rx) = fixture(2, now)?;
    let (tx, _new) = mpsc::channel(16);
    s.event(Event::Up(0, 4, tx, None, None), now)?;
    s.event(Event::Down(0, 0), now)?;
    s.event(
        Event::Received(
            0,
            0,
            Frame {
                ticket: None,
                dispatch: Dispatch::Immediate,
                dependency: Dependency::Fence,
                seq: 0,
                ack: 20,
                bits: 1,
                payload: payload(99),
            },
            true,
        ),
        now,
    )?;
    assert_eq!(s.choose(now, None), Some(1));
    s.event(Event::Received(0, 4, pulse(0), true), now)?;
    assert_eq!(s.choose(now, None), Some(0));
    assert!(s.input.stored.is_empty());
    Ok(())
}

fn pulse(ack: u64) -> Frame {
    Frame {
        ticket: None,
        dispatch: Dispatch::Immediate,
        dependency: Dependency::Fence,
        seq: 0,
        ack,
        bits: 0,
        payload: Arc::from([]),
    }
}

#[test]
fn rejoining_a_blocked_slot_only_probes_until_fresh_echo() -> io::Result<()> {
    for n in [2, 4] {
        let now = Instant::now();
        let (mut s, _rx) = fixture(n, now)?;
        for epoch in 1..=5 {
            let (tx, mut probes) = mpsc::channel(16);
            s.event(Event::Up(0, epoch, tx, None, None), now)?;
            s.event(Event::Received(0, epoch, pulse(0), false), now)?;
            s.maintain(now)?;
            assert_eq!(s.choose(now, None), Some(1));
            assert!(probes.try_recv().map_err(|_| invalid())?.payload.is_empty());
            assert!(probes.try_recv().is_err());
            s.event(Event::Received(0, epoch, pulse(0), true), now)?;
            assert_eq!(s.choose(now, None), Some(0));
        }
    }
    Ok(())
}

#[test]
fn ack_before_writer_failure_still_requires_repair_flush() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, mut rx) = fixture(2, now)?;
    s.out.push(payload(7), (0, 0), now, Dependency::Fence, 0);
    s.out.push(payload(8), (1, 0), now, Dependency::Fence, 0);
    s.event(Event::Flushed(1, 0, 1, 1), now)?;
    s.event(Event::Received(1, 0, pulse(2), true), now)?;
    assert_eq!((s.out.flushed[0], s.out.bytes), (0, 2));

    rx[0].close();
    s.event(Event::Down(0, 0), now)?;
    s.maintain(now)?;
    let mut repairs = Vec::new();
    while let Ok(f) = rx[1].try_recv() {
        if !f.payload.is_empty() {
            repairs.push((f.seq, f.payload));
        }
    }
    assert_eq!(repairs, vec![(0, payload(7))]);
    let (tx, _replacement) = mpsc::channel(16);
    s.event(Event::Up(0, 1, tx, None, None), now)?;
    s.event(Event::Flushed(0, 0, 0, 1), now)?;
    assert_eq!((s.out.flushed[0], s.out.bytes), (0, 2));
    s.event(Event::Flushed(1, 0, 0, 1), now)?;
    s.event(Event::Flushed(1, 0, 0, 1), now)?;
    assert_eq!((s.out.flushed[0], s.out.bytes), (2, 0));
    Ok(())
}

#[test]
fn fresh_echoes_do_not_extend_lifetime_of_unpaid_data() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, _rx) = fixture(2, now)?;
    s.out.push(payload(7), (0, 0), now, Dependency::Fence, 0);
    s.event(Event::Flushed(0, 0, 0, 1), now)?;
    let before = now + RETAIN - Duration::from_millis(1);
    s.event(Event::Received(1, 0, pulse(0), true), before)?;
    s.maintain(before)?;
    assert_eq!(s.out.tx[0].sent, before);
    assert_eq!(
        s.maintain(now + RETAIN).err().map(|e| e.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[test]
fn saturated_or_failed_slot_never_holds_other_writers() -> io::Result<()> {
    for n in [2, 4] {
        for survivor in 0..n {
            let now = Instant::now();
            let (mut s, mut queues) = fixture(n, now)?;
            for i in 0..n {
                if i == survivor {
                    continue;
                }
                for _ in 0..16 {
                    assert!(
                        s.dispatch(
                            i,
                            0,
                            payload(3),
                            now,
                            Dispatch::Immediate,
                            Dependency::Fence
                        )
                        .is_some()
                    );
                }
            }
            assert_eq!(s.choose(now, None), Some(survivor));
            for seq in 0..100 {
                let selected = s.choose(now, None).ok_or_else(invalid)?;
                s.dispatch(
                    selected,
                    seq,
                    payload(4),
                    now,
                    Dispatch::Immediate,
                    Dependency::Fence,
                )
                .ok_or_else(invalid)?;
                assert_eq!(queues[survivor].try_recv().map_err(|_| invalid())?.seq, seq);
            }
        }
    }
    Ok(())
}
#[test]
fn finite_all_lane_outage() -> io::Result<()> {
    let now = Instant::now();
    let mut s = State::new(Publisher::new(2));
    s.maintain(now)?;
    assert!(s.maintain(now + RETAIN).is_err());
    Ok(())
}

#[test]
fn up_without_progress_does_not_extend_outage() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, _rx) = fixture(2, now)?;
    s.maintain(now)?;
    let (tx, _rx) = mpsc::channel(16);
    s.event(Event::Up(1, 3, tx, None, None), now + RETAIN)?;
    assert!(s.maintain(now + RETAIN).is_err());
    Ok(())
}
#[test]
fn missing_receipt_does_not_replay_unrelated_healthy_history() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, _rx) = fixture(2, now)?;
    for seq in 0..120 {
        s.out.push(
            payload(4),
            (usize::from(seq != 0), 0),
            now,
            Dependency::Fence,
            0,
        );
        s.out.flushed(seq)?;
    }
    s.out.acknowledge(0, !1)?;
    s.maintain(now + RETRY)?;
    assert_eq!(s.out.tx[0].route.0, 1);
    assert!(s.out.tx.iter().skip(1).all(|p| p.sent == now));
    assert!(s.slots[1].as_ref().is_some_and(|x| x.ready(now + RETRY)));
    Ok(())
}

#[test]
fn ordered_flows_and_control_progress_around_a_stranded_record() -> io::Result<()> {
    let now = Instant::now();
    for lanes in [2, 4] {
        let (mut sender, mut slots) = fixture(lanes, now)?;
        let mut inbox = Inbox::default();
        let (dest, mut reader) = mpsc::channel(10);
        // Both flows have a pre-fault predecessor. A stalled flow must not
        // hold the sibling or control, and no traffic may overtake a switch.
        for (n, order) in [
            Order::Data(0),
            Order::Data(1),
            Order::Data(0),
            Order::Data(1),
            Order::Data(0),
            Order::Control,
            Order::Fence,
            Order::Data(2),
            Order::Control,
        ]
        .into_iter()
        .enumerate()
        {
            let seq = n as u64;
            let dep = sender.history.dependency(order, sender.out.base, seq);
            let slot = usize::from(seq != 2);
            let bytes = payload(n as u8);
            let route = sender
                .dispatch(slot, seq, bytes.clone(), now, Dispatch::Immediate, dep)
                .ok_or_else(invalid)?;
            sender
                .out
                .push(bytes, route, now, dep, usize::from(order == Order::Control));
            sender.history.issued(order, seq);
            sender.event(Event::Flushed(slot, 0, seq, 1), now)?;
            if slot != 0 {
                let f = slots[slot].try_recv().map_err(|_| invalid())?;
                inbox.insert(f.seq, f.payload, f.dependency)?;
                inbox.drain(&dest)?;
            }
        }
        for seq in [0, 1, 3, 5] {
            let d = reader.try_recv().map_err(|_| invalid())?;
            assert_eq!(d.seq, seq);
            inbox.consumed(d.seq)?;
        }
        assert!(reader.try_recv().is_err());
        assert_eq!(inbox.next, 2);
        sender.out.acknowledge(inbox.next, inbox.mask())?;
        let original = slots[0].try_recv().map_err(|_| invalid())?;
        assert_eq!(original.dependency, Dependency::After(2));
        slots[0].close();
        sender.maintain(now + Duration::from_millis(5))?;
        let mut repairs = slots
            .iter_mut()
            .flat_map(|q| std::iter::from_fn(|| q.try_recv().ok()))
            .filter(|f| !f.payload.is_empty());
        let f = repairs.next().ok_or_else(invalid)?;
        assert!(repairs.next().is_none());
        assert_eq!((f.seq, f.dependency), (original.seq, original.dependency));
        inbox.insert(f.seq, f.payload, f.dependency)?;
        inbox.drain(&dest)?;
        inbox.insert(original.seq, original.payload, original.dependency)?;
        for seq in [2, 4, 6, 7, 8] {
            let d = reader.try_recv().map_err(|_| invalid())?;
            assert_eq!(d.seq, seq);
            assert_eq!(d.bytes, payload(seq as u8));
            inbox.consumed(seq)?;
        }
        inbox.drain(&dest)?;
        assert!(reader.try_recv().is_err());
        sender.out.acknowledge(inbox.next, inbox.mask())?;
        assert_eq!((sender.out.bytes, inbox.bytes), (0, 0));
    }
    Ok(())
}

#[test]
fn mixed_user_barriers_join_all_channels_without_waiting_for_control() -> io::Result<()> {
    use Order::{Control, Data, Fence, UserBarrier};
    let orders = [
        Fence,
        Data(0),
        Control,
        Data(1),
        UserBarrier,
        Data(1),
        Control,
        Data(0),
        UserBarrier,
        Control,
        Fence,
        Data(2),
    ];
    let mut history = History::new();
    let mut deps = Vec::new();
    for (n, order) in orders.into_iter().enumerate() {
        let seq = n as u64;
        deps.push(history.dependency(order, 0, seq));
        history.issued(order, seq);
    }
    assert_eq!(deps[4], Dependency::Users(3));
    assert_eq!(deps[5], Dependency::After(1));
    assert_eq!(deps[7], Dependency::After(3));
    assert_eq!(deps[8], Dependency::Users(6));
    for stranded in [1usize, 2] {
        let mut rx = Inbox::default();
        let (dest, mut reader) = mpsc::channel(12);
        for n in (0..orders.len()).rev().filter(|n| *n != stranded) {
            rx.insert(n as u64, payload(n as u8), deps[n])?;
            rx.drain(&dest)?;
        }
        let early = if stranded == 1 {
            vec![0, 2, 3, 6, 9]
        } else {
            vec![0, 1, 3, 4, 5, 7, 8]
        };
        for seq in early {
            let item = reader.try_recv().map_err(|_| invalid())?;
            assert_eq!(item.seq, seq);
            rx.consumed(item.seq)?;
        }
        assert!(reader.try_recv().is_err());
        assert_eq!(rx.next, stranded as u64);
        // Deliver a repair, and then a redundant late copy of the original.
        for _ in 0..2 {
            rx.insert(stranded as u64, payload(stranded as u8), deps[stranded])?;
            rx.drain(&dest)?;
        }
        let late = if stranded == 1 {
            vec![1, 4, 5, 7, 8, 10, 11]
        } else {
            vec![2, 6, 9, 10, 11]
        };
        for seq in late {
            let item = reader.try_recv().map_err(|_| invalid())?;
            assert_eq!(item.seq, seq);
            rx.consumed(item.seq)?;
        }
        assert!(reader.try_recv().is_err());
        assert_eq!((rx.next, rx.bytes), (12, 0));
    }
    Ok(())
}

#[test]
fn user_barriers_survive_retirement_and_a_maximum_window_gap() -> io::Result<()> {
    let mut rx = Inbox::default();
    let (dest, mut reader) = mpsc::channel(WINDOW);
    let mut history = History::new();
    for n in 0..WINDOW {
        let order = match n {
            0 => Order::Data(0),
            x if x == WINDOW - 1 => Order::UserBarrier,
            x if x % 3 == 0 => Order::Control,
            _ => Order::Data(1),
        };
        let seq = n as u64;
        let dep = history.dependency(order, 0, seq);
        history.issued(order, seq);
        if n != 0 {
            rx.insert(seq, payload(n as u8), dep)?;
            rx.drain(&dest)?;
        }
    }
    assert_eq!(reader.len(), WINDOW - 2);
    while let Ok(item) = reader.try_recv() {
        assert!(item.seq < WINDOW as u64 - 1);
        rx.consumed(item.seq)?;
    }
    assert_eq!(rx.next, 0);
    rx.insert(0, payload(0), Dependency::After(0))?;
    rx.drain(&dest)?;
    for seq in [0, WINDOW as u64 - 1] {
        assert_eq!(reader.try_recv().map_err(|_| invalid())?.seq, seq);
        rx.consumed(seq)?;
    }
    assert_eq!(rx.next, WINDOW as u64);
    let dep = history.dependency(Order::UserBarrier, rx.next, rx.next);
    rx.insert(rx.next, payload(7), dep)?;
    rx.drain(&dest)?;
    assert_eq!(reader.try_recv().map_err(|_| invalid())?.seq, rx.next);
    Ok(())
}

#[test]
fn swift_feedback_bypasses_data_but_joins_user_and_global_barriers() {
    use Order::{Control, Data, Feedback, Fence, UserBarrier};
    let mut h = History::new();
    for (seq, (order, dep)) in [
        (Fence, Dependency::Fence),
        (Data(0), Dependency::After(1)),
        (Feedback, Dependency::After(2)),
        (Data(1), Dependency::After(3)),
        (Control, Dependency::Control(4)),
        (Feedback, Dependency::After(3)),
        (UserBarrier, Dependency::Users(5)),
        (Feedback, Dependency::After(1)),
        (Data(0), Dependency::After(2)),
        (Control, Dependency::Control(5)),
        (Fence, Dependency::Fence),
        (Feedback, Dependency::After(1)),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(h.dependency(order, 0, seq as u64), dep);
        h.issued(order, seq as u64);
    }
}

#[test]
fn missing_local_flush_survives_peer_receipts_and_fresh_echoes() -> io::Result<()> {
    let t = Instant::now();
    let due = t + Duration::from_millis(16);
    for n in [2, 4] {
        for victim in 0..n {
            for selective in [false, true] {
                let (mut s, mut rx) = fixture(n, t)?;
                s.maintain(t)?;
                for lane in &mut rx {
                    assert!(lane.try_recv().map_err(|_| invalid())?.payload.is_empty());
                }
                // An earlier record with an actual flush may still lack its receipt.
                let good = (victim + 1) % n;
                s.out
                    .push(payload(0), (good, 0), t, Dependency::After(0), 0);
                s.out.flushed(0)?;
                let dep = Dependency::Control(0);
                let bytes = payload(1);
                let key = s
                    .dispatch(victim, 1, bytes.clone(), t, Dispatch::Immediate, dep)
                    .ok_or_else(invalid)?;
                s.out.push(bytes, key, t, dep, 1);
                let orig = rx[victim].try_recv().map_err(|_| invalid())?;
                let mut ack = pulse(if selective { 0 } else { 2 });
                if selective {
                    ack.bits = 2;
                }
                s.event(
                    Event::Received(victim, 0, ack, true),
                    due - Duration::from_millis(1),
                )?;
                s.maintain(due - Duration::from_micros(1))?;
                assert_eq!(s.out.tx.back().ok_or_else(invalid)?.route, key);
                s.maintain(due)?;
                let route = s.out.tx.back().ok_or_else(invalid)?.route;
                assert_ne!(route, key);
                let copy = rx[route.0].try_recv().map_err(|_| invalid())?;
                assert_eq!((copy.seq, copy.dependency), (orig.seq, orig.dependency));
                assert!(Arc::ptr_eq(&copy.payload, &orig.payload));
                assert_eq!(s.out.flushed, [1, 0, 0]);
                s.event(Event::Flushed(route.0, route.1, 1, 1), due)?;
                s.out.acknowledge(2, 0)?;
                assert_eq!((s.out.base, s.out.freed), (2, (2, 2)));
                s.event(Event::Flushed(victim, 0, 1, 1), due)?;
                assert_eq!((s.out.flushed, s.out.freed), ([1, 1, 0], (2, 2)));
                assert!(s.slots[victim].as_ref().is_some_and(|slot| slot.ready(due)));
            }
        }
    }
    Ok(())
}

#[test]
fn locally_stalled_writer_cannot_hide_behind_new_submissions() -> io::Result<()> {
    let t = Instant::now();
    let due = t + Duration::from_millis(16);
    let (mut s, mut rx) = fixture(2, t)?;
    s.maintain(t)?;
    for lane in &mut rx {
        assert!(lane.try_recv().map_err(|_| invalid())?.payload.is_empty());
    }
    for (seq, at) in [(0, t), (1, due - Duration::from_millis(1))] {
        let dep = Dependency::After(0);
        let key = s
            .dispatch(0, seq, payload(7), at, Dispatch::Immediate, dep)
            .ok_or_else(invalid)?;
        s.out.push(payload(7), key, at, dep, 0);
        rx[0].try_recv().map_err(|_| invalid())?;
    }
    s.event(Event::Received(0, 0, pulse(0), true), due)?;
    s.maintain(due)?;
    assert_eq!(s.choose(due, None), Some(1));
    assert_eq!(rx[1].try_recv().map_err(|_| invalid())?.seq, 0);
    assert_eq!(rx[1].try_recv().map_err(|_| invalid())?.seq, 1);
    s.maintain(due + Duration::from_millis(4))?;
    assert!(rx[1].try_recv().is_err());
    assert_eq!(s.out.flushed, [0; TRACKS]);
    Ok(())
}

#[test]
fn local_flush_progress_resets_only_the_local_stall_deadline() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, mut rx) = fixture(2, now)?;
    for seq in 0..2 {
        let bytes = payload(1);
        let dep = Dependency::After(0);
        let key = s
            .dispatch(0, seq, bytes.clone(), now, Dispatch::Immediate, dep)
            .ok_or_else(invalid)?;
        s.out.push(bytes, key, now, dep, 0);
    }
    let first = now + WRITE_STALL - Duration::from_millis(1);
    s.event(Event::Flushed(0, 0, 0, 1), first)?;
    s.maintain(now + WRITE_STALL)?;
    assert!(
        s.slots[0]
            .as_ref()
            .is_some_and(|v| v.ready(now + WRITE_STALL))
    );
    s.maintain(first + WRITE_STALL)?;
    let frames = std::iter::from_fn(|| rx[1].try_recv().ok())
        .filter(|f| !f.payload.is_empty())
        .map(|f| f.seq)
        .collect::<Vec<_>>();
    assert_eq!(frames, vec![1]);
    assert_eq!(s.out.flushed[0], 1);
    Ok(())
}

#[test]
fn user_flushes_are_independent_until_a_global_fence() -> io::Result<()> {
    let now = Instant::now();
    for (parked, active) in [(0, 2), (2, 0)] {
        let mut w = Window::default();
        for (seq, (track, dep)) in [
            (parked, Dependency::After(0)),
            (active, Dependency::After(0)),
            (1, Dependency::Control(0)),
            (active, Dependency::Fence),
            (parked, Dependency::After(1)),
        ]
        .into_iter()
        .enumerate()
        {
            w.push(payload(seq as u8), (0, 0), now, dep, track);
        }
        for seq in 1..5 {
            w.flushed(seq)?;
        }
        w.acknowledge(5, 0)?;
        assert_eq!(
            (w.flushed[parked], w.flushed[active], w.flushed[1]),
            (0, 1, 1)
        );
        assert_eq!(w.bytes, 5);
        w.flushed(0)?;
        assert_eq!(
            (w.flushed[parked], w.flushed[active], w.flushed[1]),
            (2, 2, 1)
        );
        assert_eq!((w.bytes, w.freed), (0, (5, 5)));
    }
    Ok(())
}

#[test]
fn large_pending_batch_has_bounded_send_space_grace() -> io::Result<()> {
    let t = Instant::now();
    let (mut s, mut rx) = fixture(2, t)?;
    let dep = Dependency::After(0);
    let bytes: Arc<[u8]> = vec![5; SHORT_BACKLOG + 1].into();
    let key = s
        .dispatch(0, 0, bytes.clone(), t, Dispatch::Immediate, dep)
        .ok_or_else(invalid)?;
    s.out.push(bytes, key, t, dep, 0);
    rx[0].try_recv().map_err(|_| invalid())?;
    s.maintain(t + WRITE_STALL)?;
    assert!(
        s.slots[0]
            .as_ref()
            .is_some_and(|slot| slot.ready(t + WRITE_STALL))
    );
    let last = t + BULK_STALL - Duration::from_micros(1);
    s.event(Event::Received(0, 0, pulse(0), true), last)?;
    s.maintain(last)?;
    assert_eq!(s.out.tx[0].route, key);
    s.maintain(t + BULK_STALL)?;
    assert_eq!(s.out.tx[0].route.0, 1);
    assert_eq!(s.out.flushed, [0; TRACKS]);
    let data = std::iter::from_fn(|| rx[1].try_recv().ok())
        .filter(|f| !f.payload.is_empty())
        .collect::<Vec<_>>();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].payload.len(), SHORT_BACKLOG + 1);
    Ok(())
}

#[test]
fn delayed_echo_only_repairs_visible_holes_then_advances_with_peer() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, mut queues) = fixture(2, now)?;
    s.metrics = true;
    for seq in 0..512 {
        s.out.store(bulk(), (0, 0), now, Dependency::After(0));
        s.out.flushed(seq)?;
    }
    let due = now + SUSPECT;
    let mut ack = pulse(0);
    ack.bits = !1;
    s.event(Event::Received(1, 0, ack, true), due)?;
    s.maintain(due)?;
    assert_eq!(s.choose(due, None), Some(1));
    assert_eq!(s.copies.silence, 1500);
    assert_eq!(s.copies.beyond_mask, 0);
    assert_eq!(s.out.tx[0].route, (1, 0));
    assert!(s.out.tx.iter().skip(1).all(|p| p.sent == now));
    assert_eq!((s.out.base, s.out.bytes), (0, 512 * 1500));
    while let Ok(frame) = queues[1].try_recv() {
        if !frame.payload.is_empty() {
            s.event(Event::Flushed(1, 0, frame.seq, frame.payload.len()), due)?;
        }
    }

    // An advancing ACK exposes a new hole, while a delayed mask
    // from the other route must never roll the cumulative prefix back.
    let mut next = pulse(64);
    next.bits = !1;
    let update = due + Duration::from_millis(4);
    s.event(Event::Received(1, 0, next, true), update)?;
    s.event(Event::Received(1, 0, pulse(1), false), update)?;
    s.maintain(update)?;
    assert_eq!((s.out.base, s.out.bytes), (64, 448 * 1500));
    assert_eq!(s.out.tx[0].route, (1, 0));
    assert_eq!(s.copies.silence, 3000);
    assert_eq!(s.copies.beyond_mask, 0);
    assert!(s.out.tx.iter().skip(1).all(|p| p.sent == now));

    // The healthy sibling flushes each forwarded copy. Suppressing
    // its flush events would simulate a second simultaneous failure.
    while let Ok(frame) = queues[1].try_recv() {
        if !frame.payload.is_empty() {
            s.event(Event::Flushed(1, 0, frame.seq, frame.payload.len()), update)?;
        }
    }
    let limit = due + HEARTBEAT * 2;
    s.maintain(limit - Duration::from_micros(1))?;
    assert_eq!(s.copies.beyond_mask, 0);
    s.maintain(limit)?;
    assert!(s.copies.beyond_mask > 0);
    assert_eq!(s.out.tx[64].route, (1, 0));
    assert_eq!((s.out.base, s.out.bytes), (64, 448 * 1500));
    Ok(())
}

#[test]
fn silent_lane_never_defers_control_barriers_unpaid_writes_or_retirement() -> io::Result<()> {
    let start = Instant::now();
    let (mut s, _queues) = fixture(2, start)?;
    s.metrics = true;
    for seq in 0..70 {
        let order = match seq {
            64 => Dependency::Control(0),
            65 => Dependency::Users(64),
            66 => Dependency::Fence,
            _ => Dependency::After(0),
        };
        if seq >= 68 {
            s.out.store(bulk(), (0, 0), start, order);
        } else {
            s.out.push(payload(1), (0, 0), start, order, 0);
        }
        if seq != 67 {
            s.out.flushed(seq)?;
        }
    }
    let mut ack = pulse(0);
    ack.bits = u64::MAX;
    let due = start + SUSPECT;
    s.event(Event::Received(1, 0, ack, true), due)?;
    s.maintain(due)?;
    for seq in 64..=67 {
        assert_eq!(s.out.tx[seq].route, (1, 0));
    }
    assert_eq!(s.copies.unflushed, 1);
    assert_eq!(s.copies.beyond_mask, 4);
    assert_eq!(s.out.tx[68].route, (0, 0));
    assert_eq!((s.out.paid, s.out.base), (67, 0));

    // Retirement precedes the last sender handle closing. A buffered
    // late echo must not re-enable this generation or prolong the wait.
    s.event(Event::Down(0, 0), due)?;
    s.event(Event::Received(0, 0, pulse(0), true), due)?;
    s.maintain(due)?;
    assert_eq!(s.choose(due, Some((1, 0))), None);
    assert_eq!(s.out.tx[68].route, (1, 0));
    assert_eq!(s.copies.retired, 3000);
    assert_eq!((s.out.paid, s.out.base), (67, 0));
    Ok(())
}

#[test]
fn common_feedback_and_short_hub_payloads_beyond_the_mask_keep_original_deadline() -> io::Result<()>
{
    let start = Instant::now();
    let (mut s, _rx) = fixture(2, start)?;
    for seq in 0..68 {
        let mut item = bulk();
        match seq {
            64 => item.hub_payload = false,
            65 => {
                item.hub_payload = false;
                item.order = Order::Feedback;
            }
            66 => item.bytes = payload(8),
            _ => {}
        }
        s.out.store(item, (0, 0), start, Dependency::After(0));
        s.out.flushed(seq)?;
    }
    let mut ack = pulse(0);
    ack.bits = u64::MAX;
    let due = start + SUSPECT;
    s.event(Event::Received(1, 0, ack, true), due)?;
    s.maintain(due)?;
    for seq in 64..67 {
        assert_eq!(s.out.tx[seq].route, (1, 0));
    }
    assert_eq!(s.out.tx[67].route, (0, 0));
    assert_eq!((s.out.base, s.out.peer), (0, 0));
    Ok(())
}

#[test]
fn bundle_monitor_tracks_suspicion_replacement_and_retirement() -> io::Result<()> {
    use std::net::SocketAddr;
    let pair = |port| {
        Some((
            SocketAddr::from(([192, 0, 2, 17], port)),
            SocketAddr::from(([192, 0, 2, 2], 11962)),
        ))
    };
    for width in [2, 4] {
        let start = Instant::now();
        let mut s = State::new(Publisher::new(width));
        let view = s.publisher.0.clone();
        let other = Publisher::new(width);
        let mut queue = Vec::new();
        assert_eq!(view.width(), width);
        assert!(view.slots().is_empty());
        for i in (0..width).rev() {
            let (tx, rx) = mpsc::channel(16);
            queue.push(rx);
            let port = 20_000 + u16::try_from(i).map_err(|_| invalid())?;
            s.event(Event::Up(i, 1, tx, None, pair(port)), start)?;
        }
        let live = view.slots();
        assert_eq!(live.len(), width);
        assert!(other.0.slots().is_empty());
        for (i, slot) in live.iter().enumerate() {
            assert_eq!(slot.slot, i);
            assert_eq!(usize::from(slot.local.port()), 20_000 + i);
            assert_eq!(slot.peer.port(), 11962);
            assert!(!slot.suspect);
        }
        let now = start + SUSPECT;
        for i in 1..width {
            s.event(Event::Received(i, 1, pulse(0), true), now)?;
        }
        s.maintain(now)?;
        let suspect = view.slots();
        assert!(suspect[0].suspect);
        assert_eq!(suspect[1..], live[1..]);
        s.event(Event::Received(0, 1, pulse(0), true), now)?;
        s.maintain(now)?;
        assert_eq!(view.slots(), live);

        let (tx, _rx) = mpsc::channel(16);
        s.event(Event::Up(0, 2, tx.clone(), None, pair(25_000)), now)?;
        s.event(Event::Down(0, 1), now)?;
        s.event(Event::Up(0, 1, tx.clone(), None, pair(21_000)), now)?;
        let replaced = view.slots();
        assert_eq!(replaced[0].generation, 2);
        assert_eq!(replaced[0].local.port(), 25_000);
        assert_eq!(replaced[1..], live[1..]);

        // A reused slot without both addresses must not leak the previous tuple.
        s.event(Event::Up(0, 3, tx.clone(), None, None), now)?;
        assert_eq!(view.slots(), live[1..]);
        for i in 1..width {
            s.event(Event::Down(i, 1), now)?;
        }
        assert!(view.slots().is_empty());
        s.event(Event::Up(0, 4, tx, None, pair(26_000)), now)?;
        assert_eq!(view.slots()[0].generation, 4);
        drop(s);
        assert!(view.slots().is_empty());
        assert_eq!(view.width(), width);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn capped_repair_waits_for_a_full_record_but_not_an_ack_or_control() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, mut queues) = fixture(2, now)?;
    let limit = super::super::budget::Limit::new(1_000_000);
    s.publisher.0.limit = Some(limit.clone());
    let outstanding = limit.reserve(1, 1, Class::Data, now).ok_or_else(invalid)?;
    s.out
        .push(vec![1; CHUNK].into(), (0, 0), now, Dependency::After(0), 0);
    s.out
        .push(payload(2), (0, 0), now, Dependency::Control(0), 1);
    s.event(Event::Down(0, 0), now)?;
    s.input.dirty = true;
    s.maintain(now)?;
    assert!(s.repair_waiting);
    assert_eq!(s.out.tx[0].route, (0, 0));
    assert_eq!(s.out.tx[1].route, (1, 0));
    assert!(
        s.dispatch(
            1,
            2,
            payload(3),
            now,
            Dispatch::Immediate,
            Dependency::After(0)
        )
        .is_none()
    );
    drop(outstanding);
    s.maintain(now)?;
    assert!(!s.repair_waiting);
    assert_eq!(s.out.tx[0].route, (1, 0));
    let pulse = queues[1].try_recv().map_err(|_| invalid())?;
    assert!(pulse.payload.is_empty());
    let control = queues[1].try_recv().map_err(|_| invalid())?;
    assert_eq!(control.seq, 1);
    let repair = queues[1].try_recv().map_err(|_| invalid())?;
    assert_eq!(repair.payload.len(), CHUNK);
    assert_eq!(repair.seq, 0);
    drop((pulse, control, repair));
    assert_eq!(limit.snapshot().pending, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn another_ready_slot_carries_data_when_credit_is_held() -> io::Result<()> {
    let now = Instant::now();
    let (mut s, _queues) = fixture(4, now)?;
    let limit = super::super::budget::Limit::new(1_000_000);
    s.publisher.0.limit = Some(limit.clone());
    let _held = limit
        .reserve(0, CHUNK, Class::Data, now)
        .ok_or_else(invalid)?;
    let key = s
        .dispatch(
            0,
            0,
            payload(4),
            now,
            Dispatch::Immediate,
            Dependency::After(0),
        )
        .ok_or_else(invalid)?;
    assert_eq!(key, (1, 0));
    Ok(())
}

#[test]
fn budget_lookahead_respects_control_and_fence_order_on_both_writers() -> io::Result<()> {
    for track in [0, 1] {
        let (tx, mut rx) = mpsc::channel(8);
        let mut waiting = VecDeque::new();
        let mut staged = Some(bulk());
        for (i, order) in [
            Order::Data(0),
            Order::Control,
            Order::Control,
            Order::Fence,
            Order::Control,
        ]
        .into_iter()
        .enumerate()
        {
            tx.try_send(Submission {
                bytes: payload(i as u8),
                order,
                track,
                hub_payload: false,
            })
            .map_err(|_| invalid())?;
        }
        for expected in [1, 2] {
            assert!(bypass(&mut staged, &mut waiting, &mut rx, CHUNK).is_some());
            assert_eq!(
                staged.as_ref().ok_or_else(invalid)?.bytes,
                payload(expected)
            );
            assert!(bypass(&mut staged, &mut waiting, &mut rx, CHUNK).is_none());
            staged = waiting.pop_front();
        }
        assert!(bypass(&mut staged, &mut waiting, &mut rx, CHUNK).is_none());
        assert_eq!(staged.ok_or_else(invalid)?.bytes.len(), 1500);
        assert_eq!(waiting.len(), 3);
        assert_eq!(waiting[0].bytes, payload(0));
        assert_eq!(waiting[1].order, Order::Fence);
        assert_eq!(waiting[2].bytes, payload(4));
    }
    Ok(())
}

// A constantly busy survivor can expose one slot between maintenance
// ticks. Neither new data nor a standalone ACK may steal that vacancy.
fn check_saturated_survivor(
    width: usize,
    survivor: usize,
    compete: bool,
    capped: bool,
) -> io::Result<()> {
    let start = Instant::now();
    let expiry = start + RETAIN;
    let blocked = expiry - Duration::from_millis(12);
    let next = blocked + Duration::from_millis(4);
    let (mut s, mut queues) = fixture(width, start)?;
    let limit = super::super::budget::Limit::new(1_000_000);
    if capped {
        s.publisher.0.limit = Some(limit.clone());
    }
    let victim = (survivor + 1) % width;
    let body: Arc<[u8]> = vec![0x5a; CHUNK].into();
    let dep = Dependency::After(0);
    let original = s
        .dispatch(victim, 0, body.clone(), start, Dispatch::Immediate, dep)
        .ok_or_else(invalid)?;
    s.out.push(body.clone(), original, start, dep, 0);
    // The old writer lost its queued record before any physical flush.
    drop(queues[victim].try_recv().map_err(|_| invalid())?);
    for i in 0..width {
        if i != survivor {
            s.event(Event::Down(i, 0), blocked)?;
        }
    }
    s.event(Event::Received(survivor, 0, pulse(0), true), blocked)?;
    let queue = &mut queues[survivor];
    // Fill with pulses so only the channel, never bulk credit, is full.
    for _ in 0..queue.max_capacity() {
        s.dispatch(
            survivor,
            0,
            Arc::from([]),
            blocked,
            Dispatch::Immediate,
            Dependency::Fence,
        )
        .ok_or_else(invalid)?;
    }
    s.input.insert(1, payload(1), dep)?;
    s.maintain(blocked)?;
    assert!(s.input.dirty);
    assert_eq!(s.out.tx[0].route, original);
    assert_eq!(s.out.tx[0].sent, start);

    assert!(queue.try_recv().map_err(|_| invalid())?.payload.is_empty());
    assert_eq!(queue.capacity(), 1);
    if compete {
        assert!(
            s.dispatch(survivor, 1, payload(9), blocked, Dispatch::Immediate, dep)
                .is_none(),
            "fresh data spent the only vacancy before the retry tick"
        );
    }
    // Another reverse arrival changes the SACK bitmap while we wait.
    s.input.insert(2, payload(2), dep)?;
    s.maintain(next)?;
    assert_eq!(s.out.tx[0].route, (survivor, 0));
    assert_eq!(s.out.tx[0].born, start);
    assert!(!s.input.dirty);
    for _ in 1..queue.max_capacity() {
        assert!(queue.try_recv().map_err(|_| invalid())?.payload.is_empty());
    }
    let mut repair = queue.try_recv().map_err(|_| invalid())?;
    assert!(repair.dispatch == Dispatch::Repair);
    assert_eq!((repair.seq, repair.ack, repair.bits), (0, 0, 0b110));
    assert_eq!(repair.payload, body);
    assert_eq!(repair.dependency, dep);
    assert!(queue.try_recv().is_err());

    // Simulate actual handoff and consumption before the *original* expiry.
    if capped {
        let mut payment = super::super::budget::Batch::default();
        let encoded = CHUNK + 11 + 8; // four u16 counters and selective ACK
        payment.push(repair.ticket.take().ok_or_else(invalid)?, encoded)?;
        payment.accepted(encoded);
        payment.finish();
    } else {
        assert!(repair.ticket.is_none());
    }
    let delivered = expiry - Duration::from_millis(4);
    s.event(Event::Flushed(survivor, 0, 0, CHUNK), delivered)?;
    assert_eq!(s.out.bytes, CHUNK);
    let mut peer = Inbox::default();
    let (tx, mut rx) = mpsc::channel(1);
    peer.insert(repair.seq, repair.payload, repair.dependency)?;
    peer.drain(&tx)?;
    let record = rx.try_recv().map_err(|_| invalid())?;
    assert_eq!(record.bytes, body);
    peer.consumed(record.seq)?;
    s.event(
        Event::Received(survivor, 0, pulse(peer.next), true),
        delivered,
    )?;
    assert_eq!((s.out.base, s.out.bytes), (1, 0));
    assert_eq!(limit.snapshot().pending, 0);
    s.maintain(expiry)?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn capped_full_survivor_repairs_before_fresh_data() -> io::Result<()> {
    for width in [2, 4] {
        for survivor in 0..width {
            check_saturated_survivor(width, survivor, true, true)?;
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn capped_full_survivor_piggybacks_dirty_ack_on_repair() -> io::Result<()> {
    for width in [2, 4] {
        for survivor in 0..width {
            check_saturated_survivor(width, survivor, false, true)?;
        }
    }
    Ok(())
}
#[tokio::test(start_paused = true)]
async fn uncapped_full_survivor_repairs_before_fresh_data() -> io::Result<()> {
    for width in [2, 4] {
        for survivor in 0..width {
            check_saturated_survivor(width, survivor, true, false)?;
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn uncapped_full_survivor_piggybacks_dirty_ack_on_repair() -> io::Result<()> {
    for width in [2, 4] {
        for survivor in 0..width {
            check_saturated_survivor(width, survivor, false, false)?;
        }
    }
    Ok(())
}
// At 200 ms the original is still eligible for other records, but it
// cannot repair itself. The only alternative queue is completely full.
fn alternative_fixture(limited: bool) -> io::Result<(State, Vec<mpsc::Receiver<Frame>>, Instant)> {
    let start = Instant::now();
    let due = start + Duration::from_millis(200);
    let (mut s, mut queues) = fixture(4, start)?;
    if limited {
        s.publisher.0.limit = Some(super::super::budget::Limit::new(1_000_000));
    }
    let user = Dependency::After(0);
    s.out.push(payload(10), (0, 0), start, user, 0);
    s.out
        .push(payload(11), (2, 0), start, Dependency::Control(0), 1);
    s.out.push(payload(12), (3, 0), start, user, 0);
    s.event(Event::Flushed(0, 0, 0, 1), start)?;
    for retired in [2, 3] {
        s.event(Event::Down(retired, 0), due)?;
    }
    s.event(Event::Received(1, 0, pulse(0), true), due)?;
    for _ in 0..queues[1].max_capacity() {
        s.dispatch(
            1,
            0,
            Arc::from([]),
            due,
            Dispatch::Immediate,
            Dependency::Fence,
        )
        .ok_or_else(invalid)?;
    }
    assert_eq!(queues[1].capacity(), 0);
    assert_eq!(s.choose(due, None), Some(0));
    s.maintain(due)?;

    // Both later debts have a valid alternative. A single global wait
    // would hide the control repair and the unrelated data repair.
    let mut repaired = Vec::new();
    while let Ok(f) = queues[0].try_recv() {
        if !f.payload.is_empty() {
            assert!(f.dispatch == Dispatch::Repair);
            repaired.push((f.seq, f.payload, f.dependency));
        }
    }
    repaired.sort_by_key(|f| f.0);
    assert_eq!(
        repaired,
        vec![
            (1, payload(11), Dependency::Control(0)),
            (2, payload(12), user)
        ]
    );
    let route = s
        .dispatch(0, 3, payload(13), due, Dispatch::Immediate, user)
        .ok_or_else(invalid)?;
    assert_eq!(route, (0, 0));
    s.out.push(payload(13), route, due, user, 0);
    let fresh = queues[0].try_recv().map_err(|_| invalid())?;
    assert_eq!((fresh.seq, fresh.payload), (3, payload(13)));
    Ok((s, queues, due))
}

#[tokio::test(start_paused = true)]
async fn alternative_reserves_only_one_vacancy_and_never_freezes_the_original() -> io::Result<()> {
    for limited in [false, true] {
        let (mut s, mut queues, now) = alternative_fixture(limited)?;
        let user = Dependency::After(0);
        assert!(
            queues[1]
                .try_recv()
                .map_err(|_| invalid())?
                .payload
                .is_empty()
        );
        // A competing submission can be denied or redirected to slot zero.
        let mut seq = 4;
        if let Some(route) = s.dispatch(1, seq, payload(14), now, Dispatch::Immediate, user) {
            assert_eq!(route, (0, 0));
            s.out.push(payload(14), route, now, user, 0);
            let redirected = queues[0].try_recv().map_err(|_| invalid())?;
            assert_eq!((redirected.seq, redirected.payload), (seq, payload(14)));
            seq += 1;
        }
        assert_eq!(queues[1].capacity(), 1);
        // Isolate the survivor and free a second place. Fresh traffic
        // must still be able to use the spare place before maintenance.
        s.event(Event::Down(0, 0), now)?;
        queues[0].close();
        assert!(
            queues[1]
                .try_recv()
                .map_err(|_| invalid())?
                .payload
                .is_empty()
        );
        assert_eq!(queues[1].capacity(), 2);
        let route = s
            .dispatch(1, seq, payload(15), now, Dispatch::Immediate, user)
            .ok_or_else(invalid)?;
        assert_eq!(route, (1, 0));
        s.out.push(payload(15), route, now, user, 0);
        assert_eq!(queues[1].capacity(), 1);
        s.maintain(now + Duration::from_millis(4))?;
        let mut sent = Vec::new();
        while let Ok(f) = queues[1].try_recv() {
            if !f.payload.is_empty() {
                sent.push((f.seq, f.payload, f.dispatch == Dispatch::Repair));
            }
        }
        assert_eq!(
            sent,
            vec![(seq, payload(15), false), (0, payload(10), true)]
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn alternative_replacement_does_not_inherit_a_reserved_vacancy() -> io::Result<()> {
    for limited in [false, true] {
        let (mut s, mut queues, now) = alternative_fixture(limited)?;
        s.event(Event::Down(0, 0), now)?;
        queues[0].close();
        // Before the next tick, authenticate a new generation with one
        // place available. A late Down for the old worker cannot affect it.
        let (tx, mut replacement) = mpsc::channel(1);
        s.event(Event::Up(1, 1, tx, None, None), now)?;
        s.event(Event::Received(1, 1, pulse(0), true), now)?;
        s.event(Event::Down(1, 0), now)?;
        assert_eq!(s.choose(now, None), Some(1));
        let route = s.dispatch(
            1,
            4,
            payload(16),
            now,
            Dispatch::Immediate,
            Dependency::After(0),
        );
        assert_eq!(route, Some((1, 1)));
        let record = replacement.try_recv().map_err(|_| invalid())?;
        assert_eq!((record.seq, record.payload), (4, payload(16)));
    }
    Ok(())
}

#[test]
fn continuous_controls_cannot_repeatedly_displace_the_same_record() -> io::Result<()> {
    for track in [0, 1] {
        let (tx, mut rx) = mpsc::channel(8);
        let mut waiting = VecDeque::new();
        let mut staged = Some(bulk());
        let mut turn = Turn::Normal;
        for n in 1..=6 {
            tx.try_send(Submission {
                bytes: payload(n),
                order: Order::Control,
                track,
                hub_payload: false,
            })
            .map_err(|_| invalid())?;
        }
        assert!(turn.promote(&mut staged, &mut waiting, &mut rx));
        assert_eq!(staged.take().ok_or_else(invalid)?.bytes, payload(1));
        turn.issued(Instant::now());
        staged = waiting.pop_front();
        for _ in 0..32 {
            assert!(!turn.promote(&mut staged, &mut waiting, &mut rx));
        }
        assert_eq!(staged.take().ok_or_else(invalid)?.bytes.len(), 1500);
        turn.issued(Instant::now());
        staged = Some(bulk());
        assert!(turn.promote(&mut staged, &mut waiting, &mut rx));
        assert_eq!(staged.ok_or_else(invalid)?.bytes, payload(2));
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn refill_control_respects_time_size_and_fence_without_skipping_an_older_control()
-> io::Result<()> {
    let now = Instant::now();
    let allowance = super::super::budget::CONTROL as usize - super::super::wire::HEADER;
    for (order, size, allowed) in [
        (Order::Control, allowance, true),
        (Order::Control, allowance + 1, false),
        (Order::Fence, 1, false),
    ] {
        let (tx, mut rx) = mpsc::channel(4);
        let mut staged = Some(bulk());
        let mut waiting = VecDeque::new();
        let mut turn = Turn::Displaced(now);
        for (kind, n) in [(order, size), (Order::Control, 1)] {
            tx.try_send(Submission {
                bytes: vec![7; n].into(),
                order: kind,
                track: 1,
                hub_payload: false,
            })
            .map_err(|_| invalid())?;
        }
        let due = now + HEARTBEAT;
        assert!(!turn.during_refill(
            due - Duration::from_micros(1),
            &mut staged,
            &mut waiting,
            &mut rx
        ));
        assert_eq!(
            turn.during_refill(due, &mut staged, &mut waiting, &mut rx),
            allowed
        );
        if allowed {
            assert_eq!(staged.take().ok_or_else(invalid)?.bytes.len(), allowance);
            turn.issued(due);
            staged = waiting.pop_front();
            assert!(!turn.during_refill(due, &mut staged, &mut waiting, &mut rx));
            assert!(turn.during_refill(due + HEARTBEAT, &mut staged, &mut waiting, &mut rx));
        } else {
            assert_eq!(staged.as_ref().ok_or_else(invalid)?.bytes.len(), 1500);
            assert_eq!(waiting.len(), 2);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn refused_follow_up_returns_the_next_spare_to_the_displaced_record() -> io::Result<()> {
    let now = Instant::now();
    let (mut state, mut queues) = fixture(2, now)?;
    state.publisher.0.limit = Some(super::super::budget::Limit::new(1_000_000));
    state.event(Event::Down(0, 0), now)?;
    let user = Dependency::After(0);
    state.out.push(payload(77), (0, 0), now, user, 0);
    while queues[1].capacity() > 0 {
        state
            .dispatch(
                1,
                0,
                Arc::from([]),
                now,
                Dispatch::Immediate,
                Dependency::Fence,
            )
            .ok_or_else(invalid)?;
    }
    state.maintain(now)?;
    let mut turn = Turn::Displaced(now);
    let (tx, mut rx) = mpsc::channel(4);
    let mut staged = Some(bulk());
    let mut waiting = VecDeque::new();
    for (n, order) in [
        (1, Order::Data(0)),
        (2, Order::Control),
        (3, Order::Control),
    ] {
        tx.try_send(Submission {
            bytes: payload(n),
            order,
            track: 0,
            hub_payload: false,
        })
        .map_err(|_| invalid())?;
    }
    let due = now + HEARTBEAT;
    drop(queues[1].try_recv().map_err(|_| invalid())?);
    assert!(
        state
            .dispatch(1, 1, bulk().bytes, due, Dispatch::Immediate, user)
            .is_none()
    );
    assert!(turn.during_refill(due, &mut staged, &mut waiting, &mut rx));
    assert!(
        state
            .dispatch(
                1,
                1,
                payload(2),
                due,
                Dispatch::Immediate,
                Dependency::Control(0)
            )
            .is_none()
    );
    turn.restore(&mut staged, &mut waiting);
    assert_eq!(
        waiting.iter().map(|r| r.bytes[0]).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert!(turn == Turn::Displaced(now));
    assert!(!turn.promote(&mut staged, &mut waiting, &mut rx));
    drop(queues[1].try_recv().map_err(|_| invalid())?);
    let body = staged.ok_or_else(invalid)?.bytes;
    assert_eq!(body, bulk().bytes);
    assert_eq!(
        state.dispatch(1, 1, body, due, Dispatch::Immediate, user),
        Some((1, 0))
    );
    assert_eq!(queues[1].capacity(), 1);
    Ok(())
}
