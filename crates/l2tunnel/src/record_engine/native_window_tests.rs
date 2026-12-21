use super::super::tests::{Family, Link, context, fixture, geometry, packet};
use super::*;
type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn policy(maximum: usize, records: usize) -> window::Config {
    window::Config {
        target_bandwidth_bps: 100_000_000,
        bootstrap_rtt_micros: 10_000,
        min_rtt_micros: 1,
        max_rtt_micros: 120_000,
        headroom_percent: 100,
        minimum_bytes: maximum as u64,
        max_inflight_bytes: (maximum * records) as u64,
        max_records: records,
        max_packet_bytes: maximum as u64,
        metadata_limit_bytes: 1 << 20,
        sample_ttl_micros: 100_000,
        flush_timeout_micros: 2_000_000,
    }
}
fn configuration(
    family: Family,
) -> std::result::Result<configuration::Configuration, Box<dyn std::error::Error>> {
    with_capacity(family, 1)
}
fn with_capacity(
    family: Family,
    records: usize,
) -> std::result::Result<configuration::Configuration, Box<dyn std::error::Error>> {
    let old = fixture(family, false)?;
    let descriptor = old.descriptor();
    let common = |role| {
        let view = descriptor.direction(role);
        let old = view.common();
        configuration::CommonDirection::new(
            old.traffic(),
            old.pipeline(),
            old.bytes_per_second(),
            old.burst_bytes(),
            configuration::NativeWindow::Delivery(policy(view.max_native(), records)),
        )
    };
    Ok(configuration::Configuration::new(
        old.envelope(),
        configuration::Descriptor::new(
            descriptor.path_mtu(),
            descriptor.duplex(),
            common(Role::Client)?,
            common(Role::Server)?,
            *descriptor.profile(),
        )?,
    )?)
}
fn engine(
    c: configuration::Configuration,
    role: Role,
) -> std::result::Result<Engine, Box<dyn std::error::Error>> {
    let plan = storage::Plan::for_engine(
        c,
        context(role),
        geometry(),
        NativeLimits {
            stall_micros: 500_000,
        },
    )?;
    let mut engine = Engine::new_reserved(
        plan,
        storage::Limits {
            capacity_bytes: plan.capacity_bytes(),
        },
    )?;
    engine.enable_compact_wire(if role == Role::Client { 17 } else { 73 })?;
    Ok(engine)
}

#[test]
fn actual_compact_native_window_waits_for_device_receipt_not_recovery_ack() -> Result {
    for family in [Family::Aligned, Family::Packed, Family::Swift] {
        for role in [Role::Client, Role::Server] {
            let c = configuration(family)?;
            let peer = if role == Role::Client {
                Role::Server
            } else {
                Role::Client
            };
            let mut a = engine(c, role)?;
            let mut b = engine(c, peer)?;
            let usage = a.storage_usage().ok_or("reserved")?;
            assert!(usage.native_window_bytes > 0);
            assert_eq!(
                usage.capacity_bytes,
                usage.fixed_bytes
                    + usage.pipeline_bytes
                    + usage.record_bytes
                    + usage.ingress_bytes
                    + usage.fragment_bytes
                    + usage.native_window_bytes
            );
            let first = packet(false, 1001, 300, 5);
            let second = packet(false, 1002, 100, 7);
            a.enqueue_borrowed(Tick(0), &first)?;
            let second_metadata = a.enqueue_borrowed(Tick(0), &second)?;
            assert!(a.admit_borrowed(Tick(0))?.is_some());
            let mut refusal = None;
            assert!(
                a.admit_borrowed_diagnosed(Tick(0), |value| refusal = Some(value))?
                    .is_none()
            );
            let refusal = refusal.ok_or("actual native-window refusal")?;
            assert_eq!(
                refusal.reason,
                super::super::AdmissionBlock::NativeDeliveryWindow
            );
            assert_eq!(refusal.bytes, second.len());
            assert_eq!(refusal.flow, second_metadata.binding.id);
            assert_eq!(refusal.channel, second_metadata.binding.channel);
            assert_eq!(refusal.timing, second_metadata.timing);
            let mut forward = Link::new(&c, role)?;
            let mut reverse = Link::new(&c, peer)?;
            let mut clock = 1;
            let mut output = vec![0; b.native_max];
            let mut written = false;
            for step in 0..100 {
                clock = clock.max(step * 1000);
                forward.transfer(&mut a, &mut b, true, &mut clock)?;
                reverse.transfer(&mut b, &mut a, false, &mut clock)?;
                assert!(a.admit_borrowed(Tick(clock))?.is_none());
                for _ in 0..6 {
                    if let NativePreparation::Ready(pending) =
                        b.prepare_native(Tick(clock), 8, Tick(clock + 500_000), &mut output)?
                    {
                        assert_eq!(&output[..pending.bytes()], first);
                        // Decoding and recovery ACKs still do not release native debt.
                        assert_eq!(
                            a.native_window_status(Tick(clock))?
                                .ok_or("window")?
                                .outstanding
                                .records,
                            1
                        );
                        assert!(b.pending_native_delivery().is_none());
                        b.commit_native(Tick(clock), pending.token())?;
                        let receipt = b.pending_native_delivery().ok_or("real device receipt")?;
                        assert_eq!(receipt.bytes(), first.len());
                        assert_eq!(receipt.deadline(), pending.deadline());
                        assert_eq!(
                            b.prepare_native(Tick(clock), 8, Tick(u64::MAX), &mut output)?,
                            NativePreparation::Idle
                        );
                        a.accept_native_delivery(Tick(clock), Tick(clock), receipt.identity())?;
                        a.accept_native_delivery(Tick(clock), Tick(clock), receipt.identity())?;
                        b.native_delivery_queued(receipt)?;
                        let status = a.native_window_status(Tick(clock))?.ok_or("window")?;
                        assert_eq!(status.delivered.bytes, first.len() as u64);
                        assert_eq!(status.flushed_total.records, 1);
                        assert_eq!(status.outstanding.records, 0);
                        let mut refused = false;
                        assert!(
                            a.admit_borrowed_diagnosed(Tick(clock), |_| refused = true)?
                                .is_some()
                        );
                        assert!(!refused);
                        assert_eq!(a.storage_usage(), Some(usage));
                        written = true;
                        break;
                    }
                }
                if written {
                    break;
                }
            }
            assert!(written);
        }
    }
    Ok(())
}

#[test]
fn native_delivery_before_physical_callback_keeps_original_flush_deadline() -> Result {
    let c = configuration(Family::Aligned)?;
    let mut state = State::new(Plan::new(&c, Role::Client, 1)?.ok_or("window plan")?)?;
    let id = receiver::RecordIdentity {
        channel: receiver::ChannelId(0),
        record: receiver::RecordId(7),
    };
    state.admitted(Tick(10), ProfileIdentity::Aligned(id), 100, None)?;
    state.delivered(Tick(20), Tick(20), id, 0)?;
    let status = state.status(Tick(20))?.ok_or("window")?;
    assert_eq!(status.delivered.records, 1);
    assert_eq!(status.flushed_total.records, 0);
    assert_eq!(status.retained_records, 1);
    assert!(!state.preview(Tick(20), 100)?);
    assert_eq!(status.next_flush_deadline, Some(Micros(2_000_010)));
    state.capture(&[receiver::UnitWitness {
        identity: id,
        index: 0,
        count: 2,
    }])?;
    state.confirm(Tick(30), Tick(15))?;
    assert_eq!(
        state
            .status(Tick(30))?
            .ok_or("window")?
            .flushed_total
            .records,
        0
    );
    state.capture(&[receiver::UnitWitness {
        identity: id,
        index: 1,
        count: 2,
    }])?;
    state.confirm(Tick(40), Tick(16))?;
    let status = state.status(Tick(40))?.ok_or("window")?;
    assert_eq!(status.flushed_total.records, 1);
    assert_eq!(status.retained_records, 0);
    assert!(status.sample.is_none());
    assert!(state.preview(Tick(40), 100)?);
    state.admitted(
        Tick(50),
        ProfileIdentity::Aligned(receiver::RecordIdentity {
            record: receiver::RecordId(9),
            ..id
        }),
        100,
        None,
    )?;
    assert_eq!(
        state.tick(Tick(2_000_050)),
        Err(Error::NativeWindow(window::Error::FlushExpired))
    );
    Ok(())
}

#[test]
fn native_delivery_plan_refuses_undersized_metadata() -> Result {
    let c = configuration(Family::Aligned)?;
    let plan = Plan::new(&c, Role::Client, 1)?.ok_or("window")?;
    let heap = plan.heap_bytes();
    let mut selected = plan.send.ok_or("sender")?;
    selected.metadata_limit_bytes = selected.metadata_bytes()?;
    assert!(heap > selected.metadata_limit_bytes);
    // The exact planned layout is a separate charge from the controller itself.
    let common = c.descriptor().direction(Role::Client).common();
    let changed = configuration::CommonDirection::new(
        common.traffic(),
        common.pipeline(),
        common.bytes_per_second(),
        common.burst_bytes(),
        configuration::NativeWindow::Delivery(selected),
    )?;
    let c = configuration::Configuration::new(
        c.envelope(),
        configuration::Descriptor::new(
            c.descriptor().path_mtu(),
            c.descriptor().duplex(),
            changed,
            *c.descriptor().direction(Role::Server).common(),
            *c.descriptor().profile(),
        )?,
    )?;
    assert!(matches!(
        Plan::new(&c, Role::Client, 1),
        Err(Error::NativeWindow(window::Error::Configuration))
    ));
    Ok(())
}

#[test]
fn native_window_identity_churn_reuses_bounded_slots_without_duplicate_credit() -> Result {
    let c = configuration(Family::Aligned)?;
    let mut state = State::new(Plan::new(&c, Role::Client, 1)?.ok_or("window plan")?)?;
    let usage = state.usage();
    for index in 0..1100 {
        let now = index * 10;
        let id = receiver::RecordIdentity {
            channel: receiver::ChannelId((index % 2) as u8),
            record: receiver::RecordId(index + 7),
        };
        assert!(state.preview(Tick(now), 100)?);
        state.admitted(Tick(now), ProfileIdentity::Aligned(id), 100, None)?;
        let unknown = receiver::RecordIdentity {
            record: receiver::RecordId(index + 10_000),
            ..id
        };
        assert!(matches!(
            state.delivered(Tick(now), Tick(now), unknown, 0),
            Err(Error::NativeWindow(window::Error::Feedback))
        ));
        state.capture(&[receiver::UnitWitness {
            identity: id,
            index: 0,
            count: 1,
        }])?;
        state.confirm(Tick(now + 2), Tick(now + 1))?;
        state.delivered(Tick(now + 3), Tick(now + 3), id, 0)?;
        state.delivered(Tick(now + 4), Tick(now + 4), id, 0)?;
        let status = state.status(Tick(now + 4))?.ok_or("native owner")?;
        assert_eq!(status.retained_records, 0);
        assert_eq!(status.delivered.records, index + 1);
        assert_eq!(status.delivered.bytes, (index + 1) * 100);
        assert_eq!(state.usage(), usage);
    }
    Ok(())
}

fn poll_swift(
    a: &mut Engine,
    t: u64,
) -> std::result::Result<CarrierOutputToken, Box<dyn std::error::Error>> {
    a.poll(
        Tick(t),
        t,
        true,
        &mut [0; 1500],
        &mut OutboundBudget {
            packets: 1,
            wire_bytes: 2000,
        },
        &mut [],
    )?
    .ok_or("emission")?;
    Ok(a.pending_carrier_output().ok_or("token")?)
}

#[test]
fn swift_prefix_credits_only_covered_originals_within_one_channel() -> Result {
    let mut a = engine(with_capacity(Family::Swift, 3)?, Role::Client)?;
    for (port, bytes) in [(1001, 84), (1002, 97), (1001, 76)] {
        a.enqueue_borrowed(Tick(0), &packet(false, port, bytes, 9))?;
        a.admit_borrowed(Tick(0))?.ok_or("admission")?;
    }
    let source = poll_swift(&mut a, 1000)?;
    a.park_swift_output(&source)?;
    for (t, ch, n) in [
        (999, 0, 2),
        (1000, 0, 0),
        (1000, 0, 3),
        (1000, 1, 1),
        (1000, 2, 1),
    ] {
        assert!(a.accept_native_prefix(Tick(t), Tick(1000), ch, n).is_err());
        assert_eq!(
            a.native_window_status(Tick(1000))?
                .ok_or("window")?
                .delivered
                .records,
            0
        );
    }
    for n in [2, 2, 1] {
        a.accept_native_prefix(Tick(1000), Tick(1000), 0, n)?;
        let status = a.native_window_status(Tick(1000))?.ok_or("window")?;
        assert_eq!(status.delivered.records, 2);
        assert_eq!(status.delivered.bytes, 160);
        assert_eq!(status.flushed.records, 0);
        assert_eq!(status.retained_records, 3);
    }
    a.confirm_carrier_output_at(Tick(1001), Tick(1000), source)?;
    let sibling = poll_swift(&mut a, 1002)?;
    a.confirm_carrier_output_at(Tick(1003), Tick(1002), sibling)?;
    a.accept_native_prefix(Tick(1004), Tick(1004), 1, 1)?;
    a.accept_native_prefix(Tick(1005), Tick(1005), 0, 2)?;
    let status = a.native_window_status(Tick(1005))?.ok_or("window")?;
    assert_eq!(status.retained_records, 0);
    assert_eq!(status.delivered.bytes, 257);
    let mut b = engine(configuration(Family::Aligned)?, Role::Client)?;
    assert_eq!(
        b.accept_native_prefix(Tick(0), Tick(0), 0, 1),
        Err(Error::Unsupported(Capability::NativeWindow))
    );
    Ok(())
}

#[test]
fn swift_parked_channel_and_packed_sibling_preserve_native_boundaries() -> Result {
    for role in [Role::Client, Role::Server] {
        let mut a = engine(with_capacity(Family::Swift, 3)?, role)?;
        let usage = a.storage_usage();
        let mut ids = vec![];
        // First and last share an encoder and fit in a single source. The
        // other source can complete independently of their parked witness.
        for (port, bytes) in [(1001, 84), (1002, 97), (1001, 76)] {
            a.enqueue_borrowed(Tick(0), &packet(false, port, bytes, 9))?;
            let admitted = a.admit_borrowed(Tick(0))?.ok_or("admission")?;
            ids.push(identity(admitted.permit)?);
        }
        assert_eq!(
            ids.iter().map(|id| id.channel.0).collect::<Vec<_>>(),
            [0, 1, 0]
        );
        let parked = poll_swift(&mut a, 1000)?;
        assert_eq!(
            parked.emission().kind,
            EmissionKind::Source(SourceForm::Swift)
        );
        a.park_swift_output(&parked)?;
        let sibling = poll_swift(&mut a, 1001)?;
        assert_eq!(
            sibling.emission().kind,
            EmissionKind::Source(SourceForm::Swift)
        );
        a.confirm_carrier_output_at(Tick(1003), Tick(1002), sibling)?;
        let status = a.native_window_status(Tick(1003))?.ok_or("window")?;
        assert_eq!(status.flushed.records, 0);
        assert_eq!(status.flushed_total.records, 1);
        assert_eq!(status.flushed_total.bytes, 97);
        assert_eq!(status.delivered.records, 0);
        // Authenticated delivery can arrive before local write callbacks.
        for id in [ids[1], ids[2], ids[2], ids[0]] {
            a.accept_native_delivery(Tick(1004), Tick(1004), id)?;
        }
        let status = a.native_window_status(Tick(1004))?.ok_or("window")?;
        assert_eq!(status.retained_records, 3);
        assert_eq!(status.delivered.records, 3);
        assert_eq!(status.flushed_total.records, 1);
        a.confirm_carrier_output_at(Tick(1006), Tick(1001), parked)?;
        let status = a.native_window_status(Tick(1006))?.ok_or("window")?;
        assert_eq!(status.retained_records, 0);
        assert_eq!(status.flushed, status.admitted);
        assert_eq!(status.flushed_total.bytes, 257);
        assert_eq!(a.storage_usage(), usage);
    }
    Ok(())
}

fn reject_early(a: &mut Engine, id: receiver::RecordIdentity, received: u64, now: u64) -> Result {
    let before = a.native_window_status(Tick(now))?.ok_or("window")?;
    assert!(matches!(
        a.accept_native_delivery(Tick(received), Tick(now), id),
        Err(Error::NativeWindow(window::Error::Feedback))
    ));
    assert_eq!(a.native_window_status(Tick(now))?, Some(before));
    Ok(())
}

#[test]
fn swift_early_receipt_requires_exact_channel_and_complete_original_tail() -> Result {
    for role in [Role::Client, Role::Server] {
        let c = with_capacity(Family::Swift, 3)?;
        // LX fragment custody belongs to Rolling/Research. Swift splits the
        // packed native stream across original symbols, not LX fragments.
        assert!(matches!(
            fragment::rolling_policy(&c),
            Err(Error::FragmentPolicy)
        ));
        let mut a = engine(c, role)?;
        let mut ids = vec![];
        // Both records in channel 0 fit individually, but their combined
        // packed size exceeds the first symbol in either direction.
        for (port, bytes) in [(1001, 225), (1002, 97), (1001, 225)] {
            a.enqueue_borrowed(Tick(0), &packet(false, port, bytes, 9))?;
            ids.push(identity(
                a.admit_borrowed(Tick(0))?.ok_or("admission")?.permit,
            )?);
        }
        assert_eq!(ids[0].channel, ids[2].channel);
        assert_ne!(ids[0].channel, ids[1].channel);
        assert_eq!(ids[0].record, ids[1].record);
        reject_early(&mut a, ids[0], 1, 1)?;
        let first = poll_swift(&mut a, 1000)?;
        assert_eq!(a.pending_output_channel(), Some(0));
        reject_early(&mut a, ids[0], 999, 1000)?;
        reject_early(&mut a, ids[1], 1000, 1000)?;
        reject_early(&mut a, ids[2], 1000, 1000)?;
        a.park_swift_output(&first)?;
        let sibling = poll_swift(&mut a, 1001)?;
        assert_eq!(a.pending_output_channel(), Some(1));
        reject_early(&mut a, ids[2], 1001, 1001)?;
        a.accept_native_delivery(Tick(1001), Tick(1001), ids[0])?;
        a.accept_native_delivery(Tick(1001), Tick(1001), ids[1])?;
        a.confirm_carrier_output_at(Tick(1002), Tick(1002), sibling)?;
        a.confirm_carrier_output_at(Tick(1003), Tick(1001), first)?;
        reject_early(&mut a, ids[2], 1004, 1004)?;
        let tail = poll_swift(&mut a, 1500)?;
        assert_eq!(a.pending_output_channel(), Some(0));
        reject_early(&mut a, ids[2], 1499, 1500)?;
        a.accept_native_delivery(Tick(1500), Tick(1500), ids[2])?;
        let status = a.native_window_status(Tick(1500))?.ok_or("window")?;
        assert_eq!(status.delivered.records, 3);
        assert_eq!(status.flushed_total.records, 2);
        assert_eq!(status.retained_records, 1);
        a.confirm_carrier_output_at(Tick(1501), Tick(1501), tail)?;
        a.accept_native_delivery(Tick(1502), Tick(1502), ids[2])?;
        assert_eq!(
            a.native_window_status(Tick(1502))?
                .ok_or("window")?
                .retained_records,
            0
        );

        // Two first sources earned a repair. Even while it is parked, its
        // bytes cannot provide coverage for a newly admitted third record.
        a.enqueue_borrowed(Tick(1503), &packet(false, 1001, 84, 7))?;
        let id = identity(a.admit_borrowed(Tick(1503))?.ok_or("admission")?.permit)?;
        assert_eq!(id.channel, ids[0].channel);
        let repair = poll_swift(&mut a, 2000)?;
        assert_eq!(repair.emission().kind, EmissionKind::Repair);
        reject_early(&mut a, id, 2000, 2000)?;
        a.park_swift_output(&repair)?;
        reject_early(&mut a, id, 2001, 2001)?;
        a.confirm_carrier_output_at(Tick(2002), Tick(2002), repair)?;
        let original = poll_swift(&mut a, 2003)?;
        a.accept_native_delivery(Tick(2003), Tick(2003), id)?;
        a.confirm_carrier_output_at(Tick(2004), Tick(2004), original)?;
        let status = a.native_window_status(Tick(2004))?.ok_or("window")?;
        assert_eq!(status.flushed, status.admitted);
        assert_eq!(status.delivered, status.admitted);
        assert_eq!(status.retained_records, 0);
    }
    Ok(())
}

#[test]
fn swift_partial_crossings_and_wrap_never_renew_debt() -> Result {
    let c = with_capacity(Family::Swift, 2)?;
    let mut state = State::new(Plan::new(&c, Role::Client, 0)?.ok_or("window")?)?;
    let usage = state.usage();
    for i in 0..1100 {
        let id = ProfileIdentity::Swift(swift::records::NativeIdentity {
            channel: swift::records::ChannelId::new(0).ok_or("channel")?,
            record: swift::records::NativeRecordId(i),
        });
        let t = Tick(8 * i);
        state.admitted(t, id, 100, Some(78))?;
        state.confirm_swift(t, t, t, 0, 77)?;
        let status = state.status(t)?.ok_or("window")?;
        assert_eq!(status.flushed_total.records, i);
        assert_eq!(status.retained_records, 1);
        assert_eq!(state.usage(), usage);
        if i == 1099 {
            assert_eq!(
                state.tick(Tick(t.0 + 2_000_000)),
                Err(Error::NativeWindow(window::Error::FlushExpired))
            );
        } else {
            state.confirm_swift(t, t, t, 0, 1)?;
            state.delivered(t, t, identity(id)?, 0)?;
        }
    }
    Ok(())
}

#[test]
fn delayed_prefix_preceding_tail_preparation_is_atomic_after_callbacks() -> Result {
    for role in [Role::Client, Role::Server] {
        for early in [5, 999] {
            let mut a = engine(with_capacity(Family::Swift, 2)?, role)?;
            for t in [0, 10] {
                a.enqueue_borrowed(Tick(t), &packet(false, 1001, 76, 8))?;
                a.admit_borrowed(Tick(t))?.ok_or("admission")?;
            }
            let source = poll_swift(&mut a, 1000)?;
            a.confirm_carrier_output_at(Tick(1010), Tick(1009), source)?;
            let before = a.native_window_status(Tick(1020))?.ok_or("window")?;
            assert_eq!(before.flushed_total.records, 2);
            assert!(
                a.accept_native_prefix(Tick(early), Tick(1020), 0, 2)
                    .is_err()
            );
            assert_eq!(a.native_window_status(Tick(1020))?, Some(before));
            // Valid early receipt was observed between preparation and the
            // later callback. Neither event uses the observation timestamp.
            a.accept_native_prefix(Tick(1005), Tick(1030), 0, 2)?;
            assert_eq!(
                a.native_window_status(Tick(1030))?
                    .ok_or("window")?
                    .retained_records,
                0
            );
        }
    }
    Ok(())
}
