//! Actual common owners and actual leased intents; no physical barrier claim.
use super::*;
use l2tunnel::record_configuration as configuration;
use l2tunnel_aligned as aligned;
use l2tunnel_codec::{aligned_body, aligned_receiver as receiver};
use l2tunnel_core::{Duplex, traffic};
use l2tunnel_management::{EndpointId, LaneId, SessionId};
use l2tunnel_pipeline as pipeline;
use l2tunnel_recovery::ArqConfig;
use l2tunnel_reliable::ReliableConfig;
use l2tunnel_swift as swift;
use std::time::Duration;

pub(in crate::secure_udp::transport) type Result<T = ()> =
    std::result::Result<T, Box<dyn std::error::Error>>;
pub(in crate::secure_udp::transport) const EXTERNAL: usize = 137;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::secure_udp::transport) enum Profile {
    Swift,
    Aligned,
    Packed,
}

fn swift_config(reverse: bool) -> swift::records::Config {
    swift::records::Config {
        channels: if reverse { 2 } else { 3 },
        layer: swift::records::Layer::Ethernet,
        max_native: 1024,
        codec: swift::Config {
            datagram_bytes: if reverse { 320 } else { 256 },
            window: 2,
            repair_numerator: 0,
            repair_denominator: 1,
            flow_sources: 8,
            queue_bytes: 8192,
            max_packet: 1025,
            flush_micros: 0,
            feedback_micros: 50,
            tail_micros: 5000,
            min_rto_micros: 20000,
            max_rto_micros: 100000,
        },
    }
}
fn aligned_config(reverse: bool, packed: bool) -> aligned::Config {
    let symbol = if reverse { 256 } else { 128 };
    let units = if reverse { 4 } else { 3 };
    let original = if packed {
        56 + 8 * units + symbol
    } else {
        48 + symbol
    };
    let source = 44 + original;
    let count = 2;
    let fec_packet = 56 + count + 2 + source;
    let fragments = 65535usize.div_ceil(symbol - 8);
    aligned::Config {
        native_policy: aligned::NativePolicy::EthernetHeaders,
        receiver: receiver::Limits {
            body: aligned_body::Config {
                max_frame_bytes: 1024,
                symbol_bytes: symbol,
                elide_payload_length: true,
                predictive: true,
                timestamp_pair_dictionary: true,
                independent_short_frame_bytes: 0,
            },
            channels: if reverse { 2 } else { 3 },
            first_record: receiver::RecordId(if reverse { 19 } else { 7 }),
            first_source: receiver::SourceId(0),
            record_window: 4,
            source_window: 32,
            lookahead_records: 4,
            lookahead_bytes: if packed { units * 65535 } else { 8192 },
            lookahead_fragments: if packed { units * fragments } else { 8192 },
            max_fragments_per_record: fragments,
            lifetime_ticks: 5000,
        },
        recovery: ReliableConfig {
            arq: ArqConfig {
                max_source_bytes: original,
                send_bytes: 8 * original,
                receive_bytes: 8 * original,
                send_records: 8,
                receive_records: 8,
                initial_rto: Duration::from_millis(100),
                maximum_rto: Duration::from_millis(400),
                ack_delay: Duration::ZERO,
                max_retries: 4,
            },
            fec: l2tunnel_fec::DecoderConfig {
                block: l2tunnel_fec::BlockConfig {
                    max_sources: count,
                    max_source_bytes: source,
                    max_packet_bytes: fec_packet,
                    max_work_per_symbol: 1_000_000,
                },
                max_generations: 2,
                max_symbols_per_generation: 4,
                max_reserved_bytes: 1_000_000,
                max_lifetime_ticks: 50,
                generation_window: 32,
            },
            repair_symbols: 1,
            flush_after: Duration::from_millis(5),
            max_restored_packets: 16,
            max_restored_bytes: 16 * source,
            outer_overhead_bytes: if reverse { 73 } else { 17 },
        },
        max_recovery_packet_bytes: 8 + fec_packet + 7,
    }
}
fn common(reverse: bool) -> Result<configuration::CommonDirection> {
    Ok(configuration::CommonDirection::new(
        traffic::TrafficPolicy::tap(),
        pipeline::PipelineConfig {
            profile: pipeline::Profile::TapSystem,
            flows: pipeline::FlowTableConfig {
                capacity: 4,
                channels: if reverse { 2 } else { 3 },
                mapping: pipeline::Mapping::ConnectionRoundRobin,
                idle_timeout: Duration::from_secs(5),
            },
            parse: pipeline::ParseLimits {
                max_packet_bytes: 1024,
                ..pipeline::ParseLimits::default()
            },
            queue: pipeline::QueueLimits {
                bytes: 8192,
                packets: 8,
            },
        },
        if reverse { 1_000_002 } else { 2_000_001 },
        if reverse { 8195 } else { 8193 },
        configuration::NativeWindow::Disabled,
    )?)
}
pub(in crate::secure_udp::transport) fn configuration(profile: Profile) -> Result<C> {
    let profile = match profile {
        Profile::Swift => configuration::Profile::Swift {
            forward: swift_config(false),
            reverse: swift_config(true),
        },
        Profile::Aligned => configuration::Profile::Aligned {
            forward: aligned_config(false, false),
            reverse: aligned_config(true, false),
        },
        Profile::Packed => configuration::Profile::Packed {
            forward: aligned::packed::Config {
                base: aligned_config(false, true),
                hold_micros: 201,
                max_units: 3,
                work_limit: 2,
            },
            reverse: aligned::packed::Config {
                base: aligned_config(true, true),
                hold_micros: 701,
                max_units: 4,
                work_limit: 3,
            },
        },
    };
    Ok(C::new(
        configuration::EnvelopeDigest::new([0x39; 32]),
        configuration::Descriptor::new(1500, Duplex::Full, common(false)?, common(true)?, profile)?,
    )?)
}
pub(in crate::secure_udp::transport) fn values() -> Result<[C; 3]> {
    Ok([
        configuration(Profile::Swift)?,
        configuration(Profile::Aligned)?,
        configuration(Profile::Packed)?,
    ])
}
pub(in crate::secure_udp::transport) fn identity(role: Role) -> tx::Identity {
    tx::Identity {
        session: SessionId([0x62; 16]),
        role,
        lane: LaneId(7),
        local: EndpointId(if role == Role::Client { 1 } else { 2 }),
        remote: EndpointId(if role == Role::Client { 2 } else { 1 }),
    }
}
pub(in crate::secure_udp::transport) fn geometry() -> records::Geometry {
    records::Geometry {
        forward_overhead_bytes: 17,
        reverse_overhead_bytes: 73,
    }
}
pub(in crate::secure_udp::transport) fn native() -> records::NativeLimits {
    records::NativeLimits {
        stall_micros: 50_000,
    }
}
#[test]
fn local_swift_opt_in_is_directional_and_arq_stays_fixed() -> Result {
    let mut forward = swift_config(false);
    forward.codec.repair_numerator = 1;
    forward.codec.repair_denominator = 4;
    let c = C::new(
        configuration::EnvelopeDigest::new([0x39; 32]),
        configuration::Descriptor::new(
            1500,
            Duplex::Full,
            common(false)?,
            common(true)?,
            configuration::Profile::Swift {
                forward,
                reverse: swift_config(true),
            },
        )?,
    )?;
    for (role, enable, expected, raw) in [
        (Role::Client, false, false, false),
        (Role::Client, true, true, false),
        (Role::Server, true, false, false),
        (Role::Client, false, false, true),
        (Role::Client, true, true, true),
        (Role::Server, true, false, true),
    ] {
        let mut s = settings();
        s.swift_adaptive_fec = enable;
        s.raw_recovery = raw;
        let plan = s.bank_plan(c, identity(role), Epoch(10), EXTERNAL)?;
        let bank = Bank::new(
            &plan,
            storage::storage::Limits {
                capacity_bytes: plan.capacity_bytes(),
            },
        )?;
        let records::RecoveryMetrics::Swift { channels } =
            bank.engine(Epoch(10))?.recovery_metrics()
        else {
            return Err("expected Swift".into());
        };
        let senders = channels.iter().filter_map(|c| c.send).collect::<Vec<_>>();
        assert_eq!(senders.len(), if role == Role::Client { 3 } else { 2 });
        assert!(senders.iter().all(|s| s.adaptation.is_some() == expected));
        assert!(senders.iter().all(|s| s.flight_limit.is_some() == raw));
    }
    Ok(())
}

fn settings() -> EngineSettings {
    EngineSettings {
        geometry: geometry(),
        native: native(),
        ingress: None,
        rolling_ingress: None,
        rolling_fragments: None,
        compact_feedback_overhead: None,
        rolling_wait_diagnostics: false,
        swift_adaptive_fec: false,
        raw_recovery: false,
    }
}
pub(in crate::secure_udp::transport) fn initial_plan(role: Role) -> Result<BankPlan> {
    Ok(settings().bank_plan(values()?[0], identity(role), Epoch(10), EXTERNAL)?)
}
pub(in crate::secure_udp::transport) fn bank(role: Role) -> Result<Bank> {
    let maximum = values()?
        .into_iter()
        .try_fold(0, |maximum, value| -> Result<usize> {
            Ok(maximum.max(
                settings()
                    .plan(value, context(identity(role), Epoch(11)))?
                    .heap_bytes(),
            ))
        })?;
    let initial = initial_plan(role)?;
    let limit = initial
        .capacity_bytes()
        .checked_add(maximum)
        .ok_or("fixture budget overflow")?;
    Ok(Bank::new(
        &initial,
        storage::storage::Limits {
            capacity_bytes: limit,
        },
    )?)
}
pub(in crate::secure_udp::transport) fn peer(role: Role, supported: &[C]) -> Result<tx::Peer<C>> {
    Ok(tx::Peer::new_leased_directional(
        identity(role),
        Epoch(10),
        supported[0],
        supported,
        tx::Settings {
            retry_ms: 10,
            phase_timeout_ms: 500,
            reconcile_timeout_ms: 1000,
        },
        tx::LeaseSettings {
            session_expires: tx::Tick(10_000),
            max_operation_ms: 5000,
            transaction_epoch: 4,
        },
        tx::Tick(0),
    )?)
}

#[test]
fn real_common_budget_refusal_preserves_current_queue_and_readonly_peer_intent() -> Result {
    let values = values()?;
    let initial = initial_plan(Role::Client)?;
    let target = settings().plan(values[1], context(identity(Role::Client), Epoch(11)))?;
    let mut bank = Bank::new(
        &initial,
        storage::storage::Limits {
            capacity_bytes: initial.capacity_bytes() + target.heap_bytes() - 1,
        },
    )?;
    let peer = peer(Role::Client, &values)?;
    let mut packet = [0x43; 80];
    packet[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    bank.entry(Epoch(10))?
        .enqueue_borrowed(records::Tick(0), &packet)?;
    let before = (
        bank.usage(),
        bank.engine(Epoch(10))?.statistics(),
        bank.engine(Epoch(10))?.queue_usage(),
        bank.next_serial,
    );
    let pointer = bank.engine(Epoch(10))? as *const records::Engine;
    let intent = peer.preview_propose_until(&values[1], tx::Tick(1), tx::Tick(5000))?;
    let error = bank
        .prepare(intent)
        .err()
        .ok_or("one-short target unexpectedly allocated")?;
    assert!(matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<storage::Error>()),
        Some(storage::Error::Limit { .. })
    ));
    assert_eq!(
        (
            bank.usage(),
            bank.engine(Epoch(10))?.statistics(),
            bank.engine(Epoch(10))?.queue_usage(),
            bank.next_serial
        ),
        before
    );
    assert_eq!(bank.engine(Epoch(10))? as *const records::Engine, pointer);
    assert!(!bank.contains_epoch(Epoch(11)));
    assert!(peer.operation().is_none());
    assert_eq!(peer.phase(), tx::Phase::Idle);
    Ok(())
}

#[test]
fn actual_common_preparation_is_foreign_safe_and_publishes_the_same_engine() -> Result {
    let values = values()?;
    let mut a = bank(Role::Client)?;
    let mut b = bank(Role::Client)?;
    let mut peer = peer(Role::Client, &values)?;
    let intent = peer.preview_propose_until(&values[1], tx::Tick(1), tx::Tick(5000))?;
    let mut prepared = a.prepare(intent)?;
    let pointer = a.storage.prepared_engine(&prepared.storage)? as *const records::Engine;
    assert!(!a.contains_epoch(Epoch(11)));
    let before = b.usage();
    assert!(b.cancel(&mut prepared).is_err());
    assert_eq!(b.usage(), before);
    assert!(!prepared.consumed);
    let effects = peer.propose_until(values[1], tx::Tick(1), tx::Tick(5000))?;
    assert!(matches!(effects.event, Some(tx::Event::Stage { .. })));
    let operation = peer.operation().ok_or("missing real operation")?;
    a.stage(&mut prepared, operation)?;
    assert_eq!(a.engine(Epoch(11))? as *const records::Engine, pointer);
    assert_eq!(a.engine(Epoch(11))?.configuration(), &values[1]);
    assert_eq!(a.current(), &values[0]);
    assert_eq!(a.epoch(), Epoch(10));
    assert!(a.cancel(&mut prepared).is_err());
    // This is the actual storage publication guard, not a physical drain proof.
    assert_eq!(peer.phase(), tx::Phase::Staging);
    Ok(())
}

#[test]
fn complete_envelope_mismatch_refuses_before_any_common_reservation() -> Result {
    let values = values()?;
    let target = C::new(
        configuration::EnvelopeDigest::new([0x3a; 32]),
        *values[1].descriptor(),
    )?;
    let peer = peer(Role::Client, &[values[0], target])?;
    let mut bank = bank(Role::Client)?;
    let before = (bank.usage(), bank.next_serial);
    let intent = peer.preview_propose_until(&target, tx::Tick(1), tx::Tick(5000))?;
    assert!(bank.prepare(intent).is_err());
    assert_eq!((bank.usage(), bank.next_serial), before);
    assert!(bank.reservation.is_none());
    assert!(peer.operation().is_none());
    Ok(())
}

#[test]
fn stale_or_wrong_lease_cannot_consume_a_reused_reservation() -> Result {
    let configs = values()?;
    let mut bank = bank(Role::Client)?;
    let mut client = peer(Role::Client, &configs)?;
    let now = tx::Tick(1);
    let until = tx::Tick(5000);
    let next = Epoch(11);
    let initial = bank.usage();
    let prepare = || client.preview_propose_until(&configs[1], now, until);
    let mut stale = bank.prepare(prepare()?)?;
    assert!(stale.matches(&prepare()?));
    bank.cancel(&mut stale)?;
    assert_eq!(bank.usage().capacity_bytes, initial.capacity_bytes);
    assert!(!stale.matches(&prepare()?));

    let mut current = bank.prepare(prepare()?)?;
    let reserved = bank.usage();
    let pointer = bank.storage.prepared_engine(&current.storage)? as *const records::Engine;
    assert!(bank.cancel(&mut stale).is_err());
    assert!(bank.prepare(prepare()?).is_err());
    let mut other = peer(Role::Client, &configs)?;
    other.propose_until(configs[1], now, tx::Tick(4999))?;
    let foreign = other.operation().ok_or("missing shorter lease")?;
    assert!(bank.stage(&mut current, foreign).is_err());
    assert_eq!(bank.usage(), reserved);
    assert!(current.matches(&prepare()?));
    assert!(!bank.contains_epoch(next));

    client.propose_until(configs[1], now, until)?;
    let op = client.operation().ok_or("missing operation")?;
    assert_eq!(op.ticket(), foreign.ticket());
    assert_ne!(op.expires(), foreign.expires());
    bank.stage(&mut current, op)?;
    assert!(bank.stage(&mut current, op).is_err());
    assert!(bank.retire(op).is_err());
    assert!(bank.abort(foreign).is_err());
    assert!(bank.commit(foreign).is_err());
    assert_eq!(bank.engine(next)? as *const records::Engine, pointer);
    bank.abort(op)?;
    assert_eq!(bank.usage().capacity_bytes, initial.capacity_bytes);
    assert_eq!(bank.current(), &configs[0]);
    assert!(!bank.contains_epoch(next));
    assert!(bank.abort(op).is_err());
    Ok(())
}

#[test]
fn promoted_bank_keeps_the_original_engine_until_matching_retirement() -> Result {
    let configs = values()?;
    let mut bank = bank(Role::Client)?;
    let (old, next) = (Epoch(10), Epoch(11));
    let original = bank.engine(old)? as *const records::Engine;
    let mut client = peer(Role::Client, &configs)?;
    let now = tx::Tick(1);
    let cap = tx::Tick(5000);
    let mut target = bank.prepare(client.preview_propose_until(&configs[2], now, cap)?)?;
    let promoted = bank.storage.prepared_engine(&target.storage)? as *const records::Engine;
    client.propose_until(configs[2], now, cap)?;
    let op = client.operation().ok_or("missing operation")?;
    let mut other = peer(Role::Client, &configs)?;
    other.propose_until(configs[1], now, cap)?;
    let wrong = other.operation().ok_or("missing other operation")?;

    // Exercise storage transitions only. The transaction test supplies the real fences.
    bank.stage(&mut target, op)?;
    let retained = bank.usage();
    bank.commit(op)?;
    assert!(bank.commit(op).is_err());
    assert!(bank.abort(op).is_err());
    assert!(bank.retire(wrong).is_err());
    assert_eq!(bank.usage(), retained);
    assert_eq!(bank.engine(old)? as *const records::Engine, original);
    assert_eq!(bank.engine(next)? as *const records::Engine, promoted);
    bank.retire(op)?;
    assert!(bank.retire(op).is_err());
    assert!(!bank.contains_epoch(old));
    assert_eq!(bank.engine(next)? as *const records::Engine, promoted);
    assert_eq!(bank.current(), &configs[2]);
    assert!(bank.usage().capacity_bytes < retained.capacity_bytes);
    Ok(())
}
