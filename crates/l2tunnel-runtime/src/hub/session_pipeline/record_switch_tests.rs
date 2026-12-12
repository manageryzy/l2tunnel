use super::*;
use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

type Pipe = HubSessionPipeline;

fn pair() -> io::Result<(Pipe, Pipe, HubRecordProfileSpec)> {
    let profile = HubNegotiatedProfile::negotiate(
        Some(&HubClientOffer::default()),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::QuicLike,
        None,
    )
    .ok_or_else(|| io::Error::other("negotiate"))?;
    let spec = HubRecordProfileSpec::default_catalog(&profile)
        .into_iter()
        .find(|s| s.mode == HubDataPlaneMode::Aligned)
        .ok_or_else(|| io::Error::other("missing Aligned profile"))?;
    Ok((
        Pipe::new_with_role(PacketLayer::Ip, Some(profile), 0, true, 0)?,
        Pipe::new_with_role(PacketLayer::Ip, Some(profile), 0, false, 0)?,
        spec,
    ))
}

fn control(p: &mut Pipe, now: u64) -> io::Result<Vec<u8>> {
    let f = p
        .poll_outbound(now)
        .ok_or_else(|| io::Error::other("expected control"))?;
    assert!(f.strong_control);
    assert_eq!(f.bytes[0], TAG_CONTROL);
    Ok(f.bytes)
}

fn input(p: &mut Pipe, now: u64, bytes: &[u8]) -> Vec<HubPipelineEvent> {
    let mut events = Vec::new();
    p.on_wire_payload(now, bytes, true, &mut Vec::new(), &mut events);
    events
}

#[test]
fn lost_ready_releases_both_sides_without_extending_the_deadline() -> io::Result<()> {
    let (mut a, mut b, spec) = pair()?;
    a.begin_record_switch(0, 1, spec)?;
    let prepare = control(&mut a, 0)?;
    input(&mut b, 0, &prepare);
    for now in [0, RETRY_US, TIMEOUT_US - 1] {
        input(&mut b, now, &prepare);
        let _lost = control(&mut b, now)?;
    }
    a.expire_switch(TIMEOUT_US);
    b.expire_switch(TIMEOUT_US);
    assert_eq!(a.take_switch_timeout(), Some(1));
    assert_eq!(a.take_switch_timeout(), None);
    assert!(!a.switching() && !b.switching());
    assert!(!a.requires_reconnect() && !b.requires_reconnect());
    assert_eq!((a.record_epoch(), b.record_epoch()), (1, 1));
    input(&mut b, TIMEOUT_US, &prepare);
    assert!(!b.switching());
    let rejected = control(&mut b, TIMEOUT_US)?;
    assert!(matches!(
        HubControlMsg::decode(&rejected[1..]),
        Some(HubControlMsg::RecordSwitchReady {
            accepted: false,
            ..
        })
    ));
    a.begin_record_switch(TIMEOUT_US + 1, 2, spec)?;
    for i in 1..=2 {
        let now = TIMEOUT_US + i;
        input(&mut b, now, &control(&mut a, now)?);
        input(&mut a, now, &control(&mut b, now)?);
    }
    assert_eq!((a.record_epoch(), b.record_epoch()), (2, 2));
    Ok(())
}

#[test]
fn lost_commit_or_ack_terminates_without_releasing_held_data() -> io::Result<()> {
    for lose_ack in [false, true] {
        let (mut a, mut b, spec) = pair()?;
        a.begin_record_switch(0, 11, spec)?;
        input(&mut b, 0, &control(&mut a, 0)?);
        input(&mut a, 0, &control(&mut b, 0)?);
        assert!(a.enqueue_inner_packet(1, b"held"));
        let commit = control(&mut a, 2)?;
        assert_eq!(a.record_epoch(), 1);
        let late = if lose_ack {
            input(&mut b, 2, &commit);
            Some(control(&mut b, 2)?)
        } else {
            None
        };
        assert!(a.poll_outbound(3).is_none());
        assert_eq!(control(&mut a, RETRY_US + 2)?, commit);
        if let Some(ack) = late {
            input(&mut a, TIMEOUT_US, &ack);
        } else {
            assert!(a.poll_outbound(TIMEOUT_US).is_none());
        }
        assert!(a.requires_reconnect());
        assert_eq!(a.take_switch_timeout(), Some(11));
        assert_eq!(a.metrics().tx_drops, 1);
        assert!(!a.enqueue_inner_packet(TIMEOUT_US + 1, b"later"));
        assert!(a.begin_record_switch(TIMEOUT_US + 2, 12, spec).is_err());
        assert_eq!(b.record_epoch(), if lose_ack { 2 } else { 1 });
    }
    Ok(())
}

#[test]
fn one_lost_message_per_stage_retries_without_duplicate_install() -> io::Result<()> {
    let (mut a, mut b, spec) = pair()?;
    a.begin_record_switch(0, 8, spec)?;
    let first = control(&mut a, 0)?;
    let retry = control(&mut a, RETRY_US)?;
    assert_eq!(first, retry);
    b.on_wire_payload(RETRY_US, &retry, false, &mut Vec::new(), &mut Vec::new());
    assert!(!b.switching());
    input(&mut b, RETRY_US, &retry);
    let ready = control(&mut b, RETRY_US)?;
    assert_eq!(ready, control(&mut b, 2 * RETRY_US)?);
    input(&mut a, 2 * RETRY_US, &ready);
    let commit = control(&mut a, 2 * RETRY_US)?;
    assert_eq!(commit, control(&mut a, 3 * RETRY_US)?);
    assert_eq!(input(&mut b, 3 * RETRY_US, &commit).len(), 1);
    let ack = control(&mut b, 3 * RETRY_US)?;
    let retry_commit = control(&mut a, 4 * RETRY_US)?;
    assert!(input(&mut b, 4 * RETRY_US, &retry_commit).is_empty());
    assert_eq!(ack, control(&mut b, 4 * RETRY_US)?);
    assert_eq!(input(&mut a, 4 * RETRY_US, &ack).len(), 1);
    assert!(input(&mut a, 4 * RETRY_US, &ack).is_empty());
    assert_eq!((a.record_epoch(), b.record_epoch()), (2, 2));
    Ok(())
}

#[test]
fn outstanding_swift_data_blocks_prepare_until_confirmed() -> io::Result<()> {
    let (mut a, mut b, spec) = pair()?;
    assert!(a.enqueue_inner_packet(0, b"old"));
    a.begin_record_switch(1, 1, spec)?;
    assert!(a.enqueue_inner_packet(2, b"new"));
    let mut delivered = Vec::new();
    let mut saw_old = false;
    for step in 1..=200 {
        let now = step * 1_000;
        while let Some(f) = a.poll_outbound(now) {
            if f.bytes[0] == TAG_CONTROL {
                assert!(saw_old);
            }
            b.on_wire_payload(
                now,
                &f.bytes,
                f.strong_control,
                &mut delivered,
                &mut Vec::new(),
            );
            if !delivered.is_empty() {
                saw_old = true;
            }
        }
        while let Some(f) = b.poll_outbound(now) {
            a.on_wire_payload(
                now,
                &f.bytes,
                f.strong_control,
                &mut Vec::new(),
                &mut Vec::new(),
            );
        }
    }
    assert_eq!(delivered, vec![b"old".to_vec(), b"new".to_vec()]);
    assert_eq!((a.record_epoch(), b.record_epoch()), (2, 2));
    Ok(())
}

#[test]
fn switch_policy_applies_to_catalog_initiator_and_authenticated_prepare() -> io::Result<()> {
    use HubDataPlaneMode::{Direct, SwiftFec};
    let swift = HubRecordProfileSpec {
        mode: SwiftFec,
        fec_numerator: 1,
        fec_denominator: 4,
        ..pair()?.2
    };
    let direct = HubRecordProfileSpec {
        mode: Direct,
        fec_numerator: 0,
        ..swift
    };
    let policy = HubServerTransportPolicy::default();
    for (carrier, policy, spec) in [
        (
            ActiveCarrier::QuicLike,
            HubServerTransportPolicy {
                allow_swift: false,
                ..policy
            },
            swift,
        ),
        (ActiveCarrier::HttpsH2, policy, swift),
        (ActiveCarrier::TcpTls, policy, swift),
        (
            ActiveCarrier::Quic,
            HubServerTransportPolicy {
                allow_quic_datagram: false,
                ..policy
            },
            swift,
        ),
        (
            ActiveCarrier::QuicLike,
            HubServerTransportPolicy {
                allow_lz4: false,
                ..policy
            },
            HubRecordProfileSpec {
                compression: HubCompression::Lz4,
                ..direct
            },
        ),
        (
            ActiveCarrier::QuicLike,
            HubServerTransportPolicy {
                allow_record_catalog: false,
                ..policy
            },
            direct,
        ),
        (
            ActiveCarrier::QuicLike,
            HubServerTransportPolicy {
                allowed_capabilities: policy.allowed_capabilities & !capabilities::INBAND_CONTROL,
                ..policy
            },
            direct,
        ),
    ] {
        let offer = HubClientOffer {
            preferred_mode: Direct,
            ..HubClientOffer::default()
        };
        let profile = HubNegotiatedProfile::negotiate(Some(&offer), &policy, 0, carrier, None)
            .ok_or_else(|| io::Error::other("direct session"))?;
        let mut a = Pipe::new_with_role(PacketLayer::Ip, Some(profile), 0, true, 0)?;
        let mut b = Pipe::new_with_role(PacketLayer::Ip, Some(profile), 0, false, 0)?;
        assert_eq!(
            a.begin_record_switch(0, 1, spec).err().map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        if spec.compression == HubCompression::None {
            assert!(
                !HubRecordProfileSpec::default_catalog(&profile)
                    .iter()
                    .any(|s| s.mode == spec.mode)
            );
        }
        // Supply an exact digest even for a forbidden target.
        let mut prepare = vec![TAG_CONTROL];
        prepare.extend(
            HubControlMsg::RecordSwitchPrepare {
                req_id: 1,
                next_epoch: 2,
                mode: spec.mode,
                tx_mux_channels: spec.tx_mux_channels,
                rx_mux_channels: spec.rx_mux_channels,
                mux_mapping: spec.mux_mapping,
                fec_num: spec.fec_numerator,
                fec_den: spec.fec_denominator,
                compression: spec.compression,
                config_digest: spec.config_digest(
                    PacketLayer::Ip,
                    profile.device_mtu,
                    profile.path_mtu,
                    profile.max_datagram_payload,
                ),
            }
            .encode(),
        );
        input(&mut b, 1, &prepare);
        assert!(!b.switching());
        assert_eq!(b.record_epoch(), 1);
        assert!(matches!(
            HubControlMsg::decode(&control(&mut b, 1)?[1..]),
            Some(HubControlMsg::RecordSwitchReady {
                accepted: false,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn switch_target_is_never_silently_rewritten() -> io::Result<()> {
    let (_, _, aligned) = pair()?;
    for target in [
        HubRecordProfileSpec {
            compression: HubCompression::Lz4,
            ..aligned
        },
        HubRecordProfileSpec {
            mode: HubDataPlaneMode::Direct,
            ..aligned
        },
        HubRecordProfileSpec {
            mode: HubDataPlaneMode::SwiftArq,
            ..aligned
        },
    ] {
        assert!(target.validate().is_err());
    }
    Ok(())
}
