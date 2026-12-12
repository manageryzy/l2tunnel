use super::*;
use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

fn pair(mode: HubDataPlaneMode) -> io::Result<(HubSessionPipeline, HubSessionPipeline)> {
    let offer = HubClientOffer {
        preferred_mode: mode,
        tx_mux_channels: 1,
        rx_mux_channels: 1,
        ..HubClientOffer::default()
    };
    let profile = HubNegotiatedProfile::negotiate(
        Some(&offer),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::QuicLike,
        None,
    )
    .ok_or_else(|| io::Error::other("negotiation failed"))?;
    assert_eq!(profile.mode, mode);
    Ok((
        HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, true, 0)?,
        HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, false, 0)?,
    ))
}

fn exhaust_record_retries(mode: HubDataPlaneMode) -> io::Result<()> {
    let (mut sender, _silent_peer) = pair(mode)?;
    let packet = [1; 1000];
    assert!(sender.enqueue_inner_packet(0, &packet));
    let mut sent = 0;
    for step in 0..=60 {
        let now = step * 250_000;
        for _ in 0..32 {
            let Some(frame) = sender.poll_outbound(now) else {
                break;
            };
            if frame.bytes.first() == Some(&TAG_RECORD_EPOCH_DATA) {
                sent += 1;
            }
        }
        if sender.requires_reconnect() {
            break;
        }
    }
    assert!(sent > 1, "must exercise retransmission");
    let cause = sender
        .record_owner
        .as_ref()
        .and_then(HubRecordOwner::failure);
    assert!(
        matches!(
            cause,
            Some(l2tunnel_aligned::Error::Recovery(
                l2tunnel_reliable::Error::Arq(
                    l2tunnel_recovery::RecoveryError::RetryExhausted { .. }
                )
            ))
        ),
        "{mode:?} unexpected terminal cause {cause:?}"
    );
    assert!(
        sender.requires_reconnect(),
        "{mode:?} stalled after {sent} sends"
    );
    assert!(!sender.enqueue_inner_packet(16_000_000, &packet));
    assert!(sender.poll_outbound(16_000_000).is_none());
    Ok(())
}

#[test]
fn aligned_retry_exhaustion_requires_reconnect() -> io::Result<()> {
    exhaust_record_retries(HubDataPlaneMode::Aligned)
}

#[test]
fn packed_retry_exhaustion_requires_reconnect() -> io::Result<()> {
    exhaust_record_retries(HubDataPlaneMode::Packed)
}

#[test]
fn record_pressure_retains_exact_packet_order_and_allows_control() -> io::Result<()> {
    for mode in [HubDataPlaneMode::Aligned, HubDataPlaneMode::Packed] {
        let (mut a, mut b) = pair(mode)?;
        let packets: Vec<_> = (0..=255u8)
            .map(|id| {
                let mut packet = vec![1; 1000];
                packet[999] = id;
                packet
            })
            .collect();
        for packet in &packets {
            assert!(a.enqueue_inner_packet(20_000, packet));
        }
        let metrics = a.metrics();
        assert_eq!(metrics.mux_admitted_packets, 256);
        assert_eq!(metrics.tx_drops, 0);
        assert!(metrics.tx_packets < 256);
        assert_eq!(
            a.queued_mux_bytes() as u64,
            (256 - metrics.tx_packets) * 1000
        );
        a.queue_control(&HubControlMsg::MetersRequest { req_id: 77 });
        let probe = a
            .poll_outbound(20_000)
            .ok_or_else(|| io::Error::other("missing control"))?;
        assert!(probe.strong_control);
        assert_eq!(probe.bytes[0], TAG_CONTROL);
        let mut delivered = Vec::new();
        for step in 1..=2000 {
            let now = 20_000 + step * 1_000;
            for _ in 0..64 {
                let Some(frame) = a.poll_outbound(now) else {
                    break;
                };
                b.on_wire_payload(now, &frame.bytes, true, &mut delivered, &mut vec![]);
            }
            for _ in 0..64 {
                let Some(frame) = b.poll_outbound(now) else {
                    break;
                };
                a.on_wire_payload(now, &frame.bytes, true, &mut vec![], &mut vec![]);
            }
            if delivered.len() >= packets.len() {
                break;
            }
        }
        assert_eq!(delivered.len(), 256, "{mode:?} delivered");
        assert!(delivered == packets, "{mode:?} duplicate or out of order");
        assert_eq!(a.queued_mux_bytes(), 0);
        assert_eq!(a.metrics().tx_packets, 256);
        assert_eq!(a.metrics().tx_drops, 0);
    }
    Ok(())
}

#[test]
fn direct_admission_is_bounded_and_never_queues_partial_fragments() -> io::Result<()> {
    let (mut a, _) = pair(HubDataPlaneMode::Direct)?;
    for _ in 0..1023 {
        assert!(a.enqueue_inner_packet(1, &[3; 64]));
    }
    assert!(a.enqueue_inner_packet(1, &[1; 3000]));
    assert_eq!(a.direct_out_len(), 1023);
    assert_eq!(a.queued_mux_bytes(), 3000);
    for _ in 0..1023 {
        assert!(a.enqueue_inner_packet(1, &[3; 64]));
    }
    assert!(!a.enqueue_inner_packet(1, &[3; 64]));
    assert_eq!(a.metrics().tx_drops, 1);
    assert_eq!(a.metrics().mux_admitted_packets, 2047);
    assert_eq!(a.queued_mux_bytes(), 3000 + 1023 * 64);
    for step in 1..=512 {
        let _ = a.poll_outbound(step * 1000);
        assert!(a.direct_out_len() <= 1024);
    }
    assert!(a.metrics().tx_packets > 1023);
    Ok(())
}

#[test]
fn synthetic_load_shares_mux_budget_and_never_starves_management() -> io::Result<()> {
    let (mut a, _) = pair(HubDataPlaneMode::Direct)?;
    a.pacer.set_rate(8000, 0);
    // Model earlier traffic consuming all but one byte of the initial
    // burst. The next frame can borrow once, irrespective of burst tuning.
    a.pacer.charge(0, a.pacer.burst_bytes as usize - 1);
    let msg = HubControlMsg::TunnelTest {
        test_id: 12,
        kind: 3,
        seq: 1,
        value: 0,
        payload: vec![7; 1000],
    };
    for _ in 0..32 {
        assert!(a.try_queue_control(&msg));
    }
    assert!(!a.try_queue_control(&msg));
    assert!(!a.has_control_outbound());
    assert_eq!(a.metrics().mux_admitted_packets, 32);
    let mut n = 0;
    while let Some(frame) = a.poll_outbound(1) {
        assert!(frame.strong_control);
        assert_eq!(HubControlMsg::decode(&frame.bytes[1..]), Some(msg.clone()));
        n += 1;
        assert!(n <= 32);
    }
    assert_eq!(n, 1);
    assert!(a.try_queue_control(&HubControlMsg::MetersRequest { req_id: 17 }));
    let frame = a
        .poll_outbound(1)
        .ok_or_else(|| io::Error::other("no management service"))?;
    assert_eq!(
        HubControlMsg::decode(&frame.bytes[1..]),
        Some(HubControlMsg::MetersRequest { req_id: 17 })
    );
    assert!(a.poll_outbound(1).is_none());
    assert!(a.poll_outbound(2_000_000).is_some());
    Ok(())
}

#[test]
fn user_payload_cannot_claim_probe_authentication_by_copying_bytes() -> io::Result<()> {
    let (mut a, _) = pair(HubDataPlaneMode::Direct)?;
    let mut fake = vec![1, TAG_CONTROL];
    fake.extend(HubControlMsg::MetersRequest { req_id: 33 }.encode());
    assert!(a.enqueue_inner_packet(0, &fake));
    let frame = a
        .poll_outbound(1)
        .ok_or_else(|| io::Error::other("missing direct data"))?;
    assert!(!frame.strong_control);
    assert_eq!(&frame.bytes[1..], fake);
    Ok(())
}
