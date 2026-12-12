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
