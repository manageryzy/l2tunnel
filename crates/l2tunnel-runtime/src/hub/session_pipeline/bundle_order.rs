//! Derive transport ordering only after Hub admission. No wire tag, Ethernet
//! type or inner IP header can grant management service.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TransportOrder {
    Unbundled,
    Fenced,
    Independent,
}

impl HubSessionPipeline {
    pub(in crate::hub) fn enable_bundle_ordering(&mut self, crypto: &HubDataCrypto) {
        // Inner suites own replay windows across frames. Do not let an
        // independent physical arrival outrun an unconfirmed security number.
        self.bundle = if matches!(crypto, HubDataCrypto::OuterTransportOnly) {
            TransportOrder::Independent
        } else {
            TransportOrder::Fenced
        };
        let enabled = |name| std::env::var_os(name).as_deref() == Some(std::ffi::OsStr::new("1"));
        self.stream_direct_limit =
            if self.bundle == TransportOrder::Independent && enabled("LAB_STREAM_DIRECT") {
                if enabled("LAB_STREAM_DIRECT_JUMBO") {
                    usize::from(l2tunnel_hub::MAX_HUB_DEVICE_MTU)
                } else {
                    1500
                }
            } else {
                0
            };
        if self.stream_direct_limit > 0 && self.independent_direct() && enabled("LAB_BOND_METRICS")
        {
            eprintln!("BOND_STREAM_DIRECT {}", self.stream_direct_limit);
        }
    }

    fn independent_direct(&self) -> bool {
        self.bundle == TransportOrder::Independent
            && self.negotiated.is_some_and(|p| {
                p.mode == HubDataPlaneMode::Direct
                    && p.protection == HubProtectionSuite::OuterTransportOnly
            })
    }

    pub(super) fn control_order(&self, msg: &HubControlMsg) -> DeliveryOrder {
        if self.independent_direct()
            && matches!(
                msg,
                HubControlMsg::KeepalivePing { .. }
                    | HubControlMsg::KeepalivePong { .. }
                    | HubControlMsg::MetersRequest { .. }
                    | HubControlMsg::MetersResponse { .. }
                    | HubControlMsg::CreditUpdate { .. }
            )
        {
            DeliveryOrder::Control
        } else {
            // Profile changes, transaction replies and unknown kinds must not
            // cross earlier data or let later data cross their epoch barrier.
            DeliveryOrder::Fence
        }
    }

    pub(super) fn probe_order(&self, channel: u16) -> DeliveryOrder {
        if self.independent_direct() {
            DeliveryOrder::Data(channel)
        } else {
            DeliveryOrder::Fence
        }
    }

    pub(super) fn direct_order(&self, channel: u8, packet: &[u8]) -> DeliveryOrder {
        if !self.independent_direct() {
            return DeliveryOrder::Fence;
        }
        // A multi-channel profile already chose its FIFO at MUX admission.
        // TAP and opaque packets retain their original FIFO as well.
        if self.local_tx_channels() > 1 || self.layer != PacketLayer::Ip {
            return DeliveryOrder::Data(u16::from(channel));
        }
        // Direct IP has independent packet delivery. Preserve same-flow FIFO
        // including the fragments of an original jumbo packet. At most one
        // partial reassembly can be outstanding for each ordered bucket.
        let limits = ParseLimits {
            max_packet_bytes: MAX_HUB_INNER_PACKET,
            ..ParseLimits::default()
        };
        let bucket = classify_packet(FlowPacketLayer::Ip, packet, limits)
            .map_or(0, |c| c.key.crc32() as usize % MAX_REASSEMBLY_ENTRIES);
        DeliveryOrder::Data(bucket as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

    fn profile() -> io::Result<HubNegotiatedProfile> {
        direct_profile(
            ActiveCarrier::TcpTls,
            HubProtectionSuite::OuterTransportOnly,
        )
    }

    fn direct_profile(
        carrier: ActiveCarrier,
        protection: HubProtectionSuite,
    ) -> io::Result<HubNegotiatedProfile> {
        let mut offer = HubClientOffer::for_carrier(carrier);
        offer.capabilities &= !capabilities::TCP_RAW_CAPSULE;
        offer.preferred_mode = HubDataPlaneMode::Direct;
        offer.preferred_protection = protection;
        offer.device_mtu = 8192;
        offer.path_mtu = 1400;
        offer.tx_mux_channels = 1;
        offer.rx_mux_channels = 1;
        let p = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            carrier,
            None,
        )
        .ok_or_else(|| io::Error::other("Direct negotiation"))?;
        assert_eq!(p.mode, HubDataPlaneMode::Direct);
        assert_eq!(p.protection, protection);
        assert_ne!(p.capabilities & capabilities::INNER_FRAGMENTATION, 0);
        Ok(p)
    }

    fn endpoint(p: HubNegotiatedProfile, client: bool) -> io::Result<HubSessionPipeline> {
        let mut pipeline =
            HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(p), 0, client, 0)?;
        pipeline.enable_bundle_ordering(&HubDataCrypto::OuterTransportOnly);
        Ok(pipeline)
    }

    fn tcp(port: u16, seq: u32, len: u16) -> Vec<u8> {
        let mut packet = vec![0; usize::from(len)];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        packet[20..22].copy_from_slice(&port.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x18;
        packet
    }

    fn next(pipe: &mut HubSessionPipeline) -> io::Result<(OutboundWireFrame, DeliveryOrder)> {
        pipe.poll_ordered(1000)
            .ok_or_else(|| io::Error::other("expected Hub frame"))
    }

    #[test]
    fn stream_direct_whole_frames_keep_the_negotiated_profile_and_epoch() -> io::Result<()> {
        let mut p = profile()?;
        p.capabilities |= capabilities::INNER_FRAGMENTATION;
        p.device_mtu = 9000;
        assert_eq!(p.max_datagram_payload, 1384);
        for (len, bound, epoch) in [(1500, 1500, 1), (8192, 9000, 2), (9000, 9000, 1)] {
            let mut baseline = endpoint(p, true)?;
            let mut sender = endpoint(p, true)?;
            let mut peer = endpoint(p, false)?;
            baseline.stream_direct_limit = 0;
            sender.stream_direct_limit = bound;
            peer.stream_direct_limit = 0;
            for pipe in [&mut baseline, &mut sender, &mut peer] {
                pipe.record_epoch = epoch;
            }
            let packet = tcp(49000, 7, len);
            assert!(baseline.enqueue_inner_packet(0, &packet));
            assert!(sender.enqueue_inner_packet(0, &packet));
            assert_eq!(sender.direct_out_len(), baseline.direct_out_len());
            assert!(sender.direct_out_len() > 1);
            let (frame, order) = next(&mut sender)?;
            assert_eq!(order, baseline.direct_order(0, &packet));
            assert_eq!(frame.bytes[0] & !EPOCH_FLAG, TAG_DIRECT_RAW);
            assert_eq!(frame.bytes.len(), 1 + epoch_overhead(epoch) + packet.len());
            assert_eq!(sender.direct_out_len(), 0);
            assert_eq!(sender.metrics().mux_admitted_packets, 1);
            assert_eq!(sender.metrics().wire_tx_packets, 1);
            assert_eq!(sender.negotiated, peer.negotiated);
            let mut delivered = Vec::new();
            peer.on_wire_payload(1001, &frame.bytes, true, &mut delivered, &mut Vec::new());
            assert_eq!(delivered, [packet]);
        }
        Ok(())
    }

    #[test]
    fn stream_direct_falls_back_for_ineligible_packets_and_limited_pacing() -> io::Result<()> {
        let mut p = profile()?;
        p.capabilities |= capabilities::INNER_FRAGMENTATION;
        for (len, bound, mtu, limited, protected) in [
            (1500, 0, 1500, false, false),
            (1501, 1500, 8192, false, false),
            (8192, 9000, 8192, true, false),
            (1500, 1500, 1500, false, true),
        ] {
            p.device_mtu = mtu;
            if protected {
                p.protection = HubProtectionSuite::ChaCha20Poly1305;
            }
            let mut sender = endpoint(p, true)?;
            sender.stream_direct_limit = bound;
            if limited {
                sender.pacer.set_rate(1_000_000, 0);
            }
            assert!(sender.enqueue_inner_packet(0, &tcp(49000, 7, len)));
            assert_eq!(next(&mut sender)?.0.bytes[0], TAG_DIRECT_FRAG);
            assert_eq!(sender.direct_extra_slots, 0);
        }
        Ok(())
    }

    #[test]
    fn stream_direct_budget_matches_fragmented_queue_under_pressure() -> io::Result<()> {
        let mut p = profile()?;
        p.capabilities |= capabilities::INNER_FRAGMENTATION;
        let mut sender = endpoint(p, true)?;
        sender.stream_direct_limit = 1500;
        let packet = tcp(49000, 7, 1500);
        for _ in 0..512 {
            assert!(sender.enqueue_inner_packet(0, &packet));
        }
        assert_eq!(sender.direct_out_len(), 1024);
        assert_eq!(sender.direct_out.len(), 512);
        assert!(sender.enqueue_inner_packet(0, &packet));
        assert_eq!(sender.queued_mux_bytes(), packet.len());
        assert_eq!(sender.direct_out_len(), 1024);
        assert_eq!(next(&mut sender)?.0.bytes[0], TAG_DIRECT_RAW);
        assert_eq!(sender.direct_out_len(), 1022);
        Ok(())
    }

    #[test]
    fn stream_direct_only_applies_when_the_bundle_and_local_setting_are_active() -> io::Result<()> {
        let mut p = profile()?;
        p.capabilities |= capabilities::INNER_FRAGMENTATION;
        let enabled = |key| std::env::var_os(key).as_deref() == Some(std::ffi::OsStr::new("1"));
        let direct = enabled("LAB_STREAM_DIRECT");
        for len in [1500, 8192] {
            let packet = tcp(49000, 1, len);
            let mut stream =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(p), 0, true, 0)?;
            assert!(stream.enqueue_inner_packet(0, &packet));
            assert_eq!(next(&mut stream)?.0.bytes[0], TAG_DIRECT_FRAG);
            let mut bundled = endpoint(p, true)?;
            assert!(bundled.enqueue_inner_packet(0, &packet));
            let expected = if direct && (len == 1500 || enabled("LAB_STREAM_DIRECT_JUMBO")) {
                TAG_DIRECT_RAW
            } else {
                TAG_DIRECT_FRAG
            };
            assert_eq!(next(&mut bundled)?.0.bytes[0], expected);
        }
        Ok(())
    }

    fn udp(len: u16) -> Vec<u8> {
        let mut packet = tcp(49000, 0, len);
        packet[9] = 17;
        packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
        for (i, byte) in packet[28..].iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        packet
    }

    fn fragments(
        sender: &mut HubSessionPipeline,
        packet: &[u8],
    ) -> io::Result<Vec<OutboundWireFrame>> {
        // A peer may send ordinary fragments even if this process opted into
        // whole stream frames. Exercise the negotiated fragment path.
        sender.stream_direct_limit = 0;
        let expected = sender.direct_order(0, packet);
        assert!(sender.enqueue_inner_packet(1000, packet));
        let mut frames = Vec::new();
        while sender.direct_out_len() > 0 {
            let (frame, order) = next(sender)?;
            assert_eq!(order, expected);
            assert_eq!(frame.bytes[0], TAG_DIRECT_FRAG);
            frames.push(frame);
        }
        assert!(frames.len() > 1);
        Ok(frames)
    }

    #[test]
    fn bundle_partial_udp_survives_fifteen_seconds_without_blocking_another_flow() -> io::Result<()>
    {
        let p = profile()?;
        let mut sender = endpoint(p, true)?;
        let mut receiver = endpoint(p, false)?;
        let packet = udp(8192);
        let parts = fragments(&mut sender, &packet)?;
        let bucket = sender.direct_order(0, &packet);
        let other = (49001..49100)
            .map(|port| tcp(port, 100, 96))
            .find(|flow| sender.direct_order(0, flow) != bucket)
            .ok_or_else(|| io::Error::other("no independent flow"))?;
        assert!(sender.enqueue_inner_packet(1000, &other));
        let (early, order) = next(&mut sender)?;
        assert_ne!(order, bucket);

        let mut delivered = Vec::new();
        let mut events = Vec::new();
        receiver.on_wire_payload(1001, &parts[0].bytes, true, &mut delivered, &mut events);
        assert!(!receiver.record_drained());
        receiver.maintenance_tick(5_001_001);
        receiver.on_wire_payload(6_001_001, &early.bytes, true, &mut delivered, &mut events);
        assert_eq!(delivered.as_slice(), std::slice::from_ref(&other));
        receiver.maintenance_tick(15_001_001);
        assert!(
            !receiver.record_drained(),
            "partial UDP still holds the epoch barrier"
        );
        for part in &parts[1..] {
            receiver.on_wire_payload(15_001_001, &part.bytes, true, &mut delivered, &mut events);
        }
        assert_eq!(delivered, [other, packet]);
        assert_eq!(receiver.metrics().rx_drops, 0);
        assert!(receiver.record_drained());
        Ok(())
    }

    #[test]
    fn paced_bundle_fragment_waits_for_tokens_before_the_switch_fence() -> io::Result<()> {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
        offer.capabilities &= !capabilities::TCP_RAW_CAPSULE;
        offer.preferred_mode = HubDataPlaneMode::Direct;
        offer.device_mtu = 8192;
        offer.path_mtu = 1400;
        offer.rate_budget_bps = 256;
        offer.keepalive_secs = 60;
        let p = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::TcpTls,
            None,
        )
        .ok_or_else(|| io::Error::other("paced Direct negotiation"))?;
        assert_eq!(p.mode, HubDataPlaneMode::Direct);
        assert_eq!(p.protection, HubProtectionSuite::OuterTransportOnly);
        assert_eq!((p.rate_budget_bps, p.receive_rate_budget_bps), (256, 256));
        assert_ne!(p.capabilities & capabilities::INNER_FRAGMENTATION, 0);

        for client in [true, false] {
            let mut sender = endpoint(p, client)?;
            let mut receiver = endpoint(p, !client)?;
            let mut expected = [udp(1278), udp(1278), udp(8192)];
            expected[1][28] ^= 1;
            let bucket = sender.direct_order(0, &expected[0]);
            assert!(matches!(bucket, DeliveryOrder::Data(_)));
            for packet in &expected {
                assert!(sender.enqueue_inner_packet(0, packet));
            }

            // Two 1295-byte charges and five 1400-byte charges exhaust the
            // 8192-byte burst. The final fragment is still in the pacer,
            // so its physical bundle retention clock has not even started.
            let mut delivered = Vec::new();
            let mut events = Vec::new();
            for i in 0..7 {
                let (frame, order) = sender
                    .poll_ordered(0)
                    .ok_or_else(|| io::Error::other("missing initial paced frame"))?;
                assert_eq!(order, bucket);
                let tag = if i < 2 {
                    TAG_DIRECT_RAW
                } else {
                    TAG_DIRECT_FRAG
                };
                assert_eq!(frame.bytes[0], tag);
                receiver.on_wire_payload(0, &frame.bytes, true, &mut delivered, &mut events);
            }
            assert_eq!(delivered.as_slice(), &expected[..2]);
            assert_eq!(sender.direct_out_len(), 1);
            assert_eq!(sender.pacer.next_ready_micros(), Some(43_718_750));
            assert!(sender.poll_ordered(43_000_000).is_none());

            let spec = HubRecordProfileSpec::default_catalog(&p)
                .into_iter()
                .find(|spec| spec.mode == HubDataPlaneMode::Aligned)
                .ok_or_else(|| io::Error::other("missing Aligned profile"))?;
            receiver.begin_record_switch(43_000_000, 57, spec)?;
            assert!(receiver.poll_ordered(43_000_000).is_none());
            assert!(!receiver.record_drained());
            let (last, order) = sender
                .poll_ordered(44_000_000)
                .ok_or_else(|| io::Error::other("missing final paced fragment"))?;
            assert_eq!(order, bucket);
            assert_eq!(last.bytes[0], TAG_DIRECT_FRAG);
            receiver.on_wire_payload(44_000_000, &last.bytes, true, &mut delivered, &mut events);
            assert_eq!(delivered, expected);
            assert_eq!(receiver.metrics().rx_drops, 0);
            assert!(receiver.record_drained());
            let (prepare, order) = receiver
                .poll_ordered(44_000_000)
                .ok_or_else(|| io::Error::other("missing prepare after fragment drain"))?;
            assert!(prepare.strong_control);
            assert_eq!(order, DeliveryOrder::Fence);
        }
        Ok(())
    }

    #[test]
    fn protected_bundle_retains_partial_udp_behind_its_fence() -> io::Result<()> {
        use l2tunnel_security::{Role, SessionBinding, SessionId};
        use zeroize::Zeroizing;

        let p = direct_profile(ActiveCarrier::TcpTls, HubProtectionSuite::ChaCha20Poly1305)?;
        let make = |client| -> io::Result<HubSessionPipeline> {
            let mut root = SessionRoot::from_split_keys(
                Zeroizing::new([0x5a; 32]),
                Zeroizing::new([0xa5; 32]),
                SessionBinding {
                    session: SessionId([0x44; 16]),
                    transcript: [0x33; 32],
                },
                if client {
                    Role::Initiator
                } else {
                    Role::Responder
                },
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            let mut pipe =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(p), 0, client, 0)?;
            pipe.enable_bundle_ordering(&HubDataCrypto::from_root(&mut root, p.protection)?);
            Ok(pipe)
        };
        let mut sender = make(true)?;
        let mut receiver = make(false)?;
        let packet = udp(1500);
        assert_eq!(sender.direct_order(0, &packet), DeliveryOrder::Fence);
        let parts = fragments(&mut sender, &packet)?;
        // The pipeline receives authenticated plaintext from the runner.
        let mut delivered = Vec::new();
        let mut events = Vec::new();
        receiver.on_wire_payload(1001, &parts[0].bytes, true, &mut delivered, &mut events);
        receiver.maintenance_tick(15_001_001);
        for part in &parts[1..] {
            receiver.on_wire_payload(15_001_001, &part.bytes, true, &mut delivered, &mut events);
        }
        assert_eq!(delivered, [packet]);
        assert_eq!(receiver.metrics().rx_drops, 0);
        assert!(receiver.record_drained());
        Ok(())
    }

    #[test]
    fn unbundled_direct_still_expires_partial_udp_at_five_seconds() -> io::Result<()> {
        for p in [
            direct_profile(
                ActiveCarrier::QuicLike,
                HubProtectionSuite::ChaCha20Poly1305,
            )?,
            profile()?,
        ] {
            let mut sender =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(p), 0, true, 0)?;
            let mut receiver =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(p), 0, false, 0)?;
            let parts = fragments(&mut sender, &udp(1500))?;
            let mut delivered = Vec::new();
            let mut events = Vec::new();
            receiver.on_wire_payload(1001, &parts[0].bytes, true, &mut delivered, &mut events);
            receiver.maintenance_tick(5_001_000);
            assert!(!receiver.record_drained());
            receiver.maintenance_tick(5_001_001);
            assert!(receiver.record_drained());
            assert_eq!(receiver.metrics().rx_drops, 1);
            for part in &parts[1..] {
                receiver.on_wire_payload(5_001_002, &part.bytes, true, &mut delivered, &mut events);
            }
            assert!(delivered.is_empty());
        }
        Ok(())
    }

    #[test]
    fn retained_expiry_counts_new_parts_but_not_duplicates() -> io::Result<()> {
        let p = profile()?;
        let mut sender = endpoint(p, true)?;
        let mut receiver = endpoint(p, false)?;
        let parts = fragments(&mut sender, &udp(8192))?;
        assert!(parts.len() > 2);
        let mut delivered = Vec::new();
        let mut events = Vec::new();
        let ttl = crate::bundle::RETAIN_MICROS + REASSEMBLY_TIMEOUT_MICROS;
        for (when, i) in [(0, 0), (ttl - 1, 1), (ttl, 1)] {
            receiver.on_wire_payload(when, &parts[i].bytes, true, &mut delivered, &mut events);
        }
        receiver.maintenance_tick(2 * ttl - 2);
        assert!(!receiver.record_drained());
        receiver.maintenance_tick(2 * ttl - 1);
        assert!(receiver.record_drained());
        assert!(delivered.is_empty());
        assert_eq!(receiver.metrics().rx_drops, 1);
        Ok(())
    }

    #[test]
    fn oversized_fragments_neither_evict_nor_refresh_partial_packets() -> io::Result<()> {
        let mut receiver = endpoint(profile()?, false)?;
        let mut delivered = Vec::new();
        let mut body = vec![0; FRAG_HEADER_BYTES + 1];
        body[5] = 2;
        for id in 0..64 {
            body[3] = id;
            receiver.handle_fragment(1001 + u64::from(id), &body, &mut delivered);
        }
        body[3] = 64;
        body.resize(FRAG_HEADER_BYTES + MAX_HUB_INNER_PACKET + 33, 0);
        receiver.handle_fragment(2000, &body, &mut delivered);
        assert!(!receiver.reassembly.contains_key(&64));
        body[3] = 0;
        body[4] = 1;
        body.pop();
        receiver.handle_fragment(3000, &body, &mut delivered);
        let first = receiver
            .reassembly
            .get(&0)
            .ok_or_else(|| io::Error::other("evicted"))?;
        assert_eq!(
            (first.received, first.bytes, first.advanced_micros),
            (1, 1, 1001)
        );
        assert_eq!(receiver.metrics().rx_drops, 2);
        body.truncate(FRAG_HEADER_BYTES + 1);
        receiver.handle_fragment(4000, &body, &mut delivered);
        assert_eq!(delivered, [vec![0, 0]]);
        Ok(())
    }

    #[test]
    fn retained_direct_partial_packets_still_have_a_fixed_capacity() -> io::Result<()> {
        let p = profile()?;
        let mut sender = endpoint(p, true)?;
        let mut receiver = endpoint(p, false)?;
        let mut delivered = Vec::new();
        let mut events = Vec::new();
        let packet = udp(1500);
        // Feed only the prefixes of distinct messages to pressure the parser
        // independently of the scheduler's per-bucket FIFO.
        for id in 0..65 {
            let parts = fragments(&mut sender, &packet)?;
            receiver.on_wire_payload(
                1001 + id,
                &parts[0].bytes,
                true,
                &mut delivered,
                &mut events,
            );
            assert!(receiver.reassembly.len() <= 64);
        }
        assert_eq!(receiver.reassembly.len(), 64);
        assert_eq!(receiver.metrics().rx_drops, 1);
        assert!(delivered.is_empty());
        Ok(())
    }

    #[test]
    fn direct_ip_flows_are_stable_across_fragmentation_and_compression() -> io::Result<()> {
        let mut p = profile()?;
        p.capabilities |= capabilities::INNER_FRAGMENTATION;
        let mut sender = endpoint(p, true)?;
        // Exercise the original fragment/reassembly path even in a jumbo
        // opt-in test process. Whole stream framing has separate coverage.
        sender.stream_direct_limit = 0;
        let mut receiver = endpoint(p, false)?;
        let jumbo = tcp(49000, 123, 8192);
        let small = tcp(49000, 8275, 64);
        let other = tcp(49001, 100, 96);
        let first = sender.direct_order(0, &jumbo);
        assert!(matches!(first, DeliveryOrder::Data(_)));
        assert_eq!(first, sender.direct_order(0, &small));
        assert_ne!(first, sender.direct_order(0, &other));
        assert!(sender.enqueue_inner_packet(10, &jumbo));
        let mut held = Vec::new();
        while let Some((frame, order)) = sender.poll_ordered(1000) {
            assert_eq!(order, first);
            assert_eq!(frame.bytes[0], TAG_DIRECT_FRAG);
            held.push(frame);
        }
        assert!(held.len() > 1);
        assert!(sender.enqueue_inner_packet(1000, &other));
        let (early, order) = next(&mut sender)?;
        assert_ne!(order, first);
        let mut delivered = Vec::new();
        let mut events = Vec::new();
        receiver.on_wire_payload(1001, &early.bytes, true, &mut delivered, &mut events);
        assert_eq!(delivered.as_slice(), std::slice::from_ref(&other));
        for f in held {
            receiver.on_wire_payload(1002, &f.bytes, true, &mut delivered, &mut events);
        }
        assert_eq!(delivered, [other, jumbo.clone()]);
        assert_eq!(sender.metrics().mux_admitted_packets, 2);

        p.capabilities |= capabilities::LZ4_COMPRESSION;
        p.compression = HubCompression::Lz4;
        let mut compressed = endpoint(p, true)?;
        assert!(compressed.enqueue_inner_packet(0, &jumbo));
        let (frame, order) = next(&mut compressed)?;
        assert_eq!(frame.bytes[0], TAG_DIRECT_LZ4);
        assert_eq!(order, first);
        Ok(())
    }

    #[test]
    fn mux_channel_and_inner_protection_take_precedence() -> io::Result<()> {
        let mut p = profile()?;
        p.tx_mux_channels = 4;
        p.rx_mux_channels = 2;
        let packet = tcp(49000, 1, 64);
        for client in [true, false] {
            let mut pipe = endpoint(p, client)?;
            let ch = pipe
                .mux_scheduler
                .as_mut()
                .ok_or_else(|| io::Error::other("missing MUX"))?
                .classify_channel(0, &packet);
            assert!(pipe.enqueue_inner_packet(0, &packet));
            assert_eq!(next(&mut pipe)?.1, DeliveryOrder::Data(ch));
            assert_eq!(pipe.metrics().mux_admitted_packets, 1);
        }
        p.protection = HubProtectionSuite::ChaCha20Poly1305;
        let mut protected = endpoint(p, true)?;
        assert!(protected.enqueue_inner_packet(0, &packet));
        assert_eq!(next(&mut protected)?.1, DeliveryOrder::Fence);
        Ok(())
    }

    #[test]
    fn reserved_bundle_poll_ticks_keepalive_without_consuming_data_or_probes() -> io::Result<()> {
        let mut p = profile()?;
        p.keepalive_secs = 1;
        let mut pipe = endpoint(p, true)?;
        assert!(pipe.enqueue_inner_packet(0, &tcp(49000, 1, 64)));
        pipe.queue_control(&HubControlMsg::TunnelTest {
            test_id: 42,
            kind: 1,
            seq: 1,
            value: 0,
            payload: vec![1; 4],
        });
        assert!(pipe.poll_for_stream(1000, true).is_none());
        let (_, order) = pipe
            .poll_for_stream(1_000_000, true)
            .ok_or_else(|| io::Error::other("missing keepalive during data stall"))?;
        assert_eq!(order, DeliveryOrder::Control);
        assert!(pipe.poll_for_stream(1_000_000, true).is_none());
        for _ in 0..2 {
            assert!(matches!(
                pipe.poll_ordered(1_000_000),
                Some((_, DeliveryOrder::Data(_)))
            ));
        }
        Ok(())
    }

    #[test]
    fn probes_use_user_admission_and_session_mutations_are_fences() -> io::Result<()> {
        let p = profile()?;
        let mut pipe = endpoint(p, true)?;
        pipe.queue_control(&HubControlMsg::KeepalivePing {
            seq: 1,
            tx_micros: 0,
        });
        let (ping, order) = next(&mut pipe)?;
        assert!(ping.strong_control);
        assert_eq!(order, DeliveryOrder::Control);
        assert_eq!(pipe.metrics().mux_admitted_packets, 0);
        pipe.queue_control(&HubControlMsg::TunnelTest {
            test_id: 42,
            kind: 1,
            seq: 1,
            value: 0,
            payload: vec![1; 4],
        });
        let (test, order) = next(&mut pipe)?;
        assert!(test.strong_control);
        assert_eq!(order, DeliveryOrder::Data(0));
        assert_eq!(pipe.metrics().mux_admitted_packets, 1);
        let spec = HubRecordProfileSpec::default_catalog(&p)
            .into_iter()
            .find(|spec| spec.mode == HubDataPlaneMode::Aligned)
            .ok_or_else(|| io::Error::other("missing Aligned profile"))?;
        pipe.begin_record_switch(1000, 57, spec)?;
        let (prepare, order) = next(&mut pipe)?;
        assert!(prepare.strong_control);
        assert_eq!(order, DeliveryOrder::Fence);
        Ok(())
    }
}
