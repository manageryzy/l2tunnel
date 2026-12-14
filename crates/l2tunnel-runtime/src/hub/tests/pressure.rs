use super::*;

#[tokio::test]
async fn slow_port_drops_are_isolated_and_reported_by_both_meter_paths() -> io::Result<()> {
    for mode in [
        HubDataPlaneMode::Aligned,
        HubDataPlaneMode::Packed,
        HubDataPlaneMode::SwiftArq,
        HubDataPlaneMode::SwiftFec,
    ] {
        exercise_pressure(mode).await?;
    }
    Ok(())
}

async fn exercise_pressure(mode: HubDataPlaneMode) -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    let mut registry = PeerRegistry::new(16).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for mut peer in cfg.registry.iter().cloned() {
        if peer.id == HubPeerId(1) {
            peer.quotas.max_port_queue_packets = 16;
            peer.quotas.max_port_queue_bytes = 4096;
        }
        registry
            .insert(peer)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }
    cfg.registry = registry;
    let (host, input, output) = MockDevice::new(PacketLayer::Ip);
    let mut fabric = HubFabric::new(cfg.mode)?;
    fabric.attach_host_tun(
        0,
        Box::new(PressuredTun {
            host,
            blocked: fx.ip_a,
        }),
    )?;
    let server = HubServer::start(cfg, fabric).await?;
    let addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let offer = HubClientOffer {
        preferred_mode: mode,
        ..HubClientOffer::for_carrier(ActiveCarrier::QuicLike)
    };
    let mut alice = HubClient::connect(fx.alice_udp_cfg(addr, Some(offer))).await?;
    let mut bob = HubClient::connect(fx.bob_udp_cfg(addr, Some(offer))).await?;
    let timeout = Duration::from_secs(3);
    for client in [&alice, &bob] {
        assert_eq!(client.negotiated_profile().map(|p| p.mode), Some(mode));
        client.request_remote_meters(timeout).await?;
    }

    // A single-threaded fabric turn fills Alice's byte budget before either
    // session can drain it. Bob shares the host device and UDP listener.
    let mut expected = Vec::new();
    {
        let mut queue = input
            .lock()
            .map_err(|_| io::Error::other("input poisoned"))?;
        for tag in 0..64 {
            let mut packet = ipv4_pkt(fx.host_ip, fx.ip_a, 17, 64, 5102);
            packet.resize(1000, tag);
            packet[2..4].copy_from_slice(&1000u16.to_be_bytes());
            queue.push_back(packet);
            if tag % 8 == 0 {
                let healthy = ipv4_pkt(fx.host_ip, fx.ip_b, 17, 64, 5200 + u16::from(tag));
                queue.push_back(healthy.clone());
                expected.push(healthy);
            }
        }
    }
    for packet in expected {
        assert_eq!(
            tokio::time::timeout(timeout, bob.recv_packet()).await?,
            Some(packet)
        );
    }
    for tag in 0..4 {
        let packet = tokio::time::timeout(timeout, alice.recv_packet())
            .await?
            .ok_or_else(|| io::Error::other("Alice closed"))?;
        assert_eq!(packet.len(), 1000);
        assert_eq!(packet[999], tag);
    }
    // Alice's device write fails independently of the downlink port drops.
    // Control must still progress, and Bob must reach the same TUN.
    assert!(alice.send_packet(ipv4_pkt(fx.ip_a, fx.host_ip, 17, 64, 4999)));
    let up = ipv4_pkt(fx.ip_b, fx.host_ip, 17, 64, 5000);
    assert!(bob.send_packet(up.clone()));
    assert_eq!(recv_mock_packet(&output, timeout).await?, up);
    let a = alice.request_remote_meters(timeout).await?;
    let b = bob.request_remote_meters(timeout).await?;
    assert_eq!(a.tx_drops, 60, "{mode:?}");
    assert_eq!(b.tx_drops, 0);
    assert_eq!((b.rx_packets, b.rx_bytes), (1, 40));
    assert_eq!(alice.request_remote_meters(timeout).await?.tx_drops, 60);
    // Server snapshots sample periodically. Wait for publication on both lanes.
    let snapshot = tokio::time::timeout(timeout, async {
        loop {
            let snapshot = server.snapshot().await?;
            if snapshot.fabric.host_device.backpressure_drops > 0
                && snapshot
                    .peer_metrics
                    .get(&HubPeerId(1))
                    .is_some_and(|m| m.tx_drops > 0)
                && snapshot
                    .peer_metrics
                    .get(&HubPeerId(2))
                    .is_some_and(|m| m.rx_packets > 0)
            {
                return Ok::<_, io::Error>(snapshot);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(
        snapshot.fabric.host_device,
        fabric::HostDeviceStats {
            attached: 1,
            read_packets: 72,
            written_packets: 1,
            backpressure_drops: 1,
            ..Default::default()
        }
    );
    assert_eq!(
        snapshot
            .fabric
            .l3
            .ok_or_else(|| io::Error::other("router"))?
            .forwarded_to_host,
        2
    );
    assert_eq!(snapshot.peer_metrics[&HubPeerId(1)].tx_drops, 60);
    assert_eq!(snapshot.peer_metrics[&HubPeerId(2)].tx_drops, 0);
    alice.close().await;
    bob.close().await;
    server.shutdown().await;
    Ok(())
}

struct PressuredTun {
    host: MockDevice,
    blocked: Ipv4Addr,
}

impl PacketDevice for PressuredTun {
    type Error = io::Error;

    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }

    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        self.host.receive(buffer)
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.get(12..16) == Some(self.blocked.octets().as_slice()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.host.transmit(packet)
    }
}

#[test]
fn invalid_external_port_leaves_both_registries_unchanged() -> io::Result<()> {
    let mut fabric = HubFabric::new(HubFabricMode::L2Vxlan)?;
    let bind = "127.0.0.1:0".parse().map_err(io::Error::other)?;
    let host = MultiVniVtepHost::bind(bind, 1518)?;
    let own = host.local_addr();
    fabric.set_vxlan_host(host)?;
    let mut config = domain_cfg(1, 101);
    config.stp = SwitchStpPolicy::PseudowireTransparent;
    fabric.add_l2_domain(config)?;
    let domain = DomainId(1);
    let endpoint = |port| SocketAddr::new(own.ip(), port);
    // An invalid endpoint must leave both pseudowire slots available.
    assert!(fabric.add_vxlan_peer(domain, VtepPeerId(9), own).is_err());
    let first = MultiVniVtepHost::bind(bind, 1518)?;
    let second = MultiVniVtepHost::bind(bind, 1518)?;
    fabric.add_vxlan_peer(domain, VtepPeerId(1), first.local_addr())?;
    fabric.add_vxlan_peer(domain, VtepPeerId(2), second.local_addr())?;
    // A third port fails. Reuse that peer ID with a different address on
    // another domain to prove the failed attempt did not reserve the ID.
    assert!(
        fabric
            .add_vxlan_peer(domain, VtepPeerId(3), endpoint(1234))
            .is_err()
    );
    fabric.add_l2_domain(domain_cfg(2, 102))?;
    fabric.add_vxlan_peer(DomainId(2), VtepPeerId(3), endpoint(1235))?;
    Ok(())
}
