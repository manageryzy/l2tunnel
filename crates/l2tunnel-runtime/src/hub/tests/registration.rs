use super::*;

mod restart;
mod setup;

#[tokio::test]
async fn tls_bundle_control_tracks_physical_sockets_within_one_assignment() -> io::Result<()> {
    use crate::bundle::Width;

    let fx = ParityFixture::new()?;
    for width in [None, Some(Width::Two), Some(Width::Four)] {
        let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
        cfg.udp_bind = None;
        cfg.quic_bind = None;
        cfg.tcp_bundle = width;
        let fabric = HubFabric::new(cfg.mode)?;
        let server = HubServer::start(cfg, fabric).await?;
        let tcp = server
            .tcp_addr()
            .ok_or_else(|| io::Error::other("missing TCP listener"))?;
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        let mut cfg = fx.alice_tcp_cfg(tcp, Some(offer));
        let HubClientCarrier::TcpTls { tcp_bundle, .. } = &mut cfg.carrier else {
            return Err(io::Error::other("fixture requires TCP"));
        };
        *tcp_bundle = width;
        let client = HubClient::connect(cfg).await?;
        let control = client.control();
        assert!(!control.is_paired());
        assert_eq!(control.lane_binding().active_outer_connections, 1);
        if let Some(width) = width {
            // The parent can authenticate before all sibling joins complete.
            let slots = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(slots) = control.bundle_slots()
                        && slots.len() == width.lanes()
                    {
                        break slots;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| io::Error::other("bundle slots did not join"))?;
            assert_eq!(control.active_outer_connections(), width.lanes());
            let mut locals = std::collections::BTreeSet::new();
            for (index, slot) in slots.iter().enumerate() {
                assert_eq!(slot.slot, index);
                assert_eq!(slot.peer, tcp);
                assert_eq!(slot.local.ip(), tcp.ip());
                assert_ne!(slot.local.port(), 0);
                assert!(locals.insert(slot.local));
            }
        } else {
            assert!(control.bundle_slots().is_none());
            assert_eq!(control.active_outer_connections(), 1);
        }
        let expected = width.map_or(1, Width::lanes);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (snapshot, sockets) = server.snapshot_with_connections().await?;
                assert_eq!(snapshot.active_sessions.len(), 1);
                assert_eq!(snapshot.peer_bindings.len(), 1);
                assert!(sockets <= expected);
                if sockets == expected {
                    break Ok::<_, io::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| io::Error::other("server did not observe confirmed sockets"))??;
        assert!(server.kick_peer(HubPeerId(1)).await?);
        let (snapshot, sockets) = server.snapshot_with_connections().await?;
        assert!(snapshot.active_sessions.is_empty());
        assert_eq!(sockets, 0);
        client.close().await;
        server.shutdown().await;
        assert_eq!(control.bundle_slots(), width.map(|_| Vec::new()));
        assert_eq!(control.active_outer_connections(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn fabric_refusal_never_confirms_or_publishes_a_lane() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    // Both valid identities carry only L3 policy. An L2 switch cannot attach them.
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    cfg.mode = HubFabricMode::L2Switch;
    let fabric = HubFabric::new(cfg.mode)?;
    let server = HubServer::start(cfg, fabric).await?;
    let tcp = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP listener"))?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let mut stream = fx.alice_tcp_cfg(
        tcp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::TcpTls)),
    );
    let mut datagram = fx.bob_udp_cfg(
        udp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    );
    stream.layer = PacketLayer::Ethernet;
    datagram.layer = PacketLayer::Ethernet;
    datagram.handshake_timeout = Duration::from_millis(600);
    let (a, b) = tokio::join!(HubClient::connect(stream), HubClient::connect(datagram));
    let snapshot = server.snapshot().await?;
    server.shutdown().await;
    assert!(a.is_err(), "stream confirmed rejected lane");
    assert!(b.is_err(), "datagram confirmed rejected lane");
    assert_eq!(snapshot.udp.s_conf_sent, 0);
    assert!(snapshot.udp.c_conf_rejected > 0);
    assert!(snapshot.active_sessions.is_empty());
    assert!(snapshot.peer_bindings.is_empty());
    assert!(snapshot.peer_metrics.is_empty());
    Ok(())
}

#[tokio::test]
async fn lane_cleanup_survives_saturation_replacement_and_lost_reply() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let registry = fx.registry(200_000_000)?;
    let record = registry
        .get(HubPeerId(1))
        .cloned()
        .ok_or_else(|| io::Error::other("missing peer"))?;
    let sessions = Arc::new(Mutex::new(
        SessionTable::new(2).map_err(|e| io::Error::other(format!("{e:?}")))?,
    ));
    let members = Membership::new(registry, BTreeMap::new())?;
    let (_, lease, _) = members
        .resolve(record.noise_key, record.member_key, NoiseProfile::Ik)
        .ok_or_else(|| io::Error::other("missing lease"))?;
    let registry = Arc::new(RwLock::new(members));
    let (tx, mut rx) = mpsc::channel(3);
    let mut lanes = LaneRegistry::new(&sessions, &registry, &tx);
    let mut fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let start = |id: u32| {
        let tx = tx.clone();
        async move {
            let mut pipeline =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, None, 0, false, 0)?;
            register_lane(
                &tx,
                lease,
                &mut pipeline,
                LaneEndpoint {
                    cid: SessionCid(u64::from(id)),
                    ssrc: SessionSsrc(id),
                    carrier: ActiveCarrier::QuicLike,
                    remote_addr: "127.0.0.1:42000".parse().map_err(io::Error::other)?,
                    now_micros: 0,
                },
            )
            .await
        }
    };
    let attach = |lanes: &mut LaneRegistry, fabric: &mut HubFabric, command| {
        let Some(FabricCommand::AttachClientLane(request)) = command else {
            return Err(io::Error::other("missing lane request"));
        };
        lanes.attach(fabric, *request);
        Ok(())
    };
    let pending = tokio::spawn(start(1));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    let old = pending.await??;
    assert_eq!(lanes.snapshot()?.connections, 0, "provisional registration");
    old.1.guard.confirmed(None);
    assert_eq!(lanes.snapshot()?.connections, 1);
    let pending = tokio::spawn(start(2));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    let new = pending.await??;
    assert!(*old.1.cancel_rx.borrow());
    assert!(!lanes.is_current(old.1.guard.key));
    assert!(lanes.is_current(new.1.guard.key));
    assert_eq!(lanes.snapshot()?.connections, 0, "displaced guard is stale");
    new.1.guard.confirmed(None);
    assert_eq!(lanes.snapshot()?.connections, 1);
    let (reply, _) = tokio::sync::oneshot::channel();
    tx.try_send(FabricCommand::Snapshot { reply })
        .map_err(|_| io::Error::other("no snapshot slot"))?;
    assert_eq!(tx.capacity(), 0);
    drop(old);
    assert_eq!(lanes.snapshot()?.connections, 1);
    drop(new);
    assert_eq!(lanes.snapshot()?.connections, 0, "cleanup is still queued");
    assert!(matches!(rx.try_recv(), Ok(FabricCommand::Snapshot { .. })));
    for remaining in [1, 0] {
        let Ok(FabricCommand::FinishLane(key)) = rx.try_recv() else {
            return Err(io::Error::other("missing cleanup"));
        };
        lanes.finish(&mut fabric, key);
        assert_eq!(lanes.snapshot()?.peer_metrics.len(), remaining);
    }
    assert_eq!(tx.capacity(), 3);
    // Abort before accepting the request, then after sending success but
    // before the waiting task polls it. Neither case can leave a live lane.
    let pending = tokio::spawn(start(3));
    let request = rx.recv().await;
    pending.abort();
    assert!(pending.await.is_err());
    attach(&mut lanes, &mut fabric, request)?;
    assert!(rx.is_empty());
    let pending = tokio::spawn(start(4));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    pending.abort();
    assert!(pending.await.is_err());
    assert_eq!(lanes.snapshot()?.connections, 0);
    let Ok(FabricCommand::FinishLane(key)) = rx.try_recv() else {
        return Err(io::Error::other("lost attachment reply leaked a lane"));
    };
    lanes.finish(&mut fabric, key);
    assert_eq!(
        sessions
            .lock()
            .map_err(|_| io::Error::other("sessions"))?
            .iter()
            .count(),
        0
    );
    assert!(lanes.snapshot()?.peer_metrics.is_empty());
    assert_eq!(tx.capacity(), 3);
    // A worker may publish its terminal frame before releasing its guard.
    let pending = tokio::spawn(start(5));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    let ended = pending.await??;
    ended.1.guard.confirmed(None);
    assert_eq!(lanes.snapshot()?.connections, 1);
    ended.1.telemetry.set_termination(HubSessionTermination {
        reason: HubSessionExitReason::Shutdown,
        session_uptime_micros: 1,
        since_last_authenticated_rx_micros: 0,
    });
    assert_eq!(lanes.snapshot()?.connections, 0);
    drop(ended);
    let Ok(FabricCommand::FinishLane(key)) = rx.try_recv() else {
        return Err(io::Error::other("missing terminal cleanup"));
    };
    lanes.finish(&mut fabric, key);
    // Registration was queued under the old authorization. Even an
    // identical record added after revocation is a new membership.
    let pending = tokio::spawn(start(6));
    let request = rx.recv().await;
    {
        let mut directory = registry.write().map_err(|_| io::Error::other("registry"))?;
        assert!(directory.revoke(record.id)?);
        directory.add(record, None)?;
    }
    attach(&mut lanes, &mut fabric, request)?;
    assert!(
        matches!(pending.await?, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
        "stale registration survived revoke and re-add"
    );
    assert!(lanes.snapshot()?.active_sessions.is_empty());
    Ok(())
}

async fn stalled_after_tls(shutdown_first: bool) -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    cfg.handshake_timeout = if shutdown_first {
        Duration::from_secs(30)
    } else {
        Duration::from_millis(500)
    };
    let fabric = HubFabric::new(cfg.mode)?;
    let server = HubServer::start(cfg, fabric).await?;
    let addr = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP listener"))?;
    let member =
        MemberKey::from_pkcs8(&fx.alice_member).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut tls = client_connect_io(
        TcpStream::connect(addr).await?,
        &fx.client_tls,
        "hub.l2tunnel.internal",
        &member,
        SessionConfig {
            layer: PacketLayer::Ip,
            digest: ConfigDigest([0x42; 32]),
        },
        Duration::from_secs(3),
    )
    .await
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    // Member authentication completed. Supply only the first byte of M1's length.
    tls.write_all(&[0]).await?;
    tls.flush().await?;
    let wait = Duration::from_secs(2);
    if shutdown_first {
        tokio::time::timeout(wait, server.shutdown())
            .await
            .map_err(io::Error::other)?;
    } else {
        assert!(server.snapshot().await?.active_sessions.is_empty());
    }
    let mut buf = [0; 1];
    match tokio::time::timeout(wait, tls.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => Ok(()),
        Ok(Ok(_)) => Err(io::Error::other("unexpected reply to partial initiation")),
        Err(_) => Err(io::Error::other(
            "stalled authenticated transport still open",
        )),
    }
}

#[tokio::test]
async fn stalled_stream_expires_after_outer_authentication() -> io::Result<()> {
    stalled_after_tls(false).await
}

#[tokio::test]
async fn stalled_stream_is_closed_on_server_shutdown() -> io::Result<()> {
    stalled_after_tls(true).await
}

#[tokio::test]
async fn udp_listener_accepts_fresh_session_after_idle_handshake_timeouts() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    let timeout = Duration::from_millis(500);
    cfg.handshake_timeout = timeout;
    let fabric = HubFabric::new(cfg.mode)?;
    let server = HubServer::start(cfg, fabric).await?;
    let addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;

    // The listener uses std::time::Instant. Wait through a cache sweep and
    // several setup windows before the first M1 reaches this same socket.
    tokio::time::sleep(timeout * 3).await;
    let offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
    let client = HubClient::connect(fx.alice_udp_cfg(addr, Some(offer))).await?;
    let snapshot = server.snapshot().await?;
    client.close().await;
    server.shutdown().await;

    assert_eq!(snapshot.active_sessions.len(), 1);
    assert!(snapshot.udp.m2_sent > 0);
    assert!(snapshot.udp.s_conf_sent > 0);
    assert_eq!(snapshot.udp.handshakes_expired, 0);
    Ok(())
}

#[tokio::test]
async fn invalid_setup_deadlines_fail_before_listening() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    for timeout in [Duration::ZERO, Duration::MAX] {
        let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
        cfg.handshake_timeout = timeout;
        let fabric = HubFabric::new(cfg.mode)?;
        assert!(
            matches!(HubServer::start(cfg, fabric).await, Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_member_must_match_noise_identity_on_stream_and_udp() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let (server, _, _) = fx
        .start_l3_server(HubServerTransportPolicy::default(), 200_000_000)
        .await?;
    let tcp = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP"))?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP"))?;
    let mut stream = fx.alice_tcp_cfg(tcp, None);
    let mut datagram = fx.alice_udp_cfg(
        udp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    );
    for cfg in [&mut stream, &mut datagram] {
        cfg.member_pkcs8 = fx.bob_member.clone();
        cfg.handshake_timeout = Duration::from_millis(600);
    }
    let (a, b) = tokio::join!(HubClient::connect(stream), HubClient::connect(datagram));
    assert!(a.is_err() && b.is_err());
    let snapshot = server.snapshot().await?;
    assert!(snapshot.active_sessions.is_empty());
    assert!(snapshot.udp.m1_rejected > 0);
    assert_eq!(snapshot.udp.m2_sent, 0);
    let valid = HubClient::connect(fx.alice_tcp_cfg(tcp, None)).await?;
    assert!(valid.negotiated_profile().is_none());
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn psk_admission_matches_registered_peer_on_stream_and_udp() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    cfg.noise_profile = NoiseProfile::IkPsk2;
    let psk = Zeroizing::new([0x3a; 32]);
    cfg.peer_psks.insert(HubPeerId(1), psk.clone());
    let fabric = HubFabric::new(cfg.mode)?;
    let server = HubServer::start(cfg, fabric).await?;
    let tcp = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP"))?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP"))?;
    let mut stream = fx.alice_tcp_cfg(
        tcp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::TcpTls)),
    );
    let mut datagram = fx.alice_udp_cfg(udp, None);
    for cfg in [&mut stream, &mut datagram] {
        cfg.noise_profile = NoiseProfile::IkPsk2;
        cfg.psk = Some(psk.clone());
    }
    let mut wrong = fx.alice_tcp_cfg(tcp, None);
    wrong.noise_profile = NoiseProfile::IkPsk2;
    wrong.psk = Some(Zeroizing::new([0x4b; 32]));
    assert!(HubClient::connect(wrong).await.is_err());
    assert!(server.snapshot().await?.active_sessions.is_empty());
    let first = HubClient::connect(stream).await?;
    assert!(first.negotiated_profile().is_some());
    let second = HubClient::connect(datagram).await?;
    assert!(second.negotiated_profile().is_none());
    assert_eq!(server.snapshot().await?.active_sessions.len(), 1);
    server.shutdown().await;
    Ok(())
}

#[test]
fn membership_changes_are_atomic_and_local_to_one_peer() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let mut peers = fx.registry(200_000_000)?;
    let bob = peers
        .remove(HubPeerId(2))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let alice = peers
        .get(HubPeerId(1))
        .cloned()
        .ok_or_else(|| io::Error::other("Alice"))?;
    let staged = BTreeMap::from([(bob.id, Zeroizing::new([0x19; 32]))]);
    let mut directory = Membership::new(peers, staged)?;
    let (_, first, _) = directory
        .resolve(alice.noise_key, alice.member_key, NoiseProfile::Ik)
        .ok_or_else(|| io::Error::other("original grant"))?;
    directory.add(bob.clone(), None)?;
    let (_, second, _) = directory
        .resolve(bob.noise_key, bob.member_key, NoiseProfile::IkPsk2)
        .ok_or_else(|| io::Error::other("provisioned key missing"))?;
    let prior = directory.allowlist();
    let mut conflicting = bob.clone();
    conflicting.name = alice.name.clone();
    assert!(directory.add(conflicting, None).is_err());
    assert!(Arc::ptr_eq(&prior, &directory.allowlist()));
    assert!(directory.current(second).is_some());
    assert!(directory.revoke(bob.id)?);
    assert!(!directory.revoke(bob.id)?);
    directory.add(bob.clone(), None)?;
    assert!(directory.current(second).is_none());
    assert!(
        directory
            .resolve(bob.noise_key, bob.member_key, NoiseProfile::IkPsk2)
            .is_none()
    );
    assert!(
        directory
            .resolve(bob.noise_key, bob.member_key, NoiseProfile::Ik)
            .is_some()
    );
    assert_eq!(directory.current(first), Some(&alice));
    Ok(())
}
