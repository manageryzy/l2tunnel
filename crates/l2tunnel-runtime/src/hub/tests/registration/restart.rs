//! Real listener replacement during setup, with the client still in its first connect call.

use super::*;

async fn datagram_restart(carrier: ActiveCarrier, paired: bool) -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let remote = relay.local_addr()?;
    let obfs_key = Zeroizing::new([0x31; 32]);
    let config = |addr| {
        let policy = HubServerTransportPolicy {
            require_m1_timestamp: true,
            ..Default::default()
        };
        let mut cfg = fx.l3_config(policy, 200_000_000)?;
        cfg.tcp_bind = None;
        cfg.quic_bind = None;
        if carrier == ActiveCarrier::UdpObfs {
            cfg.udp_bind = None;
            cfg.udp_obfs_bind = Some(addr);
            cfg.udp_obfs_key = Some(obfs_key.clone());
        } else {
            cfg.udp_bind = Some(addr);
        }
        Ok::<_, io::Error>(cfg)
    };
    let cfg = config(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let fabric = HubFabric::new(cfg.mode)?;
    let mut server = HubServer::start(cfg, fabric).await?;
    let address = server
        .udp_addr()
        .or_else(|| server.udp_obfs_addr())
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let mut lane = fx.alice_udp_cfg(remote, Some(HubClientOffer::for_carrier(carrier)));
    match carrier {
        ActiveCarrier::OpenVpnLike => lane.carrier = HubClientCarrier::OpenVpnLike { remote },
        ActiveCarrier::UdpObfs => {
            lane.carrier = HubClientCarrier::UdpObfs {
                remote,
                key: obfs_key.clone(),
            };
        }
        _ => {}
    }
    #[cfg(unix)]
    let (tx, protected) = mpsc::channel(4);
    let setup = async {
        #[cfg(unix)]
        let protect: HubSocketProtector =
            Arc::new(move |_| tx.try_send(()).map_err(io::Error::other));
        if paired {
            let up = fx.alice_udp_cfg(address, None);
            #[cfg(unix)]
            return HubClient::connect_pair_with_socket_protector(up, lane, Some(protect)).await;
            #[cfg(not(unix))]
            return HubClient::connect_pair(up, lane).await;
        }
        #[cfg(unix)]
        return HubClient::connect_with_socket_protector(lane, Some(protect)).await;
        #[cfg(not(unix))]
        return HubClient::connect(lane).await;
    };
    tokio::pin!(setup);

    // The relay forwards every packet. Replace the responder before releasing
    // M2 so every original C_CONF reaches a server with no matching challenge.
    let mut buf = vec![0; MAX_HUB_DATAGRAM];
    let mut destination = None;
    let mut restarted = false;
    let client = loop {
        let (len, source) = tokio::select! {
            result = &mut setup => break result?,
            packet = relay.recv_from(&mut buf) => packet?,
        };
        let target = if source == address {
            if !restarted && server.snapshot().await?.udp.m2_sent > u64::from(paired) {
                server.shutdown().await;
                wait_for_udp_release(address).await?;
                let cfg = config(address)?;
                let fabric = HubFabric::new(cfg.mode)?;
                server = HubServer::start(cfg, fabric).await?;
                restarted = true;
            }
            destination.ok_or_else(|| io::Error::other("missing client"))?
        } else {
            destination = Some(source);
            address
        };
        relay.send_to(&buf[..len], target).await?;
    };
    let snapshot = server.snapshot().await?;
    let lanes = if paired { 2 } else { 1 };
    assert!(restarted);
    assert_eq!(client.assigned_debug_info().peer_id, HubPeerId(1));
    assert_eq!(snapshot.active_sessions.len(), lanes);
    assert_eq!(snapshot.peer_bindings.len(), 1);
    assert!(snapshot.udp.c_conf_rejected >= 2);
    assert_eq!(snapshot.udp.m1_rejected, 0);
    #[cfg(unix)]
    assert_eq!(protected.len(), lanes * 2);
    client.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn restart_during_udp_downlink_reauthenticates_both_lanes() -> io::Result<()> {
    datagram_restart(ActiveCarrier::QuicLike, true).await
}

#[tokio::test]
async fn restart_after_openvpn_m2_reauthenticates() -> io::Result<()> {
    datagram_restart(ActiveCarrier::OpenVpnLike, false).await
}

#[tokio::test]
async fn restart_after_obfs_m2_reauthenticates() -> io::Result<()> {
    datagram_restart(ActiveCarrier::UdpObfs, false).await
}

#[tokio::test]
async fn delayed_original_confirmation_cannot_displace_a_fresh_lane() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let (server, _, _) = fx
        .start_l3_server(HubServerTransportPolicy::default(), 200_000_000)
        .await?;
    let address = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let setup = HubClient::connect(fx.alice_udp_cfg(
        relay.local_addr()?,
        Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    ));
    tokio::pin!(setup);
    let mut destination = None;
    let mut received_m2 = false;
    let mut delayed = None;
    let mut buf = vec![0; MAX_HUB_DATAGRAM];
    let client = loop {
        let (len, source) = tokio::select! {
            result = &mut setup => break result?,
            packet = relay.recv_from(&mut buf) => packet?,
        };
        let target = if source == address {
            received_m2 = true;
            destination.ok_or_else(|| io::Error::other("missing client"))?
        } else {
            destination = Some(source);
            // Hold the first C_CONF and all its byte-identical retries.
            if received_m2 && delayed.get_or_insert_with(|| buf[..len].to_vec()) == &buf[..len] {
                continue;
            }
            address
        };
        relay.send_to(&buf[..len], target).await?;
    };

    let stale = delayed.ok_or_else(|| io::Error::other("missing delayed C_CONF"))?;
    relay.send_to(&stale, address).await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = server.snapshot().await?;
            assert_eq!(snapshot.active_sessions.len(), 1);
            assert_eq!(snapshot.active_sessions[0].generation, 1);
            if snapshot.udp.c_conf_rejected == 1 {
                return Ok::<_, io::Error>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(io::Error::other)??;
    client.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn restart_after_authenticated_stream_confirmation_reopens_tls() -> io::Result<()> {
    stream_restart(false).await
}

#[tokio::test]
async fn restart_before_stream_response_reopens_tls() -> io::Result<()> {
    stream_restart(true).await
}

async fn stream_restart(before_response: bool) -> io::Result<()> {
    use server::admission::{Admission, Stream};

    let fx = ParityFixture::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let cfg = fx.alice_tcp_cfg(address, None);
    let replace = async {
        let (tcp, source) = listener.accept().await?;
        let (fabric_tx, mut fabric_rx) = mpsc::channel(1);
        let mut next = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
        let admission = Admission {
            mode: next.mode,
            profile: next.noise_profile,
            policy: next.transport_policy,
            secret: Arc::new(fx.server_noise_secret.clone()),
            public: fx.server_noise_pub,
            registry: Arc::new(RwLock::new(Membership::new(
                fx.registry(200_000_000)?,
                BTreeMap::new(),
            )?)),
            fabric_tx,
            timeout: next.handshake_timeout,
        };
        let members = admission.allowlist()?;
        let mut tls = server_accept_io(
            tcp,
            &fx.server_tls,
            &members,
            SessionConfig {
                layer: PacketLayer::Ip,
                digest: ConfigDigest([0x42; 32]),
            },
            admission.timeout,
        )
        .await
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let info = *tls.info();
        if before_response {
            let _initiation = read_framed(&mut tls, 4096).await?;
        } else {
            // A lane request proves both M2 and C_CONF authenticated. Interrupt
            // admission at this point, before S_CONF can be delivered.
            tokio::select! {
                _ = admission.stream(&mut tls, Stream::Tcp, info.member, SessionId(info.session_id), source) => {
                    return Err(io::Error::other("admission ended before registration"));
                }
                lane = fabric_rx.recv() => assert!(matches!(lane, Some(FabricCommand::AttachClientLane(_)))),
            }
        }
        drop(listener);
        next.tcp_bind = Some(address);
        let fabric = HubFabric::new(next.mode)?;
        let server = HubServer::start(next, fabric).await?;
        drop(tls);
        Ok::<_, io::Error>(server)
    };
    let (server, client) = tokio::try_join!(replace, HubClient::connect(cfg))?;
    assert_eq!(client.assigned_debug_info().peer_id, HubPeerId(1));
    assert_eq!(server.snapshot().await?.active_sessions.len(), 1);
    client.close().await;
    server.shutdown().await;
    Ok(())
}
