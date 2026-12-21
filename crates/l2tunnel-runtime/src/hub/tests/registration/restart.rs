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

fn stream_admission(
    fx: &ParityFixture,
    cfg: &HubServerConfig,
    fabric_tx: mpsc::Sender<FabricCommand>,
) -> io::Result<server::admission::Admission> {
    Ok(server::admission::Admission {
        mode: cfg.mode,
        profile: cfg.noise_profile,
        policy: cfg.transport_policy,
        require_bundle_offer: cfg.tcp_bundle.is_some(),
        secret: Arc::new(fx.server_noise_secret.clone()),
        public: fx.server_noise_pub,
        registry: Arc::new(RwLock::new(Membership::new(
            fx.registry(200_000_000)?,
            BTreeMap::new(),
        )?)),
        fabric_tx,
        timeout: cfg.handshake_timeout,
    })
}

#[tokio::test]
async fn explicit_bundle_rejects_legacy_before_dial_or_registration() -> io::Result<()> {
    use server::admission::Stream;

    let fx = ParityFixture::new()?;
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut cfg = fx.alice_tcp_cfg(address, None);
    let HubClientCarrier::TcpTls { tcp_bundle, .. } = &mut cfg.carrier else {
        return Err(io::Error::other("fixture requires TCP"));
    };
    *tcp_bundle = Some(crate::bundle::Width::Two);
    assert!(
        matches!(HubClient::connect(cfg).await, Err(e) if e.kind() == io::ErrorKind::InvalidInput)
    );

    // Present an authenticated legacy M1 directly, bypassing client policy.
    // The exact same initiation must reach M2 on a normal TLS listener.
    let member = MemberKey::from_pkcs8(&fx.alice_member)
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .public_key();
    let session = SessionId([0x2a; 16]);
    let mut initiator = HubInitiator::new(
        transcript::config(
            NoiseProfile::Ik,
            session,
            ActiveCarrier::TcpTls,
            Time(5_000_000),
        ),
        LocalSecret::new(fx.alice_noise.clone()),
        fx.server_noise_pub,
        None,
        Time(0),
        &mut RingEntropy(SystemRandom::new()),
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut m1 = [0; MAX_INITIATION_BYTES];
    let len = initiator
        .write_initiation(Time(1), &mut m1)
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .bytes;
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    for width in [
        None,
        Some(crate::bundle::Width::Two),
        Some(crate::bundle::Width::Four),
    ] {
        cfg.tcp_bundle = width;
        let (tx, rx) = mpsc::channel(1);
        let admission = stream_admission(&fx, &cfg, tx)?;
        let (mut client, mut server) = tokio::io::duplex(MAX_INITIATION_BYTES + 512);
        write_framed(&mut client, &m1[..len]).await?;
        client.shutdown().await?;
        let result = admission
            .stream(&mut server, Stream::Tcp, member, session, address)
            .await;
        drop(server);
        assert!(rx.is_empty());
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        if width.is_some() {
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
            assert!(response.is_empty());
        } else {
            assert!(!response.is_empty());
        }
    }
    Ok(())
}

async fn stream_restart(before_response: bool) -> io::Result<()> {
    use server::admission::Stream;

    let fx = ParityFixture::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let cfg = fx.alice_tcp_cfg(address, None);
    let replace = async {
        let (tcp, source) = listener.accept().await?;
        let (fabric_tx, mut fabric_rx) = mpsc::channel(1);
        let mut next = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
        let admission = stream_admission(&fx, &next, fabric_tx)?;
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
