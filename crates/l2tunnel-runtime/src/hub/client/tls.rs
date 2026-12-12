//! TLS stream, fragmented stream and negotiated packet setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_tcp(
    layer: PacketLayer,
    remote: SocketAddr,
    tls: ClientTls,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let tcp = {
        #[cfg(unix)]
        {
            if let Some(cb) = &protector {
                let sock = if remote.is_ipv6() {
                    tokio::net::TcpSocket::new_v6()?
                } else {
                    tokio::net::TcpSocket::new_v4()?
                };
                cb(std::os::fd::AsFd::as_fd(&sock))?;
                tokio::time::timeout(handshake_timeout, sock.connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout")
                    })??
            } else {
                tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout")
                    })??
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &protector;
            tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hub TCP connect timeout"))??
        }
    };
    tune_tcp_stream(&tcp);
    let want_raw_capsule = !tls.fragment_hello()
        && transport_offer
            .is_some_and(|o| (o.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let mut raw_client = if want_raw_capsule {
        tcp.local_addr()
            .ok()
            .and_then(|local| tcp_capsule::TcpCapsuleClientRaw::try_open(local, remote, &protector))
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let raw_client: Option<()> = {
        let _ = want_raw_capsule;
        None
    };
    if tls.fragment_hello() {
        return connect_hub_tcp_fragmented(
            tcp,
            remote,
            layer,
            tls,
            server_name,
            noise_profile,
            client_noise_secret,
            server_noise_public,
            psk,
            member_pkcs8,
            handshake_timeout,
            transport_offer,
        )
        .await;
    }

    let mut effective_offer = transport_offer;
    if raw_client.is_none()
        && let Some(offer) = effective_offer.as_mut()
    {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    } else if let Some(offer) = effective_offer.as_mut() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsFd;
            if let Ok(mtu) = l2tunnel_platform_linux::query_socket_ip_mtu(tcp.as_fd()) {
                offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
            }
        }
    }

    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = client_connect_io(
        tcp,
        &tls,
        server_name,
        &member,
        session_cfg,
        handshake_timeout,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    let session_id = SessionId(tls_io.info().session_id);

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x77; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    if let Some(offer) = effective_offer {
        let encoded = offer.encode().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        initiator
            .set_initiation_payload(&encoded)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut tls_io, 512).await?;
    initiator
        .read_response(Time(120), &m2)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let assigned = AssignedDebugInfo::decode(initiator.response_metadata())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut tls_io, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let use_raw_capsule = negotiated
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let mut pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let task = if use_raw_capsule && let Some(mut rc) = raw_client.take() {
        rc.observe_handshake_seq();
        tcp_capsule::silence_authenticated_tcp(&tls_io)?;
        // Emit one immediate KeepalivePing raw capsule so the server observes our first
        // authenticated raw packet within 1 RTT and immediately silences its TcpStream too.
        pipeline.queue_control(&session_pipeline::HubControlMsg::KeepalivePing {
            seq: 1,
            tx_micros: 0,
        });
        let (local_v4, remote_v4, seq, ack, raw_sock, pkt_rx, reader_task) =
            rc.into_reader(shutdown_rx.clone());
        let held_tls = tls_io;
        tokio::spawn(async move {
            session_runner::run_fake_tcp_packet_session(
                local_v4,
                remote_v4,
                seq,
                ack,
                true,
                pipeline,
                crypto,
                vport,
                pkt_rx,
                move |pkt| raw_sock.send_to(pkt, remote_v4).map(|_| ()),
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
                None,
            )
            .await;
            reader_task.abort();
            drop(held_tls);
        })
    } else {
        drop(raw_client);
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        tokio::spawn(async move {
            session_runner::run_stream_session(
                reader,
                writer,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        })
    };

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let task = {
        let _ = (&use_raw_capsule, &raw_client, &mut pipeline);
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        tokio::spawn(async move {
            session_runner::run_stream_session(
                reader,
                writer,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        })
    };

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::TcpTls,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn connect_hub_tcp_fragmented(
    tcp: TcpStream,
    remote: SocketAddr,
    layer: PacketLayer,
    tls: ClientTls,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    mut transport_offer: Option<HubClientOffer>,
) -> io::Result<HubClient> {
    if let Some(offer) = transport_offer.as_mut() {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    }
    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = client_connect_io(
        l2tunnel_auth::fragment::FragmentingIo::new(tcp, true),
        &tls,
        server_name,
        &member,
        session_cfg,
        handshake_timeout,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let session_id = SessionId(tls_io.info().session_id);
    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x77; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    if let Some(offer) = transport_offer {
        let encoded = offer.encode().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        initiator
            .set_initiation_payload(&encoded)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }
    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &m1_buf[..f1.bytes]).await?;
    let m2 = read_framed(&mut tls_io, 512).await?;
    initiator
        .read_response(Time(120), &m2)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let assigned = AssignedDebugInfo::decode(initiator.response_metadata())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &cconf_buf[..fc.bytes]).await?;
    let sconf = read_framed(&mut tls_io, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;
    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (reader, writer) = tokio::io::split(tls_io);
    let task = tokio::spawn(async move {
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = to_fabric.try_send(packet);
            },
            task_telemetry,
            Some(cmd_rx),
            shutdown_rx,
            None,
        )
        .await;
    });
    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::TcpTls,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}
