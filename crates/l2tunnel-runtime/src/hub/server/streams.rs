//! Accepted TCP/TLS, QUIC and HTTPS connections.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_tcp_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<ServerTls>,
    allowlist: Arc<MemberAllowlist>,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    tcp_capsule_demux: Option<tcp_capsule::TcpCapsuleServerDemux>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let session_cfg = SessionConfig {
        layer: mode.packet_layer(),
        digest: ConfigDigest([0x42; 32]),
    };
    let mut tls_io = server_accept_io(
        stream,
        &server_tls,
        &allowlist,
        session_cfg,
        handshake_timeout,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    let tls_member = tls_io.info().member;
    let session_id = SessionId(tls_io.info().session_id);

    let m1 = read_framed(&mut tls_io, MAX_INITIATION_BYTES + 64).await?;
    let now_micros = 100u64;
    let deadline = Time(
        now_micros
            .saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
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
    let mut responder = HubResponder::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(**server_secret)),
        Time(now_micros),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
    let ssrc = SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1));
    let mut resolved_peer: Option<HubPeerId> = None;
    let mut negotiated: Option<HubNegotiatedProfile> = None;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tcp_observed_mtu = {
        use std::os::fd::AsFd;
        l2tunnel_platform_linux::query_socket_ip_mtu(tls_io.tcp_ref().as_fd()).ok()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let tcp_observed_mtu: Option<u16> = None;
    let mut effective_tcp_policy = transport_policy;
    if tcp_capsule_demux.is_some()
        && let Some(mtu) = tcp_observed_mtu
    {
        effective_tcp_policy.max_path_mtu = effective_tcp_policy
            .max_path_mtu
            .min(mtu)
            .max(l2tunnel_hub::MIN_HUB_MTU);
    }
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, init_payload| {
            let offer = if init_payload.is_empty() {
                None
            } else if init_payload.len() == HUB_CLIENT_OFFER_BYTES
                || init_payload.len() == HUB_CLIENT_OFFER_V2_BYTES
            {
                Some(HubClientOffer::decode(init_payload).ok()?)
            } else {
                return None;
            };
            let reg = registry.read().ok()?;
            let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
            if !reg.verify_member_binding(record.id, tls_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let psks_guard = peer_psks.read().ok()?;
                let raw = psks_guard.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let neg = if let Some(ref cli_offer) = offer {
                Some(HubNegotiatedProfile::negotiate(
                    Some(cli_offer),
                    &effective_tcp_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::TcpTls,
                    None,
                )?)
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc, neg);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
            negotiated = neg;
            Some(PeerAdmission {
                psk,
                policy_digest,
                response_metadata: meta,
            })
        })
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;

    let peer_id = resolved_peer
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown peer"))?;
    let mut m2_buf = [0u8; 512];
    let f2 = responder
        .write_response(Time(now_micros + 2), &mut m2_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut tls_io, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut tls_io, 256).await?;
    responder
        .read_confirmation(Time(now_micros + 3), &c_conf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let mut s_conf_buf = [0u8; 256];
    let fs = responder
        .write_confirmation(Time(now_micros + 4), &mut s_conf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let est = responder
        .finish_with_confirmation(Time(now_micros + 5))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let use_raw_capsule = negotiated
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    let record = registry
        .read()
        .ok()
        .and_then(|r| r.get(peer_id).cloned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(
        mode.packet_layer(),
        negotiated,
        0,
        false,
        record.quotas.max_bps,
    )?;
    let lane_role = pipeline.lane_role();
    let lane_id = lane_role.lane_id();
    let port_cap = record
        .quotas
        .max_port_queue_packets
        .max(HUB_PORT_QUEUE_CAPACITY)
        .clamp(64, 4096);
    let (vport, handle) = virtual_port_pair(mode.packet_layer(), port_cap)?;
    let port_sender = handle.sender_clone();

    let (active_sess, displaced, keep_companion) = {
        let mut guard = sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?;
        let (sess, disp) = guard
            .activate_lane(
                peer_id,
                lane_role,
                cid,
                ssrc,
                ActiveCarrier::TcpTls,
                HubLaneTransportChannel::for_negotiated(ActiveCarrier::TcpTls, negotiated.as_ref()),
                remote_addr,
                now_micros,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let companion = guard.peer_lanes(peer_id).len() > 1;
        (sess, disp, companion)
    };
    let cancel_rx = register_peer_cancel_lane(
        &peer_cancels,
        peer_id,
        lane_id,
        active_sess.generation,
        &displaced,
    );
    let telemetry = SharedPeerTelemetry::new(negotiated);
    register_peer_telemetry_lane(
        &peer_telemetry,
        peer_id,
        lane_id,
        active_sess.generation,
        telemetry.clone(),
        &displaced,
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClientLane {
            record: Box::new(record),
            lane_role,
            port_sender: lane_role.carries_downlink_data().then_some(port_sender),
            keep_companion,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;

    let deliver_ftx = fabric_tx.clone();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let raw_capsule_setup = if use_raw_capsule
        && let Some(demux) = tcp_capsule_demux
        && let (Ok(SocketAddr::V4(local_v4)), SocketAddr::V4(client_v4)) =
            (tls_io.local_addr(), remote_addr)
    {
        Some((local_v4, client_v4, demux.attach_peer(client_v4)?))
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (&use_raw_capsule, &tcp_capsule_demux);

    write_framed(&mut tls_io, &s_conf_buf[..fs.bytes]).await?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some((local_v4, client_v4, (pkt_rx, seq, ack, raw_sock, _peer_guard))) =
        raw_capsule_setup
    {
        let held_tls = Arc::new(tls_io);
        let silence_tls = Arc::clone(&held_tls);
        let on_first_rx: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = tcp_capsule::silence_authenticated_tcp(&silence_tls);
        });
        session_runner::run_fake_tcp_packet_session(
            local_v4,
            client_v4,
            seq,
            ack,
            true,
            pipeline,
            crypto,
            vport,
            pkt_rx,
            move |pkt| raw_sock.send_to(pkt, client_v4).map(|_| ()),
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
            Some(on_first_rx),
        )
        .await;
        drop(held_tls);
    } else {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    finish_server_lane_cleanup(
        &sessions,
        &peer_cancels,
        &peer_telemetry,
        &fabric_tx,
        peer_id,
        lane_id,
        active_sess.generation,
    )
    .await;
    let _ = server_pub;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_quic_client(
    conn: l2tunnel_quic::AuthenticatedConnection,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let info = *conn.info();
    let remote_addr = conn.peer_addr();
    let (mut control, dg_tx, dg_rx) = conn.into_parts();
    let quic_max_dg = dg_tx.max_datagram_size();
    let session_id = SessionId(info.session_id);
    let authed_member = info.member;
    let now_micros = 1_000u64;
    let deadline = Time(
        now_micros
            .saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x88; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut responder = HubResponder::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(**server_secret)),
        Time(now_micros),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let m1 = read_framed(&mut control, MAX_INITIATION_BYTES + 64).await?;
    let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
    let ssrc = SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1));
    let mut resolved_peer: Option<HubPeerId> = None;
    let mut negotiated: Option<HubNegotiatedProfile> = None;
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, init_payload| {
            let offer = if init_payload.is_empty() {
                None
            } else if init_payload.len() == HUB_CLIENT_OFFER_BYTES
                || init_payload.len() == HUB_CLIENT_OFFER_V2_BYTES
            {
                Some(HubClientOffer::decode(init_payload).ok()?)
            } else {
                return None;
            };
            let reg = registry.read().ok()?;
            let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
            if !reg.verify_member_binding(record.id, authed_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let psks_guard = peer_psks.read().ok()?;
                let raw = psks_guard.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let neg = if let Some(ref cli_offer) = offer {
                Some(HubNegotiatedProfile::negotiate(
                    Some(cli_offer),
                    &transport_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::Quic,
                    quic_max_dg,
                )?)
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc, neg);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
            negotiated = neg;
            Some(PeerAdmission {
                psk,
                policy_digest,
                response_metadata: meta,
            })
        })
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;

    let peer_id = resolved_peer
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown peer"))?;
    let mut m2_buf = [0u8; 512];
    let f2 = responder
        .write_response(Time(now_micros + 2), &mut m2_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut control, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut control, 256).await?;
    responder
        .read_confirmation(Time(now_micros + 3), &c_conf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let mut s_conf_buf = [0u8; 256];
    let fs = responder
        .write_confirmation(Time(now_micros + 4), &mut s_conf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let est = responder
        .finish_with_confirmation(Time(now_micros + 5))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let record = registry
        .read()
        .ok()
        .and_then(|r| r.get(peer_id).cloned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(
        mode.packet_layer(),
        negotiated,
        0,
        false,
        record.quotas.max_bps,
    )?;
    let lane_role = pipeline.lane_role();
    let lane_id = lane_role.lane_id();
    let port_cap = record
        .quotas
        .max_port_queue_packets
        .max(HUB_PORT_QUEUE_CAPACITY)
        .clamp(64, 4096);
    let (vport, handle) = virtual_port_pair(mode.packet_layer(), port_cap)?;
    let port_sender = handle.sender_clone();

    let (active_sess, displaced, keep_companion) = {
        let mut guard = sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?;
        let (sess, disp) = guard
            .activate_lane(
                peer_id,
                lane_role,
                cid,
                ssrc,
                ActiveCarrier::Quic,
                HubLaneTransportChannel::for_negotiated(ActiveCarrier::Quic, negotiated.as_ref()),
                remote_addr,
                now_micros,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let companion = guard.peer_lanes(peer_id).len() > 1;
        (sess, disp, companion)
    };
    let cancel_rx = register_peer_cancel_lane(
        &peer_cancels,
        peer_id,
        lane_id,
        active_sess.generation,
        &displaced,
    );
    let telemetry = SharedPeerTelemetry::new(negotiated);
    register_peer_telemetry_lane(
        &peer_telemetry,
        peer_id,
        lane_id,
        active_sess.generation,
        telemetry.clone(),
        &displaced,
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClientLane {
            record: Box::new(record),
            lane_role,
            port_sender: lane_role.carries_downlink_data().then_some(port_sender),
            keep_companion,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;
    write_framed(&mut control, &s_conf_buf[..fs.bytes]).await?;

    let (ctrl_r, ctrl_w) = control.into_split();
    let deliver_ftx = fabric_tx.clone();
    if negotiated.is_some_and(|n| n.use_quic_datagram) {
        session_runner::run_quic_datagram_session(
            ctrl_r,
            ctrl_w,
            dg_tx,
            dg_rx,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    } else {
        session_runner::run_stream_session(
            ctrl_r,
            ctrl_w,
            pipeline,
            crypto,
            vport,
            move |packet| {
                let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
            },
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    finish_server_lane_cleanup(
        &sessions,
        &peer_cancels,
        &peer_telemetry,
        &fabric_tx,
        peer_id,
        lane_id,
        active_sess.generation,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_https_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_tls: Arc<l2tunnel_https::ServerTls>,
    h2_cfg: l2tunnel_https::Config,
    allowlist: Arc<MemberAllowlist>,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let setup_deadline = tokio::time::Instant::now() + handshake_timeout;
    let sess = l2tunnel_https::server_full(stream, &server_tls, &allowlist, h2_cfg, setup_deadline)
        .await?;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let tls_member = info.member;
    let session_id = SessionId(info.session_id);

    let m1 = read_framed(&mut h2_io, MAX_INITIATION_BYTES + 64).await?;
    let now_micros = 100u64;
    let deadline = Time(
        now_micros
            .saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x88; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut responder = HubResponder::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(**server_secret)),
        Time(now_micros),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
    let ssrc = SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1));
    let mut resolved_peer: Option<HubPeerId> = None;
    let mut negotiated: Option<HubNegotiatedProfile> = None;
    responder
        .read_initiation(Time(now_micros + 1), &m1, |client_noise, init_payload| {
            let offer = if init_payload.is_empty() {
                None
            } else if init_payload.len() == HUB_CLIENT_OFFER_BYTES
                || init_payload.len() == HUB_CLIENT_OFFER_V2_BYTES
            {
                Some(HubClientOffer::decode(init_payload).ok()?)
            } else {
                return None;
            };
            let reg = registry.read().ok()?;
            let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
            if !reg.verify_member_binding(record.id, tls_member) {
                return None;
            }
            let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                let psks_guard = peer_psks.read().ok()?;
                let raw = psks_guard.get(&record.id)?;
                Some(Psk::new(Zeroizing::new(**raw)))
            } else {
                None
            };
            let neg = if let Some(ref cli_offer) = offer {
                Some(HubNegotiatedProfile::negotiate(
                    Some(cli_offer),
                    &transport_policy,
                    record.quotas.max_bps,
                    ActiveCarrier::HttpsH2,
                    None,
                )?)
            } else {
                None
            };
            let debug_info = make_assigned_debug_info(record, cid, ssrc, neg);
            let meta = debug_info.encode().ok()?;
            let policy_digest = policy_digest_from_metadata(&meta);
            resolved_peer = Some(record.id);
            negotiated = neg;
            Some(PeerAdmission {
                psk,
                policy_digest,
                response_metadata: meta,
            })
        })
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;

    let peer_id = resolved_peer
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown peer"))?;
    let mut m2_buf = [0u8; 512];
    let f2 = responder
        .write_response(Time(now_micros + 2), &mut m2_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut h2_io, &m2_buf[..f2.bytes]).await?;

    let c_conf = read_framed(&mut h2_io, 256).await?;
    responder
        .read_confirmation(Time(now_micros + 3), &c_conf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let mut s_conf_buf = [0u8; 256];
    let fs = responder
        .write_confirmation(Time(now_micros + 4), &mut s_conf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let est = responder
        .finish_with_confirmation(Time(now_micros + 5))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let suite = negotiated.map_or(HubProtectionSuite::OuterTransportOnly, |n| n.protection);
    let record = registry
        .read()
        .ok()
        .and_then(|r| r.get(peer_id).cloned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer removed"))?;
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(
        mode.packet_layer(),
        negotiated,
        0,
        false,
        record.quotas.max_bps,
    )?;
    let lane_role = pipeline.lane_role();
    let lane_id = lane_role.lane_id();
    let port_cap = record
        .quotas
        .max_port_queue_packets
        .max(HUB_PORT_QUEUE_CAPACITY)
        .clamp(64, 4096);
    let (vport, handle) = virtual_port_pair(mode.packet_layer(), port_cap)?;
    let port_sender = handle.sender_clone();

    let (active_sess, displaced, keep_companion) = {
        let mut guard = sessions
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?;
        let (sess, disp) = guard
            .activate_lane(
                peer_id,
                lane_role,
                cid,
                ssrc,
                ActiveCarrier::HttpsH2,
                HubLaneTransportChannel::for_negotiated(
                    ActiveCarrier::HttpsH2,
                    negotiated.as_ref(),
                ),
                remote_addr,
                now_micros,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let companion = guard.peer_lanes(peer_id).len() > 1;
        (sess, disp, companion)
    };
    let generation = active_sess.generation;
    let cancel_rx =
        register_peer_cancel_lane(&peer_cancels, peer_id, lane_id, generation, &displaced);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    register_peer_telemetry_lane(
        &peer_telemetry,
        peer_id,
        lane_id,
        generation,
        telemetry.clone(),
        &displaced,
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let _ = fabric_tx
        .send(FabricCommand::AttachClientLane {
            record: Box::new(record),
            lane_role,
            port_sender: lane_role.carries_downlink_data().then_some(port_sender),
            keep_companion,
            ready: ready_tx,
        })
        .await;
    let _ = ready_rx.await;

    write_framed(&mut h2_io, &s_conf_buf[..fs.bytes]).await?;

    let deliver_ftx = fabric_tx.clone();
    let (reader, writer) = tokio::io::split(h2_io);
    session_runner::run_stream_session(
        reader,
        writer,
        pipeline,
        crypto,
        vport,
        move |packet| {
            let _ = deliver_ftx.try_send(FabricCommand::ClientPacket { peer_id, packet });
        },
        telemetry,
        None,
        shutdown,
        Some(cancel_rx),
    )
    .await;

    finish_server_lane_cleanup(
        &sessions,
        &peer_cancels,
        &peer_telemetry,
        &fabric_tx,
        peer_id,
        lane_id,
        generation,
    )
    .await;
    Ok(())
}
