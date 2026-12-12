//! UDP and OpenVPN packet dispatch, admission and idempotent confirmation.

use super::*;

#[allow(clippy::too_many_arguments)]
fn spawn_udp_peer_worker(
    socket: Arc<UdpSocket>,
    peer_id: HubPeerId,
    generation: u64,
    cover: CoverConfig,
    cid: SessionCid,
    client_cid: u64,
    ssrc: SessionSsrc,
    pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    remote_addr: SocketAddr,
    vport: VirtualPort,
    ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    telemetry: SharedPeerTelemetry,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    clock_origin: Instant,
    shutdown: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let lane_id = pipeline.lane_role().lane_id();
        let deliver_fabric_tx = fabric_tx.clone();
        let deliver_stats = Arc::clone(&udp_stats);
        let tx_stats = Arc::clone(&udp_stats);
        let (cover_errs, aead_errs) = session_runner::run_udp_server_peer_session(
            socket,
            peer_id,
            generation,
            cover,
            cid,
            client_cid,
            ssrc,
            pipeline,
            crypto,
            remote_addr,
            vport,
            ingress_rx,
            Arc::clone(&sessions),
            move |packet| {
                if deliver_fabric_tx
                    .try_send(FabricCommand::ClientPacket { peer_id, packet })
                    .is_ok()
                {
                    deliver_stats
                        .rx_forwarded_to_fabric
                        .fetch_add(1, Ordering::Relaxed);
                }
            },
            |app, lcid, pcid, ssrc_val| cover_for_session(app, lcid, pcid, ssrc_val, ssrc_val).ok(),
            move |wlen| {
                tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
            },
            telemetry,
            clock_origin,
            shutdown,
            cancel,
        )
        .await;
        if cover_errs > 0 {
            udp_stats
                .rx_cover_decode_errors
                .fetch_add(cover_errs, Ordering::Relaxed);
        }
        if aead_errs > 0 {
            udp_stats
                .rx_aead_open_errors
                .fetch_add(aead_errs, Ordering::Relaxed);
        }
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
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_udp_demux_loop(
    socket: Arc<UdpSocket>,
    mode: HubFabricMode,
    noise_profile: NoiseProfile,
    transport_policy: HubServerTransportPolicy,
    server_secret: Arc<Zeroizing<[u8; 32]>>,
    server_pub: PeerKey,
    registry: SharedRegistry,
    peer_psks: SharedPeerPsks,
    sessions: Arc<Mutex<SessionTable>>,
    peer_cancels: PeerCancelMap,
    peer_telemetry: PeerTelemetryMap,
    udp_stats: Arc<HubUdpStats>,
    fabric_tx: mpsc::Sender<FabricCommand>,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let clock_origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut pending: BTreeMap<[u8; 16], PendingUdpHandshake> = BTreeMap::new();
    let mut completed: BTreeMap<[u8; 16], CompletedUdpConfirmation> = BTreeMap::new();
    let mut pending_ovpn: BTreeMap<[u8; 16], PendingOpenVpnHandshake> = BTreeMap::new();
    let mut completed_ovpn: BTreeMap<[u8; 16], CompletedUdpConfirmation> = BTreeMap::new();
    let mut seen_m1 = SeenM1Cache::default();
    let mut ovpn_wire_buf = Vec::with_capacity(2048);
    // Lock-free local demux tables owned exclusively by the demux loop (zero SessionTable lock per packet!).
    let mut active_by_peer: BTreeMap<(HubPeerId, HubLaneId), UdpPeerHandle> = BTreeMap::new();
    let mut active_by_cid: HashMap<u64, UdpPeerHandle> = HashMap::new();
    let mut active_by_ssrc: HashMap<u32, UdpPeerHandle> = HashMap::new();
    let mut active_by_ovpn_pid: HashMap<u32, UdpPeerHandle> = HashMap::new();

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut rx_buf) => {
                let Ok((first_len, first_src)) = recv_res else {
                    continue;
                };
                // Drain up to 64 ready UDP datagrams per readiness event!
                let mut cur_len = first_len;
                let mut cur_src = first_src;
                for batch_idx in 0..64 {
                    if batch_idx > 0 {
                        match socket.try_recv_from(&mut rx_buf) {
                            Ok((n, s)) => {
                                cur_len = n;
                                cur_src = s;
                            }
                            Err(_) => break,
                        }
                    }
                    let len = cur_len;
                    let src_addr = cur_src;
                    udp_stats.rx_datagrams.fetch_add(1, Ordering::Relaxed);
                    HubUdpStats::observe_max(&udp_stats.rx_max_datagram_bytes, len);
                    let now_micros = u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
                    let datagram = &rx_buf[..len];
                    let Some(PeekedUdpCover {
                        appearance,
                        phase,
                        dst_cid: cid_opt,
                        src_cid: src_cid_opt,
                        ssrc: ssrc_opt,
                    }) = peek_udp_cover(datagram)
                    else {
                        // Answer bare RFC 8489 STUN Binding Requests (`0x0001` with FINGERPRINT
                        // and no payload attribute) so `stun-like` clients complete a standard
                        // bidirectional `0x0001 <-> 0x0101` transaction on the exact 5-tuple.
                        if l2tunnel_cover::stun::is_stun_packet(datagram) {
                            if let Ok(decoded) = l2tunnel_cover::stun::decode_message(datagram)
                                && decoded.has_fingerprint
                                && decoded.msg_type == l2tunnel_cover::stun::MSG_BINDING_REQUEST
                                && decoded.payload.is_none()
                            {
                                let mapped = match src_addr {
                                    SocketAddr::V4(v4) => l2tunnel_cover::stun::MappedAddr::V4(
                                        v4.ip().octets(),
                                        v4.port(),
                                    ),
                                    SocketAddr::V6(v6) => {
                                        if let Some(ip4) = v6.ip().to_ipv4_mapped() {
                                            l2tunnel_cover::stun::MappedAddr::V4(
                                                ip4.octets(),
                                                v6.port(),
                                            )
                                        } else {
                                            l2tunnel_cover::stun::MappedAddr::V6(
                                                v6.ip().octets(),
                                                v6.port(),
                                            )
                                        }
                                    }
                                };
                                let mut stun_resp =
                                    [0u8; l2tunnel_cover::stun::BARE_RESPONSE_V6_BYTES];
                                if let Ok(rn) = l2tunnel_cover::stun::encode_bare_binding_response(
                                    decoded.transaction_id,
                                    mapped,
                                    &mut stun_resp,
                                ) {
                                    let _ = socket.try_send_to(&stun_resp[..rn], src_addr);
                                }
                            }
                            continue;
                        }
                        // Also demux OpenVPN-like (`P_CONTROL_HARD_RESET_CLIENT_V2`, `P_CONTROL_V1`, `P_DATA_V2`)
                        // on the exact same shared UDP socket!
                        if let Some(ovpn) = openvpn_carrier::peek_openvpn_udp(datagram) {
                            match ovpn {
                                openvpn_carrier::PeekedOpenVpn::Data { peer_id24, .. } => {
                                    if let Some(handle) = active_by_ovpn_pid.get(&peer_id24) {
                                        if handle.ingress_tx.try_send((src_addr, datagram.to_vec())).is_err()
                                            && handle.ingress_tx.is_closed()
                                        {
                                            let cid_rm = handle.cid.0;
                                            let ssrc_rm = handle.ssrc.0;
                                            let opid_rm = handle.ovpn_pid;
                                            let pid_rm = handle.peer_id;
                                            let lane_rm = handle.lane_id;
                                            active_by_cid.remove(&cid_rm);
                                            active_by_ssrc.remove(&ssrc_rm);
                                            active_by_ovpn_pid.remove(&opid_rm);
                                            active_by_peer.remove(&(pid_rm, lane_rm));
                                        }
                                    } else {
                                        udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                openvpn_carrier::PeekedOpenVpn::Ack { .. } => {
                                    // Standard OpenVPN P_ACK_V1 acknowledging P_CONTROL_HARD_RESET_SERVER_V2.
                                }
                                openvpn_carrier::PeekedOpenVpn::Handshake {
                                    opcode,
                                    sender_sid,
                                    body,
                                } => {
                                    // Stateless standard 14-byte empty P_CONTROL_HARD_RESET_CLIENT_V2 ->
                                    // 26-byte empty P_CONTROL_HARD_RESET_SERVER_V2 prelude (< 2x size,
                                    // zero allocated state). Legacy non-empty 0x38 M1 remains accepted below.
                                    if opcode == openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2
                                        && body.is_empty()
                                        && datagram.len() == 14
                                    {
                                        if let Ok(reset_sid) = random_bytes::<8>()
                                            && openvpn_carrier::encode_openvpn_handshake(
                                                openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2,
                                                reset_sid,
                                                Some((sender_sid, 0)),
                                                0,
                                                &[],
                                                &mut ovpn_wire_buf,
                                            )
                                            .is_ok()
                                        {
                                            let _ = socket.send_to(&ovpn_wire_buf, src_addr).await;
                                        }
                                        continue;
                                    }
                                    pending_ovpn.retain(|_, p| p.created.elapsed() < handshake_timeout);
                                    completed_ovpn.retain(|_, c| c.created.elapsed() < handshake_timeout);
                                    if body.len() < 21 || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC {
                                        udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    let msg_kind = body[4];
                                    let mut sess_bytes = [0u8; 16];
                                    sess_bytes.copy_from_slice(&body[5..21]);
                                    let payload = &body[21..];
                                    if msg_kind == HUB_MSG_M1 {
                                        udp_stats.m1_received.fetch_add(1, Ordering::Relaxed);
                                        let m1_digest = policy_digest_from_metadata(payload);
                                        if let Some(existing) = pending_ovpn.get(&sess_bytes) {
                                            if existing.m1_digest == m1_digest
                                                && existing.remote_addr == src_addr
                                            {
                                                if socket.send_to(&existing.m2_wire, src_addr).await.is_ok() {
                                                    udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                                    udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                                }
                                            } else {
                                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            continue;
                                        }
                                        if completed_ovpn.contains_key(&sess_bytes)
                                            || pending_ovpn.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                                        {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let session_id = SessionId(sess_bytes);
                                        let deadline = Time(now_micros.saturating_add(
                                            u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000),
                                        ));
                                        let hub_cfg = HubConfig {
                                            profile: noise_profile,
                                            binding: HubBinding {
                                                session: session_id,
                                                configuration: [0x42; 32],
                                                carrier: [0x55; 32],
                                                outer: [0x24; 32],
                                            },
                                            deadline,
                                        };
                                        let mut rng = RingEntropy(SystemRandom::new());
                                        let Ok(mut responder) = HubResponder::new(
                                            hub_cfg,
                                            LocalSecret::new(Zeroizing::new(**server_secret)),
                                            Time(now_micros),
                                            &mut rng,
                                        ) else {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        };
                                        let Ok(cid_raw) = random_bytes::<8>() else { continue; };
                                        let Ok(ssrc_raw) = random_bytes::<4>() else { continue; };
                                        let Ok(server_sid) = random_bytes::<8>() else { continue; };
                                        let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                                        let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));
                                        let ovpn_pid = openvpn_carrier::ovpn_peer_id24(assigned_ssrc.0);
                                        let mut resolved_peer: Option<HubPeerId> = None;
                                        let mut negotiated_profile: Option<HubNegotiatedProfile> = None;
                                        let mut parsed_offer: Option<HubClientOffer> = None;
                                        let read_res = responder.read_initiation(
                                            Time(now_micros),
                                            payload,
                                            |client_noise, init_payload| {
                                                let offer = decode_udp_offer(init_payload)?;
                                                let reg = registry.read().ok()?;
                                                let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
                                                let mut mem_bytes = [0u8; 32];
                                                mem_bytes.copy_from_slice(&init_payload[..32]);
                                                let member = MemberPublicKey(mem_bytes);
                                                if !reg.verify_member_binding(record.id, member) {
                                                    return None;
                                                }
                                                let transcript = member_transcript(session_id, client_noise, server_pub);
                                                if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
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
                                                        ActiveCarrier::OpenVpnLike,
                                                        None,
                                                    )?)
                                                } else {
                                                    None
                                                };
                                                let debug_info = make_assigned_debug_info(
                                                    record,
                                                    assigned_cid,
                                                    assigned_ssrc,
                                                    neg,
                                                );
                                                let meta = debug_info.encode().ok()?;
                                                let policy_digest = policy_digest_from_metadata(&meta);
                                                resolved_peer = Some(record.id);
                                                negotiated_profile = neg;
                                                parsed_offer = offer;
                                                Some(PeerAdmission {
                                                    psk,
                                                    policy_digest,
                                                    response_metadata: meta,
                                                })
                                            },
                                        );
                                        if read_res.is_err() {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let Some(peer_id) = resolved_peer else {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        };
                                        if !seen_m1.check_and_record(
                                            peer_id,
                                            parsed_offer.as_ref(),
                                            m1_digest,
                                            transport_policy.udp_replay_window_secs,
                                            transport_policy.require_m1_timestamp,
                                            unix_now_secs(),
                                        ) {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let mut m2_buf = [0u8; 512];
                                        let Ok(f2) = responder.write_response(Time(now_micros), &mut m2_buf) else {
                                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        };
                                        let mut resp_body = Vec::with_capacity(21 + f2.bytes);
                                        resp_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                                        resp_body.push(HUB_MSG_M2);
                                        resp_body.extend_from_slice(&sess_bytes);
                                        resp_body.extend_from_slice(&m2_buf[..f2.bytes]);
                                        let (m2_opcode, m2_ack_id, m2_pkt_id) =
                                            if opcode == openvpn_carrier::OVPN_OP_CONTROL {
                                                (openvpn_carrier::OVPN_OP_CONTROL, 1, 1)
                                            } else {
                                                (openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2, 0, 0)
                                            };
                                        if openvpn_carrier::encode_openvpn_handshake(
                                            m2_opcode,
                                            server_sid,
                                            Some((sender_sid, m2_ack_id)),
                                            m2_pkt_id,
                                            &resp_body,
                                            &mut ovpn_wire_buf,
                                        )
                                        .is_ok()
                                        {
                                            let m2_wire = ovpn_wire_buf.clone();
                                            if socket.send_to(&m2_wire, src_addr).await.is_ok() {
                                                udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                            }
                                            pending_ovpn.insert(
                                                sess_bytes,
                                                PendingOpenVpnHandshake {
                                                    responder,
                                                    session_id,
                                                    peer_id,
                                                    cid: assigned_cid,
                                                    ssrc: assigned_ssrc,
                                                    ovpn_pid,
                                                    server_sid,
                                                    client_sid: sender_sid,
                                                    remote_addr: src_addr,
                                                    negotiated: negotiated_profile,
                                                    m1_digest,
                                                    m2_wire,
                                                    created: Instant::now(),
                                                },
                                            );
                                        }
                                    } else if msg_kind == HUB_MSG_C_CONF {
                                        udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                                        let c_conf_digest = policy_digest_from_metadata(payload);
                                        if let Some(done) = completed_ovpn.get(&sess_bytes) {
                                            if done.c_conf_digest == c_conf_digest
                                                && done.remote_addr == src_addr
                                                && socket.send_to(&done.s_conf_wire, src_addr).await.is_ok()
                                            {
                                                udp_stats.s_conf_replayed.fetch_add(1, Ordering::Relaxed);
                                                udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            continue;
                                        }
                                        let Some(mut pend) = pending_ovpn.remove(&sess_bytes) else {
                                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        };
                                        if pend.responder.read_confirmation(Time(now_micros), payload).is_err() {
                                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        let mut sconf_buf = [0u8; 256];
                                        let Ok(fs) = pend.responder.write_confirmation(Time(now_micros), &mut sconf_buf) else {
                                            continue;
                                        };
                                        let Ok(est) = pend.responder.finish_with_confirmation(Time(now_micros)) else {
                                            continue;
                                        };
                                        let mut root = est.root;
                                        let suite = pend
                                            .negotiated
                                            .map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
                                        let Ok(crypto) = HubDataCrypto::from_root(&mut root, suite) else {
                                            continue;
                                        };
                                        let Some(record) = registry
                                            .read()
                                            .ok()
                                            .and_then(|r| r.get(pend.peer_id).cloned())
                                        else {
                                            continue;
                                        };
                                        let Ok(pipeline) = HubSessionPipeline::new_with_role(
                                            mode.packet_layer(),
                                            pend.negotiated,
                                            now_micros,
                                            false,
                                            record.quotas.max_bps,
                                        ) else {
                                            continue;
                                        };
                                        let lane_role = pipeline.lane_role();
                                        let lane_id = lane_role.lane_id();
                                        let port_cap = record
                                            .quotas
                                            .max_port_queue_packets
                                            .max(HUB_PORT_QUEUE_CAPACITY)
                                            .clamp(64, 4096);
                                        let Ok((vport, handle)) = virtual_port_pair(mode.packet_layer(), port_cap) else {
                                            continue;
                                        };
                                        let port_sender = handle.sender_clone();
                                        let (active_sess, displaced, keep_companion) = match sessions.lock() {
                                            Ok(mut guard) => match guard.activate_lane(
                                                pend.peer_id,
                                                lane_role,
                                                pend.cid,
                                                pend.ssrc,
                                                ActiveCarrier::OpenVpnLike,
                                                HubLaneTransportChannel::for_negotiated(
                                                    ActiveCarrier::OpenVpnLike,
                                                    pend.negotiated.as_ref(),
                                                ),
                                                src_addr,
                                                now_micros,
                                            ) {
                                                Ok((s, disp)) => {
                                                    let companion = guard.peer_lanes(pend.peer_id).len() > 1;
                                                    (s, disp, companion)
                                                }
                                                Err(_) => continue,
                                            },
                                            Err(_) => continue,
                                        };
                                        let peer_id = pend.peer_id;
                                        let generation = active_sess.generation;
                                        let cancel_rx = register_peer_cancel_lane(
                                            &peer_cancels,
                                            peer_id,
                                            lane_id,
                                            generation,
                                            &displaced,
                                        );
                                        let telemetry = SharedPeerTelemetry::new(pend.negotiated);
                                        register_peer_telemetry_lane(
                                            &peer_telemetry,
                                            peer_id,
                                            lane_id,
                                            generation,
                                            telemetry.clone(),
                                            &displaced,
                                        );
                                        let (ingress_tx, ingress_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(port_cap);
                                        for old_sess in &displaced {
                                            if let Some(old) = active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id)) {
                                                active_by_cid.remove(&old.cid.0);
                                                active_by_ssrc.remove(&old.ssrc.0);
                                                active_by_ovpn_pid.remove(&old.ovpn_pid);
                                            }
                                        }
                                        if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                                            active_by_cid.remove(&old.cid.0);
                                            active_by_ssrc.remove(&old.ssrc.0);
                                            active_by_ovpn_pid.remove(&old.ovpn_pid);
                                        }
                                        let peer_handle = UdpPeerHandle {
                                            peer_id,
                                            lane_id,
                                            cid: pend.cid,
                                            ssrc: pend.ssrc,
                                            ovpn_pid: pend.ovpn_pid,
                                            ingress_tx,
                                        };
                                        active_by_ovpn_pid.insert(pend.ovpn_pid, peer_handle.clone());
                                        active_by_peer.insert((peer_id, lane_id), peer_handle);

                                        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                                        let _ = fabric_tx
                                            .send(FabricCommand::AttachClientLane {
                                                record: Box::new(record),
                                                lane_role,
                                                port_sender: lane_role
                                                    .carries_downlink_data()
                                                    .then_some(port_sender),
                                                keep_companion,
                                                ready: ready_tx,
                                            })
                                            .await;
                                        let _ = ready_rx.await;

                                        // Spawn OpenVPN-like per-peer worker.
                                        let s_sock = Arc::clone(&socket);
                                        let s_sess = Arc::clone(&sessions);
                                        let s_cancels = Arc::clone(&peer_cancels);
                                        let s_telem = Arc::clone(&peer_telemetry);
                                        let s_stats = Arc::clone(&udp_stats);
                                        let s_ftx = fabric_tx.clone();
                                        let s_sd = shutdown.clone();
                                        let ovpn_pid = pend.ovpn_pid;
                                        tokio::spawn(async move {
                                            let deliver_ftx = s_ftx.clone();
                                            let deliver_stats = Arc::clone(&s_stats);
                                            let tx_stats = Arc::clone(&s_stats);
                                            let (cerr, aerr) = session_runner::run_openvpn_server_peer_session(
                                                s_sock,
                                                peer_id,
                                                generation,
                                                ovpn_pid,
                                                pipeline,
                                                crypto,
                                                src_addr,
                                                vport,
                                                ingress_rx,
                                                Arc::clone(&s_sess),
                                                move |packet| {
                                                    if deliver_ftx
                                                        .try_send(FabricCommand::ClientPacket { peer_id, packet })
                                                        .is_ok()
                                                    {
                                                        deliver_stats.rx_forwarded_to_fabric.fetch_add(1, Ordering::Relaxed);
                                                    }
                                                },
                                                move |wlen| {
                                                    tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                                                    HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
                                                },
                                                telemetry,
                                                clock_origin,
                                                s_sd,
                                                cancel_rx,
                                            )
                                            .await;
                                            if cerr > 0 {
                                                s_stats.rx_cover_decode_errors.fetch_add(cerr, Ordering::Relaxed);
                                            }
                                            if aerr > 0 {
                                                s_stats.rx_aead_open_errors.fetch_add(aerr, Ordering::Relaxed);
                                            }
                                            finish_server_lane_cleanup(
                                                &s_sess,
                                                &s_cancels,
                                                &s_telem,
                                                &s_ftx,
                                                peer_id,
                                                lane_id,
                                                generation,
                                            )
                                            .await;
                                        });

                                        let mut conf_body = Vec::with_capacity(21 + fs.bytes);
                                        conf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                                        conf_body.push(HUB_MSG_S_CONF);
                                        conf_body.extend_from_slice(&pend.session_id.0);
                                        conf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                                        if openvpn_carrier::encode_openvpn_handshake(
                                            openvpn_carrier::OVPN_OP_CONTROL,
                                            pend.server_sid,
                                            Some((pend.client_sid, 1)),
                                            1,
                                            &conf_body,
                                            &mut ovpn_wire_buf,
                                        )
                                        .is_ok()
                                        {
                                            let s_conf_wire = ovpn_wire_buf.clone();
                                            completed_ovpn.insert(
                                                sess_bytes,
                                                CompletedUdpConfirmation {
                                                    c_conf_digest,
                                                    s_conf_wire: s_conf_wire.clone(),
                                                    peer_id,
                                                    lane_id,
                                                    generation,
                                                    remote_addr: src_addr,
                                                    created: Instant::now(),
                                                },
                                            );
                                            if socket.send_to(&s_conf_wire, src_addr).await.is_ok() {
                                                udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };

                    if phase == CoverPhase::Established {
                        // Lock-free O(1) established UDP demux by CID or SSRC!
                        let handle_opt = if let Some(cid) = cid_opt {
                            active_by_cid.get(&cid)
                        } else if let Some(ssrc) = ssrc_opt {
                            active_by_ssrc.get(&ssrc)
                        } else {
                            None
                        };
                        if let Some(handle) = handle_opt {
                            if handle.ingress_tx.try_send((src_addr, datagram.to_vec())).is_err()
                                && handle.ingress_tx.is_closed()
                            {
                                let cid_rm = handle.cid.0;
                                let ssrc_rm = handle.ssrc.0;
                                let pid_rm = handle.peer_id;
                                let lane_rm = handle.lane_id;
                                active_by_cid.remove(&cid_rm);
                                active_by_ssrc.remove(&ssrc_rm);
                                active_by_peer.remove(&(pid_rm, lane_rm));
                            }
                        } else {
                            udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    // Handshake phase: prune stale pending & confirmation-replay entries first.
                    let before_pending = pending.len();
                    pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                    let expired = before_pending.saturating_sub(pending.len());
                    if expired > 0 {
                        udp_stats
                            .handshakes_expired
                            .fetch_add(u64::try_from(expired).unwrap_or(u64::MAX), Ordering::Relaxed);
                    }
                    completed.retain(|_, c| c.created.elapsed() < handshake_timeout);

                    let bootstrap_cover = match cover_for_session(appearance, 0, 0, 0, 0) {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    let hs_cover = match cover_for_session(
                        appearance,
                        cid_opt.unwrap_or(0),
                        src_cid_opt.unwrap_or(0),
                        0,
                        ssrc_opt.unwrap_or(0),
                    ) {
                        Ok(c) => c,
                        Err(_) => bootstrap_cover,
                    };
                    let Ok(decoded) = hs_cover.decode(datagram) else {
                        udp_stats.rx_cover_decode_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let body = decoded.protected;
                    if body.len() < 21 || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC {
                        udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let msg_kind = body[4];
                    let mut sess_bytes = [0u8; 16];
                    sess_bytes.copy_from_slice(&body[5..21]);
                    let payload = &body[21..];

                    if msg_kind == HUB_MSG_M1 {
                        udp_stats.m1_received.fetch_add(1, Ordering::Relaxed);
                        let m1_digest = policy_digest_from_metadata(payload);
                        if let Some(existing) = pending.get(&sess_bytes) {
                            if existing.m1_digest == m1_digest && existing.remote_addr == src_addr {
                                match socket.send_to(&existing.m2_wire, src_addr).await {
                                    Ok(_) => {
                                        udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                        udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                        HubUdpStats::observe_max(
                                            &udp_stats.tx_max_datagram_bytes,
                                            existing.m2_wire.len(),
                                        );
                                    }
                                    Err(_) => {
                                        udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            } else {
                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        if completed.contains_key(&sess_bytes) {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let per_ip_pending = pending
                            .values()
                            .filter(|p| p.remote_addr.ip() == src_addr.ip())
                            .count();
                        if pending.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                            || per_ip_pending >= MAX_PENDING_HANDSHAKES_PER_IP
                            || payload.len() < 12
                        {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let client_cid = u64::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                            payload[6], payload[7],
                        ]);
                        let client_ssrc =
                            u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                        let m1_bytes = &payload[12..];
                        let session_id = SessionId(sess_bytes);
                        let deadline = Time(now_micros.saturating_add(
                            u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000),
                        ));
                        let hub_cfg = HubConfig {
                            profile: noise_profile,
                            binding: HubBinding {
                                session: session_id,
                                configuration: [0x42; 32],
                                carrier: [appearance as u8; 32],
                                outer: [0x24; 32],
                            },
                            deadline,
                        };
                        let mut rng = RingEntropy(SystemRandom::new());
                        let Ok(mut responder) = HubResponder::new(
                            hub_cfg,
                            LocalSecret::new(Zeroizing::new(**server_secret)),
                            Time(now_micros),
                            &mut rng,
                        ) else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        let Ok(cid_raw) = random_bytes::<8>() else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Ok(ssrc_raw) = random_bytes::<4>() else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                        let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));

                        let mut resolved_peer: Option<HubPeerId> = None;
                        let mut negotiated_profile: Option<HubNegotiatedProfile> = None;
                        let mut parsed_offer: Option<HubClientOffer> = None;
                        let carrier_kind = active_carrier_for_appearance(appearance);
                        let read_res = responder.read_initiation(
                            Time(now_micros),
                            m1_bytes,
                            |client_noise, init_payload| {
                                // Legacy v0.3.0 sends exact 96 bytes (`MemberPub[32] || Sig[64]`);
                                // upgraded clients append a 36-byte v1 or 52-byte v2 `HubClientOffer` (`L2HC`).
                                let offer = decode_udp_offer(init_payload)?;
                                let reg = registry.read().ok()?;
                                let record = reg.lookup_by_noise(NoiseKey(client_noise.0))?;
                                let mut mem_bytes = [0u8; 32];
                                mem_bytes.copy_from_slice(&init_payload[..32]);
                                let member = MemberPublicKey(mem_bytes);
                                if !reg.verify_member_binding(record.id, member) {
                                    return None;
                                }
                                let transcript = member_transcript(session_id, client_noise, server_pub);
                                if verify_signature(member, &transcript, &init_payload[32..96]).is_err() {
                                    return None;
                                }
                                let psk = if matches!(noise_profile, NoiseProfile::IkPsk2) {
                                    let psks_guard = peer_psks.read().ok()?;
                                    let raw = psks_guard.get(&record.id)?;
                                    Some(Psk::new(Zeroizing::new(**raw)))
                                } else {
                                    None
                                };
                                let mut effective_policy = transport_policy;
                                if let Some(mtu) = observed_ipv4_route_mtu(src_addr) {
                                    effective_policy.max_path_mtu = effective_policy
                                        .max_path_mtu
                                        .min(mtu)
                                        .max(l2tunnel_hub::MIN_HUB_MTU);
                                }
                                let neg = if let Some(ref cli_offer) = offer {
                                    Some(HubNegotiatedProfile::negotiate(
                                        Some(cli_offer),
                                        &effective_policy,
                                        record.quotas.max_bps,
                                        carrier_kind,
                                        None,
                                    )?)
                                } else {
                                    None
                                };
                                let debug_info =
                                    make_assigned_debug_info(record, assigned_cid, assigned_ssrc, neg);
                                let meta = debug_info.encode().ok()?;
                                let policy_digest = policy_digest_from_metadata(&meta);
                                resolved_peer = Some(record.id);
                                negotiated_profile = neg;
                                parsed_offer = offer;
                                Some(PeerAdmission {
                                    psk,
                                    policy_digest,
                                    response_metadata: meta,
                                })
                            },
                        );
                        if read_res.is_err() {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let Some(peer_id) = resolved_peer else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if !seen_m1.check_and_record(
                            peer_id,
                            parsed_offer.as_ref(),
                            m1_digest,
                            transport_policy.udp_replay_window_secs,
                            transport_policy.require_m1_timestamp,
                            unix_now_secs(),
                        ) {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let mut m2_buf = [0u8; 512];
                        let Ok(f2) = responder.write_response(Time(now_micros), &mut m2_buf) else {
                            udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let mut resp_body = Vec::with_capacity(21 + f2.bytes);
                        resp_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                        resp_body.push(HUB_MSG_M2);
                        resp_body.extend_from_slice(&sess_bytes);
                        resp_body.extend_from_slice(&m2_buf[..f2.bytes]);

                        let reply_cover = match cover_for_session(
                            appearance,
                            assigned_cid.0,
                            client_cid,
                            assigned_ssrc.0,
                            client_ssrc,
                        ) {
                            Ok(c) => c,
                            Err(_) => {
                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        let meta = PacketMeta {
                            phase: CoverPhase::Handshake,
                            packet_number: CoverPacketNumber(1),
                            media_timestamp: MediaTimestamp(1),
                        };
                        if let Ok(n) = reply_cover.encode(meta, &resp_body, &mut wire_buf) {
                            let m2_wire = wire_buf[..n].to_vec();
                            match socket.send_to(&m2_wire, src_addr).await {
                                Ok(_) => {
                                    udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                    HubUdpStats::observe_max(&udp_stats.tx_max_datagram_bytes, n);
                                }
                                Err(_) => {
                                    udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            pending.insert(
                                sess_bytes,
                                PendingUdpHandshake {
                                    responder,
                                    session_id,
                                    peer_id,
                                    appearance,
                                    cid: assigned_cid,
                                    ssrc: assigned_ssrc,
                                    client_cid,
                                    remote_addr: src_addr,
                                    negotiated: negotiated_profile,
                                    m1_digest,
                                    m2_wire,
                                    created: Instant::now(),
                                },
                            );
                        }
                    } else if msg_kind == HUB_MSG_C_CONF {
                        udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                        let c_conf_digest = policy_digest_from_metadata(payload);
                        if let Some(done) = completed.get(&sess_bytes) {
                            let still_active = sessions.lock().ok().is_some_and(|guard| {
                                guard
                                    .get_peer_lane(done.peer_id, done.lane_id)
                                    .is_some_and(|s| s.generation == done.generation)
                            });
                            if done.c_conf_digest == c_conf_digest
                                && done.remote_addr == src_addr
                                && still_active
                            {
                                match socket.send_to(&done.s_conf_wire, src_addr).await {
                                    Ok(_) => {
                                        udp_stats.s_conf_replayed.fetch_add(1, Ordering::Relaxed);
                                        udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                        HubUdpStats::observe_max(
                                            &udp_stats.tx_max_datagram_bytes,
                                            done.s_conf_wire.len(),
                                        );
                                    }
                                    Err(_) => {
                                        udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            } else {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        let Some(mut pend) = pending.remove(&sess_bytes) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if pend
                            .responder
                            .read_confirmation(Time(now_micros), payload)
                            .is_err()
                        {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let mut sconf_buf = [0u8; 256];
                        let Ok(fs) = pend
                            .responder
                            .write_confirmation(Time(now_micros), &mut sconf_buf)
                        else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Ok(est) = pend.responder.finish_with_confirmation(Time(now_micros)) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let mut root = est.root;
                        let suite = pend
                            .negotiated
                            .map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
                        let Ok(crypto) = HubDataCrypto::from_root(&mut root, suite) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Some(record) = registry
                            .read()
                            .ok()
                            .and_then(|r| r.get(pend.peer_id).cloned())
                        else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let Ok(pipeline) = HubSessionPipeline::new_with_role(
                            mode.packet_layer(),
                            pend.negotiated,
                            now_micros,
                            false,
                            record.quotas.max_bps,
                        ) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let lane_role = pipeline.lane_role();
                        let lane_id = lane_role.lane_id();
                        let port_cap = record
                            .quotas
                            .max_port_queue_packets
                            .max(HUB_PORT_QUEUE_CAPACITY)
                            .clamp(64, 4096);
                        let Ok((vport, handle)) =
                            virtual_port_pair(mode.packet_layer(), port_cap)
                        else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let port_sender = handle.sender_clone();
                        let carrier = active_carrier_for_appearance(pend.appearance);
                        let (active_sess, displaced, keep_companion) = match sessions.lock() {
                            Ok(mut guard) => match guard.activate_lane(
                                pend.peer_id,
                                lane_role,
                                pend.cid,
                                pend.ssrc,
                                carrier,
                                HubLaneTransportChannel::for_negotiated(
                                    carrier,
                                    pend.negotiated.as_ref(),
                                ),
                                src_addr,
                                now_micros,
                            ) {
                                Ok((s, disp)) => {
                                    let companion = guard.peer_lanes(pend.peer_id).len() > 1;
                                    (s, disp, companion)
                                }
                                Err(_) => {
                                    udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            },
                            Err(_) => {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        let Ok(sess_cover) = cover_for_session(
                            pend.appearance,
                            pend.cid.0,
                            pend.client_cid,
                            pend.ssrc.0,
                            pend.ssrc.0,
                        ) else {
                            udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let peer_id = pend.peer_id;
                        let generation = active_sess.generation;
                        let cancel_rx = register_peer_cancel_lane(
                            &peer_cancels,
                            peer_id,
                            lane_id,
                            generation,
                            &displaced,
                        );
                        let telemetry = SharedPeerTelemetry::new(pend.negotiated);
                        register_peer_telemetry_lane(
                            &peer_telemetry,
                            peer_id,
                            lane_id,
                            generation,
                            telemetry.clone(),
                            &displaced,
                        );
                        let (ingress_tx, ingress_rx) =
                            mpsc::channel::<(SocketAddr, Vec<u8>)>(port_cap);
                        for old_sess in &displaced {
                            if let Some(old) =
                                active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id))
                            {
                                active_by_cid.remove(&old.cid.0);
                                active_by_ssrc.remove(&old.ssrc.0);
                                active_by_ovpn_pid.remove(&old.ovpn_pid);
                            }
                        }
                        if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                            active_by_cid.remove(&old.cid.0);
                            active_by_ssrc.remove(&old.ssrc.0);
                            active_by_ovpn_pid.remove(&old.ovpn_pid);
                        }
                        let peer_handle = UdpPeerHandle {
                            peer_id,
                            lane_id,
                            cid: pend.cid,
                            ssrc: pend.ssrc,
                            ovpn_pid: openvpn_carrier::ovpn_peer_id24(pend.ssrc.0),
                            ingress_tx,
                        };
                        active_by_cid.insert(pend.cid.0, peer_handle.clone());
                        active_by_ssrc.insert(pend.ssrc.0, peer_handle.clone());
                        active_by_peer.insert((peer_id, lane_id), peer_handle);

                        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                        let _ = fabric_tx
                            .send(FabricCommand::AttachClientLane {
                                record: Box::new(record),
                                lane_role,
                                port_sender: lane_role
                                    .carries_downlink_data()
                                    .then_some(port_sender),
                                keep_companion,
                                ready: ready_tx,
                            })
                            .await;
                        let _ = ready_rx.await;
                        spawn_udp_peer_worker(
                            Arc::clone(&socket),
                            peer_id,
                            generation,
                            sess_cover,
                            pend.cid,
                            pend.client_cid,
                            pend.ssrc,
                            pipeline,
                            crypto,
                            src_addr,
                            vport,
                            ingress_rx,
                            Arc::clone(&sessions),
                            Arc::clone(&peer_cancels),
                            Arc::clone(&peer_telemetry),
                            telemetry,
                            Arc::clone(&udp_stats),
                            fabric_tx.clone(),
                            clock_origin,
                            shutdown.clone(),
                            cancel_rx,
                        );
                        let mut conf_body = Vec::with_capacity(21 + fs.bytes);
                        conf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                        conf_body.push(HUB_MSG_S_CONF);
                        conf_body.extend_from_slice(&pend.session_id.0);
                        conf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                        let meta = PacketMeta {
                            phase: CoverPhase::Handshake,
                            packet_number: CoverPacketNumber(2),
                            media_timestamp: MediaTimestamp(2),
                        };
                        if let Ok(n) = sess_cover.encode(meta, &conf_body, &mut wire_buf) {
                            let s_conf_wire = wire_buf[..n].to_vec();
                            completed.retain(|_, c| !(c.peer_id == peer_id && c.lane_id == lane_id));
                            if completed.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                                && let Some(oldest_key) = completed
                                    .iter()
                                    .min_by_key(|(_, v)| v.created)
                                    .map(|(k, _)| *k)
                            {
                                completed.remove(&oldest_key);
                            }
                            completed.insert(
                                sess_bytes,
                                CompletedUdpConfirmation {
                                    c_conf_digest,
                                    s_conf_wire: s_conf_wire.clone(),
                                    peer_id,
                                    lane_id,
                                    generation,
                                    remote_addr: src_addr,
                                    created: Instant::now(),
                                },
                            );
                            match socket.send_to(&s_conf_wire, src_addr).await {
                                Ok(_) => {
                                    udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                    HubUdpStats::observe_max(&udp_stats.tx_max_datagram_bytes, n);
                                }
                                Err(_) => {
                                    udp_stats.tx_send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
