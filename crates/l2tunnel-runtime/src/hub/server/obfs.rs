//! Obfuscated UDP socket dispatch and admission.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_udp_obfs_demux_loop(
    socket: Arc<UdpSocket>,
    obfs: Arc<l2tunnel_security::udp_obfs::UdpObfs>,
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
    struct PendingObfsHandshake {
        responder: HubResponder,
        peer_id: HubPeerId,
        cid: SessionCid,
        ssrc: SessionSsrc,
        remote_addr: SocketAddr,
        negotiated: Option<HubNegotiatedProfile>,
        m1_digest: [u8; 32],
        m2_wire: Vec<u8>,
        created: Instant,
    }

    let origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut pending: HashMap<[u8; 16], PendingObfsHandshake> = HashMap::new();
    let mut completed: HashMap<[u8; 16], CompletedUdpConfirmation> = HashMap::new();
    let mut seen_m1 = SeenM1Cache::default();
    let mut active_by_cid: HashMap<u64, UdpPeerHandle> = HashMap::new();
    let mut active_by_peer: HashMap<(HubPeerId, HubLaneId), UdpPeerHandle> = HashMap::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(1));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = sweep.tick() => {
                let before = pending.len();
                pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                let expired = before.saturating_sub(pending.len());
                if expired > 0 {
                    udp_stats.handshakes_expired.fetch_add(expired as u64, Ordering::Relaxed);
                }
                completed.retain(|_, c| c.created.elapsed() < handshake_timeout);
            }
            recv_res = socket.recv_from(&mut rx_buf) => {
                let Ok((n, src_addr)) = recv_res else {
                    continue;
                };
                udp_stats.rx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&udp_stats.rx_max_datagram_bytes, n);
                let now_micros = u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);

                let Some(opened) = obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n], &mut open_buf) else {
                    udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                match opened {
                    obfs_carrier::OpenedObfsPacket::Data { cid, protected } => {
                        if let Some(handle) = active_by_cid.get(&cid) {
                            let _ = handle.ingress_tx.try_send((src_addr, protected.to_vec()));
                        } else {
                            udp_stats.rx_unknown_session.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    obfs_carrier::OpenedObfsPacket::Handshake(body) => {
                        pending.retain(|_, p| p.created.elapsed() < handshake_timeout);
                        completed.retain(|_, c| c.created.elapsed() < handshake_timeout);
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
                                    if socket.send_to(&existing.m2_wire, src_addr).await.is_ok() {
                                        udp_stats.m1_replayed.fetch_add(1, Ordering::Relaxed);
                                        udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                } else {
                                    udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                            let per_ip_count = pending
                                .values()
                                .filter(|p| p.remote_addr.ip() == src_addr.ip())
                                .count();
                            if completed.contains_key(&sess_bytes)
                                || pending.len() >= MAX_PENDING_HANDSHAKES_TOTAL
                                || per_ip_count >= MAX_PENDING_HANDSHAKES_PER_IP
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
                                    carrier: [0x66; 32],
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
                            let assigned_cid = SessionCid(u64::from_be_bytes(cid_raw).max(1));
                            let assigned_ssrc = SessionSsrc(u32::from_be_bytes(ssrc_raw).max(1));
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
                                            ActiveCarrier::UdpObfs,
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
                            let Ok(m2_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &resp_body) else {
                                continue;
                            };
                            if socket.send_to(&m2_wire, src_addr).await.is_ok() {
                                udp_stats.m2_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            pending.insert(
                                sess_bytes,
                                PendingObfsHandshake {
                                    responder,
                                    peer_id,
                                    cid: assigned_cid,
                                    ssrc: assigned_ssrc,
                                    remote_addr: src_addr,
                                    negotiated: negotiated_profile,
                                    m1_digest,
                                    m2_wire,
                                    created: Instant::now(),
                                },
                            );
                        } else if msg_kind == HUB_MSG_C_CONF {
                            udp_stats.c_conf_received.fetch_add(1, Ordering::Relaxed);
                            let c_conf_digest = policy_digest_from_metadata(payload);
                            if let Some(done) = completed.get(&sess_bytes) {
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
                            let Some(mut pend) = pending.remove(&sess_bytes) else {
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
                                    ActiveCarrier::UdpObfs,
                                    HubLaneTransportChannel::for_negotiated(
                                        ActiveCarrier::UdpObfs,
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
                                if let Some(old) =
                                    active_by_peer.remove(&(old_sess.peer_id, old_sess.lane_id))
                                {
                                    active_by_cid.remove(&old.cid.0);
                                }
                            }
                            if let Some(old) = active_by_peer.remove(&(peer_id, lane_id)) {
                                active_by_cid.remove(&old.cid.0);
                            }
                            let peer_handle = UdpPeerHandle {
                                peer_id,
                                lane_id,
                                cid: pend.cid,
                                ssrc: pend.ssrc,
                                ovpn_pid: 0,
                                ingress_tx,
                            };
                            active_by_cid.insert(pend.cid.0, peer_handle.clone());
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

                            let s_sock = Arc::clone(&socket);
                            let s_obfs = Arc::clone(&obfs);
                            let s_sess = Arc::clone(&sessions);
                            let s_cancels = Arc::clone(&peer_cancels);
                            let s_telem = Arc::clone(&peer_telemetry);
                            let s_stats = Arc::clone(&udp_stats);
                            let s_ftx = fabric_tx.clone();
                            let s_sd = shutdown.clone();
                            let cid_val = pend.cid.0;
                            tokio::spawn(async move {
                                let deliver_ftx = s_ftx.clone();
                                let deliver_stats = Arc::clone(&s_stats);
                                let tx_stats = Arc::clone(&s_stats);
                                let aerr = session_runner::run_udp_obfs_server_peer_session(
                                    s_sock,
                                    s_obfs,
                                    peer_id,
                                    generation,
                                    cid_val,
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
                                            deliver_stats
                                                .rx_forwarded_to_fabric
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    },
                                    move |wlen| {
                                        tx_stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                                        HubUdpStats::observe_max(&tx_stats.tx_max_datagram_bytes, wlen);
                                    },
                                    telemetry,
                                    origin,
                                    s_sd,
                                    cancel_rx,
                                )
                                .await;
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

                            let mut sconf_body = Vec::with_capacity(21 + fs.bytes);
                            sconf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                            sconf_body.push(HUB_MSG_S_CONF);
                            sconf_body.extend_from_slice(&sess_bytes);
                            sconf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                            if let Ok(s_conf_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &sconf_body) {
                                if socket.send_to(&s_conf_wire, src_addr).await.is_ok() {
                                    udp_stats.s_conf_sent.fetch_add(1, Ordering::Relaxed);
                                }
                                completed.insert(
                                    sess_bytes,
                                    CompletedUdpConfirmation {
                                        c_conf_digest,
                                        s_conf_wire,
                                        peer_id,
                                        lane_id,
                                        generation,
                                        remote_addr: src_addr,
                                        created: Instant::now(),
                                    },
                                );
                            }
                        } else {
                            udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}
