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
        negotiated: Option<HubNegotiatedProfile>,
    }

    let origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut obfs_cache =
        Handshakes::<PendingObfsHandshake>::new(&socket, &udp_stats, &sessions, handshake_timeout);
    let mut seen_m1 = SeenM1Cache::default();
    let mut routes = DatagramRoutes::default();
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
                obfs_cache.expire(Instant::now());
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
                        routes.forward(DatagramId::Cid(cid), src_addr, protected, &udp_stats);
                    }
                    obfs_carrier::OpenedObfsPacket::Handshake(body) => {
                        if body.len() < 21 || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC {
                            udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let msg_kind = body[4];
                        let mut sess_bytes = [0u8; 16];
                        sess_bytes.copy_from_slice(&body[5..21]);
                        let payload = &body[21..];

                        if msg_kind == HUB_MSG_M1 {
                            let request = HandshakeRequest::new(sess_bytes, src_addr, payload);
                            if !obfs_cache.begin(request).await {
                                continue;
                            }
                            let m1_digest = request.digest;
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
                            obfs_cache.respond(request, m2_wire, PendingObfsHandshake {
                                responder,
                                peer_id,
                                cid: assigned_cid,
                                ssrc: assigned_ssrc,
                                negotiated: negotiated_profile,
                            }).await;
                        } else if msg_kind == HUB_MSG_C_CONF {
                            let request = HandshakeRequest::new(sess_bytes, src_addr, payload);
                            let Some(mut pend) = obfs_cache.confirm(request).await else {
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
                            let Ok(mut pipeline) = HubSessionPipeline::new_with_role(
                                mode.packet_layer(),
                                pend.negotiated,
                                now_micros,
                                false,
                                record.quotas.max_bps,
                            ) else {
                                continue;
                            };
                            let peer_id = pend.peer_id;
                            let endpoint = LaneEndpoint {
                                cid: pend.cid,
                                ssrc: pend.ssrc,
                                carrier: ActiveCarrier::UdpObfs,
                                remote_addr: src_addr,
                                now_micros,
                            };
                            let Ok((vport, RegisteredLane {guard, cancel_rx, telemetry})) =
                                register_lane(&fabric_tx, record, &mut pipeline, endpoint).await
                            else {
                                udp_stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let key = guard.key;
                            let generation = guard.key.generation;
                            let ingress_rx = routes.bind(
                                [DatagramId::Cid(pend.cid.0)],
                                &cancel_rx,
                                vport.capacity(),
                            );

                            let s_sock = Arc::clone(&socket);
                            let s_obfs = Arc::clone(&obfs);
                            let s_sess = Arc::clone(&sessions);
                            let s_stats = Arc::clone(&udp_stats);
                            let s_ftx = fabric_tx.clone();
                            let s_sd = shutdown.clone();
                            let cid_val = pend.cid.0;
                            tokio::spawn(async move {
                                let deliver = vport.server_delivery(guard.key, s_ftx.clone(), Some(Arc::clone(&s_stats)));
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
                                    deliver,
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
                                drop(guard);
                            });

                            let mut sconf_body = Vec::with_capacity(21 + fs.bytes);
                            sconf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
                            sconf_body.push(HUB_MSG_S_CONF);
                            sconf_body.extend_from_slice(&sess_bytes);
                            sconf_body.extend_from_slice(&sconf_buf[..fs.bytes]);
                            if let Ok(s_conf_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &sconf_body) {
                                obfs_cache.complete(request, s_conf_wire, key).await;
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
