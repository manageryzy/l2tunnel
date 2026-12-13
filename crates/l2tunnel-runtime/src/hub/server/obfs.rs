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
    let origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut obfs_cache =
        Handshakes::<Pending>::new(&socket, &udp_stats, &sessions, handshake_timeout);
    let mut seen_m1 = SeenM1Cache::default();
    let mut workers = Workers {
        socket: &socket,
        registry: &registry,
        mode,
        sessions: &sessions,
        stats: &udp_stats,
        fabric_tx: &fabric_tx,
        origin,
        shutdown: shutdown.clone(),
        routes: DatagramRoutes::default(),
        scratch: Vec::new(),
    };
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
                        workers.routes.forward(DatagramId::Cid(cid), src_addr, protected, &udp_stats);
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
                            let resp_body = request.response(HUB_MSG_M2,&m2_buf[..f2.bytes]);
                            let Ok(m2_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &resp_body) else {
                                continue;
                            };
                            obfs_cache.respond(request, m2_wire, Pending {
                                responder,
                                peer_id,
                                cid: assigned_cid,
                                ssrc: assigned_ssrc,
                                negotiated: negotiated_profile,
                                transport: Transport::Obfs(Arc::clone(&obfs)),
                            }).await;
                        } else if msg_kind == HUB_MSG_C_CONF {
                            let request = HandshakeRequest::new(sess_bytes, src_addr, payload);
                            workers.confirm(&mut obfs_cache, request, payload, now_micros).await;
                        } else {
                            udp_stats.rx_peek_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}
