//! Obfuscated UDP socket dispatch and admission.

use super::*;

pub(super) async fn run_udp_obfs_demux_loop(
    socket: Arc<UdpSocket>,
    obfs: Arc<l2tunnel_security::udp_obfs::UdpObfs>,
    admission: Admission,
    sessions: Arc<Mutex<SessionTable>>,
    udp_stats: Arc<HubUdpStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let origin = Instant::now();
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut obfs_cache =
        Handshakes::<Pending>::new(&socket, &udp_stats, &sessions, admission.timeout);
    let mut seen_m1 = SeenM1Cache::default();
    let mut workers = Workers {
        socket: &socket,
        admission: &admission,
        sessions: &sessions,
        stats: &udp_stats,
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
                            let Ok((challenge, resp_body)) = admission.datagram(
                                Datagram::Obfs, request, &mut seen_m1, now_micros, payload,
                            ) else {
                                udp_stats.m1_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let Ok(m2_wire) = obfs_carrier::seal_obfs_handshake(&obfs, &resp_body) else {
                                continue;
                            };
                            obfs_cache.respond(request, m2_wire, Pending {
                                challenge, transport: Transport::Obfs(Arc::clone(&obfs)),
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
