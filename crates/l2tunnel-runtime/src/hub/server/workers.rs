//! Shared transition from a pending UDP handshake to a registered peer.
//! Prepare the carrier response before publishing the worker and its routes.

use super::*;
use l2tunnel_security::udp_obfs::UdpObfs;

pub(super) enum Transport {
    Bare {
        cover: CoverConfig,
        client_cid: u64,
        carrier: ActiveCarrier,
    },
    OpenVpn {
        pid: u32,
        server_sid: [u8; 8],
        client_sid: [u8; 8],
    },
    Obfs(Arc<UdpObfs>),
}

impl Transport {
    pub fn openvpn_id(&self) -> Option<u32> {
        match self {
            Self::OpenVpn { pid, .. } => Some(*pid),
            _ => None,
        }
    }

    fn confirmation(
        &self,
        body: &[u8],
        scratch: &mut Vec<u8>,
    ) -> io::Result<(ActiveCarrier, Vec<u8>)> {
        match self {
            Self::Bare { cover, carrier, .. } => {
                scratch.resize(MAX_HUB_DATAGRAM, 0);
                let meta = PacketMeta {
                    phase: CoverPhase::Handshake,
                    packet_number: CoverPacketNumber(2),
                    media_timestamp: MediaTimestamp(2),
                };
                let n = cover
                    .encode(meta, body, scratch)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?;
                Ok((*carrier, scratch[..n].to_vec()))
            }
            Self::OpenVpn {
                server_sid,
                client_sid,
                ..
            } => {
                let mut wire = Vec::new();
                openvpn_carrier::encode_openvpn_handshake(
                    openvpn_carrier::OVPN_OP_CONTROL,
                    *server_sid,
                    Some((*client_sid, 1)),
                    1,
                    body,
                    &mut wire,
                )?;
                Ok((ActiveCarrier::OpenVpnLike, wire))
            }
            Self::Obfs(obfs) => Ok((
                ActiveCarrier::UdpObfs,
                obfs_carrier::seal_obfs_handshake(obfs, body)?,
            )),
        }
    }
}

pub(super) struct Pending {
    pub responder: HubResponder,
    pub peer_id: HubPeerId,
    pub cid: SessionCid,
    pub ssrc: SessionSsrc,
    pub negotiated: Option<HubNegotiatedProfile>,
    pub transport: Transport,
}

pub(super) struct Workers<'a> {
    pub socket: &'a Arc<UdpSocket>,
    pub registry: &'a SharedRegistry,
    pub mode: HubFabricMode,
    pub sessions: &'a Arc<Mutex<SessionTable>>,
    pub stats: &'a Arc<HubUdpStats>,
    pub fabric_tx: &'a mpsc::Sender<FabricCommand>,
    pub origin: Instant,
    pub shutdown: watch::Receiver<bool>,
    pub routes: DatagramRoutes,
    pub scratch: Vec<u8>,
}

impl Workers<'_> {
    pub async fn confirm(
        &mut self,
        cache: &mut Handshakes<'_, Pending>,
        request: HandshakeRequest,
        payload: &[u8],
        now: u64,
    ) {
        let Some(pending) = cache.confirm(request).await else {
            return;
        };
        match self.activate(pending, request, payload, now).await {
            Ok((wire, key)) => cache.complete(request, wire, key).await,
            Err(_) => {
                self.stats.c_conf_rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn activate(
        &mut self,
        pending: Pending,
        request: HandshakeRequest,
        payload: &[u8],
        now_micros: u64,
    ) -> io::Result<(Vec<u8>, LaneKey)> {
        let Pending {
            mut responder,
            peer_id,
            cid,
            ssrc,
            negotiated,
            transport,
        } = pending;
        let time = Time(now_micros);
        responder
            .read_confirmation(time, payload)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let mut buf = [0u8; 256];
        let fs = responder
            .write_confirmation(time, &mut buf)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let mut root = responder
            .finish_with_confirmation(time)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .root;
        let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
        let crypto = HubDataCrypto::from_root(&mut root, suite)?;
        let record = self
            .registry
            .read()
            .ok()
            .and_then(|r| r.get(peer_id).cloned())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let mut pipeline = HubSessionPipeline::new_with_role(
            self.mode.packet_layer(),
            negotiated,
            now_micros,
            false,
            record.quotas.max_bps,
        )?;
        let body = request.response(HUB_MSG_S_CONF, &buf[..fs.bytes]);
        let (carrier, wire) = transport.confirmation(&body, &mut self.scratch)?;
        let remote_addr = request.source;
        let endpoint = LaneEndpoint {
            cid,
            ssrc,
            carrier,
            remote_addr,
            now_micros,
        };
        let (
            vport,
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        ) = register_lane(self.fabric_tx, record, &mut pipeline, endpoint).await?;
        let key = guard.key;
        let generation = key.generation;
        let mut bind = |ids: &[DatagramId]| {
            self.routes
                .bind(ids.iter().copied(), &cancel_rx, vport.capacity())
        };
        let ingress = match &transport {
            Transport::Bare { .. } => bind(&[DatagramId::Cid(cid.0), DatagramId::Ssrc(ssrc.0)]),
            Transport::OpenVpn { pid, .. } => bind(&[DatagramId::OpenVpn(*pid)]),
            Transport::Obfs(_) => bind(&[DatagramId::Cid(cid.0)]),
        };
        let socket = Arc::clone(self.socket);
        let sessions = Arc::clone(self.sessions);
        let stats = Arc::clone(self.stats);
        let origin = self.origin;
        let shutdown = self.shutdown.clone();
        let deliver =
            vport.server_delivery(key, self.fabric_tx.clone(), Some(Arc::clone(self.stats)));
        tokio::spawn(async move {
            let on_send = |wlen| {
                stats.tx_datagrams.fetch_add(1, Ordering::Relaxed);
                HubUdpStats::observe_max(&stats.tx_max_datagram_bytes, wlen);
            };
            let (cover_errors, aead_errors) = match transport {
                Transport::Bare {
                    cover, client_cid, ..
                } => {
                    session_runner::run_udp_server_peer_session(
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
                        ingress,
                        sessions,
                        deliver,
                        |app, lcid, pcid, ssrc| cover_for_session(app, lcid, pcid, ssrc, ssrc).ok(),
                        on_send,
                        telemetry,
                        origin,
                        shutdown,
                        cancel_rx,
                    )
                    .await
                }
                Transport::OpenVpn { pid, .. } => {
                    session_runner::run_openvpn_server_peer_session(
                        socket,
                        peer_id,
                        generation,
                        pid,
                        pipeline,
                        crypto,
                        remote_addr,
                        vport,
                        ingress,
                        sessions,
                        deliver,
                        on_send,
                        telemetry,
                        origin,
                        shutdown,
                        cancel_rx,
                    )
                    .await
                }
                Transport::Obfs(obfs) => (
                    0,
                    session_runner::run_udp_obfs_server_peer_session(
                        socket,
                        obfs,
                        peer_id,
                        generation,
                        cid.0,
                        pipeline,
                        crypto,
                        remote_addr,
                        vport,
                        ingress,
                        sessions,
                        deliver,
                        on_send,
                        telemetry,
                        origin,
                        shutdown,
                        cancel_rx,
                    )
                    .await,
                ),
            };
            if cover_errors != 0 {
                stats
                    .rx_cover_decode_errors
                    .fetch_add(cover_errors, Ordering::Relaxed);
            }
            if aead_errors != 0 {
                stats
                    .rx_aead_open_errors
                    .fetch_add(aead_errors, Ordering::Relaxed);
            }
            drop(guard);
        });
        Ok((wire, key))
    }
}
