//! Single and paired setup, socket protection and client lifetime.

use super::*;

mod deadline;
mod https;
mod obfs;
mod openvpn;
mod quic;
mod tls;
mod udp;

use deadline::{Budget, PendingLane};
use https::connect_hub_https;
use obfs::connect_hub_udp_obfs;
use openvpn::connect_hub_openvpn;
use quic::connect_hub_quic;
use tls::connect_hub_tcp;
use udp::{connect_hub_udp, connect_hub_udp_inner};

impl HubClient {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        assigned: AssignedDebugInfo,
        port_handle: FabricPortHandle,
        carrier: ActiveCarrier,
        remote: SocketAddr,
        telemetry: SharedPeerTelemetry,
        cmd_tx: mpsc::Sender<HubClientCommand>,
        is_udp: bool,
        shutdown_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    ) -> Self {
        let cid = assigned.assigned_cid;
        let ssrc = assigned.assigned_ssrc;
        Self {
            assigned,
            port_handle,
            primary: HubClientLaneMeta {
                update_lock: Arc::new(tokio::sync::Mutex::new(())),
                carrier,
                remote,
                cid,
                ssrc,
                telemetry,
                cmd_tx,
                is_udp,
                shutdown_tx,
            },
            secondary: None,
            task,
            secondary_task: None,
        }
    }

    /// Connect and authenticate to a multi-client [`HubServer`], returning the verified
    /// read-only [`AssignedDebugInfo`] (forced VNI, domain ID, VRF, IP, isolation).
    pub async fn connect(config: HubClientConfig) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::connect_inner(config, None).await
        }
        #[cfg(not(unix))]
        {
            Self::connect_inner(config, ()).await
        }
    }

    /// Connect and authenticate to a multi-client [`HubServer`], protecting every
    /// outer UDP/TCP/QUIC socket via `protector` before sending or connecting
    /// (used on Android for `VpnService.protect()`).
    #[cfg(unix)]
    pub async fn connect_with_socket_protector(
        config: HubClientConfig,
        protector: Option<HubSocketProtector>,
    ) -> io::Result<Self> {
        Self::connect_inner(config, protector).await
    }

    /// Connect an opt-in paired two-connection Hub session for one logical peer:
    /// - `uplink` establishes Lane 0 (`PairedUplink`: authoritative control + client->hub user data).
    /// - `downlink` establishes Lane 1 (`PairedDownlink`: hub->client user data).
    ///
    /// Both outer connections authenticate as the same peer and receive the exact same
    /// server-assigned peer ID, IP, VRF, domain, and forced VNI placement, failing closed if
    /// the server disables paired lanes (`allow_paired_lanes == false`) or returns mismatched
    /// assignments. Both lanes share one setup deadline measured from the start of
    /// the call, using the shorter of their configured handshake timeouts.
    pub async fn connect_pair(
        uplink: HubClientConfig,
        downlink: HubClientConfig,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::connect_pair_inner(uplink, downlink, None).await
        }
        #[cfg(not(unix))]
        {
            Self::connect_pair_inner(uplink, downlink, ()).await
        }
    }

    /// Connect an opt-in paired two-connection Hub session with socket protection (`VpnService.protect()`).
    #[cfg(unix)]
    pub async fn connect_pair_with_socket_protector(
        uplink: HubClientConfig,
        downlink: HubClientConfig,
        protector: Option<HubSocketProtector>,
    ) -> io::Result<Self> {
        Self::connect_pair_inner(uplink, downlink, protector).await
    }

    async fn connect_pair_inner(
        uplink: HubClientConfig,
        downlink: HubClientConfig,
        protector: MaybeProtector,
    ) -> io::Result<Self> {
        if uplink.layer != downlink.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "paired hub uplink and downlink must share the same packet layer",
            ));
        }
        let budget = Budget::new(uplink.handshake_timeout.min(downlink.handshake_timeout))?;
        budget
            .connect(Self::open_pair(uplink, downlink, protector, budget))
            .await
    }

    async fn open_pair(
        mut uplink: HubClientConfig,
        mut downlink: HubClientConfig,
        protector: MaybeProtector,
        budget: Budget,
    ) -> io::Result<Self> {
        let mut up_offer = uplink
            .transport_offer
            .unwrap_or_else(|| HubClientOffer::for_carrier(uplink.carrier.active_carrier()));
        up_offer.lane_role = HubLaneRole::PairedUplink;
        up_offer.capabilities |= l2tunnel_hub::capabilities::PAIRED_LANES;
        uplink.transport_offer = Some(up_offer);

        let mut dn_offer = downlink
            .transport_offer
            .unwrap_or_else(|| HubClientOffer::for_carrier(downlink.carrier.active_carrier()));
        dn_offer.lane_role = HubLaneRole::PairedDownlink;
        dn_offer.capabilities |= l2tunnel_hub::capabilities::PAIRED_LANES;
        downlink.transport_offer = Some(dn_offer);

        #[cfg(unix)]
        let up_protector = protector.clone();
        #[cfg(not(unix))]
        let up_protector = ();

        let up_client = Self::open_lane(uplink, up_protector, budget).await?;
        let up_pending = PendingLane::new(&up_client);
        let dn_client = match Self::open_lane(downlink, protector, budget).await {
            Ok(c) => c,
            Err(err) => {
                up_client.close().await;
                return Err(err);
            }
        };

        let dn_pending = PendingLane::new(&dn_client);
        let up_role = up_client
            .assigned
            .negotiated
            .map_or(HubLaneRole::FullDuplex, |n| n.lane_role);
        let dn_role = dn_client
            .assigned
            .negotiated
            .map_or(HubLaneRole::FullDuplex, |n| n.lane_role);
        if up_role != HubLaneRole::PairedUplink || dn_role != HubLaneRole::PairedDownlink {
            up_client.close().await;
            dn_client.close().await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hub server did not negotiate paired directional lanes",
            ));
        }
        let consistent = up_client.assigned.peer_id == dn_client.assigned.peer_id
            && up_client.assigned.forced_vni == dn_client.assigned.forced_vni
            && up_client.assigned.domain_id == dn_client.assigned.domain_id
            && up_client.assigned.vrf_id == dn_client.assigned.vrf_id
            && up_client.assigned.assigned_ipv4 == dn_client.assigned.assigned_ipv4
            && up_client.assigned.assigned_ipv6 == dn_client.assigned.assigned_ipv6
            && up_client.assigned.isolated == dn_client.assigned.isolated;
        if !consistent {
            up_client.close().await;
            dn_client.close().await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "paired hub lanes returned inconsistent peer assignments",
            ));
        }
        let port_handle =
            match FabricPortHandle::combine_paired(up_client.port_handle, dn_client.port_handle) {
                Ok(h) => h,
                Err(err) => {
                    let _ = up_client.primary.shutdown_tx.send(true);
                    let _ = dn_client.primary.shutdown_tx.send(true);
                    let _ = up_client.task.await;
                    let _ = dn_client.task.await;
                    return Err(err);
                }
            };
        up_pending.commit();
        dn_pending.commit();
        Ok(Self {
            assigned: up_client.assigned,
            port_handle,
            primary: up_client.primary,
            secondary: Some(dn_client.primary),
            task: up_client.task,
            secondary_task: Some(dn_client.task),
        })
    }

    /// Connect a bare-UDP Hub client with an injectable post-handshake send seam and
    /// explicit [`HubUdpFlowRecoveryConfig`] (for deterministic transient send-error tests).
    pub async fn connect_udp_with_sender<S>(
        config: HubClientConfig,
        send_wire: S,
        recovery_cfg: HubUdpFlowRecoveryConfig,
    ) -> io::Result<Self>
    where
        S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize> + Send + 'static,
    {
        let HubClientCarrier::Udp { remote, appearance } = config.carrier else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connect_udp_with_sender requires HubClientCarrier::Udp",
            ));
        };
        #[cfg(unix)]
        let protector: MaybeProtector = None;
        #[cfg(not(unix))]
        let protector: MaybeProtector = ();
        let budget = Budget::new(config.handshake_timeout)?;
        budget
            .connect(connect_hub_udp_inner(
                config.layer,
                remote,
                appearance,
                config.noise_profile,
                config.client_noise_secret,
                config.server_noise_public,
                config.psk,
                config.member_pkcs8,
                config.handshake_timeout,
                config.transport_offer,
                protector,
                send_wire,
                recovery_cfg,
            ))
            .await
    }

    async fn connect_inner(config: HubClientConfig, protector: MaybeProtector) -> io::Result<Self> {
        let budget = Budget::new(config.handshake_timeout)?;
        budget
            .connect(Self::open_lane(config, protector, budget))
            .await
    }

    async fn open_lane(
        mut config: HubClientConfig,
        protector: MaybeProtector,
        budget: Budget,
    ) -> io::Result<Self> {
        config.handshake_timeout = budget.remaining()?;
        match config.carrier {
            HubClientCarrier::Udp { remote, appearance } => {
                connect_hub_udp(
                    config.layer,
                    remote,
                    appearance,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::TcpTls {
                remote,
                tls,
                server_name,
            } => {
                connect_hub_tcp(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::Quic {
                remote,
                config: qcfg,
                server_name,
            } => {
                connect_hub_quic(
                    config.layer,
                    remote,
                    qcfg,
                    &server_name,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::OpenVpnLike { remote } => {
                connect_hub_openvpn(
                    config.layer,
                    remote,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::UdpObfs { remote, key } => {
                connect_hub_udp_obfs(
                    config.layer,
                    remote,
                    key,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::HttpsH2 {
                remote,
                tls,
                server_name,
                authority,
                path,
            } => {
                connect_hub_https(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    &authority,
                    &path,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
            HubClientCarrier::RawPacket {
                remote,
                tls,
                server_name,
                tls_like_cover,
                mark,
            } => {
                raw_listener::connect_hub_raw_packet(
                    config.layer,
                    remote,
                    tls,
                    &server_name,
                    tls_like_cover,
                    mark,
                    config.noise_profile,
                    config.client_noise_secret,
                    config.server_noise_public,
                    config.psk,
                    config.member_pkcs8,
                    config.handshake_timeout,
                    config.transport_offer,
                    protector,
                )
                .await
            }
        }
    }

    /// Read-only server-assigned debug info received encrypted inside Noise M2
    /// (shows `forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `peer_name`, `negotiated`).
    pub fn assigned_debug_info(&self) -> &AssignedDebugInfo {
        &self.assigned
    }

    /// Live local peer CSR telemetry snapshot (merged across paired outer lanes when paired).
    pub fn metrics(&self) -> HubPeerMetrics {
        match &self.secondary {
            Some(sec) => {
                merge_lane_metrics(self.primary.telemetry.metrics(), sec.telemetry.metrics())
            }
            None => self.primary.telemetry.metrics(),
        }
    }

    /// Current live negotiated transport profile (updated dynamically on live tuning / record switch).
    pub fn negotiated_profile(&self) -> Option<HubNegotiatedProfile> {
        self.primary.telemetry.negotiated()
    }

    /// Explicit control/uplink/downlink lane bindings and live states (`active`/`interrupted`/`unbound`).
    pub fn lane_binding(&self) -> HubPeerBindingSnapshot {
        build_client_binding_snapshot(
            self.assigned.peer_id,
            &self.primary,
            self.secondary.as_ref(),
        )
    }

    /// Recorded typed termination of the primary session, if exited.
    pub fn termination(&self) -> Option<HubSessionTermination> {
        self.primary.telemetry.termination()
    }

    /// Recorded typed termination of the paired downlink lane, if paired and exited.
    pub fn downlink_termination(&self) -> Option<HubSessionTermination> {
        self.secondary
            .as_ref()
            .and_then(|s| s.telemetry.termination())
    }

    /// Live bare-UDP same-flow transient send-error recovery snapshot.
    pub fn flow_recovery(&self) -> HubUdpFlowRecoverySnapshot {
        self.primary.telemetry.flow_recovery()
    }

    /// Send an Ethernet or IP packet through the authenticated hub session.
    pub fn send_packet(&self, packet: Vec<u8>) -> bool {
        self.port_handle.try_send_to_client(packet)
    }

    /// Receive the next packet delivered by the server hub.
    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.port_handle.recv_from_client().await
    }

    /// Batch receive up to `limit` packets delivered by the server hub.
    pub async fn recv_many_packets(&mut self, buf: &mut Vec<Vec<u8>>, limit: usize) -> usize {
        self.port_handle.recv_many_from_client(buf, limit).await
    }

    /// Trigger a live UDP source-port rebind (simulating client NAT roaming) for UDP clients.
    pub async fn roam_udp_socket(&self, new_bind: SocketAddr) -> io::Result<()> {
        self.control().roam_udp_socket(new_bind).await
    }

    /// Live-tune FEC ratio, LZ4 compression, internal/path MTU, and wire rate budget
    /// without reconnecting or dropping in-flight Swift state.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_tune(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
        timeout: Duration,
    ) -> io::Result<HubNegotiatedProfile> {
        self.control()
            .live_tune(
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                timeout,
            )
            .await
    }

    /// Request independent live send and receive wire rate budgets (in bits/s).
    pub async fn set_rate_budget(
        &self,
        send_rate_bps: u64,
        receive_rate_bps: u64,
        timeout: Duration,
    ) -> io::Result<(u64, u64)> {
        self.control()
            .set_rate_budget(send_rate_bps, receive_rate_bps, timeout)
            .await
    }

    /// Live-switch the active cataloged record family (`Direct`, `SwiftArq`, `SwiftFec`,
    /// `Aligned`, `Packed`) and per-direction logical MUX layout within this established session.
    pub async fn switch_record_profile(
        &self,
        spec: HubRecordProfileSpec,
        timeout: Duration,
    ) -> io::Result<(u32, HubNegotiatedProfile)> {
        self.control().switch_record_profile(spec, timeout).await
    }

    /// Query remote Hub server CSR metrics for this peer over the authenticated in-band control channel.
    pub async fn request_remote_meters(&self, timeout: Duration) -> io::Result<HubPeerMetrics> {
        self.control().request_remote_meters(timeout).await
    }

    /// Switch active UDP cover appearance (`quic-like` <-> `media-like` <-> `tls-like`) live without reconnecting.
    pub async fn switch_udp_cover(
        &self,
        appearance: Appearance,
        timeout: Duration,
    ) -> io::Result<()> {
        self.control().switch_udp_cover(appearance, timeout).await
    }

    /// Execute an in-band tunnel ping test (`count` probes) without touching TUN/TAP.
    pub async fn tunnel_ping(
        &self,
        count: u32,
        timeout: Duration,
    ) -> io::Result<HubTunnelPingResult> {
        self.control().tunnel_ping(count, timeout).await
    }

    /// Execute an in-band tunnel speed test (`upload = true` or `download = false`) without touching TUN/TAP.
    pub async fn tunnel_speed_test(
        &self,
        upload: bool,
        duration: Duration,
        timeout: Duration,
    ) -> io::Result<HubTunnelSpeedResult> {
        self.control()
            .tunnel_speed_test(upload, duration, timeout)
            .await
    }

    /// Explicitly interrupt only the paired downlink lane while keeping control + uplink alive.
    pub fn interrupt_downlink(&self) -> io::Result<()> {
        self.control().interrupt_downlink()
    }

    /// Return a cloneable live control & telemetry handle for concurrent API/UI operations.
    pub fn control(&self) -> HubClientControl {
        HubClientControl {
            assigned: Arc::new(self.assigned.clone()),
            primary: self.primary.clone(),
            secondary: self.secondary.clone(),
        }
    }

    /// Await natural termination of the primary session task without forcing shutdown first,
    /// cleaning up any paired secondary lane and returning the typed [`HubSessionTermination`].
    pub async fn wait_for_termination(self) -> HubSessionTermination {
        let _ = self.task.await;
        if let Some(sec) = &self.secondary {
            let _ = sec.shutdown_tx.send(true);
        }
        if let Some(sec_task) = self.secondary_task {
            let _ = sec_task.await;
        }
        self.primary
            .telemetry
            .termination()
            .unwrap_or(HubSessionTermination {
                reason: HubSessionExitReason::PeerClosed,
                since_last_authenticated_rx_micros: 0,
                session_uptime_micros: 0,
            })
    }

    /// Close this client session cleanly and return its recorded [`HubSessionTermination`].
    pub async fn close_with_reason(self) -> HubSessionTermination {
        let _ = self.primary.shutdown_tx.send(true);
        if let Some(sec) = &self.secondary {
            let _ = sec.shutdown_tx.send(true);
        }
        let _ = self.task.await;
        if let Some(sec_task) = self.secondary_task {
            let _ = sec_task.await;
        }
        self.primary
            .telemetry
            .termination()
            .unwrap_or(HubSessionTermination {
                reason: HubSessionExitReason::Shutdown,
                since_last_authenticated_rx_micros: 0,
                session_uptime_micros: 0,
            })
    }

    /// Close this client session cleanly.
    pub async fn close(self) {
        let _ = self.close_with_reason().await;
    }
}
