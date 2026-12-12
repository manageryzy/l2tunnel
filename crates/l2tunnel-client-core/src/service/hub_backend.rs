//! Multi-client Hub v2 service backend (`hub-connect` & `hub-serve`) unified into
//! the daemon lifecycle, Local API v5 (`status`, `metrics`, `meters`, `tuning`,
//! `rate_budget`, `carrier_switch`, `tests`, `sessions`), and Desktop/CLI frontends.

use crate::carriers::CoverSession;
use crate::hub_config::{
    HUB_DEVICE_MTU, HUB_PATH_MTU, HubClientFileConfig, HubServerFileConfig, parse_fec_ratio,
};
use crate::local::tunnel_test::{Direction, PingResult, TestPhase, TestRequest, TestState};
use crate::local::{
    CarrierSwitchView, Compression, DeviceCounters, HubStatusSnapshot, LaneMetrics, Metrics,
    SessionState, Snapshot, TuningSetting, TuningView, WireCounters,
};
use l2tunnel::live_tuning::{Repair, Setting};
use l2tunnel_hub::{
    HubCompression, HubLaneState, HubMuxMapping, HubNegotiatedProfile, HubProtectionSuite,
};
use l2tunnel_meters::{Limits as MeterLimits, Table as MeterTable};
use l2tunnel_runtime::hub::{
    HubClientControl, HubPeerMetrics, HubServer, HubSessionTermination, HubSnapshot,
};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// Validated Hub client plan carried inside [`super::Prepared`].
#[derive(Clone, Debug)]
pub struct HubClientPlan {
    /// Directory used to resolve relative paths such as `tls_ca_der`.
    pub base_dir: PathBuf,
    /// Validated Hub client configuration (including any profile overrides).
    pub config: HubClientFileConfig,
}

/// Validated Hub server plan carried inside [`super::Prepared`].
#[derive(Clone, Debug)]
pub struct HubServerPlan {
    /// Directory used to resolve relative paths such as `tls_cert_der` / `tls_key_der`.
    pub base_dir: PathBuf,
    /// Validated Hub server configuration.
    pub config: HubServerFileConfig,
    /// Optional legacy Hub Unix control socket path (in addition to daemon Local API v5).
    pub control_socket: Option<PathBuf>,
}

/// Immutable observation snapshot for a running or terminated Hub client session.
#[derive(Clone, Debug)]
pub struct HubClientFrame {
    /// Live or terminal Hub status projection.
    pub status: HubStatusSnapshot,
    /// Last sampled peer metrics.
    pub metrics: HubPeerMetrics,
    /// Device read packets.
    pub device_read_packets: u64,
    /// Device written packets.
    pub device_written_packets: u64,
    /// Negotiated profile (if Hub v2).
    pub negotiated: Option<HubNegotiatedProfile>,
    /// Generation ordinal.
    pub generation: u64,
    /// Runtime uptime microseconds at sample time.
    pub elapsed_micros: u64,
    /// Service terminal marker.
    pub service_terminal: Option<super::Terminal>,
    /// Typed Hub session termination (idle timeout, device closure, peer close, I/O error, shutdown).
    pub termination: Option<HubSessionTermination>,
}

/// Immutable observation snapshot for a running or terminated Hub server session.
#[derive(Clone, Debug)]
pub struct HubServerFrame {
    /// Live or terminal Hub status projection.
    pub status: HubStatusSnapshot,
    /// Generation ordinal.
    pub generation: u64,
    /// Runtime uptime microseconds at sample time.
    pub elapsed_micros: u64,
    /// Service terminal marker.
    pub service_terminal: Option<super::Terminal>,
}

/// Build a sealed CSR [`MeterTable`] from [`HubPeerMetrics`] using the canonical
/// paths expected by Local API v5 (`metrics` and `meters_read`).
pub fn build_hub_meter_table(
    m: &HubPeerMetrics,
    device_read: u64,
    device_written: u64,
    elapsed_us: u64,
) -> MeterTable {
    let Ok(mut table) = MeterTable::new(MeterLimits::for_entries(64, 48)) else {
        return MeterTable::empty();
    };
    let _ = table.put_str("meta.sampled_us", elapsed_us);
    let _ = table.put_str("runtime.wire.hub.sent_packets", m.wire_tx_packets);
    let _ = table.put_str("runtime.wire.hub.sent_bytes", m.wire_tx_bytes);
    let _ = table.put_str("runtime.wire.hub.accepted_packets", m.wire_rx_packets);
    let _ = table.put_str("runtime.wire.hub.accepted_bytes", m.wire_rx_bytes);
    let _ = table.put_str("runtime.wire.hub.send_drops", m.tx_drops);
    let _ = table.put_str("runtime.wire.hub.received_packets", m.wire_rx_packets);
    let _ = table.put_str("runtime.wire.hub.receive_errors", m.rx_drops);
    let _ = table.put_str("runtime.wire.hub.rejected_packets", m.rx_drops);
    let _ = table.put_str("runtime.wire.hub.replay_rejections", m.swift_duplicates);
    let _ = table.put_str("runtime.device.read_packets", device_read.max(m.tx_packets));
    let _ = table.put_str(
        "runtime.device.written_packets",
        device_written.max(m.rx_packets),
    );
    let _ = table.put_str("runtime.device.oversize", 0);
    let _ = table.put_str("runtime.device.backpressure_drops", m.tx_drops);
    let _ = table.put_str("runtime.device.pending_packets", 0);
    let _ = table.put_str("runtime.device.pending_bytes", 0);
    let _ = table.put_str("swift.rtt_us", m.rtt_micros);
    let _ = table.put_str("swift.fec.sources", m.swift_sources);
    let _ = table.put_str("swift.fec.repairs", m.swift_repairs);
    let _ = table.put_str("swift.fec.retransmits", m.swift_retransmits);
    let _ = table.put_str("swift.fec.recovered", m.swift_recovered);
    let _ = table.put_str("swift.fec.duplicates", m.swift_duplicates);
    let _ = table.put_str("hub.tx.packets", m.tx_packets);
    let _ = table.put_str("hub.tx.bytes", m.tx_bytes);
    let _ = table.put_str("hub.rx.packets", m.rx_packets);
    let _ = table.put_str("hub.rx.bytes", m.rx_bytes);
    let _ = table.put_str("hub.rate_budget.bps", m.rate_budget_bps);
    let _ = table.put_str("hub.receive_rate_budget.bps", m.receive_rate_budget_bps);
    let _ = table.put_str("hub.mux.tx_channels", u64::from(m.tx_mux_channels.max(1)));
    let _ = table.put_str("hub.mux.rx_channels", u64::from(m.rx_mux_channels.max(1)));
    let _ = table.put_str("hub.mux.admitted_packets", m.mux_admitted_packets);
    let _ = table.put_str("hub.record.epoch", u64::from(m.record_epoch.max(1)));
    let _ = table.put_str("hub.mtu.device", u64::from(m.device_mtu));
    let _ = table.put_str("hub.mtu.path", u64::from(m.path_mtu));
    let _ = table.seal();
    table
}

fn format_fec(num: u16, den: u16) -> String {
    if num == 0 || den == 0 {
        "off".to_owned()
    } else {
        format!("{num}/{den}")
    }
}

fn format_mux_mapping(mapping: HubMuxMapping) -> &'static str {
    match mapping {
        HubMuxMapping::Crc32 => "crc32",
        HubMuxMapping::ConnectionRoundRobin => "connection-round-robin",
    }
}

fn format_protection(suite: HubProtectionSuite) -> &'static str {
    match suite {
        HubProtectionSuite::ChaCha20Poly1305 => "chacha20-poly1305",
        HubProtectionSuite::OuterTransportOnly => "outer-only",
        HubProtectionSuite::Aes128Ccm4 => "aes128-ccm4",
        HubProtectionSuite::ChaCha20Crc32c => "chacha20-crc32c",
        HubProtectionSuite::HmacSha256 => "hmac-sha256",
    }
}

/// Live multi-client Hub client backend owned by the daemon service.
pub(crate) struct HubClientBackend {
    control: HubClientControl,
    carrier: Mutex<String>,
    layer: String,
    remote: SocketAddr,
    local_label: String,
    generation: u64,
    started: Instant,
    cover_switches: AtomicU64,
    device_read_packets: AtomicU64,
    device_written_packets: AtomicU64,
    carrier_warnings: Vec<String>,
    test_state: Mutex<Option<TestState>>,
    test_abort: Mutex<Option<tokio::task::AbortHandle>>,
    next_test_id: AtomicU64,
    recorded_termination: Mutex<Option<HubSessionTermination>>,
}

/// Project a standalone Hub assignment onto the Local API v5 tuning controls.
pub fn hub_tuning_view(neg: Option<HubNegotiatedProfile>) -> TuningView {
    tuning_choices(neg, None, true)
}

/// Host and Android inspect the same active lanes, including interrupted pairs.
pub fn hub_control_tuning_view(control: Option<&HubClientControl>) -> TuningView {
    match control.and_then(HubClientControl::live_tuning_lanes) {
        Some((primary, secondary)) => tuning_choices(Some(primary), secondary, true),
        None => tuning_choices(
            control.and_then(HubClientControl::negotiated_profile),
            None,
            false,
        ),
    }
}

fn repair_ratio(num: u16, den: u16) -> Repair {
    if num == 0 || den == 0 {
        Repair::Off
    } else {
        Repair::Rate {
            numerator: u32::from(num),
            denominator: u32::from(den),
        }
    }
}

fn tuning_choices(
    neg: Option<HubNegotiatedProfile>,
    downlink: Option<HubNegotiatedProfile>,
    active: bool,
) -> TuningView {
    let current = neg.map(|n| Setting {
        repair: repair_ratio(n.fec_numerator, n.fec_denominator),
        device_mtu: n.device_mtu,
        path_mtu: n.path_mtu,
    });
    let mut choices = Vec::new();
    if let Some(p) = neg.filter(|p| active && HUB_PATH_MTU.contains(&p.path_mtu)) {
        for (num, den) in [(0, 8), (1, 8), (1, 4), (1, 3)] {
            for device_mtu in [1500, 4096, 9000, p.device_mtu] {
                if HUB_DEVICE_MTU.contains(&device_mtu)
                    && std::iter::once(p).chain(downlink).all(|lane| {
                        lane.allows_live_tune(
                            num,
                            den,
                            p.compression,
                            device_mtu,
                            p.path_mtu,
                            p.rate_budget_bps,
                        )
                    })
                {
                    choices.push(Setting {
                        repair: repair_ratio(num, den),
                        device_mtu,
                        path_mtu: p.path_mtu,
                    });
                }
            }
        }
    }
    let live = choices.iter().any(|choice| Some(*choice) != current);
    if !live {
        choices.clear();
    }
    TuningView::new(live, current, choices, None)
}

/// Validated Hub operations shared by the daemon and Android control sockets.
pub struct HubCommands<'a> {
    control: &'a HubClientControl,
}

impl<'a> HubCommands<'a> {
    /// Bind commands to one authenticated client generation.
    pub const fn new(control: &'a HubClientControl) -> Self {
        Self { control }
    }

    /// Change the active UDP control lane cover.
    pub async fn switch_carrier(&self, target: &str) -> Result<(), &'static str> {
        let appearance = CoverSession::hub(Some(self.control))
            .target(target)
            .ok_or("unsupported_carrier")?;
        self.control
            .switch_udp_cover(appearance, Duration::from_secs(5))
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut => "peer_timeout",
                io::ErrorKind::WouldBlock => "busy",
                io::ErrorKind::Unsupported => "unsupported_carrier",
                _ => "peer_refused",
            })
    }

    /// Apply the validated MTU and repair setting to the configured lanes.
    pub async fn apply_tuning(
        &self,
        wanted: &TuningSetting,
    ) -> Result<HubNegotiatedProfile, &'static str> {
        let Some(cur) = self.control.negotiated_profile() else {
            return Err("unsupported");
        };
        let (fec_num, fec_den) = parse_fec_ratio(&wanted.repair).map_err(|_| "invalid_setting")?;
        if !HUB_DEVICE_MTU.contains(&wanted.device_mtu) || !HUB_PATH_MTU.contains(&wanted.path_mtu)
        {
            return Err("invalid_setting");
        }
        self.control
            .live_tune(
                fec_num,
                fec_den,
                cur.compression,
                wanted.device_mtu,
                wanted.path_mtu,
                cur.rate_budget_bps,
                Duration::from_secs(5),
            )
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut => "peer_timeout",
                io::ErrorKind::WouldBlock => "busy",
                io::ErrorKind::Unsupported => "unsupported",
                _ => "peer_refused",
            })
    }

    /// Accept Local API byte rates and return peer-confirmed directional bit rates.
    pub async fn set_rate_budget(
        &self,
        send_rate_bytes_per_sec: u64,
        receive_rate_bytes_per_sec: u64,
    ) -> Result<(u64, u64), &'static str> {
        if self.control.negotiated_profile().is_none() {
            return Err("unsupported");
        }
        const MIN_BYTES_PER_SEC: u64 = 125_000; // 1 Mbps
        const MAX_BYTES_PER_SEC: u64 = 1_250_000_000; // 10 Gbps
        if !(MIN_BYTES_PER_SEC..=MAX_BYTES_PER_SEC).contains(&send_rate_bytes_per_sec)
            || !(MIN_BYTES_PER_SEC..=MAX_BYTES_PER_SEC).contains(&receive_rate_bytes_per_sec)
        {
            return Err("invalid_rate");
        }
        let send_bps = send_rate_bytes_per_sec * 8;
        let recv_bps = receive_rate_bytes_per_sec * 8;
        self.control
            .set_rate_budget(send_bps, recv_bps, Duration::from_secs(5))
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::Unsupported => "unsupported",
                io::ErrorKind::InvalidInput => "invalid_rate",
                io::ErrorKind::TimedOut => "peer_timeout",
                io::ErrorKind::WouldBlock => "busy",
                _ => "peer_refused",
            })
    }
}

impl HubClientBackend {
    pub(crate) fn new(
        control: HubClientControl,
        carrier: String,
        layer: String,
        remote: SocketAddr,
        local_label: String,
        generation: u64,
        carrier_warnings: Vec<String>,
    ) -> Self {
        Self {
            control,
            carrier: Mutex::new(carrier),
            layer,
            remote,
            local_label,
            generation,
            started: Instant::now(),
            cover_switches: AtomicU64::new(0),
            device_read_packets: AtomicU64::new(0),
            device_written_packets: AtomicU64::new(0),
            carrier_warnings,
            test_state: Mutex::new(None),
            test_abort: Mutex::new(None),
            next_test_id: AtomicU64::new(1),
            recorded_termination: Mutex::new(None),
        }
    }

    pub(crate) fn record_termination(&self, term: HubSessionTermination) {
        *self
            .recorded_termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(term);
    }

    pub(crate) fn termination(&self) -> Option<HubSessionTermination> {
        self.recorded_termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .or_else(|| self.control.termination())
    }

    pub(crate) fn record_device_read(&self, count: u64) {
        self.device_read_packets.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn record_device_written(&self, count: u64) {
        self.device_written_packets
            .fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn control(&self) -> HubClientControl {
        self.control.clone()
    }

    pub(crate) fn current_carrier(&self) -> String {
        self.carrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn hub_status(&self) -> HubStatusSnapshot {
        let info = self.control.assigned_debug_info();
        let neg = self.control.negotiated_profile();
        let m = self.control.metrics();
        let binding = self.control.lane_binding();
        let term = self.termination();
        let lane_state_str = |b: Option<l2tunnel_hub::HubLaneBinding>| {
            b.map_or(HubLaneState::Unbound, |l| l.state)
                .as_str()
                .to_owned()
        };
        HubStatusSnapshot {
            role: "hub-client".to_owned(),
            carrier: self.current_carrier(),
            layer: self.layer.clone(),
            local: self.local_label.clone(),
            peer: self.remote.to_string(),
            peer_name: Some(info.peer_name.clone()),
            peer_id: Some(info.peer_id.0),
            assigned_ipv4: info.assigned_ipv4.map(|ip| ip.to_string()),
            assigned_ipv6: info.assigned_ipv6.map(|ip| ip.to_string()),
            forced_vni: info.forced_vni.map(l2tunnel_vxlan::Vni::get),
            domain_id: info.domain_id.map(|d| d.0),
            vrf_id: Some(info.vrf_id),
            isolated: info.isolated,
            engine: Some(neg.map_or("legacy", |n| n.mode.as_str()).to_owned()),
            protection: Some(
                neg.map_or("chacha20-poly1305", |n| format_protection(n.protection))
                    .to_owned(),
            ),
            fec: neg.map(|n| format_fec(n.fec_numerator, n.fec_denominator)),
            quic_datagram: neg.is_some_and(|n| n.use_quic_datagram),
            device_mtu: neg.map_or(1500, |n| n.device_mtu),
            path_mtu: neg.map_or(1400, |n| n.path_mtu),
            rate_budget_bps: neg.map_or(0, |n| n.rate_budget_bps),
            receive_rate_budget_bps: neg.map_or(0, |n| n.receive_rate_budget_bps),
            outer_connections: Some(binding.active_outer_connections),
            tx_mux_channels: Some(neg.map_or(1, |n| n.tx_mux_channels)),
            rx_mux_channels: Some(neg.map_or(1, |n| n.rx_mux_channels)),
            mux_mapping: neg.map(|n| format_mux_mapping(n.mux_mapping).to_owned()),
            record_epoch: Some(m.record_epoch.max(1)),
            control_lane_state: Some(lane_state_str(binding.control_lane)),
            uplink_lane_state: Some(lane_state_str(binding.uplink_data_lane)),
            downlink_lane_state: Some(lane_state_str(binding.downlink_data_lane)),
            exit_reason: term.map(|t| t.reason.code().to_owned()),
            active_peers: 0,
            configured_peers: 0,
            carrier_warnings: self.carrier_warnings.clone(),
        }
    }

    pub(crate) fn observe(&self) -> HubClientFrame {
        let elapsed_micros = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        HubClientFrame {
            status: self.hub_status(),
            metrics: self.control.metrics(),
            device_read_packets: self.device_read_packets.load(Ordering::Relaxed),
            device_written_packets: self.device_written_packets.load(Ordering::Relaxed),
            negotiated: self.control.negotiated_profile(),
            generation: self.generation,
            elapsed_micros,
            service_terminal: None,
            termination: self.termination(),
        }
    }

    pub(crate) fn meters(&self) -> (Instant, Arc<MeterTable>) {
        let m = self.control.metrics();
        let elapsed_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let table = build_hub_meter_table(
            &m,
            self.device_read_packets.load(Ordering::Relaxed),
            self.device_written_packets.load(Ordering::Relaxed),
            elapsed_us,
        );
        (Instant::now(), Arc::new(table))
    }

    pub(crate) fn metrics_view(&self, sampled_ms: u64) -> Metrics {
        let m = self.control.metrics();
        let carrier = self.current_carrier();
        let elapsed_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let wire = WireCounters {
            sent_packets: m.wire_tx_packets,
            sent_bytes: m.wire_tx_bytes,
            accepted_packets: m.wire_rx_packets,
            accepted_bytes: m.wire_rx_bytes,
            send_drops: m.tx_drops,
            received_packets: m.wire_rx_packets,
            receive_errors: m.rx_drops,
            rejected_packets: m.rx_drops,
            replay_rejections: m.swift_duplicates,
        };
        let device = DeviceCounters {
            read_packets: self
                .device_read_packets
                .load(Ordering::Relaxed)
                .max(m.tx_packets),
            written_packets: self
                .device_written_packets
                .load(Ordering::Relaxed)
                .max(m.rx_packets),
            oversize: 0,
            backpressure_drops: m.tx_drops,
            pending_packets: 0,
            pending_bytes: 0,
        };
        let selected_send_bytes = (m.rate_budget_bps > 0).then_some(m.rate_budget_bps / 8);
        let selected_recv_bytes =
            (m.receive_rate_budget_bps > 0).then_some(m.receive_rate_budget_bps / 8);
        let binding = self.control.lane_binding();
        let mut lanes = vec![LaneMetrics {
            lane: 0,
            carrier: binding
                .uplink_data_lane
                .map_or_else(|| carrier.clone(), |b| b.channel.as_str().to_owned()),
            local: self.local_label.clone(),
            remote: binding
                .uplink_data_lane
                .map_or_else(|| self.remote.to_string(), |b| b.remote_addr.to_string()),
            wire: Some(wire),
        }];
        if binding.paired
            && let Some(dn) = binding.downlink_data_lane
        {
            lanes.push(LaneMetrics {
                lane: u16::from(dn.lane_id.0),
                carrier: dn.channel.as_str().to_owned(),
                local: self.local_label.clone(),
                remote: dn.remote_addr.to_string(),
                wire: None,
            });
        }
        Metrics {
            generation: self.generation,
            sampled_ms,
            carrier,
            runtime_micros: Some(elapsed_us),
            wire: Some(wire),
            device: Some(device),
            selected_send_rate: selected_send_bytes,
            selected_receive_rate: selected_recv_bytes,
            send_channels: Some(u16::from(m.tx_mux_channels.max(1))),
            receive_channels: Some(u16::from(m.rx_mux_channels.max(1))),
            rtt_micros: (m.rtt_micros > 0).then_some(m.rtt_micros),
            lanes,
            channels: Vec::new(),
            flows: Vec::new(),
            unreported: Vec::new(),
        }
    }

    pub(crate) fn carrier_switch_view(&self) -> CarrierSwitchView {
        CoverSession::hub(Some(&self.control)).hub_view(
            self.current_carrier(),
            self.local_label.clone(),
            self.remote.to_string(),
            self.cover_switches.load(Ordering::Relaxed),
        )
    }

    pub(crate) async fn switch_carrier(&self, target: &str) -> Result<(), &'static str> {
        self.commands().switch_carrier(target).await?;
        *self
            .carrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = target.to_owned();
        self.cover_switches.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn commands(&self) -> HubCommands<'_> {
        HubCommands::new(&self.control)
    }

    pub(crate) fn tuning_view(&self) -> TuningView {
        hub_control_tuning_view(Some(&self.control))
    }

    pub(crate) fn test_start(
        self: &Arc<Self>,
        req: &TestRequest,
    ) -> Result<TestState, &'static str> {
        if self.control.negotiated_profile().is_none() {
            return Err("unsupported");
        }
        {
            let guard = self
                .test_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|st| st.state == TestPhase::Running)
            {
                return Err("busy");
            }
        }
        let id = self.next_test_id.fetch_add(1, Ordering::Relaxed);
        let initial = match *req {
            TestRequest::Ping { count, .. } => TestState {
                id,
                kind: "ping".into(),
                state: TestPhase::Running,
                direction: None,
                streams: None,
                duration_ms: None,
                elapsed_ms: 0,
                bytes: 0,
                bits_per_second: 0,
                samples: Vec::new(),
                ping: Some(PingResult {
                    sent: count,
                    ..PingResult::default()
                }),
                error: None,
            },
            TestRequest::Speed {
                direction,
                streams,
                duration_ms,
            } => TestState {
                id,
                kind: "speed".into(),
                state: TestPhase::Running,
                direction: Some(direction),
                streams: Some(streams),
                duration_ms: Some(duration_ms),
                elapsed_ms: 0,
                bytes: 0,
                bits_per_second: 0,
                samples: Vec::new(),
                ping: None,
                error: None,
            },
        };
        *self
            .test_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(initial.clone());

        let this = Arc::clone(self);
        let req_clone = req.clone();
        let handle = tokio::spawn(async move {
            let started = Instant::now();
            match req_clone {
                TestRequest::Ping { count, interval_ms } => {
                    let timeout = Duration::from_millis(
                        u64::from(count)
                            .saturating_mul(u64::from(interval_ms).max(100))
                            .saturating_add(5_000)
                            .min(30_000),
                    );
                    match this.control.tunnel_ping(u32::from(count), timeout).await {
                        Ok(res) => {
                            let avg_u32 = u32::try_from(res.avg_rtt_micros).unwrap_or(u32::MAX);
                            let mut rtts_us = Vec::with_capacity(usize::from(count));
                            for idx in 0..res.sent {
                                if idx < res.received {
                                    let val = if idx == 0 {
                                        u32::try_from(res.min_rtt_micros).unwrap_or(avg_u32)
                                    } else if idx + 1 == res.received {
                                        u32::try_from(res.max_rtt_micros).unwrap_or(avg_u32)
                                    } else {
                                        avg_u32
                                    };
                                    rtts_us.push(Some(val));
                                } else {
                                    rtts_us.push(None);
                                }
                            }
                            let mut ping = PingResult {
                                sent: u16::try_from(res.sent).unwrap_or(count),
                                rtts_us,
                                ..PingResult::default()
                            };
                            ping.summarize();
                            let mut g = this
                                .test_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(st) = g.as_mut()
                                && st.id == id
                                && st.state == TestPhase::Running
                            {
                                st.state = TestPhase::Completed;
                                st.elapsed_ms =
                                    u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
                                st.ping = Some(ping);
                            }
                        }
                        Err(e) => {
                            let mut g = this
                                .test_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(st) = g.as_mut()
                                && st.id == id
                                && st.state == TestPhase::Running
                            {
                                st.state = TestPhase::Failed;
                                st.elapsed_ms =
                                    u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
                                st.error = Some(e.to_string());
                            }
                        }
                    }
                }
                TestRequest::Speed {
                    direction,
                    duration_ms,
                    ..
                } => {
                    let upload = matches!(direction, Direction::Upload);
                    let dur = Duration::from_millis(u64::from(duration_ms));
                    let timeout = dur + Duration::from_secs(5);
                    match this.control.tunnel_speed_test(upload, dur, timeout).await {
                        Ok(res) => {
                            let mut g = this
                                .test_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(st) = g.as_mut()
                                && st.id == id
                                && st.state == TestPhase::Running
                            {
                                st.state = TestPhase::Completed;
                                st.elapsed_ms = res.elapsed_micros / 1000;
                                st.bytes = res.bytes;
                                st.bits_per_second = res.bps;
                                st.samples = vec![res.bps];
                            }
                        }
                        Err(e) => {
                            let mut g = this
                                .test_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(st) = g.as_mut()
                                && st.id == id
                                && st.state == TestPhase::Running
                            {
                                st.state = TestPhase::Failed;
                                st.elapsed_ms =
                                    u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
                                st.error = Some(e.to_string());
                            }
                        }
                    }
                }
            }
        });
        *self
            .test_abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle.abort_handle());
        Ok(initial)
    }

    pub(crate) fn test_get(&self, id: Option<u64>) -> Option<TestState> {
        let g = self
            .test_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = g.as_ref()?;
        if let Some(wanted) = id
            && st.id != wanted
        {
            return None;
        }
        Some(st.clone())
    }

    pub(crate) fn test_cancel(&self, id: u64) -> Option<TestState> {
        if let Some(abort) = self
            .test_abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            abort.abort();
        }
        let mut g = self
            .test_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = g.as_mut()?;
        if st.id != id {
            return None;
        }
        if st.state == TestPhase::Running {
            st.state = TestPhase::Cancelled;
        }
        Some(st.clone())
    }
}

impl HubClientFrame {
    pub(crate) fn to_local_snapshot(&self) -> Snapshot {
        let compression = match self.negotiated.map(|n| n.compression) {
            Some(HubCompression::Lz4) => Compression::Lz4,
            _ => Compression::Off,
        };
        Snapshot {
            epoch: self.generation,
            phase: if self.service_terminal.is_some() {
                "stopped".to_owned()
            } else {
                "connected".to_owned()
            },
            compression,
            proxy: None,
            common: None,
            hub: Some(Box::new(self.status.clone())),
        }
    }
}

/// Live multi-client Hub server backend owned by the daemon service.
pub(crate) struct HubServerBackend {
    server: Arc<HubServer>,
    mode: String,
    layer: String,
    listeners: String,
    configured_peers: usize,
    generation: u64,
    started: Instant,
    cached: Mutex<Option<HubSnapshot>>,
}

impl HubServerBackend {
    pub(crate) fn new(
        server: Arc<HubServer>,
        mode: String,
        layer: String,
        configured_peers: usize,
        generation: u64,
    ) -> Self {
        let mut parts = Vec::new();
        if let Some(a) = server.udp_addr() {
            parts.push(format!("udp:{a}"));
        }
        if let Some(a) = server.udp_obfs_addr() {
            parts.push(format!("udp-obfs:{a}"));
        }
        if let Some(a) = server.tcp_addr() {
            parts.push(format!("tcp:{a}"));
        }
        if let Some(a) = server.https_addr() {
            parts.push(format!("https:{a}"));
        }
        if let Some(a) = server.quic_addr() {
            parts.push(format!("quic:{a}"));
        }
        if let Some(a) = server.raw_addr() {
            parts.push(format!("raw:{a}"));
        }
        Self {
            server,
            mode,
            layer,
            listeners: parts.join(", "),
            configured_peers,
            generation,
            started: Instant::now(),
            cached: Mutex::new(None),
        }
    }

    pub(crate) fn server(&self) -> Arc<HubServer> {
        Arc::clone(&self.server)
    }

    pub(crate) fn store_snapshot(&self, snap: HubSnapshot) {
        *self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snap);
    }

    fn aggregate_metrics(&self) -> (HubPeerMetrics, usize, usize) {
        let guard = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(snap) = guard.as_ref() else {
            return (HubPeerMetrics::default(), 0, 0);
        };
        let mut agg = HubPeerMetrics::default();
        for m in snap.peer_metrics.values() {
            agg.tx_packets = agg.tx_packets.saturating_add(m.tx_packets);
            agg.tx_bytes = agg.tx_bytes.saturating_add(m.tx_bytes);
            agg.rx_packets = agg.rx_packets.saturating_add(m.rx_packets);
            agg.rx_bytes = agg.rx_bytes.saturating_add(m.rx_bytes);
            agg.wire_tx_packets = agg.wire_tx_packets.saturating_add(m.wire_tx_packets);
            agg.wire_tx_bytes = agg.wire_tx_bytes.saturating_add(m.wire_tx_bytes);
            agg.wire_rx_packets = agg.wire_rx_packets.saturating_add(m.wire_rx_packets);
            agg.wire_rx_bytes = agg.wire_rx_bytes.saturating_add(m.wire_rx_bytes);
            agg.tx_drops = agg.tx_drops.saturating_add(m.tx_drops);
            agg.rx_drops = agg.rx_drops.saturating_add(m.rx_drops);
            agg.swift_sources = agg.swift_sources.saturating_add(m.swift_sources);
            agg.swift_repairs = agg.swift_repairs.saturating_add(m.swift_repairs);
            agg.swift_retransmits = agg.swift_retransmits.saturating_add(m.swift_retransmits);
            agg.swift_recovered = agg.swift_recovered.saturating_add(m.swift_recovered);
            agg.swift_duplicates = agg.swift_duplicates.saturating_add(m.swift_duplicates);
        }
        let logical_peers = snap
            .peer_bindings
            .values()
            .filter(|b| b.active_outer_connections > 0)
            .count();
        (agg, logical_peers, snap.active_sessions.len())
    }

    pub(crate) fn hub_status(&self) -> HubStatusSnapshot {
        let (_, active_peers, outer_flows) = self.aggregate_metrics();
        HubStatusSnapshot {
            role: "hub-server".to_owned(),
            carrier: self.listeners.clone(),
            layer: self.layer.clone(),
            local: self.listeners.clone(),
            peer: self.mode.clone(),
            peer_name: None,
            peer_id: None,
            assigned_ipv4: None,
            assigned_ipv6: None,
            forced_vni: None,
            domain_id: None,
            vrf_id: None,
            isolated: false,
            engine: Some("hub-v2".to_owned()),
            protection: None,
            fec: None,
            quic_datagram: self.server.quic_addr().is_some(),
            device_mtu: 9000,
            path_mtu: 1500,
            rate_budget_bps: 0,
            receive_rate_budget_bps: 0,
            outer_connections: u8::try_from(outer_flows).ok(),
            tx_mux_channels: None,
            rx_mux_channels: None,
            mux_mapping: None,
            record_epoch: None,
            control_lane_state: None,
            uplink_lane_state: None,
            downlink_lane_state: None,
            exit_reason: None,
            active_peers,
            configured_peers: self.configured_peers,
            carrier_warnings: Vec::new(),
        }
    }

    pub(crate) fn observe(&self) -> HubServerFrame {
        let elapsed_micros = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        HubServerFrame {
            status: self.hub_status(),
            generation: self.generation,
            elapsed_micros,
            service_terminal: None,
        }
    }

    pub(crate) fn meters(&self) -> (Instant, Arc<MeterTable>) {
        let (agg, _, _) = self.aggregate_metrics();
        let elapsed_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let table = build_hub_meter_table(&agg, agg.rx_packets, agg.tx_packets, elapsed_us);
        (Instant::now(), Arc::new(table))
    }

    pub(crate) fn metrics_view(&self, sampled_ms: u64) -> Metrics {
        let (agg, _, _) = self.aggregate_metrics();
        let elapsed_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let wire = WireCounters {
            sent_packets: agg.wire_tx_packets,
            sent_bytes: agg.wire_tx_bytes,
            accepted_packets: agg.wire_rx_packets,
            accepted_bytes: agg.wire_rx_bytes,
            send_drops: agg.tx_drops,
            received_packets: agg.wire_rx_packets,
            receive_errors: agg.rx_drops,
            rejected_packets: agg.rx_drops,
            replay_rejections: agg.swift_duplicates,
        };
        Metrics {
            generation: self.generation,
            sampled_ms,
            carrier: self.listeners.clone(),
            runtime_micros: Some(elapsed_us),
            wire: Some(wire),
            device: Some(DeviceCounters {
                read_packets: agg.rx_packets,
                written_packets: agg.tx_packets,
                oversize: 0,
                backpressure_drops: agg.tx_drops,
                pending_packets: 0,
                pending_bytes: 0,
            }),
            selected_send_rate: None,
            selected_receive_rate: None,
            send_channels: None,
            receive_channels: None,
            rtt_micros: None,
            lanes: Vec::new(),
            channels: Vec::new(),
            flows: Vec::new(),
            unreported: Vec::new(),
        }
    }

    pub(crate) fn sessions_view(&self, profile: Option<String>) -> Vec<SessionState> {
        let guard = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(snap) = guard.as_ref() else {
            return Vec::new();
        };
        snap.active_sessions
            .iter()
            .map(|s| {
                let pm = snap.peer_metrics.get(&s.peer_id);
                SessionState {
                    generation: s.generation,
                    peer: Some(format!(
                        "{} ({:?}/{})",
                        s.remote_addr,
                        s.carrier,
                        s.lane_role.as_str()
                    )),
                    connected_ms: Some(
                        s.last_authenticated_micros
                            .saturating_sub(s.activated_micros)
                            / 1000,
                    ),
                    member: Some(format!("peer-{}", s.peer_id.0)),
                    profile: profile.clone(),
                    sent_bytes: pm.map(|m| m.wire_tx_bytes),
                    received_bytes: pm.map(|m| m.wire_rx_bytes),
                }
            })
            .collect()
    }
}

impl HubServerFrame {
    pub(crate) fn to_local_snapshot(&self) -> Snapshot {
        Snapshot {
            epoch: self.generation,
            phase: if self.service_terminal.is_some() {
                "stopped".to_owned()
            } else {
                "connected".to_owned()
            },
            compression: Compression::Off,
            proxy: None,
            common: None,
            hub: Some(Box::new(self.status.clone())),
        }
    }
}

#[cfg(test)]
mod tuning_tests {
    use super::*;
    use l2tunnel_hub::{
        ActiveCarrier, HubClientOffer, HubDataPlaneMode, HubServerTransportPolicy, capabilities,
    };

    #[test]
    fn live_tune_catalog_reflects_negotiated_record_support() -> io::Result<()> {
        assert!(hub_tuning_view(None).entries.is_empty());
        let swift = HubNegotiatedProfile::negotiate(
            Some(&HubClientOffer::default()),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or_else(|| io::Error::other("profile"))?;
        let catalog = hub_tuning_view(Some(swift));
        let inactive = tuning_choices(Some(swift), None, false);
        assert_eq!(inactive.current, catalog.current);
        assert!(inactive.entries.is_empty());
        for (caps, max_device_mtu) in [
            (capabilities::ALL & !capabilities::SWIFT_DEVICE_MTU, 9000),
            (capabilities::ALL, 4096),
        ] {
            let restricted = HubNegotiatedProfile::negotiate(
                Some(&HubClientOffer {
                    capabilities: caps,
                    ..HubClientOffer::default()
                }),
                &HubServerTransportPolicy {
                    max_device_mtu,
                    ..HubServerTransportPolicy::default()
                },
                0,
                ActiveCarrier::QuicLike,
                None,
            )
            .ok_or_else(|| io::Error::other("restricted profile"))?;
            let mixed = tuning_choices(Some(swift), Some(restricted), true);
            assert_eq!(mixed.entries.len(), 4);
            assert_eq!(mixed.device_mtu, [swift.device_mtu]);
        }
        assert!(catalog.live);
        assert_eq!(catalog.entries.len(), 12);
        assert_eq!(catalog.path_mtu, [swift.path_mtu]);
        for profile in [
            HubNegotiatedProfile {
                capabilities: swift.capabilities & !capabilities::INBAND_CONTROL,
                ..swift
            },
            HubNegotiatedProfile {
                capabilities: swift.capabilities & !capabilities::DIRECTIONAL_TUNING,
                receive_rate_budget_bps: 1_000_000,
                ..swift
            },
            HubNegotiatedProfile {
                mode: HubDataPlaneMode::Direct,
                fec_numerator: 0,
                ..swift
            },
            HubNegotiatedProfile {
                mode: HubDataPlaneMode::Aligned,
                ..swift
            },
            HubNegotiatedProfile {
                mode: HubDataPlaneMode::Packed,
                ..swift
            },
        ] {
            let view = hub_tuning_view(Some(profile));
            assert!(view.current.is_some());
            assert!(!view.live && view.entries.is_empty());
        }
        Ok(())
    }
}
