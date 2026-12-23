//! Multi-client Hub v2 service backend (`hub-connect` & `hub-serve`) unified into
//! the daemon lifecycle, Local API v5 (`status`, `metrics`, `meters`, `tuning`,
//! `rate_budget`, `carrier_switch`, `tests`, `sessions`), and Desktop/CLI frontends.

use super::hub_tests::HubTests;
use crate::carriers::{CoverSession, HubCarrierStatus};
use crate::hub_config::{
    HUB_DEVICE_MTU, HUB_PATH_MTU, HubClientFileConfig, HubServerFileConfig, parse_fec_ratio,
};
use crate::local::{
    CarrierSwitchView, Compression, HubStatusSnapshot, MeterPage, Metrics, SessionState, Snapshot,
    TuningSetting, TuningView,
};
use l2tunnel::live_tuning::{Repair, Setting};
use l2tunnel_hub::{
    HubCompression, HubLaneState, HubLaneTransportChannel, HubMuxMapping, HubNegotiatedProfile,
    HubProtectionSuite,
};
use l2tunnel_meters::Table as MeterTable;
use l2tunnel_runtime::hub::{
    HubClientControl, HubPeerMetrics, HubServer, HubSessionTermination, HubSnapshot,
};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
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

pub use super::hub_metrics::{HubMeasurements, build_hub_meter_table};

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

/// One authenticated Hub generation shared by daemon and Android control
/// sockets. A reconnect creates a fresh owner for measurements and tests.
pub struct HubClientBackend {
    control: HubClientControl,
    layer: String,
    remote: SocketAddr,
    local_label: String,
    pub(super) measurements: HubMeasurements,
    carrier_warnings: Vec<String>,
    pub(super) tests: HubTests,
    pub(super) stop: tokio::sync::Notify,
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
    let active = active
        && neg.into_iter().chain(downlink).all(|p| {
            !p.lane_role.is_paired()
                || p.capabilities & l2tunnel_hub::capabilities::ATOMIC_PAIR != 0
        });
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

fn update_failure(error: &io::Error, invalid: &'static str) -> &'static str {
    match error.kind() {
        io::ErrorKind::Unsupported => "unsupported",
        io::ErrorKind::InvalidInput => invalid,
        io::ErrorKind::TimedOut => "peer_timeout",
        io::ErrorKind::WouldBlock => "busy",
        io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe => "outcome_unknown",
        _ => "peer_refused",
    }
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
            .map_err(|e| update_failure(&e, "peer_refused"))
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
            .map_err(|e| update_failure(&e, "invalid_rate"))
    }
}

impl HubClientBackend {
    #[cfg(unix)]
    pub(super) fn with_destination(mut self, destination: SocketAddr) -> Self {
        self.remote = destination;
        self
    }

    /// Retain only display metadata from the file profile. The authenticated
    /// control handle remains the authority for negotiated settings.
    pub fn new(
        control: HubClientControl,
        profile: &HubClientFileConfig,
        local_label: String,
        attached: bool,
        generation: u64,
    ) -> Self {
        let neg_capsule = control
            .negotiated_profile()
            .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
        let carrier_warnings = crate::local::carrier_posture_warnings(
            &profile.carrier,
            Some(profile.remote.port()),
            profile.sni.is_some(),
            neg_capsule,
            Some(&profile.quic_wire_defense),
            profile.quic_prefer_low_sport,
        );
        Self {
            control,
            layer: profile.layer.clone(),
            remote: profile.remote,
            local_label,
            measurements: HubMeasurements::new(generation, attached),
            carrier_warnings,
            tests: HubTests::default(),
            stop: tokio::sync::Notify::new(),
            recorded_termination: Mutex::new(None),
        }
    }

    pub(crate) fn record_termination(&self, term: HubSessionTermination) {
        self.tests.close();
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

    /// Borrow the handle for this generation without reopening a session.
    pub fn control(&self) -> &HubClientControl {
        &self.control
    }

    /// Counters reset when the authenticated generation is replaced.
    pub fn measurements(&self) -> &HubMeasurements {
        &self.measurements
    }

    /// In-band tests belong to this session and close on replacement.
    pub fn tests(&self) -> &HubTests {
        &self.tests
    }

    fn hub_status(
        &self,
        m: &HubPeerMetrics,
        neg: Option<HubNegotiatedProfile>,
        term: Option<&HubSessionTermination>,
    ) -> HubStatusSnapshot {
        let info = self.control.assigned_debug_info();
        let binding = self.control.lane_binding();
        let lane_state_str = |b: Option<l2tunnel_hub::HubLaneBinding>| {
            b.map_or(HubLaneState::Unbound, |l| l.state)
                .as_str()
                .to_owned()
        };
        HubStatusSnapshot {
            role: "hub-client".to_owned(),
            carrier: binding
                .control_lane
                .and_then(|b| crate::carriers::Carrier::from_hub(b.carrier))
                .map_or("unknown", |c| c.id)
                .to_owned(),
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
            quic_datagram: [binding.uplink_data_lane, binding.downlink_data_lane]
                .into_iter()
                .flatten()
                .any(|lane| {
                    lane.state == HubLaneState::Active
                        && lane.channel == HubLaneTransportChannel::QuicDatagram
                }),
            device_mtu: neg.map_or(0, |n| n.device_mtu),
            path_mtu: neg.map_or(0, |n| n.path_mtu),
            rate_budget_bps: neg.map_or(0, |n| n.rate_budget_bps),
            receive_rate_budget_bps: neg.map_or(0, |n| n.receive_rate_budget_bps),
            // Paired state and count must come from the same logical binding.
            outer_connections: self
                .control
                .bundle_slots()
                .map_or(Some(binding.active_outer_connections), |slots| {
                    u8::try_from(slots.len()).ok()
                }),
            tx_mux_channels: neg.map(|n| n.tx_mux_channels),
            rx_mux_channels: neg.map(|n| n.rx_mux_channels),
            mux_mapping: neg.map(|n| format_mux_mapping(n.mux_mapping).to_owned()),
            record_epoch: neg.map(|_| m.record_epoch.max(1)),
            control_lane_state: Some(lane_state_str(binding.control_lane)),
            uplink_lane_state: Some(lane_state_str(binding.uplink_data_lane)),
            downlink_lane_state: Some(lane_state_str(binding.downlink_data_lane)),
            exit_reason: term.map(|t| t.reason.code().to_owned()),
            active_peers: 0,
            configured_peers: 0,
            carrier_warnings: self.carrier_warnings.clone(),
        }
    }

    /// Capture a live or terminal status frame, including the measured generation.
    pub fn observe(&self) -> HubClientFrame {
        let termination = self.termination();
        let metrics = self.control.metrics();
        let negotiated = self.control.negotiated_profile();
        let (device_read_packets, device_written_packets) =
            self.measurements.counts().unwrap_or_default();
        HubClientFrame {
            status: self.hub_status(&metrics, negotiated, termination.as_ref()),
            metrics,
            device_read_packets,
            device_written_packets,
            negotiated,
            generation: self.measurements.generation,
            elapsed_micros: self.measurements.elapsed_us(),
            service_terminal: None,
            termination,
        }
    }

    pub(crate) fn meters(&self) -> Option<(Instant, Arc<MeterTable>)> {
        Some((
            Instant::now(),
            Arc::new(self.measurements.table(&self.control)?),
        ))
    }

    /// Take a measurement with the session's own attachment label.
    pub fn metrics_view(&self, sampled_ms: u64) -> Option<(Metrics, MeterPage)> {
        self.measurements
            .metrics(&self.control, &self.local_label, sampled_ms)
    }

    /// Read the active primary carrier and its legal changes.
    pub fn carrier_switch_view(&self) -> CarrierSwitchView {
        HubCarrierStatus::observe(&self.control)
            .view(self.local_label.clone(), self.remote.to_string())
    }

    /// Apply one inline change. The host checks session identity after the
    /// peer round trip and supplies its own lifecycle status. Never attach
    /// a new session's choices to a stale acknowledgement.
    pub async fn apply_change(
        &self,
        action: &crate::local::OperationAction,
        confirm: impl FnOnce() -> crate::local::OperationReply,
    ) -> Result<crate::local::OperationReply, &'static str> {
        use crate::local::OperationAction;
        let commands = HubCommands::new(&self.control);
        match action {
            OperationAction::CarrierSwitch { target } => commands.switch_carrier(target).await?,
            OperationAction::TuningSwitch { setting, .. } => {
                commands.apply_tuning(setting).await?;
            }
            OperationAction::RateBudgetSet {
                send_rate,
                receive_rate,
            } => {
                commands.set_rate_budget(*send_rate, *receive_rate).await?;
            }
            _ => return Err("unsupported"),
        }
        let mut reply = confirm();
        if !reply.ok {
            return Ok(reply);
        }
        let current = reply.status.as_ref().is_some_and(|s| {
            s.generation == Some(self.measurements.generation)
                && s.active_hub().is_some_and(|h| h.role == "hub-client")
        });
        if !current {
            return Err("session_changed");
        }
        match action {
            OperationAction::CarrierSwitch { .. } => {
                reply.carrier_switch = Some(Box::new(self.carrier_switch_view()))
            }
            OperationAction::TuningSwitch { .. } => {
                reply.tuning = Some(Box::new(self.tuning_view()))
            }
            _ => {}
        }
        Ok(reply)
    }

    /// Read controls available to the live lane set.
    pub fn tuning_view(&self) -> TuningView {
        hub_control_tuning_view(Some(&self.control))
    }
}

impl HubClientFrame {
    /// Project one frame without resampling the runtime.
    pub fn to_local_snapshot(&self) -> Snapshot {
        let compression = match self.negotiated.map(|n| n.compression) {
            Some(HubCompression::Lz4) => Compression::Lz4,
            _ => Compression::Off,
        };
        Snapshot {
            epoch: self.generation,
            phase: if self.service_terminal.is_some() || self.termination.is_some() {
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

/// Read-only copy published by the runner. A retained status or metrics
/// reader cannot hold the live listeners open across a reconnect.
struct ListenerSample {
    at: Instant,
    snapshot: HubSnapshot,
    outer_connections: Option<u8>,
    active_peers: usize,
    quic_datagram: bool,
}

/// Live multi-client Hub server backend owned by the daemon service.
pub(crate) struct HubServerBackend {
    mode: String,
    layer: String,
    listeners: String,
    configured_peers: usize,
    generation: u64,
    started: Instant,
    cached: Mutex<Option<Arc<ListenerSample>>>,
    // One runner. Preserve a release request arriving before its first poll.
    pub(super) stop: tokio::sync::Notify,
}

impl HubServerBackend {
    pub(crate) fn new(
        server: &HubServer,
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
            mode,
            layer,
            listeners: parts.join(", "),
            configured_peers,
            generation,
            started: Instant::now(),
            cached: Mutex::new(None),
            stop: tokio::sync::Notify::new(),
        }
    }

    fn sample(&self) -> Option<Arc<ListenerSample>> {
        self.cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn has_sample(&self) -> bool {
        self.sample().is_some()
    }

    pub(crate) fn store_snapshot(&self, (snapshot, connections): (HubSnapshot, usize)) {
        let sample = Arc::new(ListenerSample {
            at: Instant::now(),
            outer_connections: u8::try_from(connections).ok(),
            active_peers: snapshot
                .peer_bindings
                .values()
                .filter(|b| b.active_outer_connections > 0)
                .count(),
            quic_datagram: snapshot
                .active_sessions
                .iter()
                .any(|s| s.channel == HubLaneTransportChannel::QuicDatagram),
            snapshot,
        });
        *self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sample);
    }

    fn aggregate_metrics(snap: &HubSnapshot) -> HubPeerMetrics {
        let mut agg = HubPeerMetrics::default();
        for m in snap.peer_metrics.values() {
            agg.mux_admitted_packets = agg
                .mux_admitted_packets
                .saturating_add(m.mux_admitted_packets);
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
        agg
    }

    pub(crate) fn hub_status(&self) -> HubStatusSnapshot {
        let sample = self.sample();
        let live = sample.as_deref();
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
            engine: None,
            protection: None,
            fec: None,
            quic_datagram: live.is_some_and(|s| s.quic_datagram),
            // Peers can negotiate different limits on the same listener.
            device_mtu: 0,
            path_mtu: 0,
            rate_budget_bps: 0,
            receive_rate_budget_bps: 0,
            outer_connections: live.and_then(|s| s.outer_connections),
            tx_mux_channels: None,
            rx_mux_channels: None,
            mux_mapping: None,
            record_epoch: None,
            control_lane_state: None,
            uplink_lane_state: None,
            downlink_lane_state: None,
            exit_reason: None,
            active_peers: live.map_or(0, |s| s.active_peers),
            configured_peers: live.map_or(self.configured_peers, |s| s.snapshot.configured_peers),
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

    fn listener_table(&self) -> Option<(Instant, MeterTable)> {
        let sample = self.sample()?;
        let at = sample.at;
        let agg = Self::aggregate_metrics(&sample.snapshot);
        let elapsed = u64::try_from(at.saturating_duration_since(self.started).as_micros())
            .unwrap_or(u64::MAX);
        let snapshot = &sample.snapshot;
        let udp = snapshot
            .udp_addr
            .or(snapshot.udp_obfs_addr)
            .map(|_| &snapshot.udp);
        Some((
            at,
            super::hub_metrics::listener_table(&agg, elapsed, snapshot.fabric.host_device, udp)?,
        ))
    }

    pub(crate) fn meters(&self) -> Option<(Instant, Arc<MeterTable>)> {
        let (at, table) = self.listener_table()?;
        Some((at, Arc::new(table)))
    }

    pub(crate) fn metrics_view(&self, sampled_ms: u64) -> Option<(Metrics, MeterPage)> {
        let (at, table) = self.listener_table()?;
        let (metrics, mut page) = super::hub_metrics::listener_metrics(
            self.generation,
            sampled_ms,
            table,
            self.listeners.clone(),
        );
        page.age_ms = Some(u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX));
        Some((metrics, page))
    }

    pub(crate) fn sessions_view(&self, profile: Option<String>) -> Vec<SessionState> {
        let Some(sample) = self.sample() else {
            return Vec::new();
        };
        let snap = &sample.snapshot;
        snap.active_sessions
            .iter()
            .map(|s| {
                // The registry aggregates both directions by peer, even if one
                // lane of a pair is currently interrupted.
                let pm = snap
                    .peer_metrics
                    .get(&s.peer_id)
                    .filter(|_| s.lane_role == l2tunnel_hub::HubLaneRole::FullDuplex);
                SessionState {
                    generation: s.generation,
                    peer: Some(format!(
                        "{} ({:?}/{})",
                        s.remote_addr,
                        s.carrier,
                        s.lane_role.as_str()
                    )),
                    // No sample time shares the runtime's activation clock.
                    connected_ms: None,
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
    fn uncertain_update_is_distinct_from_a_clean_refusal() {
        let refusal = io::Error::from(io::ErrorKind::Unsupported);
        assert_eq!(update_failure(&refusal, "invalid_rate"), "unsupported");
        assert_eq!(
            update_failure(&io::ErrorKind::ConnectionAborted.into(), "invalid_rate"),
            "outcome_unknown"
        );
    }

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
        let mut paired = swift;
        paired.lane_role = l2tunnel_hub::HubLaneRole::PairedUplink;
        paired.capabilities |= capabilities::ATOMIC_PAIR;
        let mut legacy = paired;
        legacy.lane_role = l2tunnel_hub::HubLaneRole::PairedDownlink;
        legacy.capabilities &= !capabilities::ATOMIC_PAIR;
        let unavailable = tuning_choices(Some(paired), Some(legacy), true);
        assert_eq!(unavailable.current, catalog.current);
        assert!(!unavailable.live && unavailable.entries.is_empty());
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
