//! High-speed async session runners bridging [`HubSessionPipeline`] + [`HubDataCrypto`]
//! onto Hub QUIC (`DATAGRAM` + lock-free control stream), Hub TCP/TLS (coalesced batched
//! framing), and Hub UDP (sharded workers + live cover switching).

mod stream_writer;
mod turn;
use turn::{next_command, signaled};

use super::raw_ingress::{RawDrainStats, RawIngress, RawSessionPacket, elapsed_us};
use crate::hub::session_pipeline::{
    HubControlMsg, HubDataCrypto, HubPeerMetrics, HubPipelineEvent, HubRecordProfileSpec,
    HubSessionPipeline, tune_udp_socket_buffers,
};
use crate::hub::virtual_port::VirtualPort;
use l2tunnel_cover::{
    Appearance, Config as CoverConfig, MediaTimestamp, PacketMeta,
    PacketNumber as CoverPacketNumber, Phase as CoverPhase,
};
use l2tunnel_hub::{
    HubCompression, HubNegotiatedProfile, HubPeerId, SessionCid, SessionSsrc, SessionTable,
};
use l2tunnel_quic::{Bytes, ControlReader, ControlWriter, DatagramReceiver, DatagramSender};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};

/// Maximum single hub wire frame/datagram size in bytes.
pub const MAX_HUB_FRAME_BYTES: usize = 65_507;

/// Typed, structured termination reason propagated by every Hub session runner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HubSessionExitReason {
    /// Intentional caller-requested shutdown (`shutdown` watch channel).
    Shutdown,
    /// Session explicitly cancelled or displaced by server supervisor (`cancel` watch channel).
    Cancelled,
    /// Negotiated dead-peer idle timeout expired with no fresh authenticated receive.
    IdleTimeout {
        /// Configured idle timeout in seconds.
        idle_timeout_secs: u16,
        /// Elapsed monotonic microseconds since the last authenticated inbound packet.
        since_last_authenticated_rx_micros: u64,
    },
    /// Local virtual port or attached native TUN/TAP/VXLAN device closed.
    DeviceClosed,
    /// Remote peer closed the outer transport stream or control channel cleanly (EOF).
    PeerClosed,
    /// Terminal transport or socket I/O failure.
    Io {
        /// Standard I/O error category.
        kind: io::ErrorKind,
        /// Bounded static diagnostic label (never contains secrets).
        detail: &'static str,
    },
}

impl HubSessionExitReason {
    /// Stable snake_case diagnostic reason code for logs, JSON events, and Local API v5.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Cancelled => "cancelled",
            Self::IdleTimeout { .. } => "idle_timeout",
            Self::DeviceClosed => "device_closed",
            Self::PeerClosed => "peer_closed",
            Self::Io { .. } => "io_error",
        }
    }

    /// True only when the caller intentionally shut the session down.
    pub const fn is_intentional(&self) -> bool {
        matches!(self, Self::Shutdown)
    }

    /// Convert a non-intentional exit reason into a typed [`io::Error`].
    pub fn to_io_error(&self) -> Option<io::Error> {
        match self {
            Self::Shutdown => None,
            Self::Cancelled => Some(io::Error::new(
                io::ErrorKind::Interrupted,
                "hub session cancelled",
            )),
            Self::IdleTimeout {
                idle_timeout_secs,
                since_last_authenticated_rx_micros,
            } => Some(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub session idle timeout expired ({idle_timeout_secs}s; {}ms since last authenticated rx)",
                    since_last_authenticated_rx_micros / 1_000
                ),
            )),
            Self::DeviceClosed => Some(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "local hub tunnel device closed",
            )),
            Self::PeerClosed => Some(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "remote hub peer closed connection",
            )),
            Self::Io { kind, detail } => Some(io::Error::new(*kind, *detail)),
        }
    }
}

/// Complete terminal diagnostic report emitted once when a Hub session runner exits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubSessionTermination {
    /// Typed exit reason distinguishing shutdown, idle expiry, device closure, peer EOF, and I/O errors.
    pub reason: HubSessionExitReason,
    /// Elapsed monotonic microseconds since the last authenticated receive at termination.
    pub since_last_authenticated_rx_micros: u64,
    /// Total session uptime in microseconds at termination.
    pub session_uptime_micros: u64,
}

/// Bounded retry settings for bare-UDP Hub client same-flow transient send-error recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubUdpFlowRecoveryConfig {
    /// Interval between bounded retries of a retained sealed datagram (default 50 ms).
    pub retry_interval_micros: u64,
    /// Original retention cap after a transient send error before terminating (default 5 s).
    pub retain_deadline_micros: u64,
}

impl Default for HubUdpFlowRecoveryConfig {
    fn default() -> Self {
        Self {
            retry_interval_micros: 50_000,
            retain_deadline_micros: 5_000_000,
        }
    }
}

/// Observable bounded state for bare-UDP Hub client same-flow transient send-error recovery.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HubUdpFlowRecoverySnapshot {
    /// True while bare-UDP send is in transient pre-accept recovery awaiting authenticated inbound proof.
    pub path_unavailable: bool,
    /// Total pre-accept transient UDP send failures observed.
    pub send_failures: u64,
    /// Total bounded retry attempts executed for retained sealed datagrams.
    pub retry_attempts: u64,
    /// Total times fresh authenticated same-session input restored path availability.
    pub authenticated_resumptions: u64,
    /// Whether an immutable sealed wire datagram is currently retained pending retry.
    pub has_retained_datagram: bool,
    /// Last transient send error category, if any.
    pub last_error: Option<io::ErrorKind>,
}

/// Selected pre-accept bare-UDP send errors eligible for bounded same-flow recovery
/// (aligned with `docs/modules/common-flow-recovery.md`).
pub(crate) fn is_transient_udp_send_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    )
}

struct RetainedUdpSend {
    wire_bytes: Vec<u8>,
    deadline_us: u64,
    next_retry_us: u64,
    error_kind: io::ErrorKind,
}

/// Result of an in-band Hub tunnel ping test (`HubClient::tunnel_ping`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HubTunnelPingResult {
    /// Probes transmitted.
    pub sent: u32,
    /// Replies received.
    pub received: u32,
    /// Minimum RTT in microseconds.
    pub min_rtt_micros: u64,
    /// Mean RTT in microseconds.
    pub avg_rtt_micros: u64,
    /// Maximum RTT in microseconds.
    pub max_rtt_micros: u64,
}

/// Result of an in-band Hub tunnel upload/download speed test (`HubClient::tunnel_speed_test`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HubTunnelSpeedResult {
    /// True for upload (`client -> hub`), false for download (`hub -> client`).
    pub upload: bool,
    /// Total bytes transferred/confirmed.
    pub bytes: u64,
    /// Elapsed time in microseconds.
    pub elapsed_micros: u64,
    /// Measured throughput in bits/second.
    pub bps: u64,
}

/// Live client-to-session control commands issued through [`crate::hub::HubClient`].
pub enum HubClientCommand {
    /// Trigger live UDP socket rebind (NAT roaming test / network change).
    RoamUdp {
        /// Local bind address.
        new_bind: SocketAddr,
        /// Completion reply.
        reply: oneshot::Sender<io::Result<()>>,
    },
    /// Apply live tuning update and synchronize peer.
    LiveTune {
        /// Desired FEC numerator.
        fec_num: u16,
        /// Desired FEC denominator.
        fec_den: u16,
        /// Desired compression.
        compression: HubCompression,
        /// Desired inner device MTU.
        device_mtu: u16,
        /// Desired outer path MTU.
        path_mtu: u16,
        /// Desired wire rate budget in bits/s.
        rate_budget_bps: u64,
        /// Reply with effective profile.
        reply: oneshot::Sender<io::Result<HubNegotiatedProfile>>,
    },
    /// Request remote peer CSR metrics snapshot (`MetersV1`).
    RemoteMeters {
        /// Reply channel.
        reply: oneshot::Sender<io::Result<HubPeerMetrics>>,
    },
    /// Switch active UDP cover appearance live without reconnecting.
    SwitchUdpCover {
        /// Target UDP cover appearance.
        appearance: Appearance,
        /// Completion reply.
        reply: oneshot::Sender<io::Result<()>>,
    },
    /// Run an in-band tunnel ping test (`count` probes).
    TunnelPing {
        /// Number of echo probes.
        count: u32,
        /// Reply with RTT summary.
        reply: oneshot::Sender<io::Result<HubTunnelPingResult>>,
    },
    /// Run an in-band tunnel speed test (`upload = true` or `download = false`).
    TunnelSpeedTest {
        /// Direction flag.
        upload: bool,
        /// Duration in milliseconds (`100..=10_000`).
        duration_ms: u64,
        /// Reply with throughput summary.
        reply: oneshot::Sender<io::Result<HubTunnelSpeedResult>>,
    },
    /// Set independent client->hub (`send_rate_bps`) and hub->client (`receive_rate_bps`) wire budgets.
    SetRateBudget {
        /// Client->hub outbound wire budget in bits/s (`0` = uncapped).
        send_rate_bps: u64,
        /// Hub->client outbound / client download wire budget in bits/s (`0` = uncapped).
        receive_rate_bps: u64,
        /// Reply with effective `(send_rate_bps, receive_rate_bps)`.
        reply: oneshot::Sender<io::Result<(u64, u64)>>,
    },
    /// Participate in the authenticated, two-lane profile transaction.
    Paired(super::session_pipeline::PairCommand),
    /// Execute an authenticated live record-profile / directional-MUX epoch transition.
    SwitchRecordProfile {
        /// Target cataloged record-profile specification.
        spec: HubRecordProfileSpec,
        /// Reply with `(active_epoch, updated_profile)`.
        reply: oneshot::Sender<io::Result<(u32, HubNegotiatedProfile)>>,
    },
}

/// Latest local observation for one authenticated Hub QUIC DATAGRAM lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicLaneSample {
    /// Monotonic microseconds since the lane runner started.
    pub sampled_us: u64,
    /// Connection statistics include the handshake and are never merged across lanes.
    pub transport: l2tunnel_quic::TransportSample,
    /// Local Swift recovery state from the same lane and sampling turn.
    pub swift: Option<l2tunnel_swift::SenderObservation>,
}

/// Shared live per-peer telemetry handle updated periodically by every session runner.
#[derive(Clone, Default)]
pub struct SharedPeerTelemetry {
    inner: Arc<Mutex<PeerTelemetryState>>,
}

#[derive(Clone, Default)]
struct PeerTelemetryState {
    raw_ingress: Option<RawIngress>,
    cover: Option<Appearance>,
    cover_switches: u64,
    metrics: HubPeerMetrics,
    quic: Option<QuicLaneSample>,
    swift: Option<l2tunnel_swift::SenderObservation>,
    negotiated: Option<HubNegotiatedProfile>,
    flow_recovery: HubUdpFlowRecoverySnapshot,
    termination: Option<HubSessionTermination>,
}

impl SharedPeerTelemetry {
    pub(super) fn for_port(pipeline: &mut HubSessionPipeline, port: &VirtualPort) -> Self {
        pipeline.bind_port_counters(port.counters());
        Self::new(pipeline.negotiated())
    }

    /// Create a new telemetry handle seeded with `negotiated`.
    pub fn new(negotiated: Option<HubNegotiatedProfile>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PeerTelemetryState {
                raw_ingress: None,
                cover: None,
                cover_switches: 0,
                metrics: HubPeerMetrics::default(),
                quic: None,
                swift: None,
                negotiated,
                flow_recovery: HubUdpFlowRecoverySnapshot::default(),
                termination: None,
            })),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn attach_raw_ingress(&self, ingress: RawIngress) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .raw_ingress = Some(ingress);
    }

    pub(super) fn raw_ingress(&self) -> Option<RawIngress> {
        self.inner.lock().ok()?.raw_ingress.clone()
    }

    fn cover_committed(&self, cover: Appearance) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cover = Some(cover);
        state.cover_switches = state.cover_switches.saturating_add(1);
    }

    pub(super) fn carrier_status(
        &self,
        initial: super::ActiveCarrier,
    ) -> (super::ActiveCarrier, u64) {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            state
                .cover
                .map_or(initial, super::active_carrier_for_appearance),
            state.cover_switches,
        )
    }

    /// Update metrics & negotiated profile snapshot.
    pub fn update(&self, metrics: HubPeerMetrics, negotiated: Option<HubNegotiatedProfile>) {
        self.publish(metrics, negotiated, None, None);
    }

    pub(in crate::hub) fn sample_pipeline(&self, pipeline: &HubSessionPipeline) {
        self.publish(
            pipeline.metrics(),
            pipeline.negotiated(),
            None,
            pipeline.swift_observation(),
        );
    }

    fn publish(
        &self,
        metrics: HubPeerMetrics,
        negotiated: Option<HubNegotiatedProfile>,
        quic: Option<QuicLaneSample>,
        swift: Option<l2tunnel_swift::SenderObservation>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.metrics = metrics;
            guard.swift = swift;
            guard.negotiated = negotiated;
            // An intervening control event must not erase the last transport sample.
            if let Some(sample) = quic {
                guard.quic = Some(sample);
            }
        }
    }

    pub(super) fn snapshot(
        &self,
    ) -> (
        HubPeerMetrics,
        Option<QuicLaneSample>,
        Option<l2tunnel_swift::SenderObservation>,
    ) {
        self.inner
            .lock()
            .map(|g| (g.metrics, g.quic, g.swift))
            .unwrap_or_default()
    }

    /// Update bare-UDP same-flow recovery observation snapshot.
    pub fn update_flow_recovery(&self, snapshot: HubUdpFlowRecoverySnapshot) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.flow_recovery = snapshot;
        }
    }

    /// Record the final typed termination report once when the runner exits.
    pub fn set_termination(&self, term: HubSessionTermination) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.termination.is_none()
        {
            guard.termination = Some(term);
        }
    }

    /// Read latest metrics snapshot.
    pub fn metrics(&self) -> HubPeerMetrics {
        self.inner.lock().map(|g| g.metrics).unwrap_or_default()
    }

    /// Read latest negotiated profile.
    pub fn negotiated(&self) -> Option<HubNegotiatedProfile> {
        self.inner.lock().ok().and_then(|g| g.negotiated)
    }

    /// Read latest bare-UDP same-flow transient recovery snapshot.
    pub fn flow_recovery(&self) -> HubUdpFlowRecoverySnapshot {
        self.inner
            .lock()
            .map(|g| g.flow_recovery)
            .unwrap_or_default()
    }

    /// Read recorded terminal exit report, if the runner has stopped.
    pub fn termination(&self) -> Option<HubSessionTermination> {
        self.inner.lock().ok().and_then(|g| g.termination.clone())
    }
}

/// Per-session state tracking active in-band ping / speed tests and pending control RPCs.
#[derive(Default)]
pub(crate) struct ControlRpcState {
    last_telemetry_us: u64,
    next_req_id: u32,
    pending_meters: BTreeMap<u32, oneshot::Sender<io::Result<HubPeerMetrics>>>,
    pending_tune: BTreeMap<u32, oneshot::Sender<io::Result<HubNegotiatedProfile>>>,
    pending_rate_budget: BTreeMap<u32, oneshot::Sender<io::Result<(u64, u64)>>>,
    pending_record_switch: BTreeMap<u32, oneshot::Sender<io::Result<(u32, HubNegotiatedProfile)>>>,
    pending_cover: Option<CoverRequest>,
    last_cover_reply: Option<(u32, u8, bool)>,
    cover_uncertain: bool,
    active_ping: Option<ActivePingTest>,
    active_speed: Option<ActiveSpeedTest>,
    // Responder-side upload byte accumulator per test_id.
    responder_upload_bytes: BTreeMap<u32, u64>,
    // Responder-side active download generator.
    responder_download: Option<ResponderDownload>,
}

fn control_busy() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "Hub control admission full")
}

struct CoverRequest {
    id: u32,
    appearance: Appearance,
    reply: oneshot::Sender<io::Result<()>>,
}

struct ActivePingTest {
    seen: u32,
    test_id: u32,
    sent: u32,
    received: u32,
    min_us: u64,
    sum_us: u64,
    max_us: u64,
    reply: oneshot::Sender<io::Result<HubTunnelPingResult>>,
}

struct ActiveSpeedTest {
    test_id: u32,
    upload: bool,
    started_us: u64,
    end_us: u64,
    seq: u64,
    local_bytes: u64,
    eof_sent: bool,
    reply: oneshot::Sender<io::Result<HubTunnelSpeedResult>>,
}

struct ResponderDownload {
    test_id: u32,
    end_us: u64,
    seq: u64,
    sent_bytes: u64,
}

fn generate_chunks(
    pipeline: &mut HubSessionPipeline,
    now: u64,
    size: usize,
    test_id: u32,
    kind: u8,
    seq: &mut u64,
    bytes: &mut u64,
) {
    for _ in 0..8 {
        let next = seq.saturating_add(1);
        if !pipeline.try_queue_control(&HubControlMsg::TunnelTest {
            test_id,
            kind,
            seq: next,
            value: now,
            payload: vec![if kind == 3 { 0x5a } else { 0xa5 }; size],
        }) {
            break;
        }
        *seq = next;
        *bytes = bytes.saturating_add(size as u64);
    }
}

// A negative result after an ambiguous commit must stop a paired downlink.
// Only an ordinary refusal lets the caller keep using both lanes.
fn update_error(
    pipeline: &HubSessionPipeline,
    kind: io::ErrorKind,
    detail: &'static str,
) -> io::Error {
    if pipeline.requires_reconnect() {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "Hub update outcome unknown",
        )
    } else {
        io::Error::new(kind, detail)
    }
}

impl ControlRpcState {
    fn check_session(
        &mut self,
        now: u64,
        pipeline: &mut HubSessionPipeline,
    ) -> Option<HubSessionExitReason> {
        self.pending_meters.retain(|_, tx| !tx.is_closed());
        // The responder switches before sending its acknowledgement. Once
        // admitted, a missing reply cannot prove the old cover is still valid.
        self.cover_uncertain |= self
            .pending_cover
            .as_ref()
            .is_some_and(|p| p.reply.is_closed());
        self.pending_tune.retain(|&id, tx| {
            if tx.is_closed() {
                pipeline.cancel_update(id);
                return false;
            }
            true
        });
        self.pending_rate_budget.retain(|&id, tx| {
            if tx.is_closed() {
                pipeline.cancel_update(id);
                return false;
            }
            true
        });
        if let Some((&id, _)) = self
            .pending_record_switch
            .iter()
            .find(|(_, tx)| tx.is_closed())
        {
            pipeline.cancel_switch(now, id);
        }
        if self
            .active_ping
            .as_ref()
            .is_some_and(|p| p.reply.is_closed())
        {
            self.active_ping = None;
        }
        if self
            .active_speed
            .as_ref()
            .is_some_and(|p| p.reply.is_closed())
        {
            self.active_speed = None;
        }
        pipeline.expire_switch(now);
        if let Some(req_id) = pipeline.take_switch_timeout()
            && let Some(reply) = self.pending_record_switch.remove(&req_id)
        {
            let _ = reply.send(Err(update_error(
                pipeline,
                io::ErrorKind::TimedOut,
                "record switch deadline expired",
            )));
        }
        if self.cover_uncertain || pipeline.requires_reconnect() {
            return Some(HubSessionExitReason::Io {
                kind: io::ErrorKind::ConnectionAborted,
                detail: "Hub session fenced, fresh authentication required",
            });
        }
        pipeline
            .is_idle_expired(now)
            .then(|| HubSessionExitReason::IdleTimeout {
                idle_timeout_secs: pipeline.idle_timeout_secs(),
                since_last_authenticated_rx_micros: pipeline
                    .since_last_authenticated_rx_micros(now),
            })
    }

    fn next_id(&mut self) -> u32 {
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        self.next_req_id
    }

    pub(crate) fn handle_event(
        &mut self,
        now_us: u64,
        event: HubPipelineEvent,
        pipeline: &mut HubSessionPipeline,
        on_cover_switch: &mut dyn FnMut(Appearance) -> bool,
    ) {
        match event {
            HubPipelineEvent::TuningUpdated(_) => {}
            HubPipelineEvent::TuningReply {
                req_id,
                accepted,
                profile,
            } => {
                let result = if accepted {
                    Ok(profile)
                } else {
                    Err(update_error(
                        pipeline,
                        io::ErrorKind::InvalidInput,
                        "peer rejected live tuning",
                    ))
                };
                if let Some(tx) = self.pending_tune.remove(&req_id) {
                    let _ = tx.send(result);
                } else if let Some(tx) = self.pending_rate_budget.remove(&req_id) {
                    let _ = tx.send(result.map(|p| (p.rate_budget_bps, p.receive_rate_budget_bps)));
                }
            }
            HubPipelineEvent::RateBudgetUpdated {
                req_id,
                accepted,
                send_rate_bps,
                receive_rate_bps,
                ..
            } => {
                if let Some(tx) = self.pending_rate_budget.remove(&req_id) {
                    if accepted {
                        let _ = tx.send(Ok((send_rate_bps, receive_rate_bps)));
                    } else {
                        let _ = tx.send(Err(update_error(
                            pipeline,
                            io::ErrorKind::InvalidInput,
                            "peer rejected rate budget update",
                        )));
                    }
                }
            }
            HubPipelineEvent::RecordSwitched {
                req_id,
                accepted,
                epoch,
                profile,
            } => {
                if let Some(tx) = self.pending_record_switch.remove(&req_id) {
                    if accepted {
                        let _ = tx.send(Ok((epoch, profile)));
                    } else {
                        let _ = tx.send(Err(update_error(
                            pipeline,
                            io::ErrorKind::InvalidInput,
                            "peer rejected record-profile switch",
                        )));
                    }
                }
            }
            HubPipelineEvent::RemoteMeters { req_id, metrics } => {
                if let Some(tx) = self.pending_meters.remove(&req_id) {
                    let _ = tx.send(Ok(metrics));
                }
            }
            HubPipelineEvent::CoverSwitch {
                req_id,
                appearance,
                is_request,
                accepted,
            } => {
                let target = appearance_from_u8(appearance);
                if is_request {
                    let ok = match self.last_cover_reply {
                        Some((last, prior, accepted)) if last == req_id => {
                            prior == appearance && accepted
                        }
                        Some((last, _, _)) if req_id.wrapping_sub(last) >= 1 << 31 => false,
                        _ => {
                            let result = target.is_some_and(on_cover_switch);
                            self.last_cover_reply = Some((req_id, appearance, result));
                            result
                        }
                    };
                    pipeline.queue_control(&HubControlMsg::CoverSwitchAck {
                        req_id,
                        accepted: ok,
                        appearance,
                    });
                } else if self.pending_cover.as_ref().is_some_and(|p| p.id == req_id)
                    && let Some(pending) = self.pending_cover.take()
                {
                    if accepted
                        && target == Some(pending.appearance)
                        && on_cover_switch(pending.appearance)
                    {
                        self.cover_uncertain |= pending.reply.send(Ok(())).is_err();
                    } else {
                        self.cover_uncertain |= accepted;
                        let _ = pending.reply.send(Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "peer rejected live UDP cover switch",
                        )));
                    }
                }
            }
            HubPipelineEvent::TunnelTest {
                test_id,
                kind,
                seq,
                value,
                payload,
            } => match kind {
                2 => {
                    // Ping reply.
                    if let Some(ping) = &mut self.active_ping
                        && ping.test_id == test_id
                        && (1..=u64::from(ping.sent)).contains(&seq)
                        && ping.seen & (1u32 << (seq - 1)) == 0
                    {
                        ping.seen |= 1u32 << (seq - 1);
                        let rtt = now_us.saturating_sub(value).max(1);
                        ping.received = ping.received.saturating_add(1);
                        ping.min_us = if ping.min_us == 0 {
                            rtt
                        } else {
                            ping.min_us.min(rtt)
                        };
                        ping.max_us = ping.max_us.max(rtt);
                        ping.sum_us = ping.sum_us.saturating_add(rtt);
                        if ping.received >= ping.sent
                            && let Some(done) = self.active_ping.take()
                        {
                            let avg = done.sum_us / u64::from(done.received.max(1));
                            let _ = done.reply.send(Ok(HubTunnelPingResult {
                                sent: done.sent,
                                received: done.received,
                                min_rtt_micros: done.min_us,
                                avg_rtt_micros: avg,
                                max_rtt_micros: done.max_us,
                            }));
                        }
                    }
                }
                3 => {
                    // Responder receiving upload chunk (empty payload = EOF -> send summary).
                    if payload.is_empty() {
                        let total = self.responder_upload_bytes.remove(&test_id).unwrap_or(0);
                        pipeline.queue_control(&HubControlMsg::TunnelTest {
                            test_id,
                            kind: 6,
                            seq,
                            value: total,
                            payload: Vec::new(),
                        });
                    } else {
                        // Evict the oldest incomplete upload on resource pressure.
                        if self.responder_upload_bytes.len() >= 16
                            && !self.responder_upload_bytes.contains_key(&test_id)
                        {
                            self.responder_upload_bytes.pop_first();
                        }
                        let entry = self.responder_upload_bytes.entry(test_id).or_insert(0);
                        *entry = entry.saturating_add(payload.len() as u64);
                    }
                }
                4 => {
                    // Responder receiving download request (`value = duration_ms`).
                    let dur_ms = value.clamp(100, 10_000);
                    self.responder_download = Some(ResponderDownload {
                        test_id,
                        end_us: now_us.saturating_add(dur_ms * 1000),
                        seq: 0,
                        sent_bytes: 0,
                    });
                }
                5 => {
                    // Client receiving download chunk.
                    if let Some(speed) = &mut self.active_speed
                        && !speed.upload
                        && speed.test_id == test_id
                    {
                        speed.local_bytes = speed.local_bytes.saturating_add(payload.len() as u64);
                    }
                }
                6 => {
                    // Summary received (upload confirmed bytes or download EOF).
                    if self
                        .active_speed
                        .as_ref()
                        .is_some_and(|s| s.test_id == test_id && (!s.upload || s.eof_sent))
                        && let Some(speed) = self.active_speed.take()
                    {
                        let elapsed = now_us.saturating_sub(speed.started_us).max(1);
                        let bytes = if speed.upload {
                            value.min(speed.local_bytes)
                        } else {
                            speed.local_bytes
                        };
                        let bps = ((bytes as u128) * 8 * 1_000_000 / (elapsed as u128)) as u64;
                        let _ = speed.reply.send(Ok(HubTunnelSpeedResult {
                            upload: speed.upload,
                            bytes,
                            elapsed_micros: elapsed,
                            bps,
                        }));
                    }
                }
                _ => {}
            },
        }
    }

    pub(crate) fn drive_speed_generators(
        &mut self,
        now_us: u64,
        pipeline: &mut HubSessionPipeline,
    ) {
        let chunk_size = pipeline.test_chunk_size();
        if let Some(speed) = &mut self.active_speed
            && speed.upload
            && !speed.eof_sent
        {
            if now_us < speed.end_us {
                generate_chunks(
                    pipeline,
                    now_us,
                    chunk_size,
                    speed.test_id,
                    3,
                    &mut speed.seq,
                    &mut speed.local_bytes,
                );
            } else {
                speed.eof_sent = pipeline.try_queue_control(&HubControlMsg::TunnelTest {
                    test_id: speed.test_id,
                    kind: 3,
                    seq: speed.seq.saturating_add(1),
                    value: now_us,
                    payload: Vec::new(),
                });
            }
        }
        if let Some(dl) = &mut self.responder_download {
            if now_us < dl.end_us {
                generate_chunks(
                    pipeline,
                    now_us,
                    chunk_size,
                    dl.test_id,
                    5,
                    &mut dl.seq,
                    &mut dl.sent_bytes,
                );
            } else if pipeline.try_queue_control(&HubControlMsg::TunnelTest {
                test_id: dl.test_id,
                kind: 6,
                seq: dl.seq.saturating_add(1),
                value: dl.sent_bytes,
                payload: Vec::new(),
            }) || now_us.saturating_sub(dl.end_us) >= 1_000_000
            {
                self.responder_download = None;
            }
        }
    }

    pub(crate) fn has_active_generator(&self) -> bool {
        self.responder_download.is_some()
            || self
                .active_speed
                .as_ref()
                .is_some_and(|s| s.upload && !s.eof_sent)
    }

    pub(crate) fn handle_client_cmd(
        &mut self,
        now_us: u64,
        cmd: HubClientCommand,
        pipeline: &mut HubSessionPipeline,
        on_roam: &mut dyn FnMut(SocketAddr) -> io::Result<()>,
    ) {
        match cmd {
            HubClientCommand::RoamUdp { new_bind, reply } => {
                let _ = reply.send(on_roam(new_bind));
            }
            HubClientCommand::LiveTune {
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                reply,
            } => {
                if reply.is_closed() {
                    return;
                }
                let req_id = self.next_id();
                match pipeline.apply_live_tune(
                    now_us,
                    req_id,
                    fec_num,
                    fec_den,
                    compression,
                    device_mtu,
                    path_mtu,
                    rate_budget_bps,
                ) {
                    Ok(_) => {
                        self.pending_tune.insert(req_id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            HubClientCommand::RemoteMeters { reply } => {
                if reply.is_closed() {
                    return;
                }
                if self.pending_meters.len() >= 32 {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Hub control request limit reached",
                    )));
                    return;
                }
                if !pipeline.is_upgraded() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "remote meters require negotiated Hub v2 session",
                    )));
                    return;
                }
                let req_id = self.next_id();
                if pipeline.try_queue_control(&HubControlMsg::MetersRequest { req_id }) {
                    self.pending_meters.insert(req_id, reply);
                } else {
                    let _ = reply.send(Err(control_busy()));
                }
            }
            HubClientCommand::SwitchUdpCover { appearance, reply } => {
                if reply.is_closed() {
                    return;
                }
                if self.pending_cover.is_some() || self.cover_uncertain {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Hub control request limit reached",
                    )));
                    return;
                }
                if !pipeline.is_upgraded() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "live cover switch requires negotiated Hub v2 session",
                    )));
                    return;
                }
                let req_id = self.next_id();
                if pipeline.try_queue_control(&HubControlMsg::CoverSwitchRequest {
                    req_id,
                    appearance: appearance_to_u8(appearance),
                }) {
                    self.pending_cover = Some(CoverRequest {
                        id: req_id,
                        appearance,
                        reply,
                    });
                } else {
                    let _ = reply.send(Err(control_busy()));
                }
            }
            HubClientCommand::TunnelPing { count, reply } => {
                if reply.is_closed() {
                    return;
                }
                if self.active_ping.is_some() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Hub control request limit reached",
                    )));
                    return;
                }
                if !pipeline.is_upgraded() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "tunnel ping requires negotiated Hub v2 session",
                    )));
                    return;
                }
                let test_id = self.next_id();
                let sent = count.clamp(1, 32);
                for seq in 1..=sent {
                    if !pipeline.try_queue_control(&HubControlMsg::TunnelTest {
                        test_id,
                        kind: 1,
                        seq: u64::from(seq),
                        value: now_us,
                        payload: b"l2t-hub-ping".to_vec(),
                    }) {
                        let _ = reply.send(Err(control_busy()));
                        return;
                    }
                }
                self.active_ping = Some(ActivePingTest {
                    seen: 0,
                    test_id,
                    sent,
                    received: 0,
                    min_us: 0,
                    sum_us: 0,
                    max_us: 0,
                    reply,
                });
            }
            HubClientCommand::TunnelSpeedTest {
                upload,
                duration_ms,
                reply,
            } => {
                if reply.is_closed() {
                    return;
                }
                if self.active_speed.is_some() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Hub control request limit reached",
                    )));
                    return;
                }
                if !pipeline.is_upgraded() {
                    let _ = reply.send(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "tunnel speed test requires negotiated Hub v2 session",
                    )));
                    return;
                }
                let test_id = self.next_id();
                let dur = duration_ms.clamp(100, 10_000);
                if !upload
                    && !pipeline.try_queue_control(&HubControlMsg::TunnelTest {
                        test_id,
                        kind: 4,
                        seq: 1,
                        value: dur,
                        payload: Vec::new(),
                    })
                {
                    let _ = reply.send(Err(control_busy()));
                    return;
                }
                self.active_speed = Some(ActiveSpeedTest {
                    test_id,
                    upload,
                    started_us: now_us,
                    end_us: now_us.saturating_add(dur * 1000),
                    seq: 0,
                    local_bytes: 0,
                    eof_sent: false,
                    reply,
                });
            }
            HubClientCommand::SetRateBudget {
                send_rate_bps,
                receive_rate_bps,
                reply,
            } => {
                if reply.is_closed() {
                    return;
                }
                let req_id = self.next_id();
                match pipeline.apply_rate_budget(now_us, req_id, send_rate_bps, receive_rate_bps) {
                    Ok(()) => {
                        self.pending_rate_budget.insert(req_id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            HubClientCommand::SwitchRecordProfile { spec, reply } => {
                if reply.is_closed() {
                    return;
                }
                let req_id = self.next_id();
                match pipeline.begin_record_switch(now_us, req_id, spec) {
                    Ok(()) => {
                        self.pending_record_switch.insert(req_id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            HubClientCommand::Paired(command) => pipeline.begin_pair(now_us, command),
        }
    }
}

fn finalize_termination(
    telemetry: &SharedPeerTelemetry,
    pipeline: &HubSessionPipeline,
    now_us: u64,
    reason: HubSessionExitReason,
) -> HubSessionTermination {
    let term = HubSessionTermination {
        since_last_authenticated_rx_micros: pipeline.since_last_authenticated_rx_micros(now_us),
        session_uptime_micros: now_us,
        reason,
    };
    telemetry.sample_pipeline(pipeline);
    telemetry.set_termination(term.clone());
    term
}

/// Convert `Appearance` to compact wire byte.
pub const fn appearance_to_u8(appearance: Appearance) -> u8 {
    match appearance {
        Appearance::QuicLike => 0,
        Appearance::MediaLike => 1,
        Appearance::TlsLike => 2,
        Appearance::StunLike => 3,
    }
}

/// Convert compact wire byte back to `Appearance`.
pub const fn appearance_from_u8(raw: u8) -> Option<Appearance> {
    match raw {
        0 => Some(Appearance::QuicLike),
        1 => Some(Appearance::MediaLike),
        2 => Some(Appearance::TlsLike),
        3 => Some(Appearance::StunLike),
        _ => None,
    }
}

/// Zero-allocation reusable framed read into `scratch` (4-byte big-endian length prefix).
pub async fn read_framed_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hub stream frame length",
        ));
    }
    if scratch.len() < len {
        scratch.resize(len, 0);
    }
    reader.read_exact(&mut scratch[..len]).await?;
    Ok(len)
}

/// Coalesced batched stream write: writes all frames staged in `batch_buf` in one `write_all` + `flush`.
pub async fn flush_stream_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch_buf: &mut Vec<u8>,
) -> io::Result<()> {
    if batch_buf.is_empty() {
        return Ok(());
    }
    writer.write_all(batch_buf).await?;
    writer.flush().await?;
    batch_buf.clear();
    Ok(())
}

/// Append one length-prefixed sealed frame into a reusable coalescing write buffer.
pub fn stage_stream_frame(batch_buf: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    batch_buf.extend_from_slice(&len.to_be_bytes());
    batch_buf.extend_from_slice(payload);
    Ok(())
}

/// High-speed QUIC `DATAGRAM` (RFC 9221) + Swift FEC/Direct session runner shared by
/// both Hub server (`handle_quic_client`) and Hub client (`connect_hub_quic`).
///
/// Uses lock-free `ControlReader` solely for peer close/EOF detection, while ALL
/// tunnel payloads, Swift FEC repairs/feedback, and in-band control travel over
/// unordered QUIC `DATAGRAM`s with zero stream head-of-line blocking and optional
/// `OuterTransportOnly` single-AEAD fast path!
#[allow(clippy::too_many_arguments)]
pub async fn run_quic_datagram_session<F>(
    mut ctrl_r: ControlReader,
    _ctrl_w: ControlWriter,
    dg_tx: DatagramSender,
    dg_rx: DatagramReceiver,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: Option<watch::Receiver<bool>>,
) where
    F: FnMut(Vec<u8>),
{
    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut seal_buf = vec![0u8; 4096];
    let mut plain_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch: Vec<Bytes> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut ctrl_eof_buf = [0u8; 16];
    let exit_reason;
    let write_err: Arc<Mutex<Option<io::ErrorKind>>> = Arc::new(Mutex::new(None));

    // Dedicated QUIC DATAGRAM reader task so we can drain up to 64 datagrams per batch
    // without allocating a new sleep timer per datagram!
    let (dg_in_tx, mut dg_in_rx) = mpsc::channel::<Bytes>(2048);
    let dg_read_task = tokio::spawn(async move {
        while let Ok(dg) = dg_rx.receive_raw().await {
            if dg_in_tx.send(dg).await.is_err() {
                break;
            }
        }
    });

    // Dedicated QUIC DATAGRAM writer task using `send_raw_wait` (`drop = false`):
    // 1. Cleanly backpressures `SwiftSender` without silently discarding popped datagrams.
    // 2. Keeps inbound `dg_in_rx` (Swift feedback & TCP ACKs) completely unblocked during TX pacing.
    // 3. Avoids an upstream `quinn-proto 0.11.17` panic in `Datagrams::send(..., drop = true)`
    //    when `VecDeque::capacity()` exceeds `datagram_send_buffer_size` at high throughput.
    let (dg_out_tx, mut dg_out_rx) = mpsc::channel::<Bytes>(64);
    let write_err_writer = Arc::clone(&write_err);
    let dg_write_task = tokio::spawn(async move {
        while let Some(dg) = dg_out_rx.recv().await {
            let max_dg = dg_tx.max_datagram_size().unwrap_or(0);
            if dg.len() > max_dg {
                continue;
            }
            if dg_tx.send_raw_wait(dg).await.is_err() {
                if let Ok(mut guard) = write_err_writer.lock() {
                    *guard = Some(io::ErrorKind::BrokenPipe);
                }
                break;
            }
        }
    });

    loop {
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        let mut tx_closed = false;
        let mut tx_backpressured = false;
        while sent < 128 {
            let permit = match dg_out_tx.try_reserve() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Full(())) => {
                    tx_backpressured = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    tx_closed = true;
                    break;
                }
            };
            let Some(frame) = pipeline.poll_outbound(now) else {
                drop(permit);
                break;
            };
            sent += 1;
            let wire_bytes = match &mut crypto {
                HubDataCrypto::OuterTransportOnly => Bytes::from(frame.bytes),
                _ => {
                    let need = frame.bytes.len() + 64;
                    if seal_buf.len() < need {
                        seal_buf.resize(need, 0);
                    }
                    let Ok(n) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf)
                    else {
                        drop(permit);
                        continue;
                    };
                    Bytes::copy_from_slice(&seal_buf[..n])
                }
            };
            permit.send(wire_bytes);
        }
        if tx_closed {
            exit_reason = write_err.lock().ok().and_then(|g| *g).map_or(
                HubSessionExitReason::PeerClosed,
                |kind| HubSessionExitReason::Io {
                    kind,
                    detail: "quic datagram send closed",
                },
            );
            break;
        }

        if rpc.telemetry_due(now) {
            let mut m = pipeline.metrics();
            // Sample even if the writer is idle or waiting for congestion credit.
            let transport = ctrl_r.transport_sample();
            let q_rtt = transport.rtt_us;
            if !transport.rtt_conversion_overflow
                && q_rtt > 0
                && (m.rtt_micros == 0 || q_rtt < m.rtt_micros)
            {
                m.rtt_micros = q_rtt;
            }
            let swift = pipeline.swift_observation();
            telemetry.publish(
                m,
                pipeline.negotiated(),
                Some(QuicLaneSample {
                    sampled_us: now,
                    transport,
                    swift,
                }),
                swift,
            );
        }

        if !tx_backpressured && pipeline.has_immediate_outbound(now) {
            // Drain any immediately queued inbound datagrams/ACKs before continuing TX
            // so reverse Swift feedback & TCP ACKs are never starved under heavy TX.
            while let Ok(dg) = dg_in_rx.try_recv() {
                rx_batch.push(dg);
                if rx_batch.len() >= 64 {
                    break;
                }
            }
            if !rx_batch.is_empty() {
                let now_rx = now_us();
                delivered.clear();
                events.clear();
                for dg in rx_batch.drain(..) {
                    match &mut crypto {
                        HubDataCrypto::OuterTransportOnly => {
                            pipeline.on_wire_payload(
                                now_rx,
                                &dg,
                                true,
                                &mut delivered,
                                &mut events,
                            );
                        }
                        _ => {
                            if plain_buf.len() < dg.len() + 64 {
                                plain_buf.resize(dg.len() + 64, 0);
                            }
                            if let Ok((plen, strong)) = crypto.open(&dg, &mut plain_buf) {
                                pipeline.on_wire_payload(
                                    now_rx,
                                    &plain_buf[..plen],
                                    strong,
                                    &mut delivered,
                                    &mut events,
                                );
                            }
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let mut reject_cover = |_| false;
                rpc.publish_events(
                    now_rx,
                    &mut pipeline,
                    &mut events,
                    &telemetry,
                    &mut reject_cover,
                );
            }
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(cancel.as_mut()) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            eof = ctrl_r.read(&mut ctrl_eof_buf) => {
                match eof {
                    Ok(0) => {
                        exit_reason = HubSessionExitReason::PeerClosed;
                        break;
                    }
                    Err(err) => {
                        exit_reason = HubSessionExitReason::Io {
                            kind: err.kind(),
                            detail: "quic control stream read failed",
                        };
                        break;
                    }
                    Ok(_) => {}
                }
            }
            cmd = next_command(cmd_rx.as_mut()) => {
                rpc.command(now_us(), cmd, &mut pipeline, None);
            }
            res = dg_out_tx.reserve(), if tx_backpressured => {
                if res.is_err() {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if !tx_backpressured && pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            n = dg_in_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                for dg in rx_batch.drain(..) {
                    match &mut crypto {
                        HubDataCrypto::OuterTransportOnly => {
                            pipeline.on_wire_payload(now, &dg, true, &mut delivered, &mut events);
                        }
                        _ => {
                            if plain_buf.len() < dg.len() + 64 {
                                plain_buf.resize(dg.len() + 64, 0);
                            }
                            if let Ok((plen, strong)) = crypto.open(&dg, &mut plain_buf) {
                                pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                            }
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let mut reject_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut reject_cover);
            }
            _ = &mut sleep_fut => {}
        }
    }
    dg_read_task.abort();
    dg_write_task.abort();
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
}

/// High-speed coalesced stream session runner for Hub TCP/TLS 1.3 (and legacy QUIC stream).
///
/// Batches up to 64 egress frames into a single contiguous buffer write + single `flush()`
/// (eliminating per-packet syscall & TLS record overhead), uses zero-alloc `read_framed_into`,
/// supports `OuterTransportOnly` single-AEAD, LZ4 compression, jumbo fragmentation, keepalive,
/// live tuning, remote meters, and in-band tunnel ping/speed test!
#[allow(clippy::too_many_arguments)]
pub async fn run_stream_session<R, W, F>(
    reader: R,
    writer: W,
    pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    vport: VirtualPort,
    deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    shutdown: watch::Receiver<bool>,
    cancel: Option<watch::Receiver<bool>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    F: FnMut(Vec<u8>) + Send + 'static,
{
    run_framed_session(
        reader,
        stream_writer::Stream(writer),
        pipeline,
        crypto,
        vport,
        deliver_packet,
        telemetry,
        cmd_rx,
        shutdown,
        cancel,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_bundle_session<F>(
    bond: crate::bundle::Bond,
    mut pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    vport: VirtualPort,
    deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    shutdown: watch::Receiver<bool>,
    cancel: Option<watch::Receiver<bool>>,
) where
    F: FnMut(Vec<u8>) + Send + 'static,
{
    pipeline.enable_bundle_ordering(&crypto);
    let (reader, writer) = bond.into_records();
    run_framed_session(
        reader,
        writer,
        pipeline,
        crypto,
        vport,
        deliver_packet,
        telemetry,
        cmd_rx,
        shutdown,
        cancel,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_framed_session<R, W, F>(
    mut reader: R,
    writer: W,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: Option<watch::Receiver<bool>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: stream_writer::Writer,
    F: FnMut(Vec<u8>) + Send + 'static,
{
    // Decouple stream reads into a dedicated reader task so slow/blocked writes never stall
    // inbound reads and `select!` remains cancel-safe (`read_exact` is NOT cancel-safe!).
    let read_err: Arc<Mutex<Option<io::ErrorKind>>> = Arc::new(Mutex::new(None));
    let write_err: Arc<Mutex<Option<io::ErrorKind>>> = Arc::new(Mutex::new(None));
    let read_err_slot = Arc::clone(&read_err);
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(512);
    let read_task = tokio::spawn(async move {
        let mut scratch = vec![0u8; 4096];
        loop {
            match read_framed_into(&mut reader, &mut scratch, MAX_HUB_FRAME_BYTES).await {
                Ok(len) => {
                    if in_tx.send(scratch[..len].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::UnexpectedEof
                        && let Ok(mut guard) = read_err_slot.lock()
                    {
                        *guard = Some(err.kind());
                    }
                    break;
                }
            }
        }
    });

    // Decouple stream writes into a dedicated writer task so lossy kernel TCP or HTTP/2
    // backpressure never stalls `in_rx` reads, keepalives, or reverse-direction traffic.
    use stream_writer::SLOTS as STREAM_WRITE_SLOTS;
    const STREAM_DIRECT_QUEUE_CAP: usize = 64;
    let (out_tx, mut out_rx) = stream_writer::Queue::new::<W>();
    let (pool_tx, mut pool_rx) = mpsc::channel::<stream_writer::Batch>(STREAM_WRITE_SLOTS);
    for _ in 0..STREAM_WRITE_SLOTS {
        let _ = pool_tx.try_send(stream_writer::Batch::new());
    }
    let write_err_slot = Arc::clone(&write_err);
    let write_task = tokio::spawn(async move {
        if let Err(err) = writer.run(&mut out_rx, pool_tx).await
            && let Ok(mut guard) = write_err_slot.lock()
        {
            *guard = Some(err.kind());
        }
    });

    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut seal_buf = vec![0u8; 16_384];
    let mut plain_buf = vec![0u8; 16_384];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let exit_reason;

    loop {
        if out_tx.is_closed() {
            exit_reason = write_err.lock().ok().and_then(|g| *g).map_or(
                HubSessionExitReason::PeerClosed,
                |kind| HubSessionExitReason::Io {
                    kind,
                    detail: "stream writer closed",
                },
            );
            break;
        }
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        // Coalesce ready outbound frames into a pooled write buffer without blocking reads.
        // Stage up to 64 frames when the writer queue is empty (clean-link throughput), or
        // tighten to 16 frames while writes are in flight to avoid head-of-line stalls.
        let data_slots = out_tx.data_slots();
        if data_slots > 0 || out_tx.management_slot() {
            let batch_limit = out_tx.batch_limit();
            let mut write_batch_buf = if data_slots == 0 {
                // A management-only timer poll often has nothing to send.
                stream_writer::Batch::default()
            } else {
                pool_rx
                    .try_recv()
                    .unwrap_or_else(|_| stream_writer::Batch::new())
            };
            let mut staged = 0usize;
            while staged < batch_limit {
                let Some((frame, order)) = pipeline.poll_for_stream(now, data_slots == 0) else {
                    break;
                };
                staged += 1;
                let res = match &mut crypto {
                    HubDataCrypto::OuterTransportOnly => {
                        write_batch_buf.append::<W>(&frame.bytes, order, frame.strong_control)
                    }
                    _ => {
                        let need = frame.bytes.len() + 64;
                        if seal_buf.len() < need {
                            seal_buf.resize(need, 0);
                        }
                        match crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf) {
                            Ok(n) => write_batch_buf.append::<W>(
                                &seal_buf[..n],
                                order,
                                frame.strong_control,
                            ),
                            Err(e) => Err(e),
                        }
                    }
                };
                if res.is_err() {
                    break;
                }
            }
            if !write_batch_buf.is_empty() && out_tx.enqueue(write_batch_buf).is_err() {
                exit_reason = write_err.lock().ok().and_then(|g| *g).map_or(
                    HubSessionExitReason::PeerClosed,
                    |kind| HubSessionExitReason::Io {
                        kind,
                        detail: "stream writer closed",
                    },
                );
                break;
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        // One snapshot drives both select guards. A writer may free a
        // slot at any point, including between constructing those guards.
        // In that case ready() must observe the already-released capacity.
        let has_control = pipeline.has_control_outbound();
        let has_data_slot = out_tx.data_slots() > 0;
        if (((pipeline.has_immediate_outbound(now) || has_control) && has_data_slot)
            || (has_control && out_tx.management_slot()))
            && in_rx.is_empty()
        {
            tokio::task::yield_now().await;
            continue;
        }
        let can_admit_fabric = pipeline.allows_outbound_user_data()
            && has_data_slot
            && pipeline.direct_out_len() < STREAM_DIRECT_QUEUE_CAP;
        let fabric_batch_cap = out_tx.batch_limit();

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(cancel.as_mut()) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            cmd = next_command(cmd_rx.as_mut()) => {
                rpc.command(now_us(), cmd, &mut pipeline, None);
            }
            reserve_res = out_tx.ready(has_control), if !has_data_slot => {
                if reserve_res.is_err() {
                    exit_reason = write_err
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .map_or(HubSessionExitReason::PeerClosed, |kind| {
                            HubSessionExitReason::Io {
                                kind,
                                detail: "stream writer closed",
                            }
                        });
                    break;
                }
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, fabric_batch_cap), if can_admit_fabric => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            n = in_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = read_err
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .map_or(HubSessionExitReason::PeerClosed, |kind| {
                            HubSessionExitReason::Io {
                                kind,
                                detail: "stream reader failed",
                            }
                        });
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                for frame in rx_batch.drain(..) {
                    match &mut crypto {
                        HubDataCrypto::OuterTransportOnly => {
                            pipeline.on_wire_payload(now, &frame, true, &mut delivered, &mut events);
                        }
                        _ => {
                            if plain_buf.len() < frame.len() + 64 {
                                plain_buf.resize(frame.len() + 64, 0);
                            }
                            if let Ok((plen, strong)) = crypto.open(&frame, &mut plain_buf) {
                                pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                            }
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let mut reject_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut reject_cover);
            }
            _ = &mut sleep_fut => {}
        }
    }
    read_task.abort();
    write_task.abort();
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
}

/// High-speed sharded server UDP peer worker with Swift FEC/ARQ, LZ4, jumbo MTU,
/// Compact v3 / ChaCha20Poly1305, live UDP cover switch, authenticated NAT roaming,
/// keepalive/idle expiry, remote meters, and tunnel speed/ping responder!
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_server_peer_session<F, C, T>(
    socket: Arc<UdpSocket>,
    peer_id: HubPeerId,
    generation: u64,
    mut cover: CoverConfig,
    cid: SessionCid,
    client_cid: u64,
    ssrc: SessionSsrc,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut remote_addr: SocketAddr,
    mut vport: VirtualPort,
    mut ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    mut deliver_packet: F,
    mut rebuild_cover: C,
    mut on_tx_datagram: T,
    telemetry: SharedPeerTelemetry,
    clock_origin: Instant,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) -> (u64, u64)
where
    F: FnMut(Vec<u8>),
    C: FnMut(Appearance, u64, u64, u32) -> Option<CoverConfig>,
    T: FnMut(usize),
{
    let now_us = || u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut plain_buf = vec![0u8; 4096];
    let mut seal_buf = vec![0u8; 4096];
    let mut wire_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut tx_pkt_num = 1u32;
    let mut cover_decode_errs = 0u64;
    let mut aead_open_errs = 0u64;
    let mut prev_cover: Option<CoverConfig> = None;
    let exit_reason;

    loop {
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        // Drain ready outbound frames (Swift sources/repairs/feedback + Direct + Control).
        let mut sent = 0usize;
        while sent < 128 {
            let Some(frame) = pipeline.poll_outbound(now) else {
                break;
            };
            sent += 1;
            let need = frame.bytes.len() + 128;
            if seal_buf.len() < need {
                seal_buf.resize(need, 0);
            }
            if wire_buf.len() < need + 64 {
                wire_buf.resize(need + 64, 0);
            }
            if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf) {
                tx_pkt_num = tx_pkt_num.wrapping_add(1);
                let meta = PacketMeta {
                    phase: CoverPhase::Established,
                    packet_number: CoverPacketNumber(tx_pkt_num),
                    media_timestamp: MediaTimestamp(tx_pkt_num.wrapping_mul(160)),
                };
                if let Ok(wlen) = cover.encode(meta, &seal_buf[..slen], &mut wire_buf)
                    && (socket.try_send_to(&wire_buf[..wlen], remote_addr).is_ok()
                        || socket.send_to(&wire_buf[..wlen], remote_addr).await.is_ok())
                {
                    on_tx_datagram(wlen);
                }
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if sent == 128 && pipeline.has_immediate_outbound(now) && ingress_rx.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            biased;
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(Some(&mut cancel)) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            n = ingress_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                for (src_addr, datagram) in rx_batch.drain(..) {
                    let decoded = match cover.decode(&datagram) {
                        Ok(d) => d,
                        Err(_) => match prev_cover.as_ref().and_then(|pc| pc.decode(&datagram).ok()) {
                            Some(d) => d,
                            None => {
                                cover_decode_errs = cover_decode_errs.saturating_add(1);
                                continue;
                            }
                        },
                    };
                    if plain_buf.len() < decoded.protected.len() + 64 {
                        plain_buf.resize(decoded.protected.len() + 64, 0);
                    }
                    let Ok((plen, strong)) = crypto.open(decoded.protected, &mut plain_buf) else {
                        aead_open_errs = aead_open_errs.saturating_add(1);
                        continue;
                    };
                    if remote_addr != src_addr {
                        remote_addr = src_addr;
                        if let Ok(mut guard) = sessions.lock() {
                            let _ = guard.record_authenticated_roam_lane(
                                peer_id,
                                pipeline.lane_role().lane_id(),
                                generation,
                                src_addr,
                                now,
                            );
                        }
                    }
                    pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let lane = pipeline.lane_role().lane_id();
                let mut switch_cb = |new_app: Appearance| -> bool {
                    if let Some(new_cover) = rebuild_cover(new_app, cid.0, client_cid, ssrc.0) {
                        let Ok(mut table) = sessions.lock() else { return false; };
                        if table.record_udp_cover_lane(
                            peer_id, lane, generation, super::active_carrier_for_appearance(new_app),
                        ).is_err() {
                            return false;
                        }
                        prev_cover = Some(cover);
                        cover = new_cover;
                        true
                    } else {
                        false
                    }
                };
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut switch_cb);
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
    (cover_decode_errs, aead_open_errs)
}

/// High-speed Hub UDP client session runner with batch `try_recv_from`, Swift FEC/ARQ,
/// Aligned/Packed record switching, LZ4, jumbo MTU, live UDP cover switch, NAT roaming,
/// live tuning, remote meters, in-band ping/speed test, and bounded same-flow transient
/// bare-UDP send-error recovery.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_client_session<C, P>(
    active_sock: UdpSocket,
    remote: SocketAddr,
    cover: CoverConfig,
    client_cid: u64,
    server_cid: u64,
    server_ssrc: u32,
    pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    vport: VirtualPort,
    rebuild_cover: C,
    protect_socket: P,
    telemetry: SharedPeerTelemetry,
    cmd_rx: mpsc::Receiver<HubClientCommand>,
    shutdown: watch::Receiver<bool>,
) where
    C: FnMut(Appearance, u64, u64, u32) -> Option<CoverConfig>,
    P: FnMut(&UdpSocket) -> io::Result<()>,
{
    let _ = run_udp_client_session_with_sender(
        active_sock,
        remote,
        cover,
        client_cid,
        server_cid,
        server_ssrc,
        pipeline,
        crypto,
        vport,
        rebuild_cover,
        protect_socket,
        |sock, buf, dst| sock.try_send_to(buf, dst),
        HubUdpFlowRecoveryConfig::default(),
        telemetry,
        cmd_rx,
        shutdown,
    )
    .await;
}

/// Testable bare-UDP Hub client runner with injectable send seam and bounded same-flow
/// transient send-error recovery (`ConnectionRefused`, `HostUnreachable`,
/// `NetworkUnreachable`, `NetworkDown`).
///
/// Retains the exact immutable sealed+cover-encoded datagram and its original deadline
/// without repolling, resealing, advancing AEAD packet numbers, or recharging pacing.
/// Restores `path_unavailable = false` only after a fresh authenticated same-session
/// datagram passes cover decode and `crypto.open(...)`.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_client_session_with_sender<C, P, S>(
    mut active_sock: UdpSocket,
    remote: SocketAddr,
    mut cover: CoverConfig,
    client_cid: u64,
    server_cid: u64,
    server_ssrc: u32,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut rebuild_cover: C,
    mut protect_socket: P,
    mut send_wire: S,
    recovery_cfg: HubUdpFlowRecoveryConfig,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: mpsc::Receiver<HubClientCommand>,
    mut shutdown: watch::Receiver<bool>,
) -> HubSessionTermination
where
    C: FnMut(Appearance, u64, u64, u32) -> Option<CoverConfig>,
    P: FnMut(&UdpSocket) -> io::Result<()>,
    S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize>,
{
    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut seal_buf = vec![0u8; 4096];
    let mut wire_buf = vec![0u8; 4096];
    let mut rx_buf = vec![0u8; MAX_HUB_FRAME_BYTES];
    let mut plain_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut pkt_num = 1u32;
    let mut pending_roam_bind: Option<SocketAddr> = None;
    let mut prev_cover: Option<CoverConfig> = None;
    let mut retained: Option<RetainedUdpSend> = None;
    let mut recovery = HubUdpFlowRecoverySnapshot::default();
    let mut exit_reason = HubSessionExitReason::Shutdown;
    let retry_interval_us = recovery_cfg.retry_interval_micros.max(1_000);
    let retain_deadline_us = recovery_cfg.retain_deadline_micros.max(retry_interval_us);

    loop {
        if let Some(new_bind) = pending_roam_bind.take()
            && let Ok(rebound) = UdpSocket::bind(new_bind).await
        {
            tune_udp_socket_buffers(
                &rebound,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_RCVBUF,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_SNDBUF,
            );
            if protect_socket(&rebound).is_ok() {
                active_sock = rebound;
            }
        }

        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, !recovery.path_unavailable) {
            exit_reason = reason;
            break;
        }

        // 1. Service any retained immutable sealed wire datagram first (never repoll/reseal/extend deadline!).
        let mut terminal_io: Option<HubSessionExitReason> = None;
        if let Some(held) = retained.as_mut() {
            if now >= held.deadline_us {
                terminal_io = Some(HubSessionExitReason::Io {
                    kind: held.error_kind,
                    detail: "udp retained send deadline expired",
                });
            } else if now >= held.next_retry_us {
                recovery.retry_attempts = recovery.retry_attempts.saturating_add(1);
                match send_wire(&active_sock, &held.wire_bytes, remote) {
                    Ok(_) => {
                        retained = None;
                        recovery.has_retained_datagram = false;
                        telemetry.update_flow_recovery(recovery);
                    }
                    Err(err) if is_transient_udp_send_error(err.kind()) => {
                        recovery.send_failures = recovery.send_failures.saturating_add(1);
                        recovery.last_error = Some(err.kind());
                        held.error_kind = err.kind();
                        // Keep original `held.deadline_us` untouched; advance only bounded retry cadence.
                        held.next_retry_us = now.saturating_add(retry_interval_us);
                        telemetry.update_flow_recovery(recovery);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        held.next_retry_us = now.saturating_add(1_000);
                    }
                    Err(err) => {
                        terminal_io = Some(HubSessionExitReason::Io {
                            kind: err.kind(),
                            detail: "udp retained send failed",
                        });
                    }
                }
            }
        }
        if let Some(reason) = terminal_io {
            exit_reason = reason;
            break;
        }

        // 2. Drain outbound batch only when no sealed datagram is currently held for retry.
        let mut sent = 0usize;
        if retained.is_none() {
            while sent < 128 {
                let Some(frame) = pipeline.poll_outbound(now) else {
                    break;
                };
                sent += 1;
                let need = frame.bytes.len() + 128;
                if seal_buf.len() < need {
                    seal_buf.resize(need, 0);
                }
                if wire_buf.len() < need + 64 {
                    wire_buf.resize(need + 64, 0);
                }
                if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf) {
                    pkt_num = pkt_num.wrapping_add(1);
                    let meta = PacketMeta {
                        phase: CoverPhase::Established,
                        packet_number: CoverPacketNumber(pkt_num),
                        media_timestamp: MediaTimestamp(pkt_num.wrapping_mul(160)),
                    };
                    if let Ok(wlen) = cover.encode(meta, &seal_buf[..slen], &mut wire_buf) {
                        let send_res = match send_wire(&active_sock, &wire_buf[..wlen], remote) {
                            Ok(n) => Ok(n),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                active_sock.send_to(&wire_buf[..wlen], remote).await
                            }
                            Err(e) => Err(e),
                        };
                        match send_res {
                            Ok(_) => {}
                            Err(err) if is_transient_udp_send_error(err.kind()) => {
                                // Retain exact sealed bytes with original deadline; never repoll or reseal!
                                let deadline_us = now.saturating_add(retain_deadline_us);
                                retained = Some(RetainedUdpSend {
                                    wire_bytes: wire_buf[..wlen].to_vec(),
                                    deadline_us,
                                    next_retry_us: now.saturating_add(retry_interval_us),
                                    error_kind: err.kind(),
                                });
                                recovery.path_unavailable = true;
                                recovery.send_failures = recovery.send_failures.saturating_add(1);
                                recovery.has_retained_datagram = true;
                                recovery.last_error = Some(err.kind());
                                telemetry.update_flow_recovery(recovery);
                                break;
                            }
                            Err(err) => {
                                #[cfg(any(target_os = "linux", target_os = "android"))]
                                if matches!(err.raw_os_error(), Some(90 | 105)) {
                                    // Non-fatal EMSGSIZE / ENOBUFS: clamp MTU on EMSGSIZE and continue.
                                    if err.raw_os_error() == Some(90) {
                                        let fallback =
                                            u16::try_from(wlen.saturating_sub(1)).unwrap_or(1200);
                                        pipeline.clamp_path_mtu_on_emsgsize(fallback, 96);
                                    }
                                    continue;
                                }
                                exit_reason = HubSessionExitReason::Io {
                                    kind: err.kind(),
                                    detail: "udp send failed",
                                };
                                terminal_io = Some(exit_reason.clone());
                                break;
                            }
                        }
                    }
                }
            }
        }
        if terminal_io.is_some() {
            break;
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
            telemetry.update_flow_recovery(recovery);
        }

        if retained.is_none() && sent == 128 && pipeline.has_immediate_outbound(now) {
            tokio::task::yield_now().await;
            continue;
        }

        let mut wait_dur = if let Some(held) = &retained {
            let target = held.next_retry_us.min(held.deadline_us);
            Duration::from_micros(target.saturating_sub(now).max(500))
        } else {
            rpc.wait_duration(now, &pipeline)
        };
        if pipeline.idle_timeout_secs() > 0 {
            wait_dur = wait_dur.min(Duration::from_millis(100));
        }
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);
        let admit_native = pipeline.allows_outbound_user_data()
            && !recovery.path_unavailable
            && retained.is_none();

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            cmd = next_command(Some(&mut cmd_rx)) => {
                rpc.command(now_us(), cmd, &mut pipeline, Some(&mut pending_roam_bind));
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if admit_native => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            in_res = active_sock.recv_from(&mut rx_buf) => {
                let Ok((first_n, _)) = in_res else {
                    continue;
                };
                let now = now_us();
                delivered.clear();
                events.clear();
                // Process first datagram, then nonblocking drain up to 63 more!
                let mut cur_n = first_n;
                for batch_idx in 0..64 {
                    if batch_idx > 0 {
                        match active_sock.try_recv_from(&mut rx_buf) {
                            Ok((n, _)) => cur_n = n,
                            Err(_) => break,
                        }
                    }
                    let decoded = cover
                        .decode(&rx_buf[..cur_n])
                        .ok()
                        .or_else(|| {
                            let pending = rpc.pending_cover.as_ref()?;
                            rebuild_cover(pending.appearance, client_cid, server_cid, server_ssrc)?
                                .decode(&rx_buf[..cur_n]).ok()
                        })
                        .or_else(|| {
                            prev_cover
                                .as_ref()
                                .and_then(|pc| pc.decode(&rx_buf[..cur_n]).ok())
                        });
                    if let Some(dec) = decoded {
                        if plain_buf.len() < dec.protected.len() + 64 {
                            plain_buf.resize(dec.protected.len() + 64, 0);
                        }
                        if let Ok((plen, strong)) = crypto.open(dec.protected, &mut plain_buf) {
                            // Fresh authenticated same-session input restores path availability!
                            if recovery.path_unavailable {
                                recovery.path_unavailable = false;
                                recovery.authenticated_resumptions =
                                    recovery.authenticated_resumptions.saturating_add(1);
                                telemetry.update_flow_recovery(recovery);
                            }
                            pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    let _ = vport.try_send_to_fabric(pkt);
                }
                let mut switch_cb = |new_app: Appearance| -> bool {
                    if let Some(new_cover) = rebuild_cover(new_app, client_cid, server_cid, server_ssrc) {
                        prev_cover = Some(cover);
                        cover = new_cover;
                        true
                    } else {
                        false
                    }
                };
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut switch_cb);
            }
            _ = &mut sleep_fut => {}
        }
    }
    telemetry.update_flow_recovery(recovery);
    finalize_termination(&telemetry, &pipeline, now_us(), exit_reason)
}

/// High-speed server OpenVPN-like (`P_DATA_V2`) peer worker running full [`HubSessionPipeline`]
/// (Swift FEC/ARQ, LZ4, jumbo MTU, Compact v3 / ChaCha20Poly1305, NAT roaming, live tuning,
/// remote meters, and tunnel speed/ping responder).
#[allow(clippy::too_many_arguments)]
pub async fn run_openvpn_server_peer_session<F, T>(
    socket: Arc<UdpSocket>,
    peer_id: HubPeerId,
    generation: u64,
    peer_id24: u32,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut remote_addr: SocketAddr,
    mut vport: VirtualPort,
    mut ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    mut deliver_packet: F,
    mut on_tx_datagram: T,
    telemetry: SharedPeerTelemetry,
    clock_origin: Instant,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) -> (u64, u64)
where
    F: FnMut(Vec<u8>),
    T: FnMut(usize),
{
    use crate::hub::openvpn_carrier::{PeekedOpenVpn, encode_openvpn_data_v2, peek_openvpn_udp};

    let now_us = || u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut plain_buf = vec![0u8; 4096];
    let mut seal_buf = vec![0u8; 4096];
    let mut wire_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut cover_decode_errs = 0u64;
    let mut aead_open_errs = 0u64;
    let exit_reason;

    loop {
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        while sent < 128 {
            let Some(frame) = pipeline.poll_outbound(now) else {
                break;
            };
            sent += 1;
            let need = frame.bytes.len() + 128;
            if seal_buf.len() < need {
                seal_buf.resize(need, 0);
            }
            if wire_buf.len() < need + 16 {
                wire_buf.resize(need + 16, 0);
            }
            if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf)
                && let Ok(wlen) =
                    encode_openvpn_data_v2(peer_id24, &seal_buf[..slen], &mut wire_buf)
                && (socket.try_send_to(&wire_buf[..wlen], remote_addr).is_ok()
                    || socket.send_to(&wire_buf[..wlen], remote_addr).await.is_ok())
            {
                on_tx_datagram(wlen);
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if sent == 128 && pipeline.has_immediate_outbound(now) && ingress_rx.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            biased;
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(Some(&mut cancel)) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            n = ingress_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                for (src_addr, datagram) in rx_batch.drain(..) {
                    let Some(PeekedOpenVpn::Data { protected, .. }) = peek_openvpn_udp(&datagram) else {
                        cover_decode_errs = cover_decode_errs.saturating_add(1);
                        continue;
                    };
                    if plain_buf.len() < protected.len() + 64 {
                        plain_buf.resize(protected.len() + 64, 0);
                    }
                    let Ok((plen, strong)) = crypto.open(protected, &mut plain_buf) else {
                        aead_open_errs = aead_open_errs.saturating_add(1);
                        continue;
                    };
                    if remote_addr != src_addr {
                        remote_addr = src_addr;
                        if let Ok(mut guard) = sessions.lock() {
                            let _ = guard.record_authenticated_roam_lane(
                                peer_id,
                                pipeline.lane_role().lane_id(),
                                generation,
                                src_addr,
                                now,
                            );
                        }
                    }
                    pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let mut no_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut no_cover);
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
    (cover_decode_errs, aead_open_errs)
}

/// High-speed Hub OpenVPN-like (`P_DATA_V2`) client session runner.
#[allow(clippy::too_many_arguments)]
pub async fn run_openvpn_client_session<P>(
    mut active_sock: UdpSocket,
    remote: SocketAddr,
    peer_id24: u32,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut protect_socket: P,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: mpsc::Receiver<HubClientCommand>,
    mut shutdown: watch::Receiver<bool>,
) where
    P: FnMut(&UdpSocket) -> io::Result<()>,
{
    use crate::hub::openvpn_carrier::{PeekedOpenVpn, encode_openvpn_data_v2, peek_openvpn_udp};

    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut seal_buf = vec![0u8; 4096];
    let mut wire_buf = vec![0u8; 4096];
    let mut rx_buf = vec![0u8; MAX_HUB_FRAME_BYTES];
    let mut plain_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut pending_roam_bind: Option<SocketAddr> = None;
    let exit_reason;

    loop {
        if let Some(new_bind) = pending_roam_bind.take()
            && let Ok(rebound) = UdpSocket::bind(new_bind).await
        {
            tune_udp_socket_buffers(
                &rebound,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_RCVBUF,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_SNDBUF,
            );
            if protect_socket(&rebound).is_ok() {
                active_sock = rebound;
            }
        }

        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        while sent < 128 {
            let Some(frame) = pipeline.poll_outbound(now) else {
                break;
            };
            sent += 1;
            let need = frame.bytes.len() + 128;
            if seal_buf.len() < need {
                seal_buf.resize(need, 0);
            }
            if wire_buf.len() < need + 16 {
                wire_buf.resize(need + 16, 0);
            }
            if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf)
                && let Ok(wlen) =
                    encode_openvpn_data_v2(peer_id24, &seal_buf[..slen], &mut wire_buf)
                && active_sock.try_send_to(&wire_buf[..wlen], remote).is_err()
            {
                let _ = active_sock.send_to(&wire_buf[..wlen], remote).await;
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if sent == 128 && pipeline.has_immediate_outbound(now) {
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            cmd = next_command(Some(&mut cmd_rx)) => {
                rpc.command(now_us(), cmd, &mut pipeline, Some(&mut pending_roam_bind));
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            in_res = active_sock.recv_from(&mut rx_buf) => {
                let Ok((first_n, _)) = in_res else {
                    continue;
                };
                let now = now_us();
                delivered.clear();
                events.clear();
                let mut cur_n = first_n;
                for batch_idx in 0..64 {
                    if batch_idx > 0 {
                        match active_sock.try_recv_from(&mut rx_buf) {
                            Ok((n, _)) => cur_n = n,
                            Err(_) => break,
                        }
                    }
                    if let Some(PeekedOpenVpn::Data { protected, .. }) = peek_openvpn_udp(&rx_buf[..cur_n]) {
                        if plain_buf.len() < protected.len() + 64 {
                            plain_buf.resize(protected.len() + 64, 0);
                        }
                        if let Ok((plen, strong)) = crypto.open(protected, &mut plain_buf) {
                            pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    let _ = vport.try_send_to_fabric(pkt);
                }
                let mut no_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut no_cover);
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
}

// The held packet stays in the runner's existing packet buffer. Never re-poll,
// re-charge, re-seal or patch its ACK while the kernel has not accepted it.
struct HeldRawPacket {
    next_seq: u32,
    ack: u32,
    retry_us: u64,
    deadline_us: u64,
}

impl HeldRawPacket {
    const RETRY_US: u64 = 1_000;
    const MAX_WAIT_US: u64 = 5_000_000;

    fn reschedule(&mut self, now: u64) {
        self.retry_us = now.saturating_add(Self::RETRY_US).min(self.deadline_us);
    }
}

fn raw_send_busy(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) || (cfg!(any(target_os = "linux", target_os = "android")) && err.raw_os_error() == Some(105)) // ENOBUFS
}

/// High-speed Fake TCP (`raw-packet`) packet-phase session runner shared by both
/// Hub server and Hub client (sends valid IPv4 + TCP `PSH|ACK` frames with monotonic
/// sequence numbers and optional 5-byte `tls-like` cover over any raw send callback).
#[allow(clippy::too_many_arguments)]
pub async fn run_fake_tcp_packet_session<S, F>(
    local: std::net::SocketAddrV4,
    remote: std::net::SocketAddrV4,
    seq: u32,
    ack: u32,
    tls_like_cover: bool,
    pipeline: HubSessionPipeline,
    crypto: HubDataCrypto,
    vport: VirtualPort,
    ingress_rx: mpsc::Receiver<Vec<u8>>,
    send_raw_ipv4: S,
    deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    shutdown: watch::Receiver<bool>,
    cancel: Option<watch::Receiver<bool>>,
    on_first_valid_rx: Option<Box<dyn FnOnce() + Send>>,
) where
    S: FnMut(&[u8]) -> io::Result<()>,
    F: FnMut(Vec<u8>),
{
    run_raw_session(
        local,
        remote,
        seq,
        ack,
        tls_like_cover,
        pipeline,
        crypto,
        vport,
        ingress_rx,
        send_raw_ipv4,
        deliver_packet,
        telemetry,
        cmd_rx,
        shutdown,
        cancel,
        on_first_valid_rx,
    )
    .await;
}

// Keep the byte-vector entry point for other carriers, with the timestamped
// receive channel confined to the dedicated RawPacket client.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_raw_session<S, F>(
    local: std::net::SocketAddrV4,
    remote: std::net::SocketAddrV4,
    mut seq: u32,
    mut ack: u32,
    tls_like_cover: bool,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut ingress_rx: mpsc::Receiver<impl Into<RawSessionPacket>>,
    mut send_raw_ipv4: S,
    mut deliver_packet: F,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: Option<mpsc::Receiver<HubClientCommand>>,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: Option<watch::Receiver<bool>>,
    mut on_first_valid_rx: Option<Box<dyn FnOnce() + Send>>,
) where
    S: FnMut(&[u8]) -> io::Result<()>,
    F: FnMut(Vec<u8>),
{
    use crate::hub::raw_carrier::{
        encode_fake_tcp_ack, finish_fake_tcp_packet, parse_ipv4_tcp, raw_payload_offset,
        unwrap_fake_tcp_payload,
    };

    const FAKE_TCP_ACK_BYTES: i32 = 16_384;
    const FAKE_TCP_ACK_INTERVAL_US: u64 = 20_000;

    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    pipeline.enable_raw_recovery();
    let prefix = raw_payload_offset(tls_like_cover);
    let mut plain_buf = vec![0u8; 4096];
    let mut pkt_buf = Vec::with_capacity(4096);
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch = Vec::with_capacity(64);
    let raw_ingress = telemetry.raw_ingress();
    let mut drain = RawDrainStats::default();
    let mut backlogged_since = None;
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut ip_id = 1u16;
    let mut last_sent_ack = ack;
    let mut last_ack_tx_us = 0u64;
    let mut saw_valid_rx_since_ack = false;
    let mut held: Option<HeldRawPacket> = None;
    let exit_reason;

    'session: loop {
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, held.is_none()) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        // When `on_first_valid_rx` is still armed (Hub `--carrier tcp` server waiting for
        // client's first valid raw capsule after sending `S_CONF`), defer outbound raw TX
        // so server's raw capsules can never collide with a retransmitted `S_CONF` TCP
        // segment on an unsilenced client `TcpStream` under heavy loss.
        while on_first_valid_rx.is_none() && sent < 128 {
            let (next_seq, packet_ack) = if let Some(packet) = held.as_ref() {
                if now >= packet.deadline_us {
                    exit_reason = HubSessionExitReason::Io {
                        kind: io::ErrorKind::TimedOut,
                        detail: "raw packet send deadline expired",
                    };
                    break 'session;
                }
                if now < packet.retry_us {
                    break;
                }
                (packet.next_seq, packet.ack)
            } else {
                let Some(frame) = pipeline.poll_outbound(now) else {
                    break;
                };
                // Seal directly into the packet buffer. Truncate to the actual
                // record length before computing checksums or retaining a retry.
                if frame.bytes.len() > usize::from(u16::MAX) - prefix {
                    exit_reason = HubSessionExitReason::Io {
                        kind: io::ErrorKind::InvalidData,
                        detail: "raw packet encoding failed",
                    };
                    break 'session;
                }
                pkt_buf.resize(prefix + frame.bytes.len() + 128, 0);
                let Ok(slen) =
                    crypto.seal(&frame.bytes, frame.strong_control, &mut pkt_buf[prefix..])
                else {
                    exit_reason = HubSessionExitReason::Io {
                        kind: io::ErrorKind::InvalidData,
                        detail: "raw packet sealing failed",
                    };
                    break 'session;
                };
                pkt_buf.truncate(prefix + slen);
                if finish_fake_tcp_packet(
                    local,
                    remote,
                    ip_id,
                    seq,
                    ack,
                    tls_like_cover,
                    &mut pkt_buf,
                )
                .is_err()
                {
                    exit_reason = HubSessionExitReason::Io {
                        kind: io::ErrorKind::InvalidData,
                        detail: "raw packet encoding failed",
                    };
                    break 'session;
                }
                let len = pkt_buf.len() - crate::hub::raw_carrier::RAW_IPV4_TCP_HEADER_BYTES;
                (seq.wrapping_add(len as u32), ack)
            };
            sent += 1;
            match send_raw_ipv4(&pkt_buf) {
                Ok(()) => {
                    held = None;
                    ip_id = ip_id.wrapping_add(1).max(1);
                    seq = next_seq;
                    last_sent_ack = packet_ack;
                    last_ack_tx_us = now;
                    saw_valid_rx_since_ack = ack != packet_ack;
                }
                Err(err) if raw_send_busy(&err) => {
                    let failed_at = now_us();
                    held.get_or_insert_with(|| HeldRawPacket {
                        next_seq,
                        ack: packet_ack,
                        retry_us: failed_at,
                        deadline_us: failed_at.saturating_add(HeldRawPacket::MAX_WAIT_US),
                    })
                    .reschedule(failed_at);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::WriteZero => {
                    exit_reason = HubSessionExitReason::Io {
                        kind: err.kind(),
                        detail: "short raw packet send",
                    };
                    break 'session;
                }
                Err(err) => {
                    // Preserve the existing path-loss and MTU recovery policy.
                    held = None;
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if err.raw_os_error() == Some(90) {
                        let fallback =
                            u16::try_from(pkt_buf.len().saturating_sub(1)).unwrap_or(1200);
                        let probed = l2tunnel_platform_linux::probe_ipv4_route_mtu(remote)
                            .ok()
                            .filter(|&m| usize::from(m) < pkt_buf.len())
                            .unwrap_or(fallback);
                        pipeline.clamp_path_mtu_on_emsgsize(probed, 88);
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    let _ = err;
                }
            }
        }

        // Emit a bare TCP ACK after authenticated inbound progress during unidirectional
        // bursts so stateful NAT/firewall TCP windows advance without waiting for reverse data.
        let unacked_bytes = ack.wrapping_sub(last_sent_ack) as i32;
        if held.is_none()
            && on_first_valid_rx.is_none()
            && saw_valid_rx_since_ack
            && (unacked_bytes >= FAKE_TCP_ACK_BYTES
                || (unacked_bytes > 0
                    && now.saturating_sub(last_ack_tx_us) >= FAKE_TCP_ACK_INTERVAL_US))
            && encode_fake_tcp_ack(local, remote, ip_id, seq, ack, &mut pkt_buf).is_ok()
            && send_raw_ipv4(&pkt_buf).is_ok()
        {
            ip_id = ip_id.wrapping_add(1).max(1);
            last_sent_ack = ack;
            last_ack_tx_us = now;
            saw_valid_rx_since_ack = false;
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if held.is_none()
            && sent == 128
            && pipeline.has_immediate_outbound(now)
            && ingress_rx.is_empty()
        {
            tokio::task::yield_now().await;
            continue;
        }

        let mut wait_dur = rpc.wait_duration(now, &pipeline);
        if on_first_valid_rx.is_none() && saw_valid_rx_since_ack && ack != last_sent_ack {
            wait_dur = wait_dur.min(Duration::from_micros(FAKE_TCP_ACK_INTERVAL_US));
        }
        if let Some(packet) = &held {
            // Ignore already-ready TX work until the retry. RX and shutdown
            // remain selectable even when the fabric has a full backlog.
            wait_dur = Duration::from_micros(packet.retry_us.saturating_sub(now_us()));
        }
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(cancel.as_mut()) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            cmd = next_command(cmd_rx.as_mut()) => {
                rpc.command(now_us(), cmd, &mut pipeline, None);
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if held.is_none() && pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            n = ingress_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                let removed_at = Instant::now();
                if let Some(start) = backlogged_since {
                    drain.max_backlogged_gap_us = drain.max_backlogged_gap_us.max(elapsed_us(removed_at, start));
                }
                backlogged_since = (!ingress_rx.is_empty()).then_some(removed_at);
                for raw_pkt in rx_batch.drain(..) {
                    let packet: RawSessionPacket = raw_pkt.into();
                    if let Some(at) = packet.admitted {
                        drain.remove(removed_at, at);
                    }
                    let Some(parsed) = parse_ipv4_tcp(&packet.bytes).filter(|p| p.src == remote && p.dst == local) else {
                        drain.invalid = drain.invalid.saturating_add(1);
                        continue;
                    };
                    if parsed.payload.is_empty() {
                        drain.empty = drain.empty.saturating_add(1);
                        continue;
                    }
                    let Some(protected) = unwrap_fake_tcp_payload(parsed.payload, tls_like_cover) else {
                        drain.invalid_cover = drain.invalid_cover.saturating_add(1);
                        continue;
                    };
                    if plain_buf.len() < protected.len() + 64 {
                        plain_buf.resize(protected.len() + 64, 0);
                    }
                    let Ok((plen, strong)) = crypto.open(protected, &mut plain_buf) else {
                        drain.open_failed = drain.open_failed.saturating_add(1);
                        continue;
                    };
                    drain.opened = drain.opened.saturating_add(1);
                    let next_ack = parsed.seq.wrapping_add(parsed.payload.len() as u32);
                    if (next_ack.wrapping_sub(ack) as i32) > 0 {
                        ack = next_ack;
                    }
                    if let Some(cb) = on_first_valid_rx.take() {
                        cb();
                    }
                    saw_valid_rx_since_ack = true;
                    pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                }
                if let Some(stats) = &raw_ingress {
                    drain.deliver(&vport, &mut delivered, &mut deliver_packet).await;
                    stats.publish_drain(drain);
                } else {
                    for pkt in delivered.drain(..) {
                        deliver_packet(pkt);
                    }
                }
                let mut no_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut no_cover);
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
}

/// High-speed Hub obfuscated UDP (`udp-obfs`) per-peer server session runner.
///
/// Ingress datagrams delivered over `ingress_rx` have already been unmasked by
/// [`l2tunnel_security::udp_obfs::UdpObfs`] and CID-demuxed by the listener loop;
/// outbound frames are sealed with `obfs` before sending so zero cleartext magic or
/// header bytes appear on the wire.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_obfs_server_peer_session<F, T>(
    socket: Arc<UdpSocket>,
    obfs: Arc<l2tunnel_security::udp_obfs::UdpObfs>,
    peer_id: HubPeerId,
    generation: u64,
    cid: u64,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut remote_addr: SocketAddr,
    mut vport: VirtualPort,
    mut ingress_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: Arc<Mutex<SessionTable>>,
    mut deliver_packet: F,
    mut on_tx_datagram: T,
    telemetry: SharedPeerTelemetry,
    clock_origin: Instant,
    mut shutdown: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) -> u64
where
    F: FnMut(Vec<u8>),
    T: FnMut(usize),
{
    use crate::hub::obfs_carrier::seal_obfs_data;

    let now_us = || u64::try_from(clock_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut plain_buf = vec![0u8; 4096];
    let mut seal_buf = vec![0u8; 4096];
    let mut inner_buf = Vec::with_capacity(4096);
    let mut wire_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut aead_open_errs = 0u64;
    let exit_reason;

    loop {
        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        while sent < 128 {
            let Some(frame) = pipeline.poll_outbound(now) else {
                break;
            };
            sent += 1;
            let need = frame.bytes.len() + 128;
            if seal_buf.len() < need {
                seal_buf.resize(need, 0);
            }
            if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf)
                && let Ok(wlen) =
                    seal_obfs_data(&obfs, cid, &seal_buf[..slen], &mut inner_buf, &mut wire_buf)
                && (socket.try_send_to(&wire_buf[..wlen], remote_addr).is_ok()
                    || socket.send_to(&wire_buf[..wlen], remote_addr).await.is_ok())
            {
                on_tx_datagram(wlen);
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if sent == 128 && pipeline.has_immediate_outbound(now) && ingress_rx.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            biased;
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            _ = signaled(Some(&mut cancel)) => {
                exit_reason = HubSessionExitReason::Cancelled;
                break;
            }
            n = ingress_rx.recv_many(&mut rx_batch, 64) => {
                if n == 0 {
                    exit_reason = HubSessionExitReason::PeerClosed;
                    break;
                }
                let now = now_us();
                delivered.clear();
                events.clear();
                for (src_addr, protected) in rx_batch.drain(..) {
                    if plain_buf.len() < protected.len() + 64 {
                        plain_buf.resize(protected.len() + 64, 0);
                    }
                    let Ok((plen, strong)) = crypto.open(&protected, &mut plain_buf) else {
                        aead_open_errs = aead_open_errs.saturating_add(1);
                        continue;
                    };
                    if remote_addr != src_addr {
                        remote_addr = src_addr;
                        if let Ok(mut guard) = sessions.lock() {
                            let _ = guard.record_authenticated_roam_lane(
                                peer_id,
                                pipeline.lane_role().lane_id(),
                                generation,
                                src_addr,
                                now,
                            );
                        }
                    }
                    pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                }
                for pkt in delivered.drain(..) {
                    deliver_packet(pkt);
                }
                let mut no_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut no_cover);
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
    aead_open_errs
}

/// High-speed Hub obfuscated UDP (`udp-obfs`) client session runner.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_obfs_client_session<P>(
    mut active_sock: UdpSocket,
    remote: SocketAddr,
    obfs: Arc<l2tunnel_security::udp_obfs::UdpObfs>,
    server_cid: u64,
    mut pipeline: HubSessionPipeline,
    mut crypto: HubDataCrypto,
    mut vport: VirtualPort,
    mut protect_socket: P,
    telemetry: SharedPeerTelemetry,
    mut cmd_rx: mpsc::Receiver<HubClientCommand>,
    mut shutdown: watch::Receiver<bool>,
) where
    P: FnMut(&UdpSocket) -> io::Result<()>,
{
    use crate::hub::obfs_carrier::{OpenedObfsPacket, open_obfs_packet, seal_obfs_data};

    let origin = Instant::now();
    let now_us = || u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut seal_buf = vec![0u8; 4096];
    let mut inner_buf = Vec::with_capacity(4096);
    let mut wire_buf = vec![0u8; 4096];
    let mut rx_buf = vec![0u8; MAX_HUB_FRAME_BYTES];
    let mut open_buf = vec![0u8; 4096];
    let mut plain_buf = vec![0u8; 4096];
    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut delivered: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut events: Vec<HubPipelineEvent> = Vec::with_capacity(8);
    let mut rpc = ControlRpcState::default();
    let mut pending_roam_bind: Option<SocketAddr> = None;
    let exit_reason;

    loop {
        if let Some(new_bind) = pending_roam_bind.take()
            && let Ok(rebound) = UdpSocket::bind(new_bind).await
        {
            tune_udp_socket_buffers(
                &rebound,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_RCVBUF,
                crate::hub::session_pipeline::HUB_CLIENT_UDP_SNDBUF,
            );
            if protect_socket(&rebound).is_ok() {
                active_sock = rebound;
            }
        }

        let now = now_us();
        if let Some(reason) = rpc.begin_turn(now, &mut pipeline, true) {
            exit_reason = reason;
            break;
        }

        let mut sent = 0usize;
        while sent < 128 {
            let Some(frame) = pipeline.poll_outbound(now) else {
                break;
            };
            sent += 1;
            let need = frame.bytes.len() + 128;
            if seal_buf.len() < need {
                seal_buf.resize(need, 0);
            }
            if let Ok(slen) = crypto.seal(&frame.bytes, frame.strong_control, &mut seal_buf)
                && let Ok(wlen) = seal_obfs_data(
                    &obfs,
                    server_cid,
                    &seal_buf[..slen],
                    &mut inner_buf,
                    &mut wire_buf,
                )
                && active_sock.try_send_to(&wire_buf[..wlen], remote).is_err()
            {
                let _ = active_sock.send_to(&wire_buf[..wlen], remote).await;
            }
        }

        if rpc.telemetry_due(now) {
            telemetry.sample_pipeline(&pipeline);
        }

        if sent == 128 && pipeline.has_immediate_outbound(now) {
            tokio::task::yield_now().await;
            continue;
        }

        let wait_dur = rpc.wait_duration(now, &pipeline);
        let sleep_fut = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep_fut);

        tokio::select! {
            _ = signaled(Some(&mut shutdown)) => {
                exit_reason = HubSessionExitReason::Shutdown;
                break;
            }
            cmd = next_command(Some(&mut cmd_rx)) => {
                rpc.command(now_us(), cmd, &mut pipeline, Some(&mut pending_roam_bind));
            }
            n = vport.recv_many_from_fabric(&mut tx_batch, 64), if pipeline.allows_outbound_user_data() => {
                if n == 0 {
                    exit_reason = turn::port_closed(&shutdown);
                    break;
                }
                let now = now_us();
                for pkt in tx_batch.drain(..) {
                    pipeline.enqueue_inner_packet(now, &pkt);
                }
            }
            in_res = active_sock.recv_from(&mut rx_buf) => {
                let Ok((first_n, _)) = in_res else {
                    continue;
                };
                let now = now_us();
                delivered.clear();
                events.clear();
                let mut cur_n = first_n;
                for batch_idx in 0..64 {
                    if batch_idx > 0 {
                        match active_sock.try_recv_from(&mut rx_buf) {
                            Ok((n, _)) => cur_n = n,
                            Err(_) => break,
                        }
                    }
                    if let Some(OpenedObfsPacket::Data { cid, protected }) =
                        open_obfs_packet(&obfs, &rx_buf[..cur_n], &mut open_buf)
                        && cid == server_cid
                    {
                        if plain_buf.len() < protected.len() + 64 {
                            plain_buf.resize(protected.len() + 64, 0);
                        }
                        if let Ok((plen, strong)) = crypto.open(protected, &mut plain_buf) {
                            pipeline.on_wire_payload(now, &plain_buf[..plen], strong, &mut delivered, &mut events);
                        }
                    }
                }
                for pkt in delivered.drain(..) {
                    let _ = vport.try_send_to_fabric(pkt);
                }
                let mut no_cover = |_| false;
                rpc.publish_events(now, &mut pipeline, &mut events, &telemetry, &mut no_cover);
            }
            _ = &mut sleep_fut => {}
        }
    }
    let _ = finalize_termination(&telemetry, &pipeline, now_us(), exit_reason);
}

#[cfg(test)]
mod rpc_tests {
    use super::*;
    use l2tunnel_device::PacketLayer;
    use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

    fn fixture() -> io::Result<HubSessionPipeline> {
        let prof = HubNegotiatedProfile::negotiate(
            Some(&HubClientOffer::default()),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::QuicLike,
            None,
        );
        HubSessionPipeline::new_with_role(PacketLayer::Ip, prof, 0, true, 0)
    }

    #[test]
    fn port_closed_preserves_an_already_requested_shutdown() -> io::Result<()> {
        for requested in [false, true] {
            let (tx, rx) = watch::channel(false);
            if requested {
                tx.send(true).map_err(io::Error::other)?;
            }
            drop(tx);
            let expected = if requested {
                HubSessionExitReason::Shutdown
            } else {
                HubSessionExitReason::DeviceClosed
            };
            assert_eq!(turn::port_closed(&rx), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn closed_commands_do_not_spin_and_only_true_watches_interrupt() -> io::Result<()> {
        let (tx, mut rx) = mpsc::channel(1);
        drop(tx);
        let (stop, mut shutdown) = watch::channel(false);
        drop(stop);
        let (cancel_tx, mut cancel) = watch::channel(false);
        cancel_tx.send(true).map_err(io::Error::other)?;
        tokio::select! {
            biased;
            _ = next_command(Some(&mut rx)) => return Err(io::Error::other("command EOF selected")),
            _ = signaled(Some(&mut shutdown)) => return Err(io::Error::other("false shutdown selected")),
            _ = signaled(None) => return Err(io::Error::other("absent cancellation selected")),
            _ = signaled(Some(&mut cancel)) => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => return Err(io::Error::other("cancel starved")),
        }
        Ok(())
    }

    #[tokio::test]
    async fn shared_turn_accepts_roaming_only_with_udp_socket_owner() -> io::Result<()> {
        let mut pipe = fixture()?;
        let mut rpc = ControlRpcState::default();
        let new_bind = "127.0.0.1:0".parse().map_err(io::Error::other)?;
        for udp in [false, true] {
            let mut pending = None;
            let (reply, rx) = oneshot::channel();
            rpc.command(
                0,
                HubClientCommand::RoamUdp { new_bind, reply },
                &mut pipe,
                udp.then_some(&mut pending),
            );
            let result = rx.await.map_err(io::Error::other)?;
            assert_eq!(pending, udp.then_some(new_bind));
            assert_eq!(
                result.err().map(|e| e.kind()),
                (!udp).then_some(io::ErrorKind::Unsupported)
            );
        }
        Ok(())
    }

    #[test]
    fn turn_wait_and_telemetry_keep_boundaries_during_recovery() -> io::Result<()> {
        let mut pipe = fixture()?;
        let mut rpc = ControlRpcState::default();
        let idle = Duration::from_millis(250);
        assert_eq!(
            rpc.wait_duration(0, &pipe),
            pipe.next_wait_duration(0).unwrap_or(idle).min(idle)
        );
        assert!(!rpc.telemetry_due(49_999));
        assert!(rpc.telemetry_due(50_000));
        assert!(!rpc.telemetry_due(50_001));
        assert!(!rpc.telemetry_due(49_000));
        assert!(rpc.telemetry_due(100_000));
        let (reply, _rx) = oneshot::channel();
        rpc.command(
            0,
            HubClientCommand::TunnelSpeedTest {
                upload: true,
                duration_ms: 100,
                reply,
            },
            &mut pipe,
            None,
        );
        assert_eq!(rpc.wait_duration(1, &pipe), Duration::from_micros(500));
        assert!(rpc.begin_turn(1, &mut pipe, false).is_none());
        assert_eq!(rpc.active_speed.as_ref().map(|s| s.local_bytes), Some(0));
        assert!(rpc.begin_turn(2, &mut pipe, true).is_none());
        assert!(rpc.active_speed.as_ref().is_some_and(|s| s.local_bytes > 0));
        Ok(())
    }

    #[test]
    fn rejected_cover_commands_leave_the_first_request_intact_and_timeout_fences() -> io::Result<()>
    {
        let mut rpc = ControlRpcState::default();
        let mut pipe = fixture()?;
        let mut submit = |appearance| {
            let (reply, rx) = oneshot::channel();
            rpc.handle_client_cmd(
                0,
                HubClientCommand::SwitchUdpCover { appearance, reply },
                &mut pipe,
                &mut |_| Ok(()),
            );
            rx
        };
        let rx = submit(Appearance::MediaLike);
        let mut busy = submit(Appearance::TlsLike);
        assert_eq!(
            busy.try_recv().ok().and_then(Result::err).map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            rpc.pending_cover.as_ref().map(|p| p.appearance),
            Some(Appearance::MediaLike)
        );
        assert!(rpc.check_session(1, &mut pipe).is_none());
        drop(rx);
        assert!(matches!(
            rpc.check_session(2, &mut pipe),
            Some(HubSessionExitReason::Io {
                kind: io::ErrorKind::ConnectionAborted,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn duplicated_and_reordered_cover_requests_cannot_reapply_an_old_cover() -> io::Result<()> {
        let mut rpc = ControlRpcState::default();
        let mut pipe = fixture()?;
        let telemetry = SharedPeerTelemetry::new(pipe.negotiated());
        let mut applied = Vec::new();
        for (req_id, appearance) in [(u32::MAX, 1), (u32::MAX, 1), (1, 2), (1, 3), (u32::MAX, 1)] {
            rpc.publish_events(
                1,
                &mut pipe,
                &mut vec![HubPipelineEvent::CoverSwitch {
                    req_id,
                    appearance,
                    is_request: true,
                    accepted: true,
                }],
                &telemetry,
                &mut |a| {
                    applied.push(a);
                    true
                },
            );
        }
        assert_eq!(applied, [Appearance::MediaLike, Appearance::TlsLike]);
        assert_eq!(
            telemetry.carrier_status(ActiveCarrier::QuicLike),
            (ActiveCarrier::TlsLike, 2)
        );
        rpc.publish_events(
            2,
            &mut pipe,
            &mut vec![HubPipelineEvent::CoverSwitch {
                req_id: 2,
                appearance: 3,
                is_request: true,
                accepted: true,
            }],
            &telemetry,
            &mut |_| false,
        );
        assert_eq!(
            telemetry.carrier_status(ActiveCarrier::QuicLike),
            (ActiveCarrier::TlsLike, 2)
        );
        Ok(())
    }

    #[test]
    fn peer_events_and_wrong_ids_cannot_complete_local_rpcs() -> io::Result<()> {
        let mut rpc = ControlRpcState::default();
        let mut pipe = fixture()?;
        let p = pipe
            .negotiated()
            .ok_or_else(|| io::Error::other("Hub profile"))?;
        let (reply, mut tune) = oneshot::channel();
        rpc.pending_tune.insert(11, reply);
        let (reply, mut budget) = oneshot::channel();
        rpc.pending_rate_budget.insert(12, reply);
        for event in [
            HubPipelineEvent::TuningUpdated(p),
            HubPipelineEvent::TuningReply {
                req_id: 10,
                accepted: true,
                profile: p,
            },
            HubPipelineEvent::TuningReply {
                req_id: 11,
                accepted: false,
                profile: p,
            },
        ] {
            rpc.handle_event(1, event, &mut pipe, &mut |_| false);
        }
        assert_eq!(
            tune.try_recv().ok().and_then(Result::err).map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert!(matches!(
            budget.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        rpc.handle_event(
            2,
            HubPipelineEvent::TuningReply {
                req_id: 12,
                accepted: true,
                profile: p,
            },
            &mut pipe,
            &mut |_| false,
        );
        assert_eq!(
            budget.try_recv().ok().and_then(Result::ok),
            Some((p.rate_budget_bps, p.receive_rate_budget_bps))
        );
        Ok(())
    }

    #[test]
    fn bounded_requests_release_cancelled_slots_and_fence_an_uncertain_update() -> io::Result<()> {
        let mut rpc = ControlRpcState::default();
        let mut pipe = fixture()?;
        let mut receivers = vec![];
        for _ in 0..33 {
            let (reply, rx) = oneshot::channel();
            rpc.handle_client_cmd(
                0,
                HubClientCommand::RemoteMeters { reply },
                &mut pipe,
                &mut |_| Ok(()),
            );
            receivers.push(rx);
        }
        assert_eq!(rpc.pending_meters.len(), 32);
        assert_eq!(
            receivers
                .pop()
                .and_then(|mut r| r.try_recv().ok())
                .and_then(Result::err)
                .map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(receivers);
        assert!(rpc.check_session(1, &mut pipe).is_none());
        assert!(rpc.pending_meters.is_empty());
        for sent in [false, true] {
            let (reply, rx) = oneshot::channel();
            rpc.handle_client_cmd(
                2,
                HubClientCommand::SetRateBudget {
                    send_rate_bps: 1,
                    receive_rate_bps: 2,
                    reply,
                },
                &mut pipe,
                &mut |_| Ok(()),
            );
            assert_eq!(rpc.pending_rate_budget.len(), 1);
            if sent {
                assert!(pipe.poll_outbound(2).is_some());
            }
            drop(rx);
            assert_eq!(rpc.check_session(3, &mut pipe).is_some(), sent);
            assert!(rpc.pending_rate_budget.is_empty());
            let (reply, mut outcome) = oneshot::channel();
            rpc.pending_rate_budget.insert(17, reply);
            rpc.handle_event(
                4,
                HubPipelineEvent::RateBudgetUpdated {
                    req_id: 17,
                    accepted: false,
                    send_rate_bps: 0,
                    receive_rate_bps: 0,
                    profile: pipe
                        .negotiated()
                        .ok_or_else(|| io::Error::other("Hub profile"))?,
                },
                &mut pipe,
                &mut |_| false,
            );
            let expected = if sent {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::InvalidInput
            };
            assert_eq!(
                outcome
                    .try_recv()
                    .ok()
                    .and_then(Result::err)
                    .map(|e| e.kind()),
                Some(expected)
            );
        }
        Ok(())
    }
    #[test]
    fn summaries_use_receiver_bytes_and_unrelated_ids_do_not_cancel_tests() -> io::Result<()> {
        let mut rpc = ControlRpcState::default();
        let mut pipe = fixture()?;
        for upload in [false, true] {
            let (reply, mut rx) = oneshot::channel();
            rpc.handle_client_cmd(
                0,
                HubClientCommand::TunnelSpeedTest {
                    upload,
                    duration_ms: 100,
                    reply,
                },
                &mut pipe,
                &mut |_| Ok(()),
            );
            rpc.drive_speed_generators(1, &mut pipe);
            rpc.drive_speed_generators(100_001, &mut pipe);
            let id = rpc
                .active_speed
                .as_ref()
                .ok_or_else(|| io::Error::other("speed test inactive"))?
                .test_id;
            for (test_id, value) in [(id + 1, 9999), (id, if upload { 0 } else { 9999 })] {
                rpc.handle_event(
                    101_000,
                    HubPipelineEvent::TunnelTest {
                        test_id,
                        kind: 6,
                        seq: 100,
                        value,
                        payload: vec![],
                    },
                    &mut pipe,
                    &mut |_| false,
                );
            }
            let speed = rx
                .try_recv()
                .map_err(|_| io::Error::other("lost summary"))??;
            assert_eq!((speed.bytes, speed.bps), (0, 0));
        }
        Ok(())
    }
}
