//! Common native records and authenticated control on the selected retained carrier.
//!
//! Device creation and privilege belong to the caller. This driver owns no
//! side channel and never turns a local configuration edit into a peer switch.

use super::{control as control_owner, establish, member};
use l2tunnel::secure_record::{self as record, Class, Scope};
use l2tunnel_core as core;
use l2tunnel_cover as cover;
#[cfg(all(test, unix))]
use l2tunnel_device::PacketDevice;
use l2tunnel_device::{PacketLayer, READ_BUFFER_BYTES};
use l2tunnel_management::{
    self as mg, control_streams as streams, delivery, session_control as control, transaction,
};
use l2tunnel_raw_io::handoff::pairing::packet::compact as raw_compact;
use l2tunnel_recovery as recovery;
use l2tunnel_security as security;
use l2tunnel_swift::{self as swift, policy, records};
use ring::digest;
#[cfg(all(test, unix))]
use std::os::fd::AsRawFd;
use std::{future::Future, io, time::Duration};
#[cfg(all(test, unix))]
use tokio::io::unix::AsyncFd;
use tokio::{
    io::Interest,
    sync::{mpsc, oneshot},
    time::{Instant, sleep_until},
};

use super::raw_carrier_io as raw_carrier;
#[cfg(test)]
use driver::begin_driver_turn;
#[cfg(all(test, unix))]
use driver::{DriverExecution, IoEvent, Selected, next_io, next_selected};
use driver::{SelectedWake, run_driver_clock};
use native_ready::{NativeGuard, NativeReady};

// Session driver and authenticated management
mod command_slot;
mod config;
mod driver;
mod owner;
mod profile_exchange;
mod protocol_timer;
mod rate_budget;
mod remote_meters;
mod session_control;
mod switch_error;
mod transactions;
mod tunnel_tests;

// Record preparation, recovery and ingress
mod common;
mod common_actions;
mod common_connections;
mod common_contract;
mod common_engines;
mod common_fragments;
mod common_ingress;
mod common_io;
mod common_research_order;
mod common_reuse;
mod credit;

// Native device and delivery
mod common_native;
mod common_native_window;
mod device_mtu;
mod native_ready;
mod native_storage;

// Carrier custody and switching
mod carrier;
mod carrier_switch;
mod maintained_carrier;
mod raw_send;
mod receive;
mod send;
mod udp_budget;
use udp_budget::UdpOverhead;

// Storage and observations
mod buffer_metrics;
mod buffers;
mod meters;
mod performance;
mod reverse_trace;

#[cfg(all(test, unix))]
mod tests;

pub use carrier_switch::{
    CarrierSwitchError, CarrierSwitchOutcome, CarrierSwitchSnapshot, CarrierTarget,
    UdpSocketProtector,
};
pub use common::{
    ChannelMeterSnapshot, CommonControlHandle, CommonControlRequests, CommonSnapshot,
    CommonStopped, FlowMeterSnapshot, NativeDeliverySnapshot, SameFlowRecovery, common_channel,
    run_common, run_common_on_carrier, run_common_on_maintained, run_common_on_raw,
};
#[cfg(unix)]
pub(crate) use common::{
    run_common_proxy_records, run_common_proxy_records_on_maintained,
    run_common_proxy_records_on_raw,
};
pub use common_connections::{ConnectionIngressLimits, ConnectionIngressSnapshot};
pub use common_contract::CommonTransactionContract;
pub use common_native::is_transient_native_device_error;
pub use common_reuse::{
    ConnectionReuseError, ConnectionReuseOutcome, ConnectionReusePhase, ConnectionReuseSnapshot,
};
pub use credit::CreditSnapshot;
pub use device_mtu::{DeviceMtu, DeviceMtuSnapshot};
pub use native_ready::NativeDevice;
pub use performance::Performance;
pub use rate_budget::{MAX_RATE_BYTES_PER_SEC, MIN_RATE_BYTES_PER_SEC, RateBudgetError};
pub use remote_meters::{RemoteMeterError, RemoteMeterReply};
/// Local policy request failure; teardown cannot imply rollback.
pub use switch_error::SwitchError;
pub use tunnel_tests::{
    AddressCheck, TunnelTestPhase, TunnelTestRefusal, TunnelTestReport, TunnelTestRequest,
};

const SCALE: u128 = 1_000_000;
const MAX_QUEUE: usize = 16 * 1024 * 1024;
const LANE: u32 = 0;

// The sole loop returns no snapshot payload, keeping constructor and readiness
// poll frames independent of the size of Common observations.
struct LoopCompletion {
    reason: StopReason,
    at: u64,
}
/// Immutable authenticated full-wire bucket, including control and feedback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireBudget {
    /// Complete IP bytes retained as burst credit; no separate hidden data rate.
    pub burst_bytes: usize,
}

/// Finite work admitted before another event/timer/cancellation turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBudget {
    /// Positive receive-work refill period, at most one second.
    pub receive_interval: Duration,
    /// Received datagrams/errors admitted per refill, within 1..=4096.
    pub receive_packets: u32,
    /// Maximum complete send attempts in one turn, within 1..=4096.
    pub send_batch: usize,
    /// Maximum native reads per turn, within 1..=4096.
    pub native_read_batch: usize,
    /// Maximum native writes per turn, within 1..=4096.
    pub native_write_batch: usize,
}
/// Native output ownership, independent of Swift recovery retention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeBudget {
    /// Complete pending native packets, within 1..=1024.
    pub pending_packets: usize,
    /// Complete pending native bytes, at most 16 MiB and at least one native MTU.
    pub pending_bytes: usize,
    /// One original deadline for the oldest blocked native output.
    pub stall_timeout: Duration,
}
/// Established lifetime, separate from setup, tails and policy transactions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lifetime {
    /// Explicit positive common-control/session lease; never renewed by traffic.
    pub lease: Duration,
    /// Delay between completed authenticated round-trip challenges.
    pub ping_interval: Duration,
    /// Original total bound for one queued challenge, including local congestion.
    pub pong_timeout: Duration,
}
/// Immutable generic transaction and combined retained-storage contract.
/// This value is explicitly authenticated by the client plan; it does not select
/// the backend or reserve engines/native/control storage by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionSettings {
    /// Generic retry, phase and uncertainty timing, in injected milliseconds.
    pub protocol: transaction::Settings,
    /// Maximum original operation duration, never renewed by retries or phases.
    pub max_operation_ms: u64,
    /// Combined current/prepared/draining engines and associated custody ceiling.
    pub retained_bytes: usize,
}
/// Immutable local half of the parent's globally ordered authenticated contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Complete admitted IP datagram ceiling; no automatic geometry shrinking.
    pub path_mtu: usize,
    /// Full outgoing Swift record/rate policy.
    pub send: policy::Direction,
    /// Full incoming Swift record/rate policy.
    pub receive: policy::Direction,
    /// Original policy transaction and bounded output ledger settings.
    pub policy: policy::Settings,
    /// Common AEAD body/key-generation ceilings.
    pub security: security::Limits,
    /// Fixed reliable control retention, retry and wire service bounds.
    pub control: delivery::Settings,
    /// Explicit authenticated independent-stream selection. Current Common
    /// construction requires streams and rejects an absent selection.
    pub streams: Option<control_owner::Settings>,
    /// Immutable nonzero common control scope epoch.
    pub control_epoch: security::Epoch,
    /// Nonzero base common data epoch; logical policy epochs are added to it.
    pub data_epoch: security::Epoch,
    /// Shared complete-wire burst bound.
    pub wire: WireBudget,
    /// Socket/native work bounds.
    pub work: WorkBudget,
    /// Explicit per-directional-scheduler rolling work cap per sole-loop turn.
    /// Two retained generations can service at most four directional schedulers.
    /// None cannot select a rolling record catalog.
    pub rolling_work: Option<l2tunnel_fec::rolling::WorkBudget>,
    /// Optional per-generation authenticated Rolling wire-input custody.
    /// None preserves direct decoder admission and the base resource digest.
    pub rolling_ingress: Option<l2tunnel::rolling_records::IngressLimits>,
    /// Explicit local Benchmark ACK ingress, immutable in the authenticated Common envelope.
    /// None preserves transparent behavior and the base resource digest.
    pub ack_coalescing: Option<l2tunnel_pipeline::ack_coalescing::Policy>,
    /// Explicit deferred authenticated per-connection raw ACK input storage.
    /// None preserves old resource digests and cannot select a raw tag8 catalog.
    pub connection_ingress: Option<ConnectionIngressLimits>,
    /// Complete global selected Rolling fragmentation policy, authenticated at establishment.
    /// None retains unfragmented packet geometry and the base resource digest.
    pub rolling_fragments: Option<l2tunnel::record_engine::FragmentPolicy>,
    /// Session receiver credit for data datagrams, identical on both peers.
    /// Common construction requires it and rejects an absent selection.
    pub credit: Option<l2tunnel_flow_control::session_credit::Config>,
    /// Independent retained native output bounds.
    pub native: NativeBudget,
    /// Explicit active lease and authenticated round-trip timers.
    pub lifetime: Lifetime,
    /// Opt in to sender-local Swift repair adaptation for positive FEC floors.
    /// No change to the negotiated record profile, peer budget or wire format.
    pub swift_adaptive_fec: bool,
    /// Local coalesced reporting cadence; excluded from peer configuration bytes.
    pub report_interval: Option<Duration>,
}
/// Bounded terminal category; no peer-provided error text is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    /// Explicit local cancellation; no peer-confirmed close is claimed.
    Cancelled,
    /// The retained Common proxy barrier completed at its original local cap.
    /// The proxy coordinator must still observe its joined actor's final result.
    ProxyRetired,
    /// Original established lease ended.
    LeaseExpired,
    /// Original authenticated challenge deadline ended.
    PeerTimeout,
    /// Oldest retained native packet could not be written before its bound.
    NativeStall,
    /// Original distributed policy transaction deadline ended.
    PolicyTimeout,
    /// Authenticated protocol/state mismatch.
    Protocol,
    /// A checked sequence/key/clock space was exhausted.
    CounterExhausted,
    /// Native I/O failed with this bounded local category.
    Io(io::ErrorKind),
}
/// Complete-wire, authority and native observations; never protocol authority.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Admitted full-wire attempts.
    pub wire_packets: u64,
    /// Charged IP bytes including failed attempts.
    pub wire_bytes: u64,
    /// Datagrams accepted by the native UDP socket.
    pub socket_accepted_packets: u64,
    /// IP bytes accepted by the socket, not measured physical transmission.
    pub socket_accepted_ip_bytes: u64,
    /// Maintained TLS flush or Quinn DATAGRAM acceptance; never a socket-send claim.
    pub maintained_accepted_records: u64,
    /// Inner record bytes accepted at the selected maintained transport boundary.
    pub maintained_accepted_record_bytes: u64,
    /// Configured admission charge for accepted maintained records, not captured IP bytes.
    pub maintained_accepted_charge_bytes: u64,
    /// Transient native UDP send failures.
    pub socket_drops: u64,
    /// Charged transient receive failures.
    pub socket_receive_errors: u64,
    /// Complete received datagrams examined.
    pub received_packets: u64,
    /// Unauthenticated, unregistered or intentionally obsolete input.
    pub rejected_packets: u64,
    /// Authenticated security replay rejections.
    pub replay_rejections: u64,
    /// Native packets admitted to Swift.
    pub native_read: u64,
    /// Complete native packets accepted by the device.
    pub native_written: u64,
    /// Complete native reads outside the configured size.
    pub native_oversize: u64,
    /// User sources/repairs withheld before Swift admission under native pressure.
    pub native_backpressure_drops: u64,
    /// Complete retained native packets.
    pub native_pending_packets: usize,
    /// Exact retained native bytes.
    pub native_pending_bytes: usize,
    /// Actual requested native-pool heap layouts, including all empty buffers.
    /// Excludes allocator overhead, inline owners, RSS and kernel storage.
    pub native_storage_capacity_bytes: usize,
    /// Actual capacities of the seven owned byte workspaces, excluding other owners.
    pub workspace_capacity_bytes: usize,
    /// Actual capacities of the two sole-loop input buffers.
    pub loop_input_capacity_bytes: usize,
    /// Last actual User sealing identity.
    pub user_number: Option<security::PacketNumber>,
    /// Last actual Control sealing identity.
    pub control_number: Option<security::PacketNumber>,
    /// Actual outgoing User key generation.
    pub user_generation: Option<security::KeyGeneration>,
    /// Actual outgoing Control key generation.
    pub control_generation: Option<security::KeyGeneration>,
}
/// Authenticated round-trip observations, with one unchanged challenge deadline.
#[derive(Clone, Copy, Debug, Default)]
pub struct Liveness {
    /// The one outstanding challenge, if any.
    pub outstanding: Option<u64>,
    /// Original challenge deadline in driver microseconds.
    pub deadline_micros: Option<u64>,
    /// Last fresh common protected record, excluding replay/cache input.
    pub last_verified_micros: Option<u64>,
    /// Last new correctly matching authenticated Pong.
    pub last_pong_micros: Option<u64>,
    /// Measured round-trip time of the most recent completed Ping/Pong challenge.
    pub last_rtt_micros: Option<u64>,
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}
fn protocol(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
// The stream owner verifies which expired ticket actually carried a Ping
// or Pong. Preserve that evidence through poll and receive so the driver
// can distinguish a lost peer from a failed profile or control operation.
fn control_error(error: io::Error) -> io::Error {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<control_owner::LivenessExpired>())
    {
        error
    } else {
        protocol(error)
    }
}
fn envelope_scope(scope: Scope) -> control::Scope {
    control::Scope {
        epoch: core::Epoch(scope.epoch.0),
        digest: core::ConfigDigest(scope.configuration.0),
    }
}
#[derive(Debug)]
struct Exhausted;
impl std::fmt::Display for Exhausted {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("checked session counter space exhausted")
    }
}
impl std::error::Error for Exhausted {}
fn exhausted() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Exhausted)
}
fn record_error(error: record::Error) -> io::Error {
    match error {
        record::Error::Security(
            security::Error::CounterExhausted | security::Error::KeyUsageExhausted,
        ) => exhausted(),
        _ => protocol(error),
    }
}
fn clock(origin: Instant, now: Instant) -> io::Result<u64> {
    u64::try_from(
        now.checked_duration_since(origin)
            .ok_or_else(|| protocol("driver time regression"))?
            .as_micros(),
    )
    .map_err(invalid)
}
fn duration(value: u64) -> Duration {
    Duration::from_micros(value)
}
fn add(now: u64, after: Duration) -> io::Result<u64> {
    now.checked_add(u64::try_from(after.as_micros()).map_err(invalid)?)
        .ok_or_else(exhausted)
}
fn meta(number: u32, phase: cover::Phase) -> cover::PacketMeta {
    cover::PacketMeta {
        phase,
        packet_number: cover::PacketNumber(number),
        media_timestamp: cover::MediaTimestamp(number),
    }
}

struct Bucket {
    // Current refill rate in bytes/s. The configured budget stays in the
    // active policy or authenticated override and is never renegotiated here.
    rate: u64,
    plan_burst: usize,
    burst: usize,
    tokens: u128,
    last: u64,
    generated: u128,
    discarded: u128,
}
impl Bucket {
    fn new(rate: u64, burst: usize) -> Self {
        Self {
            rate,
            plan_burst: burst,
            burst,
            tokens: burst as u128 * SCALE,
            last: 0,
            generated: 0,
            discarded: 0,
        }
    }
    // Scale the live component to 10 ms. The descriptor minimum is independent
    // of the last live rate and can itself be larger than the scaling cap.
    fn set_burst(&mut self, plan_burst: usize, live_rate: Option<u64>) {
        self.plan_burst = plan_burst;
        self.burst = live_rate.map_or(plan_burst, |rate| {
            let scaled = (rate / 100).clamp(64 << 10, 4 << 20);
            plan_burst.max(usize::try_from(scaled).unwrap_or(usize::MAX))
        });
        let cap = self.burst as u128 * SCALE;
        self.discarded = self
            .discarded
            .saturating_add(self.tokens.saturating_sub(cap));
        self.tokens = self.tokens.min(cap);
    }
    fn refill(&mut self, now: u64) -> io::Result<()> {
        let elapsed = now
            .checked_sub(self.last)
            .ok_or_else(|| protocol("wire clock regression"))?;
        let generated = u128::from(self.rate) * u128::from(elapsed);
        let available = self.tokens.saturating_add(generated);
        let cap = self.burst as u128 * SCALE;
        self.generated = self.generated.saturating_add(generated);
        self.discarded = self.discarded.saturating_add(available.saturating_sub(cap));
        self.tokens = available.min(cap);
        self.last = now;
        Ok(())
    }
    fn allowance(&self) -> usize {
        (self.tokens / SCALE) as usize
    }
    fn charge(&mut self, bytes: usize) -> io::Result<()> {
        self.tokens = self
            .tokens
            .checked_sub(bytes as u128 * SCALE)
            .ok_or_else(|| protocol("wire allowance was not reserved"))?;
        Ok(())
    }
    fn ready_at(&self, bytes: usize) -> io::Result<u64> {
        if bytes > self.burst {
            return Err(invalid("packet exceeds wire burst"));
        }
        let missing = (bytes as u128 * SCALE).saturating_sub(self.tokens);
        self.last
            .checked_add(u64::try_from(missing.div_ceil(u128::from(self.rate))).map_err(invalid)?)
            .ok_or_else(|| protocol("wire wake overflow"))
    }
}

struct IngressBudget {
    left: u32,
    refill: u64,
    observed_udp: bool,
}
#[derive(Clone, Copy)]
enum ReceiveInterest {
    Disabled,
    Poll,
    ObservedUdp,
}
impl IngressBudget {
    fn interest(&self) -> ReceiveInterest {
        if self.left == 0 {
            ReceiveInterest::Disabled
        } else if self.observed_udp {
            ReceiveInterest::ObservedUdp
        } else {
            ReceiveInterest::Poll
        }
    }
}
/// Original authenticated User generation, independent of any native flow hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NativeOrigin {
    binding: security::SessionBinding,
    lane: security::LaneId,
    direction: security::Direction,
    scope: Scope,
}
impl NativeOrigin {
    fn new(info: &member::Info, scope: Scope, half: records::Direction) -> Self {
        let direction = match (info.role, half) {
            (security::Role::Initiator, records::Direction::Send)
            | (security::Role::Responder, records::Direction::Receive) => {
                security::Direction::InitiatorToResponder
            }
            (security::Role::Responder, records::Direction::Send)
            | (security::Role::Initiator, records::Direction::Receive) => {
                security::Direction::ResponderToInitiator
            }
        };
        Self {
            binding: info.binding,
            lane: security::LaneId(LANE),
            direction,
            scope,
        }
    }
}

struct Challenge {
    nonce: u64,
    deadline: u64,
    submitted: bool,
    sent_at: u64,
}
struct Driver {
    config: Config,
    info: member::Info,
    cover: cover::Config,
    origin: Instant,
    bootstrap: establish::BootstrapTail,
    joining: member::JoiningTail,
    outer: u32,
    records: record::Records,
    transaction: owner::ReservedCommonState,
    common: Option<owner::StateCell<common::Runtime>>,
    source_scope: Scope,
    feedback_scope: Scope,
    target: Option<Scope>,
    transaction_origin: Option<Scope>,
    control: control_owner::Owner,
    control_work: bool,
    buffers: buffers::Buffers,
    inputs: Option<buffers::Inputs>,
    envelope_rx: u64,
    native: native_storage::Queue<common_native::CommonNative>,
    // A failed write can leave Unix readiness set. Back off only this direction.
    native_retry_at: u64,
    bucket: Bucket,
    udp_overhead: UdpOverhead,
    reserve: usize,
    ip: usize,
    ingress: IngressBudget,
    counters: Counters,
    performance: performance::State,
    live: Liveness,
    challenge: Option<Challenge>,
    pong: Option<u64>,
    pong_deadline: Option<u64>,
    remote_ping: u64,
    next_nonce: u64,
    next_ping: u64,
    lease: u64,
    next_report: Option<u64>,
    terminal: Option<StopReason>,
    /// Built-in tunnel tests; installed when the loop starts.
    tunnel_tests: Option<Box<tunnel_tests::Port>>,
    /// In-band remote CSR meter reads; installed when the loop starts.
    remote_meters: Option<Box<remote_meters::Port>>,
    /// Authenticated live speed-budget updates; installed when the loop starts.
    rate_budget: Option<Box<rate_budget::Port>>,
    /// Authenticated live in-session carrier switching; installed when the loop starts.
    carrier_switch: Option<Box<carrier_switch::Port>>,
    /// Device MTU ordering for live inner-size switches; installed when the
    /// loop starts if the service gave a setter.
    device_mtu: Option<Box<device_mtu::Gate>>,
}

/// Nonblocking UDP datagram send that cannot be stalled by an un-armed Tokio
/// `Interest::WRITABLE` cache on Windows Mio/AFD.
pub(super) fn try_send_udp(socket: &tokio::net::UdpSocket, bytes: &[u8]) -> io::Result<usize> {
    match socket.try_send(bytes) {
        #[cfg(windows)]
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            socket2::SockRef::from(socket).send(bytes)
        }
        other => other,
    }
}

impl Driver {
    fn take_inputs(&mut self) -> io::Result<buffers::Inputs> {
        self.inputs
            .take()
            .ok_or_else(|| protocol("Common loop inputs already taken"))
    }

    // The transaction state is permanent. Only synchronous progress temporarily
    // borrows the runtime. A nested I/O turn must fail before doing any work.
    fn common_runtime(&self) -> io::Result<&common::Runtime> {
        self.common
            .as_deref()
            .ok_or_else(|| protocol("Common runtime already borrowed"))
    }

    fn role(&self) -> mg::Role {
        if self.info.role == security::Role::Initiator {
            mg::Role::Client
        } else {
            mg::Role::Server
        }
    }
    fn remote(&self) -> mg::Role {
        if self.role() == mg::Role::Client {
            mg::Role::Server
        } else {
            mg::Role::Client
        }
    }
}
