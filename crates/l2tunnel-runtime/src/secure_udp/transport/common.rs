//! Explicit generic construction and observation, sharing the sole runtime owner.

use super::common_actions::ActionWork;
use super::*;
use l2tunnel::record_configuration::Configuration as C;
use l2tunnel::{record_bank::storage, record_engine as engine};
use std::sync::Arc;

pub(super) mod compact_arq_trace;
mod managed;
mod provision;
#[cfg(unix)]
mod proxy_records;
pub(super) mod wire_metrics;
pub use managed::run_common_on_carrier;
#[cfg(unix)]
pub(crate) use proxy_records::{
    run_common_proxy_records, run_common_proxy_records_on_maintained,
    run_common_proxy_records_on_raw,
};
mod raw;
pub use raw::run_common_on_raw;
mod maintained;
pub use maintained::run_common_on_maintained;

/// Observed recovery of the same connected UDP flow, not peer-state reconciliation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SameFlowRecovery {
    /// New local ingress/proposals are paused until fresh authenticated input.
    pub unavailable: bool,
    /// Actual selected pre-accept User send failures, including failed retries.
    pub send_failures: u64,
    /// Actual User send attempts while the path was already unavailable.
    pub retry_attempts: u64,
    /// Unavailable paths restored by fresh same-session protected input.
    pub resumptions: u64,
    /// Last selected local pre-accept send failure, never peer-supplied text.
    pub last_error: Option<io::ErrorKind>,
    /// Earliest next retained User attempt on the original driver clock.
    pub retry_at_micros: Option<u64>,
}

/// Actual Common transaction and retained-carrier observations.
#[derive(Clone, Debug)]
pub struct CommonSnapshot {
    /// Independent native delivery owners in actual current/draining epochs.
    pub native_delivery: [Option<NativeDeliverySnapshot>; 2],
    /// Actual maintained TLS/QUIC policy and original authenticated lanes.
    /// Its geometry is an admission allowance, not a measured wire-byte total.
    pub maintained: Option<crate::secure_udp::maintained::Authenticated>,
    /// Actual local send completion boundary used to start recovery timers.
    pub send_boundary: crate::secure_udp::SendBoundary,
    /// Actual installed final record format, populated by every Common owner.
    pub compact_wire: Option<record::compact::Selection>,
    /// Proxy records contain control and always require strong authentication.
    pub authenticated_proxy_records: bool,
    /// Actual final record data framing and protection bytes, excluding carrier cost.
    pub effective_data_overhead_bytes: usize,
    /// Actual single-protection geometry installed on the original raw owner.
    pub raw_final_geometry: Option<l2tunnel_raw_io::handoff::pairing::packet::RecordGeometry>,
    /// Last actual strong feedback PN, independent from the Data repair seed.
    pub compact_feedback_number: Option<security::PacketNumber>,
    /// Actual sticky per-domain check failures under the original selected cap.
    pub compact_check_status: Option<record::compact::CheckStatus>,
    /// Device MTU kept in step with live inner-size switches, when the
    /// service gave a setter.
    pub device_mtu: Option<super::DeviceMtuSnapshot>,
    /// True only after the sole native runtime publishes readiness.
    pub running: bool,
    /// Injected microseconds since the original driver origin.
    pub elapsed_micros: u64,
    /// Actual completed membership and original connected endpoints.
    pub info: member::Info,
    /// Fixed authenticated setup and Control digest H0.
    pub configuration: security::ConfigDigest,
    /// User scope currently installed for physical native admission/completion.
    pub physical_scope: Scope,
    /// Complete configuration of the actual current reserved engine generation.
    pub current: C,
    /// Exact locally requested configuration retained through negotiated completion.
    pub requested: Option<C>,
    /// Actual leased operation identity and original cap, when retained.
    pub operation: Option<transaction::Operation>,
    /// Actual current reserved engine epoch.
    pub epoch: core::Epoch,
    /// Actual leased management peer phase, without a second status machine.
    pub phase: transaction::Phase,
    /// Actual Bank charges; external capacity is an explicitly partial subtotal.
    pub storage: storage::Usage,
    /// False until all Control/Peer and remaining runtime storage is reserved.
    pub resource_preallocation_complete: bool,
    /// Actual current common record owner observations.
    pub engine: engine::Statistics,
    /// Selected local admission byte rate; maintained carriers use an allowance.
    pub send_rate: u64,
    /// Selected remote admission byte rate; maintained carriers use an allowance.
    pub receive_rate: u64,
    /// Actual local sending width.
    pub send_channels: u16,
    /// Actual local receiving width.
    pub receive_channels: u16,
    /// Actual independent directional work cap, at most four schedulers per turn.
    pub rolling_work: Option<l2tunnel_fec::rolling::WorkBudget>,
    /// Exact configured local wire-input policy, inactive on non-Rolling generations.
    pub rolling_ingress: Option<l2tunnel::rolling_records::IngressLimits>,
    /// Actual current-generation input queue observation, absent when inactive.
    pub rolling_input: Option<l2tunnel::rolling_records::IngressStatus>,
    /// Effective local queue-aware budget in the active record generation.
    pub rolling_repair_budget: Option<l2tunnel::rolling_records::RepairBudgetStatus>,
    /// Local producer and consumer custody in the current mixed packet epoch.
    pub striped_sources: Option<l2tunnel::striped_records::SourceStatus>,
    /// Actual current receiver generation's optional bounded TCP native hold.
    pub rolling_native_reorder: Option<l2tunnel::rolling_records::NativeReorderStatus>,
    /// Actual current research receiver, including hole abandonment;
    /// absent for every other record family.
    /// Boxed: snapshots are held inline in large service futures.
    pub research_receiver: Option<Box<l2tunnel_fec::research::ReceiverStatus>>,
    /// Actual current generation's release order and return guard.
    pub rolling_delivery: Option<l2tunnel::rolling_records::DeliveryStatus>,
    /// Requested and effective session receiver credit.
    pub credit: Option<super::CreditSnapshot>,
    /// Actual current Engine fragment selection; absent for other record families.
    pub rolling_fragments: Option<engine::FragmentPolicy>,
    /// Actual independently retained reassembly and completed-body custody.
    pub fragment_ingress: Option<engine::FragmentIngressSnapshot>,
    /// Actual logical reservation and physical completion counters.
    pub fragment_statistics: Option<engine::FragmentStatistics>,
    /// Actual sending and receiving rolling scheduler steps since construction.
    pub rolling_scheduler_steps: u64,
    /// Actual cumulative GF, copy and metadata work, respectively.
    pub rolling_work_used: [u64; 3],
    /// New authenticated data fragments refused by actual full completion custody.
    pub fragment_data_drops: u64,
    /// New authenticated feedback fragments refused by the dedicated retained slot.
    pub fragment_feedback_drops: u64,
    /// Actual current Engine-owned optional ACK ingress, not a requested-as-effective projection.
    pub ack_ingress: Option<engine::IngressSnapshot>,
    /// Actual installed independent cohort and source-free local observations.
    pub connections: Option<engine::ConnectionSnapshot>,
    /// Actual separate deferred raw input owner, not a reliable delivery ledger.
    pub connection_input: Option<ConnectionIngressSnapshot>,
    /// Actual selected controller, distinct from finite qualification/capability.
    pub connection_reuse_selected: bool,
    /// Actual immutable operation/cap and current semantic progress.
    pub connection_reuse: Option<super::common_reuse::ConnectionReuseSnapshot>,
    /// Actual fixed selected reuse payload; included once in external capacity.
    pub connection_reuse_reserved_bytes: usize,
    /// Actual fixed reuse allocation count, separate from nested protocol totals.
    pub connection_reuse_allocations: usize,
    /// Actual held native read awaiting typed ingress admission.
    pub pending_ingress_bytes: Option<usize>,
    /// First actual read time, not a TCP creation timestamp.
    pub pending_ingress_since_micros: Option<u64>,
    /// Original retained read cap; replacement or retry never renews it.
    pub pending_ingress_deadline_micros: Option<u64>,
    /// Sole-loop scheduling, wire credit and native-pressure observations.
    pub performance: Performance,
    /// Actual fixed Control retained custody.
    pub control: recovery::Retained,
    /// Actual common security, wire and physical native observations.
    pub counters: Counters,
    /// Actual fixed-scope authenticated challenge observations.
    pub liveness: Liveness,
    /// Actual same-flow retry state; no replacement socket/session is implied.
    pub path_recovery: SameFlowRecovery,
    /// Original bounded terminal category, absent while running.
    pub terminal: Option<StopReason>,
    /// Live meter CSR sampled with this snapshot; absent when it could not
    /// be assembled (never a protocol failure).
    pub meters: Option<std::sync::Arc<l2tunnel_meters::Table>>,
    /// Live in-session carrier / UDP cover switch state, when running on UDP.
    pub carrier_switch: Option<super::CarrierSwitchSnapshot>,
    /// Per-channel MUX admission, refusal, byte and queue observations (`MCSR-07`).
    pub channel_metrics: Vec<ChannelMeterSnapshot>,
    /// Bounded top inner-flow byte/packet observations (`MCSR-07`).
    pub flow_metrics: Vec<FlowMeterSnapshot>,
    /// Protocol-specific recovery/coding counters (`MCSR-05`).
    pub recovery_metrics: engine::RecoveryMetrics,
}

/// Per-channel MUX observation published in [`CommonSnapshot`] (`MCSR-07`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChannelMeterSnapshot {
    /// Zero-based MUX channel index.
    pub channel: u16,
    /// Native packets admitted on this channel.
    pub tx_packets: u64,
    /// Native bytes admitted on this channel.
    pub tx_bytes: u64,
    /// Successful admissions into the sending codec on this channel.
    pub tx_admitted: u64,
    /// Downstream admission refusals on this channel.
    pub tx_refused: u64,
    /// Payload bytes currently queued on this channel in Pipeline/MUX.
    pub tx_queued_bytes: u64,
    /// Native packets committed on this channel in the receive direction.
    pub rx_packets: u64,
    /// Native bytes committed on this channel in the receive direction.
    pub rx_bytes: u64,
}

/// Bounded inner-flow observation published in [`CommonSnapshot`] (`MCSR-07`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlowMeterSnapshot {
    /// Local monotonic flow identifier.
    pub flow: u64,
    /// Native packets admitted on this flow.
    pub tx_packets: u64,
    /// Native bytes admitted on this flow.
    pub tx_bytes: u64,
    /// Native packets committed on this flow.
    pub rx_packets: u64,
    /// Native bytes committed on this flow.
    pub rx_bytes: u64,
    /// Catalog flow-state code (`1` = active, `2` = idle).
    pub state: u64,
}

const MAX_MUX_CHANNELS: usize = 64;
const MAX_MUX_FLOWS: usize = 64;
const FLOW_IDLE_US: u64 = 30_000_000;

#[derive(Clone, Copy, Debug, Default)]
struct ChannelCounter {
    tx_packets: u64,
    tx_bytes: u64,
    tx_admitted: u64,
    tx_refused: u64,
    rx_packets: u64,
    rx_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct FlowCounter {
    flow: u64,
    tx_packets: u64,
    tx_bytes: u64,
    rx_packets: u64,
    rx_bytes: u64,
    last_seen_us: u64,
}

/// Fixed-capacity, allocation-free MUX channel & flow counter bank (`MCSR-07`).
pub(super) struct MuxCounters {
    channels: [ChannelCounter; MAX_MUX_CHANNELS],
    flows: [FlowCounter; MAX_MUX_FLOWS],
}

impl Default for MuxCounters {
    fn default() -> Self {
        Self {
            channels: [ChannelCounter::default(); MAX_MUX_CHANNELS],
            flows: [FlowCounter::default(); MAX_MUX_FLOWS],
        }
    }
}

impl MuxCounters {
    pub(super) fn record_tx(&mut self, channel: u16, flow: u64, bytes: u64, now: u64) {
        if let Some(slot) = self.channels.get_mut(usize::from(channel)) {
            slot.tx_packets = slot.tx_packets.saturating_add(1);
            slot.tx_bytes = slot.tx_bytes.saturating_add(bytes);
            slot.tx_admitted = slot.tx_admitted.saturating_add(1);
        }
        if flow != 0 {
            let entry = self.flow_slot(flow, now);
            entry.tx_packets = entry.tx_packets.saturating_add(1);
            entry.tx_bytes = entry.tx_bytes.saturating_add(bytes);
            entry.last_seen_us = now;
        }
    }

    pub(super) fn record_tx_refused(&mut self, channel: u16) {
        if let Some(slot) = self.channels.get_mut(usize::from(channel)) {
            slot.tx_refused = slot.tx_refused.saturating_add(1);
        }
    }

    pub(super) fn record_rx(&mut self, channel: u16, flow: Option<u64>, bytes: u64, now: u64) {
        if let Some(slot) = self.channels.get_mut(usize::from(channel)) {
            slot.rx_packets = slot.rx_packets.saturating_add(1);
            slot.rx_bytes = slot.rx_bytes.saturating_add(bytes);
        }
        if let Some(flow) = flow
            && flow != 0
        {
            let entry = self.flow_slot(flow, now);
            entry.rx_packets = entry.rx_packets.saturating_add(1);
            entry.rx_bytes = entry.rx_bytes.saturating_add(bytes);
            entry.last_seen_us = now;
        }
    }

    fn flow_slot(&mut self, flow: u64, now: u64) -> &mut FlowCounter {
        let mut empty_idx: Option<usize> = None;
        let mut oldest_idx = 0_usize;
        let mut oldest_time = u64::MAX;
        for (idx, entry) in self.flows.iter().enumerate() {
            if entry.flow == flow {
                return &mut self.flows[idx];
            }
            if entry.flow == 0 && empty_idx.is_none() {
                empty_idx = Some(idx);
            }
            if entry.last_seen_us < oldest_time {
                oldest_time = entry.last_seen_us;
                oldest_idx = idx;
            }
        }
        let target = empty_idx.unwrap_or(oldest_idx);
        self.flows[target] = FlowCounter {
            flow,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            rx_bytes: 0,
            last_seen_us: now,
        };
        &mut self.flows[target]
    }

    fn snapshot_channels(&self, count: u16, engine: &engine::Engine) -> Vec<ChannelMeterSnapshot> {
        let width = usize::from(count).min(MAX_MUX_CHANNELS);
        let mut out = Vec::with_capacity(width);
        for index in 0..width {
            let ch = index as u16;
            let c = self.channels[index];
            out.push(ChannelMeterSnapshot {
                channel: ch,
                tx_packets: c.tx_packets,
                tx_bytes: c.tx_bytes,
                tx_admitted: c.tx_admitted,
                tx_refused: c.tx_refused,
                tx_queued_bytes: engine.channel_queued_bytes(ch) as u64,
                rx_packets: c.rx_packets,
                rx_bytes: c.rx_bytes,
            });
        }
        out
    }

    fn snapshot_flows(&self, now: u64) -> Vec<FlowMeterSnapshot> {
        let mut out: Vec<FlowMeterSnapshot> = self
            .flows
            .iter()
            .filter(|entry| entry.flow != 0)
            .map(|entry| {
                let state = if now.saturating_sub(entry.last_seen_us) <= FLOW_IDLE_US {
                    1
                } else {
                    2
                };
                FlowMeterSnapshot {
                    flow: entry.flow,
                    tx_packets: entry.tx_packets,
                    tx_bytes: entry.tx_bytes,
                    rx_packets: entry.rx_packets,
                    rx_bytes: entry.rx_bytes,
                    state,
                }
            })
            .collect();
        out.sort_by_key(|f| std::cmp::Reverse(f.tx_bytes.saturating_add(f.rx_bytes)));
        out
    }
}

/// Actual native-byte window status, separate from recovery debt and TCP cwnd.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeDeliverySnapshot {
    /// Exact original negotiated data epoch.
    pub epoch: u64,
    /// Exact complete policy owning these counters.
    pub configuration: security::ConfigDigest,
    /// Local actual admission, full-carrier acceptance and peer-device delivery.
    pub send: Option<l2tunnel::flow_control::delivery_window::Status>,
    /// A completed local native write awaits reliable control admission.
    pub pending_receipt: bool,
}

/// Explicit generic local termination; no peer-confirmed clean close is implied.
#[derive(Clone, Debug)]
pub struct CommonStopped {
    /// Original local termination category.
    pub reason: StopReason,
    /// Final actual generic observation.
    pub snapshot: CommonSnapshot,
}

pub(super) type TransactionReply = oneshot::Sender<Result<core::Epoch, SwitchError>>;

#[derive(Clone)]
pub(super) struct Services {
    pub(super) tests: Arc<super::tunnel_tests::Shared>,
    pub(super) meters: Arc<super::remote_meters::Shared>,
    pub(super) rate_budget: Arc<super::rate_budget::Shared>,
    pub(super) carrier_switch: Arc<super::carrier_switch::Shared>,
}

/// Producer for Common switches, connection reuse and session controls.
#[derive(Clone)]
pub struct CommonControlHandle {
    pub(super) sender: mpsc::Sender<Command>,
    services: Services,
}

/// Unique bounded receiver and optional platform hooks for one session.
pub struct CommonControlRequests {
    pub(super) receiver: mpsc::Receiver<Command>,
    pub(super) services: Services,
    pub(super) device_mtu: Option<Arc<dyn super::DeviceMtu>>,
    pub(super) protector: Option<super::carrier_switch::UdpSocketProtector>,
}
// The receiver exists before any session port. Failed setup or an unpolled
// future must release queued callers too. Closing an installed port is idempotent.
impl Drop for CommonControlRequests {
    fn drop(&mut self) {
        self.services.meters.close();
        self.services.rate_budget.close();
        self.services.carrier_switch.close();
    }
}
impl CommonControlRequests {
    /// Let the session set its device MTU around live inner-size switches
    /// (docs/modules/live-tuning.md, decision 9).
    #[must_use]
    pub fn with_device_mtu(mut self, setter: std::sync::Arc<dyn super::DeviceMtu>) -> Self {
        self.device_mtu = Some(setter);
        self
    }

    /// Require platform protection (e.g. Android `VpnService.protect`) on every
    /// freshly bound standby UDP socket opened during live carrier switching.
    #[must_use]
    pub fn with_udp_socket_protector(
        mut self,
        protector: super::carrier_switch::UdpSocketProtector,
    ) -> Self {
        self.protector = Some(protector);
        self
    }
}
#[allow(clippy::large_enum_variant)] // The single bounded slot already owns the complete inline configuration.
pub(super) enum Command {
    Switch(C, TransactionReply),
    Reuse(super::common_reuse::Request, super::common_reuse::Reply),
    /// The next turn drains all services, even when several wakes coalesce.
    Wake,
}

/// Allocate exactly one queued request; dropping a waiter never cancels custody.
pub fn common_channel() -> (CommonControlHandle, CommonControlRequests) {
    let (sender, receiver) = mpsc::channel(1);
    let services = Services {
        tests: Arc::new(super::tunnel_tests::Shared::default()),
        meters: Arc::new(super::remote_meters::Shared::new(
            RemoteMeterError::Busy,
            RemoteMeterError::Closed,
        )),
        rate_budget: Arc::new(super::rate_budget::Shared::new(
            RateBudgetError::Busy,
            RateBudgetError::Closed,
        )),
        carrier_switch: Arc::new(super::carrier_switch::Shared::new(
            CarrierSwitchError::Busy,
            CarrierSwitchError::Closed,
        )),
    };
    (
        CommonControlHandle {
            sender,
            services: services.clone(),
        },
        CommonControlRequests {
            receiver,
            services,
            device_mtu: None,
            protector: None,
        },
    )
}

impl CommonControlHandle {
    fn wake(&self) {
        // A full channel already wakes the loop. Receiver drop closes each slot.
        let _ = self.sender.try_send(Command::Wake);
    }

    /// Wait for actual negotiated completion of one complete supported value.
    pub async fn switch(&self, configuration: C) -> Result<core::Epoch, SwitchError> {
        let (sender, receiver) = oneshot::channel();
        self.sender
            .try_send(Command::Switch(configuration, sender))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => SwitchError::Busy,
                mpsc::error::TrySendError::Closed(_) => SwitchError::Closed,
            })?;
        receiver.await.unwrap_or(Err(SwitchError::Closed))
    }
    /// Start a built-in tunnel test on the running session (TT-02). The
    /// two ends agree on test addresses first; follow it with
    /// [`Self::tunnel_test_report`].
    pub fn tunnel_test_start(
        &self,
        request: super::tunnel_tests::TunnelTestRequest,
    ) -> Result<u64, super::tunnel_tests::TunnelTestRefusal> {
        let id = self.services.tests.start(request)?;
        self.wake();
        Ok(id)
    }
    /// The latest tunnel test of this session.
    pub fn tunnel_test_report(&self) -> Option<super::tunnel_tests::TunnelTestReport> {
        self.services.tests.report()
    }
    /// Cancel tunnel test `id`; false when it is not running.
    pub fn tunnel_test_cancel(&self, id: u64) -> bool {
        let cancelled = self.services.tests.cancel(id);
        if cancelled {
            self.wake();
        }
        cancelled
    }
    /// Why this session cannot run tunnel tests, when it cannot.
    pub fn tunnel_test_unavailable(&self) -> Option<String> {
        self.services.tests.unavailable()
    }
    /// Install the host check that keeps agreed test addresses off
    /// addresses an interface or route on this host uses.
    pub fn tunnel_test_address_check(&self, check: super::tunnel_tests::AddressCheck) {
        self.services.tests.set_check(check);
    }
    /// Read one page of the authenticated peer's CSR meters over the in-band
    /// `Liveness` control stream (`ProfileTag::MetersV1`, MCSR-09).
    pub async fn meters_remote_read(
        &self,
        prefix: String,
        cursor: Option<String>,
        limit: u16,
    ) -> Result<super::remote_meters::RemoteMeterReply, super::remote_meters::RemoteMeterError>
    {
        self.services
            .meters
            .submit((prefix, cursor, limit), || self.wake())
            .await
    }
    /// Negotiate a live wire speed-budget update (bytes/s for local send and
    /// peer send) with the authenticated peer (`ProfileTag::RateBudgetV1`).
    pub async fn set_rate_budget(
        &self,
        send_rate: u64,
        receive_rate: u64,
    ) -> Result<(u64, u64), super::rate_budget::RateBudgetError> {
        if !super::rate_budget::valid_rate(send_rate)
            || !super::rate_budget::valid_rate(receive_rate)
        {
            return Err(RateBudgetError::InvalidRate);
        }
        self.services
            .rate_budget
            .submit((send_rate, receive_rate), || self.wake())
            .await
    }
    /// Negotiate a make-before-break live carrier / UDP cover switch with the
    /// authenticated peer (`ProfileTag::CarrierSwitchV1`, `DGUI-14`).
    pub async fn switch_carrier(
        &self,
        target: super::CarrierTarget,
    ) -> Result<super::CarrierSwitchOutcome, super::CarrierSwitchError> {
        self.services
            .carrier_switch
            .submit(target, || self.wake())
            .await
    }
}

pub(super) struct PendingRequest {
    pub(super) configuration: C,
    pub(super) cap: transaction::Tick,
    pub(super) reply: TransactionReply,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct PendingWire {
    pub(super) scope: Scope,
    pub(super) sealed: record::Sealed,
    // Freeze permission at seal. A transaction can begin between retries.
    pub(super) stable_scope: bool,
    pub(super) feedback: bool,
    pub(super) cost: usize,
    pub(super) deadline: u64,
    pub(super) carrier: Option<l2tunnel::record_bank::CarrierOutputToken>,
    pub(super) fragment: Option<l2tunnel::record_bank::FragmentOutputToken>,
    pub(super) proxy_record: Option<l2tunnel_codec::aligned_receiver::UnitWitness>,
}
/// One whole Swift record fully copied into the bounded TLS bundle. Its
/// original completion authority remains live until the matching physical flush.
pub(super) struct ParkedUser {
    pub(super) identity: carrier::UserIdentity,
    pub(super) pending: PendingWire,
    pub(super) sample: Option<wire_metrics::Sample>,
}
/// One emitted algorithm body waiting for actual carrier metadata, in the same wire slab.
pub(super) struct PendingPlain {
    pub(super) scope: Scope,
    pub(super) number: security::PacketNumber,
    pub(super) bytes: usize,
    pub(super) feedback: bool,
    pub(super) cost: usize,
    pub(super) deadline: u64,
    pub(super) carrier: Option<l2tunnel::record_bank::CarrierOutputToken>,
    pub(super) fragment: Option<l2tunnel::record_bank::FragmentOutputToken>,
    pub(super) proxy_record: Option<l2tunnel_codec::aligned_receiver::UnitWitness>,
}
/// One management emission awaiting the same raw lane reservation.
pub(super) struct PendingRawControl {
    pub(super) bytes: usize,
    pub(super) wire_bytes: usize,
    pub(super) deadline: Instant,
}
// Created only after the sole Records opener commits this exact User record.
// Public copied metadata cannot install or reconstruct this retained authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PendingFeedback {
    pub(super) encoding: common_fragments::FeedbackEncoding,
    // Exact pending physical User number; Some only for causal Research input.
    pub(super) physical_dependency: Option<u64>,
    pub(super) physical_arrival: Option<Instant>,
    pub(super) scope: Scope,
    pub(super) number: u64,
    pub(super) bytes: usize,
    pub(super) received: u64,
    pub(super) deadline: u64,
}
/// Metadata for the one actual packet retained in the existing Inputs.native slab.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PendingIngress {
    pub(super) generation: l2tunnel::record_bank::GenerationId,
    pub(super) flow_byte_wait: Option<l2tunnel::record_engine::FlowByteWait>,
    pub(super) epoch: core::Epoch,
    pub(super) bytes: usize,
    pub(super) received: u64,
    pub(super) deadline: u64,
}
pub(super) struct Runtime {
    pub(super) buffer_metrics: Option<crate::buffer_metrics::Observer>,
    pub(super) next_raw_buffer_sample: u64,
    pub(super) wire_metrics: Option<wire_metrics::Observer>,
    pub(super) wire_sample: Option<wire_metrics::Sample>,
    pub(super) compact_arq_trace: Option<compact_arq_trace::Observer>,
    pub(super) reverse_trace: Option<super::reverse_trace::Trace>,
    #[cfg(unix)]
    pub(super) proxy_bridge: Option<crate::proxy::common_bridge::Bridge>,
    pub(super) reuse_owner: Option<owner::StateCell<super::common_reuse::Installed>>,
    pub(super) contract: CommonTransactionContract,
    pub(super) action: Option<ActionWork>,
    pub(super) request: Option<PendingRequest>,
    pub(super) cursor: bool,
    pub(super) native_work: [usize; 2],
    pub(super) native_receipt_turn: usize,
    pub(super) serializer: Option<super::common_io::SerializerEstimate>,
    pub(super) sealed: Option<PendingWire>,
    pub(super) parked: Option<ParkedUser>,
    pub(super) unsealed: Option<PendingPlain>,
    pub(super) raw_control: Option<PendingRawControl>,
    /// Session receiver credit for data datagrams (required for Common).
    pub(super) credit: Option<super::credit::State>,
    pub(super) raw_control_turn: bool,
    pub(super) raw_final_geometry:
        Option<l2tunnel_raw_io::handoff::pairing::packet::RecordGeometry>,
    pub(super) wire: Vec<u8>,
    pub(super) pending_feedback: Option<PendingFeedback>,
    pub(super) compact_feedback_number: Option<security::PacketNumber>,
    pub(super) pending_ingress: Option<PendingIngress>,
    pub(super) next_ack_service: Option<u64>,
    pub(super) feedback_input: Vec<u8>,
    pub(super) connection_input: Option<common_connections::Input>,
    pub(super) outcome: Option<transactions::Outcome>,
    pub(super) completion: Option<(TransactionReply, Result<core::Epoch, SwitchError>)>,
    pub(super) observation_dirty: bool,
    pub(super) witnesses: Vec<l2tunnel_codec::aligned_receiver::UnitWitness>,
    pub(super) sent: Option<super::common_actions::Boundary>,
    pub(super) delivered: Option<super::common_actions::Boundary>,
    pub(super) rolling_sender_grant: Option<(
        l2tunnel::record_bank::GenerationId,
        l2tunnel_fec::rolling::WorkBudget,
    )>,
    pub(super) rolling_scheduler_steps: u64,
    pub(super) rolling_work_used: [u64; 3],
    pub(super) fragment_data_drops: u64,
    pub(super) fragment_feedback_drops: u64,
    pub(super) path: SameFlowRecovery,
    /// Peer-confirmed live wire speed budget override `(send_rate, receive_rate)` in B/s.
    pub(super) rate_override: Option<(u64, u64)>,
    /// Directional policy belongs to the session. The per-packet bucket only
    /// needs the resulting refill rate, including when pacing is disabled.
    pub(super) pacing: Option<l2tunnel_swift::pacing::Controller>,
    /// Allocation-free per-channel and per-flow MUX counter bank (`MCSR-07`).
    pub(super) mux_counters: MuxCounters,
}

/// Run actual common record generations on the original authenticated UDP socket.
///
/// Calling this entry point checks the actual device and connected socket and
/// fallibly constructs its sole runtime owner before returning the future. It
/// starts no task or I/O loop. Construction errors are returned when the future
/// is awaited. The original Parts setup deadline is checked before and after
/// construction and again before readiness; delaying the first poll cannot renew it.
pub fn run_common<D>(
    device: D,
    parts: member::Parts,
    contract: CommonTransactionContract,
    requests: Option<CommonControlRequests>,
    shutdown: impl Future<Output = ()> + Send,
    observe: impl FnMut(&CommonSnapshot) + Send,
) -> impl Future<Output = io::Result<CommonStopped>> + Send
where
    D: NativeDevice + Send,
{
    // This is actual ownership, not a copied Driver or a future-only box: the
    // same initialized security, Bank, socket and native owners enter the loop.
    run_prepared_common(
        prepare_native(
            device,
            contract,
            parts.deadline,
            "authenticated native layer differs from actual device",
            |contract, origin| udp_owners(parts, contract, origin),
        ),
        requests,
        shutdown,
        observe,
    )
}

async fn run_prepared_common<D, R: super::raw_carrier::RawBacking>(
    prepared: io::Result<PreparedRuntime<D, R>>,
    requests: Option<CommonControlRequests>,
    shutdown: impl Future<Output = ()> + Send,
    mut observe: impl FnMut(&CommonSnapshot) + Send,
) -> io::Result<CommonStopped>
where
    D: NativeDevice + Send,
{
    let PreparedRuntime {
        device,
        socket,
        mut driver,
        setup_deadline,
    } = prepared?;
    let completion = run_driver_clock(
        device,
        socket,
        &mut driver,
        setup_deadline,
        requests,
        shutdown,
        move |driver, now, running| {
            observe(&driver.snapshot_common(now, running)?);
            Ok(())
        },
        Instant::now,
    )
    .await?;
    Ok(CommonStopped {
        reason: completion.reason,
        snapshot: driver.snapshot_common(completion.at, false)?,
    })
}

struct PreparedRuntime<D, R: super::raw_carrier::RawBacking> {
    device: D,
    socket: carrier::IoOwner<R>,
    driver: owner::StateCell<Driver>,
    setup_deadline: Instant,
}

type Owners<R> = (carrier::IoOwner<R>, owner::StateCell<Driver>);

// Run construction before polling the loop. All attachment paths inherit
// the member deadline, including the time spent installing the proxy bridge.
#[inline(never)]
fn prepare_runtime<D, R: super::raw_carrier::RawBacking>(
    device: D,
    setup_deadline: Instant,
    build: impl FnOnce(Instant) -> io::Result<Owners<R>>,
) -> io::Result<PreparedRuntime<D, R>> {
    let origin = Instant::now();
    if origin >= setup_deadline {
        return Err(common_setup_expired());
    }
    let (socket, driver) = build(origin)?;
    if Instant::now() >= setup_deadline {
        return Err(common_setup_expired());
    }
    Ok(PreparedRuntime {
        device,
        socket,
        driver,
        setup_deadline,
    })
}

fn prepare_native<D: NativeDevice, R: super::raw_carrier::RawBacking>(
    device: D,
    contract: CommonTransactionContract,
    deadline: Instant,
    mismatch: &'static str,
    build: impl FnOnce(CommonTransactionContract, Instant) -> io::Result<Owners<R>>,
) -> io::Result<PreparedRuntime<D, R>> {
    contract.require_native_adapter()?;
    if device.layer() != contract.native_layer() {
        return Err(invalid(mismatch));
    }
    prepare_runtime(device, deadline, |origin| build(contract, origin))
}

fn udp_owners(
    mut parts: member::Parts,
    contract: CommonTransactionContract,
    origin: Instant,
) -> io::Result<Owners<super::raw_carrier::NoRaw>> {
    let wrapper = parts.udp_obfs.take();
    let contract = if wrapper.is_some() {
        contract.with_udp_wrapper()?
    } else {
        contract
    };
    Driver::new_common(parts, contract, origin, |socket, driver| {
        Ok((
            carrier::IoOwner::from_udp(socket, wrapper),
            owner::StateCell::new(driver)?,
        ))
    })
}

fn common_setup_expired() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "original setup deadline before native readiness",
    )
}

// The retained State and Bank cells remain fallible and precharged. Their
// constructors run before the service starts polling the sole I/O continuation.
#[inline(never)]
fn reserve_common_state(
    contract: &CommonTransactionContract,
    identity: transaction::Identity,
    transaction_binding: delivery::Binding,
    bank_plan: &common_engines::BankPlan,
    timing: &mut crate::initialization_timing::Timing,
) -> io::Result<owner::ReservedCommonState> {
    let config = contract.resources();
    timing.enter_at(
        crate::initialization_timing::Stage::BankConstruction,
        Instant::now(),
    );
    let mut bank = common_engines::Bank::new(
        bank_plan,
        storage::Limits {
            capacity_bytes: contract.settings().retained_bytes,
        },
    )?;
    timing.enter_at(
        crate::initialization_timing::Stage::BankActivation,
        Instant::now(),
    );
    bank.enable_compact_wire()?;
    timing.enter_at(
        crate::initialization_timing::Stage::TransactionConstruction,
        Instant::now(),
    );
    let state = transactions::CommonState::new(
        identity,
        core::Epoch(config.data_epoch.0),
        contract.envelope(),
        contract.catalog().clone(),
        contract.settings(),
        transaction_binding,
        Duration::ZERO,
        config.lifetime.lease,
        bank,
    )?;
    owner::ReservedCommonState::new(state)
}

// Keep final Driver scratch off the stack while the Bank constructs its actual
// reserved Engines. This continuation starts only after reservation returns and
// assembles the charged Common cell and Driver without retaining another Driver
// owner, preserving the original construction order.
#[inline(never)]
fn assemble_common_driver<T>(assemble: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    assemble()
}

// Only actual accepted membership handoffs enter this shared constructor.
struct CommonInput {
    material: establish::InitialMaterial,
    cover: cover::Config,
    bootstrap: establish::BootstrapTail,
    joining: member::JoiningTail,
    next_outer: u32,
    info: member::Info,
    deadline: Instant,
    addresses: (std::net::SocketAddr, std::net::SocketAddr),
    io_capacity: usize,
}

impl Driver {
    // Place the completed Driver directly in its caller's retained owner. Returning
    // it inline through both constructors multiplies debug scratch-stack extent.
    pub(super) fn new_common<T>(
        parts: member::Parts,
        contract: CommonTransactionContract,
        origin: Instant,
        finish: impl FnOnce(tokio::net::UdpSocket, Self) -> io::Result<T>,
    ) -> io::Result<T> {
        if contract.extra_wire_bytes() != 0
            || contract.raw_outer().is_some()
            || contract.maintained_outer().is_some()
        {
            return Err(invalid(
                "original UDP Common requires the original UDP contract",
            ));
        }
        contract.validate_outer(None)?;
        let addresses = (parts.socket.local_addr()?, parts.socket.peer_addr()?);
        let input = CommonInput {
            material: establish::InitialMaterial::Legacy(parts.root),
            cover: parts.cover,
            bootstrap: parts.bootstrap,
            joining: parts.joining,
            next_outer: parts.next_outer,
            info: parts.info,
            deadline: parts.deadline,
            addresses,
            io_capacity: 0,
        };
        Self::new_common_input(input, contract, origin, parts.socket, finish)
    }

    fn new_common_input<S, T>(
        input: CommonInput,
        contract: CommonTransactionContract,
        origin: Instant,
        companion: S,
        finish: impl FnOnce(S, Self) -> io::Result<T>,
    ) -> io::Result<T> {
        use crate::initialization_timing::{
            Outcome as TimingOutcome, Owner as TimingOwner, Stage as TimingStage, Timing,
        };
        let mut timing = Timing::from_environment(TimingOwner::CommonConstruction, Instant::now());
        timing.enter_at(TimingStage::ContractAndRecords, Instant::now());
        if Instant::now() >= input.deadline || origin >= input.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original setup deadline before generic readiness",
            ));
        }
        let expected = contract.expected_configuration();
        let (local, remote) = input.addresses;
        if input.info.authenticated.configuration != expected.0
            || input.info.binding != input.material.binding()
            || input.info.role != input.material.role()
            || input.info.role != contract.role()
            || input.info.authenticated.session != input.info.binding.session
            || local != input.info.local_addr
            || remote != input.info.peer_addr
            || local.is_ipv6() != contract.ipv6()
            || remote.is_ipv6() != contract.ipv6()
            || input.cover != contract.cover()
        {
            return Err(invalid(
                "generic contract differs from actual authenticated session/role/path/cover",
            ));
        }
        contract.resolve(contract.initial())?;
        let config = contract.resources();
        let ip = contract.physical_overhead_bytes()?;
        let control_scope = Scope {
            epoch: config.control_epoch,
            configuration: expected,
        };
        let data_scope = Scope {
            epoch: config.data_epoch,
            configuration: security::ConfigDigest(contract.data_digest().0),
        };
        let role = if input.info.role == security::Role::Initiator {
            mg::Role::Client
        } else {
            mg::Role::Server
        };
        let identity = transaction::Identity {
            session: mg::SessionId(input.info.binding.session.0),
            role,
            local: mg::EndpointId(if role == mg::Role::Client { 1 } else { 2 }),
            remote: mg::EndpointId(if role == mg::Role::Client { 2 } else { 1 }),
            lane: mg::LaneId(LANE),
        };
        let establish::InitialMaterial::Legacy(root) = input.material else {
            return Err(invalid(
                "Common requires the initial-only authenticated root",
            ));
        };
        let records = record::Records::new_compact_with_layout(
            root,
            security::LaneId(LANE),
            config.security,
            input.cover,
            control_scope,
            data_scope,
            contract.compact_wire(),
            if contract.on_outer_carrier() || contract.raw_outer().is_some() {
                record::compact::Layout::Carrier
            } else {
                record::compact::Layout::Original
            },
        )
        .map_err(invalid)?;
        let capacity = records
            .capacity(config.security.max_body_bytes)
            .map_err(invalid)?;
        let binding = delivery::Binding {
            session: identity.session,
            lane: identity.lane,
            local_role: role,
            control_epoch: config.control_epoch.0,
        };
        timing.enter_at(TimingStage::ControlAndExternalPlanning, Instant::now());
        let plans = provision::ControlPlan::new(&contract, binding)?;
        let wrapper_plan = plans.wrapper(config.control)?;
        let message_bytes = plans.capacity_bytes()?;
        let message_max = plans.maximum_message_bytes()?;
        let buffer_plan = buffers::Buffers::plan(
            input.cover.limits().max_packet_bytes,
            capacity
                .seal_workspace_bytes
                .max(capacity.open_workspace_bytes),
            config.security.max_body_bytes,
            plans.maximum_packet_bytes(config.control)?,
            message_max,
            config.security.max_body_bytes,
        )?;
        let input_plan = buffers::Inputs::plan(
            READ_BUFFER_BYTES,
            input
                .cover
                .limits()
                .max_packet_bytes
                .checked_add(1)
                .ok_or_else(exhausted)?,
        )?;
        // Sized for the largest catalog entry: a hot switch may change the
        // inner packet size (docs/modules/live-tuning.md, decision 8).
        let max_native = common_contract::largest_native(contract.catalog())?;
        let native_plan = native_storage::Queue::<common_native::CommonNative>::plan(
            config.native.pending_packets,
            config.native.pending_bytes,
            max_native,
        )?;
        let connection_plan = config
            .connection_ingress
            .map(|limits| limits.plan(config.security.max_body_bytes))
            .transpose()?;
        // Fixed witness scratch covers the unchanged Packed maximum, regardless
        // of which catalog entry is initially active. It is not a native fence.
        let witness_count = 255usize;
        let witness_bytes = witness_count
            .checked_mul(std::mem::size_of::<
                l2tunnel_codec::aligned_receiver::UnitWitness,
            >())
            .ok_or_else(exhausted)?;
        // The State stores only the fallible Bank cell header. The actual Bank
        // (including both inline Engine extents) is charged by its own Plan.
        let reuse_bytes = if contract.connection_reuse() {
            super::common_reuse::Installed::capacity_bytes()?
        } else {
            0
        };
        // Common state has its own cell. Validate and charge the complete
        // payload before provisioning.
        std::alloc::Layout::array::<Runtime>(1).map_err(io::Error::other)?;
        let serializer_plan = contract
            .catalog()
            .descriptors()
            .iter()
            .filter(|descriptor| {
                matches!(descriptor.direction(role).profile(),
                l2tunnel::record_configuration::DirectionProfile::Rolling { config, .. }
                if config.scheduler.source_wire.is_near8())
            })
            .map(|descriptor| descriptor.path_mtu())
            .max()
            .map(super::common_io::SerializerPlan::new)
            .transpose()?;
        let serializer_heap = serializer_plan
            .as_ref()
            .map(|plan| plan.heap_bytes())
            .transpose()?
            .unwrap_or(0);
        let external = std::mem::size_of::<Driver>()
            .checked_add(std::mem::size_of::<owner::StateCell<Driver>>())
            .and_then(|v| v.checked_add(std::mem::size_of::<Runtime>()))
            .and_then(|v| v.checked_add(std::mem::size_of::<transactions::CommonState>()))
            .and_then(|v| v.checked_add(std::mem::size_of::<buffers::Inputs>()))
            .and_then(|v| v.checked_add(buffer_plan.capacity_bytes()))
            .and_then(|v| v.checked_add(input_plan.capacity_bytes()))
            .and_then(|v| v.checked_add(native_plan.capacity_bytes()))
            .and_then(|v| {
                v.checked_add(
                    connection_plan
                        .as_ref()
                        .map_or(0, |plan| plan.capacity_bytes()),
                )
            })
            .and_then(|v| v.checked_add(serializer_heap))
            .and_then(|v| v.checked_add(reuse_bytes))
            .and_then(|v| v.checked_add(records.compact_owner_bytes()))
            .and_then(|v| v.checked_add(message_bytes))
            .and_then(|v| v.checked_add(input.io_capacity))
            .and_then(|v| v.checked_add(wrapper_plan.capacity_bytes()))
            .and_then(|v| v.checked_add(witness_bytes))
            .and_then(|v| v.checked_add(input.cover.limits().max_packet_bytes))
            // The Vec/metadata headers are already in the charged Runtime; this is
            // the one actual retained authenticated-feedback payload capacity.
            .and_then(|v| v.checked_add(config.security.max_body_bytes))
            .ok_or_else(exhausted)?;
        timing.enter_at(TimingStage::EngineAndBankPlanning, Instant::now());
        let rolling_wait_diagnostics = std::env::var_os("L2TUNNEL_BUFFER_METRICS")
            .or_else(|| std::env::var_os("L2TUNNEL_WIRE_METRICS"))
            .is_some();
        let bank_plan = contract
            .engine_settings(rolling_wait_diagnostics)?
            .bank_plan(
                contract.initial(),
                identity,
                core::Epoch(config.data_epoch.0),
                external,
            )?;
        if bank_plan.capacity_bytes() > contract.settings().retained_bytes {
            return Err(io::Error::other(
                l2tunnel::record_bank::storage::Error::Limit {
                    required: bank_plan.capacity_bytes(),
                    limit: contract.settings().retained_bytes,
                },
            ));
        }
        // Allocate only after the complete external subtotal passed its admission.
        // Explicit diagnostics have their own bounded, reported heap; they never
        // borrow protocol storage or enlarge the authenticated protocol quota.
        timing.enter_at(TimingStage::AuxiliaryConstruction, Instant::now());
        let wire_metrics =
            wire_metrics::Observer::from_environment(input.cover.limits().max_packet_bytes)?;
        let compact_arq_trace = compact_arq_trace::Observer::from_environment()?;
        let reverse_trace = super::reverse_trace::Trace::from_environment(
            input.info.role == security::Role::Responder,
            origin,
        )?;
        let mut buffer_metrics =
            crate::buffer_metrics::Observer::from_environment_at("common", origin)?;
        if let Some(metrics) = &mut buffer_metrics {
            let maximum_owners = contract
                .catalog()
                .descriptors()
                .iter()
                .map(|descriptor| match descriptor.profile() {
                    l2tunnel::record_configuration::Profile::PerConnectionCompact {
                        forward,
                        reverse,
                    } => usize::from(forward.owners).max(usize::from(reverse.owners)),
                    l2tunnel::record_configuration::Profile::Swift { forward, reverse } => {
                        // Validated Swift has at most 64 channels; reserve the
                        // shared packing row once plus each actual channel.
                        forward.channels.max(reverse.channels) + 1
                    }
                    // Other shared codec channels do not create independent owners.
                    _ => 1,
                })
                .max()
                .unwrap_or(1);
            metrics.configure_protocol_buffers(maximum_owners, role)?;
            let maximum_flows = contract
                .catalog()
                .descriptors()
                .iter()
                .map(|descriptor| {
                    descriptor
                        .local(role)
                        .send()
                        .common()
                        .pipeline()
                        .flows
                        .capacity
                })
                .max()
                .unwrap_or(1);
            metrics.configure_pipeline_admission(maximum_flows)?;
            if contract.catalog().descriptors().iter().any(|descriptor| {
                matches!(
                    descriptor.profile(),
                    l2tunnel::record_configuration::Profile::Rolling { .. }
                        | l2tunnel::record_configuration::Profile::RollingCopies { .. }
                        | l2tunnel::record_configuration::Profile::Research { .. }
                )
            }) {
                metrics
                    .protocol_buffers()
                    .ok_or_else(|| invalid("rolling buffer observer"))?
                    .configure_rolling_waits()?;
            }
            if contract.catalog().descriptors().iter().any(|descriptor| {
                matches!(
                    descriptor.profile(),
                    l2tunnel::record_configuration::Profile::Aligned { .. }
                        | l2tunnel::record_configuration::Profile::Packed { .. }
                )
            }) {
                metrics
                    .protocol_buffers()
                    .ok_or_else(|| invalid("reliable buffer observer"))?
                    .configure_reliable_output()?;
            }
            if contract.catalog().descriptors().iter().any(|descriptor| {
                matches!(
                    descriptor.profile(),
                    l2tunnel::record_configuration::Profile::Aligned { .. }
                        | l2tunnel::record_configuration::Profile::Packed { .. }
                        | l2tunnel::record_configuration::Profile::AlignedCompact { .. }
                        | l2tunnel::record_configuration::Profile::PackedCompact { .. }
                )
            }) {
                metrics
                    .protocol_buffers()
                    .ok_or_else(|| invalid("receiver handoff observer"))?
                    .configure_receiver_handoff()?;
            }
            metrics.configure_management_buffers()?;
        }
        let reuse_owner = if contract.connection_reuse() {
            Some(owner::StateCell::new(super::common_reuse::Installed::new())?)
        } else {
            None
        };
        let mut control =
            plans.construct(config, binding, control_scope, data_scope, wrapper_plan)?;
        if buffer_metrics.is_some() {
            control.enable_buffer_metrics();
        }
        let buffers = buffers::Buffers::with_plan(buffer_plan)?;
        let inputs = buffers::Inputs::with_plan(input_plan)?;
        let input_capacity = inputs.capacity_bytes();
        let native = native_storage::Queue::with_plan(native_plan)?;
        let connection_input = config
            .connection_ingress
            .zip(connection_plan)
            .map(|(limits, plan)| common_connections::Input::new(limits, plan))
            .transpose()?;
        let mut witnesses = Vec::new();
        witnesses
            .try_reserve_exact(witness_count)
            .map_err(io::Error::other)?;
        if witnesses.capacity() != witness_count {
            return Err(invalid("common witness capacity differs"));
        }
        witnesses.resize(
            witness_count,
            l2tunnel_codec::aligned_receiver::UnitWitness {
                identity: l2tunnel_codec::aligned_receiver::RecordIdentity {
                    channel: l2tunnel_codec::aligned_receiver::ChannelId(0),
                    record: l2tunnel_codec::aligned_receiver::RecordId(0),
                },
                index: 0,
                count: 1,
            },
        );
        let mut wire = Vec::new();
        wire.try_reserve_exact(input.cover.limits().max_packet_bytes)
            .map_err(io::Error::other)?;
        if wire.capacity() != input.cover.limits().max_packet_bytes {
            return Err(invalid("common sealed wire capacity differs"));
        }
        wire.resize(wire.capacity(), 0);
        let mut feedback_input = Vec::new();
        feedback_input
            .try_reserve_exact(config.security.max_body_bytes)
            .map_err(io::Error::other)?;
        if feedback_input.capacity() != config.security.max_body_bytes {
            return Err(invalid("common retained feedback capacity differs"));
        }
        feedback_input.resize(config.security.max_body_bytes, 0);
        let transaction = reserve_common_state(
            &contract,
            identity,
            control.transaction_binding()?,
            &bank_plan,
            &mut timing,
        )?;
        timing.enter_at(TimingStage::DriverAssembly, Instant::now());
        let result = assemble_common_driver(move || {
            let reserve = contract.reserve()?;
            let udp_overhead = contract.udp_overhead;
            let current = contract.initial();
            let local_policy = current.descriptor().local(role);
            let send_rate = local_policy.send().common().bytes_per_second();
            let burst = local_policy.send().common().burst_bytes();
            let lease = add(0, config.lifetime.lease)?;
            origin
                .checked_add(config.lifetime.lease)
                .ok_or_else(|| invalid("generic lease exceeds runtime clock"))?;
            let next_report = config
                .report_interval
                .map(|interval| add(0, interval))
                .transpose()?;
            // How far past its highest accepted number the peer's record
            // receiver can open; credit keeps data within half of it.
            let credit_range = config.security.packets_per_key.min(u64::from(
                contract.compact_wire().limits.max_forward_packets,
            ));
            let raw = contract.raw_outer().is_some();
            let common = owner::StateCell::new(Runtime {
                wire_metrics,
                buffer_metrics,
                next_raw_buffer_sample: 0,
                wire_sample: None,
                compact_arq_trace,
                reverse_trace,
                #[cfg(unix)]
                proxy_bridge: None,
                reuse_owner,
                contract,
                action: None,
                request: None,
                cursor: false,
                native_work: [0; 2],
                native_receipt_turn: 0,
                serializer: serializer_plan.map(|p| p.build()).transpose()?,
                sealed: None,
                parked: None,
                unsealed: None,
                raw_control: None,
                credit: Some(
                    super::credit::State::new(
                        config.credit.ok_or_else(|| {
                            invalid("common data requires session receiver credit")
                        })?,
                        config.path_mtu,
                        send_rate,
                        local_policy.receive().common().bytes_per_second(),
                        u64::try_from(burst).map_err(invalid)?,
                        credit_range,
                    )?
                    .with_raw_recovery(raw),
                ),
                raw_control_turn: false,
                raw_final_geometry: None,
                wire,
                pending_feedback: None,
                compact_feedback_number: None,
                pending_ingress: None,
                next_ack_service: None,
                feedback_input,
                connection_input,
                outcome: None,
                completion: None,
                observation_dirty: false,
                witnesses,
                sent: None,
                delivered: None,
                rolling_sender_grant: None,
                rolling_scheduler_steps: 0,
                rolling_work_used: [0; 3],
                fragment_data_drops: 0,
                fragment_feedback_drops: 0,
                path: SameFlowRecovery::default(),
                rate_override: None,
                pacing: crate::swift_pacing_enabled().then(|| {
                    l2tunnel_swift::pacing::Controller::new(0, send_rate.saturating_mul(8))
                }),
                mux_counters: MuxCounters::default(),
            })?;
            // Complete ownership here. The carrier moves this same Driver into its
            // existing cell without retaining additional inline Driver return slots
            // in callers while the reserved Bank is being constructed.
            finish(
                companion,
                Self {
                    config,
                    info: input.info,
                    cover: input.cover,
                    origin,
                    bootstrap: input.bootstrap,
                    joining: input.joining,
                    outer: input.next_outer,
                    records,
                    transaction,
                    common: Some(common),
                    source_scope: data_scope,
                    feedback_scope: data_scope,
                    target: None,
                    transaction_origin: None,
                    control,
                    control_work: false,
                    buffers,
                    inputs: Some(inputs),
                    envelope_rx: 1,
                    native,
                    native_retry_at: 0,
                    bucket: Bucket::new(send_rate, burst),
                    udp_overhead,
                    reserve,
                    ip,
                    ingress: IngressBudget {
                        observed_udp: false,
                        left: config.work.receive_packets,
                        refill: add(0, config.work.receive_interval)?,
                    },
                    counters: Counters {
                        loop_input_capacity_bytes: input_capacity,
                        ..Counters::default()
                    },
                    performance: performance::State::default(),
                    live: Liveness::default(),
                    challenge: None,
                    pong: None,
                    pong_deadline: None,
                    remote_ping: 0,
                    next_nonce: 1,
                    next_ping: add(0, config.lifetime.ping_interval)?,
                    lease,
                    next_report,
                    terminal: None,
                    tunnel_tests: None,
                    remote_meters: None,
                    rate_budget: None,
                    carrier_switch: None,
                    device_mtu: None,
                },
            )
        });
        timing.end_at(
            Instant::now(),
            if result.is_ok() {
                TimingOutcome::Complete
            } else {
                TimingOutcome::Failed
            },
        );
        result
    }

    pub(super) fn snapshot_common(&self, now: u64, running: bool) -> io::Result<CommonSnapshot> {
        let state = &self.transaction;
        let runtime = self.common_runtime()?;
        let current = *state.current();
        let local = current
            .descriptor()
            .local(common_contract::mg_role(self.info.role));
        let mut counters = self.counters;
        counters.native_pending_packets = self.native.len();
        counters.native_pending_bytes = self.native.bytes();
        counters.native_storage_capacity_bytes = self.native.capacity_bytes();
        counters.workspace_capacity_bytes = self.buffers.capacity_bytes();
        let mut native_delivery = [None; 2];
        for (index, epoch) in self.common_epochs().into_iter().flatten().enumerate() {
            let engine = state.engine(epoch)?;
            let send = engine
                .native_window_status(engine::Tick(now))
                .map_err(protocol)?;
            let pending_receipt = engine.pending_native_delivery().is_some();
            let local = engine
                .configuration()
                .descriptor()
                .local(common_contract::mg_role(self.info.role));
            if send.is_some()
                || matches!(
                    local.receive().common().native_window(),
                    l2tunnel::record_configuration::NativeWindow::Delivery(_)
                )
            {
                native_delivery[index] = Some(NativeDeliverySnapshot {
                    epoch: epoch.0,
                    configuration: common_actions::common_scope(epoch, engine.configuration())?
                        .configuration,
                    send,
                    pending_receipt,
                });
            }
        }
        let mut snapshot = CommonSnapshot {
            device_mtu: self
                .device_mtu
                .as_deref()
                .map(super::device_mtu::Gate::snapshot),
            native_delivery,
            maintained: runtime.contract.maintained_outer(),
            send_boundary: runtime
                .contract
                .maintained_outer()
                .map_or(crate::secure_udp::SendBoundary::SocketAccepted, |outer| {
                    outer.requested().kind.send_boundary()
                }),
            compact_wire: Some(runtime.contract.compact_wire()),
            authenticated_proxy_records: runtime.contract.proxy_binding().is_some(),
            effective_data_overhead_bytes: {
                let selection = runtime.contract.compact_wire();
                if runtime.contract.proxy_binding().is_some() {
                    selection
                        .data_overhead()
                        .max(record::compact::AUTHENTICATED_OVERHEAD)
                } else {
                    selection.data_overhead()
                }
            },
            compact_check_status: Some(self.records.compact_check_status()),
            compact_feedback_number: runtime.compact_feedback_number,
            raw_final_geometry: runtime.raw_final_geometry,
            running,
            elapsed_micros: now,
            info: self.info,
            configuration: runtime.contract.expected_configuration(),
            physical_scope: self.source_scope,
            current,
            requested: runtime
                .request
                .as_ref()
                .map(|request| request.configuration),
            operation: state.peer().operation(),
            epoch: state.epoch(),
            phase: state.peer().phase(),
            storage: state.usage(),
            resource_preallocation_complete: false,
            engine: state.engine(state.epoch())?.statistics(),
            send_rate: runtime
                .rate_override
                .map_or(local.send().common().bytes_per_second(), |(s, _)| s),
            receive_rate: runtime
                .rate_override
                .map_or(local.receive().common().bytes_per_second(), |(_, r)| r),
            send_channels: local.send().channels(),
            receive_channels: local.receive().channels(),
            rolling_work: self.config.rolling_work,
            rolling_ingress: self.config.rolling_ingress,
            rolling_input: state.engine(state.epoch())?.rolling_ingress_status(),
            rolling_repair_budget: state.engine(state.epoch())?.rolling_repair_budget(),
            striped_sources: state.engine(state.epoch())?.striped_sources(),
            rolling_native_reorder: state.engine(state.epoch())?.rolling_native_reorder(),
            research_receiver: state
                .engine(state.epoch())?
                .research_status()
                .map(|(_, receiver)| Box::new(receiver)),
            rolling_delivery: state.engine(state.epoch())?.rolling_delivery(),
            credit: runtime.credit.as_ref().map(|credit| credit.snapshot(now)),
            rolling_fragments: state.engine(state.epoch())?.fragment_policy(),
            fragment_ingress: state.engine(state.epoch())?.fragment_ingress_snapshot(),
            fragment_statistics: state.engine(state.epoch())?.fragment_statistics(),
            rolling_scheduler_steps: runtime.rolling_scheduler_steps,
            rolling_work_used: runtime.rolling_work_used,
            fragment_data_drops: runtime.fragment_data_drops,
            fragment_feedback_drops: runtime.fragment_feedback_drops,
            ack_ingress: state.engine(state.epoch())?.ingress_snapshot(),
            connections: state
                .engine(state.epoch())?
                .connection_snapshot()
                .map(|mut actual| {
                    actual.flow_reuse = runtime.contract.connection_reuse();
                    actual
                }),
            connection_reuse_selected: runtime.contract.connection_reuse(),
            connection_reuse: runtime.reuse_controller().map(|state| state.snapshot()),
            connection_reuse_reserved_bytes: runtime
                .reuse_owner
                .as_ref()
                .map_or(Ok(0), |_| super::common_reuse::Installed::capacity_bytes())?,
            connection_reuse_allocations: usize::from(runtime.reuse_owner.is_some()),
            connection_input: runtime
                .connection_input
                .as_ref()
                .map(common_connections::Input::snapshot),
            pending_ingress_bytes: runtime.pending_ingress.map(|pending| pending.bytes),
            pending_ingress_since_micros: runtime.pending_ingress.map(|pending| pending.received),
            pending_ingress_deadline_micros: runtime
                .pending_ingress
                .map(|pending| pending.deadline),
            performance: self.performance.snapshot(now, &self.bucket),
            control: self.control.retained(),
            counters,
            liveness: self.live,
            path_recovery: runtime.path,
            terminal: self.terminal,
            meters: None,
            carrier_switch: self.carrier_switch_snapshot(),
            channel_metrics: runtime.mux_counters.snapshot_channels(
                local.send().channels().max(local.receive().channels()),
                state.engine(state.epoch())?,
            ),
            flow_metrics: runtime.mux_counters.snapshot_flows(now),
            recovery_metrics: state.engine(state.epoch())?.recovery_metrics(),
        };
        if let Some(policy) = &runtime.pacing
            && let engine::RecoveryMetrics::Swift { channels } = &mut snapshot.recovery_metrics
        {
            let mut view = policy.observation();
            view.effective_bps = self.bucket.rate.saturating_mul(8);
            for channel in channels {
                if let Some(sender) = &mut channel.send {
                    sender.pacing = Some(view);
                }
            }
        }
        snapshot.meters = super::meters::publish(&snapshot, runtime.buffer_metrics.as_ref(), now);
        Ok(snapshot)
    }

    pub(super) fn current_meters_table(
        &self,
        now: u64,
    ) -> Option<std::sync::Arc<l2tunnel_meters::Table>> {
        if let Some(table) = self
            .common
            .as_deref()
            .and_then(|runtime| runtime.buffer_metrics.as_ref())
            .and_then(|observer| {
                observer.published_since(now.saturating_sub(super::meters::REBUILD_INTERVAL_US))
            })
        {
            return Some(table);
        }
        self.snapshot_common(now, true)
            .ok()
            .and_then(|snapshot| snapshot.meters)
    }
}

impl Runtime {
    pub(super) fn sealed_deadline(&self) -> Option<u64> {
        self.sealed
            .as_ref()
            .map(|p| p.deadline)
            .into_iter()
            .chain(self.parked.as_ref().map(|p| p.pending.deadline))
            .min()
    }

    pub(super) fn reuse_controller(&self) -> Option<&super::common_reuse::Controller> {
        self.reuse_owner
            .as_ref()
            .and_then(|owner| owner.controller())
    }
}

#[cfg(test)]
mod command_tests;
