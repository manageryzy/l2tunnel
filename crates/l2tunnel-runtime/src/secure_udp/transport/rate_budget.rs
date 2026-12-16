//! Authenticated in-band live speed-budget tuning (`ProfileTag::RateBudgetV1`).
//!
//! Carried on the authenticated `Liveness` control stream (`Control` scope)
//! under whole-message custody with the same MUX admission and channel budget
//! as other control traffic. Both ends validate bounds (`1 Mbit/s ..= 10 Gbit/s`)
//! and preserve the directional rates. The responder applies a valid request
//! with reserved ACK capacity. A pending outcome belongs to this session
//! even after the local caller stops waiting. Only a matching proof can
//! resolve it and release the budget slot.

use super::profile_exchange::Exchange;
use std::io;
use std::sync::Arc;

/// Minimum live speed budget per direction: 1 Mbit/s (`125_000` bytes/s).
pub const MIN_RATE_BYTES_PER_SEC: u64 = 125_000;
/// Maximum live speed budget per direction: 10 Gbit/s (`1_250_000_000` bytes/s).
pub const MAX_RATE_BYTES_PER_SEC: u64 = 1_250_000_000;
/// Exact encoded wire length of one `RateBudgetV1` frame.
pub const FRAME_BYTES: usize = 24;

const VERSION: u8 = 1;
const KIND_REQUEST: u8 = 1;
const KIND_ACK: u8 = 2;
const KIND_REFUSAL: u8 = 3;
// A check never installs a policy. Older readers ignore these kinds.
const KIND_VERIFY: u8 = 4;
const KIND_OUTCOME: u8 = 5;

const CODE_OK: u8 = 0;
const CODE_OUT_OF_BOUNDS: u8 = 1;
const CODE_BUSY: u8 = 2;
const CODE_MISSING: u8 = 3;

const DEADLINE_US: u64 = 2_000_000;
const MAX_OUTGOING: usize = 4;

/// Failure of one live speed-budget update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateBudgetError {
    /// Requested upload or download rate is outside `[1 Mbit/s ..= 10 Gbit/s]`.
    InvalidRate,
    /// Another speed-budget update is already in flight.
    Busy,
    /// Submission timed out, or the peer could not confirm the change.
    Timeout,
    /// Confirmation is still pending on the active authenticated session.
    OutcomeUnknown,
    /// Peer explicitly refused the requested bounds.
    PeerRefused,
    /// Peer sent a malformed reply.
    Malformed,
    /// The session ended before the update completed.
    Closed,
}

/// Whether `rate` (bytes/s) lies within the allowed live-tuning bounds.
pub fn valid_rate(rate: u64) -> bool {
    (MIN_RATE_BYTES_PER_SEC..=MAX_RATE_BYTES_PER_SEC).contains(&rate)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WireFrame {
    kind: u8,
    code: u8,
    id: u32,
    initiator_send_rate: u64,
    peer_send_rate: u64,
}

impl WireFrame {
    fn encode(self) -> [u8; FRAME_BYTES] {
        let mut out = [0_u8; FRAME_BYTES];
        out[0] = VERSION;
        out[1] = self.kind;
        out[2] = self.code;
        out[3] = 0;
        out[4..8].copy_from_slice(&self.id.to_be_bytes());
        out[8..16].copy_from_slice(&self.initiator_send_rate.to_be_bytes());
        out[16..24].copy_from_slice(&self.peer_send_rate.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FRAME_BYTES || bytes[0] != VERSION || bytes[3] != 0 {
            return None;
        }
        let kind = bytes[1];
        if !matches!(
            kind,
            KIND_REQUEST | KIND_ACK | KIND_REFUSAL | KIND_VERIFY | KIND_OUTCOME
        ) {
            return None;
        }
        let id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if id == 0 {
            return None;
        }
        let initiator_send_rate = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let peer_send_rate = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Some(Self {
            kind,
            code: bytes[2],
            id,
            initiator_send_rate,
            peer_send_rate,
        })
    }
}

pub(super) type Shared = super::command_slot::Slot<(u64, u64), (u64, u64), RateBudgetError>;

/// Session-loop side of live speed-budget updates.
pub(super) struct Port {
    shared: Option<Arc<Shared>>,
    // Replay only the last exact reply. Never reinstall an old budget on retry.
    last_reply: Option<(WireFrame, u8)>,
    recovery_interval: u64,
    exchange: Exchange<[u8; FRAME_BYTES], WireFrame, MAX_OUTGOING>,
}

impl Port {
    pub(super) fn new(shared: Option<Arc<Shared>>) -> Self {
        Self {
            shared,
            last_reply: None,
            recovery_interval: 0,
            exchange: Exchange::new(super::control::ProfileTag::RateBudgetV1),
        }
    }

    fn complete_active(&mut self, result: Result<(u64, u64), RateBudgetError>) {
        self.exchange.finish();
        self.recovery_interval = 0;
        if let Some(shared) = &self.shared {
            shared.finish(result);
        }
    }

    fn expire(&mut self, now: u64) -> io::Result<()> {
        let Some((&frame, deadline, submitted)) = self.exchange.expired_request(now) else {
            return Ok(());
        };
        let verify_until = deadline.saturating_add(DEADLINE_US);
        if frame.kind == KIND_REQUEST && submitted && now < verify_until {
            // Anchor verification to the original deadline, even on a stalled loop.
            let check = WireFrame {
                kind: KIND_VERIFY,
                ..frame
            };
            self.exchange.finish();
            return self
                .exchange
                .start(check.id, check, check.encode(), verify_until);
        }
        if submitted || frame.kind == KIND_VERIFY {
            return self.reconcile(now, frame, RateBudgetError::OutcomeUnknown);
        }
        self.complete_active(Err(RateBudgetError::Timeout));
        Ok(())
    }

    fn reconcile(&mut self, now: u64, frame: WireFrame, reason: RateBudgetError) -> io::Result<()> {
        if self.recovery_interval == 0 {
            if let Some(shared) = &self.shared {
                shared.detach(reason);
            }
            self.recovery_interval = DEADLINE_US;
        } else {
            // Invalid responses cannot force a burst of probes or postpone
            // the pending retry. The normal expiry is the sole retry clock.
            if reason == RateBudgetError::Malformed {
                return Ok(());
            }
            self.recovery_interval = (self.recovery_interval * 2).min(16_000_000);
        }
        let check = WireFrame {
            kind: KIND_VERIFY,
            code: CODE_OK,
            ..frame
        };
        self.exchange.finish();
        self.exchange.start(
            check.id,
            check,
            check.encode(),
            now.saturating_add(self.recovery_interval),
        )
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.close();
        }
    }
}

impl super::Driver {
    pub(super) fn install_rate_budget(&mut self, shared: Option<Arc<Shared>>) {
        self.rate_budget = Some(Box::new(Port::new(shared)));
    }

    pub(super) fn apply_rate_budget(
        &mut self,
        now: u64,
        send_rate: u64,
        receive_rate: u64,
    ) -> io::Result<()> {
        self.bucket.refill(now)?;
        self.bucket.rate =
            if let Some(policy) = self.common.as_deref_mut().and_then(|r| r.pacing.as_mut()) {
                policy.set_ceiling(now, send_rate.saturating_mul(8));
                (policy.observation().effective_bps / 8)
                    .max(1)
                    .min(send_rate)
            } else {
                send_rate
            };
        self.bucket
            .set_burst(self.bucket.plan_burst, Some(send_rate));
        if send_rate.max(receive_rate) > 12_500_000 {
            self.config.work.receive_packets = self.config.work.receive_packets.clamp(1024, 4096);
            self.config.work.send_batch = self.config.work.send_batch.clamp(256, 4096);
            self.config.work.native_read_batch =
                self.config.work.native_read_batch.clamp(256, 4096);
            self.config.work.native_write_batch =
                self.config.work.native_write_batch.clamp(256, 4096);
        }
        if let Some(runtime) = self.common.as_deref_mut() {
            if let Some(serializer) = runtime.serializer.as_mut() {
                serializer.observe(now, self.bucket.rate)?;
            }
            if let Some(credit) = runtime.credit.as_mut() {
                credit.set_send_rate(send_rate);
                credit.raise_ceiling_for_rates(send_rate, receive_rate);
            }
            runtime.rate_override = Some((send_rate, receive_rate));
            runtime.observation_dirty = true;
        }
        Ok(())
    }

    pub(super) fn service_rate_budget(&mut self, now: u64) -> io::Result<()> {
        if let Some(mut port) = self.rate_budget.take() {
            let result = self.drive_rate_budget(&mut port, now);
            self.rate_budget = Some(port);
            result?;
        }
        // A fixed-rate session never enters the sampler or walks the engine.
        if let Some(runtime) = self.common.as_deref_mut()
            && let Some(policy) = &mut runtime.pacing
            && policy.due(now)
        {
            let sample = self
                .transaction
                .engine(self.transaction.epoch())?
                .swift_path_sample();
            if let Some(bps) = policy.update(now, sample.unwrap_or_default()) {
                // Settle the previous interval before installing the new rate.
                // Keep pending packets and wake calculations on the same bucket.
                self.bucket.refill(now)?;
                self.bucket.rate = (bps / 8).max(1);
                if let Some(serializer) = &mut runtime.serializer {
                    serializer.observe(now, self.bucket.rate)?;
                }
                runtime.observation_dirty = true;
            }
        }
        Ok(())
    }

    fn drive_rate_budget(&mut self, port: &mut Port, now: u64) -> io::Result<()> {
        port.expire(now)?;
        if port.exchange.idle()
            && let Some(shared) = &port.shared
            && let Some((id, (send_rate, receive_rate))) = shared.take_queued()
        {
            let frame = WireFrame {
                kind: KIND_REQUEST,
                code: CODE_OK,
                id,
                initiator_send_rate: send_rate,
                peer_send_rate: receive_rate,
            };
            port.exchange
                .start(id, frame, frame.encode(), now.saturating_add(DEADLINE_US))?;
        }

        // Reliable stream custody is governed by the negotiated message
        // lifetime and lease. A local RPC timeout cannot tear down Liveness.
        let lease = self.lease;
        port.exchange.drive_with_custody(self, now, |_, _| lease)
    }

    pub(super) fn receive_rate_budget(&mut self, now: u64, bytes: &[u8]) -> io::Result<()> {
        let Some(mut port) = self.rate_budget.take() else {
            return Ok(());
        };
        let result = port
            .expire(now)
            .and_then(|()| match WireFrame::decode(bytes) {
                Some(frame) => self.handle_rate_frame(&mut port, now, frame),
                None => Ok(()),
            });
        self.rate_budget = Some(port);
        result
    }

    fn handle_rate_frame(&mut self, port: &mut Port, now: u64, frame: WireFrame) -> io::Result<()> {
        let send = frame.initiator_send_rate;
        let receive = frame.peer_send_rate;
        if matches!(frame.kind, KIND_REQUEST | KIND_VERIFY) {
            return self.answer_rate_request(port, now, frame);
        }

        let Some(&expected) = port.exchange.expected(now, frame.id) else {
            return Ok(());
        };
        if (expected.kind == KIND_VERIFY) != (frame.kind == KIND_OUTCOME) {
            return Ok(());
        }
        match (frame.kind, frame.code) {
            _ if (send, receive) != (expected.initiator_send_rate, expected.peer_send_rate) => {
                return port.reconcile(now, expected, RateBudgetError::Malformed);
            }
            (KIND_ACK | KIND_OUTCOME, CODE_OK) => {
                if let Err(error) = self.apply_rate_budget(now, send, receive) {
                    port.complete_active(Err(RateBudgetError::Closed));
                    return Err(error);
                }
                port.complete_active(Ok((send, receive)));
            }
            (KIND_REFUSAL | KIND_OUTCOME, CODE_OUT_OF_BOUNDS) => {
                port.complete_active(Err(RateBudgetError::PeerRefused))
            }
            (KIND_REFUSAL | KIND_OUTCOME, CODE_BUSY) => {
                port.complete_active(Err(RateBudgetError::Busy))
            }
            (KIND_OUTCOME, CODE_MISSING) => port.complete_active(Err(RateBudgetError::Timeout)),
            _ => {
                return port.reconcile(now, expected, RateBudgetError::Malformed);
            }
        }
        Ok(())
    }

    fn answer_rate_request(
        &mut self,
        port: &mut Port,
        now: u64,
        frame: WireFrame,
    ) -> io::Result<()> {
        if frame.code != CODE_OK || !port.exchange.can_reply() {
            return Ok(());
        }
        let request = WireFrame {
            kind: KIND_REQUEST,
            ..frame
        };
        let code = match port.last_reply {
            Some((previous, code)) if previous == request => code,
            // IDs increase modulo u32. Ignore stale or conflicting reuse.
            Some((previous, _))
                if !(1..=i32::MAX as u32).contains(&frame.id.wrapping_sub(previous.id)) =>
            {
                return Ok(());
            }
            // Cache a negative result before replying so a delayed original
            // cannot install a cap after we certified it was never applied.
            _ if frame.kind == KIND_VERIFY => CODE_MISSING,
            _ if !port.exchange.idle() => CODE_BUSY,
            _ if !valid_rate(frame.initiator_send_rate) || !valid_rate(frame.peer_send_rate) => {
                CODE_OUT_OF_BOUNDS
            }
            _ => {
                self.apply_rate_budget(now, frame.peer_send_rate, frame.initiator_send_rate)?;
                CODE_OK
            }
        };
        port.last_reply = Some((request, code));
        let kind = if frame.kind == KIND_VERIFY {
            KIND_OUTCOME
        } else if code == CODE_OK {
            KIND_ACK
        } else {
            KIND_REFUSAL
        };
        let reply = WireFrame {
            kind,
            code,
            ..frame
        };
        port.exchange
            .reply(reply.encode(), now.saturating_add(DEADLINE_US));
        Ok(())
    }

    pub(super) fn rate_budget_wake(&self) -> Option<u64> {
        self.rate_budget.as_deref()?.exchange.wake_at()
    }
}
