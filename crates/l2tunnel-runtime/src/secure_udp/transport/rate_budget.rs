//! Authenticated in-band live speed-budget tuning (`ProfileTag::RateBudgetV1`).
//!
//! Carried on the authenticated `Liveness` control stream (`Control` scope)
//! under whole-message custody with the same MUX admission and channel budget
//! as other control traffic. Both ends validate bounds (`1 Mbit/s ..= 10 Gbit/s`)
//! and preserve the directional rates. The responder applies a valid request
//! with reserved ACK capacity. The requester waits for a matching live ACK.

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

const CODE_OK: u8 = 0;
const CODE_OUT_OF_BOUNDS: u8 = 1;

const DEADLINE_US: u64 = 2_000_000;
const MAX_OUTGOING: usize = 4;

/// Failure of one live speed-budget update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateBudgetError {
    /// Requested upload or download rate is outside `[1 Mbit/s ..= 10 Gbit/s]`.
    InvalidRate,
    /// Another speed-budget update is already in flight.
    Busy,
    /// Peer did not confirm within 2 seconds (e.g. older build).
    Timeout,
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
        if !matches!(kind, KIND_REQUEST | KIND_ACK | KIND_REFUSAL) {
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
    exchange: Exchange<[u8; FRAME_BYTES], (u64, u64), MAX_OUTGOING>,
}

impl Port {
    pub(super) fn new(shared: Option<Arc<Shared>>) -> Self {
        Self {
            shared,
            exchange: Exchange::new(super::control::ProfileTag::RateBudgetV1),
        }
    }

    fn complete_active(&mut self, result: Result<(u64, u64), RateBudgetError>) {
        self.exchange.finish();
        if let Some(shared) = &self.shared {
            shared.finish(result);
        }
    }

    fn expire(&mut self, now: u64) {
        if self.exchange.expired(now) {
            self.complete_active(Err(RateBudgetError::Timeout));
        }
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
        self.bucket.rate = if let Some(policy) = &mut self.bucket.pacing {
            policy.set_ceiling(now, send_rate.saturating_mul(8));
            (policy.observation().effective_bps / 8)
                .max(1)
                .min(send_rate)
        } else {
            send_rate
        };
        // Scale burst to 10 ms of wire budget (bounded to [64 KiB, 4 MiB]) so
        // 1-2 ms event-loop wakeups never discard wire tokens at 200-1000 Mb/s.
        let scaled_burst = usize::try_from(send_rate / 100)
            .unwrap_or(4 << 20)
            .clamp(64 << 10, 4 << 20);
        self.bucket.burst = self.bucket.burst.max(scaled_burst).min(4 << 20);
        self.bucket.tokens = self
            .bucket
            .tokens
            .min(self.bucket.burst as u128 * super::SCALE);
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

    pub(super) fn service_swift_pacing(&mut self, now: u64) -> io::Result<()> {
        if !self.bucket.pacing.as_ref().is_some_and(|p| p.due(now)) {
            return Ok(());
        }
        let sample = self
            .transaction
            .engine(self.transaction.epoch())?
            .swift_path_sample();
        let Some(policy) = &mut self.bucket.pacing else {
            return Ok(());
        };
        let Some(bps) = policy.update(now, sample.unwrap_or_default()) else {
            return Ok(());
        };
        // Account the old interval exactly once. Keep already reserved packets
        // and all wake deadlines on the same byte bucket as ordinary traffic.
        self.bucket.refill(now)?;
        self.bucket.rate = (bps / 8).max(1);
        if let Some(runtime) = self.common.as_deref_mut() {
            if let Some(serializer) = &mut runtime.serializer {
                serializer.observe(now, self.bucket.rate)?;
            }
            runtime.observation_dirty = true;
        }
        Ok(())
    }

    pub(super) fn service_rate_budget(&mut self, now: u64) -> io::Result<()> {
        let Some(mut port) = self.rate_budget.take() else {
            return Ok(());
        };
        let result = self.drive_rate_budget(&mut port, now);
        self.rate_budget = Some(port);
        result
    }

    fn drive_rate_budget(&mut self, port: &mut Port, now: u64) -> io::Result<()> {
        port.expire(now);
        if port.exchange.idle()
            && let Some(shared) = port.shared.clone()
            && let Some((id, (send_rate, receive_rate))) = shared.take_queued()
        {
            let frame = WireFrame {
                kind: KIND_REQUEST,
                code: CODE_OK,
                id,
                initiator_send_rate: send_rate,
                peer_send_rate: receive_rate,
            }
            .encode();
            port.exchange.start(
                id,
                (send_rate, receive_rate),
                frame,
                now.saturating_add(DEADLINE_US),
            )?;
        }

        port.exchange.drive(self, now)
    }

    pub(super) fn receive_rate_budget(&mut self, now: u64, bytes: &[u8]) -> io::Result<()> {
        let Some(mut port) = self.rate_budget.take() else {
            return Ok(());
        };
        port.expire(now);
        let result = match WireFrame::decode(bytes) {
            Some(frame) => self.handle_rate_frame(&mut port, now, frame),
            None => Ok(()),
        };
        self.rate_budget = Some(port);
        result
    }

    fn handle_rate_frame(&mut self, port: &mut Port, now: u64, frame: WireFrame) -> io::Result<()> {
        let send = frame.initiator_send_rate;
        let receive = frame.peer_send_rate;
        if frame.kind == KIND_REQUEST {
            // Only this loop can enqueue a reply. Keep room for the ACK before
            // changing the local budget, including under control backpressure.
            if frame.code != CODE_OK || !port.exchange.can_reply() {
                return Ok(());
            }
            let (kind, code) = if valid_rate(send) && valid_rate(receive) {
                self.apply_rate_budget(now, receive, send)?;
                (KIND_ACK, CODE_OK)
            } else {
                (KIND_REFUSAL, CODE_OUT_OF_BOUNDS)
            };
            let response = WireFrame {
                kind,
                code,
                ..frame
            }
            .encode();
            port.exchange
                .reply(response, now.saturating_add(DEADLINE_US));
            return Ok(());
        }

        let Some(&expected) = port.exchange.expected(now, frame.id) else {
            return Ok(());
        };
        match (frame.kind, frame.code) {
            _ if (send, receive) != expected => {
                port.complete_active(Err(RateBudgetError::Malformed))
            }
            (KIND_ACK, CODE_OK) => {
                if let Err(error) = self.apply_rate_budget(now, send, receive) {
                    port.complete_active(Err(RateBudgetError::Closed));
                    return Err(error);
                }
                port.complete_active(Ok(expected));
            }
            (KIND_REFUSAL, CODE_OUT_OF_BOUNDS) => {
                port.complete_active(Err(RateBudgetError::PeerRefused))
            }
            _ => port.complete_active(Err(RateBudgetError::Malformed)),
        }
        Ok(())
    }

    pub(super) fn rate_budget_wake(&self) -> Option<u64> {
        self.rate_budget.as_deref()?.exchange.wake_at()
    }
}
