//! Same-loop Common packet service; security and physical custody stay singular.
use super::*;
use crate::buffer_metrics::{Reason, Site};
use l2tunnel::{record_bank, record_configuration as configuration, record_engine as engine};
use l2tunnel_reliable::OutboundBudget;

mod carrier_output;
mod feedback;
mod prepare;
mod receive;
mod rolling;
mod serializer;
mod udp;
mod wake;
pub(super) use serializer::{SerializerEstimate, SerializerPlan};

// Direct UDP has one observation in driver ticks. Retained carriers have
// independent physical acceptance and owner observation times.
#[cfg(unix)]
enum WriteTime {
    Udp(Option<u64>),
    Carrier {
        accepted: Instant,
        observed: Instant,
    },
}

/// A whole positive write observed before the issuing Engine has confirmed its token.
struct GateTransfer {
    epoch: core::Epoch,
    primary: bool,
    ordinary_fragment_bytes: usize,
}

impl Driver {
    fn observe_near8_capacity(
        &mut self,
        epoch: core::Epoch,
        now: u64,
        transfer: Option<&GateTransfer>,
        epochs: [Option<core::Epoch>; 2],
    ) -> io::Result<()> {
        if !self.transaction.engine(epoch)?.uses_near8_sender() {
            return Ok(());
        }
        let mut ordinary = 0_usize;
        let mut primary = transfer.is_some_and(|t| t.epoch == epoch && t.primary);
        for owner in epochs.into_iter().flatten() {
            if let Some((bytes, first)) =
                self.transaction.engine(owner)?.ordinary_fragment_backlog()
            {
                let just_written = transfer
                    .filter(|t| t.epoch == owner)
                    .map_or(0, |t| t.ordinary_fragment_bytes);
                ordinary =
                    ordinary.saturating_add(bytes.checked_sub(just_written).ok_or_else(|| {
                        protocol("fragment receipt exceeds outstanding ordinary IP bytes")
                    })?);
                primary |= owner == epoch && first;
            }
        }
        let accepted = self.counters.socket_accepted_ip_bytes;
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("missing Common sender"))?;
        let serial = runtime
            .serializer
            .as_mut()
            .ok_or_else(|| protocol("unreserved near8 serializer"))?
            .observe(now, self.bucket.rate)?;
        // A fragment slot already belongs to the whole reserved group above.
        // An unfragmented slot replaces the pending original's raw payload charge.
        let slot = runtime
            .sealed
            .as_ref()
            .map(|p| (p.scope, p.cost, p.carrier.as_ref(), p.fragment.is_some()))
            .or_else(|| {
                runtime
                    .unsealed
                    .as_ref()
                    .map(|p| (p.scope, p.cost, p.carrier.as_ref(), p.fragment.is_some()))
            });
        if let Some((scope, cost, token, false)) = slot {
            if !token.is_some_and(|t| t.is_near8()) {
                ordinary = ordinary.saturating_add(cost);
            }
            primary |= scope.epoch.0 == epoch.0 && token.is_some_and(|t| t.owns_first_original());
        }
        self.transaction
            .entry(epoch)?
            .observe_near8_capacity(
                engine::Tick(now),
                accepted,
                serial.saturating_add(ordinary),
                primary,
            )
            .map_err(protocol)
    }

    pub(super) fn observe_near8_control_receipt(
        &mut self,
        now: u64,
        cost: usize,
    ) -> io::Result<()> {
        let Some(serializer) = self
            .common
            .as_deref_mut()
            .and_then(|r| r.serializer.as_mut())
        else {
            return Ok(());
        };
        serializer.accepted(now, self.bucket.rate, cost, false)?;
        let epochs = self.common_epochs();
        for epoch in epochs.into_iter().flatten() {
            self.observe_near8_capacity(epoch, now, None, epochs)?;
        }
        Ok(())
    }

    fn common_authenticated_data(&self) -> bool {
        self.common.as_deref().is_some_and(|runtime| {
            runtime.contract.proxy_binding().is_some()
                && self.records.compact_selection().protection.tag_bytes() < 16
        })
    }

    /// Check the selected strong-feedback boundary before liveness or codec
    /// mutation. Public algorithm kind bytes cannot upgrade short-check Data.
    pub(super) fn validate_common_compact_route(&self, opened: record::Opened) -> io::Result<bool> {
        if opened.class == Class::Control {
            return Ok(opened.authenticated && !opened.feedback);
        }
        let state = &self.transaction;
        let Some(reader) = state.peer().reader(core::Epoch(opened.scope.epoch.0)) else {
            return Ok(false);
        };
        if common_actions::record_scope(reader.scope) != opened.scope {
            return Ok(false);
        }
        let body = &self.buffers.plain[..opened.bytes];
        let engine = state.engine(core::Epoch(opened.scope.epoch.0))?;
        let inspected = if engine.fragment_policy().is_some() {
            engine.inspect_fragment_kind(body)
        } else {
            engine.inspect_peer_class(body, opened.feedback)
        };
        let kind = match inspected {
            Ok(kind) => kind,
            Err(_) => return Ok(false),
        };
        // Selected data checks never grant feedback authority. The negotiated
        // owner's parser validates the complete body before liveness changes.
        Ok(if kind == engine::EmissionKind::Feedback {
            opened.feedback && opened.authenticated
        } else {
            !opened.feedback && (!self.common_authenticated_data() || opened.strongly_authenticated)
        })
    }

    pub(super) fn restore_common_path(&mut self) {
        if let Some(runtime) = &mut self.common
            && runtime.path.unavailable
        {
            runtime.path.unavailable = false;
            runtime.path.retry_at_micros = None;
            runtime.path.resumptions = runtime.path.resumptions.saturating_add(1);
            runtime.observation_dirty = true;
        }
    }

    fn common_retry_attempt(&mut self, now: u64) -> io::Result<bool> {
        let interval = self.config.work.receive_interval;
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common retry owner missing"))?;
        if runtime.path.unavailable {
            if runtime.path.retry_at_micros.is_some_and(|at| now < at) {
                return Ok(false);
            }
            let next = add(now, interval)?;
            runtime.path.retry_attempts = runtime.path.retry_attempts.saturating_add(1);
            runtime.path.retry_at_micros = Some(next);
        }
        Ok(true)
    }

    fn common_path_failure(&mut self, now: u64, kind: io::ErrorKind) -> io::Result<()> {
        let next = add(now, self.config.work.receive_interval)?;
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common retry owner missing"))?;
        runtime.observation_dirty |= !runtime.path.unavailable;
        runtime.path.unavailable = true;
        runtime.path.send_failures = runtime.path.send_failures.saturating_add(1);
        runtime.path.last_error = Some(kind);
        runtime.path.retry_at_micros = Some(next);
        self.counters.socket_drops = self.counters.socket_drops.saturating_add(1);
        Ok(())
    }

    pub(super) fn observation_dirty(&self) -> bool {
        self.common.as_deref().is_some_and(|r| r.observation_dirty)
    }
    pub(super) fn clear_observation_dirty(&mut self) {
        if let Some(r) = &mut self.common {
            r.observation_dirty = false;
        }
    }
    pub(super) fn common_epochs(&self) -> [Option<core::Epoch>; 2] {
        let state = &self.transaction;
        let active = state.peer().active_epoch();
        let other = state.peer().operation().map(|op| {
            if op.origin().epoch == active {
                op.ticket().epoch
            } else {
                op.origin().epoch
            }
        });
        let mut result = [None, None];
        for epoch in [Some(active), other].into_iter().flatten() {
            if !result.contains(&Some(epoch))
                && state.peer().reader(epoch).is_some()
                && state.engine(epoch).is_ok()
                && let Some(slot) = result.iter_mut().find(|slot| slot.is_none())
            {
                *slot = Some(epoch);
            }
        }
        result
    }

    pub(super) fn yield_targeted_udp_batch(
        &mut self,
        batch: u64,
        maximum: u64,
        next_check: &mut u64,
    ) -> io::Result<bool> {
        if batch != *next_check || batch >= maximum {
            return Ok(false);
        }
        let headroom = self.targeted_udp_receive_headroom(maximum - batch)?;
        if headroom == 0 {
            let count = &mut self.performance.counters.udp_rolling_pressure_yields;
            *count = count.saturating_add(1);
            return Ok(true);
        }
        *next_check = batch + headroom;
        Ok(false)
    }

    /// One original UDP datagram can acquire at most one unfragmented Rolling
    /// input slot. Recheck at the existing three-quarter queue pressure mark.
    fn targeted_udp_receive_headroom(&self, remaining: u64) -> io::Result<u64> {
        let mut room = remaining;
        let state = &self.transaction;
        for epoch in self.common_epochs().into_iter().flatten() {
            let engine = state.engine(epoch)?;
            let local = engine
                .configuration()
                .descriptor()
                .local(common_contract::mg_role(self.info.role));
            let configuration::DirectionProfile::Rolling { config, .. } = local.receive().profile()
            else {
                continue;
            };
            if !config.scheduler.source_wire.is_targeted() || engine.fragment_policy().is_some() {
                continue;
            }
            if let Some(q) = engine.rolling_ingress_status() {
                let threshold = q.limits.slots - q.limits.slots / 4;
                let headroom = threshold.saturating_sub(q.packets) as u64;
                if headroom == 0 && engine.targeted_decode_feedback_ready().is_some() {
                    return Ok(0);
                }
                // An idle decoder can start on the next input. Keep reading
                // while rechecking a pressured FIFO until a job really exists.
                room = room.min(headroom.max(1));
            }
        }
        Ok(room)
    }

    // Latch a rejection before reporting the physical fact to the proxy.
    // The original eligibility failure keeps precedence over a bridge error.
    fn finish_write(
        &mut self,
        scope: Scope,
        at: u64,
        generation: Option<record_bank::GenerationId>,
        eligibility: io::Result<bool>,
        #[cfg(unix)] unit: Option<l2tunnel_codec::aligned_receiver::UnitWitness>,
        #[cfg(unix)] time: WriteTime,
    ) -> io::Result<bool> {
        #[cfg(unix)]
        let completion = if let Some(unit) = unit {
            self.complete_proxy_unit(unit, time, &eligibility)
        } else {
            Ok(())
        };
        if !eligibility? {
            return Ok(false);
        }
        #[cfg(unix)]
        completion?;
        self.retry_common_feedback(at)?;
        self.continue_rolling_after_receipt(scope, at, generation)?;
        Ok(true)
    }

    #[cfg(unix)]
    fn complete_proxy_unit(
        &self,
        unit: l2tunnel_codec::aligned_receiver::UnitWitness,
        time: WriteTime,
        eligibility: &io::Result<bool>,
    ) -> io::Result<()> {
        let bridge = self
            .common
            .as_deref()
            .and_then(|runtime| runtime.proxy_bridge.as_ref())
            .ok_or_else(|| protocol("Common proxy physical receipt lost bridge"))?;
        match eligibility {
            Err(error) => bridge.reject_completion(error.kind())?,
            Ok(false) => bridge.reject_completion(proxy_stopped_kind(self.terminal))?,
            Ok(true) => {}
        }
        match time {
            WriteTime::Carrier { accepted, observed } => {
                bridge.complete_unit(unit, accepted, observed).map(|_| ())
            }
            WriteTime::Udp(Some(at)) => {
                let instant = self
                    .origin
                    .checked_add(duration(at))
                    .ok_or_else(exhausted)?;
                bridge.complete_unit(unit, instant, instant).map(|_| ())
            }
            WriteTime::Udp(None) => Ok(()),
        }
    }
}

// A stopped Driver cannot grant a successful Bridge completion. This projection
// preserves the Driver's actual stop reason; it never changes that reason or cap.
#[cfg(unix)]
fn proxy_stopped_kind(reason: Option<StopReason>) -> io::ErrorKind {
    match reason {
        Some(StopReason::Io(kind)) => kind,
        Some(
            StopReason::LeaseExpired
            | StopReason::PeerTimeout
            | StopReason::NativeStall
            | StopReason::PolicyTimeout,
        ) => io::ErrorKind::TimedOut,
        Some(StopReason::Protocol) => io::ErrorKind::InvalidData,
        Some(StopReason::CounterExhausted) => io::ErrorKind::Other,
        Some(StopReason::Cancelled | StopReason::ProxyRetired) | None => io::ErrorKind::Interrupted,
    }
}
