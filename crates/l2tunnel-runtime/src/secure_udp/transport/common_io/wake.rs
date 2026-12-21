//! Combine owner deadlines with bounded work and pending physical writes.

use super::*;

impl Driver {
    #[cfg(all(test, unix))]
    pub(in super::super) fn wake_common(&self, now: u64) -> io::Result<Instant> {
        Ok(self.wake_common_with_custody(now, false, false)?.at)
    }
    #[cfg(all(test, unix))]
    pub(in super::super) fn wake_common_with_custody(
        &self,
        now: u64,
        held_user: bool,
        held_control: bool,
    ) -> io::Result<SelectedWake> {
        self.wake_common_for_bundle(now, held_user, held_control, false)
    }
    pub(in super::super) fn wake_common_for_bundle(
        &self,
        now: u64,
        held_user: bool,
        held_control: bool,
        reorder: bool,
    ) -> io::Result<SelectedWake> {
        let runtime = self.common_runtime()?;
        let mut wake = self.lease;
        let mut work_ready = false;
        let mut ready_output_at = None;
        if let Some(at) = self.credit_wake(now) {
            wake = wake.min(at.max(now));
        }
        if let Some(state) = runtime.reuse_controller().filter(|r| r.active()) {
            wake = wake
                .min(state.deadline())
                .min(add(now, self.config.work.receive_interval)?);
        }
        #[cfg(unix)]
        if let Some(cap) = runtime
            .proxy_bridge
            .as_ref()
            .map(|bridge| bridge.retirement_deadline())
            .transpose()?
            .flatten()
        {
            wake = wake.min(clock(self.origin, cap)?);
        }
        if let Some(input) = runtime.connection_input.as_ref()
            && let Some(deadline) = input.snapshot().deadline_micros
        {
            wake = wake
                .min(deadline)
                .min(add(now, self.config.work.receive_interval)?);
        }
        if let Some(pending) = runtime.pending_ingress {
            wake = wake
                .min(pending.deadline)
                .min(add(now, self.config.work.receive_interval)?);
        }
        for epoch in self.common_epochs().into_iter().flatten() {
            if let Some(at) = self
                .transaction
                .engine(epoch)?
                .ingress_wake_at(engine::Tick(now), self.config.work.receive_interval)
                .map_err(protocol)?
            {
                wake = wake.min(at.0);
            }
        }
        if let Some(pending) = runtime.pending_feedback {
            wake = wake.min(pending.deadline);
        }
        if let Some(parked) = &runtime.parked {
            wake = wake.min(parked.pending.deadline);
        }
        if !held_user && let Some(pending) = runtime.sealed.as_ref() {
            let retry = if runtime.path.unavailable {
                runtime.path.retry_at_micros.unwrap_or(now)
            } else {
                now
            };
            wake = wake.min(retry).min(pending.deadline);
        }
        if let Some(pending) = runtime.unsealed.as_ref() {
            wake = wake
                .min(pending.deadline)
                .min(add(now, self.config.work.receive_interval)?);
        }
        if let Some(pending) = runtime.raw_control.as_ref() {
            wake = wake.min(clock(self.origin, pending.deadline)?).min(
                self.bucket
                    .ready_at(pending.wire_bytes)?
                    .max(add(now, self.config.work.receive_interval)?),
            );
        }
        let held_control = held_control || runtime.raw_control.is_some();
        // A retained retry owns the only User wire slot until its next attempt.
        let held_user = held_user
            || runtime.unsealed.is_some()
            || (runtime.path.unavailable && runtime.sealed.is_some());
        if self.control_work || self.control.ready_nontransaction()? {
            wake = wake.min(now);
        }
        for at in [
            self.challenge.as_ref().map(|c| c.deadline),
            self.native.common_deadline(),
            (self.native_retry_at > now).then_some(self.native_retry_at),
            self.native
                .oldest_since()
                .map(|at| add(at, self.config.native.stall_timeout))
                .transpose()?,
            self.next_report,
            self.transaction
                .next_deadline()
                .map(|d| u64::try_from(d.as_micros()).map_err(invalid))
                .transpose()?,
            Some(u64::try_from(self.control.expiry().as_micros()).map_err(invalid)?),
            self.control
                .pending_deadline()
                .map(|d| u64::try_from(d.as_micros()).map_err(invalid))
                .transpose()?,
        ]
        .into_iter()
        .flatten()
        {
            wake = wake.min(at);
        }
        if self.challenge.is_none() && !self.proxy_liveness_quiesced()? {
            wake = wake.min(self.next_ping);
        }
        if self.ingress.left == 0 {
            wake = wake.min(self.ingress.refill);
        }
        if !held_control {
            wake = wake.min(
                u64::try_from(self.control.deadline().as_micros())
                    .map_err(invalid)?
                    .max(self.bucket.ready_at(self.reserve)?),
            );
        }
        for epoch in self.common_epochs().into_iter().flatten() {
            let engine = self.transaction.engine(epoch)?;
            if engine.work_pending().map_err(protocol)? {
                work_ready = true;
                wake = wake.min(now);
            }
            if held_user {
                // Soft output opportunities cannot progress while the sole
                // carrier slot is held. Original retention caps still apply.
                if let Some(at) = engine.expiry_deadline().map_err(protocol)? {
                    wake = wake.min(at.0);
                }
                continue;
            }
            let local = engine
                .configuration()
                .descriptor()
                .local(common_contract::mg_role(self.info.role));
            let overhead = runtime.contract.geometry().forward_overhead_bytes;
            if engine.pending_fragment_group().is_some() {
                // Its complete shared allowance was paid at reservation. Only
                // another physical fragment and its original cap remain.
                wake = wake.min(now);
                if let Some(at) = engine.expiry_deadline().map_err(protocol)? {
                    wake = wake.min(at.0);
                }
                continue;
            }
            let ready_for = |wire| {
                let mtu = engine.configuration().descriptor().path_mtu();
                let charged = self.udp_overhead.group_charge(wire, mtu)?;
                self.bucket
                    .ready_at(charged.checked_add(self.reserve).ok_or_else(exhausted)?)
            };
            // Drain excludes user-data custody, not later duplicate-triggered
            // feedback. Every retained reader keeps its actual small ACK wake.
            if let Some((at, bytes)) = engine.feedback_opportunity().map_err(protocol)? {
                let feedback_overhead = runtime.contract.feedback_overhead_bytes()?;
                let cost = self
                    .common_fragment_wire_cost(epoch, bytes, feedback_overhead)?
                    .map_or_else(
                        || bytes.checked_add(feedback_overhead).ok_or_else(exhausted),
                        Ok,
                    )?;
                wake = wake.min(at.0.max(ready_for(cost)?));
            }
            // Physical promotion follows the complete old-generation barrier.
            // Staged and post-promotion old readers owe no new DATA output;
            // their original maximum must not enlarge the new active burst.
            if epoch.0 != self.source_scope.epoch.0 || engine.drained().map_err(protocol)? {
                continue;
            }
            if self
                .transaction
                .peer()
                .reader(epoch)
                .is_some_and(|reader| reader.disposition != transaction::ReadDisposition::Staged)
                && let Some(cost) = engine.ready_rolling_data_wire_bytes().map_err(protocol)?
            {
                // A retained short source or its next physical copy needs only
                // the credit the normal poll would debit, including fragments.
                let at = ready_for(cost)?;
                work_ready |= at <= now;
                ready_output_at = Some(at);
                wake = wake.min(at);
            }
            let logical = common_contract::maximum_body(local.send(), local.receive())?;
            let cost = self
                .common_fragment_wire_cost(epoch, logical, overhead)?
                .map_or_else(|| logical.checked_add(overhead).ok_or_else(exhausted), Ok)?;
            let ready = ready_for(cost)?;
            let reserve = reorder
                && self.transaction.peer().operation().is_none()
                && self.transaction.peer().active_epoch() == epoch;
            if engine.queued_admission_ready() && (!reserve || engine.swift_bundle_prefill(1) != 0)
            {
                wake = wake.min(ready);
            }
            if let Some(at) = engine.wake_at().map_err(protocol)? {
                wake = wake.min(at.0.max(ready));
            }
        }
        let mut instant = self
            .origin
            .checked_add(duration(wake))
            .ok_or_else(exhausted)?;
        if !held_control {
            for (at, bytes) in [
                (
                    self.bootstrap.deadline(),
                    self.bootstrap.max_packet_bytes() + self.ip,
                ),
                (
                    self.joining.deadline(),
                    self.joining.max_packet_bytes() + self.ip,
                ),
            ] {
                if let Some(at) = at {
                    instant = instant.min(
                        at.max(
                            self.origin
                                .checked_add(duration(
                                    self.bucket.ready_at(self.udp_overhead.charge(bytes, 1)?)?,
                                ))
                                .ok_or_else(exhausted)?,
                        ),
                    );
                }
            }
        }
        let idle_floor = now.checked_add(100).ok_or_else(exhausted)?;
        let floor = self
            .origin
            .checked_add(duration(
                ready_output_at.map_or(idle_floor, |at| at.min(idle_floor)),
            ))
            .ok_or_else(exhausted)?;
        // Keep the idle anti-spin floor, but do not send runnable bounded
        // protocol computation through the timer wheel on every work turn.
        Ok(SelectedWake {
            at: if work_ready {
                instant
            } else {
                instant.max(floor)
            },
            work_ready,
        })
    }
}
