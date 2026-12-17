//! Bounded per-turn maintenance and rolling recovery work.

use super::*;

impl Driver {
    pub(in super::super) fn clear_rolling_sender_grant(&mut self) {
        if let Some(runtime) = self.common.as_deref_mut() {
            runtime.rolling_sender_grant = None;
        }
    }

    pub(in super::super) fn remaining_rolling_work(
        grant: l2tunnel_fec::rolling::WorkBudget,
        used: l2tunnel_fec::rolling::WorkUsed,
    ) -> io::Result<l2tunnel_fec::rolling::WorkBudget> {
        let invalid = || protocol("rolling computation exceeded its directional grant");
        Ok(l2tunnel_fec::rolling::WorkBudget {
            field: grant.field.checked_sub(used.field).ok_or_else(invalid)?,
            copies: grant.copies.checked_sub(used.copies).ok_or_else(invalid)?,
            metadata: grant
                .metadata
                .checked_sub(used.metadata)
                .ok_or_else(invalid)?,
        })
    }

    /// Service every current owner's bounded maintenance once per sole-loop turn,
    /// with explicit Rolling work when selected; never from per-packet callbacks.
    #[cfg(all(test, unix))]
    pub(in super::super) fn service_common_rolling(&mut self, now: u64) -> io::Result<()> {
        self.service_common_rolling_sampled(now, || Ok(now))
            .map(|_| ())
    }

    pub(in super::super) fn service_common_rolling_sampled(
        &mut self,
        mut now: u64,
        mut sample: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<u64> {
        let work = self.config.rolling_work;
        if self.common.is_none() || !self.check_expiry(now)? {
            return Ok(now);
        }
        self.clear_rolling_sender_grant();
        self.retry_common_fragment_inputs(now)?;
        let epochs = self.common_epochs();
        for epoch in epochs.into_iter().flatten() {
            self.observe_near8_capacity(epoch, now, None, epochs)?;
            let step = if let Some(work) = work {
                self.rolling_step_with_ack_checkpoints(epoch, &mut now, work, &mut sample)?
                    .map(|(generation, step)| (generation, step, work))
            } else {
                self.transaction
                    .entry(epoch)?
                    .tick(engine::Tick(now))
                    .map_err(protocol)?;
                None
            };
            if let Some((generation, step, granted)) = step {
                let visits = if step.source_handed || step.native_progress {
                    Some(self.transaction.engine(epoch)?.native_scan_visits())
                } else {
                    None
                };
                let runtime = self
                    .common
                    .as_deref_mut()
                    .ok_or_else(|| protocol("rolling service owner"))?;
                if epoch.0 == self.source_scope.epoch.0 && step.send.metadata < granted.metadata {
                    runtime.rolling_sender_grant = Some((
                        generation,
                        Self::remaining_rolling_work(granted, step.send)?,
                    ));
                }
                runtime.rolling_scheduler_steps = runtime.rolling_scheduler_steps.saturating_add(2);
                for (total, (sent, received)) in runtime.rolling_work_used.iter_mut().zip([
                    (step.send.field, step.receive.work.field),
                    (step.send.copies, step.receive.work.copies),
                    (step.send.metadata, step.receive.work.metadata),
                ]) {
                    *total = total
                        .saturating_add(sent as u64)
                        .saturating_add(received as u64);
                }
                if let Some(visits) = visits {
                    runtime.native_work[(epoch.0 % 2) as usize] = visits;
                }
            }
            if self.terminal.is_some() {
                return Ok(now);
            }
        }
        self.retry_common_fragment_inputs(now)?;
        self.retry_common_feedback(now)?;
        Ok(now)
    }
    fn rolling_step_with_ack_checkpoints(
        &mut self,
        epoch: core::Epoch,
        now: &mut u64,
        work: l2tunnel_fec::rolling::WorkBudget,
        sample: &mut impl FnMut() -> io::Result<u64>,
    ) -> io::Result<Option<(record_bank::GenerationId, l2tunnel::rolling_records::Step)>> {
        // Release the owner between slices only when an existing ACK
        // can become due during an already active receive equation.
        const SLICES: usize = 8;
        let previous_feedback = if self.next_held_ack_service().is_some() {
            self.transaction
                .engine(epoch)?
                .targeted_decode_feedback_ready()
        } else {
            None
        };
        let quantum = if previous_feedback.is_some() {
            l2tunnel_fec::rolling::WorkBudget {
                field: work.field.div_ceil(SLICES),
                copies: work.copies.div_ceil(SLICES),
                metadata: work.metadata.div_ceil(SLICES),
            }
        } else {
            work
        };
        let mut entry = self.transaction.entry(epoch)?;
        let generation = entry.generation();
        let mut first = entry
            .step_with_receive_budget(engine::Tick(*now), work, quantum)
            .map_err(protocol)?;
        if let (Some(feedback_was_ready), Some(step)) = (previous_feedback, &mut first) {
            for round in 1..SLICES {
                if step.source_handed
                    || step.native_progress
                    || (step.receive.feedback_ready && !feedback_was_ready)
                    || !matches!(
                        step.receive.decode,
                        l2tunnel_fec::rolling::DecodeStep::Pending(_)
                    )
                {
                    break;
                }
                let mut remaining = Self::remaining_rolling_work(work, step.receive.work)?;
                if remaining.metadata == 0 {
                    break;
                }
                *now = sample()?;
                self.service_due_acks(*now)?;
                if self.terminal.is_some() {
                    break;
                }
                remaining.metadata -= 1;
                let last = round + 1 == SLICES || self.next_held_ack_service().is_none();
                if !last {
                    remaining.field = remaining.field.min(quantum.field);
                    remaining.copies = remaining.copies.min(quantum.copies);
                    remaining.metadata = remaining.metadata.min(quantum.metadata);
                }
                let Some(next) = self
                    .transaction
                    .entry(epoch)?
                    .continue_rolling_decode(engine::Tick(*now), remaining)
                    .map_err(protocol)?
                else {
                    break;
                };
                let used = step.receive.work;
                step.receive = next.receive;
                step.receive.work.field += used.field;
                step.receive.work.copies += used.copies;
                step.receive.work.metadata += used.metadata + 1;
                step.source_handed = next.source_handed;
                step.native_progress = next.native_progress;
                if last {
                    break;
                }
            }
        }
        Ok(first.map(|step| (generation, step)))
    }
}
