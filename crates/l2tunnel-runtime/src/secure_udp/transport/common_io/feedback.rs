//! Retain early feedback until the corresponding physical sends complete.

use super::*;

impl Driver {
    pub(super) fn retain_common_feedback_at(
        &mut self,
        opened: record::Opened,
        kind: engine::EmissionKind,
        received: u64,
        observed: u64,
    ) -> io::Result<()> {
        if kind != engine::EmissionKind::Feedback {
            return Err(protocol("physical feedback pressure on non-feedback body"));
        }
        let runtime = self
            .common
            .as_deref()
            .ok_or_else(|| protocol("common feedback owner"))?;
        let (scope, carrier, deadline) = if let Some(output) = runtime.sealed.as_ref() {
            (output.scope, output.carrier.as_ref(), output.deadline)
        } else if let Some(output) = runtime.unsealed.as_ref() {
            (output.scope, output.carrier.as_ref(), output.deadline)
        } else {
            return Err(protocol("feedback lost physical dependency"));
        };
        if scope != opened.scope
            || carrier.is_none_or(|token| {
                token.emission().kind != engine::EmissionKind::Source(engine::SourceForm::DirectArq)
            })
            || runtime.pending_feedback.is_some()
        {
            return Err(protocol("feedback physical dependency differs"));
        }
        let mut deadline = deadline.min(self.lease);
        if let Some(cap) = self
            .transaction
            .operation_deadline()
            .into_iter()
            .chain(runtime.outcome.map(common_actions::outcome_deadline))
            .min()
        {
            deadline = deadline.min(u64::try_from(cap.as_micros()).map_err(invalid)?);
        }
        if received > observed || observed >= deadline {
            self.terminal = Some(StopReason::PolicyTimeout);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original retained feedback cap",
            ));
        }
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common feedback owner"))?;
        runtime
            .feedback_input
            .get_mut(..opened.bytes)
            .ok_or_else(|| protocol("retained feedback payload capacity"))?
            .copy_from_slice(
                self.buffers
                    .plain
                    .get(..opened.bytes)
                    .ok_or_else(|| protocol("authenticated feedback plaintext length"))?,
            );
        runtime.pending_feedback = Some(common::PendingFeedback {
            scope: opened.scope,
            number: opened.number.0,
            bytes: opened.bytes,
            received,
            deadline,
            encoding: common_fragments::FeedbackEncoding::Record,
            physical_dependency: None,
            physical_arrival: None,
        });
        runtime.observation_dirty = true;
        Ok(())
    }

    pub(in super::super) fn retry_common_feedback(&mut self, now: u64) -> io::Result<bool> {
        let Some(pending) = self
            .common
            .as_deref()
            .and_then(|runtime| runtime.pending_feedback)
        else {
            return Ok(true);
        };
        if let Some(dependency) = pending.physical_dependency
            && let Some(output) = self.common.as_deref().and_then(|r| r.sealed.as_ref())
        {
            if output.scope != pending.scope || output.sealed.number.0 != dependency {
                return Err(protocol("Research feedback physical dependency changed"));
            }
            return Ok(false);
        }
        if let Some(dependency) = pending.physical_dependency
            && let Some(output) = self.common.as_deref().and_then(|r| r.unsealed.as_ref())
        {
            if output.scope != pending.scope || output.number.0 != dependency {
                return Err(protocol(
                    "Research feedback pending-body dependency changed",
                ));
            }
            return Ok(false);
        }
        if !self.check_expiry(now)? {
            return Ok(false);
        }
        if !self.scope_registered(pending.scope) {
            return Err(protocol(
                "retained feedback scope retired before completion",
            ));
        }
        let epoch = core::Epoch(pending.scope.epoch.0);
        let state = &self.transaction;
        let reader = state
            .peer()
            .reader(epoch)
            .ok_or_else(|| protocol("retained feedback reader missing"))?;
        if common_actions::record_scope(reader.scope) != pending.scope {
            return Err(protocol("retained feedback reader changed"));
        }
        let order = pending
            .physical_arrival
            .map(|at| self.causal_time(at))
            .transpose()?;
        let state = &mut self.transaction;
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("retained feedback runtime missing"))?;
        let bytes = runtime
            .feedback_input
            .get_mut(..pending.bytes)
            .ok_or_else(|| protocol("retained feedback length changed"))?;
        let trace_packet = if pending.encoding == common_fragments::FeedbackEncoding::Record {
            runtime.compact_arq_trace.as_mut().and_then(|trace| {
                let engine = state.engine(epoch).ok()?;
                if engine.fragment_policy().is_some() {
                    return None;
                }
                trace.inspect(
                    engine,
                    common_contract::mg_role(self.info.role),
                    false,
                    bytes,
                )
            })
        } else {
            None
        };
        let result = match pending.encoding {
            common_fragments::FeedbackEncoding::Record => {
                state.entry(epoch)?.accept_authenticated_at(
                    engine::Tick(pending.received),
                    engine::Tick(now),
                    pending.number,
                    engine::EmissionKind::Feedback,
                    bytes,
                )
            }
            common_fragments::FeedbackEncoding::Fragment => {
                let mut entry = state.entry(epoch)?;
                match order {
                    Some(order) => entry.accept_fragment_authenticated_ordered_until(
                        engine::Tick(pending.received),
                        engine::Tick(now),
                        engine::Tick(pending.deadline),
                        pending.number,
                        order,
                        bytes,
                    ),
                    None => entry.accept_fragment_authenticated_until(
                        engine::Tick(pending.received),
                        engine::Tick(now),
                        engine::Tick(pending.deadline),
                        pending.number,
                        bytes,
                    ),
                }
                .map(|_| ())
            }
        };
        if let Some(packet) = trace_packet
            && let Some(trace) = runtime.compact_arq_trace.as_mut()
        {
            let outcome = match &result {
                Ok(()) => common::compact_arq_trace::Outcome::Applied,
                Err(error) => common::compact_arq_trace::Outcome::Rejected(*error),
            };
            trace.input(
                "retry",
                pending.scope.epoch.0,
                pending.number,
                now,
                Some(pending.received),
                packet,
                outcome,
            );
        }
        match result {
            Ok(()) => {
                runtime.pending_feedback = None;
                runtime.observation_dirty = true;
                Ok(true)
            }
            Err(record_bank::Error::Engine(engine::Error::FragmentBusy))
                if pending.encoding == common_fragments::FeedbackEncoding::Fragment =>
            {
                Ok(false)
            }
            Err(error) if common_connections::feedback_awaiting_physical(&error) => Ok(false),
            Err(error) => Err(protocol(error)),
        }
    }
}
