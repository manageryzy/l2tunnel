//! Admit authenticated user records while preserving their original arrival times.

use super::*;

impl Driver {
    pub(in super::super) fn receive_common_user_at(
        &mut self,
        opened: record::Opened,
        received: u64,
        now: u64,
    ) -> io::Result<()> {
        let original = self
            .origin
            .checked_add(duration(received))
            .ok_or_else(exhausted)?;
        self.receive_common_user_observed(opened, received, now, original)
    }
    pub(in super::super) fn receive_common_user_observed(
        &mut self,
        opened: record::Opened,
        received: u64,
        now: u64,
        original: Instant,
    ) -> io::Result<()> {
        if !opened.feedback
            && let Some(trace) = self
                .common
                .as_deref_mut()
                .and_then(|r| r.reverse_trace.as_mut())
        {
            trace.opened(
                now,
                opened.scope.epoch.0,
                opened.number.0,
                opened.authenticated,
            );
        }
        // This method is reached only after the sole Records opener and route
        // check; short unkeyed data is deliberately outside authenticated traces.
        let trace_packet = if opened.authenticated {
            let state = &self.transaction;
            self.common
                .as_deref_mut()
                .and_then(|r| r.compact_arq_trace.as_mut())
                .and_then(|trace| {
                    let engine = state.engine(core::Epoch(opened.scope.epoch.0)).ok()?;
                    if engine.fragment_policy().is_some() {
                        return None;
                    }
                    let packet = trace.inspect(
                        engine,
                        common_contract::mg_role(self.info.role),
                        false,
                        &self.buffers.plain[..opened.bytes],
                    )?;
                    trace.input(
                        "input",
                        opened.scope.epoch.0,
                        opened.number.0,
                        now,
                        Some(received),
                        packet,
                        common::compact_arq_trace::Outcome::AuthenticatedInput,
                    );
                    Some(packet)
                })
        } else {
            None
        };
        self.retry_common_feedback(now)?;
        self.retry_common_connection_input(now)?;
        if self.receive_common_fragment_at(opened, received, now, original)? {
            return Ok(());
        }
        if self.common.as_deref().is_some_and(|runtime| {
            runtime
                .pending_feedback
                .is_some_and(|p| p.physical_dependency.is_none())
        }) && !self.connection_scope(opened.scope)?
        {
            // Only one exact input is retained. Continue Control/Liveness reads;
            // additional lossy User packets cannot overwrite the retained ACK.
            if let Some(packet) = trace_packet
                && let Some(trace) = self
                    .common
                    .as_deref_mut()
                    .and_then(|r| r.compact_arq_trace.as_mut())
            {
                trace.input(
                    "blocked",
                    opened.scope.epoch.0,
                    opened.number.0,
                    now,
                    Some(received),
                    packet,
                    common::compact_arq_trace::Outcome::RetainedInputBlocked,
                );
            }
            self.counters.native_backpressure_drops =
                self.counters.native_backpressure_drops.saturating_add(1);
            self.trace_user_admission(opened, now, reverse_trace::Admission::Refused);
            return Ok(());
        }
        let epoch = core::Epoch(opened.scope.epoch.0);
        let state = &self.transaction;
        let Some(reader) = state.peer().reader(epoch) else {
            self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
            self.trace_user_admission(opened, now, reverse_trace::Admission::Refused);
            return Ok(());
        };
        if common_actions::record_scope(reader.scope) != opened.scope
            || !self.scope_registered(opened.scope)
        {
            return Err(protocol("common authenticated reader scope differs"));
        }
        let local = reader
            .config
            .descriptor()
            .local(common_contract::mg_role(self.info.role));
        let body = &self.buffers.plain[..opened.bytes];
        let kind = state
            .engine(epoch)?
            .inspect_peer_class(body, opened.feedback)
            .map_err(protocol)?;
        let staged_reader = reader.disposition == transaction::ReadDisposition::Staged;
        let deferred_decode = matches!(
            local.receive().profile(),
            configuration::DirectionProfile::Rolling { .. }
                | configuration::DirectionProfile::Research { .. }
        );
        let queued_rolling_input = self.config.rolling_ingress.is_some()
            && deferred_decode
            && kind != engine::EmissionKind::Feedback;
        let rolling_data = !opened.feedback
            && matches!(
                local.receive().profile(),
                configuration::DirectionProfile::Rolling { .. }
            );
        let width = usize::from(local.receive().channels());
        if kind == engine::EmissionKind::Feedback
            && self.retain_research_feedback(opened, received, now, original)?
        {
            return Ok(());
        }
        if kind == engine::EmissionKind::Feedback
            && self
                .common
                .as_deref()
                .is_some_and(|runtime| runtime.pending_feedback.is_some())
        {
            if let Some(packet) = trace_packet
                && let Some(trace) = self
                    .common
                    .as_deref_mut()
                    .and_then(|r| r.compact_arq_trace.as_mut())
            {
                trace.input(
                    "blocked",
                    opened.scope.epoch.0,
                    opened.number.0,
                    now,
                    Some(received),
                    packet,
                    common::compact_arq_trace::Outcome::RetainedInputBlocked,
                );
            }
            self.counters.native_backpressure_drops =
                self.counters.native_backpressure_drops.saturating_add(1);
            return Ok(());
        }
        if staged_reader && kind != engine::EmissionKind::Feedback {
            return Err(protocol(
                "staged common generation cannot admit native-producing data",
            ));
        }
        // Rolling inputs only stage decoder work. Its later receive step arms
        // native scans after admitting records or advancing their ordered head.
        if !deferred_decode {
            self.common
                .as_deref_mut()
                .ok_or_else(|| protocol("common scan contract"))?
                .native_work[(epoch.0 % 2) as usize] = width;
        }
        let raw_connection = kind == engine::EmissionKind::UnreliableNative;
        let mut original_deadline = if raw_connection {
            self.raw_connection_deadline(opened.scope, received)?
        } else {
            self.lease
        };
        if raw_connection && now >= original_deadline {
            return self.retain_common_connection_input(opened, received, now, original_deadline);
        }
        if queued_rolling_input
            && let Some(cap) = self
                .transaction
                .operation_deadline()
                .into_iter()
                .chain(
                    self.common
                        .as_deref()
                        .and_then(|runtime| runtime.outcome)
                        .map(common_actions::outcome_deadline),
                )
                .min()
        {
            original_deadline =
                original_deadline.min(u64::try_from(cap.as_micros()).map_err(invalid)?);
        }
        let state = &mut self.transaction;
        let mut entry = state.entry(epoch)?;
        let accepted = if queued_rolling_input || raw_connection {
            entry.accept_authenticated_until(
                engine::Tick(received),
                engine::Tick(now),
                engine::Tick(original_deadline),
                opened.number.0,
                kind,
                &mut self.buffers.plain[..opened.bytes],
            )
        } else {
            // Feedback and every unchanged family retain the existing service
            // boundary; source-queue custody cannot monopolize reverse feedback.
            entry.accept_authenticated_at(
                engine::Tick(received),
                engine::Tick(now),
                opened.number.0,
                kind,
                &mut self.buffers.plain[..opened.bytes],
            )
        };
        if rolling_data
            && self
                .common
                .as_ref()
                .is_some_and(|r| r.reverse_trace.is_some())
        {
            let outcome = match &accepted {
                Ok(()) => reverse_trace::Admission::Accepted,
                Err(record_bank::Error::Engine(engine::Error::Rolling(
                    l2tunnel::rolling_records::Error::Busy,
                ))) if queued_rolling_input => reverse_trace::Admission::FifoFull,
                Err(_) => reverse_trace::Admission::Refused,
            };
            self.trace_user_admission(opened, now, outcome);
        }
        if let Some(packet) = trace_packet
            && let Some(trace) = self
                .common
                .as_deref_mut()
                .and_then(|r| r.compact_arq_trace.as_mut())
        {
            let outcome = match &accepted {
                Ok(()) => common::compact_arq_trace::Outcome::Applied,
                Err(error) => common::compact_arq_trace::Outcome::Rejected(*error),
            };
            trace.input(
                "apply",
                opened.scope.epoch.0,
                opened.number.0,
                now,
                Some(received),
                packet,
                outcome,
            );
        }
        match accepted {
            Ok(()) => Ok(()),
            Err(error) if common_connections::feedback_awaiting_physical(&error) => {
                self.retain_common_feedback_at(opened, kind, received, now)
            }
            Err(record_bank::Error::Engine(engine::Error::Connections(
                l2tunnel::connection_records::Error::UnreliableBusy,
            ))) => self.retain_common_connection_input(opened, received, now, original_deadline),
            Err(record_bank::Error::Engine(engine::Error::Connections(error)))
                if error.is_backpressure() =>
            {
                if let Some(runtime) = self.common.as_deref_mut() {
                    buffer_metrics::authenticated_input_dropped(
                        runtime,
                        now,
                        kind,
                        engine::Error::Connections(error),
                    );
                }
                self.counters.native_backpressure_drops =
                    self.counters.native_backpressure_drops.saturating_add(1);
                Ok(())
            }
            Err(record_bank::Error::Engine(engine::Error::Aligned(error)))
                if error.is_backpressure() =>
            {
                if let Some(runtime) = self.common.as_deref_mut() {
                    buffer_metrics::authenticated_input_dropped(
                        runtime,
                        now,
                        kind,
                        engine::Error::Aligned(error),
                    );
                }
                self.counters.native_backpressure_drops =
                    self.counters.native_backpressure_drops.saturating_add(1);
                Ok(())
            }
            Err(record_bank::Error::Engine(engine::Error::Rolling(error)))
                if error.is_backpressure() =>
            {
                self.counters.native_backpressure_drops =
                    self.counters.native_backpressure_drops.saturating_add(1);
                Ok(())
            }
            Err(record_bank::Error::Engine(
                error @ engine::Error::Striped(
                    l2tunnel_fec::Error::Capacity | l2tunnel_fec::Error::WindowBlocked,
                ),
            )) => {
                // An authenticated future group outside the receive aperture
                // remains sender-owned and eligible for named or quiet recovery.
                if let Some(runtime) = self.common.as_deref_mut() {
                    buffer_metrics::authenticated_input_dropped(runtime, now, kind, error);
                }
                self.counters.native_backpressure_drops =
                    self.counters.native_backpressure_drops.saturating_add(1);
                Ok(())
            }
            Err(error) => Err(protocol(error)),
        }
    }
    // Report the disposition at the dispatch tick. Successful input ownership
    // also includes duplicate/stale consumption; it does not establish decode.
    fn trace_user_admission(
        &mut self,
        opened: record::Opened,
        now: u64,
        outcome: reverse_trace::Admission,
    ) {
        if !opened.feedback
            && let Some(trace) = self
                .common
                .as_deref_mut()
                .and_then(|r| r.reverse_trace.as_mut())
        {
            trace.admission(now, opened.scope.epoch.0, opened.number.0, outcome);
        }
    }
}
