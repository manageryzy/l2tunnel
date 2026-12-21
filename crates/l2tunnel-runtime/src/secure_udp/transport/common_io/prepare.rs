//! Schedule, reserve and seal a single record under the active epoch.

use super::*;

impl Driver {
    pub(super) fn prepare_common_wire(&mut self, now: u64) -> io::Result<bool> {
        self.prepare_common_wire_for::<raw_carrier::NoRaw>(now, None, false)
    }
    pub(super) fn prepare_common_wire_for<R: raw_carrier::RawBacking>(
        &mut self,
        now: u64,
        raw: Option<&mut R>,
        reorder: bool,
    ) -> io::Result<bool> {
        self.service_due_acks(now)?;
        if self
            .common
            .as_deref()
            .is_some_and(|runtime| runtime.sealed.is_some())
        {
            return Ok(true);
        }
        if self
            .common
            .as_deref()
            .is_some_and(|runtime| runtime.unsealed.is_some())
        {
            return self.finish_common_wire(now, raw);
        }
        let epochs = self.common_epochs();
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common scheduler contract"))?;
        let first = usize::from(runtime.cursor);
        runtime.cursor = !runtime.cursor;
        for offset in 0..2 {
            let Some(epoch) = epochs[(first + offset) % 2] else {
                continue;
            };
            let (scope, allow_data) = {
                let state = &self.transaction;
                let reader = state
                    .peer()
                    .reader(epoch)
                    .ok_or_else(|| protocol("common scheduler reader"))?;
                (
                    common_actions::record_scope(reader.scope),
                    epoch.0 == self.source_scope.epoch.0
                        && reader.disposition != transaction::ReadDisposition::Staged,
                )
            };
            let number = if self.common_authenticated_data() {
                self.records.next_feedback_number()
            } else {
                self.records.next_number(Class::User)
            };
            // Session receiver credit gates data only; feedback stays eligible.
            let has_demand = if allow_data {
                let state = &self.transaction;
                !state.engine(epoch)?.drained().map_err(protocol)?
            } else {
                false
            };
            let allow_data = allow_data && self.credit_gate(number.0, now, has_demand)?;
            let available = self.bucket.allowance().saturating_sub(self.reserve);
            let state = &mut self.transaction;
            // Existing queued originals are serviced after new native ingress has
            // stopped, before Stage can capture its immutable admitted fence.
            let mut batch = self.config.work.native_read_batch;
            if state.peer().operation().is_none() && state.peer().active_epoch() == epoch {
                if reorder {
                    batch = state.engine(epoch)?.swift_bundle_prefill(batch);
                } else if raw.is_some() {
                    batch = state.engine(epoch)?.raw_prefill(batch);
                }
            }
            for _ in 0..batch {
                let Some(admitted) = state
                    .entry(epoch)?
                    .admit_borrowed_diagnosed(engine::Tick(now), |refusal| {
                        if let Some(runtime) = self.common.as_deref_mut() {
                            runtime.mux_counters.record_tx_refused(refusal.channel);
                            buffer_metrics::admission_refused(runtime, now, scope, refusal);
                        }
                    })
                    .map_err(protocol)?
                else {
                    break;
                };
                if let Some(runtime) = self.common.as_deref_mut() {
                    runtime.mux_counters.record_tx(
                        admitted.metadata.binding.channel,
                        admitted.metadata.binding.id.0,
                        admitted.permit.encoding.original_native_bytes as u64,
                        now,
                    );
                    if let Some(trace) = &mut runtime.reverse_trace {
                        trace.packed(
                            now,
                            epoch.0,
                            admitted.permit.identity,
                            admitted.metadata.timing,
                        );
                    }
                    buffer_metrics::admission_succeeded(runtime, now, scope, admitted.metadata);
                    let proxy = runtime.contract.proxy_binding().is_some();
                    if let Some(metrics) = runtime.wire_metrics.as_mut() {
                        metrics.admitted_native(admitted.permit.encoding, proxy);
                    }
                }
                #[cfg(unix)]
                if let Some(bridge) = self
                    .common
                    .as_deref()
                    .and_then(|runtime| runtime.proxy_bridge.as_ref())
                {
                    let engine::ProfileIdentity::Aligned(identity) = admitted.permit.identity
                    else {
                        return Err(protocol(
                            "Common proxy admission has another record identity",
                        ));
                    };
                    bridge.admitted(identity)?;
                }
            }
            self.buffers
                .frame
                .resize(self.config.security.max_body_bytes, 0);
            let selected_fragment = state.engine(epoch)?.fragment_policy().is_some();
            let (emission, carrier, fragment, fragment_deadline) = if selected_fragment {
                let Some((emission, fragment, deadline)) =
                    self.prepare_common_fragment(epoch, now, number.0, allow_data, available)?
                else {
                    continue;
                };
                (emission, None, Some(fragment), Some(deadline))
            } else {
                let mut budget = OutboundBudget {
                    packets: 1,
                    wire_bytes: self.udp_overhead.allowance(available),
                };
                let runtime = self
                    .common
                    .as_deref_mut()
                    .ok_or_else(|| protocol("common witness owner"))?;
                let state = &mut self.transaction;
                let mut entry = state.entry(epoch)?;
                let Some(emission) = entry
                    .poll_with_feedback_overhead(
                        engine::Tick(now),
                        number.0,
                        allow_data,
                        &mut self.buffers.frame,
                        &mut budget,
                        &mut runtime.witnesses,
                        runtime.contract.feedback_overhead_bytes()?,
                    )
                    .map_err(protocol)?
                else {
                    continue;
                };
                let carrier = entry.pending_carrier_output();
                if carrier
                    .as_ref()
                    .is_some_and(|token| token.emission() != emission)
                {
                    return Err(protocol(
                        "common carrier witness differs from actual emission",
                    ));
                }
                (emission, carrier, None, None)
            };
            let compact_feedback = emission.kind == engine::EmissionKind::Feedback;
            let mut deadline = self
                .transaction
                .operation_deadline()
                .map(|d| u64::try_from(d.as_micros()).map_err(invalid))
                .transpose()?
                .unwrap_or(self.lease)
                .min(self.lease);
            // Receive-cache eviction and recovery wakes do not expire unrelated
            // outgoing custody. Preserve only genuine terminal owner caps here.
            if carrier.is_some()
                && let Some(original) = self
                    .transaction
                    .engine(epoch)?
                    .custody_deadline()
                    .map_err(protocol)?
            {
                deadline = deadline.min(original.0);
            }
            if let Some(cap) = fragment_deadline {
                deadline = deadline.min(cap);
            }
            let cost = emission.wire_bytes;
            let charged = self.udp_overhead.charge(cost, 1)?;
            if fragment.is_none() {
                self.bucket.charge(charged)?;
            }
            self.performance.sent(
                if emission.kind == engine::EmissionKind::Feedback {
                    performance::WireKind::Feedback
                } else {
                    performance::WireKind::Data
                },
                charged,
            );
            self.counters.wire_packets = self.counters.wire_packets.saturating_add(1);
            self.counters.wire_bytes = self.counters.wire_bytes.saturating_add(charged as u64);
            let runtime = self
                .common
                .as_deref_mut()
                .ok_or_else(|| protocol("common sealed owner"))?;
            #[cfg(unix)]
            let proxy_record = runtime.proxy_bridge.as_ref().and_then(|bridge| {
                let identity = bridge.pending_identity()?;
                runtime
                    .witnesses
                    .iter()
                    .take(emission.witnesses)
                    .find(|unit| unit.identity == identity)
                    .copied()
            });
            #[cfg(not(unix))]
            let proxy_record = None;
            #[cfg(unix)]
            if proxy_record.is_some() {
                let (_, cap) = runtime
                    .proxy_bridge
                    .as_ref()
                    .ok_or_else(|| protocol("Common proxy record lost original cap"))?
                    .timing()?;
                deadline = deadline.min(clock(self.origin, cap)?);
            }
            #[cfg(unix)]
            if let Some(unit) = proxy_record
                && let Some(bridge) = &runtime.proxy_bridge
                && bridge.final_identity()? == Some(unit.identity)
            {
                if unit.index != 0 || unit.count != 1 {
                    return Err(protocol("Common final EOF is not one actual unit"));
                }
                let state = &self.transaction;
                let source = state
                    .engine(epoch)?
                    .proxy_output_source(&self.buffers.frame[..emission.bytes])
                    .map_err(protocol)?
                    .ok_or_else(|| protocol("Common final record has no actual ARQ source"))?;
                bridge.bind_final_source(unit.identity, source)?;
            }
            if !compact_feedback
                && fragment.is_none()
                && let Some(trace) = &mut runtime.reverse_trace
                && let Some(units) = runtime.witnesses.get(..emission.witnesses)
            {
                trace.selected(
                    now,
                    epoch.0,
                    number.0,
                    units,
                    carrier
                        .as_ref()
                        .and_then(|token| token.rolling_data_label()),
                    || {
                        let state = &self.transaction;
                        Some((
                            state.engine(epoch).ok()?,
                            &self.buffers.frame[..emission.bytes],
                        ))
                    },
                );
            }
            if let Some(trace) = runtime.compact_arq_trace.as_mut() {
                let state = &self.transaction;
                let packet = if fragment.is_none() {
                    state.engine(epoch).ok().and_then(|engine| {
                        trace.inspect(
                            engine,
                            common_contract::mg_role(self.info.role),
                            true,
                            &self.buffers.frame[..emission.bytes],
                        )
                    })
                } else {
                    None
                };
                trace.selected(
                    epoch.0,
                    if compact_feedback {
                        self.records.next_feedback_number().0
                    } else {
                        number.0
                    },
                    now,
                    packet,
                );
            }
            runtime.wire_sample =
                runtime
                    .wire_metrics
                    .as_ref()
                    .map(|_| common::wire_metrics::Sample {
                        algorithm_bytes: emission.bytes,
                        kind: emission.kind,
                        fragmented: fragment.is_some(),
                        extent: {
                            let state = &self.transaction;
                            state.engine(epoch).ok().and_then(|engine| {
                                engine
                                    .inspect_output_extent(
                                        &self.buffers.frame[..emission.bytes],
                                        emission.kind,
                                        fragment.is_some(),
                                    )
                                    .ok()
                            })
                        },
                    });
            runtime.unsealed = Some(common::PendingPlain {
                proxy_record,
                scope,
                number: if compact_feedback {
                    self.records.next_feedback_number()
                } else {
                    number
                },
                bytes: emission.bytes,
                feedback: compact_feedback,
                cost,
                deadline,
                carrier,
                fragment,
            });
            return self.finish_common_wire(now, raw);
        }
        self.performance.counters.user_not_ready_polls = self
            .performance
            .counters
            .user_not_ready_polls
            .saturating_add(1);
        Ok(false)
    }
    fn finish_common_wire<R: raw_carrier::RawBacking>(
        &mut self,
        now: u64,
        mut raw: Option<&mut R>,
    ) -> io::Result<bool> {
        let authenticated_data = self.common_authenticated_data();
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common pending owner"))?;
        let pending = runtime
            .unsealed
            .as_ref()
            .ok_or_else(|| protocol("common pending body"))?;
        if now >= pending.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original Common body cap",
            ));
        }
        let kind = if pending.feedback {
            record::compact::Kind::Feedback
        } else if authenticated_data {
            record::compact::Kind::AuthenticatedData
        } else {
            record::compact::Kind::Data
        };
        let capacity = self
            .records
            .capacity_for(kind, pending.bytes)
            .map_err(record_error)?;
        if capacity.packet_bytes.checked_add(self.ip) != Some(pending.cost) {
            return Err(protocol("common exact final geometry differs"));
        }
        let metadata = if let Some(raw) = raw.as_deref_mut() {
            let kind = if pending.feedback {
                l2tunnel_raw_io::handoff::pairing::packet::compact::FinalKind::Feedback
            } else {
                l2tunnel_raw_io::handoff::pairing::packet::compact::FinalKind::Data
            };
            let Some(metadata) = raw.prepare_final(kind, capacity.packet_bytes)? else {
                return Ok(false);
            };
            Some(metadata)
        } else {
            None
        };
        let body = self
            .buffers
            .frame
            .get(..pending.bytes)
            .ok_or_else(|| protocol("common pending body capacity"))?;
        let result = if let Some(metadata) = metadata {
            self.records.seal_compact_with_carrier(
                kind,
                pending.scope,
                meta(self.outer, cover::Phase::Established),
                body,
                &metadata.aad(),
                &mut self.buffers.seal,
                &mut runtime.wire,
            )
        } else if pending.feedback {
            self.records.seal_feedback_in(
                pending.scope,
                meta(self.outer, cover::Phase::Established),
                body,
                &mut self.buffers.seal,
                &mut runtime.wire,
            )
        } else if authenticated_data {
            self.records.seal_authenticated_data_in(
                pending.scope,
                meta(self.outer, cover::Phase::Established),
                body,
                &mut self.buffers.seal,
                &mut runtime.wire,
            )
        } else {
            self.records.seal_user_in(
                pending.scope,
                meta(self.outer, cover::Phase::Established),
                body,
                &mut self.buffers.seal,
                &mut runtime.wire,
            )
        };
        let sealed = match result {
            Ok(sealed) => sealed,
            Err(error) => {
                if let Some(raw) = raw {
                    raw.cancel_final()?;
                }
                return Err(record_error(error));
            }
        };
        if sealed.number != pending.number || sealed.bytes != capacity.packet_bytes {
            return Err(protocol("common exact security number/wire charge differs"));
        }
        let credited = (!pending.feedback).then_some((sealed.number.0, sealed.bytes));
        if pending.feedback {
            runtime.compact_feedback_number = Some(sealed.number);
        } else {
            self.counters.user_number = Some(sealed.number);
            self.counters.user_generation = Some(sealed.generation);
        }
        self.outer = self.outer.checked_add(1).ok_or_else(exhausted)?;
        let pending = runtime
            .unsealed
            .take()
            .ok_or_else(|| protocol("common pending body lost"))?;
        runtime.sealed = Some(common::PendingWire {
            scope: pending.scope,
            sealed,
            stable_scope: self.transaction.peer().operation().is_none()
                && self.transaction.peer().active_epoch().0 == pending.scope.epoch.0,
            feedback: pending.feedback,
            cost: pending.cost,
            deadline: pending.deadline,
            carrier: pending.carrier,
            fragment: pending.fragment,
            proxy_record: pending.proxy_record,
        });
        if let Some((number, bytes)) = credited {
            self.credit_sent(number, bytes, now)?;
        }
        Ok(true)
    }
}
