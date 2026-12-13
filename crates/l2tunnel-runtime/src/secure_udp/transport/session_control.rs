//! Original expiry guards, authenticated control delivery and liveness.

use super::*;

impl Driver {
    // This guard has no delivery, policy-completion or refill side effects.
    // Event branches must check fresh time before removing any original expiry.
    pub(super) fn check_expiry(&mut self, now: u64) -> io::Result<bool> {
        self.check_expiry_with_native(now, self.native.oldest_since())
    }
    fn check_expiry_with_native(
        &mut self,
        now: u64,
        native_since: Option<u64>,
    ) -> io::Result<bool> {
        self.check_expiry_with_completion(now, native_since, self.native.common_deadline())
    }
    pub(super) fn check_expiry_with_completion(
        &mut self,
        now: u64,
        native_since: Option<u64>,
        native_deadline: Option<u64>,
    ) -> io::Result<bool> {
        if self.terminal.is_some() {
            return Ok(false);
        }
        if now >= self.lease {
            self.terminal = Some(StopReason::LeaseExpired);
            return Ok(false);
        }
        if self
            .challenge
            .as_ref()
            .is_some_and(|challenge| now >= challenge.deadline)
        {
            self.terminal = Some(StopReason::PeerTimeout);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "authenticated liveness challenge expired",
            ));
        }
        if self
            .common
            .as_deref()
            .and_then(|runtime| runtime.pending_ingress)
            .is_some_and(|pending| now >= pending.deadline)
        {
            self.terminal = Some(StopReason::NativeStall);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original native ingress custody deadline",
            ));
        }
        if native_deadline.is_some_and(|deadline| now >= deadline)
            || native_since.is_some_and(|since| {
                add(since, self.config.native.stall_timeout).is_ok_and(|end| now >= end)
            })
        {
            self.terminal = Some(StopReason::NativeStall);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original native output stall deadline",
            ));
        }
        let transaction_cap = self
            .transaction
            .operation_deadline()
            .into_iter()
            .chain(
                self.common
                    .as_deref()
                    .and_then(|r| r.outcome)
                    .map(common_actions::outcome_deadline),
            )
            .chain(
                self.common
                    .as_deref()
                    .and_then(|r| r.sealed.as_ref())
                    .map(|pending| duration(pending.deadline)),
            )
            .chain(
                self.common
                    .as_deref()
                    .and_then(|r| r.unsealed.as_ref())
                    .map(|p| duration(p.deadline)),
            )
            .chain(
                self.common
                    .as_deref()
                    .and_then(|r| r.raw_control.as_ref())
                    .map(|p| p.deadline.saturating_duration_since(self.origin)),
            )
            .chain(
                self.common
                    .as_deref()
                    .and_then(|r| r.pending_feedback)
                    .map(|pending| duration(pending.deadline)),
            )
            .min();
        if transaction_cap.is_some_and(|deadline| duration(now) >= deadline) {
            if std::env::var_os("L2TUNNEL_TRACE_FAILURE").is_some() {
                let state = &self.transaction;
                let runtime = self.common.as_deref();
                eprintln!(
                    "Common custody expiry: now={now} selected={transaction_cap:?} operation={:?} outcome={:?} sealed={:?} unsealed={:?} raw_control={:?} deferred_feedback={:?}",
                    state.operation_deadline(),
                    runtime
                        .and_then(|r| r.outcome)
                        .map(common_actions::outcome_deadline),
                    runtime
                        .and_then(|r| r.sealed.as_ref())
                        .map(|p| duration(p.deadline)),
                    runtime
                        .and_then(|r| r.unsealed.as_ref())
                        .map(|p| duration(p.deadline)),
                    runtime
                        .and_then(|r| r.raw_control.as_ref())
                        .map(|p| p.deadline.saturating_duration_since(self.origin)),
                    runtime
                        .and_then(|r| r.pending_feedback)
                        .map(|p| duration(p.deadline)),
                );
            }
            self.terminal = Some(StopReason::PolicyTimeout);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original generic transaction custody deadline",
            ));
        }
        Ok(true)
    }
    fn envelope_limits(&self) -> control::Limits {
        control::Limits {
            max_frame_bytes: self.buffers.control_input.len(),
            max_management_bytes: mg::HEADER_LEN,
            max_feedback_bytes: 1,
        }
    }
    pub(super) fn scope_registered(&self, scope: Scope) -> bool {
        self.records.active_data() == scope
            || self
                .records
                .additional_data()
                .is_some_and(|reader| reader.scope == scope)
    }
    pub(super) fn submit(
        &mut self,
        now: u64,
        scope: Scope,
        body: control::Body<'_>,
        deadline: u64,
        auto_retire: bool,
    ) -> io::Result<Option<control_owner::Token>> {
        self.control.submit(
            envelope_scope(scope),
            body,
            duration(now),
            duration(deadline),
            auto_retire,
        )
    }
    pub(super) fn proxy_liveness_quiesced(&self) -> io::Result<bool> {
        #[cfg(unix)]
        if let Some(bridge) = self
            .common
            .as_deref()
            .and_then(|runtime| runtime.proxy_bridge.as_ref())
        {
            return bridge.liveness_quiesced();
        }
        Ok(false)
    }

    pub(super) fn submit_control(&mut self, now: u64) -> io::Result<()> {
        self.submit_common_native_receipts(now)?;
        if let Some(nonce) = self.pong
            && self
                .submit(
                    now,
                    self.records.control_scope(),
                    control::Body::Pong { nonce },
                    self.pong_deadline.unwrap_or(self.lease),
                    true,
                )?
                .is_some()
        {
            #[cfg(test)]
            self.trace_liveness("pong-submitted", nonce, now);
            self.pong = None;
            self.pong_deadline = None;
        }
        if self.challenge.is_none() && now >= self.next_ping && !self.proxy_liveness_quiesced()? {
            let nonce = self.next_nonce;
            self.next_nonce = self.next_nonce.checked_add(1).ok_or_else(exhausted)?;
            let deadline = add(now, self.config.lifetime.pong_timeout)?;
            self.challenge = Some(Challenge {
                nonce,
                deadline,
                submitted: false,
                sent_at: 0,
            });
            self.live.outstanding = Some(nonce);
            self.live.deadline_micros = Some(deadline);
        }
        if let Some((nonce, deadline)) = self
            .challenge
            .as_ref()
            .filter(|challenge| !challenge.submitted)
            .map(|challenge| (challenge.nonce, challenge.deadline))
            && self
                .submit(
                    now,
                    self.records.control_scope(),
                    control::Body::Ping { nonce },
                    deadline,
                    true,
                )?
                .is_some()
            && let Some(challenge) = &mut self.challenge
        {
            challenge.submitted = true;
            challenge.sent_at = now;
            #[cfg(test)]
            self.trace_liveness("ping-submitted", nonce, now);
        }
        Ok(())
    }
    pub(super) fn service_selected_control(&mut self, now: u64) -> io::Result<()> {
        self.progress_common(now)?;
        let ready = self.control.ready_nontransaction()?;
        if self.config.streams.is_some() && (self.control_work || ready) {
            self.delivered_selected_control(now)?;
        }
        Ok(())
    }
    pub(super) fn delivered_selected_control(&mut self, now: u64) -> io::Result<()> {
        self.control_work = false;
        self.configure_common_native_receipts()?;
        // ARQ receive retention bounds this whole loop. All delivered commands are
        // validated/applied before any poll is allowed to encode their receipts.
        for _ in 0..self.config.control.recovery.receive_records {
            if self.config.streams.is_some() {
                self.progress_common(now)?;
            }
            self.configure_common_native_receipts()?;
            let deferred = self.target.map(envelope_scope);
            let Some(incoming) = self.control.next_with_deferred_scope(
                duration(now),
                &mut self.buffers.control_input,
                deferred,
            )?
            else {
                if self.config.streams.is_some() {
                    let before = self.target;
                    self.progress_common(now)?;
                    if before.is_some() && self.target.is_none() {
                        continue;
                    }
                }
                return Ok(());
            };
            let length = incoming.bytes;
            let envelope = control::Envelope::decode(
                &self.buffers.control_input[..length],
                self.envelope_limits(),
            )
            .map_err(protocol)?;
            let binding = envelope.binding;
            if binding.session != mg::SessionId(self.info.binding.session.0)
                || binding.lane != mg::LaneId(LANE)
                || binding.sender != self.remote()
                || (incoming.stream.is_none() && binding.packet.0 != self.envelope_rx)
            {
                return Err(protocol("ordered authenticated control binding"));
            }
            let scope = Scope {
                epoch: security::Epoch(binding.scope.epoch.0),
                configuration: security::ConfigDigest(binding.scope.digest.0),
            };
            #[allow(clippy::large_enum_variant)] // Bounded stack parsing avoids allocating per control packet.
            enum Command {
                Ping(u64),
                Pong(u64),
                Native(mg::LaneId, u16, u64),
                Reuse(l2tunnel::connection_records::retirement::command::Command),
                Test(Option<[u8; control::TUNNEL_TEST_BYTES]>),
                Meters(Vec<u8>),
                RateBudget(Vec<u8>),
                CarrierSwitch(Vec<u8>),
            }
            let command = match envelope.body {
                control::Body::NativeReceipt {
                    lane,
                    receipt: control::NativeReceipt::Record { channel, record },
                } => Command::Native(lane, channel, record),
                control::Body::Ping { nonce } if scope == self.records.control_scope() => {
                    Command::Ping(nonce)
                }
                control::Body::Pong { nonce } if scope == self.records.control_scope() => {
                    Command::Pong(nonce)
                }
                control::Body::ProfileControl {
                    tag: control::ProfileTag::SlotReuseV1,
                    ..
                } => Command::Reuse(self.admit_connection_reuse(now, envelope)?),
                control::Body::ProfileControl {
                    tag: control::ProfileTag::TunnelTestV1,
                    bytes,
                } if scope == self.records.control_scope() => Command::Test(bytes.try_into().ok()),
                control::Body::ProfileControl {
                    tag: control::ProfileTag::MetersV1,
                    bytes,
                } if scope == self.records.control_scope() => Command::Meters(bytes.to_vec()),
                control::Body::ProfileControl {
                    tag: control::ProfileTag::RateBudgetV1,
                    bytes,
                } if scope == self.records.control_scope() => Command::RateBudget(bytes.to_vec()),
                control::Body::ProfileControl {
                    tag: control::ProfileTag::CarrierSwitchV1,
                    bytes,
                } if scope == self.records.control_scope() => {
                    Command::CarrierSwitch(bytes.to_vec())
                }
                _ => {
                    return Err(protocol(
                        "unsupported or mis-scoped authenticated control body",
                    ));
                }
            };
            if incoming.stream.is_none() {
                self.envelope_rx = self.envelope_rx.checked_add(1).ok_or_else(exhausted)?;
            }
            match command {
                Command::Ping(nonce) => {
                    #[cfg(test)]
                    self.trace_liveness("ping-received", nonce, now);
                    if nonce > self.remote_ping {
                        self.remote_ping = nonce;
                        self.pong = Some(nonce);
                        self.pong_deadline =
                            Some(add(now, self.config.lifetime.pong_timeout)?.min(self.lease));
                    }
                }
                Command::Pong(nonce) => {
                    #[cfg(test)]
                    self.trace_liveness("pong-received", nonce, now);
                    if let Some(sent_at) = self
                        .challenge
                        .as_ref()
                        .filter(|challenge| {
                            challenge.submitted
                                && challenge.nonce == nonce
                                && now < challenge.deadline
                        })
                        .map(|challenge| challenge.sent_at)
                    {
                        self.challenge = None;
                        self.live.outstanding = None;
                        self.live.deadline_micros = None;
                        self.live.last_pong_micros = Some(now);
                        self.live.last_rtt_micros = Some(now.saturating_sub(sent_at));
                        self.next_ping = add(now, self.config.lifetime.ping_interval)?;
                    }
                }
                Command::Test(bytes) => {
                    self.receive_tunnel_test(now, bytes.as_ref().map_or(&[][..], |b| &b[..]))
                }
                Command::Meters(bytes) => self.receive_remote_meters(now, &bytes),
                Command::RateBudget(bytes) => self.receive_rate_budget(now, &bytes)?,
                Command::CarrierSwitch(bytes) => self.receive_carrier_switch(now, &bytes)?,
                Command::Native(lane, channel, record) => {
                    self.receive_common_native_delivery(now, scope, lane, channel, record)?
                }
                Command::Reuse(command) => self.receive_connection_reuse(now, command)?,
            }
            self.control.accepted(incoming, duration(now))?;
        }
        self.control_work = self.config.streams.is_some();
        Ok(())
    }
    #[cfg(test)]
    fn trace_liveness(&self, event: &str, nonce: u64, now: u64) {
        if std::env::var_os("L2TUNNEL_MAINTAINED_TRACE").is_some()
            && self
                .common
                .as_deref()
                .is_some_and(|runtime| runtime.contract.maintained_outer().is_some())
        {
            eprintln!(
                "maintained-live session={:?} role={:?} event={event} nonce={nonce} now={now} outstanding={:?} deadline={:?}",
                self.info.binding.session,
                self.info.role,
                self.live.outstanding,
                self.live.deadline_micros
            );
        }
    }
}
