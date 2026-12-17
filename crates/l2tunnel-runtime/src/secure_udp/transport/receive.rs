//! Open retained carrier input and dispatch authenticated records to their owners.

use super::*;

impl Driver {
    #[cfg(all(test, unix))]
    pub(super) fn receive_selected(
        &mut self,
        packet: &[u8],
        now: u64,
        instant: Instant,
    ) -> io::Result<()> {
        self.receive_selected_at(packet, now, now, instant)
    }
    #[cfg(all(test, unix))]
    pub(super) fn receive_selected_at(
        &mut self,
        packet: &[u8],
        received: u64,
        now: u64,
        instant: Instant,
    ) -> io::Result<()> {
        let original = self
            .origin
            .checked_add(duration(received))
            .ok_or_else(exhausted)?;
        // Deterministic fixtures inject coarse time independently from
        // the runtime Instant. Real arrivals use the checked wrapper below.
        self.receive_selected_inner(packet, received, now, original, instant)
    }
    pub(super) fn receive_selected_with_arrival(
        &mut self,
        packet: &[u8],
        received: u64,
        now: u64,
        original: Instant,
        instant: Instant,
    ) -> io::Result<()> {
        if received > now || original > instant || clock(self.origin, original)? != received {
            return Err(invalid("authenticated input arrived after observation"));
        }
        self.receive_selected_inner(packet, received, now, original, instant)
    }
    fn receive_selected_inner(
        &mut self,
        packet: &[u8],
        received: u64,
        now: u64,
        original: Instant,
        instant: Instant,
    ) -> io::Result<()> {
        self.receive_selected_inner_carrier(
            packet,
            received,
            now,
            original,
            instant,
            None,
            None,
            |_| Ok(()),
        )
        .map(|_| ())
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_selected_on_carrier(
        &mut self,
        packet: &[u8],
        received: u64,
        now: u64,
        original: Instant,
        instant: Instant,
        framing: impl Into<carrier::InputFraming>,
    ) -> io::Result<()> {
        if received > now || original > instant || clock(self.origin, original)? != received {
            return Err(invalid("carrier input arrived after observation"));
        }
        self.receive_selected_inner_carrier(
            packet,
            received,
            now,
            original,
            instant,
            None,
            Some(framing.into()),
            |_| Ok(()),
        )
        .map(|_| ())
    }
    /// Keep untrusted raw input in its original owner until the sole Records verifier decides.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_selected_raw<R: raw_carrier::RawBacking>(
        &mut self,
        socket: &mut carrier::IoOwner<R>,
        packet: &[u8],
        received: u64,
        now: u64,
        original: Instant,
        instant: Instant,
        metadata: raw_compact::FinalMetadata,
    ) -> io::Result<()> {
        let mut committed = false;
        let result = match clock(self.origin, original) {
            Err(error) => Err(error),
            Ok(arrived) if received > now || original > instant || arrived != received => {
                Err(invalid("raw input arrived after observation"))
            }
            Ok(_) => self
                .receive_selected_inner_carrier(
                    packet,
                    received,
                    now,
                    original,
                    instant,
                    Some(metadata),
                    None,
                    |verdict| {
                        committed = true;
                        socket.commit_final_input(metadata, Some(verdict))
                    },
                )
                .map(|_| ()),
        };
        if !committed {
            socket.commit_final_input(metadata, None)?;
        }
        result
    }
    #[allow(clippy::too_many_arguments)]
    /// True only for a delivered record with a full authentication tag.
    /// Standby UDP requires this evidence before changing the active socket.
    pub(super) fn receive_selected_inner_carrier(
        &mut self,
        packet: &[u8],
        received: u64,
        now: u64,
        original: Instant,
        instant: Instant,
        carrier: Option<raw_compact::FinalMetadata>,
        framing: Option<carrier::InputFraming>,
        mut commit: impl FnMut(raw_compact::FinalAcceptance<()>) -> io::Result<()>,
    ) -> io::Result<bool> {
        if received > now {
            return Err(invalid("authenticated input arrived after observation"));
        }
        self.progress_common(now)?;
        self.counters.received_packets = self.counters.received_packets.saturating_add(1);
        let carrier_control = self.records.compact_layout() == record::compact::Layout::Carrier
            && packet.first() == Some(&1);
        if let Some(metadata) = carrier {
            if self.records.compact_layout() != record::compact::Layout::Carrier
                || metadata.payload_bytes() != packet.len()
                || raw_compact::FinalKind::inspect(packet) != Some(metadata.kind())
            {
                self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
                return Ok(false);
            }
        } else if carrier_control {
            // Only an actual raw candidate owns the carrier Window/Ping/Pong branch.
            self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
            return Ok(false);
        }
        if carrier.is_none() && framing != Some(carrier::InputFraming::Final) {
            // The authenticated selection uses appearance only for setup tails;
            // ordinary established compact records have no cover envelope.
            if let Ok(decoded) = self.cover.decode(packet)
                && (self.bootstrap.receive(decoded, instant).map_err(protocol)?
                    || self.joining.receive(decoded, instant)?)
            {
                return Ok(false);
            }
            if framing == Some(carrier::InputFraming::Bootstrap) {
                // Explicit bootstrap framing never falls through to a final record,
                // even when its inner media header overlaps a final route selector.
                self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
                return Ok(false);
            }
        }
        let opened = if let Some(metadata) = carrier {
            self.records.open_compact_with_carrier(
                packet,
                &metadata.aad(),
                &mut self.buffers.open,
                &mut self.buffers.plain,
            )
        } else {
            self.records
                .open(packet, &mut self.buffers.open, &mut self.buffers.plain)
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(record::Error::Security(security::Error::Replay)) => {
                self.counters.replay_rejections = self.counters.replay_rejections.saturating_add(1);
                return Ok(false);
            }
            // Receive-side usage/generation guards inspect unauthenticated
            // lengths/numbers. They cannot make a peer-origin terminal claim.
            Err(
                error @ record::Error::Security(
                    security::Error::Crypto | security::Error::CounterExhausted,
                ),
            ) => return Err(record_error(error)),
            Err(_) => {
                self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
                return Ok(false);
            }
        };
        if !self.validate_common_compact_route(opened)? {
            self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
            return Ok(false);
        }
        let strong_carrier = carrier
            .is_some_and(|metadata| metadata.kind() != raw_compact::FinalKind::Data)
            && opened.authenticated;
        if carrier_control {
            if !strong_carrier
                || opened.class != Class::Control
                || opened.scope != self.records.control_scope()
            {
                self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
                return Ok(false);
            }
            let control =
                match raw_compact::FinalControl::decode(&self.buffers.plain[..opened.bytes]) {
                    Ok(value) => value,
                    Err(_) => {
                        self.counters.rejected_packets =
                            self.counters.rejected_packets.saturating_add(1);
                        return Ok(false);
                    }
                };
            commit(raw_compact::FinalAcceptance::control((), control))?;
            self.live.last_verified_micros = Some(now);
            self.restore_common_path();
            return Ok(opened.strongly_authenticated);
        }
        if carrier.is_some() {
            // Even CCM4 data grants no raw retirement/liveness authority.
            commit(raw_compact::FinalAcceptance::record((), strong_carrier))?;
        }
        if opened.authenticated && (carrier.is_none() || strong_carrier) {
            self.live.last_verified_micros = Some(now);
            // A CRC-selected data check never restores an authenticated path or
            // satisfies liveness; strong Control/Feedback retain those rights.
            self.restore_common_path();
        }
        match opened.class {
            Class::Control => {
                if opened.scope != self.records.control_scope() {
                    return Err(protocol(
                        "authenticated Control scope differs from actual Records",
                    ));
                }
                let plain = &self.buffers.plain[..opened.bytes];
                if l2tunnel_flow_control::session_credit::Credit::is_tagged(plain) {
                    let mut body = [0; l2tunnel_flow_control::session_credit::WIRE_BYTES];
                    if plain.len() != body.len() {
                        return Err(protocol("noncanonical session credit length"));
                    }
                    body.copy_from_slice(plain);
                    self.credit_receive(&body, now)?;
                    return Ok(opened.strongly_authenticated);
                }
                self.control
                    .receive(
                        mg::Ingress::AuthenticatedManagement {
                            session: mg::SessionId(self.info.binding.session.0),
                            lane: mg::LaneId(LANE),
                            sender: self.remote(),
                        },
                        &self.buffers.plain[..opened.bytes],
                        duration(now),
                    )
                    .map_err(control_error)?;
                self.delivered_selected_control(now)?;
            }
            Class::User => {
                // Credit counts every finished data datagram, whatever the
                // engine did with it; data feedback is never counted.
                let data = (!opened.feedback).then_some(opened.number.0);
                let bytes = packet.len();
                let result = if self.research_physical_output(opened.scope)? {
                    self.receive_common_user_observed(opened, received, now, original)
                } else {
                    self.receive_common_user_at(opened, received, now)
                };
                if result.is_ok()
                    && let Some(number) = data
                {
                    self.credit_processed(number, bytes, now)?;
                }
                result?;
            }
        }
        Ok(opened.strongly_authenticated)
    }
}
