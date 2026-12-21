//! Explicit post-carrier custody for every actual record family.
use super::*;

#[derive(Debug, Eq, PartialEq)]
enum Prepared {
    Striped(u64),
    Swift(swift::records::PreparedOutput),
    Connections(connections::OutputWitness),
    Rolling(rolling_records::PreparedOutput),
    Research(rolling_records::PreparedOutput),
    Aligned(l2tunnel_reliable::PreparedOutput),
    Packed(l2tunnel_reliable::PreparedOutput),
}

/// One existing inline slot shared by owner families whose wire debit belongs
/// to Engine. Payloads remain in their original already-reserved storage.
#[derive(Clone, Copy)]
pub(super) enum InlinePrepared {
    Swift(swift::records::PreparedOutput),
    Reliable(l2tunnel_reliable::PreparedOutput),
}

/// Move-only local pending witness, never proof of peer authentication or I/O.
/// A generation Bank additionally binds its exact issuing generation.
#[derive(Debug, Eq, PartialEq)]
pub struct CarrierOutputToken {
    context: Context,
    digest: ConfigDigest,
    emission: Emission,
    prepared: Prepared,
}
/// Scheduler labels for a prepared rolling data packet, without custody authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollingDataLabel {
    /// Systematic source, full equation, or near equation in its own namespace.
    pub id: crate::fec::rolling::scheduler::OutputId,
    /// One-based physical ordinal for the selected original-copy policy.
    pub copy_ordinal: Option<u8>,
    /// The scheduler selected this transmission from an explicit gap request.
    pub requested: bool,
}
/// Local scheduler selection and actual wire identity of one physical mixed member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StripedDataLabel {
    /// Fresh, named or quiet selection retained by the transmit scheduler.
    pub kind: crate::fec::striped_group::schedule::DataKind,
    /// Start of the group's logical source interval.
    pub generation: crate::fec::GenerationId,
    /// Ordinal of the physical member, including split singletons.
    pub ordinal: u8,
    /// Count of whole inputs or the single split input's byte length.
    pub shape: crate::fec::mixed_datagram::GroupShape,
    /// Number of distinct received members required for complete recovery.
    pub threshold: u16,
}
impl CarrierOutputToken {
    /// Inspect the actual rolling scheduler selection before its physical handoff.
    pub fn rolling_data_label(&self) -> Option<RollingDataLabel> {
        let Prepared::Rolling(p) = &self.prepared else {
            return None;
        };
        let rolling_records::OutputId::Data(id) = p.id else {
            return None;
        };
        Some(RollingDataLabel {
            id,
            copy_ordinal: p.source_copy().map(|copy| copy.ordinal()),
            requested: p.has_requested_credit(),
        })
    }
    /// Actual original generation labels, without authentication authority.
    pub const fn context(&self) -> Context {
        self.context
    }
    /// Whether this prepared output is the optional forward near equation.
    pub fn is_near8(&self) -> bool {
        matches!(&self.prepared, Prepared::Rolling(p) if p.is_near8())
    }
    /// Whether the first systematic copy is also retained in the original sender slot.
    pub fn owns_first_original(&self) -> bool {
        matches!(&self.prepared, Prepared::Rolling(p) if p.owns_first_original())
    }
    /// Exact complete configuration of the issuing Engine.
    pub const fn digest(&self) -> ConfigDigest {
        self.digest
    }
    /// Actual retained caller-buffer emission, unchanged through WouldBlock.
    pub const fn emission(&self) -> Emission {
        self.emission
    }
}
impl Engine {
    fn pending_whole_swift(
        &self,
    ) -> Option<(
        &swift::records::Engine,
        &Emission,
        swift::records::PreparedOutput,
    )> {
        if self.fragments.is_some() {
            return None;
        }
        let Owner::Swift(owner) = &self.owner else {
            return None;
        };
        let (emission, InlinePrepared::Swift(witness)) = self.inline_pending.as_ref()? else {
            return None;
        };
        Some((owner.engine(), emission, *witness))
    }

    /// Original MUX channel of the retained whole output, when that owner
    /// proves it belongs to exactly one transmit channel. A Swift source
    /// may span native records, but one sender owns all bytes and repairs
    /// in its channel. Feedback has no transmit channel.
    pub fn pending_output_channel(&self) -> Option<u16> {
        let (owner, _, witness) = self.pending_whole_swift()?;
        let channel = owner.pending_output_channel(witness)?;
        u16::try_from(channel.index()).ok()
    }

    /// Check that the exact retained whole emission is Swift feedback.
    /// This scheduling observation neither confirms nor consumes the output.
    pub fn pending_swift_feedback(&self, emission: &Emission) -> bool {
        let Some((owner, pending, witness)) = self.pending_whole_swift() else {
            return false;
        };
        pending == emission
            && emission.kind == EmissionKind::Feedback
            && owner.pending_feedback(witness)
    }

    /// Whether a complete Swift data record still awaits its original receipt
    /// outside the active preparation slot.
    pub fn has_parked_swift_output(&self) -> bool {
        self.parked_swift.is_some()
    }

    /// Release the preparation slab only after the caller owns the immutable
    /// sealed bytes. Keep the same token for the actual physical receipt.
    pub(crate) fn park_swift_output(&mut self, token: &CarrierOutputToken) -> Result<(), Error> {
        self.healthy()?;
        if self.parked_swift.is_some() || self.pending_carrier_output().as_ref() != Some(token) {
            return Err(Error::Token);
        }
        let (Owner::Swift(owner), Prepared::Swift(witness)) = (&mut self.owner, &token.prepared)
        else {
            return Err(Error::Token);
        };
        if owner.engine().pending_output_channel(*witness).is_none() {
            return Err(Error::Token);
        }
        owner.entry().park_output(*witness).map_err(Error::Swift)?;
        self.parked_swift = Some(token.emission);
        self.inline_pending = None;
        Ok(())
    }

    fn matches_parked_swift(&self, token: &CarrierOutputToken) -> bool {
        self.parked_swift == Some(token.emission)
            && self.context == token.context
            && self.digest == token.digest
            && matches!((&self.owner, &token.prepared),
                (Owner::Swift(owner), Prepared::Swift(witness))
                    if owner.engine().parked_output() == Some(*witness))
    }

    /// Observe the pending mixed transmission. Its scheduler supplies the
    /// attempt kind, while the member identity comes from the emitted bytes.
    pub fn prepared_striped_data(&self, body: &[u8]) -> Option<StripedDataLabel> {
        let Owner::Striped(endpoint) = &self.owner else {
            return None;
        };
        endpoint.prepared_data_label(body)
    }
    /// Formation of the pending mixed group's first fresh member, if selected.
    pub fn prepared_striped_group_seal(&self) -> Option<crate::fec::striped_group::GroupSeal> {
        let Owner::Striped(endpoint) = &self.owner else {
            return None;
        };
        endpoint.prepared_group_seal()
    }
    /// Observe a named gap request under the selected directional recovery policy.
    /// Parsing this plaintext does not authenticate, apply or acknowledge it.
    pub fn inspect_rolling_gap(
        &self,
        outgoing: bool,
        bytes: &[u8],
    ) -> Result<Option<crate::fec::rolling::scheduler::GapRequest>, crate::fec::rolling::Error>
    {
        if let Owner::Rolling(endpoint) = &self.owner {
            endpoint.inspect_gap_request(outgoing, bytes)
        } else {
            Ok(None)
        }
    }

    /// Frozen coefficients' support for the current ordinary rolling repair.
    pub fn prepared_rolling_repair_support(
        &self,
        id: crate::fec::rolling::RepairId,
    ) -> Option<crate::fec::rolling::Support> {
        if let Owner::Rolling(endpoint) = &self.owner {
            endpoint.prepared_repair_support(id)
        } else {
            None
        }
    }

    /// Observe actual pending custody; repeated observations do not hand off output.
    pub fn pending_carrier_output(&self) -> Option<CarrierOutputToken> {
        if self.fragments.is_some() {
            return None;
        }
        self.pending_whole_carrier_output()
    }
    pub(super) fn pending_whole_carrier_output(&self) -> Option<CarrierOutputToken> {
        let (emission, prepared) = match &self.owner {
            // A caller can reuse a security number. Equal-length mixed members
            // still have independent, move-only physical custody.
            Owner::Striped(endpoint) => (
                endpoint.pending_output()?,
                Prepared::Striped(self.statistics.emitted),
            ),
            Owner::Rolling(endpoint) => {
                let p = endpoint.pending_output()?;
                (
                    Emission {
                        bytes: p.bytes,
                        kind: p.kind,
                        wire_bytes: p.wire_bytes,
                        security_number: p.security_number,
                        witnesses: p.witnesses,
                    },
                    Prepared::Rolling(p),
                )
            }
            Owner::Research(endpoint) => {
                let p = endpoint.pending_output()?;
                (
                    Emission {
                        bytes: p.bytes,
                        kind: p.kind,
                        wire_bytes: p.wire_bytes,
                        security_number: p.security_number,
                        witnesses: p.witnesses,
                    },
                    Prepared::Research(p),
                )
            }
            Owner::Aligned(_) => {
                let (emission, InlinePrepared::Reliable(p)) = self.inline_pending? else {
                    return None;
                };
                (emission, Prepared::Aligned(p))
            }
            Owner::Packed(_) => {
                let (emission, InlinePrepared::Reliable(p)) = self.inline_pending? else {
                    return None;
                };
                (emission, Prepared::Packed(p))
            }
            Owner::Connections(owner) => {
                let (emission, witness) = owner.pending_output().ok()??;
                (emission, Prepared::Connections(witness))
            }
            Owner::Swift(_) => {
                let (emission, InlinePrepared::Swift(p)) = self.inline_pending? else {
                    return None;
                };
                (emission, Prepared::Swift(p))
            }
        };
        Some(CarrierOutputToken {
            context: self.context,
            digest: self.digest,
            emission,
            prepared,
        })
    }
    /// Retain genuine Research feedback in this generation's already selected
    /// ingress queue. False means that optional queue was not provisioned.
    #[allow(clippy::too_many_arguments)] // Exact authenticated input facts stay separate.
    pub fn retain_research_feedback_authenticated_until(
        &mut self,
        received: Tick,
        now: Tick,
        cap: Tick,
        number: u64,
        order: Option<crate::codec::CausalTime>,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        self.advance(now)?;
        if received > now {
            return Err(Error::Time);
        }
        if bytes.is_empty() || bytes.len() > self.receive_max {
            return self.fail(Error::PacketSize);
        }
        match &mut self.owner {
            Owner::Research(endpoint) => endpoint
                .retain_feedback_until(received, now, cap, number, order, bytes)
                .map_err(Error::Rolling),
            _ => Ok(false),
        }
    }

    /// Consume a matching witness after caller-observed whole carrier ownership.
    /// Encoding, sealing, local enqueue and partial writes cannot acknowledge it.
    pub fn confirm_carrier_output(
        &mut self,
        now: Tick,
        token: CarrierOutputToken,
    ) -> Result<(), Error> {
        self.confirm_carrier_output_at(now, now, token)
    }
    /// Preserve asynchronous acceptance time for actual source/retry/copy timers.
    pub fn confirm_carrier_output_at(
        &mut self,
        now: Tick,
        accepted: Tick,
        token: CarrierOutputToken,
    ) -> Result<(), Error> {
        if self.fragments.is_some() {
            return Err(Error::FragmentPolicy);
        }
        self.confirm_whole_carrier_output_at(now, accepted, None, token)
    }
    /// Preserve the retained caller clock precision for causal feedback order.
    pub fn confirm_carrier_output_ordered_at(
        &mut self,
        now: Tick,
        accepted: Tick,
        order: crate::codec::CausalTime,
        token: CarrierOutputToken,
    ) -> Result<(), Error> {
        if self.fragments.is_some() {
            return Err(Error::FragmentPolicy);
        }
        self.confirm_whole_carrier_output_at(now, accepted, Some(order), token)
    }
    pub(super) fn confirm_whole_carrier_output_at(
        &mut self,
        now: Tick,
        accepted: Tick,
        order: Option<crate::codec::CausalTime>,
        token: CarrierOutputToken,
    ) -> Result<(), Error> {
        let parked = self.matches_parked_swift(&token);
        if !parked && self.pending_whole_carrier_output().as_ref() != Some(&token) {
            return Err(Error::Token);
        }
        let early_feedback =
            self.research_fragment_feedback_at_completion(now, accepted, order, true);
        let native_confirmation = self
            .native_window
            .as_mut()
            .map(|w| {
                if let (Owner::Swift(owner), Prepared::Swift(p)) = (&self.owner, &token.prepared)
                    && let Some((channel, bytes)) = owner.engine().original_extent(*p)
                {
                    w.confirm_swift(now, accepted, Tick(p.prepared_at()), channel.index(), bytes)
                } else {
                    w.confirm(now, accepted)
                }
            })
            .transpose();
        let timing = self.advance(now);
        // Actual carrier ownership already happened. Consume it exactly once
        // even when later time/deadline validation makes this Engine terminal.
        let result = match (&mut self.owner, token.prepared) {
            (Owner::Striped(endpoint), Prepared::Striped(_)) => {
                endpoint.confirm_output_at(now, accepted, token.emission)
            }
            (Owner::Swift(owner), Prepared::Swift(p)) => {
                let result = owner
                    .entry()
                    .confirm_output_at(now.0, accepted.0, p)
                    .map_err(Error::Swift);
                if result.is_ok() {
                    if parked {
                        self.parked_swift = None;
                    } else {
                        self.inline_pending = None;
                    }
                }
                result
            }
            (Owner::Connections(owner), Prepared::Connections(witness)) => {
                owner.confirm_output_at(now, accepted, witness)
            }
            (Owner::Rolling(endpoint), Prepared::Rolling(p)) => endpoint
                .confirm_output_at(now, accepted, p)
                .map_err(Error::Rolling),
            (Owner::Research(endpoint), Prepared::Research(p)) => endpoint
                .confirm_output_at(now, accepted, p)
                .map_err(Error::Rolling),
            (Owner::Aligned(endpoint), Prepared::Aligned(p))
            | (Owner::Packed(endpoint), Prepared::Packed(p)) => {
                self.inline_pending = None;
                endpoint
                    .confirm_output_at(duration(now), duration(accepted), p)
                    .map_err(Error::Aligned)
            }
            _ => Err(Error::Invariant),
        };
        let later_feedback =
            self.research_fragment_feedback_at_completion(now, accepted, order, false);
        native_confirmation?;
        timing?;
        early_feedback?;
        match result {
            Ok(()) => later_feedback,
            Err(error) => self.fail(error),
        }
    }
}
