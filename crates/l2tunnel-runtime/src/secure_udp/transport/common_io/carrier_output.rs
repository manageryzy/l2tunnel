//! Submit retained carrier records and validate their completion tickets.

use super::*;

// A missing head can be overtaken by at most WINDOW - 1 later records.
// The peer must also allow a WINDOW-sized advance from its previous high
// water mark and retain the preceding generation throughout that gap.
fn can_reorder_users(packets_per_key: u64, max_forward_packets: u32) -> bool {
    let window = crate::bundle::WINDOW as u64;
    window <= security::REPLAY_PACKETS
        && packets_per_key.min(u64::from(max_forward_packets)) >= window
}

#[test]
fn bundle_user_reordering_requires_full_forward_range_and_replay_width() {
    let width = crate::bundle::WINDOW as u32;
    assert!(can_reorder_users(u64::from(width), width));
    assert!(can_reorder_users(
        security::MAX_PACKETS_PER_KEY,
        i32::MAX as u32
    ));
    assert!(!can_reorder_users(u64::from(width - 1), width));
    assert!(!can_reorder_users(security::MAX_PACKETS_PER_KEY, width - 1));
}

impl Driver {
    pub(in super::super) fn bundle_reordering(&self, record_bundle: bool) -> bool {
        record_bundle
            && self.common.as_deref().is_some_and(|runtime| {
                can_reorder_users(
                    self.config.security.packets_per_key,
                    runtime.contract.compact_wire().limits.max_forward_packets,
                )
            })
    }

    pub(in super::super) fn send_common_carrier<R: raw_carrier::RawBacking>(
        &mut self,
        socket: &mut carrier::IoOwner<R>,
        now: u64,
        waker: &std::task::Waker,
        mut sample: impl FnMut() -> Instant,
    ) -> io::Result<bool> {
        let result = (|| -> io::Result<bool> {
            let reorder = self.bundle_reordering(socket.uses_record_bundle());
            if !self.prepare_common_wire_for(now, socket.final_raw_mut(), reorder)? {
                return Ok(false);
            }
            let runtime = self
                .common
                .as_deref()
                .ok_or_else(|| protocol("common carrier output owner"))?;
            let pending = runtime
                .sealed
                .as_ref()
                .ok_or_else(|| protocol("common carrier output custody"))?;
            // Only the original generation can identify the immutable record.
            // Any unknown output stays ordered with all other User records,
            // while Control retains its independent ordering and credit.
            let user_order = if reorder
                && pending.stable_scope
                && let Some(token) = &pending.carrier
                && pending.fragment.is_none()
            {
                use crate::bundle::UserOrder;
                let engine = self
                    .transaction
                    .engine(core::Epoch(pending.scope.epoch.0))?;
                if pending.feedback {
                    // Acknowledge reverse channels without waiting for unrelated
                    // forward data. Still a User record with its sealed number.
                    engine
                        .pending_swift_feedback(&token.emission())
                        .then_some(UserOrder::Feedback)
                } else {
                    engine.pending_output_channel().map(UserOrder::Channel)
                }
            } else {
                None
            };
            let identity = carrier::UserIdentity {
                scope: pending.scope,
                user_order,
                number: pending.sealed.number,
                bytes: pending.sealed.bytes,
                deadline: self
                    .origin
                    .checked_add(duration(pending.deadline))
                    .ok_or_else(exhausted)?,
            };
            let ordering = self.research_physical_output(pending.scope)?;
            let progress = if ordering {
                socket.try_user_held(identity, &runtime.wire[..pending.sealed.bytes])?
            } else {
                socket.try_user(identity, &runtime.wire[..pending.sealed.bytes])?
            };
            match progress {
                carrier::SendProgress::Pending => {
                    // A short record can complete within the original send turn.
                    // The normal settlement below still checks the physical receipt.
                    if !ordering && identity.user_order.is_some() && socket.assist_user(waker)? {
                        return Ok(true);
                    }
                    if let Some(runtime) = self.common.as_deref_mut() {
                        runtime.buffer_event(Site::CommonUserSlot, Reason::ReceiptWait, now, true);
                        if matches!(
                            identity.user_order,
                            Some(crate::bundle::UserOrder::Channel(_))
                        ) && !ordering
                            && runtime.parked.is_none()
                            && self.transaction.peer().operation().is_none()
                            && self.transaction.peer().active_epoch().0 == identity.scope.epoch.0
                            && socket.can_park_user(identity)
                        {
                            // The adapter has consumed the entire slab. Move only
                            // custody, keeping the original charge, token and cap.
                            let pending = runtime
                                .sealed
                                .as_ref()
                                .ok_or_else(|| protocol("parked record missing custody"))?;
                            let token = pending
                                .carrier
                                .as_ref()
                                .ok_or_else(|| protocol("parked record missing emission"))?;
                            socket.park_user(identity, || {
                                self.transaction
                                    .entry(core::Epoch(identity.scope.epoch.0))?
                                    .park_swift_output(token)
                                    .map_err(protocol)
                            })?;
                            runtime.parked = Some(common::ParkedUser {
                                identity,
                                pending: runtime
                                    .sealed
                                    .take()
                                    .ok_or_else(|| protocol("parked record lost custody"))?,
                                sample: runtime.wire_sample.take(),
                            });
                            // Progress permits another scheduling turn. Only
                            // complete_common_carrier may settle the emission.
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                carrier::SendProgress::Whole { receipt, late } => {
                    self.complete_common_carrier(identity, receipt, late, &mut sample)
                }
            }
        })();
        // A terminal User/preparation error must not hide the other lane's
        // irreversible Control receipt (or a saved User receipt). No new I/O is
        // polled here: both existing physical facts are consumed exactly once.
        let completed = self.complete_carrier_io(socket, &mut sample);
        match result {
            Err(error) => Err(error),
            Ok(sent) => completed.map(|()| sent),
        }
    }
    pub(in super::super) fn complete_common_carrier(
        &mut self,
        identity: carrier::UserIdentity,
        receipt: impl Into<carrier::AcceptedReceipt>,
        late: bool,
        mut sample: impl FnMut() -> Instant,
    ) -> io::Result<bool> {
        let receipt = receipt.into();
        // Physical facts are irreversible, including completion observed after a cap.
        self.observe_carrier_acceptance(receipt)?;
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("whole carrier write lost runtime"))?;
        let (pending, wire_sample) = if runtime
            .parked
            .as_ref()
            .is_some_and(|p| p.identity == identity)
        {
            let parked = runtime
                .parked
                .take()
                .ok_or_else(|| protocol("whole carrier write lost parked record"))?;
            (parked.pending, parked.sample)
        } else {
            (
                runtime
                    .sealed
                    .take()
                    .ok_or_else(|| protocol("whole carrier write lost pending ciphertext"))?,
                runtime.wire_sample.take(),
            )
        };
        if pending.scope != identity.scope
            || pending.sealed.number != identity.number
            || pending.sealed.bytes != identity.bytes
            || receipt.record_bytes != identity.bytes
            || receipt
                .udp_bytes
                .is_some_and(|bytes| bytes < receipt.record_bytes || bytes > receipt.charged_bytes)
            || pending.cost != receipt.charged_bytes
            || !self.scope_registered(pending.scope)
        {
            return Err(protocol(
                "actual carrier completion differs from retained ciphertext",
            ));
        }
        // Attribute lengths only after correlating the actual receipt with its
        // retained ciphertext. Genuine late acceptance still counts below.
        if let Some(runtime) = self.common.as_deref_mut()
            && let Some(sample) = wire_sample
            && let Some(metrics) = runtime.wire_metrics.as_mut()
        {
            metrics.accepted(
                sample,
                receipt.record_bytes,
                receipt.boundary,
                receipt.socket_ip_bytes,
            );
        }
        // Sample the same sole-loop clock only after retaining the irreversible
        // receipt and removing its exact ciphertext custody. The receipt's own
        // accepted_at remains the independent physical fact, never rewritten.
        let observed = sample();
        let completed = clock(self.origin, observed);
        let accepted = clock(self.origin, receipt.accepted_at);
        let at = completed.as_ref().copied().unwrap_or(u64::MAX);
        let physical_at = accepted.as_ref().copied().unwrap_or(u64::MAX);
        if let Ok(at) = completed.as_ref()
            && let Some(runtime) = self.common.as_deref_mut()
            && runtime.parked.is_none()
            && runtime.sealed.is_none()
        {
            runtime.buffer_event(Site::CommonUserSlot, Reason::ReceiptWait, *at, false);
            runtime.buffer_event(Site::CommonUserSlot, Reason::SocketWrite, *at, false);
        }
        if let Some(trace) = self
            .common
            .as_deref_mut()
            .and_then(|r| r.compact_arq_trace.as_mut())
        {
            trace.accepted(
                pending.scope.epoch.0,
                pending.sealed.number.0,
                at,
                accepted.as_ref().ok().copied(),
                receipt.boundary,
            );
        }
        let early_feedback = self.research_feedback_before_receipt(
            pending.scope,
            pending.sealed.number.0,
            receipt.accepted_at,
            physical_at,
            at,
        );
        let confirmation = self.confirm_common_output(
            pending.scope,
            at,
            physical_at,
            self.causal_time(receipt.accepted_at).ok(),
            pending.carrier,
            pending.fragment,
        );
        let generation = confirmation.as_ref().ok().copied().flatten();
        // Evaluate semantic eligibility once in its original precedence before
        // a last-unit receipt is allowed to release the independent Bridge.
        let eligibility = (|| {
            completed?;
            accepted?;
            confirmation?;
            early_feedback?;
            if late
                || receipt.accepted_at >= receipt.deadline
                || observed >= receipt.deadline
                || at >= pending.deadline
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "whole carrier write crossed original cap: epoch={} feedback={} deadline={} accepted={} observed={} late={}",
                        pending.scope.epoch.0,
                        pending.feedback,
                        pending.deadline,
                        physical_at,
                        at,
                        late
                    ),
                ));
            }
            self.check_expiry(at)
        })();
        self.finish_write(
            pending.scope,
            at,
            generation,
            eligibility,
            #[cfg(unix)]
            pending.proxy_record,
            #[cfg(unix)]
            WriteTime::Carrier {
                accepted: receipt.accepted_at,
                observed,
            },
        )
    }
}
