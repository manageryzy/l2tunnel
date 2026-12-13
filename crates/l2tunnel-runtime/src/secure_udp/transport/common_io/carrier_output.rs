//! Submit retained carrier records and validate their completion tickets.

use super::*;

impl Driver {
    pub(in super::super) fn send_common_carrier<R: raw_carrier::RawBacking>(
        &mut self,
        socket: &mut carrier::IoOwner<R>,
        now: u64,
        mut sample: impl FnMut() -> Instant,
    ) -> io::Result<bool> {
        let result = (|| -> io::Result<bool> {
            if !self.prepare_common_wire_for(now, socket.final_raw_mut())? {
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
            let identity = carrier::UserIdentity {
                scope: pending.scope,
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
                    if let Some(runtime) = self.common.as_deref_mut() {
                        runtime.buffer_event(Site::CommonUserSlot, Reason::ReceiptWait, now, true);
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
        let pending = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("whole carrier write lost runtime"))?
            .sealed
            .take()
            .ok_or_else(|| protocol("whole carrier write lost pending ciphertext"))?;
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
            && let Some(sample) = runtime.wire_sample.take()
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
