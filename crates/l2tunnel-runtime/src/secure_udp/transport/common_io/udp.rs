//! Direct UDP dispatch and whole-datagram acceptance of retained records.

use super::*;

impl Driver {
    #[cfg(all(test, unix))]
    pub(in super::super) fn send_common_user(
        &mut self,
        socket: &tokio::net::UdpSocket,
        now: u64,
    ) -> io::Result<bool> {
        let origin = self.origin;
        let current = clock(origin, Instant::now())?.max(now);
        self.send_common_user_sampled(
            current,
            |bytes| socket.try_send(bytes).map(carrier::UdpWrite::plain),
            || clock(origin, Instant::now()).map(|time| time.max(now)),
        )
    }
    #[cfg(all(test, unix))]
    pub(in super::super) fn send_common_user_with(
        &mut self,
        now: u64,
        mut send: impl FnMut(&[u8]) -> io::Result<usize>,
    ) -> io::Result<bool> {
        self.send_common_user_sampled(now, |b| send(b).map(carrier::UdpWrite::plain), || Ok(now))
    }
    pub(in super::super) fn send_common_user_sampled(
        &mut self,
        now: u64,
        mut send: impl FnMut(&[u8]) -> io::Result<carrier::UdpWrite>,
        mut sample: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<bool> {
        if !self.prepare_common_wire(now)? {
            return Ok(false);
        }
        self.flush_common_wire_sampled(now, &mut send, &mut sample)
    }
    #[cfg(all(test, unix))]
    pub(in super::super) fn flush_common_wire_with(
        &mut self,
        now: u64,
        mut send: impl FnMut(&[u8]) -> io::Result<usize>,
    ) -> io::Result<bool> {
        self.flush_common_wire_sampled(now, |b| send(b).map(carrier::UdpWrite::plain), || Ok(now))
    }
    fn flush_common_wire_sampled(
        &mut self,
        now: u64,
        mut send: impl FnMut(&[u8]) -> io::Result<carrier::UdpWrite>,
        mut sample: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<bool> {
        if !self.check_expiry(now)? {
            return Ok(false);
        }
        let Some(pending) = self
            .common
            .as_deref()
            .ok_or_else(|| protocol("common sealed owner"))?
            .sealed
            .as_ref()
        else {
            return Ok(false);
        };
        let (scope, sealed, cost, deadline) = (
            pending.scope,
            pending.sealed,
            pending.cost,
            pending.deadline,
        );
        let next = if pending.feedback || self.common_authenticated_data() {
            self.records.next_feedback_number()
        } else {
            self.records.next_number(Class::User)
        };
        if !self.scope_registered(scope) || next.0 <= sealed.number.0 {
            return Err(protocol(
                "retained Common wire lost its original security scope/number",
            ));
        }
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original Common sealed output cap",
            ));
        }
        if !self.common_retry_attempt(now)? {
            return Ok(false);
        }
        let runtime = self
            .common
            .as_deref_mut()
            .ok_or_else(|| protocol("common sealed owner"))?;
        match send(&runtime.wire[..sealed.bytes]) {
            Ok(sent) if sent.record_bytes == sealed.bytes => {
                let ip_bytes = sent.observe(&mut self.counters, self.ip)?;
                let pending = runtime
                    .sealed
                    .take()
                    .ok_or_else(|| protocol("whole write lost Common custody"))?;
                if let Some(sample) = runtime.wire_sample.take()
                    && let Some(metrics) = runtime.wire_metrics.as_mut()
                {
                    metrics.accepted(
                        sample,
                        sent.record_bytes,
                        crate::secure_udp::SendBoundary::SocketAccepted,
                        Some(ip_bytes),
                    );
                }
                let sampled = sample();
                let completed = sampled.as_ref().copied().unwrap_or(u64::MAX);
                if let Ok(at) = sampled.as_ref() {
                    runtime.buffer_event(Site::CommonUserSlot, Reason::SocketWrite, *at, false);
                    if !pending.feedback
                        && let Some(trace) = &mut runtime.reverse_trace
                    {
                        trace.accepted(*at, pending.scope.epoch.0, pending.sealed.number.0);
                    }
                }
                if let Some(trace) = self
                    .common
                    .as_deref_mut()
                    .and_then(|r| r.compact_arq_trace.as_mut())
                {
                    trace.accepted(
                        pending.scope.epoch.0,
                        pending.sealed.number.0,
                        completed,
                        sampled.as_ref().ok().copied(),
                        crate::secure_udp::SendBoundary::SocketAccepted,
                    );
                }
                let capacity = sampled
                    .as_ref()
                    .ok()
                    .map(|at| {
                        let Some(serializer) = self
                            .common
                            .as_deref_mut()
                            .and_then(|r| r.serializer.as_mut())
                        else {
                            return Ok(());
                        };
                        let near = pending.carrier.as_ref().is_some_and(|t| t.is_near8())
                            || pending.fragment.as_ref().is_some_and(|t| t.is_near8());
                        let primary = pending
                            .carrier
                            .as_ref()
                            .is_some_and(|t| t.owns_first_original())
                            || pending
                                .fragment
                                .as_ref()
                                .is_some_and(|t| t.owns_first_original());
                        serializer.accepted(*at, self.bucket.rate, ip_bytes, near)?;
                        let handed = GateTransfer {
                            epoch: core::Epoch(pending.scope.epoch.0),
                            primary,
                            ordinary_fragment_bytes: if !near && pending.fragment.is_some() {
                                cost
                            } else {
                                0
                            },
                        };
                        let epochs = self.common_epochs();
                        for owner in epochs.into_iter().flatten() {
                            self.observe_near8_capacity(owner, *at, Some(&handed), epochs)?;
                        }
                        io::Result::Ok(())
                    })
                    .transpose();
                let confirmation = self.confirm_common_output(
                    pending.scope,
                    completed,
                    completed,
                    None,
                    pending.carrier,
                    pending.fragment,
                );
                let generation = confirmation.as_ref().ok().copied().flatten();
                #[cfg(unix)]
                let physical_time = sampled.as_ref().ok().copied();
                let eligibility = (|| {
                    sampled?;
                    confirmation?;
                    capacity?;
                    if completed >= pending.deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "whole Common write crossed its original cap",
                        ));
                    }
                    self.check_expiry(completed)
                })();
                self.finish_write(
                    pending.scope,
                    completed,
                    generation,
                    eligibility,
                    #[cfg(unix)]
                    pending.proxy_record,
                    #[cfg(unix)]
                    WriteTime::Udp(physical_time),
                )
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial Common UDP handoff",
            )),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                runtime.buffer_event(Site::CommonUserSlot, Reason::SocketWrite, now, true);
                Ok(false)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::NetworkDown
                ) =>
            {
                // This attempt accepted no datagram. Keep the exact sealed
                // owner/token/debit; only genuine protected ingress resumes it.
                self.common_path_failure(now, error.kind())?;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}
