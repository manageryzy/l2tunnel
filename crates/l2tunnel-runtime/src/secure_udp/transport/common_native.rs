//! Common device admission, per-turn write grants and physical completion.
use super::*;
use crate::buffer_metrics::{Reason, Site};
use l2tunnel::{record_bank, record_engine as engine};

#[derive(Clone, Copy)]
pub(super) struct CommonNative {
    pub(super) origin: NativeOrigin,
    pub(super) token: record_bank::NativeToken,
    pub(super) identity: engine::ProfileIdentity,
    pub(super) deadline: u64,
}

impl native_storage::Queue<CommonNative> {
    pub(super) fn oldest_since(&self) -> Option<u64> {
        self.front().map(|packet| packet.since())
    }
    pub(super) fn common_deadline(&self) -> Option<u64> {
        self.front().map(|packet| packet.metadata().deadline)
    }
}

/// Native device interruptions, temporary link outages and queue pressure.
/// Callers retain their own retry, drop and readiness policies.
pub fn is_transient_native_device_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::NetworkDown
    ) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(error.raw_os_error(), Some(5 | 100 | 105)) {
        // Linux /dev/net/tun returns EIO (5) / ENETDOWN (100) while a TAP/TUN
        // interface is momentarily down (e.g. MAC, address, or netns update),
        // and ENOBUFS (105) under queue pressure.
        return true;
    }
    false
}
fn try_native_write<D: NativeDevice>(
    ready: &mut NativeGuard<'_, D>,
    packet: &[u8],
) -> io::Result<bool> {
    match ready.get_inner_mut().transmit(packet) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            ready.clear_ready_matching(tokio::io::Ready::WRITABLE);
            Ok(false)
        }
        Err(error) => Err(error),
    }
}
fn try_native_read<D: NativeDevice>(
    ready: &mut NativeGuard<'_, D>,
    output: &mut [u8],
) -> io::Result<Option<usize>> {
    match ready.get_inner_mut().receive(output) {
        Ok(Some(bytes)) => Ok(Some(bytes)),
        Ok(None) => {
            ready.clear_ready_matching(tokio::io::Ready::READABLE);
            Ok(None)
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            ready.clear_ready_matching(tokio::io::Ready::READABLE);
            Ok(None)
        }
        Err(error) if is_transient_native_device_error(&error) => {
            ready.clear_ready_matching(tokio::io::Ready::READABLE);
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl Driver {
    pub(super) fn native_deliverable(&self) -> io::Result<bool> {
        let state = &self.transaction;
        let runtime = self
            .common
            .as_deref()
            .ok_or_else(|| protocol("common scan contract"))?;
        Ok(self.common_epochs().into_iter().flatten().any(|epoch| {
            runtime.native_work[(epoch.0 % 2) as usize] > 0
                && state.engine(epoch).is_ok_and(|e| {
                    e.pending_native().is_none() && e.pending_native_delivery().is_none()
                })
        }))
    }

    pub(super) fn read_native_packet<D: NativeDevice>(
        &mut self,
        ready: &mut NativeGuard<'_, D>,
        output: &mut [u8],
    ) -> io::Result<Option<usize>> {
        let received = try_native_read(ready, output);
        match &received {
            Ok(Some(_)) => {
                self.performance.counters.native_read_batch_packets = self
                    .performance
                    .counters
                    .native_read_batch_packets
                    .saturating_add(1)
            }
            Ok(None) => {
                self.performance.counters.native_read_would_block = self
                    .performance
                    .counters
                    .native_read_would_block
                    .saturating_add(1)
            }
            Err(_) => {}
        }
        received
    }

    pub(super) fn can_admit_native(&self) -> io::Result<bool> {
        if self
            .common
            .as_deref()
            .and_then(|r| r.reuse_controller())
            .is_some_and(super::common_reuse::Controller::active)
        {
            return Ok(false);
        }
        let state = &self.transaction;
        let engine = state.engine(core::Epoch(self.source_scope.epoch.0))?;
        let policy = engine
            .configuration()
            .descriptor()
            .local(common_contract::mg_role(self.info.role))
            .send()
            .common()
            .pipeline();
        if self.config.ack_coalescing.is_some() {
            return Ok(!self.common.as_deref().is_some_and(|runtime| {
                runtime.path.unavailable || runtime.pending_ingress.is_some()
            }) && state.can_admit_data());
        }
        let usage = engine.queue_usage();
        Ok(!self
            .common
            .as_deref()
            .is_some_and(|runtime| runtime.path.unavailable || runtime.pending_ingress.is_some())
            && state.can_admit_data()
            && usage.packets < policy.queue.packets
            && policy.queue.bytes.saturating_sub(usage.bytes)
                >= engine
                    .configuration()
                    .descriptor()
                    .local(common_contract::mg_role(self.info.role))
                    .send()
                    .max_native())
    }
    pub(super) fn read_native<D: NativeDevice>(
        &mut self,
        ready: &mut NativeGuard<'_, D>,
        output: &mut [u8],
        mut sample: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<bool> {
        if self.config.ack_coalescing.is_some() {
            return self.read_common_coalesced(ready, output, sample);
        }
        let before = sample()?;
        self.progress_common(before)?;
        if !self.check_expiry(before)? || !self.can_admit_native()? {
            return Ok(false);
        }
        let received = self.read_native_packet(ready, output);
        let now = sample()?;
        if !self.check_expiry(now)? {
            return Ok(false);
        }
        self.progress_common(now)?;
        if !self.can_admit_native()? {
            return Ok(false);
        }
        let Some(length) = received? else {
            return Ok(false);
        };
        let epoch = core::Epoch(self.source_scope.epoch.0);
        let maximum = self
            .transaction
            .engine(epoch)?
            .configuration()
            .descriptor()
            .local(common_contract::mg_role(self.info.role))
            .send()
            .max_native();
        if length == 0 || length > maximum || length > output.len() {
            self.counters.native_oversize = self.counters.native_oversize.saturating_add(1);
            return Ok(true);
        }
        if self.reject_retired_connection_native(epoch, &output[..length])? {
            self.counters.rejected_packets = self.counters.rejected_packets.saturating_add(1);
            return Ok(true);
        }
        if let Some(trace) = self
            .common
            .as_deref_mut()
            .and_then(|runtime| runtime.reverse_trace.as_mut())
        {
            trace.read(now, epoch.0, &output[..length]);
        }
        let connection_cap = if self.connection_scope(self.source_scope)? {
            Some(add(before, self.config.native.stall_timeout)?.min(self.common_original_cap()?))
        } else {
            None
        };
        #[cfg(unix)]
        let proxy_timing = self
            .common
            .as_deref()
            .and_then(|runtime| runtime.proxy_bridge.as_ref())
            .map(|bridge| bridge.timing())
            .transpose()?;
        #[cfg(not(unix))]
        let proxy_timing: Option<(Instant, Instant)> = None;
        let proxy_timing = proxy_timing
            .map(|(received, deadline)| {
                Ok::<_, io::Error>((clock(self.origin, received)?, clock(self.origin, deadline)?))
            })
            .transpose()?;
        let state = &mut self.transaction;
        if let Some((received, deadline)) = proxy_timing {
            state
                .entry(epoch)?
                .enqueue_proxy_borrowed(
                    engine::Tick(received),
                    engine::Tick(now),
                    &output[..length],
                    engine::Tick(deadline),
                )
                .map_err(protocol)?;
        } else {
            let generation = state.entry(epoch)?.generation();
            let admitted = if let Some(original_cap) = connection_cap {
                state
                    .entry(epoch)?
                    .ingest_borrowed_at(
                        engine::Tick(before),
                        engine::Tick(now),
                        &output[..length],
                        engine::Tick(original_cap),
                    )
                    .map(|_| ())
            } else {
                state
                    .entry(epoch)?
                    .enqueue_borrowed(engine::Tick(now), &output[..length])
                    .map(|_| ())
            };
            if let Err(error) = admitted {
                // A full per-flow or shared queue is backpressure. The original
                // was already read, so keep it in the native input and retry it
                // exactly as the coalesced path does; never fail the session.
                let deadline = match connection_cap {
                    Some(cap) => cap,
                    None => add(before, self.config.native.stall_timeout)?.min(self.lease),
                };
                return self.retain_refused_native(
                    error,
                    common::PendingIngress {
                        generation,
                        flow_byte_wait: None,
                        epoch,
                        bytes: length,
                        received: before,
                        deadline,
                    },
                    &output[..length],
                    now,
                );
            }
        }
        self.counters.native_read = self.counters.native_read.saturating_add(1);
        Ok(true)
    }
    pub(super) fn collect_native(&mut self, now: u64) -> io::Result<()> {
        self.progress_common(now)?;
        let mut budget = self.config.work.native_write_batch;
        for epoch in self.common_epochs().into_iter().flatten() {
            if budget == 0 {
                break;
            }
            let scope = {
                let state = &self.transaction;
                let reader = state
                    .peer()
                    .reader(epoch)
                    .ok_or_else(|| protocol("common extraction reader"))?;
                if reader.disposition == transaction::ReadDisposition::Staged {
                    continue;
                }
                common_actions::record_scope(reader.scope)
            };
            if self.transaction.engine(epoch)?.pending_native().is_some() {
                continue;
            }
            let index = (epoch.0 % 2) as usize;
            let remaining = self
                .common
                .as_deref()
                .ok_or_else(|| protocol("common scan contract"))?
                .native_work[index];
            if remaining == 0 {
                continue;
            }
            let origin = NativeOrigin::new(&self.info, scope, records::Direction::Receive);
            let state = &mut self.transaction;
            let Some(mut lease) = self.native.acquire() else {
                if let Some(metrics) = self
                    .common
                    .as_deref_mut()
                    .and_then(|r| r.buffer_metrics.as_mut())
                {
                    // A scan lease can be refused before prepare_native proves a
                    // packet deliverable. Count the refusal without inventing a
                    // useful-output waiting interval.
                    let _ = metrics.collector().refused(
                        crate::buffer_metrics::Key {
                            site: Site::NativeOutputQueue,
                            lane: crate::buffer_metrics::Lane::Shared,
                            class: crate::buffer_metrics::Class::Shared,
                        },
                        Reason::BufferCapacity,
                        now,
                    );
                }
                break;
            };
            if let Some(runtime) = self.common.as_deref_mut() {
                runtime.buffer_event(Site::NativeOutputQueue, Reason::BufferCapacity, now, false);
            }
            budget -= 1;
            let result = state
                .entry(epoch)?
                .prepare_native(
                    engine::Tick(now),
                    self.config.work.native_write_batch,
                    engine::Tick(self.lease),
                    lease.output()?,
                )
                .map_err(protocol)?;
            self.common
                .as_deref_mut()
                .ok_or_else(|| protocol("common scan contract"))?
                .native_work[index] = remaining - 1;
            match result {
                record_bank::NativePreparation::Ready(packet) => {
                    let runtime = self
                        .common
                        .as_deref_mut()
                        .ok_or_else(|| protocol("common scan contract"))?;
                    runtime.native_work[index] = 0;
                    if let Some(trace) = &mut runtime.reverse_trace {
                        let bytes = lease
                            .output()?
                            .get(..packet.bytes())
                            .ok_or_else(|| protocol("prepared native length exceeds lease"))?;
                        trace.native(epoch.0, packet.identity(), bytes)?;
                    }
                    lease.publish(
                        CommonNative {
                            origin,
                            token: packet.token(),
                            identity: packet.identity(),
                            deadline: packet.deadline().0,
                        },
                        now,
                        packet.bytes(),
                    )?;
                    self.performance.counters.native_pending_packets_high = self
                        .performance
                        .counters
                        .native_pending_packets_high
                        .max(self.native.len() as u64);
                    self.performance.counters.native_pending_bytes_high = self
                        .performance
                        .counters
                        .native_pending_bytes_high
                        .max(self.native.bytes() as u64);
                }
                record_bank::NativePreparation::AlreadyPending(_) => {
                    return Err(protocol(
                        "common pending token lacks its retained queue slot",
                    ));
                }
                record_bank::NativePreparation::Progress => {
                    let visits = state.engine(epoch)?.native_scan_visits();
                    self.common
                        .as_deref_mut()
                        .ok_or_else(|| protocol("common scan contract"))?
                        .native_work[index] = visits;
                }
                record_bank::NativePreparation::Idle => {}
            }
        }
        Ok(())
    }
    pub(super) fn write_native<D: NativeDevice>(
        &mut self,
        ready: &mut NativeGuard<'_, D>,
        mut sample: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<bool> {
        let before = sample()?;
        if !self.check_expiry(before)? || before < self.native_retry_at {
            return Ok(false);
        }
        self.service_due_acks(before)?;
        self.validate_common_fence()?;
        let Some(packet) = self.native.front() else {
            return Ok(false);
        };
        let metadata = *packet.metadata();
        let since = packet.since();
        let epoch = core::Epoch(metadata.origin.scope.epoch.0);
        let expected = NativeOrigin::new(
            &self.info,
            metadata.origin.scope,
            records::Direction::Receive,
        );
        let pending = self
            .transaction
            .engine(epoch)?
            .pending_native()
            .ok_or_else(|| protocol("common physical token lost pending Engine"))?;
        if metadata.origin != expected
            || pending.identity() != metadata.identity
            || pending.deadline().0 != metadata.deadline
        {
            return Err(protocol(
                "common physical origin/identity/deadline mismatch",
            ));
        }
        let state = &mut self.transaction;
        if state
            .entry(epoch)?
            .pending_native()
            .is_none_or(|actual| actual.token() != metadata.token)
        {
            return Err(protocol("common issuing Bank token differs"));
        }
        // Packets for this end's active tunnel-test address go to the test
        // endpoint and never reach the device (TT-02).
        let captured = self
            .tunnel_tests
            .as_mut()
            .is_some_and(|port| port.capture(packet.bytes(), Duration::from_micros(before)));
        self.native_retry_at = 0;
        let result = if captured {
            Ok(true)
        } else {
            try_native_write(ready, packet.bytes())
        };
        if matches!(&result, Ok(true)) {
            let rx_bytes = packet.bytes().len() as u64;
            let rx_channel = metadata.identity.channel_index();
            let rx_flow = {
                let state = &self.transaction;
                state
                    .engine(epoch)
                    .ok()
                    .and_then(|eng| eng.lookup_flow_id(packet.bytes()))
            };
            // Whole device acceptance is irreversible. Commit the actual token,
            // recycle bytes and count it before sampling a possibly failing clock.
            let state = &mut self.transaction;
            let committed = state
                .entry(epoch)?
                .commit_native(engine::Tick(before), metadata.token)
                .map_err(protocol);
            self.native.complete_front()?;
            self.counters.native_written = self.counters.native_written.saturating_add(1);
            self.performance.counters.native_write_batch_packets = self
                .performance
                .counters
                .native_write_batch_packets
                .saturating_add(1);
            committed?;
            let visits = self.transaction.engine(epoch)?.native_scan_visits();
            let runtime = self
                .common
                .as_deref_mut()
                .ok_or_else(|| protocol("common scan contract"))?;
            runtime.native_work[(epoch.0 % 2) as usize] = visits;
            runtime
                .mux_counters
                .record_rx(rx_channel, rx_flow, rx_bytes, before);
        } else if matches!(&result, Ok(false)) {
            self.performance.counters.native_write_would_block = self
                .performance
                .counters
                .native_write_would_block
                .saturating_add(1);
        }
        let after = sample()?;
        // A transient failure is neither acceptance nor a reactor WouldBlock.
        // Keep cached readiness and the original token, age and stall deadline.
        let result = match result {
            Err(error) if is_transient_native_device_error(&error) => {
                self.native_retry_at = after.saturating_add(1_000);
                Ok(false)
            }
            other => other,
        };
        if let Ok(progress) = result.as_ref()
            && let Some(runtime) = self.common.as_deref_mut()
        {
            if *progress && let Some(trace) = &mut runtime.reverse_trace {
                trace.written(after, epoch.0, metadata.identity);
            }
            runtime.buffer_event(
                Site::NativeDeviceWrite,
                Reason::SocketWrite,
                after,
                !progress,
            );
        }
        if !self.check_expiry_with_completion(after, Some(since), Some(metadata.deadline))? {
            return Ok(false);
        }
        // A batch may include many nonblocking device writes. Each original
        // token has been settled before servicing the opposite ACK direction.
        if result.is_ok() {
            self.service_due_acks(after)?;
        }
        result
    }

    pub(super) async fn flush_native_ready<D: NativeDevice>(
        &mut self,
        device: &mut NativeReady<D>,
        mut now: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<usize> {
        if self.native_retry_at != 0 && now()? < self.native_retry_at {
            return Ok(0);
        }
        // Rolling can publish a record after this turn's collection. A writable
        // device can spend the existing batch grant to prepare and hand it off.
        if self.native.is_empty() && (!self.native.can_acquire() || !self.native_deliverable()?) {
            return Ok(0);
        }
        // Observe cached writable readiness once without awaiting the device.
        // The guard never escapes this closure and Pending returns immediately,
        // so blocked output cannot hold opposite-direction input or control.
        std::future::poll_fn(|cx| {
            use std::task::Poll;
            let mut ready = match device.poll_write_ready_mut(cx) {
                Poll::Pending => return Poll::Ready(Ok(0)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(ready)) => ready,
            };
            self.performance.counters.native_ready_events = self
                .performance
                .counters
                .native_ready_events
                .saturating_add(1);
            let before = self.performance.counters.native_write_batch_packets;
            let spent =
                self.write_native_batch(&mut ready, self.config.work.native_write_batch, &mut now);
            if self
                .performance
                .counters
                .native_write_batch_packets
                .saturating_sub(before)
                == self.config.work.native_write_batch as u64
            {
                self.performance.counters.native_write_batch_limit_hits = self
                    .performance
                    .counters
                    .native_write_batch_limit_hits
                    .saturating_add(1);
            }
            Poll::Ready(spent)
        })
        .await
    }
    /// Drain actual native custody within the caller's remaining turn allowance.
    /// An empty-queue channel scan consumes a slot even when it produces no packet;
    /// context progress cannot create an unbounded loop or another write budget.
    pub(super) fn write_native_batch<D: NativeDevice>(
        &mut self,
        ready: &mut NativeGuard<'_, D>,
        maximum: usize,
        mut now: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<usize> {
        let mut spent = 0;
        for _ in 0..maximum {
            if self.native.is_empty() {
                if !self.native_deliverable()? || !self.native.can_acquire() {
                    break;
                }
                spent += 1;
                let observed = now()?;
                self.service_due_acks(observed)?;
                self.collect_native(observed)?;
                if self.native.is_empty() {
                    continue;
                }
            } else {
                spent += 1;
            }
            // Only a complete successful write releases the Engine token and
            // permits a later iteration to prepare another native packet.
            if !self.write_native(ready, &mut now)? {
                break;
            }
        }
        Ok(spent)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod transient_error_tests {
    use super::is_transient_native_device_error;
    use crate::secure_udp::establish::path_loss;
    use std::io;

    #[test]
    fn linux_transient_device_and_udp_path_errors_are_nonfatal() {
        assert!(path_loss(&io::Error::from_raw_os_error(90))); // EMSGSIZE
        assert!(path_loss(&io::Error::from_raw_os_error(105))); // ENOBUFS
        assert!(!path_loss(&io::Error::from_raw_os_error(9))); // EBADF
        assert!(is_transient_native_device_error(
            &io::Error::from_raw_os_error(5) // EIO (IFF_UP transition)
        ));
        assert!(is_transient_native_device_error(
            &io::Error::from_raw_os_error(100) // ENETDOWN
        ));
        assert!(is_transient_native_device_error(
            &io::Error::from_raw_os_error(105) // ENOBUFS
        ));
        assert!(!is_transient_native_device_error(
            &io::Error::from_raw_os_error(9) // EBADF
        ));
        assert!(!is_transient_native_device_error(
            &io::Error::from_raw_os_error(22) // EINVAL
        ));
    }
}
