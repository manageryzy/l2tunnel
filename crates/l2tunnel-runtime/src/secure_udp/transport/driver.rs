//! One bounded event loop for the selected Common carrier and native device.

use super::*;

// The guard owns no new allocation: it only retains the existing Timing while
// borrowing the actual Driver. A cancelled future transfers diagnostics before
// Driver::drop performs its unchanged final source sampling and persistence.
pub(super) struct DriverExecution<'a> {
    pub(super) driver: &'a mut Driver,
    pub(super) timing: crate::initialization_timing::Timing,
    pub(super) initialization_failed: bool,
    pub(super) transferred: bool,
}
impl Drop for DriverExecution<'_> {
    fn drop(&mut self) {
        if self.transferred {
            return;
        }
        self.transferred = true;
        if let Some(metrics) = self
            .driver
            .common
            .as_deref_mut()
            .and_then(|runtime| runtime.buffer_metrics.as_mut())
        {
            let timing = std::mem::replace(
                &mut self.timing,
                crate::initialization_timing::Timing::disabled(),
            );
            metrics.retain_execution(
                timing.freeze_at(
                    Instant::now(),
                    crate::initialization_timing::ExecutionBoundary::DriverFutureDrop,
                ),
                self.initialization_failed,
            );
        }
    }
}

// The one existing loop borrows its actual Driver. Common constructs its cell
// before polling, so construction frames do not nest inside readiness polling.
#[allow(clippy::too_many_arguments)] // The original loop's owners and deadline remain explicit.
pub(super) async fn run_driver_clock<D, R: raw_carrier::RawBacking>(
    device: D,
    mut socket: carrier::IoOwner<R>,
    driver: &mut Driver,
    setup_deadline: Instant,
    mut requests: Option<CommonControlRequests>,
    shutdown: impl Future<Output = ()> + Send,
    mut observe: impl FnMut(&Driver, u64, bool) -> io::Result<()> + Send,
    mut sample: impl FnMut() -> Instant + Send,
) -> io::Result<LoopCompletion>
where
    D: NativeDevice + Send,
{
    use crate::initialization_timing::{Owner as TimingOwner, Stage as TimingStage, Timing};
    let origin = driver.origin;
    let (timing, initialization_failed) =
        match Timing::try_from_environment(TimingOwner::CommonExecution, origin) {
            Ok(timing) => (timing, false),
            Err(_) => (Timing::disabled(), true),
        };
    let mut execution_owner = DriverExecution {
        driver,
        timing,
        initialization_failed,
        transferred: false,
    };
    let DriverExecution {
        driver,
        timing: execution,
        initialization_failed,
        transferred,
    } = &mut execution_owner;
    let driver = &mut **driver;
    driver.common_runtime()?;
    let services = requests.as_ref().map(|requests| &requests.services);
    driver.install_tunnel_tests(device.layer(), services.map(|s| s.tests.clone()));
    driver.install_remote_meters(services.map(|s| s.meters.clone()));
    driver.install_rate_budget(services.map(|s| s.rate_budget.clone()));
    driver.install_carrier_switch(
        services.map(|s| s.carrier_switch.clone()),
        requests.as_ref().and_then(|req| req.protector.clone()),
        &socket,
    );
    driver.install_device_mtu(
        device.layer(),
        requests.as_ref().and_then(|req| req.device_mtu.clone()),
    );
    let mut device =
        NativeReady::with_interest(device, Interest::READABLE.add(Interest::WRITABLE))?;
    let mut inputs = driver.take_inputs()?;
    driver.counters.loop_input_capacity_bytes = inputs.capacity_bytes();
    // Size the data socket for credit first, so the readback below sees it.
    if let carrier::IoOwner::Udp(socket) = &socket {
        driver.credit_observe_udp(socket)?;
    }
    let requested_receive = driver.credit_requested_receive_buffer();
    // Readback belongs to this retained original socket, never a requested tuple.
    // Diagnostic allocation or getsockopt failure is retained as unavailable.
    if let carrier::IoOwner::Udp(socket) = &socket
        && let Some(metrics) = driver
            .common
            .as_deref_mut()
            .and_then(|runtime| runtime.buffer_metrics.as_mut())
    {
        metrics.observe_udp_socket(socket, requested_receive);
    }
    let ready = sample();
    if ready >= setup_deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original setup deadline before native readiness",
        ));
    }
    tokio::pin!(shutdown);
    execution.measure_result(TimingStage::CommonSnapshot, || {
        observe(driver, clock(origin, ready)?, true)
    })?;
    let mut observed_transaction = driver.transaction_observation();
    let mut native_first = true;
    let mut protocol_timer = protocol_timer::Timer::default();
    let result: io::Result<StopReason> = async {
        loop {
            // Previous-turn receipts must settle before the new sender grant.
            driver.clear_rolling_sender_grant();
            execution.turn();
            if execution
                .measure_future(
                    TimingStage::CommonReceiptProgress,
                    begin_driver_turn(&mut socket, shutdown.as_mut(), |socket| {
                        driver.complete_carrier_io(socket, &mut sample)
                    }),
                )
                .await?
            {
                break Ok(StopReason::Cancelled);
            }
            socket.begin_turn();
            if socket.is_carrier() {
                execution
                    .measure_future(TimingStage::CommonReceiptProgress, async {
                        socket.observe_completions().await;
                        driver.complete_carrier_io(&mut socket, &mut sample)
                    })
                    .await?;
            }
            if !execution.measure_result(TimingStage::CommonDeadlineService, || {
                driver.check_expiry(clock(origin, sample())?)
            })? {
                break Ok(driver
                    .terminal
                    .ok_or_else(|| protocol("terminal expiry missing"))?);
            }
            execution.measure_result(TimingStage::CommonAdmission, || {
                driver.admit_common(|| clock(origin, sample()).map(duration))
            })?;
            // A held switch step waits for its device MTU change, then
            // runs in the same turn (live tuning decision 9).
            if let Some((setter, mtu)) = driver.device_mtu_due() {
                let result = tokio::time::timeout(device_mtu::SET_WAIT, setter.set(mtu))
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "device MTU change timed out",
                        ))
                    });
                driver.device_mtu_done(mtu, result);
                execution.measure_result(TimingStage::CommonAdmission, || {
                    driver.admit_common(|| clock(origin, sample()).map(duration))
                })?;
            }
            let mut instant = sample();
            let mut now = clock(origin, instant)?;
            driver.performance.counters.loop_turns =
                driver.performance.counters.loop_turns.saturating_add(1);
            execution.measure_result(TimingStage::CommonBufferSampling, || {
                driver.sample_common_buffers(now);
                driver.sample_raw_buffers(&mut socket, instant, false);
                Ok::<(), io::Error>(())
            })?;
            if !execution.measure_result(TimingStage::CommonDeadlineService, || {
                driver.check_expiry(now)
            })? {
                break Ok(driver
                    .terminal
                    .ok_or_else(|| protocol("terminal expiry missing"))?);
            }
            now = driver.service_common_protocol_stages(
                now,
                &mut inputs.native,
                execution,
                || {
                    instant = sample();
                    clock(origin, instant)
                },
            )?;
            let completed = driver.report_common_completion(
                || clock(origin, sample()),
                |driver, at| {
                    execution
                        .measure_result(TimingStage::CommonSnapshot, || observe(driver, at, true))
                },
            )?;
            let actual = driver.transaction_observation();
            let mut semantic_observed = false;
            if driver.terminal.is_none()
                && !completed
                && (actual != observed_transaction || driver.observation_dirty())
            {
                let reported = clock(origin, sample())?;
                if !execution.measure_result(TimingStage::CommonDeadlineService, || {
                    driver.check_expiry(reported)
                })? {
                    break Ok(driver
                        .terminal
                        .ok_or_else(|| protocol("terminal expiry missing"))?);
                }
                execution.measure_result(TimingStage::CommonSnapshot, || {
                    observe(driver, reported, true)
                })?;
                semantic_observed = true;
            }
            observed_transaction = actual;
            driver.clear_observation_dirty();
            if let Some(reason) = driver.terminal {
                break Ok(reason);
            }
            if completed || semantic_observed {
                instant = sample();
                now = clock(origin, instant)?;
                if !execution.measure_result(TimingStage::CommonDeadlineService, || {
                    driver.check_expiry(now)
                })? {
                    break Ok(driver
                        .terminal
                        .ok_or_else(|| protocol("terminal expiry missing"))?);
                }
            }
            execution.measure_result(TimingStage::CommonManagement, || {
                driver.service_selected_control(now)?;
                driver.submit_control(now)?;
                driver.service_tunnel_tests(now)?;
                driver.service_remote_meters(now)?;
                driver.service_rate_budget(now)
            })?;
            driver
                .service_carrier_switch(&mut socket, now, instant)
                .await?;
            if let carrier::IoOwner::Udp(udp) = &socket {
                driver.credit_observe_udp(udp)?;
            }
            // Borrow this turn's live waker for inline TLS progress. The batch
            // is synchronous and must never be repeated on a Pending poll.
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(execution.measure_result(TimingStage::CommonSend, || {
                    driver.send_and_retry_native_ingress(
                        &mut socket,
                        &inputs.native,
                        now,
                        instant,
                        cx.waker(),
                        &mut sample,
                    )
                }))
            })
            .await?;
            let native_before = driver.performance.counters.native_write_batch_packets;
            let native_spent = execution
                .measure_future(
                    TimingStage::CommonNativeWrite,
                    driver.flush_native_ready(&mut device, || clock(origin, sample())),
                )
                .await?;
            let native_write_remaining = driver
                .config
                .work
                .native_write_batch
                .saturating_sub(native_spent);
            if let Some(reason) = driver.terminal {
                break Ok(reason);
            }
            if driver.next_report.is_some_and(|at| now >= at) {
                let reported = clock(origin, sample())?;
                execution.measure_result(TimingStage::CommonSnapshot, || {
                    observe(driver, reported, true)
                })?;
                driver.next_report = driver
                    .config
                    .report_interval
                    .map(|interval| add(reported, interval))
                    .transpose()?;
            }
            let (read_native, write_native, interest, wake) =
                execution.measure_result(TimingStage::CommonWakePlanning, || {
                    let read_native = driver.can_admit_native()?;
                    let write_native = !driver.native.is_empty() && now >= driver.native_retry_at;
                    let interest = if read_native && write_native {
                        Interest::READABLE.add(Interest::WRITABLE)
                    } else if write_native {
                        Interest::WRITABLE
                    } else {
                        Interest::READABLE
                    };
                    let mut wake = driver.wake_selected_io(&socket, now)?;
                    if now >= driver.native_retry_at
                        && (native_spent > 0
                            || (driver.native_deliverable()? && driver.native.can_acquire()))
                    {
                        wake.at = wake.at.min(sample());
                    }
                    if let Some(at) = driver.tunnel_test_wake(now) {
                        wake.at = wake.at.min(origin + Duration::from_micros(at));
                    }
                    if let Some(at) = driver.remote_meters_wake() {
                        wake.at = wake.at.min(origin + Duration::from_micros(at));
                    }
                    if let Some(at) = driver.rate_budget_wake() {
                        wake.at = wake.at.min(origin + Duration::from_micros(at));
                    }
                    if let Some(at) = driver.carrier_switch_wake(now) {
                        wake.at = wake.at.min(origin + Duration::from_micros(at));
                    }
                    Ok::<_, io::Error>((read_native, write_native, interest, wake))
                })?;
            let mixed = matches!(
                driver.transaction.current().descriptor().profile(),
                l2tunnel::record_configuration::Profile::Striped { .. }
            );
            let selected = execution
                .measure_selection(
                    wake.at,
                    next_selected(
                        &mut socket,
                        &mut device,
                        shutdown.as_mut(),
                        &mut requests,
                        interest,
                        read_native || write_native,
                        driver.ingress.interest(),
                        wake.wait(mixed.then_some(&mut protocol_timer)),
                        native_first,
                    ),
                    Selected::winner,
                )
                .await;
            match selected {
                Selected::Shutdown => break Ok(StopReason::Cancelled),
                Selected::Request(request) => {
                    driver.performance.counters.request_events =
                        driver.performance.counters.request_events.saturating_add(1);
                    match request {
                        Some(common::Command::Switch(configuration, reply)) => {
                            driver.request_common(clock(origin, sample())?, configuration, reply)?
                        }
                        Some(common::Command::Reuse(request, reply)) => driver
                            .request_connection_reuse(clock(origin, sample())?, request, reply)?,
                        Some(common::Command::Wake) => {}
                        None => requests = None,
                    }
                }
                Selected::Io(event) => match event? {
                    IoEvent::Udp => {
                        native_first = true;
                        if socket.is_maintained() {
                            driver.performance.counters.maintained_ready_events = driver
                                .performance
                                .counters
                                .maintained_ready_events
                                .saturating_add(1);
                        } else if !socket.is_raw() {
                            driver.performance.counters.udp_ready_events = driver
                                .performance
                                .counters
                                .udp_ready_events
                                .saturating_add(1);
                        }
                        let maximum = if socket.receive_ready() {
                            driver.config.work.receive_packets.min(driver.ingress.left)
                        } else {
                            0
                        };
                        let mut batch = 0u64;
                        let mut pressure_check = if matches!(socket, carrier::IoOwner::Udp(_))
                            && driver.config.rolling_ingress.is_some()
                            && driver.config.rolling_work.is_some()
                        {
                            1
                        } else {
                            u64::MAX
                        };
                        for _ in 0..maximum {
                            if !execution
                                .measure_result(TimingStage::CommonDeadlineService, || {
                                    driver.check_expiry(clock(origin, sample())?)
                                })?
                            {
                                break;
                            }
                            driver.ingress.left -= 1;
                            match execution
                                .measure_future(
                                    TimingStage::CommonCarrierReceive,
                                    socket.receive_after_selection(
                                        &mut inputs.datagram,
                                        &mut driver.ingress.observed_udp,
                                    ),
                                )
                                .await
                            {
                                Ok((length, received, framing)) => {
                                    batch += 1;
                                    if socket.is_maintained() {
                                        driver.performance.counters.maintained_batch_records =
                                            driver
                                                .performance
                                                .counters
                                                .maintained_batch_records
                                                .saturating_add(1);
                                        if batch == u64::from(maximum) {
                                            driver
                                                .performance
                                                .counters
                                                .maintained_batch_limit_hits = driver
                                                .performance
                                                .counters
                                                .maintained_batch_limit_hits
                                                .saturating_add(1);
                                        }
                                    } else if !socket.is_raw() {
                                        driver.performance.counters.udp_batch_packets = driver
                                            .performance
                                            .counters
                                            .udp_batch_packets
                                            .saturating_add(1);
                                        if batch == u64::from(maximum) {
                                            driver.performance.counters.udp_batch_limit_hits =
                                                driver
                                                    .performance
                                                    .counters
                                                    .udp_batch_limit_hits
                                                    .saturating_add(1);
                                        }
                                    }
                                    let metadata = socket.final_input_metadata();
                                    let at = sample();
                                    let time = clock(origin, at)?;
                                    if !execution.measure_result(
                                        TimingStage::CommonDeadlineService,
                                        || driver.check_expiry(time),
                                    )? {
                                        if let Some(metadata) = metadata {
                                            socket.commit_final_input(metadata, None)?;
                                        }
                                        break;
                                    }
                                    if length > driver.cover.limits().max_packet_bytes
                                        || (length == 0
                                            && matches!(socket, carrier::IoOwner::Udp(_)))
                                    {
                                        driver.counters.received_packets =
                                            driver.counters.received_packets.saturating_add(1);
                                        driver.counters.rejected_packets =
                                            driver.counters.rejected_packets.saturating_add(1);
                                        if let Some(metadata) = metadata {
                                            socket.commit_final_input(metadata, None)?;
                                        }
                                    } else {
                                        let received_time = received
                                            .map(|original| clock(origin, original))
                                            .transpose()?
                                            .unwrap_or(time);
                                        execution.measure_result(
                                            TimingStage::CommonReceive,
                                            || {
                                                if let Some(metadata) = metadata {
                                                    driver.receive_selected_raw(
                                                        &mut socket,
                                                        &inputs.datagram[..length],
                                                        received_time,
                                                        time,
                                                        received.unwrap_or(at),
                                                        at,
                                                        metadata,
                                                    )
                                                } else if let Some(framing) = framing {
                                                    driver.receive_selected_on_carrier(
                                                        &inputs.datagram[..length],
                                                        received_time,
                                                        time,
                                                        received.unwrap_or(at),
                                                        at,
                                                        framing,
                                                    )
                                                } else {
                                                    driver.receive_selected_with_arrival(
                                                        &inputs.datagram[..length],
                                                        received_time,
                                                        time,
                                                        received.unwrap_or(at),
                                                        at,
                                                    )
                                                }
                                            },
                                        )?;
                                    }
                                }
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                                Err(error) if establish::path_loss(&error) => {
                                    driver.counters.socket_receive_errors =
                                        driver.counters.socket_receive_errors.saturating_add(1);
                                    break;
                                }
                                Err(error) => return Err(error),
                            }
                            if driver.yield_targeted_udp_batch(
                                batch,
                                u64::from(maximum),
                                &mut pressure_check,
                            )? {
                                break;
                            }
                        }
                    }
                    IoEvent::Native(mut ready) => {
                        native_first = false;
                        driver.performance.counters.native_ready_events = driver
                            .performance
                            .counters
                            .native_ready_events
                            .saturating_add(1);
                        if ready.ready().is_writable() && write_native && native_write_remaining > 0
                        {
                            let written =
                                execution.measure_result(TimingStage::CommonNativeWrite, || {
                                    driver.write_native_batch(
                                        &mut ready,
                                        native_write_remaining,
                                        || clock(origin, sample()),
                                    )
                                });
                            if driver
                                .performance
                                .counters
                                .native_write_batch_packets
                                .saturating_sub(native_before)
                                == driver.config.work.native_write_batch as u64
                            {
                                driver.performance.counters.native_write_batch_limit_hits = driver
                                    .performance
                                    .counters
                                    .native_write_batch_limit_hits
                                    .saturating_add(1);
                            }
                            written?;
                        }
                        if ready.ready().is_readable() && read_native {
                            let mut batch = 0u64;
                            for _ in 0..driver.config.work.native_read_batch {
                                let before = driver.performance.counters.native_read_batch_packets;
                                let step =
                                    execution.measure_result(TimingStage::CommonNativeRead, || {
                                        driver.read_native(&mut ready, &mut inputs.native, || {
                                            clock(origin, sample())
                                        })
                                    });
                                batch += driver
                                    .performance
                                    .counters
                                    .native_read_batch_packets
                                    .saturating_sub(before);
                                if batch == driver.config.work.native_read_batch as u64 {
                                    driver.performance.counters.native_read_batch_limit_hits =
                                        driver
                                            .performance
                                            .counters
                                            .native_read_batch_limit_hits
                                            .saturating_add(1);
                                }
                                if !step? {
                                    break;
                                }
                            }
                        }
                    }
                    IoEvent::Work => {}
                    IoEvent::Timer => {
                        driver.performance.counters.timer_events =
                            driver.performance.counters.timer_events.saturating_add(1);
                    }
                },
            }
        }
    }
    .await;
    driver.clear_rolling_sender_grant();
    let metric_stop = sample();
    // Freeze before terminal settlement. Existing buffer export owns the prepaid
    // diagnostic from here. The stack guard handles cancellation before this
    // normal boundary without extending it through later Driver destruction.
    *transferred = true;
    if let Some(metrics) = driver
        .common
        .as_deref_mut()
        .and_then(|runtime| runtime.buffer_metrics.as_mut())
    {
        metrics.retain_execution(
            std::mem::replace(execution, Timing::disabled()).freeze_at(
                metric_stop,
                crate::initialization_timing::ExecutionBoundary::LoopStop,
            ),
            *initialization_failed,
        );
    }
    driver.sample_raw_buffers(&mut socket, metric_stop, true);
    if let Ok(now) = clock(origin, metric_stop) {
        driver.finish_buffer_metrics(now);
    }
    // Retain every already observed Common physical fact before dropping its
    // exact carrier witness, including cancellation before the next work turn.
    // This performs no I/O poll and never replaces an earlier observed error.
    #[cfg(unix)]
    let mut terminal_facts_clear = true;
    let result = if socket.is_carrier() {
        let facts =
            driver.complete_carrier_io_terminal(&mut socket, result.as_ref().err(), &mut sample);
        #[cfg(unix)]
        {
            terminal_facts_clear = facts.is_ok();
        }
        match result {
            Err(error) => Err(error),
            Ok(reason) => facts.map(|()| reason),
        }
    } else {
        result
    };
    #[cfg(all(unix, debug_assertions))]
    if let Err(error) = &result
        && std::env::var_os("L2TUNNEL_MEASURED_TRACE").is_some()
    {
        driver.trace_proxy_peer_close_refusal(
            terminal_facts_clear,
            socket.retained_peer_close(error),
        );
    }
    // A peer may release its maintained owner after its own earlier drain cap.
    // Only an already proved mutual EOF/ACK/physical/join barrier can stop I/O
    // here. Keep the local original cap and return a typed retirement result;
    // the coordinator must synchronously finish the already joined actor.
    #[cfg(unix)]
    let result = match result {
        Err(error) if terminal_facts_clear && socket.retained_peer_close(&error) => {
            match driver.proved_proxy_peer_close_cap().ok().flatten() {
                Some(cap) => {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => Ok(StopReason::Cancelled),
                        () = sleep_until(cap) => {
                            let retired = driver.common.as_deref()
                                .ok_or_else(|| protocol("proxy retirement owner missing"))
                                .and_then(|runtime| driver.observe_proxy_retirement(runtime));
                            if retired.is_err() {
                                Err(error)
                            } else {
                                Ok(StopReason::ProxyRetired)
                            }
                        }
                    }
                }
                None => Err(error),
            }
        }
        other => other,
    };
    if std::env::var_os("L2TUNNEL_TRACE_FAILURE").is_some()
        && let Err(error) = &result
    {
        use std::io::Write;
        // One terminal diagnostic preserves the original cause before the public
        // status reduces it to a portable category. No packet or key is logged.
        let _ = writeln!(
            io::stderr().lock(),
            "Common runtime failure: role={:?} kind={:?} cause={error:?}",
            driver.role(),
            error.kind(),
        );
        if let Ok(observed) = clock(origin, sample()) {
            let _ = driver
                .control
                .write_failure_snapshot(duration(observed), &mut io::stderr().lock());
        }
        // At most two actual retained shared epochs; no payload or per-packet log.
        let state = &driver.transaction;
        for epoch in driver.common_epochs().into_iter().flatten() {
            if let Ok(engine) = state.engine(epoch)
                && let Some((held, service, last_completed)) = engine.earliest_held_ack_service()
            {
                let first = service.first_due_service;
                let _ = writeln!(
                    io::stderr().lock(),
                    "Common held ACK service: role={:?} epoch={} bytes={} held_since_us={} due_us={} expires_us={} last_completed_service_us={:?} first_due_service_us={:?} first_due_service_late_us={:?} blocked={} first_blocked_us={:?} last_blocked_us={:?}",
                    driver.role(),
                    epoch.0,
                    held.bytes,
                    held.first_created.as_micros(),
                    held.deadline.as_micros(),
                    held.expires.as_micros(),
                    last_completed.map(|at| at.as_micros()),
                    first.map(|at| at.as_micros()),
                    first.map(|at| at.saturating_sub(held.deadline).as_micros()),
                    service.blocked,
                    service.first_blocked.map(|at| at.as_micros()),
                    service.last_blocked.map(|at| at.as_micros()),
                );
            }
            if let Ok(engine) = state.engine(epoch)
                && let Some(snapshot) = engine.rolling_expiry_snapshot()
            {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Common Rolling lifetime failure: role={:?} epoch={} snapshot={snapshot:?}",
                    driver.role(),
                    epoch.0,
                );
            }
            if let Ok(engine) = state.engine(epoch)
                && let Some(snapshot) = engine.compact_retry_failure_snapshot()
            {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Common CompactARQ retry failure: role={:?} epoch={} snapshot={snapshot:?}",
                    driver.role(),
                    epoch.0,
                );
            }
        }
    }
    let now = clock(origin, sample()).unwrap_or(u64::MAX);
    let reason = match &result {
        Ok(reason) => *reason,
        Err(error) => driver.terminal.unwrap_or(
            if error.get_ref().is_some_and(|cause| cause.is::<Exhausted>()) {
                StopReason::CounterExhausted
            } else if error
                .get_ref()
                .is_some_and(|cause| cause.is::<control_owner::LivenessExpired>())
            {
                StopReason::PeerTimeout
            } else if error.kind() == io::ErrorKind::InvalidData {
                StopReason::Protocol
            } else {
                StopReason::Io(error.kind())
            },
        ),
    };
    driver.terminal = Some(reason);
    if let Some(common) = &mut driver.common {
        if let Some(request) = common.request.take() {
            let _ = request.reply.send(Err(SwitchError::Closed));
        }
        if let Some((reply, _)) = common.completion.take() {
            let _ = reply.send(Err(SwitchError::Closed));
        }
    }
    observe(driver, now, false)?;
    result.map(|reason| LoopCompletion { reason, at: now })
}

// One already bounded canonical request or native readiness guard, with no
// new queue, allocation or independent I/O owner.
#[allow(clippy::large_enum_variant)]
pub(super) enum Selected<'a, D: NativeDevice> {
    Shutdown,
    Request(Option<common::Command>),
    Io(io::Result<IoEvent<'a, D>>),
}
impl<D: NativeDevice> Selected<'_, D> {
    pub(super) fn winner(&self) -> crate::initialization_timing::SelectionWinner {
        use crate::initialization_timing::SelectionWinner as Winner;
        match self {
            Self::Shutdown => Winner::Shutdown,
            Self::Request(_) => Winner::Request,
            Self::Io(Ok(IoEvent::Udp)) => Winner::Carrier,
            Self::Io(Ok(IoEvent::Native(_))) => Winner::Native,
            Self::Io(Ok(IoEvent::Timer)) => Winner::Timer,
            Self::Io(Ok(IoEvent::Work)) => Winner::Work,
            Self::Io(Err(_)) => Winner::IoError,
        }
    }
}
// Preserve the original outer bias and nested I/O alternation. The observer
// wraps only selection; selected event handlers keep their original ordering.
#[allow(clippy::too_many_arguments)] // Preserve the original explicit owners and selection inputs.
pub(super) async fn next_selected<
    'a,
    D: NativeDevice,
    R: raw_carrier::RawBacking,
    S: Future<Output = ()> + ?Sized,
>(
    socket: &mut carrier::IoOwner<R>,
    device: &'a mut NativeReady<D>,
    shutdown: std::pin::Pin<&mut S>,
    requests: &mut Option<CommonControlRequests>,
    interest: Interest,
    native: bool,
    udp: ReceiveInterest,
    wake: impl Future<Output = bool>,
    native_first: bool,
) -> Selected<'a, D> {
    tokio::select! {
        biased;
        () = shutdown => Selected::Shutdown,
        request = async { requests.as_mut()?.receiver.recv().await }, if requests.is_some() => Selected::Request(request),
        event = next_io(socket,device,interest,native,udp,wake,native_first) => Selected::Io(event),
    }
}

// A runnable protocol job is distinct from an idle timer. It still yields once
// at the lowest I/O priority before the next normally bounded driver turn.
#[derive(Clone, Copy, Debug)]
pub(super) struct SelectedWake {
    pub(super) at: Instant,
    pub(super) work_ready: bool,
}
impl SelectedWake {
    #[cfg(all(test, unix))]
    pub(super) fn timer(at: Instant) -> Self {
        Self {
            at,
            work_ready: false,
        }
    }
    pub(super) async fn wait(self, precise: Option<&mut protocol_timer::Timer>) -> bool {
        if self.work_ready {
            tokio::task::yield_now().await;
        } else if let Some(timer) = precise {
            timer.wait_until(self.at).await;
        } else {
            sleep_until(self.at).await;
        }
        self.work_ready
    }
}

pub(super) enum IoEvent<'a, D: NativeDevice> {
    Udp,
    Native(NativeGuard<'a, D>),
    Timer,
    Work,
}

// The caller polls shutdown and control first. Alternate ready I/O priorities so
// elapsed receive work cannot renew UDP's quota ahead of every native read.
pub(super) async fn next_io<'a, D: NativeDevice, R: raw_carrier::RawBacking>(
    socket: &mut carrier::IoOwner<R>,
    device: &'a mut NativeReady<D>,
    interest: Interest,
    native: bool,
    udp: ReceiveInterest,
    wake: impl Future<Output = bool>,
    native_first: bool,
) -> io::Result<IoEvent<'a, D>> {
    let carrier = async {
        match udp {
            ReceiveInterest::ObservedUdp => Ok(()),
            ReceiveInterest::Poll => socket.ready(true).await,
            ReceiveInterest::Disabled => socket.ready(false).await,
        }
    };
    if native_first {
        tokio::select! {
            biased;
            ready = device.ready_mut(interest), if native => ready.map(IoEvent::Native),
            ready = carrier => ready.map(|()| IoEvent::Udp),
            work = wake => Ok(if work { IoEvent::Work } else { IoEvent::Timer }),
        }
    } else {
        tokio::select! {
            biased;
            ready = carrier => ready.map(|()| IoEvent::Udp),
            ready = device.ready_mut(interest), if native => ready.map(IoEvent::Native),
            work = wake => Ok(if work { IoEvent::Work } else { IoEvent::Timer }),
        }
    }
}

// Keep the existing cooperative yield, but settle an already retained whole
// receipt before handing execution to unrelated tasks. This callback performs
// no I/O: normal identity, Research ordering, fresh-time and failure checks stay
// with Driver::complete_carrier_io. Cancellation wins before settlement, and is
// polled again after yielding before the caller can start any new I/O.
pub(super) async fn begin_driver_turn<
    R: raw_carrier::RawBacking,
    S: Future<Output = ()> + ?Sized,
>(
    socket: &mut carrier::IoOwner<R>,
    mut shutdown: std::pin::Pin<&mut S>,
    settle: impl FnOnce(&mut carrier::IoOwner<R>) -> io::Result<()>,
) -> io::Result<bool> {
    if std::future::poll_fn(|cx| std::task::Poll::Ready(shutdown.as_mut().poll(cx).is_ready()))
        .await
    {
        return Ok(true);
    }
    if socket.is_maintained() {
        if socket.maintained_receipt_ready() {
            settle(socket)?;
        }
        // Bounded maintained turns still allow their driver and writer tasks
        // to run; readiness facts do not authorize another unbounded work turn.
        tokio::task::yield_now().await;
        return Ok(std::future::poll_fn(|cx| {
            std::task::Poll::Ready(shutdown.as_mut().poll(cx).is_ready())
        })
        .await);
    }
    Ok(false)
}
