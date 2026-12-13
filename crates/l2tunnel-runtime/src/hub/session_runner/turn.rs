//! Common runner scheduling and control. Carrier-specific work such as retained
//! UDP sends, QUIC output permits, and packet ACK deadlines stays in the owner.
use super::*;

impl ControlRpcState {
    pub(super) fn begin_turn(
        &mut self,
        now: u64,
        pipeline: &mut HubSessionPipeline,
        can_generate: bool,
    ) -> Option<HubSessionExitReason> {
        if let Some(reason) = self.check_session(now, pipeline) {
            return Some(reason);
        }
        if can_generate {
            self.drive_speed_generators(now, pipeline);
        }
        None
    }

    pub(super) fn wait_duration(&self, now: u64, pipeline: &HubSessionPipeline) -> Duration {
        const MAX_IDLE: Duration = Duration::from_millis(250);
        if self.has_active_generator() {
            Duration::from_micros(500)
        } else {
            pipeline
                .next_wait_duration(now)
                .unwrap_or(MAX_IDLE)
                .min(MAX_IDLE)
        }
    }

    pub(super) fn telemetry_due(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.last_telemetry_us) < 50_000 {
            return false;
        }
        self.last_telemetry_us = now;
        true
    }

    pub(super) fn command(
        &mut self,
        now: u64,
        cmd: HubClientCommand,
        pipeline: &mut HubSessionPipeline,
        pending_bind: Option<&mut Option<SocketAddr>>,
    ) {
        let mut pending = pending_bind;
        self.handle_client_cmd(now, cmd, pipeline, &mut |bind| {
            let slot = pending
                .as_deref_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "roam is UDP-only"))?;
            *slot = Some(bind);
            Ok(())
        });
    }

    pub(super) fn publish_events(
        &mut self,
        now: u64,
        pipeline: &mut HubSessionPipeline,
        events: &mut Vec<HubPipelineEvent>,
        telemetry: &SharedPeerTelemetry,
        switch: &mut dyn FnMut(Appearance) -> bool,
    ) {
        if events.is_empty() {
            return;
        }
        // Another executor may resume the caller as soon as handle_event
        // completes a oneshot. Publish the confirmed state before that reply.
        telemetry.update(pipeline.metrics(), pipeline.negotiated());
        // Only a fresh, successful application reaches this publication.
        // Duplicate requests replay the answer without charging another switch.
        let mut apply = |appearance| {
            if !switch(appearance) {
                return false;
            }
            telemetry.cover_committed(appearance);
            true
        };
        for event in events.drain(..) {
            self.handle_event(now, event, pipeline, &mut apply);
        }
    }
}

// Closing an optional command channel does not terminate a data session.
// Disable that select branch to avoid starving the device with ready EOFs.
pub(super) async fn next_command(
    rx: Option<&mut mpsc::Receiver<HubClientCommand>>,
) -> HubClientCommand {
    if let Some(rx) = rx
        && let Some(cmd) = rx.recv().await
    {
        return cmd;
    }
    std::future::pending().await
}

// Only a true signal requests shutdown. Keep the existing select order,
// including the biased listener cases, and ignore a closed false watch.
pub(super) async fn signaled(rx: Option<&mut watch::Receiver<bool>>) {
    if let Some(rx) = rx
        && rx.wait_for(|stop| *stop).await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

// An owner can signal shutdown and drop the port in a single poll. Resolve
// the two ready branches consistently without biasing traffic selection.
pub(super) fn port_closed(shutdown: &watch::Receiver<bool>) -> HubSessionExitReason {
    if *shutdown.borrow() {
        HubSessionExitReason::Shutdown
    } else {
        HubSessionExitReason::DeviceClosed
    }
}
