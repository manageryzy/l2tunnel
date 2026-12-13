//! Server session listing and point-to-point session replacement.
use super::*;
use crate::local::{Role, SessionState};

impl Handle {
    /// Read the role, generation and backend together before projecting rows.
    pub(super) fn sessions(&self) -> Result<Vec<SessionState>, SubmitError> {
        let (generation, common, connected_at, profile) = {
            let state = self.0.lock();
            if state.plan.as_ref().map(Prepared::role) != Some(Role::Server) {
                return Err(SubmitError::Unsupported);
            }
            let Some(generation) = state
                .snapshot
                .generation
                .filter(|_| state.snapshot.phase == Phase::Connected)
            else {
                return Ok(Vec::new());
            };
            let profile = state.profile.clone();
            let common = match &state.backend {
                Some(ObservedBackend::HubServer(hub)) => {
                    let hub = Arc::clone(hub);
                    drop(state);
                    return Ok(hub.sessions_view(profile));
                }
                Some(ObservedBackend::SecureUdpCommon(common)) => Some(Arc::clone(common)),
                Some(ObservedBackend::Proxy(_)) => None,
                Some(ObservedBackend::HubClient(_)) => return Err(SubmitError::Unsupported),
                None => return Ok(Vec::new()),
            };
            (generation, common, state.connected_at, profile)
        };
        let frame = common.map(|backend| backend.frame());
        let status = frame.as_ref().and_then(|frame| frame.status().ok());
        let wire = status
            .as_ref()
            .filter(|status| status.running && status.terminal.is_none())
            .and_then(|_| {
                metrics_local::shared_wire(frame.as_ref()?.runtime.as_ref()?.meters.as_deref())
            });
        let peer = status.map(|status| status.peer);
        let member = profile.as_ref().and_then(|name| {
            let entry = self.profiles()?.get(name).ok()??;
            let path = entry.document.options.get("--allow-key")?;
            crate::local::keys::inspect("--allow-key", path)?.public
        });
        Ok(vec![SessionState {
            generation: generation.value(),
            peer,
            connected_ms: connected_at
                .map(|at| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)),
            member,
            profile,
            sent_bytes: wire.map(|wire| wire.sent_bytes),
            // accepted_bytes counts outbound carrier acceptance.
            received_bytes: None,
        }])
    }
    /// End the live point-to-point server session and listen again with the same plan.
    pub fn kick(&self, key: RequestKey) -> Result<Accepted, SubmitError> {
        let state = self.0.lock();
        if key.0 <= state.last_key {
            return self.submit_locked(state, Fingerprint::Kick, Command::Disconnect, key);
        }
        let plan = state.plan.clone().ok_or(SubmitError::State)?;
        if plan.role() != Role::Server
            || matches!(plan.data.endpoint, prepared::Endpoint::HubServer)
            || matches!(state.backend, Some(ObservedBackend::HubServer(_)))
        {
            return Err(SubmitError::Unsupported);
        }
        if state.backend.is_none() {
            return Err(SubmitError::State);
        }
        self.submit_locked(state, Fingerprint::Kick, Command::Reconnect(plan), key)
    }
}
