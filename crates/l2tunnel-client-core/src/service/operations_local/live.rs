//! Live commands pin the selected backend across peer acknowledgement.
//! Never attach the status of a replacement to an older completion.
use super::*;
use l2tunnel_runtime::secure_udp::transport::{CarrierSwitchError, CarrierTarget, RateBudgetError};

impl Handle {
    pub(in crate::service) fn live_success(&self, backend: &ObservedBackend) -> OperationReply {
        let status = self.service_status();
        let current = self.0.lock();
        let unchanged = match (backend, current.backend.as_ref()) {
            (ObservedBackend::SecureUdpCommon(a), Some(ObservedBackend::SecureUdpCommon(b))) => {
                Arc::ptr_eq(a, b)
            }
            (ObservedBackend::HubClient(a), Some(ObservedBackend::HubClient(b))) => {
                Arc::ptr_eq(a, b)
            }
            _ => false,
        };
        drop(current);
        if !unchanged {
            return self.reply(false, "session_changed");
        }
        OperationReply {
            status: Some(status),
            ..self.reply(true, "ok")
        }
    }

    pub(super) async fn set_live_rates(&self, send: u64, receive: u64) -> OperationReply {
        let Some(backend) = self.0.lock().backend.clone() else {
            return self.reply(false, "not_running");
        };
        let result = match &backend {
            ObservedBackend::HubClient(hub) => hub
                .commands()
                .set_rate_budget(send, receive)
                .await
                .map(|_| ()),
            ObservedBackend::SecureUdpCommon(common) => common
                .switcher
                .set_rate_budget(send, receive)
                .await
                .map(|_| ())
                .map_err(|error| match error {
                    RateBudgetError::InvalidRate => "invalid_rate",
                    RateBudgetError::Busy => "busy",
                    RateBudgetError::Timeout => "peer_timeout",
                    RateBudgetError::PeerRefused => "peer_refused",
                    RateBudgetError::Malformed => "peer_malformed",
                    RateBudgetError::Closed => "not_running",
                }),
            _ => Err("unsupported"),
        };
        match result {
            Ok(()) => self.live_success(&backend),
            Err(code) => self.reply(false, code),
        }
    }

    pub(super) async fn switch_live_carrier(&self, target: &str) -> OperationReply {
        let backend = self.0.lock().backend.clone();
        // Hub resolves the target against its own live offer. Preserve the
        // Common parser's error order for other backends and idle sessions.
        let parsed = CarrierTarget::parse(target);
        if parsed.is_none() && !matches!(backend, Some(ObservedBackend::HubClient(_))) {
            return self.reply(false, "invalid_target");
        }
        let Some(backend) = backend else {
            return self.reply(false, "not_running");
        };
        let view = match (&backend, parsed) {
            (ObservedBackend::HubClient(hub), _) => hub
                .commands()
                .switch_carrier(target)
                .await
                .map(|()| Some(hub.carrier_switch_view())),
            (ObservedBackend::SecureUdpCommon(common), Some(parsed)) => common
                .switcher
                .switch_carrier(parsed)
                .await
                .map(|_| self.carrier_switch_view().ok())
                .map_err(|error| match error {
                    CarrierSwitchError::UnsupportedCarrier => "unsupported_carrier",
                    CarrierSwitchError::NotCoordinator => "not_coordinator",
                    CarrierSwitchError::Busy => "busy",
                    CarrierSwitchError::BindFailed => "bind_failed",
                    CarrierSwitchError::ProbeFailed => "probe_failed",
                    CarrierSwitchError::Timeout => "peer_timeout",
                    CarrierSwitchError::PeerRefused => "peer_refused",
                    CarrierSwitchError::Malformed => "peer_malformed",
                    CarrierSwitchError::Closed => "not_running",
                }),
            _ => Err("unsupported"),
        };
        match view {
            Ok(view) => {
                let mut response = self.live_success(&backend);
                if response.ok {
                    response.carrier_switch = view.map(Box::new);
                }
                response
            }
            Err(code) => self.reply(false, code),
        }
    }

    pub(super) async fn switch_tuning(
        &self,
        request_key: u64,
        setting: local::TuningSetting,
    ) -> OperationReply {
        let backend = self.0.lock().backend.clone();
        if let Some(backend @ ObservedBackend::HubClient(hub)) = backend.as_ref() {
            if let Err(code) = hub.commands().apply_tuning(&setting).await {
                return self.reply(false, code);
            }
            let mut response = self.live_success(backend);
            if response.ok {
                response.tuning = Some(Box::new(hub.tuning_view()));
            }
            return response;
        }
        let Some(key) = RequestKey::new(request_key) else {
            return self.reply(false, "invalid_request_key");
        };
        let Some(ObservedBackend::SecureUdpCommon(common)) = backend else {
            return self.reply(false, "closed");
        };
        let configuration = match Self::tuning_target(common.frame(), &setting) {
            Ok(value) => value,
            Err(code) => return self.reply(false, code),
        };
        let state = self.0.lock();
        if !matches!(&state.backend,Some(ObservedBackend::SecureUdpCommon(active)) if Arc::ptr_eq(active,&common))
        {
            drop(state);
            return self.reply(false, "session_changed");
        }
        self.accepted(self.submit_locked(
            state,
            Fingerprint::Common(configuration),
            Command::Common(configuration),
            key,
        ))
    }
}
