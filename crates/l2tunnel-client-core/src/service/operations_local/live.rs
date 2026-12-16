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

    pub(super) async fn change_live(&self, action: &OperationAction) -> OperationReply {
        let owner = self.0.lock().backend.clone();
        if let Some(backend @ ObservedBackend::HubClient(hub)) = owner.as_ref() {
            return hub
                .apply_change(action, || self.live_success(backend))
                .await
                .unwrap_or_else(|code| self.reply(false, code));
        }
        match action {
            OperationAction::RateBudgetSet {
                send_rate,
                receive_rate,
            } => self.set_live_rates(owner, *send_rate, *receive_rate).await,
            OperationAction::CarrierSwitch { target } => {
                self.switch_live_carrier(owner, target).await
            }
            OperationAction::TuningSwitch {
                request_key,
                setting,
            } => self.switch_tuning(owner, *request_key, setting),
            _ => self.reply(false, "unsupported"),
        }
    }

    async fn set_live_rates(
        &self,
        owner: Option<ObservedBackend>,
        send: u64,
        receive: u64,
    ) -> OperationReply {
        let Some(backend) = owner else {
            return self.reply(false, "not_running");
        };
        let result = match &backend {
            ObservedBackend::SecureUdpCommon(common) => common
                .switcher
                .set_rate_budget(send, receive)
                .await
                .map(|_| ())
                .map_err(|error| match error {
                    RateBudgetError::InvalidRate => "invalid_rate",
                    RateBudgetError::Busy => "busy",
                    RateBudgetError::Timeout => "peer_timeout",
                    RateBudgetError::OutcomeUnknown => "outcome_unknown",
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

    async fn switch_live_carrier(
        &self,
        owner: Option<ObservedBackend>,
        target: &str,
    ) -> OperationReply {
        // Preserve Common's error order, including for idle sessions.
        let Some(parsed) = CarrierTarget::parse(target) else {
            return self.reply(false, "invalid_target");
        };
        let Some(backend) = owner else {
            return self.reply(false, "not_running");
        };
        let view = match &backend {
            ObservedBackend::SecureUdpCommon(common) => common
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

    fn switch_tuning(
        &self,
        backend: Option<ObservedBackend>,
        request_key: u64,
        setting: &local::TuningSetting,
    ) -> OperationReply {
        let Some(key) = RequestKey::new(request_key) else {
            return self.reply(false, "invalid_request_key");
        };
        let Some(ObservedBackend::SecureUdpCommon(common)) = backend else {
            return self.reply(false, "closed");
        };
        let configuration = match Self::tuning_target(common.frame(), setting) {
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
