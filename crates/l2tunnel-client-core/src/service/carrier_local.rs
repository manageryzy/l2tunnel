//! Local API live in-session carrier / UDP cover switching view (`DGUI-14`).
use super::{Handle, ObservedBackend};
use crate::carriers::CoverSession;
use crate::local::{CarrierSwitchView, Role};

impl Handle {
    /// Current effective carrier/cover and selectable live switch targets.
    pub(super) fn carrier_switch_view(&self) -> Result<CarrierSwitchView, &'static str> {
        let (frame, role, obfs) = {
            let state = self.0.lock();
            if let Some(ObservedBackend::HubClient(hub)) = &state.backend {
                return Ok(hub.carrier_switch_view());
            }
            if matches!(state.backend, Some(ObservedBackend::HubServer(_))) {
                return Err("unsupported");
            }
            let role = state
                .plan
                .as_ref()
                .map_or(Role::Unconfigured, super::Prepared::role);
            let snapshot = Self::snapshot_locked(&state);
            let frame = match snapshot.runtime {
                Some(super::Observation::SecureUdpCommon(frame)) => *frame,
                Some(
                    super::Observation::Proxy(_)
                    | super::Observation::HubClient(_)
                    | super::Observation::HubServer(_),
                ) => return Err("unsupported"),
                None => return Err("not_running"),
            };
            if !matches!(state.backend, Some(ObservedBackend::SecureUdpCommon(_))) {
                return Err("not_running");
            }
            (
                frame,
                role,
                state
                    .plan
                    .as_ref()
                    .is_some_and(|p| p.hardening.udp_obfs.is_some()),
            )
        };
        let status = frame.status().map_err(|_| "status_unavailable")?;
        let is_udp = status.maintained_carrier.is_none()
            && status.raw_carrier.is_none()
            && status.original_carrier.is_none();
        let current_carrier = if is_udp && obfs {
            "udp-obfs".to_owned()
        } else if is_udp {
            "udp".to_owned()
        } else {
            status.carrier.clone()
        };
        let current_cover = is_udp.then(|| status.carrier.clone());
        let switches = frame
            .runtime
            .as_ref()
            .and_then(|rt| rt.carrier_switch)
            .map_or(0, |cs| cs.switches);

        let session = if role == Role::Server {
            CoverSession::CommonServer
        } else if is_udp {
            CoverSession::CommonClient
        } else {
            CoverSession::Reconnect
        };

        Ok(CarrierSwitchView {
            current_carrier,
            current_cover,
            local: status.local,
            peer: status.peer,
            switches,
            choices: session.choices(),
        })
    }
}
