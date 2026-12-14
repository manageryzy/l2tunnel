//! Common proxy policy, initial observations and terminal publication.
use super::*;
use crate::secure_udp::common_transaction_profile::Profile;
use l2tunnel_core::ConfigDigest;
use l2tunnel_runtime::secure_udp::{member, transport};

// Validate at the carrier's existing setup stage. Defer channel creation
// until both authentication and attachment have succeeded.
pub(super) enum Policy<'a> {
    Fixed(&'a runtime::Config, ConfigDigest),
    Measured(&'a runtime::measured::Config, ConfigDigest),
}

pub(super) enum Controller<'a> {
    Fixed(&'a runtime::Config, runtime::Control),
    Measured(&'a runtime::measured::Config, runtime::measured::Control),
}

impl<'a> Policy<'a> {
    pub(super) fn select(profile: &'a Profile, missing: &'static str) -> io::Result<Self> {
        let fixed = profile
            .proxy_config()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, missing))?;
        Ok(match profile.proxy_measured_config() {
            Some(config) => {
                Self::Measured(config, runtime::measured::session_config(config)?.digest)
            }
            None => Self::Fixed(fixed, runtime::session_config(fixed)?.digest),
        })
    }

    pub(super) fn bind(self, frame: ProxyCommonFrame) -> (Arc<Backend>, Controller<'a>) {
        match self {
            Self::Fixed(config, digest) => {
                let (backend, control) = fixed(config, digest, frame);
                (backend, Controller::Fixed(config, control))
            }
            Self::Measured(config, digest) => {
                let (handle, control) = crate::proxy_measured::control_channel();
                let backend = Backend::common_measured(handle, digest, &config.fixed, frame);
                (Arc::new(backend), Controller::Measured(config, control))
            }
        }
    }
}

pub(super) fn fixed(
    config: &runtime::Config,
    digest: ConfigDigest,
    frame: ProxyCommonFrame,
) -> (Arc<Backend>, runtime::Control) {
    let (handle, control) = crate::proxy::control_channel();
    (
        Arc::new(Backend::common(handle, digest, config, frame)),
        control,
    )
}

// H0 is the offline request. H1 and the carrier binding come from the
// completed authentication. Installation and counters require a driver sample.
pub(super) fn frame(
    profile: &Profile,
    requested_configuration: l2tunnel_security::ConfigDigest,
    requested_carrier: [u8; 32],
    info: &member::Info,
    graceful_close: bool,
) -> io::Result<ProxyCommonFrame> {
    Ok(ProxyCommonFrame {
        requested_configuration,
        effective_configuration: l2tunnel_security::ConfigDigest(info.authenticated.configuration),
        requested_carrier,
        effective_carrier: info.authenticated.carrier,
        requested_cover: profile.settings().cover.appearance,
        effective_cover: None,
        compact_wire: Some(
            crate::secure_udp::common_status::CompactWireStatus::observe(
                profile.compact_wire(),
                None,
            )?,
        ),
        maintained_request: profile
            .maintained_settings()
            .map(|settings| settings.request(profile.connection()))
            .transpose()?,
        maintained: None,
        local_addr: info.local_addr,
        peer_addr: info.peer_addr,
        installed: false,
        running: false,
        epoch: None,
        liveness: Default::default(),
        hot_switch: false,
        socket_accepted_packets: 0,
        socket_accepted_ip_bytes: 0,
        graceful_close,
    })
}

pub(super) struct Session {
    backend: Arc<Backend>,
    shared: Arc<Shared>,
    generation: OperationId,
}

impl Session {
    pub(super) fn new(backend: Arc<Backend>, shared: &Arc<Shared>, accepted: Accepted) -> Self {
        Self {
            backend,
            shared: shared.clone(),
            generation: accepted.operation,
        }
    }

    pub(super) fn observe(&self) -> impl Fn(&transport::CommonSnapshot) + use<> {
        let sink = self.backend.clone();
        let shared = self.shared.clone();
        move |snapshot| {
            sink.observe_common(snapshot);
            shared.changed();
        }
    }

    pub(super) fn active(
        self,
        driver: impl std::future::Future<Output = io::Result<runtime::CloseReport>> + Send + 'static,
    ) -> Active {
        let observed = self.backend.clone();
        let runtime = Box::pin(async move {
            let result = driver.await;
            observed.finished(&result);
            result.map(|_| ())
        });
        Active {
            runtime,
            backend: ObservedBackend::Proxy(self.backend),
            generation: self.generation,
        }
    }
}
