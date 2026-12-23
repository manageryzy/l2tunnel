use super::*;
use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls};
use l2tunnel_device::{PacketDevice, PacketLayer};
use std::{net::SocketAddr, time::Duration};
pub(super) type Device = Box<dyn PacketDevice<Error = io::Error> + Send>;
/// Fresh attachment provider. The service calls it only after authentication.
/// It must do finite nonblocking work, retain all owners in the returned device,
/// and bound its trusted captures. No hidden tasks or asynchronous cancellation
/// are implied by this synchronous provider.
#[derive(Clone)]
pub struct Attachment {
    layer: PacketLayer,
    open: Open,
    // Sets the device MTU around live inner-size switches.
    device_mtu: Option<Arc<dyn super::device_mtu::DeviceMtuHost>>,
}
#[cfg(windows)]
type Opening = Pin<Box<dyn Future<Output = io::Result<crate::native::Native>> + Send>>;

#[derive(Clone)]
enum Open {
    #[cfg(unix)]
    Hosted(Arc<HostedHub>),
    #[cfg(windows)]
    Deferred(Arc<dyn Fn() -> Opening + Send + Sync>),
    Packet(Arc<dyn Fn() -> io::Result<Device> + Send + Sync>),
    #[cfg(unix)]
    Readable(Arc<dyn Fn() -> io::Result<crate::native::Native> + Send + Sync>),
}
#[cfg(unix)]
pub(super) struct HostedHub {
    pub(super) lookup: Option<super::HubLookup>,
    pub(super) ready: tokio::sync::watch::Receiver<bool>,
    pub(super) device: Arc<tokio::sync::Mutex<crate::hub_config::HubAttachment>>,
    pub(super) connection: crate::hub_config::HubConnectionPlan,
    pub(super) protector: Option<l2tunnel_runtime::hub::HubSocketProtector>,
}

impl Attachment {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn open(&self) -> io::Result<Device> {
        match &self.open {
            #[cfg(unix)]
            Open::Hosted(_) => Err(io::Error::other("Hub device already attached")),
            Open::Packet(open) => open(),
            #[cfg(windows)]
            Open::Deferred(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "asynchronous attachment requires a Common owner",
            )),
            #[cfg(unix)]
            Open::Readable(open) => Ok(Box::new(open()?)),
        }
    }
    /// Fresh readiness-capable owner; absent for a plain packet provider.
    #[cfg(unix)]
    pub(super) fn open_readable(&self) -> io::Result<crate::native::Native> {
        match &self.open {
            Open::Readable(open) => open(),
            Open::Packet(_) | Open::Hosted(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "attachment has no readiness descriptor",
            )),
        }
    }
    /// Native attachment accepted by the current platform's runtime boundary.
    pub(super) fn open_native(&self) -> io::Result<crate::native::Native> {
        #[cfg(unix)]
        {
            self.open_readable()
        }
        #[cfg(not(unix))]
        {
            self.open().map(crate::native::Native::new)
        }
    }
    fn readable_kind(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self.open, Open::Readable(_))
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
    /// Bind a layer and a factory of devices that expose a readiness
    /// descriptor. Every backend accepts it; the swift backend requires it.
    #[cfg(unix)]
    pub fn readable(
        layer: PacketLayer,
        open: impl Fn() -> io::Result<crate::native::Native> + Send + Sync + 'static,
    ) -> Self {
        Self {
            layer,
            open: Open::Readable(Arc::new(open)),
            device_mtu: None,
        }
    }
    /// Bind a cancellable Windows native setup future. Its owner must join
    /// outstanding OS work and release an unclaimed device when dropped.
    #[cfg(windows)]
    pub fn deferred_native<F>(
        layer: PacketLayer,
        open: impl Fn() -> F + Send + Sync + 'static,
    ) -> Self
    where
        F: Future<Output = io::Result<crate::native::Native>> + Send + 'static,
    {
        Self {
            layer,
            open: Open::Deferred(Arc::new(move || Box::pin(open()))),
            device_mtu: None,
        }
    }

    /// Bind an advertised layer and a fresh-owner factory; does not invoke it.
    pub fn new(
        layer: PacketLayer,
        open: impl Fn() -> io::Result<Device> + Send + Sync + 'static,
    ) -> Self {
        Self {
            layer,
            open: Open::Packet(Arc::new(open)),
            device_mtu: None,
        }
    }
    /// Let live-tuned sessions on this device set its MTU around inner-size
    /// switches (docs/modules/live-tuning.md, decisions 2 and 9).
    #[must_use]
    pub fn with_device_mtu(mut self, host: Arc<dyn super::device_mtu::DeviceMtuHost>) -> Self {
        self.device_mtu = Some(host);
        self
    }
    pub(super) fn device_mtu(&self) -> Option<&Arc<dyn super::device_mtu::DeviceMtuHost>> {
        self.device_mtu.as_ref()
    }
}
/// Already parsed client credentials and fixed original endpoint.
pub struct Client {
    /// Fixed remote socket address.
    pub remote: SocketAddr,
    /// Maintained TLS verifier configuration.
    pub tls: ClientTls,
    /// Certificate verification name; public SNI is configured separately in tls.
    pub server_name: String,
    /// Existing authenticated member key, retained without serialization or Debug.
    pub member: Arc<MemberKey>,
}
/// Already parsed server credentials and fixed listen address.
pub struct Server {
    /// Original listener address; port zero is permitted for an owned test listener.
    pub listen: SocketAddr,
    /// Maintained TLS server configuration.
    pub tls: ServerTls,
    /// Existing bounded member allowlist.
    pub members: MemberAllowlist,
}
pub(super) enum Endpoint {
    SecureClient(crate::secure_udp::credentials::Client),
    SecureServer(Box<SecureServer>),
    #[cfg(any(unix, windows))]
    CommonCarrierClient {
        outer: Client,
        inner: crate::secure_udp::credentials::Client,
    },
    #[cfg(any(unix, windows))]
    CommonCarrierServer(Box<CommonCarrierServer>),
    #[cfg(unix)]
    CommonRawClient {
        outer: Client,
        inner: crate::secure_udp::credentials::Client,
    },
    #[cfg(unix)]
    CommonRawServer(Box<CommonRawServer>),
    #[cfg(any(unix, windows))]
    CommonMaintainedClient {
        outer: crate::secure_udp::maintained::Client,
        inner: crate::secure_udp::credentials::Client,
    },
    #[cfg(any(unix, windows))]
    CommonMaintainedServer(Box<CommonMaintainedServer>),
    /// Multi-client Hub v2 client endpoint.
    HubClient,
    /// Multi-client Hub v2 server endpoint.
    HubServer,
}
pub(super) struct SecureServer {
    pub credentials: crate::secure_udp::credentials::Server,
    pub admission: Arc<tokio::sync::Mutex<Option<crate::secure_udp::Server>>>,
}
#[cfg(any(unix, windows))]
pub(super) struct CommonCarrierServer {
    pub outer: Server,
    pub inner: crate::secure_udp::credentials::Server,
    // A quarantine is bound to one actual TLS proof. A new outer connection
    // replaces it; this is not retained-session recovery across fresh TLS.
    pub admission: tokio::sync::Mutex<
        Option<l2tunnel_runtime::secure_udp::establish::carrier::InitialServerAdmission>,
    >,
}
#[cfg(unix)]
pub(super) struct CommonRawServer {
    pub outer: Server,
    pub inner: crate::secure_udp::credentials::Server,
    pub admission: tokio::sync::Mutex<
        Option<l2tunnel_runtime::secure_udp::establish::raw_carrier::RawInitialServerAdmission>,
    >,
}
#[cfg(any(unix, windows))]
pub(super) struct CommonMaintainedServer {
    pub outer: crate::secure_udp::maintained::Server,
    pub inner: crate::secure_udp::credentials::Server,
    pub admission: tokio::sync::Mutex<
        Option<l2tunnel_runtime::secure_udp::establish::maintained::InitialServerAdmission>,
    >,
}
/// Selected setup backend. Each variant names one existing authenticated factory;
/// this is not a carrier preference list and never falls back to another variant.
#[derive(Clone)]
#[cfg_attr(not(unix), allow(clippy::enum_variant_names))]
pub(super) enum Transport {
    #[cfg(unix)]
    ProxyCommon(Arc<crate::secure_udp::common_transaction_profile::Profile>),
    #[cfg(unix)]
    ProxyCommonMaintained(Arc<crate::secure_udp::common_transaction_profile::Profile>),
    #[cfg(unix)]
    ProxyCommonRaw {
        profile: Arc<crate::secure_udp::common_transaction_profile::Profile>,
        raw: Arc<crate::raw_packet::common::Settings>,
        opener: crate::raw_packet::common::PacketOpener,
    },
    SecureUdpCommon(Arc<crate::secure_udp::common_transaction_profile::Profile>),
    #[cfg(any(unix, windows))]
    SecureUdpCommonMaintained(Arc<crate::secure_udp::common_transaction_profile::Profile>),
    #[cfg(any(unix, windows))]
    SecureUdpCommonCarrier {
        profile: Arc<crate::secure_udp::common_transaction_profile::Profile>,
        outer: Arc<l2tunnel_openvpn::wire_carrier::common::Config>,
    },
    #[cfg(unix)]
    SecureUdpCommonRaw {
        profile: Arc<crate::secure_udp::common_transaction_profile::Profile>,
        raw: Arc<crate::raw_packet::common::Settings>,
        opener: crate::raw_packet::common::PacketOpener,
    },
    /// Multi-client Hub v2 client session.
    HubClient(Arc<super::hub_backend::HubClientPlan>),
    /// Multi-client Hub v2 server session.
    HubServer(Arc<super::hub_backend::HubServerPlan>),
}
pub(super) struct Data {
    pub connection: ConnectionConfig,
    pub endpoint: Endpoint,
    pub attachment: Attachment,
    pub transport: Transport,
}
/// Optional transport carrier-hardening knobs attached to a [`Prepared`] Common plan.
/// Defaults preserve exact legacy wire compatibility.
#[derive(Clone)]
pub struct CarrierHardening {
    /// Optional full-packet ChaCha20 XOR masking for `--carrier udp-obfs`.
    pub udp_obfs: Option<Arc<l2tunnel_security::udp_obfs::UdpObfs>>,
    /// Optional explicit wall-clock `HelloV2` replay window in seconds (`None` = runtime default).
    pub udp_replay_window_secs: Option<u64>,
    /// Whether `--carrier tcp` may arm single-connection `TCP_RAW_CAPSULE` (`Auto`, `On`, `Off`).
    pub tcp_raw_capsule: l2tunnel_hub::TcpRawCapsuleMode,
    /// QUIC ALPN / framing disguise (`Legacy` or `Http3Masquerade`).
    pub quic_disguise: l2tunnel_quic::QuicDisguise,
    /// QUIC outer UDP wire defense (`Standard`, `DummyPrelude`, `KeyedObfs`, `StunPrelude`, `StunCover`, or `StunAuto`).
    pub quic_wire_defense: l2tunnel_quic::QuicWireDefense,
    /// Prefer client UDP `sport <= dport` when binding ephemeral QUIC sockets.
    pub quic_prefer_low_sport: bool,
}

impl Default for CarrierHardening {
    fn default() -> Self {
        Self {
            udp_obfs: None,
            udp_replay_window_secs: None,
            tcp_raw_capsule: l2tunnel_hub::TcpRawCapsuleMode::Off,
            quic_disguise: l2tunnel_quic::QuicDisguise::Legacy,
            quic_wire_defense: l2tunnel_quic::QuicWireDefense::Standard,
            quic_prefer_low_sport: false,
        }
    }
}

/// Immutable validated plan for one explicit backend. Clone retains exact identity. A newly
/// prepared plan is a different operation even with equivalent visible settings.
#[derive(Clone)]
pub struct Prepared {
    pub(super) identity: Arc<()>,
    pub(super) data: Arc<Data>,
    pub(super) udp_socket_protector: Option<UdpSocketProtector>,
    pub(super) hardening: CarrierHardening,
}
type UdpSocketProtector = l2tunnel_runtime::secure_udp::transport::UdpSocketProtector;
impl Prepared {
    /// Whether this plan connects to a peer or accepts members.
    pub fn role(&self) -> local::Role {
        match &self.data.endpoint {
            Endpoint::SecureServer(_) => local::Role::Server,
            #[cfg(any(unix, windows))]
            Endpoint::CommonCarrierServer(_) | Endpoint::CommonMaintainedServer(_) => {
                local::Role::Server
            }
            #[cfg(unix)]
            Endpoint::CommonRawServer(_) => local::Role::Server,
            Endpoint::HubServer => local::Role::Server,
            _ => local::Role::Client,
        }
    }

    /// Build a validated multi-client Hub v2 client plan for `l2tunneld daemon`.
    pub fn hub_client(
        plan: super::hub_backend::HubClientPlan,
        attachment: Attachment,
    ) -> io::Result<Self> {
        let layer = plan.config.connection_plan(&plan.base_dir)?.layer();
        Self::hub_plan(plan, attachment, layer)
    }

    #[cfg(unix)]
    pub(super) fn hosted_hub(
        plan: super::hub_backend::HubClientPlan,
        device: crate::hub_config::HubAttachment,
        ready: tokio::sync::watch::Receiver<bool>,
        protector: Option<l2tunnel_runtime::hub::HubSocketProtector>,
        lookup: Option<super::HubLookup>,
    ) -> io::Result<Self> {
        let connection = plan.config.connection_plan(&plan.base_dir)?;
        let layer = connection.layer();
        if device.layer() != Some(layer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hosted Hub device layer mismatch",
            ));
        }
        let attachment = Attachment {
            layer,
            open: Open::Hosted(Arc::new(HostedHub {
                device: Arc::new(tokio::sync::Mutex::new(device)),
                ready,
                connection,
                protector,
                lookup,
            })),
            device_mtu: None,
        };
        Self::hub_plan(plan, attachment, layer)
    }

    #[cfg(unix)]
    pub(super) fn hosted(&self) -> Option<&HostedHub> {
        match &self.data.attachment.open {
            Open::Hosted(host) => Some(host),
            _ => None,
        }
    }

    fn hub_plan(
        plan: super::hub_backend::HubClientPlan,
        attachment: Attachment,
        layer: PacketLayer,
    ) -> io::Result<Self> {
        let connection = ConnectionConfig {
            layer,
            duplex: crate::Duplex::Full,
            max_packet: usize::from(plan.config.device_mtu).max(1500),
            compression: crate::Compression::None,
            handshake_timeout: Duration::from_secs(plan.config.handshake_timeout_secs),
        };
        Self::new(
            connection,
            Endpoint::HubClient,
            attachment,
            Transport::HubClient(Arc::new(plan)),
        )
    }

    /// Build a validated multi-client Hub v2 server plan for `l2tunneld daemon`.
    pub fn hub_server(plan: super::hub_backend::HubServerPlan) -> io::Result<Self> {
        let (mode, _, _) = plan.config.validate()?;
        let layer = mode.packet_layer();
        let connection = ConnectionConfig {
            layer,
            duplex: crate::Duplex::Full,
            max_packet: usize::from(plan.config.max_device_mtu).max(1500),
            compression: crate::Compression::None,
            handshake_timeout: Duration::from_secs(plan.config.handshake_timeout_secs),
        };
        let attachment = Attachment::new(layer, move || {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hub-serve owns its own fabric devices",
            ))
        });
        Self::new(
            connection,
            Endpoint::HubServer,
            attachment,
            Transport::HubServer(Arc::new(plan)),
        )
    }
    /// Attach explicit transport carrier-hardening policy (UDP obfuscation, replay window,
    /// TCP raw-capsule mode, QUIC disguise/wire-defense) to this prepared plan.
    pub fn with_carrier_hardening(mut self, hardening: CarrierHardening) -> Self {
        self.identity = Arc::new(());
        self.hardening = hardening;
        self
    }
    /// Require platform protection of each freshly bound client UDP socket before
    /// connecting it or starting authentication. A failed protection stops setup.
    pub fn with_udp_socket_protector<F, Fut>(mut self, protect: F) -> io::Result<Self>
    where
        F: Fn(&tokio::net::UdpSocket) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
    {
        if !matches!(self.data.transport, Transport::SecureUdpCommon(_))
            || !matches!(self.data.endpoint, Endpoint::SecureClient(_))
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP client protection requires a Common UDP client",
            ));
        }
        self.identity = Arc::new(());
        self.udp_socket_protector = Some(Arc::new(move |socket| Box::pin(protect(socket))));
        Ok(self)
    }
    /// Explicit fixed proxy over the original Common authenticated UDP owner.
    #[cfg(unix)]
    pub fn proxy_common_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        credentials: crate::secure_udp::credentials::Client,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::SecureClient(credentials),
            attachment,
            Transport::ProxyCommon(Arc::new(profile)),
        )
    }
    /// Same fixed Common proxy selection with the existing server admission owner.
    #[cfg(unix)]
    pub fn proxy_common_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        credentials: crate::secure_udp::credentials::Server,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::SecureServer(Box::new(SecureServer {
                credentials,
                admission: Arc::default(),
            })),
            attachment,
            Transport::ProxyCommon(Arc::new(profile)),
        )
    }
    /// Explicit fixed/full proxy over genuine original raw TLS/packet owners.
    /// All original I/O and native attachment remain deferred to the sole Run.
    #[cfg(unix)]
    pub fn proxy_common_raw_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        raw: crate::raw_packet::common::Settings,
        outer: Client,
        inner: crate::secure_udp::credentials::Client,
        opener: crate::raw_packet::common::PacketOpener,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::client_endpoint(&outer)?;
        Self::new(
            profile.connection(),
            Endpoint::CommonRawClient { outer, inner },
            attachment,
            Transport::ProxyCommonRaw {
                profile: Arc::new(profile),
                raw: Arc::new(raw),
                opener,
            },
        )
    }
    /// Matching fixed raw proxy acceptor with real independent TLS/Noise trust.
    #[cfg(unix)]
    pub fn proxy_common_raw_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        raw: crate::raw_packet::common::Settings,
        outer: Server,
        inner: crate::secure_udp::credentials::Server,
        opener: crate::raw_packet::common::PacketOpener,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonRawServer(Box::new(CommonRawServer {
                outer,
                inner,
                admission: tokio::sync::Mutex::new(None),
            })),
            attachment,
            Transport::ProxyCommonRaw {
                profile: Arc::new(profile),
                raw: Arc::new(raw),
                opener,
            },
        )
    }
    /// Explicit mixed-profile client using the existing authenticated UDP factory.
    pub fn secure_udp_common_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        credentials: crate::secure_udp::credentials::Client,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::SecureClient(credentials),
            attachment,
            Transport::SecureUdpCommon(Arc::new(profile)),
        )
    }
    /// Explicit mixed-profile acceptor retaining the same admission quarantine.
    pub fn secure_udp_common_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        credentials: crate::secure_udp::credentials::Server,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::SecureServer(Box::new(SecureServer {
                credentials,
                admission: Arc::default(),
            })),
            attachment,
            Transport::SecureUdpCommon(Arc::new(profile)),
        )
    }
    /// Explicit initial-only OpenVPN outer TLS and common Noise/member client.
    /// Validation defers all socket, handshake and attachment work to the service.
    #[cfg(any(unix, windows))]
    pub fn secure_udp_common_carrier_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: l2tunnel_openvpn::wire_carrier::common::Config,
        tls: Client,
        inner: crate::secure_udp::credentials::Client,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::client_endpoint(&tls)?;
        Self::new(
            profile.connection(),
            Endpoint::CommonCarrierClient { outer: tls, inner },
            attachment,
            Transport::SecureUdpCommonCarrier {
                profile: Arc::new(profile),
                outer: Arc::new(outer),
            },
        )
    }
    /// Explicit compact Common over original maintained TLS or genuine QUIC.
    #[cfg(any(unix, windows))]
    pub fn secure_udp_common_maintained_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: crate::secure_udp::maintained::Client,
        inner: crate::secure_udp::credentials::Client,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonMaintainedClient { outer, inner },
            attachment,
            Transport::SecureUdpCommonMaintained(Arc::new(profile)),
        )
    }
    /// Matching retained Full/Half acceptor, with no listener opened at preparation.
    #[cfg(any(unix, windows))]
    pub fn secure_udp_common_maintained_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: crate::secure_udp::maintained::Server,
        inner: crate::secure_udp::credentials::Server,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonMaintainedServer(Box::new(CommonMaintainedServer {
                outer,
                inner,
                admission: tokio::sync::Mutex::new(None),
            })),
            attachment,
            Transport::SecureUdpCommonMaintained(Arc::new(profile)),
        )
    }
    /// Fixed or measured proxy through the same genuine TLS/QUIC Common owner.
    #[cfg(unix)]
    pub fn proxy_common_maintained_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: crate::secure_udp::maintained::Client,
        inner: crate::secure_udp::credentials::Client,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonMaintainedClient { outer, inner },
            attachment,
            Transport::ProxyCommonMaintained(Arc::new(profile)),
        )
    }
    /// Matching deferred acceptor with independent own TLS and Noise identities.
    #[cfg(unix)]
    pub fn proxy_common_maintained_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: crate::secure_udp::maintained::Server,
        inner: crate::secure_udp::credentials::Server,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonMaintainedServer(Box::new(CommonMaintainedServer {
                outer,
                inner,
                admission: tokio::sync::Mutex::new(None),
            })),
            attachment,
            Transport::ProxyCommonMaintained(Arc::new(profile)),
        )
    }
    /// Explicit fixed-peer OpenVPN acceptor with independent TLS and Noise trust.
    #[cfg(any(unix, windows))]
    pub fn secure_udp_common_carrier_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        outer: l2tunnel_openvpn::wire_carrier::common::Config,
        tls: Server,
        inner: crate::secure_udp::credentials::Server,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonCarrierServer(Box::new(CommonCarrierServer {
                outer: tls,
                inner,
                admission: tokio::sync::Mutex::new(None),
            })),
            attachment,
            Transport::SecureUdpCommonCarrier {
                profile: Arc::new(profile),
                outer: Arc::new(outer),
            },
        )
    }
    /// Explicit original raw Full/Half Common client; all original I/O is deferred.
    #[cfg(unix)]
    pub fn secure_udp_common_raw_client(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        raw: crate::raw_packet::common::Settings,
        outer: Client,
        inner: crate::secure_udp::credentials::Client,
        opener: crate::raw_packet::common::PacketOpener,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::client_endpoint(&outer)?;
        Self::new(
            profile.connection(),
            Endpoint::CommonRawClient { outer, inner },
            attachment,
            Transport::SecureUdpCommonRaw {
                profile: Arc::new(profile),
                raw: Arc::new(raw),
                opener,
            },
        )
    }
    /// Same original paired raw factory and actual fixed-member acceptance path.
    #[cfg(unix)]
    pub fn secure_udp_common_raw_server(
        profile: crate::secure_udp::common_transaction_profile::Profile,
        raw: crate::raw_packet::common::Settings,
        outer: Server,
        inner: crate::secure_udp::credentials::Server,
        opener: crate::raw_packet::common::PacketOpener,
        attachment: Attachment,
    ) -> io::Result<Self> {
        Self::new(
            profile.connection(),
            Endpoint::CommonRawServer(Box::new(CommonRawServer {
                outer,
                inner,
                admission: tokio::sync::Mutex::new(None),
            })),
            attachment,
            Transport::SecureUdpCommonRaw {
                profile: Arc::new(profile),
                raw: Arc::new(raw),
                opener,
            },
        )
    }
    /// Only a fresh, unshared store plan may adopt the prior UDP admission
    /// owner. Keep its clock, response quota and replay quarantine together.
    /// The new operation still owns its own plan, attachment and deadline.
    pub(super) fn retain_udp_admission(&mut self, previous: &Self) {
        use l2tunnel_security::Role;

        let Some(data) = Arc::get_mut(&mut self.data) else {
            return;
        };
        let (Endpoint::SecureServer(new), Endpoint::SecureServer(old)) =
            (&mut data.endpoint, &previous.data.endpoint)
        else {
            return;
        };
        let (profile, prior) = match (&data.transport, &previous.data.transport) {
            (Transport::SecureUdpCommon(a), Transport::SecureUdpCommon(b)) => (a, b),
            #[cfg(unix)]
            (Transport::ProxyCommon(a), Transport::ProxyCommon(b)) => (a, b),
            _ => return,
        };
        if self.hardening.udp_replay_window_secs != previous.hardening.udp_replay_window_secs
            || self.hardening.udp_obfs.is_some() != previous.hardening.udp_obfs.is_some()
            || profile.settings() != prior.settings()
            || profile.peers() != prior.peers()
            || !new.credentials.same_provisioning(&old.credentials)
        {
            return;
        }
        if let (Ok(current), Ok(original)) = (
            profile.establish_config(Role::Responder),
            prior.establish_config(Role::Responder),
        ) && current == original
        {
            new.admission = Arc::clone(&old.admission);
        }
    }
    pub(super) fn secure_udp_common(&self) -> bool {
        match &self.data.transport {
            #[cfg(unix)]
            Transport::ProxyCommon(_)
            | Transport::ProxyCommonMaintained(_)
            | Transport::ProxyCommonRaw { .. } => false,
            _ => true,
        }
    }
    /// Bound of one accepted setup operation, started at acceptance.
    pub(super) fn setup_timeout(&self) -> Duration {
        self.data.connection.handshake_timeout
    }

    fn client_endpoint(credentials: &Client) -> io::Result<()> {
        if credentials.remote.port() == 0
            || credentials.remote.ip().is_unspecified()
            || credentials.server_name.is_empty()
            || credentials.server_name.len() > 253
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid fixed client endpoint/name",
            ));
        }
        Ok(())
    }
    fn validate_datagram(
        profile: &crate::secure_udp::common_transaction_profile::Profile,
        endpoint: &Endpoint,
        attachment: &Attachment,
        proxy: bool,
    ) -> io::Result<()> {
        if profile.proxy_config().is_some() != proxy {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Common proxy requires explicit proxy service selection",
            ));
        }
        let session = profile.settings();
        let (noise, role) = match endpoint {
            Endpoint::SecureClient(credentials) => {
                if credentials.member_key() != session.member {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "configured member differs from actual credential",
                    ));
                }
                (credentials.noise(), l2tunnel_security::Role::Initiator)
            }
            Endpoint::SecureServer(server) => (
                server.credentials.noise(),
                l2tunnel_security::Role::Responder,
            ),
            #[cfg(any(unix, windows))]
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "common UDP requires distinct Noise credentials",
                ));
            }
        };
        if noise.profile() != session.profile
            || (profile.proxy_config().is_none() && !attachment.readable_kind())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "common UDP profile/credentials or readable attachment differ",
            ));
        }
        if noise.peers(role) != profile.peers() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "actual Noise credentials differ from Common plan pins",
            ));
        }
        profile.runtime_contract(role)?;
        Ok(())
    }
    #[cfg(any(unix, windows))]
    fn validate_maintained(
        connection: ConnectionConfig,
        endpoint: &Endpoint,
        attachment: &Attachment,
        profile: &crate::secure_udp::common_transaction_profile::Profile,
        proxy: bool,
    ) -> io::Result<()> {
        use crate::secure_udp::maintained::{
            Client as OuterClient, Server as OuterServer, Transport as OuterTransport,
        };
        let selected = profile.maintained_settings().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "maintained policy absent")
        })?;
        selected.request(connection)?;
        if profile.maintained_binding().is_some()
            || (!proxy && !attachment.readable_kind())
            || proxy != profile.proxy_config().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "maintained Common requires its explicit unbound native or proxy plan",
            ));
        }
        let settings = profile.settings();
        let (noise, role) = match endpoint {
            Endpoint::CommonMaintainedClient { outer, inner } => {
                if outer.member().0 != settings.member.0 || inner.member_key() != settings.member {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "maintained member identities differ",
                    ));
                }
                match (selected.transport, outer) {
                    (
                        OuterTransport::Tls(_) | OuterTransport::TlsBundle { .. },
                        OuterClient::Tls(tls),
                    ) => {
                        Self::client_endpoint(tls)?;
                        if tls.remote != selected.first.server {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "maintained TLS endpoint differs",
                            ));
                        }
                    }
                    (
                        OuterTransport::Quic(profiles),
                        OuterClient::Quic {
                            roots,
                            sni,
                            server_pin,
                            server_name,
                            ..
                        },
                    ) => {
                        if server_name.is_empty()
                            || server_name.len() > 253
                            || server_name.as_bytes().contains(&0)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid QUIC verification name",
                            ));
                        }
                        for profile in profiles.into_iter().flatten() {
                            l2tunnel_quic::ClientConfig::from_der_roots_with_policy(
                                roots,
                                sni.clone(),
                                *server_pin,
                                profile,
                                l2tunnel_quic::EndpointLimits::default(),
                            )
                            .map_err(io::Error::other)?;
                        }
                    }
                    (
                        OuterTransport::Https(_),
                        OuterClient::Https {
                            server_name,
                            authority,
                            path,
                            ..
                        },
                    ) => {
                        if server_name.is_empty()
                            || server_name.len() > 253
                            || server_name.as_bytes().contains(&0)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid HTTPS verification name",
                            ));
                        }
                        l2tunnel_auth::https_request::Request::new(
                            authority,
                            path,
                            l2tunnel_core::ConfigDigest([0; 32]),
                        )
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPS target")
                        })?;
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "maintained credential/transport mismatch",
                        ));
                    }
                }
                (inner.noise(), l2tunnel_security::Role::Initiator)
            }
            Endpoint::CommonMaintainedServer(server) => {
                if !server
                    .outer
                    .members()
                    .contains(l2tunnel_auth::MemberPublicKey(settings.member.0))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "maintained allowlist excludes member",
                    ));
                }
                match (selected.transport, &server.outer) {
                    (
                        OuterTransport::Tls(_) | OuterTransport::TlsBundle { .. },
                        OuterServer::Tls(tls),
                    ) if tls.listen == selected.first.server => {}
                    (OuterTransport::Quic(profiles), OuterServer::Quic { certs, key, .. }) => {
                        for profile in profiles.into_iter().flatten() {
                            l2tunnel_quic::ServerConfig::from_der(
                                certs,
                                key,
                                profile,
                                l2tunnel_quic::EndpointLimits::default(),
                            )
                            .map_err(io::Error::other)?;
                        }
                    }
                    (
                        OuterTransport::Https(_),
                        OuterServer::Https {
                            authority, path, ..
                        },
                    ) => {
                        l2tunnel_auth::https_request::Request::new(
                            authority,
                            path,
                            l2tunnel_core::ConfigDigest([0; 32]),
                        )
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPS target")
                        })?;
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "maintained server credential/transport mismatch",
                        ));
                    }
                }
                (server.inner.noise(), l2tunnel_security::Role::Responder)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "maintained credentials absent",
                ));
            }
        };
        if noise.profile() != settings.profile || noise.peers(role) != profile.peers() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "maintained Noise pins differ",
            ));
        }
        profile.maintained_session()?;
        Ok(())
    }

    fn new(
        connection: ConnectionConfig,
        endpoint: Endpoint,
        attachment: Attachment,
        transport: Transport,
    ) -> io::Result<Self> {
        match &transport {
            Transport::SecureUdpCommon(profile) => {
                Self::validate_datagram(profile, &endpoint, &attachment, false)?;
            }
            #[cfg(unix)]
            Transport::ProxyCommon(profile) => {
                Self::validate_datagram(profile, &endpoint, &attachment, true)?;
            }
            #[cfg(unix)]
            Transport::SecureUdpCommonRaw { profile, raw, .. }
            | Transport::ProxyCommonRaw { profile, raw, .. } => {
                let proxy = matches!(&transport, Transport::ProxyCommonRaw { .. });
                if proxy != profile.proxy_config().is_some()
                    || (proxy && profile.proxy_measured_config().is_some())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "raw Common proxy requires its explicit fixed service selection",
                    ));
                }
                let session = profile.settings();
                let (noise, role) = match &endpoint {
                    Endpoint::CommonRawClient { outer, inner } => {
                        if outer.remote != session.gate.path.server
                            || outer.member.public_key().0 != session.member.0
                            || inner.member_key() != session.member
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "raw outer/inner member or fixed endpoint differs",
                            ));
                        }
                        (inner.noise(), l2tunnel_security::Role::Initiator)
                    }
                    Endpoint::CommonRawServer(server) => {
                        if !server
                            .outer
                            .members
                            .contains(l2tunnel_auth::MemberPublicKey(session.member.0))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "raw allowlist excludes configured member",
                            ));
                        }
                        if server.outer.listen != session.gate.path.server {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "raw server fixed tuple differs",
                            ));
                        }
                        (server.inner.noise(), l2tunnel_security::Role::Responder)
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "raw Common requires actual independent TLS/Noise credentials",
                        ));
                    }
                };
                if profile.raw_policy().is_none()
                    || profile.raw_binding().is_some()
                    || profile.carrier_binding().is_some()
                    || noise.profile() != session.profile
                    || (!proxy && !attachment.readable_kind())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "raw Common requires an unbound raw profile and readable attachment",
                    ));
                }
                if noise.peers(role) != profile.peers() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "raw Common actual Noise pins differ",
                    ));
                }
                raw.validate(profile, role)?;
            }
            #[cfg(any(unix, windows))]
            Transport::SecureUdpCommonMaintained(profile) => {
                Self::validate_maintained(connection, &endpoint, &attachment, profile, false)?;
            }
            #[cfg(unix)]
            Transport::ProxyCommonMaintained(profile) => {
                Self::validate_maintained(connection, &endpoint, &attachment, profile, true)?;
            }
            #[cfg(any(unix, windows))]
            Transport::SecureUdpCommonCarrier { profile, outer } => {
                if profile.proxy_config().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Common proxy requires its explicit protected UDP service",
                    ));
                }
                let session = profile.settings();
                let (noise, role) = match &endpoint {
                    Endpoint::CommonCarrierClient { outer: tls, inner } => {
                        if tls.remote != session.gate.path.server
                            || tls.member.public_key().0 != session.member.0
                            || inner.member_key() != session.member
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "outer endpoint/member differs from the common credentials",
                            ));
                        }
                        (inner.noise(), l2tunnel_security::Role::Initiator)
                    }
                    Endpoint::CommonCarrierServer(server) => {
                        if !server
                            .outer
                            .members
                            .contains(l2tunnel_auth::MemberPublicKey(session.member.0))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "outer allowlist excludes the configured common member",
                            ));
                        }
                        if server.outer.listen != session.gate.path.server {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "outer listen endpoint differs from the common fixed path",
                            ));
                        }
                        (server.inner.noise(), l2tunnel_security::Role::Responder)
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "common carrier requires independent TLS and Noise owners",
                        ));
                    }
                };
                if profile.carrier_binding().is_some()
                    || noise.profile() != session.profile
                    || !attachment.readable_kind()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "common carrier requires an unbound plan and readable attachment",
                    ));
                }
                if noise.peers(role) != profile.peers() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "actual Noise credentials differ from the common carrier pins",
                    ));
                }
                let mut base = connection.session()?;
                base.digest = l2tunnel_core::ConfigDigest(profile.requested_configuration()?.0);
                outer.validate().map_err(io::Error::other)?;
                if outer.base != base
                    || outer.path_mtu != profile.initial().descriptor().path_mtu()
                    || outer.outer_overhead_bytes
                        != if session.gate.path.client.is_ipv4() {
                            29
                        } else {
                            49
                        }
                    || outer.max_record_bytes < session.cover.max_packet_bytes
                    || outer.handshake_timeout > connection.handshake_timeout
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "outer policy differs from the requested common plan",
                    ));
                }
                profile.runtime_contract(role)?;
            }
            Transport::HubClient(hub) => {
                hub.config.validate()?;
            }
            Transport::HubServer(hub) => {
                hub.config.validate()?;
            }
        };
        // Common profiles validate their complete runtime bounds above. The
        // retired standalone profiler has no field in these selected plans.
        if attachment.layer != connection.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "attachment layer differs from the requested connection",
            ));
        }
        Ok(Self {
            identity: Arc::new(()),
            udp_socket_protector: None,
            hardening: CarrierHardening::default(),
            data: Arc::new(Data {
                connection,
                endpoint,
                attachment,
                transport,
            }),
        })
    }
    pub(super) async fn open_common_native(&self) -> io::Result<crate::native::Native> {
        #[cfg(windows)]
        if let Open::Deferred(open) = &self.data.attachment.open {
            return self.check_native_layer(open().await?);
        }
        self.open_native()
    }
    pub(super) fn open_native(&self) -> io::Result<crate::native::Native> {
        self.check_native_layer(self.data.attachment.open_native()?)
    }
    fn check_native_layer(
        &self,
        device: crate::native::Native,
    ) -> io::Result<crate::native::Native> {
        if PacketDevice::layer(&device) != self.data.connection.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened attachment changed layer",
            ));
        }
        Ok(device)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn open(&self) -> io::Result<Device> {
        let device = self.data.attachment.open()?;
        if device.layer() != self.data.connection.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened attachment changed layer",
            ));
        }
        Ok(device)
    }
}

#[cfg(all(test, unix))]
#[path = "prepared_transaction_tests.rs"]
pub(super) mod transaction_tests;
