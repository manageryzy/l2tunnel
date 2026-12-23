//! Validated client offers and single or paired carrier configuration.
use super::files::{read_bounded, resolve_path};
use super::parse::{
    carrier_profile, decode_hex, decode_hex_32, parse_fec_ratio, parse_hub_carrier,
    parse_hub_compression, parse_hub_engine, parse_hub_mux_mapping, parse_hub_protection,
    parse_noise_profile, parse_quic_cc, parse_quic_disguise, parse_quic_wire_defense,
    parse_tcp_raw_capsule, validate_hub_mtu,
};
use super::schema::{HubClientFileConfig, default_https_authority, default_https_path};
use super::{MAX_CERT_DER_BYTES, MAX_CONFIG_FILE_BYTES, invalid};
use l2tunnel_auth::{ClientSni, ClientTls, MemberKey, ServerIdentity};
use l2tunnel_cover::Appearance;
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::{PeerKey, Profile as NoiseProfile};
use l2tunnel_hub::{
    ActiveCarrier, HubClientOffer, HubDataPlaneMode, MAX_HUB_MUX_CHANNELS, TcpRawCapsuleMode,
};
use l2tunnel_quic::ClientConfig as QuicClientConfig;
use l2tunnel_runtime::hub::{
    HubClient, HubClientCarrier, HubClientConfig, HubTcpMss, hub_quic_limits, hub_quic_profile,
    hub_quic_transport_tuning,
};
use l2tunnel_vxlan::Vni;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

pub(super) fn unsupported_socks() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Hub has no SOCKS listener for socks_bind (--socks-bind)",
    )
}

#[derive(Clone, Copy)]
struct Lane {
    carrier: ActiveCarrier,
    remote: SocketAddr,
    transport_offer: Option<HubClientOffer>,
    tcp_mss: Option<HubTcpMss>,
}

struct ClientSelection {
    layer: PacketLayer,
    noise: NoiseProfile,
    primary: Lane,
    downlink: Option<Lane>,
}

impl HubClientFileConfig {
    /// Load and validate a `client-<name>.json` file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("invalid hub client JSON: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Strictly validate client config fields without performing I/O.
    pub fn validate(&self) -> io::Result<(PacketLayer, NoiseProfile)> {
        let selection = self.selection()?;
        Ok((selection.layer, selection.noise))
    }

    fn selection(&self) -> io::Result<ClientSelection> {
        if self.version != super::bundle_version(self.tcp_bundle_lanes) {
            return Err(invalid(
                "unsupported Hub config version or missing TLS bundle width",
            ));
        }
        if self.socks_bind.is_some() {
            return Err(unsupported_socks());
        }
        let layer = match self.layer.as_str() {
            "tap" => PacketLayer::Ethernet,
            "tun" => PacketLayer::Ip,
            other => {
                return Err(invalid(format!(
                    "invalid layer '{other}' (expected tap|tun)"
                )));
            }
        };
        let carrier = carrier_profile(&self.carrier)?;
        if super::bundle_width(self.tcp_bundle_lanes)?.is_some()
            && (carrier.hub != ActiveCarrier::TcpTls
                || self.is_paired()
                || self.tls_fragment_hello
                || parse_tcp_raw_capsule(&self.tcp_raw_capsule)? != TcpRawCapsuleMode::Off)
        {
            return Err(invalid(
                "TCP bundles require unpaired TLS without hello fragmentation or raw capsule",
            ));
        }
        let down = self
            .paired_downlink_carrier
            .as_deref()
            .map(carrier_profile)
            .transpose()?;
        let uses = |kind| carrier.hub == kind || down.is_some_and(|other| other.hub == kind);
        let tcp_mss = self.tcp_mss.map(HubTcpMss::new).transpose()?;
        if tcp_mss.is_some() {
            if !uses(ActiveCarrier::TcpTls) && !uses(ActiveCarrier::HttpsH2) {
                return Err(invalid("tcp_mss requires a tcp or https lane"));
            }
            if uses(ActiveCarrier::TcpTls)
                && parse_tcp_raw_capsule(&self.tcp_raw_capsule)? != TcpRawCapsuleMode::Off
            {
                return Err(invalid("tcp_mss requires tcp_raw_capsule=off on tcp lanes"));
            }
        }
        let profile = parse_noise_profile(&self.noise_profile)?;
        let _ = decode_hex_32(&self.client_noise_secret_hex, "client_noise_secret_hex")?;
        let _ = decode_hex_32(&self.server_noise_public_hex, "server_noise_public_hex")?;
        if matches!(profile, NoiseProfile::IkPsk2) {
            let p = self
                .psk_hex
                .as_deref()
                .ok_or_else(|| invalid("psk_hex required for ikpsk2"))?;
            let _ = decode_hex_32(p, "psk_hex")?;
        }
        let pkcs8 = decode_hex(&self.member_pkcs8_hex)?;
        let _ = MemberKey::from_pkcs8(&pkcs8)
            .map_err(|e| invalid(format!("invalid member_pkcs8_hex: {e:?}")))?;
        if (carrier.hub_requires_ca() || down.is_some_and(|c| c.hub_requires_ca()))
            && self.tls_ca_der.is_none()
        {
            return Err(invalid(
                "tcp, https, quic, and raw-packet carriers require tls_ca_der",
            ));
        }
        if uses(ActiveCarrier::UdpObfs) {
            let hex = self
                .obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("udp-obfs carrier requires obfs_key_hex (64 hex chars)"))?;
            let key = decode_hex_32(hex, "obfs_key_hex")?;
            if key == [0u8; 32] {
                return Err(invalid("obfs_key_hex must not be all-zero"));
            }
        }
        let _ = parse_quic_disguise(
            &self.quic_disguise,
            self.https_authority.as_deref(),
            self.https_path.as_deref(),
        )?;
        let _ = parse_quic_wire_defense(&self.quic_wire_defense, self.obfs_key_hex.as_deref())?;
        if uses(ActiveCarrier::HttpsH2) {
            let auth = self.https_authority.as_deref().unwrap_or("allowed.example");
            let path = self.https_path.as_deref().unwrap_or("/api/v1/stream");
            l2tunnel_auth::https_request::Request::new(
                auth,
                path,
                l2tunnel_core::ConfigDigest([0; 32]),
            )
            .map_err(|e| invalid(format!("invalid https_authority/https_path: {e:?}")))?;
        }
        if let Some(pin) = &self.server_pin_sha256 {
            let _ = decode_hex_32(pin, "server_pin_sha256")?;
        }
        if self.handshake_timeout_secs == 0 || self.handshake_timeout_secs > 120 {
            return Err(invalid("handshake_timeout_secs must be 1..=120"));
        }
        let engine = parse_hub_engine(&self.engine)?;
        if self.is_paired() && engine.is_none() {
            return Err(invalid(
                "paired two-connection mode requires a Hub v2 engine (not legacy)",
            ));
        }
        let _ = parse_quic_cc(&self.quic_cc)?;
        if self.vxlan_bind.is_some() || self.vxlan_peer.is_some() || self.vni.is_some() {
            if layer != PacketLayer::Ethernet {
                return Err(invalid("client VXLAN attachment requires layer=tap"));
            }
            if self.vxlan_bind.is_none() || self.vxlan_peer.is_none() || self.vni.is_none() {
                return Err(invalid(
                    "client VXLAN requires vxlan_bind, vxlan_peer, and vni together",
                ));
            }
            if let Some(raw_vni) = self.vni {
                let _ = Vni::new(raw_vni)
                    .map_err(|e| invalid(format!("invalid client VNI {raw_vni}: {e:?}")))?;
            }
        }
        let lane = |carrier, remote| -> io::Result<Lane> {
            Ok(Lane {
                carrier,
                remote,
                transport_offer: self.offer_for(carrier, engine)?,
                tcp_mss,
            })
        };
        Ok(ClientSelection {
            layer,
            noise: profile,
            primary: lane(carrier.hub, self.remote)?,
            downlink: if self.is_paired() {
                Some(lane(
                    down.unwrap_or(carrier).hub,
                    self.paired_downlink_remote.unwrap_or(self.remote),
                )?)
            } else {
                None
            },
        })
    }

    /// Build the Hub v2 [`HubClientOffer`] from this file config (`None` when `engine == "legacy"`).
    pub fn build_transport_offer(&self) -> io::Result<Option<HubClientOffer>> {
        self.offer_for(
            parse_hub_carrier(&self.carrier)?,
            parse_hub_engine(&self.engine)?,
        )
    }

    fn offer_for(
        &self,
        active_carrier: ActiveCarrier,
        engine: Option<HubDataPlaneMode>,
    ) -> io::Result<Option<HubClientOffer>> {
        if !(1..=MAX_HUB_MUX_CHANNELS).contains(&self.tx_mux_channels) {
            return Err(invalid(format!(
                "tx_mux_channels must be 1..={MAX_HUB_MUX_CHANNELS}"
            )));
        }
        if !(1..=MAX_HUB_MUX_CHANNELS).contains(&self.rx_mux_channels) {
            return Err(invalid(format!(
                "rx_mux_channels must be 1..={MAX_HUB_MUX_CHANNELS}"
            )));
        }
        validate_hub_mtu(Some(self.device_mtu), Some(self.path_mtu))?;
        let mapping = parse_hub_mux_mapping(&self.mux_mapping)?;
        let fec = self.fec.as_deref().map(parse_fec_ratio).transpose()?;
        let compression = parse_hub_compression(&self.compression)?;
        let protection = self
            .protection
            .as_deref()
            .map(parse_hub_protection)
            .transpose()?
            .flatten();
        let capsule = parse_tcp_raw_capsule(&self.tcp_raw_capsule)?;
        let Some(engine) = engine else {
            if self.tcp_bundle_lanes.is_some() {
                return Err(invalid("TCP bundles require a Hub v2 transport offer"));
            }
            return Ok(None);
        };
        let mut offer = HubClientOffer::for_carrier(active_carrier);
        // The v1 default follows the carrier preset on stream transports.
        if engine != HubDataPlaneMode::SwiftFec
            || !matches!(
                active_carrier,
                ActiveCarrier::TcpTls | ActiveCarrier::HttpsH2
            )
        {
            offer.preferred_mode = engine;
        }
        if matches!(
            engine,
            HubDataPlaneMode::SwiftArq | HubDataPlaneMode::Direct
        ) {
            offer.fec_numerator = 0;
            offer.fec_denominator = 8;
        }
        if let Some((num, den)) = fec {
            offer.fec_numerator = num;
            offer.fec_denominator = den;
            if num == 0 && matches!(offer.preferred_mode, HubDataPlaneMode::SwiftFec) {
                offer.preferred_mode = HubDataPlaneMode::SwiftArq;
            }
        }
        offer.preferred_compression = compression;
        if let Some(suite) = protection {
            offer.preferred_protection = suite;
        }
        // The driverless VXLAN attachment allocates its frame buffers at
        // startup. Do not negotiate pipeline changes beyond that contract.
        if self.vxlan_bind.is_some() {
            offer.capabilities &= !l2tunnel_hub::capabilities::SWIFT_DEVICE_MTU;
        }
        offer.device_mtu = self.device_mtu;
        offer.path_mtu = self.path_mtu;
        offer.rate_budget_bps = self.rate_budget_bps;
        offer.keepalive_secs = self.keepalive_secs;
        offer.idle_timeout_secs = self.idle_timeout_secs;
        offer.tx_mux_channels = self.tx_mux_channels;
        offer.rx_mux_channels = self.rx_mux_channels;
        offer.mux_mapping = mapping;
        if matches!(active_carrier, ActiveCarrier::Quic) && !self.quic_datagram {
            offer.capabilities &= !l2tunnel_hub::capabilities::QUIC_DATAGRAM;
        }
        if matches!(active_carrier, ActiveCarrier::HttpsH2) || capsule == TcpRawCapsuleMode::Off {
            offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        }
        offer.validate().map_err(|_| {
            invalid(format!(
                "invalid Hub offer (rate_budget_bps={}, keepalive_secs={}, idle_timeout_secs={})",
                offer.rate_budget_bps, offer.keepalive_secs, offer.idle_timeout_secs,
            ))
        })?;
        Ok(Some(offer))
    }

    /// Whether opt-in paired two-connection directional mode is configured.
    pub const fn is_paired(&self) -> bool {
        self.paired_downlink_carrier.is_some() || self.paired_downlink_remote.is_some()
    }

    /// Build paired `(uplink, downlink)` [`HubClientConfig`]s ready for [`l2tunnel_runtime::hub::HubClient::connect_pair`].
    pub fn build_paired_client_configs(
        &self,
        base_dir: &Path,
    ) -> io::Result<(HubClientConfig, HubClientConfig)> {
        if !self.is_paired() {
            return Err(invalid(
                "paired client configs require paired_downlink_carrier or paired_downlink_remote",
            ));
        }
        let plan = self.connection_plan(base_dir)?;
        let downlink = plan
            .downlink
            .ok_or_else(|| invalid("missing paired downlink"))?;
        Ok((plan.primary, downlink))
    }

    /// Build the primary lane. Use [Self::connection_plan] for the complete session.
    pub fn build_client_config(&self, base_dir: &Path) -> io::Result<HubClientConfig> {
        let selection = self.selection()?;
        self.build_lane(base_dir, &selection, selection.primary)
    }

    fn build_lane(
        &self,
        base_dir: &Path,
        selection: &ClientSelection,
        lane: Lane,
    ) -> io::Result<HubClientConfig> {
        let Lane {
            carrier,
            remote,
            transport_offer,
            tcp_mss,
        } = lane;
        let client_noise_secret = Zeroizing::new(decode_hex_32(
            &self.client_noise_secret_hex,
            "client_noise_secret_hex",
        )?);
        let server_noise_public = PeerKey(decode_hex_32(
            &self.server_noise_public_hex,
            "server_noise_public_hex",
        )?);
        let psk = self
            .psk_hex
            .as_deref()
            .map(|h| decode_hex_32(h, "psk_hex").map(Zeroizing::new))
            .transpose()?;
        let member_pkcs8 = Zeroizing::new(decode_hex(&self.member_pkcs8_hex)?);

        let load_tls_parts =
            || -> io::Result<(Vec<u8>, ClientSni, Option<ServerIdentity>, String)> {
                let ca_path = resolve_path(
                    base_dir,
                    self.tls_ca_der
                        .as_deref()
                        .ok_or_else(|| invalid("missing tls_ca_der"))?,
                );
                let ca_der = read_bounded(&ca_path, MAX_CERT_DER_BYTES)?;
                let sni = match &self.sni {
                    Some(name) => ClientSni::named(name)
                        .map_err(|e| invalid(format!("invalid sni '{name}': {e:?}")))?,
                    None => ClientSni::default(),
                };
                let pin = self
                    .server_pin_sha256
                    .as_deref()
                    .map(|h| decode_hex_32(h, "server_pin_sha256").map(ServerIdentity))
                    .transpose()?;
                let server_name = self
                    .server_name
                    .clone()
                    .unwrap_or_else(|| "hub.l2tunnel.internal".to_owned());
                Ok((ca_der, sni, pin, server_name))
            };

        let carrier = match carrier {
            ActiveCarrier::QuicLike => HubClientCarrier::Udp {
                remote,
                appearance: Appearance::QuicLike,
            },
            ActiveCarrier::MediaLike => HubClientCarrier::Udp {
                remote,
                appearance: Appearance::MediaLike,
            },
            ActiveCarrier::TlsLike => HubClientCarrier::Udp {
                remote,
                appearance: Appearance::TlsLike,
            },
            ActiveCarrier::StunLike => HubClientCarrier::Udp {
                remote,
                appearance: Appearance::StunLike,
            },
            ActiveCarrier::OpenVpnLike => HubClientCarrier::OpenVpnLike { remote },
            ActiveCarrier::UdpObfs => {
                let hex = self
                    .obfs_key_hex
                    .as_deref()
                    .ok_or_else(|| invalid("missing obfs_key_hex for udp-obfs"))?;
                let key = Zeroizing::new(decode_hex_32(hex, "obfs_key_hex")?);
                HubClientCarrier::UdpObfs { remote, key }
            }
            ActiveCarrier::TcpTls => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = ClientTls::from_der_roots_with_policy(&[ca_der], sni, pin)
                    .map_err(|e| invalid(format!("client TLS config: {e:?}")))?
                    .with_fragment_hello(self.tls_fragment_hello);
                HubClientCarrier::TcpTls {
                    tcp_bundle: super::bundle_width(self.tcp_bundle_lanes)?,
                    remote,
                    tcp_mss,
                    tls,
                    server_name,
                }
            }
            ActiveCarrier::HttpsH2 => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = l2tunnel_https::ClientTls::from_der_roots_with_policy(
                    &[ca_der],
                    sni,
                    pin,
                    self.tls_fragment_hello,
                )
                .map_err(|e| invalid(format!("client HTTPS config: {e:?}")))?
                .with_window_size(4 * 1024 * 1024)?;
                let authority = self
                    .https_authority
                    .clone()
                    .unwrap_or_else(default_https_authority);
                let path = self.https_path.clone().unwrap_or_else(default_https_path);
                HubClientCarrier::HttpsH2 {
                    remote,
                    tcp_mss,
                    tls,
                    server_name,
                    authority,
                    path,
                }
            }
            ActiveCarrier::Quic => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let mut tuning = hub_quic_transport_tuning();
                tuning.congestion_control = parse_quic_cc(&self.quic_cc)?;
                let disguise = parse_quic_disguise(
                    &self.quic_disguise,
                    self.https_authority.as_deref(),
                    self.https_path.as_deref(),
                )?;
                let defense =
                    parse_quic_wire_defense(&self.quic_wire_defense, self.obfs_key_hex.as_deref())?;
                let qcfg = QuicClientConfig::from_der_roots_with_policy(
                    &[ca_der],
                    sni,
                    pin,
                    hub_quic_profile(),
                    hub_quic_limits(4, Duration::from_secs(self.handshake_timeout_secs)),
                )
                .map_err(|e| invalid(format!("client QUIC config: {e}")))?
                .with_transport_tuning(tuning)
                .map_err(|e| invalid(format!("client QUIC transport tuning: {e}")))?
                .with_disguise(disguise)
                .map_err(|e| invalid(format!("client QUIC disguise: {e}")))?
                .with_wire_defense(defense)
                .map_err(|e| invalid(format!("client QUIC wire defense: {e}")))?
                .with_prefer_low_sport(self.quic_prefer_low_sport);
                HubClientCarrier::Quic {
                    remote,
                    config: qcfg,
                    server_name,
                }
            }
            ActiveCarrier::RawPacket => {
                let (ca_der, sni, pin, server_name) = load_tls_parts()?;
                let tls = ClientTls::from_der_roots_with_policy(&[ca_der], sni, pin)
                    .map_err(|e| invalid(format!("client TLS config: {e:?}")))?;
                HubClientCarrier::RawPacket {
                    remote,
                    tls,
                    server_name,
                    tls_like_cover: self.raw_tls_like_cover,
                    mark: self.raw_mark,
                }
            }
        };

        Ok(HubClientConfig {
            layer: selection.layer,
            carrier,
            noise_profile: selection.noise,
            client_noise_secret,
            server_noise_public,
            psk,
            member_pkcs8,
            handshake_timeout: Duration::from_secs(self.handshake_timeout_secs),
            transport_offer,
        })
    }
}

/// One complete single or paired configuration, built before acquiring
/// transport sockets. The optional lane always has an authoritative uplink.
/// Clones retain validated credentials and trust policy for hosts that wipe
/// staging files on readiness. They contain no live socket or session state.
#[derive(Clone)]
pub struct HubConnectionPlan {
    primary: HubClientConfig,
    downlink: Option<HubClientConfig>,
}

impl HubClientFileConfig {
    /// Prepare both lanes together from the same validated profile.
    pub fn connection_plan(&self, base_dir: &Path) -> io::Result<HubConnectionPlan> {
        let selection = self.selection()?;
        let build = |lane| self.build_lane(base_dir, &selection, lane);
        let primary = build(selection.primary)?;
        let downlink = selection.downlink.map(build).transpose()?;
        Ok(HubConnectionPlan { primary, downlink })
    }
}

impl HubConnectionPlan {
    // Only mutate the attempt-local destination. Keep the parsed trust roots,
    // verification name, pin and credentials from before staging was erased.
    #[cfg(unix)]
    pub(crate) fn resolve_quic(&mut self, ip: std::net::Ipv4Addr) -> io::Result<()> {
        match &mut self.primary.carrier {
            HubClientCarrier::Quic { remote, .. }
                if self.downlink.is_none()
                    && self.primary.layer == PacketLayer::Ip
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast() =>
            {
                remote.set_ip(ip.into());
                Ok(())
            }
            _ => Err(invalid(
                "invalid resolved address or unsupported hosted Hub configuration",
            )),
        }
    }

    pub(crate) fn layer(&self) -> PacketLayer {
        self.primary.layer
    }

    /// Establish all configured lanes with the host's standard socket policy.
    pub async fn connect(self) -> io::Result<HubClient> {
        #[cfg(unix)]
        {
            self.connect_with_socket_protector(None).await
        }
        #[cfg(not(unix))]
        {
            match self.downlink {
                Some(downlink) => HubClient::connect_pair(self.primary, downlink).await,
                None => HubClient::connect(self.primary).await,
            }
        }
    }

    /// Apply socket protection before any outer socket sends or connects.
    #[cfg(unix)]
    pub async fn connect_with_socket_protector(
        self,
        protector: Option<l2tunnel_runtime::hub::HubSocketProtector>,
    ) -> io::Result<HubClient> {
        match self.downlink {
            Some(downlink) => {
                HubClient::connect_pair_with_socket_protector(self.primary, downlink, protector)
                    .await
            }
            None => HubClient::connect_with_socket_protector(self.primary, protector).await,
        }
    }
}
