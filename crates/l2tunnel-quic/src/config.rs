use std::sync::Arc;
use std::time::Duration;

use l2tunnel_auth::{ClientSni, Direction, ServerIdentity, SessionConfig};
use l2tunnel_core::ConfigDigest;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use super::{Error, HEADER, QuicDisguise, QuicWireDefense, hash};
use zeroize::Zeroizing;

/// Permitted application DATAGRAM direction; control always remains bidirectional.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    /// Both roles may send native data.
    FullDuplex,
    /// Only the specified global role sends native data on this physical connection.
    HalfDuplex {
        /// Global sender, independent of local endpoint perspective.
        sender: Direction,
    },
}
impl Traffic {
    pub(super) fn allows(self, direction: Direction) -> bool {
        match self {
            Self::FullDuplex => true,
            Self::HalfDuplex { sender } => sender == direction,
        }
    }
}
/// Explicit framing selection, authenticated before carrier member acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramFormat {
    /// Existing private envelope and carrier-owned replay window.
    Legacy,
    /// Explicit Common bootstrap followed by externally protected compact records.
    CommonCompact,
}
/// Canonical peer-agreed profile, included in the member authentication digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    /// Required opaque configured ALPN identifier. Observable on the wire; no zero/default name.
    pub application_id: [u8; 16],
    /// Native DATAGRAM direction; control always works both ways.
    pub traffic: Traffic,
    /// Physical lane identity included in the authenticated profile.
    pub lane: u32,
    /// Explicit authenticated framing; legacy callers retain their original bytes.
    pub datagram_format: DatagramFormat,
    /// Maximum application payload for Legacy, or complete final Common record.
    pub max_datagram_bytes: usize,
    /// Queue byte allowance in maximum-sized record units, including metadata headroom.
    /// Smaller records may occupy more entries. Receive metadata is charged by
    /// Quinn; send entry count uses the selected minimum complete DATAGRAM size.
    pub queued_datagrams: usize,
    /// Per-connection reliable control send/receive window in bytes.
    pub control_window_bytes: usize,
    /// Fixed UDP payload ceiling (not IP MTU), at least QUIC's 1200-byte minimum.
    pub udp_payload_ceiling: u16,
    /// QUIC idle timeout; data can keep this alive even when Control is not polled.
    pub idle_timeout: Duration,
    /// Finite individual DATAGRAM send/receive deadline.
    pub io_timeout: Duration,
}
impl Profile {
    /// Conservative profile with full data direction; callers choose half lanes explicitly.
    pub fn new(application_id: [u8; 16]) -> Self {
        Self {
            application_id,
            traffic: Traffic::FullDuplex,
            lane: 0,
            datagram_format: DatagramFormat::Legacy,
            max_datagram_bytes: 1024,
            queued_datagrams: 32,
            control_window_bytes: 65536,
            udp_payload_ceiling: 1200,
            idle_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(10),
        }
    }
    /// Validate finite bytes/count/time bounds and conservative QUIC packet headroom.
    pub fn validate(self) -> Result<(), Error> {
        if self.application_id == [0; 16] {
            return Err(Error::Configuration(
                "application identifier must be explicitly configured",
            ));
        }
        let envelope = match self.datagram_format {
            DatagramFormat::Legacy => HEADER,
            DatagramFormat::CommonCompact => 0,
        };
        if !(1200..=65507).contains(&self.udp_payload_ceiling)
            || self.max_datagram_bytes == 0
            || self.max_datagram_bytes
                > usize::from(self.udp_payload_ceiling).saturating_sub(128 + envelope)
            || (self.datagram_format == DatagramFormat::CommonCompact
                && self.max_datagram_bytes <= HEADER)
            || !(1..=1024).contains(&self.queued_datagrams)
            || !(1024..=1048576).contains(&self.control_window_bytes)
        {
            return Err(Error::Configuration(
                "invalid packet, queue, MTU or control bound",
            ));
        }
        valid_duration(self.idle_timeout)?;
        valid_duration(self.io_timeout)?;
        Ok(())
    }
    /// Complete maximum DATAGRAM queued in maintained QUIC, excluding QUIC framing.
    pub fn maximum_carrier_bytes(self) -> usize {
        self.max_datagram_bytes
            .saturating_add(if self.datagram_format == DatagramFormat::Legacy {
                HEADER
            } else {
                0
            })
    }
    /// Maximum payload accepted under the retained post-member bootstrap envelope.
    pub fn maximum_bootstrap_bytes(self) -> usize {
        match self.datagram_format {
            DatagramFormat::Legacy => self.max_datagram_bytes,
            DatagramFormat::CommonCompact => self.max_datagram_bytes.saturating_sub(HEADER),
        }
    }
    /// Configured maintained queue bytes; neither packet emission nor exact heap usage.
    pub fn datagram_queue_bytes(self) -> Result<usize, Error> {
        self.validate()?;
        self.maximum_carrier_bytes()
            .checked_add(64)
            .and_then(|value| value.checked_mul(self.queued_datagrams))
            .ok_or(Error::Configuration("datagram queue overflow"))
    }
    /// Effective outgoing FIFO bound. Common keeps at most two maximum-record
    /// allowances ahead of newly admitted control. The configured queue remains
    /// the receive/custody ceiling; this backpressure never evicts an old record.
    pub fn datagram_send_queue_bytes(self) -> Result<usize, Error> {
        let configured = self.datagram_queue_bytes()?;
        if self.datagram_format == DatagramFormat::Legacy {
            return Ok(configured);
        }
        let flight = self
            .maximum_carrier_bytes()
            .checked_add(64)
            .and_then(|value| value.checked_mul(2))
            .ok_or(Error::Configuration("Common outgoing queue overflow"))?;
        Ok(configured.min(flight))
    }
    /// Conservative send-entry count from the authenticated minimum record size.
    pub fn maximum_queued_send_entries(self) -> Result<usize, Error> {
        let minimum = if self.datagram_format == DatagramFormat::Legacy {
            HEADER + 1
        } else {
            9
        };
        Ok(self.datagram_send_queue_bytes()?.div_ceil(minimum))
    }
}
/// Local endpoint resource ceilings, not negotiated application semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointLimits {
    /// Maximum simultaneous admitted preauth or authenticated sessions.
    pub max_connections: usize,
    /// Maximum buffered unaccepted incoming handshakes.
    pub pending_connections: usize,
    /// Total TLS/member/capability-exchange timeout after admission, excluding listener wait.
    pub handshake_timeout: Duration,
}
impl Default for EndpointLimits {
    fn default() -> Self {
        Self {
            max_connections: 32,
            pending_connections: 16,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}
impl EndpointLimits {
    fn validate(self) -> Result<(), Error> {
        if !(1..=1024).contains(&self.max_connections)
            || !(1..=1024).contains(&self.pending_connections)
        {
            return Err(Error::Configuration("invalid connection capacity"));
        }
        valid_duration(self.handshake_timeout)
    }
}
fn valid_duration(value: Duration) -> Result<(), Error> {
    if value.is_zero() || value > Duration::from_secs(120) {
        return Err(Error::Configuration(
            "deadline must be positive and at most 120 seconds",
        ));
    }
    Ok(())
}
/// Bind the native/session digest to every exact versioned QUIC profile field.
pub fn session_config(base: SessionConfig, profile: Profile) -> Result<SessionConfig, Error> {
    profile.validate()?;
    let mut bytes = Vec::with_capacity(160);
    bytes.extend_from_slice(match profile.datagram_format {
        DatagramFormat::Legacy => b"l2tunnel/genuine-quic/profile/v1\0",
        DatagramFormat::CommonCompact => b"l2tunnel/genuine-quic/common-compact/v1\0",
    });
    bytes.push(match base.layer {
        l2tunnel_device::PacketLayer::Ethernet => 1,
        l2tunnel_device::PacketLayer::Ip => 2,
    });
    bytes.extend_from_slice(&base.digest.0);
    bytes.extend_from_slice(&profile.application_id);
    bytes.push(match profile.traffic {
        Traffic::FullDuplex => 0,
        Traffic::HalfDuplex {
            sender: Direction::ClientToServer,
        } => 1,
        Traffic::HalfDuplex {
            sender: Direction::ServerToClient,
        } => 2,
    });
    bytes.extend_from_slice(&profile.lane.to_be_bytes());
    for value in [
        profile.max_datagram_bytes,
        profile.queued_datagrams,
        profile.control_window_bytes,
    ] {
        bytes.extend_from_slice(
            &u64::try_from(value)
                .map_err(|_| Error::Configuration("profile integer overflow"))?
                .to_be_bytes(),
        );
    }
    bytes.extend_from_slice(&profile.udp_payload_ceiling.to_be_bytes());
    for value in [profile.idle_timeout, profile.io_timeout] {
        bytes.extend_from_slice(&value.as_secs().to_be_bytes());
        bytes.extend_from_slice(&value.subsec_nanos().to_be_bytes());
    }
    Ok(SessionConfig {
        layer: base.layer,
        digest: ConfigDigest(hash(&bytes)),
    })
}
/// Local QUIC congestion controller selection (does not alter wire session digest).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CongestionControl {
    /// Quinn's default loss-based CUBIC controller.
    #[default]
    Cubic,
    /// Model-based BBR controller (tolerates non-congestion random UDP loss and high BDP).
    Bbr,
}

/// Local QUIC transport tuning parameters applied to Quinn without altering
/// the authenticated [`Profile`] session digest, preserving wire compatibility
/// with older peers while enabling high-BDP windows, BBR, and larger DATAGRAM queues.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransportTuning {
    /// Selected local congestion controller.
    pub congestion_control: CongestionControl,
    /// Optional stream/connection flow-control window override (`1024..=16_777_216`).
    pub stream_window_bytes: Option<u32>,
    /// Optional QUIC DATAGRAM receive buffer override (`1024..=16_777_216`).
    pub datagram_receive_buffer_bytes: Option<usize>,
    /// Optional QUIC DATAGRAM send buffer override (`1024..=16_777_216`).
    pub datagram_send_buffer_bytes: Option<usize>,
    /// Allow QUIC connection migration on server endpoints (default `false`).
    pub allow_migration: bool,
    /// Enable QUIC PLPMTUD discovery (default `false`).
    pub enable_plpmtud: bool,
}

impl TransportTuning {
    /// High-throughput hub transport tuning: loss-tolerant `TunnelBbr`, 4 MiB flow-control
    /// windows, 4 MiB RX / 256 KiB TX DATAGRAM buffers (preventing send-side bufferbloat),
    /// and QUIC connection migration enabled.
    pub const fn high_throughput_hub() -> Self {
        Self {
            congestion_control: CongestionControl::Bbr,
            stream_window_bytes: Some(4 * 1024 * 1024),
            datagram_receive_buffer_bytes: Some(4 * 1024 * 1024),
            datagram_send_buffer_bytes: Some(256 * 1024),
            allow_migration: true,
            enable_plpmtud: false,
        }
    }

    /// High-throughput P2P Common transport tuning: loss-tolerant `TunnelBbr`,
    /// 4 MiB stream windows, and 4 MiB RX / 256 KiB TX DATAGRAM buffers (matching
    /// Hub tuning without altering the negotiated wire `policy_digest`).
    pub const fn high_throughput_common() -> Self {
        Self {
            congestion_control: CongestionControl::Bbr,
            stream_window_bytes: Some(4 * 1024 * 1024),
            datagram_receive_buffer_bytes: Some(4 * 1024 * 1024),
            datagram_send_buffer_bytes: Some(256 * 1024),
            allow_migration: false,
            enable_plpmtud: false,
        }
    }

    fn validate(self) -> Result<(), Error> {
        if let Some(w) = self.stream_window_bytes
            && !(1024..=16 * 1024 * 1024).contains(&w)
        {
            return Err(Error::Configuration(
                "QUIC stream window override out of bounds",
            ));
        }
        if let Some(b) = self.datagram_receive_buffer_bytes
            && !(1024..=16 * 1024 * 1024).contains(&b)
        {
            return Err(Error::Configuration(
                "QUIC datagram receive buffer override out of bounds",
            ));
        }
        if let Some(b) = self.datagram_send_buffer_bytes
            && !(1024..=16 * 1024 * 1024).contains(&b)
        {
            return Err(Error::Configuration(
                "QUIC datagram send buffer override out of bounds",
            ));
        }
        Ok(())
    }
}

/// Verified QUIC client TLS settings; no early data or resumption, optional explicit SNI.
#[derive(Clone)]
pub struct ClientConfig {
    pub(super) inner: quinn::ClientConfig,
    roots: Arc<rustls::RootCertStore>,
    sni: ClientSni,
    server_pin: Option<ServerIdentity>,
    transport: Arc<quinn::TransportConfig>,
    pub(super) tuning: TransportTuning,
    pub(super) disguise: QuicDisguise,
    pub(super) wire_defense: QuicWireDefense,
    prefer_low_sport: bool,
    pub(super) profile: Profile,
    pub(super) limits: EndpointLimits,
}
/// QUIC server TLS settings plus its exact certificate identity.
#[derive(Clone)]
pub struct ServerConfig {
    pub(super) inner: quinn::ServerConfig,
    certificates: Vec<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
    crypto: Arc<quinn::crypto::rustls::QuicServerConfig>,
    pub(super) tuning: TransportTuning,
    pub(super) disguise: QuicDisguise,
    pub(super) wire_defense: QuicWireDefense,
    pub(super) identity: ServerIdentity,
    pub(super) profile: Profile,
    pub(super) limits: EndpointLimits,
}
impl ClientConfig {
    /// Build TLS 1.3 certificate/name verification from bounded DER trust roots (SNI disabled).
    pub fn from_der_roots(
        certificates: &[Vec<u8>],
        profile: Profile,
        limits: EndpointLimits,
    ) -> Result<Self, Error> {
        Self::from_der_roots_with_policy(certificates, ClientSni::Disabled, None, profile, limits)
    }

    /// Build TLS 1.3 certificate/name verification from bounded DER trust roots
    /// plus an optional pinned server leaf certificate SHA-256 digest (`CONN-02`, SNI disabled).
    pub fn from_der_roots_with_pin(
        certificates: &[Vec<u8>],
        server_pin: Option<ServerIdentity>,
        profile: Profile,
        limits: EndpointLimits,
    ) -> Result<Self, Error> {
        Self::from_der_roots_with_policy(
            certificates,
            ClientSni::Disabled,
            server_pin,
            profile,
            limits,
        )
    }

    /// Build TLS 1.3 certificate/name verification from bounded DER trust roots
    /// with explicit ClientHello SNI policy (`ClientSni`) and optional server leaf
    /// certificate SHA-256 pin. When `ClientSni::Named(host)` is set, the QUIC
    /// Initial TLS ClientHello carries `host` in SNI while certificate verification
    /// still strictly validates the connection's `server_name` and optional `server_pin`.
    pub fn from_der_roots_with_policy(
        certificates: &[Vec<u8>],
        sni: ClientSni,
        server_pin: Option<ServerIdentity>,
        profile: Profile,
        limits: EndpointLimits,
    ) -> Result<Self, Error> {
        profile.validate()?;
        limits.validate()?;
        validate_certs(certificates, 64)?;
        if let ClientSni::Named(ref name) = sni {
            let _ = ClientSni::named(name)
                .map_err(|_| Error::Configuration("invalid QUIC ClientHello SNI DNS name"))?;
        }
        let mut roots = rustls::RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(CertificateDer::from(certificate.clone()))
                .map_err(|_| Error::Configuration("invalid root certificate"))?;
        }
        let roots = Arc::new(roots);
        let tuning = TransportTuning::default();
        let disguise = QuicDisguise::Legacy;
        let wire_defense = QuicWireDefense::Standard;
        let transport_cfg = Arc::new(transport_tuned(
            profile,
            false,
            tuning,
            &disguise,
            &wire_defense,
        )?);
        let inner = build_quinn_client_config(
            Arc::clone(&roots),
            false,
            None,
            server_pin,
            disguise.alpn(&profile.application_id),
            Arc::clone(&transport_cfg),
        )?;
        Ok(Self {
            inner,
            roots,
            sni,
            server_pin,
            transport: transport_cfg,
            tuning,
            disguise,
            wire_defense,
            prefer_low_sport: false,
            profile,
            limits,
        })
    }

    /// Return the effective [`ClientSni`] policy configured on this QUIC client.
    pub fn sni(&self) -> &ClientSni {
        &self.sni
    }

    /// Return the active [`QuicDisguise`] mode configured on this QUIC client.
    pub fn disguise(&self) -> &QuicDisguise {
        &self.disguise
    }

    /// Return the active [`QuicWireDefense`] mode configured on this QUIC client.
    pub fn wire_defense(&self) -> &QuicWireDefense {
        &self.wire_defense
    }

    /// Configure whether client socket binding should sample local source ports `sport <= dport`.
    pub const fn with_prefer_low_sport(mut self, enabled: bool) -> Self {
        self.prefer_low_sport = enabled;
        self
    }

    /// Whether `sport <= dport` client port sampling is preferred.
    pub const fn prefer_low_sport(&self) -> bool {
        self.prefer_low_sport
    }

    fn rebuild_inner(&mut self) -> Result<(), Error> {
        let transport_cfg = Arc::new(transport_tuned(
            self.profile,
            false,
            self.tuning,
            &self.disguise,
            &self.wire_defense,
        )?);
        let inner = build_quinn_client_config(
            Arc::clone(&self.roots),
            false,
            None,
            self.server_pin,
            self.disguise.alpn(&self.profile.application_id),
            Arc::clone(&transport_cfg),
        )?;
        self.transport = transport_cfg;
        self.inner = inner;
        Ok(())
    }

    /// Apply local QUIC transport tuning (e.g. BBR congestion control, larger
    /// flow-control/DATAGRAM buffers) without changing the authenticated profile digest.
    pub fn with_transport_tuning(mut self, tuning: TransportTuning) -> Result<Self, Error> {
        tuning.validate()?;
        self.tuning = tuning;
        self.rebuild_inner()?;
        Ok(self)
    }

    /// Configure application-layer QUIC disguise ([`QuicDisguise::Legacy`] or
    /// [`QuicDisguise::Http3Masquerade`] with `ALPN = h3` and browser-closer stream parameters).
    pub fn with_disguise(mut self, disguise: QuicDisguise) -> Result<Self, Error> {
        disguise.validate()?;
        self.disguise = disguise;
        self.rebuild_inner()?;
        Ok(self)
    }

    /// Configure outer UDP wire defense (`Standard`, `DummyPrelude`, `KeyedObfs`,
    /// `StunPrelude`, `StunCover`, or `StunAuto`).
    pub fn with_wire_defense(mut self, defense: QuicWireDefense) -> Result<Self, Error> {
        defense.validate()?;
        self.wire_defense = defense;
        self.rebuild_inner()?;
        Ok(self)
    }

    /// Cap one endpoint's transport without mutating the authenticated profile.
    pub(super) fn limit_udp_payload(&mut self, limit: u16) -> Result<Option<u16>, Error> {
        let overhead = u16::try_from(self.wire_defense.wire_overhead_bytes())
            .map_err(|_| Error::Configuration("invalid QUIC wire overhead"))?;
        let mtu = limit.saturating_sub(overhead);
        if mtu < 1200 {
            return Err(Error::Configuration(
                "route MTU too small for a 1200-byte QUIC payload",
            ));
        }
        if limit >= self.profile.udp_payload_ceiling {
            return Ok(None);
        }
        let mut transport = transport_tuned(
            self.profile,
            false,
            self.tuning,
            &self.disguise,
            &self.wire_defense,
        )?;
        transport
            .initial_mtu(mtu)
            .min_mtu(mtu)
            .mtu_discovery_config(None);
        self.transport = Arc::new(transport);
        self.inner.transport_config(Arc::clone(&self.transport));
        Ok(Some(mtu))
    }

    pub(super) fn connect_config(
        &self,
        verification_name: &str,
    ) -> Result<(quinn::ClientConfig, String), Error> {
        match &self.sni {
            ClientSni::Disabled => Ok((self.inner.clone(), verification_name.to_owned())),
            ClientSni::Named(wire_name) => {
                let verify = ServerName::try_from(verification_name.to_owned())
                    .map_err(|_| Error::Configuration("invalid QUIC verification server_name"))?;
                let cfg = build_quinn_client_config(
                    Arc::clone(&self.roots),
                    true,
                    Some(verify),
                    self.server_pin,
                    self.disguise.alpn(&self.profile.application_id),
                    Arc::clone(&self.transport),
                )?;
                Ok((cfg, wire_name.clone()))
            }
        }
    }
}

fn build_quinn_client_config(
    roots: Arc<rustls::RootCertStore>,
    enable_sni: bool,
    verification_name: Option<ServerName<'static>>,
    server_pin: Option<ServerIdentity>,
    alpn: Vec<u8>,
    transport_cfg: Arc<quinn::TransportConfig>,
) -> Result<quinn::ClientConfig, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = if verification_name.is_some() || server_pin.is_some() {
        let delegate =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
                .build()
                .map_err(|_| Error::Configuration("QUIC TLS server verifier"))?;
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Configuration("TLS 1.3 configuration"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                delegate,
                verification_name,
                pin: server_pin,
            }))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Configuration("TLS 1.3 configuration"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.enable_sni = enable_sni;
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    tls.alpn_protocols = vec![alpn];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| Error::Configuration("QUIC TLS provider"))?;
    let mut inner = quinn::ClientConfig::new(Arc::new(crypto));
    inner.transport_config(transport_cfg);
    Ok(inner)
}

#[derive(Debug)]
struct PinnedVerifier {
    delegate: Arc<rustls::client::WebPkiServerVerifier>,
    verification_name: Option<ServerName<'static>>,
    pin: Option<ServerIdentity>,
}

#[derive(Debug)]
struct QuicPinMismatchError;

impl std::fmt::Display for QuicPinMismatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QUIC server leaf certificate SHA-256 pin mismatch")
    }
}

impl std::error::Error for QuicPinMismatchError {}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let effective_name = self.verification_name.as_ref().unwrap_or(server_name);
        let verified = self.delegate.verify_server_cert(
            end_entity,
            intermediates,
            effective_name,
            ocsp_response,
            now,
        )?;
        if let Some(pin) = self.pin {
            let actual = hash(end_entity.as_ref());
            let diff = actual
                .iter()
                .zip(pin.0.iter())
                .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
            if diff != 0 {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                        QuicPinMismatchError,
                    ))),
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.delegate.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.delegate.root_hint_subjects()
    }
}
impl ServerConfig {
    /// Build a TLS 1.3 server from bounded DER leaf-first certificate chain and key.
    pub fn from_der(
        certificates: &[Vec<u8>],
        key: &[u8],
        profile: Profile,
        limits: EndpointLimits,
    ) -> Result<Self, Error> {
        profile.validate()?;
        limits.validate()?;
        validate_certs(certificates, 16)?;
        if key.is_empty() || key.len() > 65536 {
            return Err(Error::Configuration("invalid key length"));
        }
        let disguise = QuicDisguise::Legacy;
        let wire_defense = QuicWireDefense::Standard;
        let tuning = TransportTuning::default();
        let crypto =
            build_server_crypto(certificates, key, disguise.alpn(&profile.application_id))?;
        let inner = build_quinn_server_config(
            Arc::clone(&crypto),
            profile,
            limits,
            tuning,
            &disguise,
            &wire_defense,
        )?;
        Ok(Self {
            inner,
            certificates: certificates.to_vec(),
            key: Zeroizing::new(key.to_vec()),
            crypto,
            tuning,
            disguise,
            wire_defense,
            identity: ServerIdentity(hash(&certificates[0])),
            profile,
            limits,
        })
    }

    /// Return the active [`QuicDisguise`] mode configured on this QUIC server.
    pub fn disguise(&self) -> &QuicDisguise {
        &self.disguise
    }

    /// Return the active [`QuicWireDefense`] mode configured on this QUIC server.
    pub fn wire_defense(&self) -> &QuicWireDefense {
        &self.wire_defense
    }

    /// Apply local QUIC transport tuning (e.g. BBR congestion control, larger
    /// flow-control/DATAGRAM buffers, migration) without changing the authenticated profile digest.
    pub fn with_transport_tuning(mut self, tuning: TransportTuning) -> Result<Self, Error> {
        tuning.validate()?;
        self.tuning = tuning;
        self.inner = build_quinn_server_config(
            Arc::clone(&self.crypto),
            self.profile,
            self.limits,
            self.tuning,
            &self.disguise,
            &self.wire_defense,
        )?;
        Ok(self)
    }

    /// Configure application-layer QUIC disguise ([`QuicDisguise::Legacy`] or
    /// [`QuicDisguise::Http3Masquerade`] with `ALPN = h3`, browser-closer limits, and decoy `404`).
    pub fn with_disguise(mut self, disguise: QuicDisguise) -> Result<Self, Error> {
        disguise.validate()?;
        let crypto = build_server_crypto(
            &self.certificates,
            &self.key,
            disguise.alpn(&self.profile.application_id),
        )?;
        self.disguise = disguise;
        self.crypto = crypto;
        self.inner = build_quinn_server_config(
            Arc::clone(&self.crypto),
            self.profile,
            self.limits,
            self.tuning,
            &self.disguise,
            &self.wire_defense,
        )?;
        Ok(self)
    }

    /// Configure outer UDP wire defense (`Standard`, `DummyPrelude`, `KeyedObfs`,
    /// `StunPrelude`, `StunCover`, or `StunAuto`).
    pub fn with_wire_defense(mut self, defense: QuicWireDefense) -> Result<Self, Error> {
        defense.validate()?;
        self.wire_defense = defense;
        self.inner = build_quinn_server_config(
            Arc::clone(&self.crypto),
            self.profile,
            self.limits,
            self.tuning,
            &self.disguise,
            &self.wire_defense,
        )?;
        Ok(self)
    }
}

fn build_server_crypto(
    certificates: &[Vec<u8>],
    key: &[u8],
    alpn: Vec<u8>,
) -> Result<Arc<quinn::crypto::rustls::QuicServerConfig>, Error> {
    let private = PrivateKeyDer::try_from(key.to_vec())
        .map_err(|_| Error::Configuration("invalid private key"))?;
    let chain = certificates
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| Error::Configuration("TLS 1.3 configuration"))?
    .with_no_client_auth()
    .with_single_cert(chain, private)
    .map_err(|_| Error::Configuration("invalid TLS certificate/key"))?;
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls.alpn_protocols = vec![alpn];
    Ok(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|_| Error::Configuration("QUIC TLS provider"))?,
    ))
}

fn build_quinn_server_config(
    crypto: Arc<quinn::crypto::rustls::QuicServerConfig>,
    profile: Profile,
    limits: EndpointLimits,
    tuning: TransportTuning,
    disguise: &QuicDisguise,
    wire_defense: &QuicWireDefense,
) -> Result<quinn::ServerConfig, Error> {
    let mut inner = quinn::ServerConfig::with_crypto(crypto);
    inner.transport_config(Arc::new(transport_tuned(
        profile,
        true,
        tuning,
        disguise,
        wire_defense,
    )?));
    inner.migration(tuning.allow_migration);
    inner.max_incoming(limits.pending_connections);
    inner.incoming_buffer_size(65536);
    inner.incoming_buffer_size_total(
        u64::try_from(limits.pending_connections)
            .map_err(|_| Error::Configuration("pending capacity overflow"))?
            * 65536,
    );
    // Quinn Retry timestamps have whole-second precision. Keep subsecond
    // authentication deadlines independent from token rounding.
    inner.retry_token_lifetime(limits.handshake_timeout.max(Duration::from_secs(2)));
    Ok(inner)
}
fn validate_certs(certs: &[Vec<u8>], max: usize) -> Result<(), Error> {
    if certs.is_empty()
        || certs.len() > max
        || certs.iter().any(|x| x.is_empty() || x.len() > 65536)
    {
        return Err(Error::Configuration("invalid certificate count/length"));
    }
    Ok(())
}
fn transport_tuned(
    profile: Profile,
    server: bool,
    tuning: TransportTuning,
    disguise: &QuicDisguise,
    wire_defense: &QuicWireDefense,
) -> Result<quinn::TransportConfig, Error> {
    tuning.validate()?;
    let mut config = quinn::TransportConfig::default();
    match disguise {
        QuicDisguise::Legacy => {
            config.max_concurrent_bidi_streams(u32::from(server).into());
            config.max_concurrent_uni_streams(0u32.into());
            config.allow_spin(false);
        }
        QuicDisguise::Http3Masquerade(_) => {
            config.max_concurrent_bidi_streams(100u32.into());
            config.max_concurrent_uni_streams(3u32.into());
            config.allow_spin(true);
        }
    }
    let window = tuning.stream_window_bytes.unwrap_or(
        u32::try_from(profile.control_window_bytes)
            .map_err(|_| Error::Configuration("control window overflow"))?,
    );
    config.stream_receive_window(window.into());
    config.receive_window(window.into());
    config.send_window(u64::from(window));
    config.max_idle_timeout(Some(
        profile
            .idle_timeout
            .try_into()
            .map_err(|_| Error::Configuration("idle timeout overflow"))?,
    ));
    let obfs_overhead = u16::try_from(wire_defense.wire_overhead_bytes()).unwrap_or(8);
    let mtu = profile
        .udp_payload_ceiling
        .saturating_sub(obfs_overhead)
        .max(1200);
    config.initial_mtu(mtu);
    config.min_mtu(mtu);
    if tuning.enable_plpmtud {
        config.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    } else {
        config.mtu_discovery_config(None);
    }
    config.crypto_buffer_size(65536);
    // Disable UDP GSO so each QUIC DATAGRAM travels as an independent UDP packet rather
    // than coalescing 4-10 Swift symbols into one super-SKB that suffers correlated burst drops.
    config.enable_segmentation_offload(false);
    match tuning.congestion_control {
        CongestionControl::Cubic => {}
        CongestionControl::Bbr => {
            config
                .congestion_controller_factory(Arc::new(crate::tunnel_bbr::TunnelBbrConfig::new()));
        }
    }
    let rx_bytes = tuning
        .datagram_receive_buffer_bytes
        .unwrap_or(profile.datagram_queue_bytes()?);
    let tx_bytes = tuning
        .datagram_send_buffer_bytes
        .unwrap_or(profile.datagram_send_queue_bytes()?);
    config.datagram_receive_buffer_size(Some(rx_bytes));
    config.datagram_send_buffer_size(tx_bytes);
    Ok(config)
}
