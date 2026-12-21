//! File provisioning for native clients of the shared original-UDP service.
//! All paths are fixed children of the operator-selected profile directory.
use super::{
    common_cli::Plan, common_runtime_cli, credentials, datagram_profile::Common, live_tuning,
};
use crate::{Compression, ConnectionConfig, service};
use l2tunnel_core::Duplex;
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake as hs;
use l2tunnel_security::Role;
use serde::Deserialize;
use std::{collections::BTreeMap, io, net::SocketAddr, path::Path, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u16,
    carrier: String,
    cover: String,
    udp_bind: SocketAddr,
    udp_peer: SocketAddr,
    path_mtu: u16,
    tun_mtu: u16,
    noise_profile: String,
    handshake_seconds: u16,
    /// Optional explicit layer check (`"tun"` only on standard Android/Wintun L3).
    #[serde(default)]
    layer: Option<String>,
    /// Optional live FEC repair choices proposed at connect (e.g. `"off,1/8,1/4"`).
    #[serde(default)]
    tune_repair: Option<String>,
    /// Optional live device MTU choices proposed at connect (e.g. `"1280,1400,1500"`).
    #[serde(default)]
    tune_device_mtu: Option<String>,
    /// Optional live path MTU choices proposed at connect.
    #[serde(default)]
    tune_path_mtu: Option<String>,
    /// Optional TAP device name (Android root L2 TAP mode, default `"l2t-tap0"`).
    #[serde(default)]
    tap_device: Option<String>,
    /// Optional unicast Ethernet MAC for TAP mode (`02:aa:bb:cc:dd:ee`).
    #[serde(default)]
    tap_mac: Option<String>,
    /// Optional driverless VXLAN L2 local UDP bind (`IP:PORT`, requires `layer="tap"`).
    #[serde(default)]
    vxlan_bind: Option<String>,
    /// Optional driverless VXLAN L2 remote UDP peer (`IP:PORT`, requires `layer="tap"`).
    #[serde(default)]
    vxlan_peer: Option<String>,
    /// Optional driverless VXLAN L2 24-bit VNI (`0..=16777215`, requires `layer="tap"`).
    #[serde(default)]
    vxlan_vni: Option<u32>,
    /// Optional raw-packet protection suite (`"aead"` or `"integrity"`, default `"aead"`).
    #[serde(default)]
    raw_suite: Option<String>,
    /// Optional outer TLS cover ClientHello SNI for `raw-packet` carrier.
    #[serde(default)]
    sni: Option<String>,
    /// Optional outer TLS certificate verification hostname for `raw-packet` carrier.
    #[serde(default)]
    server_name: Option<String>,
    /// Optional 64-hex SHA-256 server leaf certificate pin for `raw-packet` carrier.
    #[serde(default)]
    server_pin_sha256: Option<String>,
}

impl Manifest {
    fn vxlan_count(&self) -> usize {
        [
            self.vxlan_bind
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty()),
            self.vxlan_peer
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty()),
            self.vxlan_vni.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
    }

    // A shared JSON schema must not silently discard settings when a
    // narrower attachment or carrier is selected.
    fn validate_options(&self, layer: PacketLayer) -> io::Result<()> {
        let specified = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        let vxlan = self.vxlan_count() != 0;
        if vxlan && layer != PacketLayer::Ethernet {
            return Err(invalid("VXLAN L2 attachment requires layer=\"tap\""));
        }
        if (specified(&self.tap_device) || specified(&self.tap_mac))
            && (layer != PacketLayer::Ethernet || vxlan)
        {
            return Err(invalid(
                "tap_device and tap_mac require kernel TAP without VXLAN",
            ));
        }
        if !self.carrier.trim().eq_ignore_ascii_case("raw-packet")
            && [
                &self.raw_suite,
                &self.sni,
                &self.server_name,
                &self.server_pin_sha256,
            ]
            .into_iter()
            .any(specified)
        {
            return Err(invalid(
                "raw_suite, sni, server_name and server_pin_sha256 require raw-packet",
            ));
        }
        Ok(())
    }
}

/// One validated local profile. Credentials are read with the platform file
/// policy while preparing each new service plan. Reconnects use that same plan.
pub struct UdpClientProfile {
    common: Common,
    connection: ConnectionConfig,
    plan: Plan,
    tuning: live_tuning::Policy,
    credentials: credentials::Client,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl UdpClientProfile {
    /// Read a bounded version-one manifest, exact peer catalog and provisioned
    /// identity. The loader performs no socket, route or device operations.
    pub fn load(directory: &Path) -> io::Result<Self> {
        let manifest: Manifest = serde_json::from_slice(&common_runtime_cli::read_document(
            &directory.join("client.json"),
        )?)
        .map_err(|_| invalid("invalid native client manifest"))?;
        if manifest.version != 1 || manifest.carrier != "udp" {
            return Err(invalid("native client requires version 1 and carrier udp"));
        }
        if let Some(layer) = manifest.layer.as_deref()
            && !layer.eq_ignore_ascii_case("tun")
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native L3 client only supports layer tun (TAP/VXLAN L2 is unsupported)",
            ));
        }
        manifest.validate_options(PacketLayer::Ip)?;
        // `udp_bind` may be unspecified (`0.0.0.0:0` / `[::]:0`) for dynamic mobile
        // interfaces (e.g., Android Wi-Fi/5G); `udp_peer` must always be a concrete endpoint.
        if manifest.udp_bind.is_ipv4() != manifest.udp_peer.is_ipv4()
            || manifest.udp_bind == manifest.udp_peer
            || manifest.udp_bind.ip().is_multicast()
            || manifest.udp_peer.port() == 0
            || manifest.udp_peer.ip().is_unspecified()
            || manifest.udp_peer.ip().is_multicast()
            || manifest.path_mtu < 1280
            || !(1280..=65519).contains(&manifest.tun_mtu)
            || !(1..=120).contains(&manifest.handshake_seconds)
        {
            return Err(invalid(
                "invalid native endpoints, MTU or handshake deadline",
            ));
        }
        let mut tune_opts = BTreeMap::new();
        if let Some(repair) = manifest.tune_repair {
            tune_opts.insert("--tune-repair".to_owned(), repair);
        }
        if let Some(mtu) = manifest.tune_device_mtu {
            tune_opts.insert("--tune-device-mtu".to_owned(), mtu);
        }
        if let Some(mtu) = manifest.tune_path_mtu {
            tune_opts.insert("--tune-path-mtu".to_owned(), mtu);
        }
        let tuning = live_tuning::policy("connect", &tune_opts)?;
        let appearance = match manifest.cover.as_str() {
            "quic-like" => l2tunnel_cover::Appearance::QuicLike,
            "media-like" => l2tunnel_cover::Appearance::MediaLike,
            "tls-like" => l2tunnel_cover::Appearance::TlsLike,
            "stun-like" => l2tunnel_cover::Appearance::StunLike,
            _ => return Err(invalid("unsupported UDP cover")),
        };
        let pattern = match manifest.noise_profile.as_str() {
            "ik" => hs::Profile::Ik,
            "ikpsk2" => hs::Profile::IkPsk2,
            _ => return Err(invalid("unsupported Noise profile")),
        };
        let plan = Plan::read(&directory.join("common.json"))?;
        plan.validate_carrier(false)?;
        if plan.initial().path_mtu() > usize::from(manifest.path_mtu) {
            return Err(invalid("Common descriptor exceeds configured path MTU"));
        }
        let psk = if matches!(pattern, hs::Profile::IkPsk2) {
            Some(credentials::read_secret(&directory.join("noise-psk.key"))?)
        } else {
            None
        };
        let noise = credentials::NoiseIdentity::new(
            credentials::read_secret(&directory.join("noise-private.key"))?,
            hs::PeerKey(credentials::read_public(&directory.join("noise-peer.pub"))?),
            pattern,
            psk,
        )?;
        let member = credentials::read_member(&directory.join("member.pk8"))?;
        let admission = credentials::Secret32::new(credentials::read_secret(
            &directory.join("admission.key"),
        )?)?;
        Ok(Self {
            common: Common {
                appearance,
                role: Role::Initiator,
                local: manifest.udp_bind,
                peer: manifest.udp_peer,
                maximum_mtu: usize::from(manifest.path_mtu),
                profile: pattern,
            },
            connection: ConnectionConfig {
                layer: PacketLayer::Ip,
                duplex: Duplex::Full,
                max_packet: usize::from(manifest.tun_mtu),
                compression: Compression::None,
                handshake_timeout: Duration::from_secs(u64::from(manifest.handshake_seconds)),
            },
            plan,
            tuning,
            credentials: credentials::Client::new(noise, member, admission)?,
        })
    }

    /// Exact requested local device MTU.
    pub fn tun_mtu(&self) -> usize {
        self.connection.max_packet
    }

    /// Original peer tuple to protect from capture by the native interface.
    pub fn peer(&self) -> SocketAddr {
        self.common.peer
    }

    /// Transfer the profile's credentials to the sole service plan owner. The
    /// resulting plan can be cloned for reconnect without reopening key files.
    pub fn prepare(self, attachment: service::Attachment) -> io::Result<service::Prepared> {
        let peers = self.credentials.noise().peers(Role::Initiator);
        let raw = self.common.raw(
            self.plan.initial().path_mtu(),
            self.connection.handshake_timeout,
            peers,
            self.credentials.member_key(),
        )?;
        let (overhead, capacity) = self.common.plan_geometry(&self.plan)?;
        let profile = self
            .plan
            .build(self.connection, raw, peers, capacity, overhead)?
            .with_tuning(self.tuning);
        service::Prepared::secure_udp_common_client(profile, self.credentials, attachment)
    }
}

/// Validated driverless VXLAN L2 overlay attachment for Android/Unix clients.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AndroidVxlanConfig {
    /// Local UDP socket address to bind the VXLAN VTEP.
    pub bind: SocketAddr,
    /// Remote VXLAN VTEP peer UDP endpoint.
    pub peer: SocketAddr,
    /// 24-bit VXLAN Network Identifier.
    pub vni: l2tunnel_vxlan::Vni,
    /// Maximum Ethernet frame size in bytes.
    pub max_frame_bytes: usize,
}

/// Outer TLS & raw-packet policy inputs for Android root Fake TCP (`raw-packet`).
#[cfg(unix)]
#[derive(Clone, Debug)]
struct AndroidRawOuter {
    ca_der: Vec<u8>,
    member_der: zeroize::Zeroizing<Vec<u8>>,
    server_name: String,
    sni: Option<String>,
    server_pin_sha256: Option<String>,
    raw_suite: String,
    explicit_policy_json: Option<Vec<u8>>,
}

/// Full Android Common v1 profile loader supporting:
/// - Unprivileged L3 TUN (`layer = "tun"`) + UDP covers (`quic-like`/`media-like`/`tls-like`)
/// - Rooted L2 TAP (`layer = "tap"`, kernel `IFF_TAP` with optional `tap_device` / `tap_mac`)
/// - Driverless L2 VXLAN (`layer = "tap"` + `vxlan_bind`/`vxlan_peer`/`vxlan_vni`)
/// - Rooted Fake TCP (`carrier = "raw-packet"`, real TLS 1.3 bootstrap + raw TCP-shaped packets,
///   with optional `cover = "tls-like"` inner framing, `sni`, `server_name`, `server_pin_sha256`,
///   and either `raw_policy.json` or automatic dynamic mobile IPv4 endpoint resolution).
#[cfg(unix)]
pub struct AndroidClientProfile {
    common: Common,
    connection: ConnectionConfig,
    plan: Plan,
    tuning: live_tuning::Policy,
    credentials: credentials::Client,
    carrier: String,
    tap_device: Option<String>,
    tap_mac: Option<[u8; 6]>,
    vxlan: Option<AndroidVxlanConfig>,
    raw_outer: Option<AndroidRawOuter>,
}

#[cfg(unix)]
fn validate_tap_device_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid(
            "tap_device must be 1..=15 ASCII letters, digits, '_' or '-'",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_mobile_raw_local(
    bind: SocketAddr,
    peer: SocketAddr,
) -> io::Result<std::net::SocketAddrV4> {
    let SocketAddr::V4(peer_v4) = peer else {
        return Err(invalid("raw-packet carrier requires an IPv4 peer address"));
    };
    let SocketAddr::V4(bind_v4) = bind else {
        return Err(invalid("raw-packet carrier requires an IPv4 bind address"));
    };
    let local_ip = if bind_v4.ip().is_unspecified() {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
        probe.connect(peer_v4)?;
        match probe.local_addr()? {
            SocketAddr::V4(addr) if !addr.ip().is_unspecified() => *addr.ip(),
            _ => {
                return Err(invalid(
                    "could not resolve local IPv4 address for raw-packet peer",
                ));
            }
        }
    } else {
        *bind_v4.ip()
    };
    let local_port = if bind_v4.port() == 0 {
        let probe = std::net::TcpListener::bind(std::net::SocketAddrV4::new(local_ip, 0))?;
        probe.local_addr()?.port()
    } else {
        bind_v4.port()
    };
    if local_port == 0 {
        return Err(invalid("could not allocate local port for raw-packet"));
    }
    Ok(std::net::SocketAddrV4::new(local_ip, local_port))
}

#[cfg(unix)]
impl AndroidClientProfile {
    /// Load and validate `client.json`, `common.json`, and credential files from `directory`.
    /// Opens no sockets, interfaces, or firewall rules.
    pub fn load(directory: &Path) -> io::Result<Self> {
        Self::load_inner(directory, None)
    }

    /// Load and validate an Android profile whose private credential files are owned by
    /// `expected_owner_uid` (used when `l2tunnel-android-service` runs elevated as UID 0
    /// via `su` or Shizuku Root while the Keystore-materialized runtime directory is owned
    /// by the authenticated Android app UID).
    #[cfg(unix)]
    pub fn load_for_owner(directory: &Path, expected_owner_uid: u32) -> io::Result<Self> {
        Self::load_inner(directory, Some(expected_owner_uid))
    }

    fn load_inner(directory: &Path, expected_owner_uid: Option<u32>) -> io::Result<Self> {
        use std::io::Read;
        let manifest: Manifest = serde_json::from_slice(&common_runtime_cli::read_document(
            &directory.join("client.json"),
        )?)
        .map_err(|_| invalid("invalid Android client manifest"))?;
        if manifest.version != 1 {
            return Err(invalid("Android client manifest requires version 1"));
        }
        let carrier = manifest.carrier.trim().to_ascii_lowercase();
        if carrier != "udp" && carrier != "raw-packet" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "unsupported Android client carrier '{carrier}' (expected udp or raw-packet)"
                ),
            ));
        }
        let layer = match manifest.layer.as_deref().unwrap_or("tun").trim() {
            s if s.eq_ignore_ascii_case("tun") => PacketLayer::Ip,
            s if s.eq_ignore_ascii_case("tap") => PacketLayer::Ethernet,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported Android layer '{other}' (expected tun or tap)"),
                ));
            }
        };
        if manifest.udp_bind.is_ipv4() != manifest.udp_peer.is_ipv4()
            || manifest.udp_bind == manifest.udp_peer
            || manifest.udp_bind.ip().is_multicast()
            || manifest.udp_peer.port() == 0
            || manifest.udp_peer.ip().is_unspecified()
            || manifest.udp_peer.ip().is_multicast()
            || manifest.path_mtu < 1280
            || !(1280..=65519).contains(&manifest.tun_mtu)
            || !(1..=120).contains(&manifest.handshake_seconds)
        {
            return Err(invalid(
                "invalid native endpoints, MTU or handshake deadline",
            ));
        }
        manifest.validate_options(layer)?;
        let vxlan_count = manifest.vxlan_count();
        let vxlan = if vxlan_count == 0 {
            None
        } else {
            if vxlan_count != 3 {
                return Err(invalid(
                    "VXLAN L2 requires all of vxlan_bind, vxlan_peer, and vxlan_vni",
                ));
            }
            let bind: SocketAddr = manifest
                .vxlan_bind
                .as_deref()
                .ok_or_else(|| invalid("missing vxlan_bind"))?
                .trim()
                .parse()
                .map_err(|_| invalid("invalid vxlan_bind (expected IP:PORT)"))?;
            let peer: SocketAddr = manifest
                .vxlan_peer
                .as_deref()
                .ok_or_else(|| invalid("missing vxlan_peer"))?
                .trim()
                .parse()
                .map_err(|_| invalid("invalid vxlan_peer (expected IP:PORT)"))?;
            if bind.is_ipv4() != peer.is_ipv4()
                || bind == peer
                || bind.ip().is_multicast()
                || peer.port() == 0
                || peer.ip().is_unspecified()
                || peer.ip().is_multicast()
            {
                return Err(invalid("invalid vxlan_bind/vxlan_peer endpoint pair"));
            }
            let raw_vni = manifest
                .vxlan_vni
                .ok_or_else(|| invalid("missing vxlan_vni"))?;
            let vni = l2tunnel_vxlan::Vni::new(raw_vni)
                .map_err(|_| invalid("vxlan_vni out of 24-bit VXLAN range (0..=16777215)"))?;
            Some(AndroidVxlanConfig {
                bind,
                peer,
                vni,
                max_frame_bytes: usize::from(manifest.tun_mtu),
            })
        };
        let tap_mac = match manifest
            .tap_mac
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(text) => Some(parse_tap_mac(text)?),
            None => None,
        };
        let tap_device = if layer == PacketLayer::Ethernet && vxlan.is_none() {
            let dev = manifest
                .tap_device
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("l2t-tap0")
                .to_owned();
            validate_tap_device_name(&dev)?;
            Some(dev)
        } else {
            None
        };

        let mut tune_opts = BTreeMap::new();
        if let Some(repair) = manifest.tune_repair {
            tune_opts.insert("--tune-repair".to_owned(), repair);
        }
        if let Some(mtu) = manifest.tune_device_mtu {
            tune_opts.insert("--tune-device-mtu".to_owned(), mtu);
        }
        if let Some(mtu) = manifest.tune_path_mtu {
            tune_opts.insert("--tune-path-mtu".to_owned(), mtu);
        }
        let tuning = live_tuning::policy("connect", &tune_opts)?;
        let appearance = match manifest.cover.as_str() {
            "quic-like" => l2tunnel_cover::Appearance::QuicLike,
            "media-like" => l2tunnel_cover::Appearance::MediaLike,
            "tls-like" => l2tunnel_cover::Appearance::TlsLike,
            "stun-like" => l2tunnel_cover::Appearance::StunLike,
            _ => return Err(invalid("unsupported UDP/raw cover")),
        };
        let pattern = match manifest.noise_profile.as_str() {
            "ik" => hs::Profile::Ik,
            "ikpsk2" => hs::Profile::IkPsk2,
            _ => return Err(invalid("unsupported Noise profile")),
        };
        let plan = Plan::read(&directory.join("common.json"))?;
        plan.validate_carrier(false)?;
        if plan.initial().path_mtu() > usize::from(manifest.path_mtu) {
            return Err(invalid("Common descriptor exceeds configured path MTU"));
        }
        let read_secret = |path: &Path| -> io::Result<zeroize::Zeroizing<[u8; 32]>> {
            #[cfg(unix)]
            if let Some(uid) = expected_owner_uid {
                return credentials::read_secret_owned_by(path, uid);
            }
            credentials::read_secret(path)
        };
        let read_member_der = |path: &Path| -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
            #[cfg(unix)]
            if let Some(uid) = expected_owner_uid {
                return credentials::read_member_der_owned_by(path, uid);
            }
            credentials::read_member_der(path)
        };
        let psk = if matches!(pattern, hs::Profile::IkPsk2) {
            Some(read_secret(&directory.join("noise-psk.key"))?)
        } else {
            None
        };
        let noise = credentials::NoiseIdentity::new(
            read_secret(&directory.join("noise-private.key"))?,
            hs::PeerKey(credentials::read_public(&directory.join("noise-peer.pub"))?),
            pattern,
            psk,
        )?;
        let member_der = read_member_der(&directory.join("member.pk8"))?;
        let member =
            l2tunnel_identity::IdentityKey::from_pkcs8(&member_der).map_err(io::Error::other)?;
        let admission = credentials::Secret32::new(read_secret(&directory.join("admission.key"))?)?;

        let raw_outer = if carrier == "raw-packet" {
            if !manifest.udp_peer.is_ipv4() || !manifest.udp_bind.is_ipv4() {
                return Err(invalid("raw-packet carrier requires IPv4 endpoints"));
            }
            let ca_path = directory.join("server.cert.der");
            let file = std::fs::File::open(&ca_path).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "raw-packet carrier requires server.cert.der in profile directory",
                )
            })?;
            let mut ca_der = Vec::new();
            file.take(65_537).read_to_end(&mut ca_der)?;
            if ca_der.is_empty() || ca_der.len() > 65_536 {
                return Err(invalid("server.cert.der exceeds 64 KiB bound or is empty"));
            }
            let raw_suite = manifest
                .raw_suite
                .as_deref()
                .unwrap_or("aead")
                .trim()
                .to_ascii_lowercase();
            if raw_suite != "aead" && raw_suite != "integrity" {
                return Err(invalid("raw_suite must be 'aead' or 'integrity'"));
            }
            let server_name = manifest
                .server_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("l2tunnel.internal")
                .to_owned();
            let sni = manifest
                .sni
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(str::to_owned);
            let server_pin_sha256 = manifest
                .server_pin_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(pin) = &server_pin_sha256 {
                l2tunnel_auth::ServerIdentity::from_hex(pin)
                    .map_err(|_| invalid("invalid server_pin_sha256 (expected 64 hex chars)"))?;
            }
            let policy_path = directory.join("raw_policy.json");
            let explicit_policy_json = if policy_path.is_file() {
                Some(common_runtime_cli::read_document(&policy_path)?)
            } else {
                None
            };
            Some(AndroidRawOuter {
                ca_der,
                member_der,
                server_name,
                sni,
                server_pin_sha256,
                raw_suite,
                explicit_policy_json,
            })
        } else {
            None
        };

        Ok(Self {
            common: Common {
                appearance,
                role: Role::Initiator,
                local: manifest.udp_bind,
                peer: manifest.udp_peer,
                maximum_mtu: usize::from(manifest.path_mtu),
                profile: pattern,
            },
            connection: ConnectionConfig {
                layer,
                duplex: Duplex::Full,
                max_packet: usize::from(manifest.tun_mtu),
                compression: Compression::None,
                handshake_timeout: Duration::from_secs(u64::from(manifest.handshake_seconds)),
            },
            plan,
            tuning,
            credentials: credentials::Client::new(noise, member, admission)?,
            carrier,
            tap_device,
            tap_mac,
            vxlan,
            raw_outer,
        })
    }

    /// Selected packet layer (`PacketLayer::Ip` for TUN, `PacketLayer::Ethernet` for TAP/VXLAN).
    pub fn layer(&self) -> PacketLayer {
        self.connection.layer
    }

    /// Selected outer carrier (`"udp"` or `"raw-packet"`).
    pub fn carrier(&self) -> &str {
        &self.carrier
    }

    /// Whether this profile requires root (`CAP_NET_ADMIN` / `CAP_NET_RAW`).
    pub fn requires_root(&self) -> bool {
        (self.connection.layer == PacketLayer::Ethernet && self.vxlan.is_none())
            || self.carrier == "raw-packet"
    }

    /// Kernel TAP interface name when using root L2 TAP.
    pub fn tap_device(&self) -> Option<&str> {
        self.tap_device.as_deref()
    }

    /// Optional explicit unicast Ethernet MAC for kernel TAP.
    pub fn tap_mac(&self) -> Option<[u8; 6]> {
        self.tap_mac
    }

    /// Driverless VXLAN L2 overlay settings, if configured.
    pub fn vxlan(&self) -> Option<AndroidVxlanConfig> {
        self.vxlan
    }

    /// Exact requested local device MTU.
    pub fn tun_mtu(&self) -> usize {
        self.connection.max_packet
    }

    /// Outer peer socket address.
    pub fn peer(&self) -> SocketAddr {
        self.common.peer
    }

    /// Prepare a standard UDP-cover Common client plan (`carrier = "udp"`).
    pub fn prepare_udp(self, attachment: service::Attachment) -> io::Result<service::Prepared> {
        if self.carrier != "udp" {
            return Err(invalid("prepare_udp called on non-UDP Android profile"));
        }
        let peers = self.credentials.noise().peers(Role::Initiator);
        let raw = self.common.raw(
            self.plan.initial().path_mtu(),
            self.connection.handshake_timeout,
            peers,
            self.credentials.member_key(),
        )?;
        let (overhead, capacity) = self.common.plan_geometry(&self.plan)?;
        let profile = self
            .plan
            .build(self.connection, raw, peers, capacity, overhead)?
            .with_tuning(self.tuning);
        service::Prepared::secure_udp_common_client(profile, self.credentials, attachment)
    }

    /// Prepare a Fake TCP (`carrier = "raw-packet"`) Common client plan using the
    /// caller-supplied [`crate::raw_packet::common::PacketOpener`].
    pub fn prepare_raw(
        mut self,
        opener: crate::raw_packet::common::PacketOpener,
        attachment: service::Attachment,
    ) -> io::Result<service::Prepared> {
        use l2tunnel_auth::{ClientSni, ClientTls, MemberKey, ServerIdentity};
        if self.carrier != "raw-packet" {
            return Err(invalid(
                "prepare_raw called on non-raw-packet Android profile",
            ));
        }
        let outer = self
            .raw_outer
            .take()
            .ok_or_else(|| invalid("missing raw-packet outer TLS configuration"))?;
        let raw_settings = match outer.explicit_policy_json {
            Some(bytes) => {
                let settings = crate::raw_packet::common::Settings::from_json(&bytes)?;
                let (fwd_local, fwd_peer) = settings.forward();
                self.common.local = SocketAddr::V4(fwd_local);
                self.common.peer = SocketAddr::V4(fwd_peer);
                settings
            }
            None => {
                let local_v4 = resolve_mobile_raw_local(self.common.local, self.common.peer)?;
                let SocketAddr::V4(peer_v4) = self.common.peer else {
                    return Err(invalid("raw-packet carrier requires IPv4 peer"));
                };
                self.common.local = SocketAddr::V4(local_v4);
                let policy_json = serde_json::json!({
                    "version": 1,
                    "profile": "raw-common-carrier-v1",
                    "forward": {
                        "local": local_v4.to_string(),
                        "peer": peer_v4.to_string()
                    },
                    "reverse": null,
                    "packet": {
                        "mtu": self.common.maximum_mtu,
                        "protection": outer.raw_suite,
                        "queue_packets": 8,
                        "horizon_bytes": 32768,
                        "minimum_transfer_bytes": 65536,
                        "bytes_per_second": 1_048_576,
                        "packets_per_second": 2048,
                        "burst_bytes": 16384,
                        "burst_packets": 32,
                        "max_key_packets": 1_048_576,
                        "max_key_bytes": 1_073_741_824
                    }
                });
                let bytes = serde_json::to_vec(&policy_json).map_err(io::Error::other)?;
                crate::raw_packet::common::Settings::from_json(&bytes)?
            }
        };
        let peers = self.credentials.noise().peers(Role::Initiator);
        let mut raw_udp = self.common.raw(
            self.plan.initial().path_mtu(),
            self.connection.handshake_timeout,
            peers,
            self.credentials.member_key(),
        )?;
        let policy = raw_settings.packet_policy();
        let tls_cover = self.common.appearance == l2tunnel_cover::Appearance::TlsLike;
        let geometry = policy.record_geometry().map_err(io::Error::other)?;
        let final_geometry = policy
            .final_record_geometry_with_tls_cover(tls_cover)
            .map_err(io::Error::other)?;
        let (overhead, _) = self
            .common
            .raw_geometry(&mut raw_udp, geometry, final_geometry)?;
        let maximum_body = self
            .plan
            .protected_body_capacity(final_geometry.max_record_bytes)?;
        let profile = self
            .plan
            .build_raw(
                self.connection,
                raw_udp,
                peers,
                maximum_body,
                overhead,
                policy,
            )?
            .with_tuning(self.tuning);
        let sni = match outer.sni.as_deref() {
            Some(name) => ClientSni::named(name).map_err(|_| invalid("invalid sni"))?,
            None => ClientSni::default(),
        };
        let pin = match outer.server_pin_sha256.as_deref() {
            Some(hex) => Some(
                ServerIdentity::from_hex(hex).map_err(|_| invalid("invalid server_pin_sha256"))?,
            ),
            None => None,
        };
        let tls = ClientTls::from_der_roots_with_policy(&[outer.ca_der], sni, pin)
            .map_err(io::Error::other)?;
        let member = std::sync::Arc::new(
            MemberKey::from_pkcs8(&outer.member_der).map_err(io::Error::other)?,
        );
        service::Prepared::secure_udp_common_raw_client(
            profile,
            raw_settings,
            service::Client {
                remote: self.common.peer,
                tls,
                server_name: outer.server_name,
                member,
            },
            self.credentials,
            opener,
            attachment,
        )
    }
}

/// Native device attachment details resolved from a [`crate::local::ProfileDocument`]
/// when opening a platform TUN (L3) or TAP (L2) adapter.
#[cfg(any(unix, windows))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAttachmentRequest<'a> {
    /// Selected packet layer (`PacketLayer::Ip` for TUN or `PacketLayer::Ethernet` for TAP).
    pub layer: PacketLayer,
    /// Configured inner device MTU / max packet size.
    pub mtu: u16,
    /// Outer tunnel peer socket address (used for route-loop refusal).
    pub peer: SocketAddr,
    /// Optional explicit IPv4/prefix override (`--tun-address` or `--address`).
    pub address_override: Option<&'a str>,
    /// Optional explicit adapter alias (`--device`).
    pub device_name: Option<&'a str>,
    /// Optional explicit unicast Ethernet MAC address (`--tap-mac`, TAP only).
    pub tap_mac: Option<[u8; 6]>,
}

#[cfg(any(unix, windows))]
fn parse_tap_mac(text: &str) -> io::Result<[u8; 6]> {
    let trimmed = text.trim();
    let sep = if trimmed.contains(':') { ':' } else { '-' };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return Err(invalid(
            "invalid --tap-mac (expected 6 hex octets like 02:aa:bb:cc:dd:ee)",
        ));
    }
    let mut mac = [0_u8; 6];
    for (dst, part) in mac.iter_mut().zip(parts) {
        *dst = u8::from_str_radix(part, 16).map_err(|_| invalid("invalid --tap-mac hex digit"))?;
    }
    if mac == [0; 6] || (mac[0] & 0x01) != 0 {
        return Err(invalid(
            "--tap-mac must be a non-zero unicast Ethernet MAC address",
        ));
    }
    Ok(mac)
}

#[cfg(any(unix, windows))]
#[derive(Clone, Copy)]
struct NativeVxlan {
    bind: SocketAddr,
    peer: SocketAddr,
    vni: l2tunnel_vxlan::Vni,
    max_frame_bytes: usize,
}

#[cfg(any(unix, windows))]
fn parse_native_vxlan(
    opts: &BTreeMap<String, String>,
    layer: PacketLayer,
    max_packet: u16,
) -> io::Result<Option<NativeVxlan>> {
    let count = ["--vxlan-bind", "--vxlan-peer", "--vni"]
        .iter()
        .filter(|k| opts.get(**k).is_some_and(|v| !v.trim().is_empty()))
        .count();
    if count == 0 {
        return Ok(None);
    }
    if count != 3 {
        return Err(invalid(
            "VXLAN L2 attachment requires all of --vxlan-bind, --vxlan-peer, and --vni",
        ));
    }
    if layer != PacketLayer::Ethernet {
        return Err(invalid("VXLAN L2 attachment requires --layer tap"));
    }
    if opts.get("--tap-mac").is_some_and(|v| !v.trim().is_empty()) {
        return Err(invalid(
            "--tap-mac cannot be combined with VXLAN L2 attachment",
        ));
    }
    let bind: SocketAddr = opts
        .get("--vxlan-bind")
        .ok_or_else(|| invalid("missing --vxlan-bind"))?
        .parse()
        .map_err(|_| invalid("invalid --vxlan-bind (expected IP:PORT)"))?;
    let peer: SocketAddr = opts
        .get("--vxlan-peer")
        .ok_or_else(|| invalid("missing --vxlan-peer"))?
        .parse()
        .map_err(|_| invalid("invalid --vxlan-peer (expected IP:PORT)"))?;
    if bind.is_ipv4() != peer.is_ipv4()
        || bind == peer
        || bind.ip().is_multicast()
        || peer.port() == 0
        || peer.ip().is_unspecified()
        || peer.ip().is_multicast()
    {
        return Err(invalid("invalid --vxlan-bind/--vxlan-peer endpoint pair"));
    }
    let raw_vni: u32 = opts
        .get("--vni")
        .ok_or_else(|| invalid("missing --vni"))?
        .parse()
        .map_err(|_| invalid("invalid --vni (expected integer 0..=16777215)"))?;
    let vni = l2tunnel_vxlan::Vni::new(raw_vni)
        .map_err(|_| invalid("--vni out of 24-bit VXLAN range (0..=16777215)"))?;
    Ok(Some(NativeVxlan {
        bind,
        peer,
        vni,
        max_frame_bytes: usize::from(max_packet),
    }))
}

/// Keep the explicit bundle's authenticated bootstrap settings aligned
/// with the Common server. A physical bundle cannot use either hardening
/// option on its individual sockets.
#[cfg(any(unix, windows))]
fn native_bundle_cover(opts: &BTreeMap<String, String>) -> io::Result<l2tunnel_cover::Appearance> {
    if crate::local::bool_option(opts, "--tls-fragment-hello", false)?
        || opts.get("--tcp-raw-capsule").is_some_and(|value| {
            !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "off" | "false" | "0"
            )
        })
    {
        return Err(invalid(
            "Common TLS bundle requires an unfragmented ClientHello and tcp_raw_capsule=off",
        ));
    }
    match opts.get("--udp-cover").map(String::as_str) {
        Some("quic-like") => Ok(l2tunnel_cover::Appearance::QuicLike),
        Some("media-like") => Ok(l2tunnel_cover::Appearance::MediaLike),
        Some("tls-like") => Ok(l2tunnel_cover::Appearance::TlsLike),
        Some("stun-like") => Ok(l2tunnel_cover::Appearance::StunLike),
        _ => Err(invalid(
            "maintained Common requires explicit bootstrap cover",
        )),
    }
}

/// Prepare a stored Local API v5 [`crate::local::ProfileDocument`] for a native
/// client (e.g. Windows Wintun L3, Windows TAP-Windows6 L2, or driverless
/// cross-platform VXLAN L2) across all supported cross-platform Common carriers:
/// UDP covers (`quic-like`, `media-like`, `tls-like`), `openvpn-like`,
/// maintained `tcp` (TLS 1.3), and genuine `quic` (Quinn).
///
/// Explicitly refuses `--carrier raw-packet` with [`io::ErrorKind::Unsupported`].
/// Supports `--layer tun` (L3), `--layer tap` (L2 TAP or VXLAN), optional
/// `--server-pin` TLS/QUIC leaf SHA-256 verification (`CONN-02`), Internal MTU >
/// Capsule MTU (`--max-packet > --max-path-mtu`), and live-tuning options
/// (`--tune-repair`, `--tune-device-mtu`, `--tune-path-mtu`). Opens no socket
/// or device.
#[cfg(any(unix, windows))]
pub fn prepare_profile_document<F>(
    document: &crate::local::ProfileDocument,
    make_attachment: F,
) -> io::Result<service::Prepared>
where
    F: FnOnce(NativeAttachmentRequest<'_>) -> io::Result<service::Attachment>,
{
    use l2tunnel_auth::{ClientSni, ClientTls, MemberKey, ServerIdentity};
    use std::io::Read;

    document.validate().map_err(|msg| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid profile document: {msg}"),
        )
    })?;
    if document.role != crate::local::ProfileRole::Connect {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native client daemon only runs connect profiles",
        ));
    }
    let opts = &document.options;
    let req = |key: &str| -> io::Result<&str> {
        opts.get(key)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("missing {key}")))
    };
    if let Some(record_profile) = opts.get("--record-profile")
        && record_profile != "common"
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native client requires --record-profile common",
        ));
    }
    let layer = match opts.get("--layer").map(String::as_str).unwrap_or("tun") {
        s if s.eq_ignore_ascii_case("tun") => PacketLayer::Ip,
        s if s.eq_ignore_ascii_case("tap") => PacketLayer::Ethernet,
        _ => {
            return Err(invalid("invalid --layer (expected tun or tap)"));
        }
    };
    let tap_mac = match opts
        .get("--tap-mac")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(text) => {
            if layer != PacketLayer::Ethernet {
                return Err(invalid("--tap-mac is only supported with --layer tap"));
            }
            Some(parse_tap_mac(text)?)
        }
        None => None,
    };
    let carrier = req("--carrier")?;
    if carrier == "raw-packet" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw-packet carrier requires Linux raw sockets and is unsupported on Windows",
        ));
    }
    let duplex = match opts.get("--duplex").map(String::as_str).unwrap_or("full") {
        "full" => Duplex::Full,
        "half" => Duplex::Half,
        _ => return Err(invalid("invalid --duplex (expected full or half)")),
    };
    let compression = match opts
        .get("--compression")
        .map(String::as_str)
        .unwrap_or("off")
    {
        "off" => Compression::None,
        "lz4" => Compression::Lz4IfSmaller,
        _ => return Err(invalid("invalid --compression (expected off or lz4)")),
    };
    let tun_mtu: u16 = opts
        .get("--max-packet")
        .map(String::as_str)
        .unwrap_or("1500")
        .parse()
        .map_err(|_| invalid("invalid --max-packet"))?;
    let path_mtu: u16 = opts
        .get("--max-path-mtu")
        .map(String::as_str)
        .unwrap_or("1500")
        .parse()
        .map_err(|_| invalid("invalid --max-path-mtu"))?;
    let handshake_secs: u64 = opts
        .get("--handshake-seconds")
        .map(String::as_str)
        .unwrap_or("30")
        .parse()
        .map_err(|_| invalid("invalid --handshake-seconds"))?;
    if path_mtu < 1280 || !(1280..=65519).contains(&tun_mtu) || !(1..=120).contains(&handshake_secs)
    {
        return Err(invalid("invalid MTU or handshake deadline bounds"));
    }
    let vxlan = parse_native_vxlan(opts, layer, tun_mtu)?;
    let connection = ConnectionConfig {
        layer,
        duplex,
        max_packet: usize::from(tun_mtu),
        compression,
        handshake_timeout: Duration::from_secs(handshake_secs),
    };
    let tuning = live_tuning::policy("connect", opts)?;

    let pattern = match req("--noise-profile")? {
        "ik" => hs::Profile::Ik,
        "ikpsk2" => hs::Profile::IkPsk2,
        _ => {
            return Err(invalid(
                "unsupported --noise-profile (expected ik or ikpsk2)",
            ));
        }
    };
    let plan = Plan::read(Path::new(req("--common-transaction-plan")?))?;
    let psk = if matches!(pattern, hs::Profile::IkPsk2) {
        Some(credentials::read_secret(Path::new(req(
            "--noise-psk-file",
        )?))?)
    } else {
        None
    };
    let noise = credentials::NoiseIdentity::new(
        credentials::read_secret(Path::new(req("--noise-private-key-file")?))?,
        hs::PeerKey(credentials::read_public(Path::new(req(
            "--noise-peer-key-file",
        )?))?),
        pattern,
        psk,
    )?;
    let member_der = credentials::read_member_der(Path::new(req("--identity")?))?;
    let member_id =
        l2tunnel_identity::IdentityKey::from_pkcs8(&member_der).map_err(io::Error::other)?;
    let admission = credentials::Secret32::new(credentials::read_secret(Path::new(req(
        "--session-admission-key-file",
    )?))?)?;
    let peers = noise.peers(Role::Initiator);
    let member_pub = member_id.public_key();
    let inner_creds = credentials::Client::new(noise, member_id, admission)?;

    let read_ca_der = |path_str: &str| -> io::Result<Vec<u8>> {
        let file = std::fs::File::open(path_str)?;
        let mut buf = Vec::new();
        file.take(65_537).read_to_end(&mut buf)?;
        if buf.is_empty() || buf.len() > 65_536 {
            return Err(invalid(
                "CA certificate file exceeds 64 KiB bound or is empty",
            ));
        }
        Ok(buf)
    };
    let parse_sni = || -> io::Result<ClientSni> {
        match opts.get("--sni").map(String::as_str) {
            None | Some("none") => Ok(ClientSni::default()),
            Some(name) => ClientSni::named(name).map_err(|_| invalid("invalid --sni")),
        }
    };
    let parse_server_pin = || -> io::Result<Option<ServerIdentity>> {
        match opts
            .get("--server-pin")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            None => Ok(None),
            Some(hex) => ServerIdentity::from_hex(hex)
                .map(Some)
                .map_err(|_| invalid("invalid --server-pin (expected 64 hex chars)")),
        }
    };
    let address_override = opts
        .get("--tun-address")
        .or_else(|| opts.get("--address"))
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let device_name = opts
        .get("--device")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let build_attachment = |peer: SocketAddr| -> io::Result<service::Attachment> {
        if let Some(vxlan) = vxlan {
            let open_vxlan = move || -> io::Result<crate::native::Native> {
                let device = l2tunnel_platform_vxlan::VxlanDevice::bind(
                    vxlan.bind,
                    l2tunnel_platform_vxlan::VxlanConfig {
                        peer: vxlan.peer,
                        vni: vxlan.vni,
                        max_frame_bytes: vxlan.max_frame_bytes,
                        receive_budget: 64,
                    },
                )?;
                Ok(crate::native::Native::new(device))
            };
            #[cfg(unix)]
            {
                Ok(service::Attachment::readable(
                    PacketLayer::Ethernet,
                    open_vxlan,
                ))
            }
            #[cfg(windows)]
            {
                Ok(service::Attachment::deferred_native(
                    PacketLayer::Ethernet,
                    move || async move { open_vxlan() },
                ))
            }
        } else {
            make_attachment(NativeAttachmentRequest {
                layer,
                mtu: tun_mtu,
                peer,
                address_override,
                device_name,
                tap_mac,
            })
        }
    };

    match carrier {
        "quic-like" | "media-like" | "tls-like" | "stun-like" => {
            if opts
                .get("--server-pin")
                .is_some_and(|s| !s.trim().is_empty())
            {
                return Err(invalid(
                    "--server-pin requires an outer TLS or QUIC carrier (openvpn-like, tcp, or quic)",
                ));
            }
            plan.validate_carrier(false)?;
            if plan.initial().path_mtu() > usize::from(path_mtu) {
                return Err(invalid(
                    "Common descriptor exceeds configured --max-path-mtu",
                ));
            }
            let appearance = match carrier {
                "quic-like" => l2tunnel_cover::Appearance::QuicLike,
                "media-like" => l2tunnel_cover::Appearance::MediaLike,
                "stun-like" => l2tunnel_cover::Appearance::StunLike,
                _ => l2tunnel_cover::Appearance::TlsLike,
            };
            let local: SocketAddr = opts
                .get("--udp-bind")
                .map(String::as_str)
                .unwrap_or("0.0.0.0:0")
                .parse()
                .map_err(|_| invalid("invalid --udp-bind"))?;
            let peer: SocketAddr = req("--udp-peer")?
                .parse()
                .map_err(|_| invalid("invalid --udp-peer"))?;
            let common = Common {
                appearance,
                role: Role::Initiator,
                local,
                peer,
                maximum_mtu: usize::from(path_mtu),
                profile: pattern,
            };
            let raw = common.raw(
                plan.initial().path_mtu(),
                connection.handshake_timeout,
                peers,
                member_pub,
            )?;
            let (overhead, capacity) = common.plan_geometry(&plan)?;
            let profile = plan
                .build(connection, raw, peers, capacity, overhead)?
                .with_tuning(tuning);
            let attachment = build_attachment(peer)?;
            service::Prepared::secure_udp_common_client(profile, inner_creds, attachment)
        }
        "openvpn-like" => {
            plan.validate_carrier(true)?;
            if plan.initial().path_mtu() > usize::from(path_mtu) {
                return Err(invalid(
                    "Common descriptor exceeds configured --max-path-mtu",
                ));
            }
            let local: SocketAddr = opts
                .get("--udp-bind")
                .map(String::as_str)
                .unwrap_or("0.0.0.0:0")
                .parse()
                .map_err(|_| invalid("invalid --udp-bind"))?;
            let peer: SocketAddr = req("--udp-peer")?
                .parse()
                .map_err(|_| invalid("invalid --udp-peer"))?;
            let common = Common {
                appearance: l2tunnel_cover::Appearance::QuicLike,
                role: Role::Initiator,
                local,
                peer,
                maximum_mtu: usize::from(path_mtu),
                profile: pattern,
            };
            let mut raw = common.raw(
                plan.initial().path_mtu(),
                connection.handshake_timeout,
                peers,
                member_pub,
            )?;
            let outer_cap = plan.outer_capacity()?;
            let (overhead, _) = common.carrier_geometry(&mut raw, outer_cap)?;
            let capacity = plan.protected_body_capacity(outer_cap)?;
            let profile = plan
                .build(connection, raw, peers, capacity, overhead)?
                .with_tuning(tuning);
            let outer_cfg = plan.outer_config(&profile)?;
            let ca = read_ca_der(req("--ca")?)?;
            let tls =
                ClientTls::from_der_roots_with_policy(&[ca], parse_sni()?, parse_server_pin()?)
                    .map_err(io::Error::other)?;
            let member =
                std::sync::Arc::new(MemberKey::from_pkcs8(&member_der).map_err(io::Error::other)?);
            let outer_creds = service::Client {
                remote: peer,
                tls,
                server_name: req("--server-name")?.to_owned(),
                member,
            };
            let attachment = build_attachment(peer)?;
            service::Prepared::secure_udp_common_carrier_client(
                profile,
                outer_cfg,
                outer_creds,
                inner_creds,
                attachment,
            )
        }
        "tcp" | "quic" => {
            let policy_bytes =
                common_runtime_cli::read_document(Path::new(req("--maintained-policy")?))?;
            let settings = super::maintained_cli::read(&policy_bytes, connection)?;
            let want_quic = carrier == "quic";
            let is_quic = matches!(settings.transport, super::maintained::Transport::Quic(_));
            if want_quic != is_quic {
                return Err(invalid(
                    "--maintained-policy transport does not match --carrier",
                ));
            }
            let appearance = match settings.transport {
                super::maintained::Transport::TlsBundle { .. } => native_bundle_cover(opts)?,
                _ => l2tunnel_cover::Appearance::QuicLike,
            };
            let common = Common {
                appearance,
                role: Role::Initiator,
                local: settings.first.client,
                peer: settings.first.server,
                maximum_mtu: usize::from(path_mtu),
                profile: pattern,
            };
            let mut raw = common.raw(
                plan.initial().path_mtu(),
                connection.handshake_timeout,
                peers,
                member_pub,
            )?;
            common.carrier_geometry(&mut raw, settings.geometry.max_bootstrap_bytes)?;
            common.bootstrap_arq_geometry(&mut raw)?;
            raw.cover.max_packet_bytes = settings.geometry.max_record_bytes;
            let maximum_body = plan.protected_body_capacity(settings.geometry.max_record_bytes)?;
            let profile = plan
                .build_maintained(connection, raw, peers, maximum_body, settings)?
                .with_tuning(tuning);
            let ca = read_ca_der(req("--ca")?)?;
            let server_name = req("--server-name")?.to_owned();
            let server_pin = parse_server_pin()?;
            let member =
                std::sync::Arc::new(MemberKey::from_pkcs8(&member_der).map_err(io::Error::other)?);
            let outer = match settings.transport {
                super::maintained::Transport::Tls(_)
                | super::maintained::Transport::TlsBundle { .. } => {
                    let tls =
                        ClientTls::from_der_roots_with_policy(&[ca], parse_sni()?, server_pin)
                            .map_err(io::Error::other)?;
                    super::maintained::Client::Tls(service::Client {
                        remote: settings.first.server,
                        tls,
                        server_name,
                        member,
                    })
                }
                super::maintained::Transport::Https(_) => {
                    let fragment_hello = opts
                        .get("--tls-fragment-hello")
                        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"));
                    let tls = l2tunnel_https::ClientTls::from_der_roots_with_policy(
                        &[ca],
                        parse_sni()?,
                        server_pin,
                        fragment_hello,
                    )
                    .map_err(io::Error::other)?
                    .with_window_size(4 * 1024 * 1024)?;
                    let authority = opts
                        .get("--https-authority")
                        .map(String::as_str)
                        .unwrap_or("allowed.example")
                        .to_owned();
                    let path = opts
                        .get("--https-path")
                        .map(String::as_str)
                        .unwrap_or("/api/v1/stream")
                        .to_owned();
                    super::maintained::Client::Https {
                        tls,
                        server_name,
                        authority,
                        path,
                        member,
                    }
                }
                super::maintained::Transport::Quic(_) => super::maintained::Client::Quic {
                    roots: vec![ca],
                    sni: parse_sni()?,
                    server_pin,
                    server_name,
                    member,
                },
            };
            let attachment = build_attachment(settings.first.server)?;
            service::Prepared::secure_udp_common_maintained_client(
                profile,
                outer,
                inner_creds,
                attachment,
            )
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported native carrier {carrier:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    #[test]
    fn native_bundle_binds_explicit_cover_and_rejects_incompatible_hardening() -> io::Result<()> {
        use l2tunnel_cover::Appearance;
        let mut opts = BTreeMap::new();
        assert!(native_bundle_cover(&opts).is_err());
        for (name, expected) in [
            ("quic-like", Appearance::QuicLike),
            ("media-like", Appearance::MediaLike),
            ("stun-like", Appearance::StunLike),
            ("tls-like", Appearance::TlsLike),
        ] {
            opts.insert("--udp-cover".into(), name.into());
            assert_eq!(native_bundle_cover(&opts)?, expected);
        }
        opts.insert("--tcp-raw-capsule".into(), "off".into());
        opts.insert("--tls-fragment-hello".into(), "off".into());
        assert_eq!(native_bundle_cover(&opts)?, Appearance::TlsLike);
        for (key, value) in [
            ("--udp-cover", "unknown"),
            ("--tls-fragment-hello", "on"),
            ("--tls-fragment-hello", "invalid"),
            ("--tcp-raw-capsule", "auto"),
            ("--tcp-raw-capsule", "1"),
            ("--tcp-raw-capsule", "invalid"),
        ] {
            let mut bad = opts.clone();
            bad.insert(key.into(), value.into());
            assert!(native_bundle_cover(&bad).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn native_bundle_prepares_the_generated_pair_without_opening_a_device() -> io::Result<()> {
        use crate::local::wizard::{
            TlsBundle, WizardCarrier, WizardRequest, generate_pair_with_bundle,
        };
        let dir = std::env::temp_dir().join(format!(
            "l2t-native-bundle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        ));
        let mut req = WizardRequest::simple(
            "native-bundle".into(),
            WizardCarrier::Tcp,
            "192.0.2.4:443".parse().map_err(io::Error::other)?,
            None,
            dir.clone(),
        );
        req.crawl = false;
        let result = generate_pair_with_bundle(&req, Some(TlsBundle::Two))?;
        let prepare = |doc: &crate::local::ProfileDocument| {
            prepare_profile_document(doc, |details| {
                Ok(service::Attachment::readable(details.layer, || {
                    Err(io::Error::other("test device must remain unopened"))
                }))
            })
        };
        prepare(&result.client_profile)?;
        for (key, value) in [
            ("--udp-cover", "bad"),
            ("--tls-fragment-hello", "on"),
            ("--tcp-raw-capsule", "auto"),
        ] {
            let mut bad = result.client_profile.clone();
            bad.options.insert(key.into(), value.into());
            assert!(prepare(&bad).is_err());
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn manifest_accepts_ephemeral_mobile_bind_and_rejects_non_tun_layer() {
        let valid: Result<Manifest, _> = serde_json::from_str(
            r#"{
                "version": 1,
                "carrier": "udp",
                "cover": "quic-like",
                "udp_bind": "0.0.0.0:0",
                "udp_peer": "198.51.100.10:24461",
                "path_mtu": 1400,
                "tun_mtu": 1340,
                "noise_profile": "ik",
                "handshake_seconds": 10,
                "layer": "tun",
                "tune_repair": "off,1/4",
                "tune_device_mtu": "1280,1340"
            }"#,
        );
        assert!(valid.is_ok(), "expected valid mobile manifest");

        let dir = std::env::temp_dir().join(format!("l2t-native-tap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(
            dir.join("client.json"),
            r#"{
                "version": 1,
                "carrier": "udp",
                "cover": "quic-like",
                "udp_bind": "0.0.0.0:0",
                "udp_peer": "198.51.100.10:24461",
                "path_mtu": 1400,
                "tun_mtu": 1340,
                "noise_profile": "ik",
                "handshake_seconds": 10,
                "layer": "tap"
            }"#,
        );
        let err = UdpClientProfile::load(&dir).err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            err.map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported),
            "TAP layer must be explicitly refused on native L3 client"
        );
    }

    #[test]
    fn native_manifest_refuses_inapplicable_settings_before_reading_credentials() -> io::Result<()>
    {
        use serde_json::json;
        let dir = std::env::temp_dir().join(format!(
            "l2t-manifest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        ));
        std::fs::create_dir(&dir)?;
        let path = dir.join("client.json");
        let mut failures = Vec::new();
        for (key, value) in [
            ("tap_device", json!("tap0")),
            ("tap_mac", json!("02:00:00:00:00:01")),
            ("vxlan_bind", json!("127.0.0.1:4789")),
            ("vxlan_peer", json!("127.0.0.1:4790")),
            ("vxlan_vni", json!(0)),
            ("raw_suite", json!("aead")),
            ("sni", json!("example.test")),
            ("server_name", json!("example.test")),
            ("server_pin_sha256", json!("12".repeat(32))),
        ] {
            let mut manifest = json!({
                "version":1,"carrier":"udp","cover":"quic-like","layer":"tun",
                "udp_bind":"0.0.0.0:0","udp_peer":"198.51.100.10:24461",
                "path_mtu":1400,"tun_mtu":1340,"noise_profile":"ik","handshake_seconds":10
            });
            manifest[key] = value;
            std::fs::write(&path, manifest.to_string())?;
            let udp = UdpClientProfile::load(&dir).err().map(|e| e.kind());
            if udp != Some(io::ErrorKind::InvalidInput) {
                failures.push(("udp", key, udp));
            }
            #[cfg(unix)]
            {
                let android = AndroidClientProfile::load(&dir).err().map(|e| e.kind());
                if android != Some(io::ErrorKind::InvalidInput) {
                    failures.push(("android", key, android));
                }
            }
        }
        std::fs::remove_file(path)?;
        std::fs::remove_dir(dir)?;
        assert!(
            failures.is_empty(),
            "unexpected manifest outcomes {failures:?}"
        );
        Ok(())
    }

    #[test]
    fn native_vxlan_and_tap_mac_validation() {
        let mut opts = BTreeMap::new();
        assert!(parse_native_vxlan(&opts, PacketLayer::Ip, 1500).is_ok());

        // Partial VXLAN options fail.
        opts.insert("--vxlan-bind".into(), "127.0.0.1:4789".into());
        assert!(parse_native_vxlan(&opts, PacketLayer::Ethernet, 1500).is_err());

        opts.insert("--vxlan-peer".into(), "127.0.0.1:4790".into());
        opts.insert("--vni".into(), "42".into());
        // VXLAN on TUN layer fails.
        assert!(parse_native_vxlan(&opts, PacketLayer::Ip, 1500).is_err());
        // VXLAN on TAP layer succeeds.
        let vxlan = parse_native_vxlan(&opts, PacketLayer::Ethernet, 1500)
            .ok()
            .flatten();
        assert!(vxlan.is_some());

        // Out-of-range VNI fails.
        opts.insert("--vni".into(), "16777216".into());
        assert!(parse_native_vxlan(&opts, PacketLayer::Ethernet, 1500).is_err());

        // Valid and invalid TAP MAC addresses.
        assert_eq!(
            parse_tap_mac("02:aa:bb:cc:dd:ee").ok(),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
        );
        assert!(parse_tap_mac("01:00:5e:00:00:01").is_err());
        assert!(parse_tap_mac("00:00:00:00:00:00").is_err());
        assert!(parse_tap_mac("not-a-mac").is_err());
    }
}
