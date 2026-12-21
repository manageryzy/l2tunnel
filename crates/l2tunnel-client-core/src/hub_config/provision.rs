//! Initial bundle and membership changes, including optional link preflight.
use super::files::{read_bounded, resolve_path, write_secret_file};
use super::parse::{carrier_profile, decode_hex_32, encode_hex};
use super::schema::{
    HubClientFileConfig, HubDomainConfig, HubHostTunConfig, HubPeerFileConfig, HubPeerL2Config,
    HubPeerL3Config, HubServerFileConfig, default_compression, default_device_mtu, default_engine,
    default_https_authority, default_https_decoy_status, default_https_path,
    default_idle_timeout_secs, default_keepalive_secs, default_max_device_mtu,
    default_max_path_mtu, default_max_sessions, default_mux_mapping, default_path_mtu,
    default_quic_cc, default_quic_disguise, default_quic_wire_defense, default_raw_mark,
    default_tcp_raw_capsule, default_timeout_secs, default_udp_replay_window_secs,
};
use super::{MAX_CERT_DER_BYTES, invalid};
use l2tunnel_auth::MemberKey;
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::{LocalSecret, Profile as NoiseProfile};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn random_32() -> io::Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *out)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    Ok(out)
}

/// Request parameters for `l2tunnelctl hub init`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubInitRequest {
    /// Target directory where `hub-server.json`, `server.cert.der`, and `server.key.der` are written.
    pub output_dir: PathBuf,
    /// Hub mode (`l2-switch`, `l2-vxlan`, `l2-per-peer-tap`, `l3-shared-tun`, `l3-per-peer-tun`).
    pub mode: String,
    /// L3 shared-TUN C2C mode (`disabled` default, `kernel`, or `hairpin`).
    pub client_to_client: String,
    /// Noise pattern (`ik` or `ikpsk2`).
    pub noise_profile: String,
    /// Optional UDP demux bind address.
    pub udp_bind: Option<SocketAddr>,
    /// Optional TCP/TLS 1.3 bind address.
    pub tcp_bind: Option<SocketAddr>,
    /// Optional genuine Quinn QUIC bind address.
    pub quic_bind: Option<SocketAddr>,
    /// Optional Fake TCP (`raw-packet`) IPv4 bind address (Linux/Android).
    pub raw_bind: Option<SocketAddr>,
    /// Optional full-packet obfuscated UDP (`udp-obfs`) bind address.
    pub udp_obfs_bind: Option<SocketAddr>,
    /// Optional genuine HTTPS / HTTP/2 (`https`) bind address.
    pub https_bind: Option<SocketAddr>,
    /// Optional shared VXLAN VTEP bind address.
    pub vxlan_bind: Option<SocketAddr>,
    /// Initial L2/VXLAN domains.
    pub domains: Vec<HubDomainConfig>,
    /// Initial L3 host TUNs.
    pub host_tuns: Vec<HubHostTunConfig>,
}

/// Summary returned by [`init_hub_bundle`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubInitResult {
    /// Path to generated `hub-server.json`.
    pub server_config: PathBuf,
    /// Server static X25519 public key (64 hex chars).
    pub server_noise_public_hex: String,
    /// SHA-256 leaf TLS certificate pin (64 hex chars), if TCP/TLS was generated.
    pub server_pin_sha256: Option<String>,
    /// Hub mode.
    pub mode: String,
    /// Effective L3 client-to-client setting.
    pub client_to_client: String,
}

/// Initialize a new multi-client hub server bundle (`hub-server.json` + TLS DER credentials).
pub fn init_hub_bundle(req: &HubInitRequest) -> io::Result<HubInitResult> {
    init_hub_with_tcp_bundle(req, None)
}

/// Initialize a Hub whose TCP listener requires a particular physical width.
/// UDP, HTTPS and QUIC peers continue using their original carriers.
pub fn init_hub_with_tcp_bundle(
    req: &HubInitRequest,
    width: Option<l2tunnel_runtime::bundle::Width>,
) -> io::Result<HubInitResult> {
    if width.is_some() && req.tcp_bind.is_none() {
        return Err(invalid("TLS bundle requires --tcp-bind"));
    }
    let tcp_bundle_lanes = width.map(|w| w.lanes() as u8);
    let secret = random_32()?;
    let pub_key = LocalSecret::new(secret.clone()).public_key();

    let tls = req.tcp_bind.is_some()
        || req.https_bind.is_some()
        || req.quic_bind.is_some()
        || req.raw_bind.is_some();

    let udp_obfs_key_hex = if req.udp_obfs_bind.is_some() {
        Some(encode_hex(&*random_32()?))
    } else {
        None
    };

    let cfg = HubServerFileConfig {
        tcp_bundle_lanes,
        version: super::bundle_version(tcp_bundle_lanes),
        mode: req.mode.clone(),
        client_to_client: req.client_to_client.clone(),
        noise_profile: req.noise_profile.clone(),
        server_noise_secret_hex: encode_hex(&*secret),
        udp_bind: req.udp_bind,
        tcp_bind: req.tcp_bind,
        quic_bind: req.quic_bind,
        raw_bind: req.raw_bind,
        raw_mark: default_raw_mark(),
        raw_tls_like_cover: false,
        udp_obfs_bind: req.udp_obfs_bind,
        udp_obfs_key_hex,
        https_bind: req.https_bind,
        https_authority: default_https_authority(),
        https_path: default_https_path(),
        https_decoy_upstream: None,
        https_decoy_status: default_https_decoy_status(),
        https_decoy_body: None,
        quic_disguise: default_quic_disguise(),
        quic_wire_defense: default_quic_wire_defense(),
        quic_obfs_key_hex: None,
        tcp_raw_capsule: default_tcp_raw_capsule(),
        udp_replay_window_secs: default_udp_replay_window_secs(),
        require_m1_timestamp: false,
        tls_cert_der: tls.then(|| PathBuf::from("server.cert.der")),
        tls_key_der: tls.then(|| PathBuf::from("server.key.der")),
        vxlan_bind: req.vxlan_bind,
        max_sessions: default_max_sessions(),
        handshake_timeout_secs: default_timeout_secs(),
        quic_cc: default_quic_cc(),
        allow_quic_datagram: true,
        allow_swift: true,
        allow_outer_aead_only: true,
        allow_lz4: true,
        allow_paired_lanes: true,
        allow_record_catalog: true,
        max_device_mtu: default_max_device_mtu(),
        max_path_mtu: default_max_path_mtu(),
        default_rate_budget_bps: 0,
        domains: req.domains.clone(),
        host_tuns: req.host_tuns.clone(),
        peers: Vec::new(),
    };
    cfg.validate()?;

    let server_path = req.output_dir.join("hub-server.json");
    let encoded = serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?;
    // Reject an invalid bundle before replacing any existing credentials.
    fs::create_dir_all(&req.output_dir)?;
    let pin_hex = if let (Some(cert_name), Some(key_name)) = (&cfg.tls_cert_der, &cfg.tls_key_der) {
        let cert = rcgen::generate_simple_self_signed(vec!["hub.l2tunnel.internal".to_owned()])
            .map_err(|e| io::Error::other(format!("TLS cert generation failed: {e}")))?;
        let cert_der = cert.cert.der().as_ref();
        let key_der = Zeroizing::new(cert.signing_key.serialize_der());
        fs::write(req.output_dir.join(cert_name), cert_der)?;
        write_secret_file(&req.output_dir.join(key_name), &key_der)?;
        Some(encode_hex(digest(&SHA256, cert_der).as_ref()))
    } else {
        None
    };
    write_secret_file(&server_path, &encoded)?;

    Ok(HubInitResult {
        server_config: server_path,
        server_noise_public_hex: encode_hex(&pub_key.0),
        server_pin_sha256: pin_hex,
        mode: cfg.mode,
        client_to_client: cfg.client_to_client,
    })
}

/// Request parameters for `l2tunnelctl hub add-peer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubAddPeerRequest {
    /// Directory containing `hub-server.json`.
    pub hub_dir: PathBuf,
    /// Human-readable peer name.
    pub name: String,
    /// Client carrier (`quic-like`, `media-like`, `tls-like`, `tcp`).
    pub carrier: String,
    /// Server endpoint address for the client config.
    pub remote: SocketAddr,
    /// Optional client local TAP/TUN device name.
    pub device: Option<String>,
    /// Optional server-side L2 policy.
    pub l2: Option<HubPeerL2Config>,
    /// Optional server-side L3 policy.
    pub l3: Option<HubPeerL3Config>,
    /// Optional dedicated per-peer server TAP/TUN device (`l2-per-peer-tap` / `l3-per-peer-tun`).
    pub per_peer_device: Option<String>,
    /// Optional cover SNI for `tcp` clients (e.g. `google.com`).
    pub sni: Option<String>,
}

/// Summary returned by [`add_hub_peer`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubAddPeerResult {
    /// Assigned numeric peer ID.
    pub peer_id: u32,
    /// Peer name.
    pub name: String,
    /// Path to generated `client-<name>.json`.
    pub client_config: PathBuf,
    /// Updated `hub-server.json` path.
    pub server_config: PathBuf,
}

/// Provision a new authenticated peer into `hub-server.json` and emit `client-<name>.json`.
pub fn add_hub_peer(req: &HubAddPeerRequest) -> io::Result<HubAddPeerResult> {
    prepare_hub_peer(req, |_| Ok(())).map(|(result, ())| result)
}

/// Validate optional provisioning output before persisting either configuration.
pub(crate) fn prepare_hub_peer<T>(
    req: &HubAddPeerRequest,
    prepare: impl FnOnce(&HubClientFileConfig) -> io::Result<T>,
) -> io::Result<(HubAddPeerResult, T)> {
    let server_path = req.hub_dir.join("hub-server.json");
    let mut server_cfg = HubServerFileConfig::read_file(&server_path)?;
    let (mode, profile, _) = server_cfg.validate()?;

    let next_id = server_cfg
        .peers
        .iter()
        .map(|p| p.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| invalid("peer ID space exhausted"))?;
    let client_noise_secret = random_32()?;
    let client_noise_pub = LocalSecret::new(client_noise_secret.clone()).public_key();
    let server_noise_secret = Zeroizing::new(decode_hex_32(
        &server_cfg.server_noise_secret_hex,
        "server_noise_secret_hex",
    )?);
    let server_noise_pub = LocalSecret::new(server_noise_secret).public_key();

    let member_pkcs8 = Zeroizing::new(
        MemberKey::generate_pkcs8()
            .map_err(|e| io::Error::other(format!("Ed25519 keygen failed: {e:?}")))?,
    );
    let member_pub = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::other(format!("Ed25519 parse failed: {e:?}")))?
        .public_key();

    let psk_hex = if matches!(profile, NoiseProfile::IkPsk2) {
        Some(encode_hex(&*random_32()?))
    } else {
        None
    };

    server_cfg.peers.push(HubPeerFileConfig {
        id: next_id,
        name: req.name.clone(),
        noise_public_hex: encode_hex(&client_noise_pub.0),
        member_public_hex: encode_hex(&member_pub.0),
        psk_hex: psk_hex.clone(),
        l2: req.l2.clone(),
        l3: req.l3.clone(),
        per_peer_device: req.per_peer_device.clone(),
        max_bps: None,
    });
    server_cfg.validate()?;

    let requires_ca = carrier_profile(&req.carrier)?.hub_requires_ca();
    let (tls_ca_der, server_pin_sha256) = if requires_ca {
        let cert_rel = server_cfg.tls_cert_der.clone().ok_or_else(|| {
            invalid("hub-server.json has no tls_cert_der for tcp/https/quic/raw-packet client")
        })?;
        let cert_bytes = read_bounded(&resolve_path(&req.hub_dir, &cert_rel), MAX_CERT_DER_BYTES)?;
        let pin = encode_hex(digest(&SHA256, &cert_bytes).as_ref());
        (Some(cert_rel), Some(pin))
    } else {
        (None, None)
    };
    let obfs_key_hex = if req.carrier == "udp-obfs" {
        server_cfg.udp_obfs_key_hex.clone()
    } else if req.carrier == "quic" && server_cfg.quic_wire_defense == "obfs" {
        server_cfg
            .quic_obfs_key_hex
            .clone()
            .or_else(|| server_cfg.udp_obfs_key_hex.clone())
    } else {
        None
    };

    let layer = match mode.packet_layer() {
        PacketLayer::Ethernet => "tap",
        PacketLayer::Ip => "tun",
    };
    let tcp_bundle_lanes =
        if carrier_profile(&req.carrier)?.hub == l2tunnel_hub::ActiveCarrier::TcpTls {
            server_cfg.tcp_bundle_lanes
        } else {
            None
        };
    let client_cfg = HubClientFileConfig {
        version: super::bundle_version(tcp_bundle_lanes),
        tcp_bundle_lanes,
        layer: layer.to_owned(),
        carrier: req.carrier.clone(),
        remote: req.remote,
        device: req.device.clone(),
        noise_profile: server_cfg.noise_profile.clone(),
        client_noise_secret_hex: encode_hex(&*client_noise_secret),
        server_noise_public_hex: encode_hex(&server_noise_pub.0),
        psk_hex,
        member_pkcs8_hex: encode_hex(&member_pkcs8),
        tls_ca_der,
        server_name: if requires_ca {
            Some("hub.l2tunnel.internal".to_owned())
        } else {
            None
        },
        sni: req.sni.clone(),
        server_pin_sha256,
        handshake_timeout_secs: server_cfg.handshake_timeout_secs,
        engine: default_engine(),
        fec: None,
        compression: default_compression(),
        protection: None,
        device_mtu: default_device_mtu(),
        path_mtu: default_path_mtu(),
        rate_budget_bps: 0,
        keepalive_secs: default_keepalive_secs(),
        idle_timeout_secs: default_idle_timeout_secs(),
        quic_datagram: true,
        quic_cc: server_cfg.quic_cc.clone(),
        raw_tls_like_cover: server_cfg.raw_tls_like_cover,
        raw_mark: default_raw_mark(),
        vxlan_bind: None,
        vxlan_peer: None,
        vni: None,
        socks_bind: None,
        auto_reconnect: false,
        obfs_key_hex,
        https_authority: if matches!(req.carrier.as_str(), "https" | "quic") {
            Some(server_cfg.https_authority.clone())
        } else {
            None
        },
        https_path: if matches!(req.carrier.as_str(), "https" | "quic") {
            Some(server_cfg.https_path.clone())
        } else {
            None
        },
        tls_fragment_hello: false,
        quic_disguise: server_cfg.quic_disguise.clone(),
        quic_wire_defense: if server_cfg.quic_wire_defense == "stun-auto" {
            "stun-prelude".to_owned()
        } else {
            server_cfg.quic_wire_defense.clone()
        },
        quic_prefer_low_sport: false,
        tcp_raw_capsule: server_cfg.tcp_raw_capsule.clone(),
        tcp_mss: None,
        tx_mux_channels: 1,
        rx_mux_channels: 1,
        mux_mapping: default_mux_mapping(),
        paired_downlink_carrier: None,
        paired_downlink_remote: None,
    };
    client_cfg.validate()?;
    let output = prepare(&client_cfg)?;

    let server_bytes = serde_json::to_vec_pretty(&server_cfg).map_err(io::Error::other)?;
    write_secret_file(&server_path, &server_bytes)?;
    let client_path = req.hub_dir.join(format!("client-{}.json", req.name));
    let client_bytes = serde_json::to_vec_pretty(&client_cfg).map_err(io::Error::other)?;
    write_secret_file(&client_path, &client_bytes)?;

    Ok((
        HubAddPeerResult {
            peer_id: next_id,
            name: req.name.clone(),
            client_config: client_path,
            server_config: server_path,
        },
        output,
    ))
}

/// Summary returned by [`remove_hub_peer`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubRemovePeerResult {
    /// Removed numeric peer ID.
    pub peer_id: u32,
    /// Removed peer name.
    pub name: String,
    /// Updated `hub-server.json` path.
    pub server_config: PathBuf,
    /// Whether `client-<name>.json` was also removed from `hub_dir`.
    pub client_config_removed: bool,
}

/// Remove a peer by name from `hub-server.json` and delete its `client-<name>.json` if present.
pub fn remove_hub_peer(hub_dir: &Path, name: &str) -> io::Result<HubRemovePeerResult> {
    let server_path = hub_dir.join("hub-server.json");
    let mut server_cfg = HubServerFileConfig::load(&server_path)?;
    let idx = server_cfg
        .peers
        .iter()
        .position(|p| p.name == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("peer '{name}' not found in hub-server.json"),
            )
        })?;
    let removed = server_cfg.peers.remove(idx);
    server_cfg.validate()?;
    let server_bytes = serde_json::to_vec_pretty(&server_cfg).map_err(io::Error::other)?;
    write_secret_file(&server_path, &server_bytes)?;
    let client_path = hub_dir.join(format!("client-{name}.json"));
    let client_config_removed = if client_path.exists() {
        fs::remove_file(&client_path)?;
        true
    } else {
        false
    };
    Ok(HubRemovePeerResult {
        peer_id: removed.id,
        name: removed.name,
        server_config: server_path,
        client_config_removed,
    })
}
