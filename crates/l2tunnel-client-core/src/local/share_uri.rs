//! Versioned `l2tunnel://v1/connect?...` (1-to-1 Common v1) and
//! `l2tunnel://v1/hub-connect?...` (multi-client Hub v2) share URI codecs for
//! quick profile exchange across CLI (`l2tunnelctl`), Desktop GUI, and Android.
//!
//! By default, [`ShareProfile::from_profile_document`] and
//! [`HubShareProfile::from_hub_client_config`] emit ONLY public connection
//! parameters and server public trust material (`include_secrets = false`).
//! Private credentials (`adm`, `key`, `member`, `psk`) are only embedded on
//! explicit caller opt-in and must never be written to logs or diagnostics.
use crate::hub_config::{HUB_CONFIG_VERSION, HubClientFileConfig};
use crate::local::wizard::{TlsBundle, tls_bundle};
use crate::local::{PROFILE_VERSION, ProfileDocument, ProfileRole, validate_profile_name};
use l2tunnel_auth::MemberKey;
use l2tunnel_handshake::LocalSecret;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};

/// Parse a DNS endpoint without looking it up. Numeric sockets use the existing path.
pub fn hub_dns_endpoint(value: &str) -> Option<(&str, u16)> {
    let (name, service) = value.rsplit_once(':')?;
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.len() > 253
        || !host.bytes().any(|b| b.is_ascii_alphabetic())
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !service.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port = service.parse::<u16>().ok()?;
    (port != 0).then_some((name, port))
}

use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

mod common_import;
pub use common_import::PendingCommonImport;

/// URI prefix for version-1 1-to-1 Common client connect sharing.
pub const SHARE_URI_PREFIX: &str = "l2tunnel://v1/connect";
/// URI prefix for version-1 multi-client Hub client connect sharing.
pub const HUB_SHARE_URI_PREFIX: &str = "l2tunnel://v1/hub-connect";
/// Maximum accepted URI length in bytes.
pub const MAX_SHARE_URI_BYTES: usize = 16_384;
/// Maximum raw member PKCS#8 DER length accepted inside a share URI.
pub const MAX_MEMBER_DER_BYTES: usize = 256;
/// Maximum raw CA DER certificate length accepted inside a share URI.
pub const MAX_CA_DER_BYTES: usize = 4_096;
/// Bundled default Common transaction plan JSON (1500/1500 Swift) used when
/// materializing imported `l2tunnel://` share URIs on Desktop and CLI clients
/// (matching the bundled Android `default_common_plan.json`).
pub const DEFAULT_COMMON_PLAN_JSON: &str = include_str!("../../resources/default_common_plan.json");

/// Explicit parse/encode errors for `l2tunnel://` share URIs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShareUriError(pub String);

impl fmt::Display for ShareUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ShareUriError {}

fn err(msg: impl Into<String>) -> ShareUriError {
    ShareUriError(msg.into())
}

/// Optional explicit-opt-in secret material carried inside a provisioning URI.
#[derive(Clone, Eq, PartialEq, Default)]
pub struct ShareSecrets {
    /// 32-byte shared admission secret (`admission.key`).
    pub admission: Option<[u8; 32]>,
    /// 32-byte client Noise X25519 private key (`noise-private.key`).
    pub noise_private: Option<[u8; 32]>,
    /// Client Ed25519 PKCS#8 DER bytes (`member.pk8`).
    pub member_pk8: Option<Vec<u8>>,
    /// 32-byte Noise PSK (`noise-psk.key`, only for `ikpsk2`).
    pub noise_psk: Option<[u8; 32]>,
}

impl ShareSecrets {
    /// Whether any secret credential is populated.
    pub fn is_empty(&self) -> bool {
        self.admission.is_none()
            && self.noise_private.is_none()
            && self.member_pk8.is_none()
            && self.noise_psk.is_none()
    }
}

impl fmt::Debug for ShareSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareSecrets")
            .field("admission", &self.admission.is_some())
            .field("noise_private", &self.noise_private.is_some())
            .field("member_pk8", &self.member_pk8.is_some())
            .field("noise_psk", &self.noise_psk.is_some())
            .finish()
    }
}

/// Portable client share payload encoded by `l2tunnel://v1/connect?...`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShareProfile {
    /// Optional suggested profile name (`[a-z0-9._-]`).
    pub name: Option<String>,
    /// Optional layer (`None` or `"tun"` for L3 TUN; `"tap"` for L2 TAP).
    pub layer: Option<String>,
    /// Optional URI carrier. TLS bundle profiles use `tcp-bundle-2` or
    /// `tcp-bundle-4` so older clients cannot silently import them as TCP.
    pub carrier: Option<String>,
    /// Remote `l2tunneld` endpoint (`host:port`).
    pub peer: String,
    /// UDP cover (`quic-like`, `media-like`, `tls-like`).
    pub cover: String,
    /// Noise handshake profile (`ik` or `ikpsk2`).
    pub noise: String,
    /// Pinned 32-byte server Noise static public key (`noise-peer.pub`).
    pub peer_pub: Option<[u8; 32]>,
    /// Optional cover ClientHello SNI DNS name for outer TLS carriers (e.g. `google.com`).
    pub sni: Option<String>,
    /// Optional outer TLS certificate verification hostname (`--server-name`).
    pub server_name: Option<String>,
    /// Optional 32-byte SHA-256 leaf server certificate pin (`--server-pin`).
    pub server_pin: Option<[u8; 32]>,
    /// Optional own-server CA DER certificate (`--ca`, bounded to [`MAX_CA_DER_BYTES`]).
    pub ca_der: Option<Vec<u8>>,
    /// Optional local client bind `IP:PORT` (used by maintained `tcp`/`quic` policies).
    pub client_bind: Option<String>,
    /// TUN MTU (`1280..=65519`).
    pub tun_mtu: u16,
    /// Outer IP path MTU (`1280..=65535`).
    pub path_mtu: u16,
    /// Handshake timeout in seconds (`1..=120`).
    pub handshake_seconds: u16,
    /// Optional TUN CIDR (e.g. `10.231.0.2/30`).
    pub tun: Option<String>,
    /// Optional comma-separated CIDR routes (e.g. `0.0.0.0/0`).
    pub routes: Vec<String>,
    /// Optional DNS servers.
    pub dns: Vec<String>,
    /// Optional live-tuning FEC catalog (e.g. `off,1/8,1/4`).
    pub tune_repair: Option<String>,
    /// Optional live-tuning internal/device MTU choices (e.g. `1500,4096`).
    pub tune_device_mtu: Option<String>,
    /// Optional live-tuning outer capsule/path MTU choices (e.g. `1280,1300,1400,1500`).
    pub tune_path_mtu: Option<String>,
    /// Optional secret provisioning fields (absent in default public URIs).
    pub secrets: ShareSecrets,
}

impl ShareProfile {
    /// Effective carrier name (`"quic-like"`/`"media-like"`/`"tls-like"` for direct UDP,
    /// or `"openvpn-like"`/`"tcp"`/`"quic"`).
    pub fn effective_carrier(&self) -> &str {
        match self.carrier.as_deref() {
            None | Some("") | Some("udp") => &self.cover,
            Some(c) if tls_bundle::from_carrier(c).is_some() => "tcp",
            Some(c) => c,
        }
    }

    /// Validate bounds and field syntax.
    pub fn validate(&self) -> Result<(), ShareUriError> {
        if let Some(name) = &self.name {
            validate_profile_name(name).map_err(err)?;
        }
        if let Some(layer) = &self.layer
            && !matches!(layer.as_str(), "tun" | "tap")
        {
            return Err(err(format!(
                "unsupported share URI layer: {layer} (expected tun or tap)"
            )));
        }
        if let Some(carrier) = &self.carrier
            && tls_bundle::from_carrier(carrier).is_none()
            && !matches!(
                carrier.as_str(),
                "udp" | "udp-obfs" | "openvpn-like" | "tcp" | "https" | "quic" | "raw-packet"
            )
        {
            return Err(err(format!("unsupported share URI carrier: {carrier}")));
        }
        if self.peer.trim().is_empty() || self.peer.contains(char::is_whitespace) {
            return Err(err("peer must be a non-empty host:port"));
        }
        if !self.peer.contains(':') {
            return Err(err("peer must include :port"));
        }
        if !matches!(
            self.cover.as_str(),
            "quic-like" | "media-like" | "tls-like" | "stun-like"
        ) {
            return Err(err(format!("unsupported UDP cover: {}", self.cover)));
        }
        if let Some(sni) = &self.sni {
            l2tunnel_auth::ClientSni::named(sni)
                .map_err(|_| err(format!("invalid cover SNI DNS name: {sni}")))?;
        }
        if let Some(server_name) = &self.server_name
            && (server_name.is_empty()
                || server_name.len() > 253
                || server_name.contains(char::is_whitespace))
        {
            return Err(err("invalid server_name"));
        }
        if let Some(ca) = &self.ca_der
            && (ca.is_empty() || ca.len() > MAX_CA_DER_BYTES)
        {
            return Err(err("CA DER certificate length out of bounds"));
        }
        if let Some(bind) = &self.client_bind
            && bind.parse::<SocketAddr>().is_err()
        {
            return Err(err(format!("invalid client_bind IP:port: {bind}")));
        }
        if self
            .carrier
            .as_deref()
            .and_then(tls_bundle::from_carrier)
            .is_some()
        {
            let peer: SocketAddr = self
                .peer
                .parse()
                .map_err(|_| err("invalid TLS bundle peer"))?;
            if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
                return Err(err("TLS bundle requires a concrete unicast peer"));
            }
            if let Some(bind) = &self.client_bind
                && bind.parse::<SocketAddr>().ok() != Some(tls_bundle::dynamic_client(peer))
            {
                return Err(err(
                    "TLS bundle requires a dynamic client of the same IP family",
                ));
            }
        }
        if !matches!(self.noise.as_str(), "ik" | "ikpsk2") {
            return Err(err(format!("unsupported Noise profile: {}", self.noise)));
        }
        if !(1280..=65519).contains(&self.tun_mtu) {
            return Err(err("mtu must be in 1280..=65519"));
        }
        if !(576..=65535).contains(&self.path_mtu) {
            return Err(err("path_mtu must be in 576..=65535"));
        }
        if !(1..=120).contains(&self.handshake_seconds) {
            return Err(err("hs must be in 1..=120"));
        }
        if let Some(tun) = &self.tun {
            validate_cidr(tun)?;
        }
        for route in &self.routes {
            validate_cidr(route)?;
        }
        for dns in &self.dns {
            dns.parse::<IpAddr>()
                .map_err(|_| err(format!("invalid DNS IP address: {dns}")))?;
        }
        if let Some(pk8) = &self.secrets.member_pk8
            && (pk8.len() < 32 || pk8.len() > MAX_MEMBER_DER_BYTES)
        {
            return Err(err("member PKCS#8 length out of bounds"));
        }
        if self.secrets.noise_psk.is_some() && self.noise != "ikpsk2" {
            return Err(err("psk requires noise=ikpsk2"));
        }
        Ok(())
    }

    /// Encode this profile into a canonical `l2tunnel://v1/connect?...` URI.
    pub fn encode(&self) -> Result<String, ShareUriError> {
        self.validate()?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if let Some(name) = &self.name {
            pairs.push(("name", percent_encode(name)));
        }
        if let Some(layer) = &self.layer
            && layer != "tun"
        {
            pairs.push(("layer", layer.clone()));
        }
        if let Some(carrier) = &self.carrier
            && carrier != "udp"
        {
            pairs.push(("carrier", carrier.clone()));
        }
        pairs.push(("peer", percent_encode(&self.peer)));
        pairs.push(("cover", self.cover.clone()));
        pairs.push(("noise", self.noise.clone()));
        if let Some(pub_key) = &self.peer_pub {
            pairs.push(("peer_pub", hex_encode(pub_key)));
        }
        if let Some(sni) = &self.sni {
            pairs.push(("sni", percent_encode(sni)));
        }
        if let Some(server_name) = &self.server_name {
            pairs.push(("server_name", percent_encode(server_name)));
        }
        if let Some(pin) = &self.server_pin {
            pairs.push(("pin", hex_encode(pin)));
        }
        if let Some(ca) = &self.ca_der {
            pairs.push(("ca", base64url_encode(ca)));
        }
        if let Some(bind) = &self.client_bind {
            pairs.push(("bind", percent_encode(bind)));
        }
        if self.tun_mtu != 1500 {
            pairs.push(("mtu", self.tun_mtu.to_string()));
        }
        if self.path_mtu != 1500 {
            pairs.push(("path_mtu", self.path_mtu.to_string()));
        }
        if self.handshake_seconds != 30 {
            pairs.push(("hs", self.handshake_seconds.to_string()));
        }
        if let Some(tun) = &self.tun {
            pairs.push(("tun", percent_encode(tun)));
        }
        if !self.routes.is_empty() {
            pairs.push(("routes", percent_encode(&self.routes.join(","))));
        }
        if !self.dns.is_empty() {
            pairs.push(("dns", percent_encode(&self.dns.join(","))));
        }
        if let Some(tr) = &self.tune_repair
            && !tr.trim().is_empty()
        {
            pairs.push(("tune_repair", percent_encode(tr.trim())));
        }
        if let Some(td) = &self.tune_device_mtu
            && !td.trim().is_empty()
        {
            pairs.push(("tune_device_mtu", percent_encode(td.trim())));
        }
        if let Some(tp) = &self.tune_path_mtu
            && !tp.trim().is_empty()
        {
            pairs.push(("tune_path_mtu", percent_encode(tp.trim())));
        }
        if let Some(adm) = &self.secrets.admission {
            pairs.push(("adm", hex_encode(adm)));
        }
        if let Some(key) = &self.secrets.noise_private {
            pairs.push(("key", hex_encode(key)));
        }
        if let Some(member) = &self.secrets.member_pk8 {
            pairs.push(("member", base64url_encode(member)));
        }
        if let Some(psk) = &self.secrets.noise_psk {
            pairs.push(("psk", hex_encode(psk)));
        }
        let mut out = String::from(SHARE_URI_PREFIX);
        out.push('?');
        for (idx, (k, v)) in pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        if out.len() > MAX_SHARE_URI_BYTES {
            return Err(err("encoded share URI exceeds maximum length"));
        }
        Ok(out)
    }

    /// Parse and validate an `l2tunnel://v1/connect?...` URI.
    pub fn decode(raw: &str) -> Result<Self, ShareUriError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_SHARE_URI_BYTES {
            return Err(err("share URI is empty or exceeds size limit"));
        }
        if !trimmed.is_ascii() {
            return Err(err("share URI must be ASCII"));
        }
        let (without_frag, fragment) = match trimmed.split_once('#') {
            Some((head, frag)) => (head, Some(percent_decode(frag)?)),
            None => (trimmed, None),
        };
        let (head, query) = without_frag
            .split_once('?')
            .ok_or_else(|| err("share URI missing query parameters"))?;
        if !head.eq_ignore_ascii_case(SHARE_URI_PREFIX) {
            return Err(err(format!(
                "unsupported share URI prefix (expected {SHARE_URI_PREFIX}?...)"
            )));
        }
        let mut map = BTreeMap::<String, String>::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| err(format!("malformed query parameter: {pair}")))?;
            let key = k.to_ascii_lowercase();
            let val = percent_decode(v)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(err(format!("duplicate query parameter: {key}")));
            }
        }
        let layer = match map.get("layer").map(|s| s.trim().to_ascii_lowercase()) {
            None => None,
            Some(ref s) if s.is_empty() || s == "tun" => None,
            Some(ref s) if s == "tap" => Some("tap".to_owned()),
            Some(other) => {
                return Err(err(format!(
                    "layer=\"{other}\" is unsupported in share URIs (expected tun or tap)"
                )));
            }
        };
        for known_only in map.keys() {
            if !matches!(
                known_only.as_str(),
                "name"
                    | "carrier"
                    | "peer"
                    | "cover"
                    | "noise"
                    | "peer_pub"
                    | "sni"
                    | "server_name"
                    | "pin"
                    | "ca"
                    | "bind"
                    | "mtu"
                    | "path_mtu"
                    | "hs"
                    | "tun"
                    | "routes"
                    | "dns"
                    | "tune_repair"
                    | "tune_device_mtu"
                    | "tune_path_mtu"
                    | "layer"
                    | "adm"
                    | "key"
                    | "member"
                    | "psk"
            ) {
                return Err(err(format!("unknown query parameter: {known_only}")));
            }
        }
        let peer = map
            .get("peer")
            .cloned()
            .ok_or_else(|| err("missing required peer=host:port"))?;
        let name = map
            .get("name")
            .cloned()
            .or(fragment)
            .filter(|s| !s.trim().is_empty());
        let carrier = map
            .get("carrier")
            .cloned()
            .filter(|s| !s.is_empty() && s != "udp");
        let cover = map
            .get("cover")
            .cloned()
            .unwrap_or_else(|| "quic-like".to_owned());
        let noise = map.get("noise").cloned().unwrap_or_else(|| "ik".to_owned());
        let peer_pub = map.get("peer_pub").map(|h| hex_decode_32(h)).transpose()?;
        let sni = map.get("sni").cloned().filter(|s| !s.is_empty());
        let server_name = map.get("server_name").cloned().filter(|s| !s.is_empty());
        let server_pin = map.get("pin").map(|h| hex_decode_32(h)).transpose()?;
        let ca_der = map.get("ca").map(|b| base64url_decode(b)).transpose()?;
        let client_bind = map.get("bind").cloned().filter(|s| !s.is_empty());
        let tun_mtu = map
            .get("mtu")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid mtu")))
            .transpose()?
            .unwrap_or(1500);
        let path_mtu = map
            .get("path_mtu")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid path_mtu")))
            .transpose()?
            .unwrap_or(1500);
        let handshake_seconds = map
            .get("hs")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid hs")))
            .transpose()?
            .unwrap_or(30);
        let tun = map.get("tun").cloned().filter(|s| !s.is_empty());
        let routes = map
            .get("routes")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let dns = map
            .get("dns")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let tune_repair = map.get("tune_repair").cloned().filter(|s| !s.is_empty());
        let tune_device_mtu = map
            .get("tune_device_mtu")
            .cloned()
            .filter(|s| !s.is_empty());
        let tune_path_mtu = map.get("tune_path_mtu").cloned().filter(|s| !s.is_empty());
        let secrets = ShareSecrets {
            admission: map.get("adm").map(|h| hex_decode_32(h)).transpose()?,
            noise_private: map.get("key").map(|h| hex_decode_32(h)).transpose()?,
            member_pk8: map.get("member").map(|b| base64url_decode(b)).transpose()?,
            noise_psk: map.get("psk").map(|h| hex_decode_32(h)).transpose()?,
        };
        let parsed = Self {
            name,
            layer,
            carrier,
            peer,
            cover,
            noise,
            peer_pub,
            sni,
            server_name,
            server_pin,
            ca_der,
            client_bind,
            tun_mtu,
            path_mtu,
            handshake_seconds,
            tun,
            routes,
            dns,
            tune_repair,
            tune_device_mtu,
            tune_path_mtu,
            secrets,
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Build a client-ready [`ShareProfile`] from a desktop/daemon [`ProfileDocument`].
    ///
    /// - For a `connect` profile: copies `--udp-peer`, `--carrier`, `--noise-profile`,
    ///   MTUs, `--noise-peer-key-file` (public), and — ONLY if `include_secrets` is
    ///   `true` — reads `--session-admission-key-file`, `--noise-private-key-file`,
    ///   `--identity`, and `--noise-psk-file`.
    /// - For a `serve` profile: derives a client-onboarding URI using the server's
    ///   `--udp-bind` as `peer` and the server's own derived Noise public key as
    ///   `peer_pub` (plus `admission.key` ONLY if `include_secrets` is `true`).
    pub fn from_profile_document(
        name: Option<&str>,
        doc: &ProfileDocument,
        include_secrets: bool,
    ) -> Result<Self, ShareUriError> {
        let opt = |k: &str| doc.options.get(k).map(String::as_str);
        let layer = match opt("--layer").map(|s| s.trim().to_ascii_lowercase()) {
            None => None,
            Some(ref s) if s.is_empty() || s == "tun" => None,
            Some(ref s) if s == "tap" => Some("tap".to_owned()),
            Some(other) => {
                return Err(err(format!(
                    "unsupported --layer {other} for l2tunnel:// share URI (expected tun or tap)"
                )));
            }
        };
        let raw_carrier = opt("--carrier").unwrap_or("quic-like").to_owned();
        let (carrier, cover) = match raw_carrier.as_str() {
            "quic-like" | "media-like" | "tls-like" | "stun-like" => (None, raw_carrier),
            "openvpn-like" | "tcp" | "https" | "quic" | "raw-packet" => (
                Some(raw_carrier),
                opt("--udp-cover").unwrap_or("tls-like").to_owned(),
            ),
            other => {
                return Err(err(format!(
                    "share URIs support quic-like/media-like/tls-like/stun-like/openvpn-like/tcp/https/quic/raw-packet, got {other}"
                )));
            }
        };
        let noise = opt("--noise-profile").unwrap_or("ik").to_owned();
        let tun_mtu = opt("--max-packet")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1500);
        let path_mtu = opt("--max-path-mtu")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1500);
        let handshake_seconds = opt("--handshake-timeout")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(30);
        let tune_repair = opt("--tune-repair").map(str::to_owned);
        let tune_device_mtu = opt("--tune-device-mtu").map(str::to_owned);
        let tune_path_mtu = opt("--tune-path-mtu").map(str::to_owned);
        let sni = opt("--sni").map(str::to_owned);
        let server_name = opt("--server-name").map(str::to_owned);
        let server_pin = opt("--server-pin").map(hex_decode_32).transpose()?;
        let ca_der = opt("--ca")
            .or_else(|| {
                (doc.role == ProfileRole::Serve)
                    .then(|| opt("--cert"))
                    .flatten()
            })
            .map(|p| std::fs::read(p).map_err(|e| err(format!("cannot read {p}: {e}"))))
            .transpose()?;

        let (peer, peer_pub) = match doc.role {
            ProfileRole::Connect => {
                let peer = opt("--udp-peer")
                    .or_else(|| opt("--remote"))
                    .ok_or_else(|| err("profile is missing --udp-peer / --remote"))?
                    .to_owned();
                let peer_pub = opt("--noise-peer-key-file")
                    .map(|p| read_raw_32(Path::new(p)))
                    .transpose()?;
                (peer, peer_pub)
            }
            ProfileRole::Serve => {
                let bind = opt("--udp-bind")
                    .or_else(|| opt("--listen"))
                    .ok_or_else(|| err("server profile is missing --udp-bind / --listen"))?;
                let parsed: SocketAddr = bind
                    .parse()
                    .map_err(|_| err("server --udp-bind/--listen must be a valid ip:port"))?;
                if parsed.ip().is_unspecified() {
                    return Err(err(
                        "server bind is wildcard (0.0.0.0); specify a concrete server IP before sharing",
                    ));
                }
                let srv_pub = opt("--noise-private-key-file")
                    .map(|p| {
                        let priv_bytes = read_raw_32(Path::new(p))?;
                        let pub_key = l2tunnel_handshake::LocalSecret::new(
                            zeroize::Zeroizing::new(priv_bytes),
                        )
                        .public_key()
                        .0;
                        Ok::<[u8; 32], ShareUriError>(pub_key)
                    })
                    .transpose()?;
                (bind.to_owned(), srv_pub)
            }
            ProfileRole::HubConnect | ProfileRole::HubServe => {
                return Err(err(
                    "multi-client Hub profiles use l2tunnel://v1/hub-connect (HubShareProfile)",
                ));
            }
        };

        let mut carrier = carrier;
        let mut client_bind = None;
        if carrier.as_deref() == Some("tcp")
            && let Some(bundle) = tls_bundle::from_profile(
                &doc.options,
                layer.as_deref() == Some("tap"),
                tun_mtu,
                path_mtu,
                &peer,
            )
            .map_err(|e| err(e.to_string()))?
        {
            carrier = Some(tls_bundle::uri_carrier(bundle).into());
            let endpoint = peer.parse().map_err(|_| err("invalid TLS bundle peer"))?;
            client_bind = Some(tls_bundle::dynamic_client(endpoint).to_string());
        }
        let mut secrets = ShareSecrets::default();
        if include_secrets {
            if let Some(adm_path) = opt("--session-admission-key-file") {
                secrets.admission = Some(read_raw_32(Path::new(adm_path))?);
            }
            if doc.role == ProfileRole::Connect {
                if let Some(priv_path) = opt("--noise-private-key-file") {
                    secrets.noise_private = Some(read_raw_32(Path::new(priv_path))?);
                }
                if let Some(id_path) = opt("--identity") {
                    let der = std::fs::read(id_path)
                        .map_err(|e| err(format!("cannot read {id_path}: {e}")))?;
                    secrets.member_pk8 = Some(der);
                }
            }
            if noise == "ikpsk2"
                && let Some(psk_path) = opt("--noise-psk-file")
            {
                secrets.noise_psk = Some(read_raw_32(Path::new(psk_path))?);
            }
        }

        let share = Self {
            name: name.map(str::to_owned),
            layer,
            carrier,
            peer,
            cover,
            noise,
            peer_pub,
            sni,
            server_name,
            server_pin,
            ca_der,
            client_bind,
            tun_mtu,
            path_mtu,
            handshake_seconds,
            tun: None,
            routes: Vec::new(),
            dns: Vec::new(),
            tune_repair,
            tune_device_mtu,
            tune_path_mtu,
            secrets,
        };
        share.validate()?;
        Ok(share)
    }

    /// Convert an imported [`ShareProfile`] into a desktop/daemon [`ProfileDocument`],
    /// optionally writing embedded key material, `ca.der`, `common-plan.json`, and
    /// `maintained-policy.json` into a fresh private child of `key_dir`.
    /// Use [`Self::stage_profile_document`] if the destination may refuse the import.
    pub fn to_profile_document(
        &self,
        key_dir: Option<&Path>,
    ) -> Result<ProfileDocument, ShareUriError> {
        let (document, pending) = self.stage_profile_document(key_dir)?;
        if let Some(files) = pending {
            files.keep();
        }
        Ok(document)
    }

    fn materialize_common_document(
        &self,
        key_dir: Option<&Path>,
    ) -> Result<ProfileDocument, ShareUriError> {
        let effective_carrier = self.effective_carrier();
        let bundle = self.carrier.as_deref().and_then(tls_bundle::from_carrier);
        if bundle.is_some() && key_dir.is_none() {
            return Err(err(
                "TLS bundle import needs a directory for the paired plan and policy",
            ));
        }
        let is_maintained = matches!(effective_carrier, "tcp" | "https" | "quic");
        let is_raw = effective_carrier == "raw-packet";
        let is_outer_tls = matches!(
            effective_carrier,
            "openvpn-like" | "tcp" | "https" | "quic" | "raw-packet"
        );

        let mut options = BTreeMap::new();
        if bundle.is_some() {
            tls_bundle::configure(&mut options);
        }
        options.insert("--record-profile".into(), "common".into());
        options.insert("--carrier".into(), effective_carrier.to_owned());
        options.insert("--duplex".into(), "full".into());
        options.insert("--compression".into(), "off".into());
        options.insert(
            "--layer".into(),
            self.layer.as_deref().unwrap_or("tun").to_owned(),
        );
        options.insert(
            "--device".into(),
            if self.layer.as_deref() == Some("tap") {
                "l2t-tap0".into()
            } else {
                "l2t0".into()
            },
        );
        if is_maintained {
            options.insert("--remote".into(), self.peer.clone());
            options.insert("--udp-cover".into(), self.cover.clone());
            if effective_carrier == "https" {
                if let Some(auth) = self.sni.as_ref().or(self.server_name.as_ref()) {
                    options.insert("--https-authority".into(), auth.clone());
                }
                options.insert("--https-path".into(), "/api/v1/stream".into());
            }
        } else if is_raw {
            options.insert("--remote".into(), self.peer.clone());
            options.insert("--udp-cover".into(), self.cover.clone());
            options.insert(
                "--raw-mark".into(),
                crate::local::wizard::DEFAULT_WIZARD_RAW_MARK.to_string(),
            );
        } else {
            options.insert("--udp-bind".into(), "0.0.0.0:0".into());
            options.insert("--udp-peer".into(), self.peer.clone());
            if effective_carrier == "openvpn-like" {
                options.insert("--udp-cover".into(), self.cover.clone());
            }
        }
        if is_outer_tls {
            if let Some(sn) = &self.server_name {
                options.insert("--server-name".into(), sn.clone());
            }
            if let Some(sni) = &self.sni {
                options.insert("--sni".into(), sni.clone());
            }
            if let Some(pin) = &self.server_pin {
                options.insert("--server-pin".into(), hex_encode(pin));
            }
        }
        options.insert("--noise-profile".into(), self.noise.clone());
        options.insert("--max-packet".into(), self.tun_mtu.to_string());
        options.insert("--max-path-mtu".into(), self.path_mtu.to_string());
        #[cfg(windows)]
        if let Some(tun) = &self.tun {
            options.insert("--tun-address".into(), tun.clone());
        }
        if let Some(tr) = &self.tune_repair {
            options.insert("--tune-repair".into(), tr.clone());
        }
        if let Some(td) = &self.tune_device_mtu {
            options.insert("--tune-device-mtu".into(), td.clone());
        }
        if let Some(tp) = &self.tune_path_mtu {
            options.insert("--tune-path-mtu".into(), tp.clone());
        }
        if let Some(dir) = key_dir {
            let is_tap = self
                .layer
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case("tap"));
            let is_ipv6 = self
                .peer
                .parse::<SocketAddr>()
                .map(|a| a.is_ipv6())
                .unwrap_or_else(|_| self.peer.starts_with('['));
            let overhead =
                common_plan_overhead_bytes(effective_carrier, &self.cover, is_ipv6, bundle);
            let plan_path = materialize_common_plan_for_carrier(
                dir,
                self.tun_mtu,
                self.path_mtu,
                is_tap,
                overhead,
                bundle,
            )?;
            options.insert(
                "--common-transaction-plan".into(),
                plan_path.display().to_string(),
            );
            if is_maintained {
                let server_addr: SocketAddr = self.peer.parse().map_err(|_| {
                    err("maintained tcp/https/quic share URI requires numeric IP:port peer")
                })?;
                let c_bind: SocketAddr = match &self.client_bind {
                    Some(b) => b
                        .parse()
                        .map_err(|_| err("invalid bind= in maintained share URI"))?,
                    None if bundle.is_some() => tls_bundle::dynamic_client(server_addr),
                    None => {
                        if server_addr.is_ipv6() {
                            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 43101)
                        } else {
                            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 43101)
                        }
                    }
                };
                let policy_bytes = crate::local::wizard::build_maintained_policy_json(
                    effective_carrier,
                    c_bind,
                    server_addr,
                    self.path_mtu,
                    bundle,
                )
                .map_err(err)?;
                let mp = write_key_file(dir, "maintained-policy.json", &policy_bytes)?;
                options.insert("--maintained-policy".into(), mp.display().to_string());
            } else if is_raw {
                let server_addr: SocketAddr = self
                    .peer
                    .parse()
                    .map_err(|_| err("raw-packet share URI requires numeric IPv4:port peer"))?;
                let c_bind: SocketAddr = match &self.client_bind {
                    Some(b) => b
                        .parse()
                        .map_err(|_| err("invalid bind= in raw-packet share URI"))?,
                    None => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 43101),
                };
                let policy_bytes =
                    crate::local::wizard::build_raw_policy_json(c_bind, server_addr, self.path_mtu)
                        .map_err(err)?;
                let rp = write_key_file(dir, "raw-policy.json", &policy_bytes)?;
                options.insert("--raw-policy".into(), rp.display().to_string());
            }
            if let Some(ca) = &self.ca_der {
                let p = write_key_file(dir, "ca.der", ca)?;
                options.insert("--ca".into(), p.display().to_string());
            }
            if let Some(peer_pub) = &self.peer_pub {
                let p = write_key_file(dir, "noise-peer.pub", peer_pub)?;
                options.insert("--noise-peer-key-file".into(), p.display().to_string());
            }
            if let Some(adm) = &self.secrets.admission {
                let p = write_key_file(dir, "admission.key", adm)?;
                options.insert(
                    "--session-admission-key-file".into(),
                    p.display().to_string(),
                );
            }
            if let Some(priv_key) = &self.secrets.noise_private {
                let p = write_key_file(dir, "noise-private.key", priv_key)?;
                options.insert("--noise-private-key-file".into(), p.display().to_string());
            }
            if let Some(member) = &self.secrets.member_pk8 {
                let p = write_key_file(dir, "member.pk8", member)?;
                options.insert("--identity".into(), p.display().to_string());
            }
            if let Some(psk) = &self.secrets.noise_psk {
                let p = write_key_file(dir, "noise-psk.key", psk)?;
                options.insert("--noise-psk-file".into(), p.display().to_string());
            }
        }
        Ok(ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::Connect,
            options,
        })
    }
}

/// Optional explicit-opt-in secret material carried inside a hub provisioning URI.
#[derive(Clone, Eq, PartialEq, Default)]
pub struct HubShareSecrets {
    /// 32-byte client Noise X25519 private key (`client_noise_secret_hex`).
    pub noise_private: Option<[u8; 32]>,
    /// Client Ed25519 PKCS#8 DER bytes (`member_pkcs8_hex`).
    pub member_pk8: Option<Vec<u8>>,
    /// 32-byte per-peer Noise PSK (`psk_hex`, only for `ikpsk2`).
    pub noise_psk: Option<[u8; 32]>,
}

impl HubShareSecrets {
    /// Whether any secret credential is populated.
    pub fn is_empty(&self) -> bool {
        self.noise_private.is_none() && self.member_pk8.is_none() && self.noise_psk.is_none()
    }
}

impl fmt::Debug for HubShareSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubShareSecrets")
            .field("noise_private", &self.noise_private.is_some())
            .field("member_pk8", &self.member_pk8.is_some())
            .field("noise_psk", &self.noise_psk.is_some())
            .finish()
    }
}

/// Portable multi-client Hub share payload encoded by `l2tunnel://v1/hub-connect?...`.
#[derive(Clone, Eq, PartialEq)]
pub struct HubShareProfile {
    /// Optional suggested peer/client name (`[a-z0-9._-]`).
    pub name: Option<String>,
    /// Inner packet layer: `"tap"` (L2 Ethernet/VXLAN) or `"tun"` (L3 IP).
    pub layer: String,
    /// Carrier: `"quic-like"`, `"media-like"`, `"tls-like"`, `"tcp"`, or `"quic"`.
    pub carrier: String,
    /// Remote hub endpoint (`IP:port` or `host:port`).
    pub remote: String,
    /// Noise handshake profile (`"ik"` or `"ikpsk2"`).
    pub noise: String,
    /// Pinned 32-byte hub server Noise static X25519 public key (required).
    pub server_pub: [u8; 32],
    /// Optional local TAP/TUN device name (e.g. `l2t0`).
    pub device: Option<String>,
    /// Optional cover ClientHello SNI DNS name for outer TLS (`tcp`).
    pub sni: Option<String>,
    /// Optional outer TLS certificate verification hostname (`tcp`/`quic`).
    pub server_name: Option<String>,
    /// Optional 32-byte SHA-256 leaf server certificate pin (`tcp`/`quic`).
    pub server_pin: Option<[u8; 32]>,
    /// Optional own-server CA/leaf DER certificate (`tcp`/`quic`, bounded to [`MAX_CA_DER_BYTES`]).
    pub ca_der: Option<Vec<u8>>,
    /// Handshake completion timeout in seconds (`1..=120`, default `15`).
    pub handshake_seconds: u16,
    /// Optional client TUN CIDR hint (e.g. `10.231.0.10/24`).
    pub tun: Option<String>,
    /// Optional comma-separated CIDR routes hint (e.g. `10.231.0.0/24`).
    pub routes: Vec<String>,
    /// Optional DNS servers hint.
    pub dns: Vec<String>,
    /// Optional Hub v2 engine (`swift-fec`, `swift-arq`, `direct`, `legacy`).
    pub engine: Option<String>,
    /// Optional Hub v2 FEC ratio (`off`, `1/8`, `1/4`, `1/3`, ...).
    pub fec: Option<String>,
    /// Optional Hub v2 payload compression (`none`, `lz4`).
    pub compression: Option<String>,
    /// Optional Hub v2 inner device MTU (`1280..=9000`).
    pub device_mtu: Option<u16>,
    /// Optional Hub v2 outer path MTU (`1200..=1500`).
    pub path_mtu: Option<u16>,
    /// Optional Hub v2 QUIC datagram flag (`true`/`false`).
    pub quic_datagram: Option<bool>,
    /// Optional Hub v2 QUIC congestion controller (`bbr`/`cubic`).
    pub quic_cc: Option<String>,
    /// Optional 32-byte obfuscation key (`udp-obfs` or `quic_wire_defense=obfs`).
    pub obfs_key: Option<[u8; 32]>,
    /// Optional canonical HTTPS `:authority` (`https` or `quic_disguise=h3`).
    pub https_authority: Option<String>,
    /// Optional canonical HTTPS `:path` (`https` or `quic_disguise=h3`).
    pub https_path: Option<String>,
    /// Optional TLS ClientHello SNI fragmentation toggle (`tcp` or `https`).
    pub tls_fragment_hello: Option<bool>,
    /// Optional QUIC ALPN disguise (`legacy` or `h3`).
    pub quic_disguise: Option<String>,
    /// Optional QUIC outer wire defense (`standard`, `prelude`, or `obfs`).
    pub quic_wire_defense: Option<String>,
    /// Optional QUIC `sport <= dport` bind preference.
    pub quic_prefer_low_sport: Option<bool>,
    /// Optional TCP raw-capsule mode (`auto`, `on`, `off`).
    pub tcp_raw_capsule: Option<String>,
    /// Optional opt-in secret provisioning fields (absent in default public URIs).
    pub secrets: HubShareSecrets,
}

/// Result of materializing a [`HubShareProfile`] into a local `client-<name>.json` bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HubImportResult {
    /// Effective peer/client name.
    pub name: String,
    /// Written `client-<name>.json` path (mode `0600` on Unix).
    pub client_config: PathBuf,
    /// Written `server.cert.der` path if the URI carried a `ca=` certificate.
    pub tls_ca_der: Option<PathBuf>,
    /// Inner packet layer (`tap` or `tun`).
    pub layer: String,
    /// Carrier (`quic-like`, `media-like`, `tls-like`, `tcp`, or `quic`).
    pub carrier: String,
    /// Remote hub endpoint (`IP:PORT`).
    pub remote: String,
    /// Whether fresh local client keys were generated (true when importing a public URI).
    pub generated_keys: bool,
    /// Derived client Noise static X25519 public key (64 hex chars).
    pub client_noise_public_hex: String,
    /// Derived client Ed25519 member public key (64 hex chars).
    pub member_public_hex: String,
    /// Optional TUN CIDR hint from the URI.
    pub tun: Option<String>,
    /// Optional CIDR routes hint from the URI.
    pub routes: Vec<String>,
    /// Optional DNS servers hint from the URI.
    pub dns: Vec<String>,
}

impl fmt::Debug for HubShareProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubShareProfile")
            .field("layer", &self.layer)
            .field("carrier", &self.carrier)
            .field("has_obfs_key", &self.obfs_key.is_some())
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

impl HubShareProfile {
    /// Validate bounds and field syntax.
    pub fn validate(&self) -> Result<(), ShareUriError> {
        if let Some(name) = &self.name {
            validate_profile_name(name).map_err(err)?;
        }
        if !matches!(self.layer.as_str(), "tap" | "tun") {
            return Err(err(format!(
                "invalid hub share URI layer '{}' (expected tap|tun)",
                self.layer
            )));
        }
        if crate::carriers::Carrier::find(&self.carrier).is_none() {
            return Err(err(format!(
                "unsupported hub share URI carrier '{}' (expected {})",
                self.carrier,
                crate::carriers::CARRIER_IDS.join("|")
            )));
        }
        self.validate_transport()
            .map_err(|error| err(error.to_string()))?;
        if self.remote.trim().is_empty()
            || self.remote.contains(char::is_whitespace)
            || !self.remote.contains(':')
        {
            return Err(err("remote must be a non-empty host:port"));
        }
        if !matches!(self.noise.as_str(), "ik" | "ikpsk2") {
            return Err(err(format!("unsupported Noise profile: {}", self.noise)));
        }
        if let Some(dev) = &self.device
            && (dev.is_empty()
                || dev.len() > 15
                || !dev
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
        {
            return Err(err(format!("invalid device name: {dev}")));
        }
        if let Some(sni) = &self.sni {
            l2tunnel_auth::ClientSni::named(sni)
                .map_err(|_| err(format!("invalid cover SNI DNS name: {sni}")))?;
        }
        if let Some(server_name) = &self.server_name
            && (server_name.is_empty()
                || server_name.len() > 253
                || server_name.contains(char::is_whitespace))
        {
            return Err(err("invalid server_name"));
        }
        if let Some(ca) = &self.ca_der
            && (ca.is_empty() || ca.len() > MAX_CA_DER_BYTES)
        {
            return Err(err("CA DER certificate length out of bounds"));
        }
        if !(1..=120).contains(&self.handshake_seconds) {
            return Err(err("hs must be in 1..=120"));
        }
        if let Some(tun) = &self.tun {
            validate_cidr(tun)?;
        }
        for route in &self.routes {
            validate_cidr(route)?;
        }
        for dns in &self.dns {
            dns.parse::<IpAddr>()
                .map_err(|_| err(format!("invalid DNS IP address: {dns}")))?;
        }
        if let Some(pk8) = &self.secrets.member_pk8
            && (pk8.len() < 32 || pk8.len() > MAX_MEMBER_DER_BYTES)
        {
            return Err(err("member PKCS#8 length out of bounds"));
        }
        if self.secrets.noise_psk.is_some() && self.noise != "ikpsk2" {
            return Err(err("psk requires noise=ikpsk2"));
        }
        Ok(())
    }

    // Public links can omit the certificate and private identity. Validate
    // the transport fields before import creates any credential files.
    fn validate_transport(&self) -> std::io::Result<()> {
        use crate::hub_config as hub;
        hub::validate_hub_mtu(self.device_mtu, self.path_mtu)?;
        hub::parse_hub_engine(self.engine.as_deref().unwrap_or_default())?;
        hub::parse_fec_ratio(self.fec.as_deref().unwrap_or_default())?;
        hub::parse_hub_compression(self.compression.as_deref().unwrap_or_default())?;
        hub::parse_quic_cc(self.quic_cc.as_deref().unwrap_or_default())?;
        hub::parse_tcp_raw_capsule(self.tcp_raw_capsule.as_deref().unwrap_or_default())?;
        hub::parse_quic_disguise(
            self.quic_disguise.as_deref().unwrap_or_default(),
            self.https_authority.as_deref(),
            self.https_path.as_deref(),
        )?;
        if self.obfs_key == Some([0; 32]) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid Hub obfuscation key",
            ));
        }
        // A public link can name a keyed mode without disclosing its key.
        // The materialized client must provide one before it can connect.
        if let Some(value) = &self.quic_wire_defense
            && !value.trim().eq_ignore_ascii_case("obfs")
        {
            hub::parse_quic_wire_defense(value, None)?;
        }
        Ok(())
    }

    /// Encode this hub profile into a canonical `l2tunnel://v1/hub-connect?...` URI.
    pub fn encode(&self) -> Result<String, ShareUriError> {
        self.validate()?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if let Some(name) = &self.name {
            pairs.push(("name", percent_encode(name)));
        }
        pairs.push(("layer", self.layer.clone()));
        pairs.push(("carrier", self.carrier.clone()));
        pairs.push(("remote", percent_encode(&self.remote)));
        pairs.push(("noise", self.noise.clone()));
        pairs.push(("server_pub", hex_encode(&self.server_pub)));
        if let Some(device) = &self.device {
            pairs.push(("device", percent_encode(device)));
        }
        if let Some(sni) = &self.sni {
            pairs.push(("sni", percent_encode(sni)));
        }
        if let Some(server_name) = &self.server_name {
            pairs.push(("server_name", percent_encode(server_name)));
        }
        if let Some(pin) = &self.server_pin {
            pairs.push(("pin", hex_encode(pin)));
        }
        if let Some(ca) = &self.ca_der {
            pairs.push(("ca", base64url_encode(ca)));
        }
        if self.handshake_seconds != 15 {
            pairs.push(("hs", self.handshake_seconds.to_string()));
        }
        if let Some(tun) = &self.tun {
            pairs.push(("tun", percent_encode(tun)));
        }
        if !self.routes.is_empty() {
            pairs.push(("routes", percent_encode(&self.routes.join(","))));
        }
        if !self.dns.is_empty() {
            pairs.push(("dns", percent_encode(&self.dns.join(","))));
        }
        if let Some(engine) = &self.engine
            && !engine.is_empty()
            && engine != "swift-fec"
        {
            pairs.push(("engine", percent_encode(engine)));
        }
        if let Some(fec) = &self.fec
            && !fec.is_empty()
        {
            pairs.push(("fec", percent_encode(fec)));
        }
        if let Some(comp) = &self.compression
            && !comp.is_empty()
            && comp != "none"
        {
            pairs.push(("comp", percent_encode(comp)));
        }
        if let Some(mtu) = self.device_mtu
            && mtu != 1500
        {
            pairs.push(("mtu", mtu.to_string()));
        }
        if let Some(pmtu) = self.path_mtu
            && pmtu != 1400
        {
            pairs.push(("path_mtu", pmtu.to_string()));
        }
        if let Some(dg) = self.quic_datagram
            && !dg
        {
            pairs.push(("quic_dg", "0".to_owned()));
        }
        if let Some(cc) = &self.quic_cc
            && !cc.is_empty()
            && cc != "bbr"
        {
            pairs.push(("quic_cc", percent_encode(cc)));
        }
        if let Some(obfs) = &self.obfs_key {
            pairs.push(("obfs_key", hex_encode(obfs)));
        }
        if let Some(auth) = &self.https_authority
            && !auth.is_empty()
        {
            pairs.push(("https_authority", percent_encode(auth)));
        }
        if let Some(path) = &self.https_path
            && !path.is_empty()
        {
            pairs.push(("https_path", percent_encode(path)));
        }
        if self.tls_fragment_hello == Some(true) {
            pairs.push(("frag_hello", "1".to_owned()));
        }
        if let Some(d) = &self.quic_disguise
            && !d.is_empty()
            && d != "legacy"
        {
            pairs.push(("quic_disguise", percent_encode(d)));
        }
        if let Some(def) = &self.quic_wire_defense
            && !def.is_empty()
            && def != "standard"
        {
            pairs.push(("quic_defense", percent_encode(def)));
        }
        if self.quic_prefer_low_sport == Some(true) {
            pairs.push(("quic_low_sport", "1".to_owned()));
        }
        if let Some(cap) = &self.tcp_raw_capsule
            && !cap.is_empty()
            && cap != "off"
        {
            pairs.push(("tcp_capsule", percent_encode(cap)));
        }
        if let Some(key) = &self.secrets.noise_private {
            pairs.push(("key", hex_encode(key)));
        }
        if let Some(member) = &self.secrets.member_pk8 {
            pairs.push(("member", base64url_encode(member)));
        }
        if let Some(psk) = &self.secrets.noise_psk {
            pairs.push(("psk", hex_encode(psk)));
        }
        let mut out = String::from(HUB_SHARE_URI_PREFIX);
        out.push('?');
        for (idx, (k, v)) in pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        if out.len() > MAX_SHARE_URI_BYTES {
            return Err(err("encoded hub share URI exceeds maximum length"));
        }
        Ok(out)
    }

    /// Parse and validate an `l2tunnel://v1/hub-connect?...` URI.
    pub fn decode(raw: &str) -> Result<Self, ShareUriError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_SHARE_URI_BYTES {
            return Err(err("hub share URI is empty or exceeds size limit"));
        }
        if !trimmed.is_ascii() {
            return Err(err("hub share URI must be ASCII"));
        }
        let (without_frag, fragment) = match trimmed.split_once('#') {
            Some((head, frag)) => (head, Some(percent_decode(frag)?)),
            None => (trimmed, None),
        };
        let (head, query) = without_frag
            .split_once('?')
            .ok_or_else(|| err("hub share URI missing query parameters"))?;
        if !head.eq_ignore_ascii_case(HUB_SHARE_URI_PREFIX) {
            return Err(err(format!(
                "unsupported hub share URI prefix (expected {HUB_SHARE_URI_PREFIX}?...)"
            )));
        }
        let mut map = BTreeMap::<String, String>::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| err(format!("malformed query parameter: {pair}")))?;
            let key = k.to_ascii_lowercase();
            let val = percent_decode(v)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(err(format!("duplicate query parameter: {key}")));
            }
        }
        for known_only in map.keys() {
            if !matches!(
                known_only.as_str(),
                "name"
                    | "layer"
                    | "carrier"
                    | "remote"
                    | "noise"
                    | "server_pub"
                    | "device"
                    | "sni"
                    | "server_name"
                    | "pin"
                    | "ca"
                    | "hs"
                    | "tun"
                    | "routes"
                    | "dns"
                    | "engine"
                    | "fec"
                    | "comp"
                    | "mtu"
                    | "path_mtu"
                    | "quic_dg"
                    | "quic_cc"
                    | "obfs_key"
                    | "https_authority"
                    | "https_path"
                    | "frag_hello"
                    | "quic_disguise"
                    | "quic_defense"
                    | "quic_low_sport"
                    | "tcp_capsule"
                    | "key"
                    | "member"
                    | "psk"
            ) {
                return Err(err(format!("unknown query parameter: {known_only}")));
            }
        }
        let layer = map
            .get("layer")
            .cloned()
            .ok_or_else(|| err("missing required layer=tap|tun"))?;
        let carrier = map
            .get("carrier")
            .cloned()
            .ok_or_else(|| err("missing required carrier="))?;
        let remote = map
            .get("remote")
            .cloned()
            .ok_or_else(|| err("missing required remote=host:port"))?;
        let server_pub_hex = map
            .get("server_pub")
            .ok_or_else(|| err("missing required server_pub=<64-hex>"))?;
        let server_pub = hex_decode_32(server_pub_hex)?;
        let name = map
            .get("name")
            .cloned()
            .or(fragment)
            .filter(|s| !s.trim().is_empty());
        let noise = map.get("noise").cloned().unwrap_or_else(|| "ik".to_owned());
        let device = map.get("device").cloned().filter(|s| !s.is_empty());
        let sni = map.get("sni").cloned().filter(|s| !s.is_empty());
        let server_name = map.get("server_name").cloned().filter(|s| !s.is_empty());
        let server_pin = map.get("pin").map(|h| hex_decode_32(h)).transpose()?;
        let ca_der = map.get("ca").map(|b| base64url_decode(b)).transpose()?;
        let handshake_seconds = map
            .get("hs")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid hs")))
            .transpose()?
            .unwrap_or(15);
        let tun = map.get("tun").cloned().filter(|s| !s.is_empty());
        let routes = map
            .get("routes")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let dns = map
            .get("dns")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let engine = map.get("engine").cloned().filter(|s| !s.is_empty());
        let fec = map.get("fec").cloned().filter(|s| !s.is_empty());
        let compression = map.get("comp").cloned().filter(|s| !s.is_empty());
        let device_mtu = map
            .get("mtu")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid mtu")))
            .transpose()?;
        let path_mtu = map
            .get("path_mtu")
            .map(|s| s.parse::<u16>().map_err(|_| err("invalid path_mtu")))
            .transpose()?;
        let quic_datagram = match map.get("quic_dg").map(String::as_str) {
            None => None,
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            Some(_) => return Err(err("invalid quic_dg (expected 0|1|true|false)")),
        };
        let quic_cc = map.get("quic_cc").cloned().filter(|s| !s.is_empty());
        let obfs_key = map.get("obfs_key").map(|h| hex_decode_32(h)).transpose()?;
        let https_authority = map
            .get("https_authority")
            .cloned()
            .filter(|s| !s.is_empty());
        let https_path = map.get("https_path").cloned().filter(|s| !s.is_empty());
        let tls_fragment_hello = match map.get("frag_hello").map(String::as_str) {
            None => None,
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            Some(_) => return Err(err("invalid frag_hello (expected 0|1|true|false)")),
        };
        let quic_disguise = map.get("quic_disguise").cloned().filter(|s| !s.is_empty());
        let quic_wire_defense = map.get("quic_defense").cloned().filter(|s| !s.is_empty());
        let quic_prefer_low_sport = match map.get("quic_low_sport").map(String::as_str) {
            None => None,
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            Some(_) => return Err(err("invalid quic_low_sport (expected 0|1|true|false)")),
        };
        let tcp_raw_capsule = map.get("tcp_capsule").cloned().filter(|s| !s.is_empty());
        let secrets = HubShareSecrets {
            noise_private: map.get("key").map(|h| hex_decode_32(h)).transpose()?,
            member_pk8: map.get("member").map(|b| base64url_decode(b)).transpose()?,
            noise_psk: map.get("psk").map(|h| hex_decode_32(h)).transpose()?,
        };
        let parsed = Self {
            name,
            layer,
            carrier,
            remote,
            noise,
            server_pub,
            device,
            sni,
            server_name,
            server_pin,
            ca_der,
            handshake_seconds,
            tun,
            routes,
            dns,
            engine,
            fec,
            compression,
            device_mtu,
            path_mtu,
            quic_datagram,
            quic_cc,
            obfs_key,
            https_authority,
            https_path,
            tls_fragment_hello,
            quic_disguise,
            quic_wire_defense,
            quic_prefer_low_sport,
            tcp_raw_capsule,
            secrets,
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Build a [`HubShareProfile`] from a validated [`HubClientFileConfig`].
    ///
    /// Relative `tls_ca_der` paths are resolved against `base_dir` (the parent
    /// directory of `client-<name>.json`). Private client credentials (`key`,
    /// `member`, `psk`) are embedded ONLY when `include_secrets` is `true`.
    pub fn from_hub_client_config(
        name: Option<&str>,
        cfg: &HubClientFileConfig,
        base_dir: &Path,
        include_secrets: bool,
    ) -> Result<Self, ShareUriError> {
        cfg.validate().map_err(|e| err(e.to_string()))?;
        // v1 import has fixed defaults for these fields. Reject lossy
        // exports even for provisioning links, before reading credentials.
        let unsupported = if cfg.is_paired() {
            Some("paired downlink")
        } else if cfg.tcp_bundle_lanes.is_some() {
            Some("TLS bundle width")
        } else if cfg.tcp_mss.is_some() {
            Some("TCP segment size")
        } else if cfg.tx_mux_channels != 1
            || cfg.rx_mux_channels != 1
            || crate::hub_config::parse_hub_mux_mapping(&cfg.mux_mapping)
                .map_err(|e| err(e.to_string()))?
                != l2tunnel_hub::HubMuxMapping::Crc32
        {
            Some("MUX channels or mapping")
        } else if cfg
            .protection
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty() && !p.trim().eq_ignore_ascii_case("auto"))
        {
            Some("explicit protection")
        } else if cfg.rate_budget_bps != 0
            || cfg.keepalive_secs != 15
            || cfg.idle_timeout_secs != 90
            || cfg.auto_reconnect
        {
            Some("rate budget, liveness or reconnect policy")
        } else if cfg.raw_tls_like_cover
            || cfg.raw_mark != l2tunnel_runtime::hub::DEFAULT_HUB_RAW_MARK
        {
            Some("raw carrier options")
        } else if cfg.vxlan_bind.is_some()
            || cfg.vxlan_peer.is_some()
            || cfg.vni.is_some()
            || cfg.socks_bind.is_some()
        {
            Some("VXLAN or SOCKS attachment")
        } else {
            None
        };
        if let Some(field) = unsupported {
            return Err(err(format!("Hub share URI v1 cannot represent {field}")));
        }
        if !include_secrets
            && (cfg.carrier == "udp-obfs"
                || cfg.quic_wire_defense.trim().eq_ignore_ascii_case("obfs"))
        {
            return Err(err(
                "public Hub share URI cannot include the required obfuscation key",
            ));
        }
        let server_pub = hex_decode_32(&cfg.server_noise_public_hex)?;
        let server_pin = cfg
            .server_pin_sha256
            .as_deref()
            .map(hex_decode_32)
            .transpose()?;
        let ca_der = match &cfg.tls_ca_der {
            Some(rel_or_abs) => {
                let path = if rel_or_abs.is_absolute() {
                    rel_or_abs.clone()
                } else {
                    base_dir.join(rel_or_abs)
                };
                let bytes = std::fs::read(&path)
                    .map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
                if bytes.is_empty() || bytes.len() > MAX_CA_DER_BYTES {
                    return Err(err(format!(
                        "{} exceeds maximum hub share URI CA size ({MAX_CA_DER_BYTES} bytes)",
                        path.display()
                    )));
                }
                Some(bytes)
            }
            None => None,
        };
        let handshake_seconds =
            u16::try_from(cfg.handshake_timeout_secs).map_err(|_| err("hs out of range"))?;
        let mut secrets = HubShareSecrets::default();
        if include_secrets {
            secrets.noise_private = Some(hex_decode_32(&cfg.client_noise_secret_hex)?);
            secrets.member_pk8 = Some(hex_decode_vec(&cfg.member_pkcs8_hex)?);
            if cfg.noise_profile == "ikpsk2"
                && let Some(psk_hex) = &cfg.psk_hex
            {
                secrets.noise_psk = Some(hex_decode_32(psk_hex)?);
            }
        }
        let obfs_key = if include_secrets {
            cfg.obfs_key_hex.as_deref().map(hex_decode_32).transpose()?
        } else {
            None
        };
        let share = Self {
            name: name.map(str::to_owned),
            layer: cfg.layer.clone(),
            carrier: cfg.carrier.clone(),
            remote: cfg.remote.to_string(),
            noise: cfg.noise_profile.clone(),
            server_pub,
            device: cfg.device.clone(),
            sni: cfg.sni.clone(),
            server_name: cfg.server_name.clone(),
            server_pin,
            ca_der,
            handshake_seconds,
            tun: None,
            routes: Vec::new(),
            dns: Vec::new(),
            engine: (cfg.engine != "swift-fec").then(|| cfg.engine.clone()),
            fec: cfg.fec.clone(),
            compression: (cfg.compression != "none").then(|| cfg.compression.clone()),
            device_mtu: (cfg.device_mtu != 1500).then_some(cfg.device_mtu),
            path_mtu: (cfg.path_mtu != 1400).then_some(cfg.path_mtu),
            quic_datagram: (!cfg.quic_datagram).then_some(false),
            quic_cc: (cfg.quic_cc != "bbr").then(|| cfg.quic_cc.clone()),
            obfs_key,
            https_authority: cfg.https_authority.clone(),
            https_path: cfg.https_path.clone(),
            tls_fragment_hello: cfg.tls_fragment_hello.then_some(true),
            quic_disguise: (cfg.quic_disguise != "legacy").then(|| cfg.quic_disguise.clone()),
            quic_wire_defense: (cfg.quic_wire_defense != "standard")
                .then(|| cfg.quic_wire_defense.clone()),
            quic_prefer_low_sport: cfg.quic_prefer_low_sport.then_some(true),
            tcp_raw_capsule: (cfg.tcp_raw_capsule != "off").then(|| cfg.tcp_raw_capsule.clone()),
            secrets,
        };
        share.validate()?;
        Ok(share)
    }

    /// Materialize this [`HubShareProfile`] into `output_dir/client-<name>.json`
    /// (mode `0600` on Unix) and `output_dir/server.cert.der` (when `ca=` is present).
    ///
    /// If the URI is a public onboarding URI (missing `key`/`member`, or `psk`
    /// for `ikpsk2`), fresh local client keys are generated and their public
    /// keys are returned in [`HubImportResult`] so the operator can register
    /// them in `hub-server.json`.
    pub fn materialize_client_config(
        &self,
        output_dir: &Path,
        name_override: Option<&str>,
        device_override: Option<&str>,
    ) -> Result<HubImportResult, ShareUriError> {
        self.validate()?;
        let name = name_override
            .or(self.name.as_deref())
            .unwrap_or("hub-client")
            .to_owned();
        validate_profile_name(&name).map_err(err)?;

        let remote_addr: SocketAddr = self.remote.parse().map_err(|_| {
            err(format!(
                "hub client config requires numeric IP:PORT remote (got '{}')",
                self.remote
            ))
        })?;
        let requires_ca = crate::carriers::Carrier::find(&self.carrier)
            .ok_or_else(|| err("unsupported hub carrier"))?
            .hub_requires_ca();
        if requires_ca && self.ca_der.is_none() {
            return Err(err(
                "tcp/https/quic/raw-packet hub share URI is missing ca= (DER certificate)",
            ));
        }

        std::fs::create_dir_all(output_dir)
            .map_err(|e| err(format!("cannot create {}: {e}", output_dir.display())))?;

        let (tls_ca_rel, tls_ca_abs) = if let Some(ca) = &self.ca_der {
            let ca_path = write_key_file(output_dir, "server.cert.der", ca)?;
            (Some(PathBuf::from("server.cert.der")), Some(ca_path))
        } else {
            (None, None)
        };

        let mut generated_keys = false;
        let noise_priv = match self.secrets.noise_private {
            Some(k) => Zeroizing::new(k),
            None => {
                generated_keys = true;
                random_32_bytes()?
            }
        };
        let client_noise_pub = LocalSecret::new(noise_priv.clone()).public_key();

        let member_pk8 = match &self.secrets.member_pk8 {
            Some(der) => Zeroizing::new(der.clone()),
            None => {
                generated_keys = true;
                Zeroizing::new(
                    MemberKey::generate_pkcs8()
                        .map_err(|e| err(format!("Ed25519 keygen failed: {e:?}")))?,
                )
            }
        };
        let member_pub = MemberKey::from_pkcs8(&member_pk8)
            .map_err(|e| err(format!("invalid member PKCS#8 key: {e:?}")))?
            .public_key();

        let psk_hex = if self.noise == "ikpsk2" {
            match self.secrets.noise_psk {
                Some(p) => Some(hex_encode(&p)),
                None => {
                    generated_keys = true;
                    Some(hex_encode(&*random_32_bytes()?))
                }
            }
        } else {
            None
        };

        let server_name = self
            .server_name
            .clone()
            .or_else(|| requires_ca.then(|| "hub.l2tunnel.internal".to_owned()));
        let device = device_override
            .map(str::to_owned)
            .or_else(|| self.device.clone());

        let client_cfg = HubClientFileConfig {
            version: HUB_CONFIG_VERSION,
            layer: self.layer.clone(),
            carrier: self.carrier.clone(),
            remote: remote_addr,
            device,
            noise_profile: self.noise.clone(),
            client_noise_secret_hex: hex_encode(&*noise_priv),
            server_noise_public_hex: hex_encode(&self.server_pub),
            psk_hex,
            member_pkcs8_hex: hex_encode(&member_pk8),
            tls_ca_der: tls_ca_rel,
            server_name,
            sni: self.sni.clone(),
            server_pin_sha256: self.server_pin.map(|p| hex_encode(&p)),
            handshake_timeout_secs: u64::from(self.handshake_seconds),
            engine: self
                .engine
                .clone()
                .unwrap_or_else(|| "swift-fec".to_owned()),
            fec: self.fec.clone(),
            compression: self
                .compression
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
            protection: None,
            device_mtu: self.device_mtu.unwrap_or(1500),
            path_mtu: self.path_mtu.unwrap_or(1400),
            rate_budget_bps: 0,
            keepalive_secs: 15,
            idle_timeout_secs: 90,
            quic_datagram: self.quic_datagram.unwrap_or(true),
            quic_cc: self.quic_cc.clone().unwrap_or_else(|| "bbr".to_owned()),
            raw_tls_like_cover: false,
            raw_mark: l2tunnel_runtime::hub::DEFAULT_HUB_RAW_MARK,
            vxlan_bind: None,
            vxlan_peer: None,
            vni: None,
            socks_bind: None,
            auto_reconnect: false,
            obfs_key_hex: self.obfs_key.map(|k| hex_encode(&k)),
            https_authority: self.https_authority.clone(),
            https_path: self.https_path.clone(),
            tls_fragment_hello: self.tls_fragment_hello.unwrap_or(false),
            quic_disguise: self
                .quic_disguise
                .clone()
                .unwrap_or_else(|| "legacy".to_owned()),
            quic_wire_defense: self
                .quic_wire_defense
                .clone()
                .unwrap_or_else(|| "standard".to_owned()),
            quic_prefer_low_sport: self.quic_prefer_low_sport.unwrap_or(false),
            tcp_mss: None,
            tcp_bundle_lanes: None,
            tcp_raw_capsule: self
                .tcp_raw_capsule
                .clone()
                .unwrap_or_else(|| "off".to_owned()),
            tx_mux_channels: 1,
            rx_mux_channels: 1,
            mux_mapping: "crc32".to_owned(),
            paired_downlink_carrier: None,
            paired_downlink_remote: None,
        };
        client_cfg.validate().map_err(|e| err(e.to_string()))?;

        let encoded = serde_json::to_vec_pretty(&client_cfg)
            .map_err(|e| err(format!("cannot serialize hub client JSON: {e}")))?;
        let client_config = write_key_file(output_dir, &format!("client-{name}.json"), &encoded)?;

        Ok(HubImportResult {
            name,
            client_config,
            tls_ca_der: tls_ca_abs,
            layer: self.layer.clone(),
            carrier: self.carrier.clone(),
            remote: remote_addr.to_string(),
            generated_keys,
            client_noise_public_hex: hex_encode(&client_noise_pub.0),
            member_public_hex: hex_encode(&member_pub.0),
            tun: self.tun.clone(),
            routes: self.routes.clone(),
            dns: self.dns.clone(),
        })
    }

    /// Materialize this [`HubShareProfile`] into `output_dir` and return a daemon
    /// [`ProfileDocument`] (`role: ProfileRole::HubConnect`) referencing the written
    /// `client-<name>.json` file (keeping private keys on disk at mode `0600`).
    pub fn to_profile_document(
        &self,
        output_dir: &Path,
        name_override: Option<&str>,
        device_override: Option<&str>,
    ) -> Result<(ProfileDocument, HubImportResult), ShareUriError> {
        let imported =
            self.materialize_client_config(output_dir, name_override, device_override)?;
        let mut options = BTreeMap::new();
        options.insert(
            "--config".to_owned(),
            imported.client_config.to_string_lossy().into_owned(),
        );
        options.insert("--carrier".to_owned(), imported.carrier.clone());
        options.insert("--remote".to_owned(), imported.remote.clone());
        if let Some(dev) = device_override
            .map(str::to_owned)
            .or_else(|| self.device.clone())
        {
            options.insert("--device".to_owned(), dev);
        }
        if let Some(engine) = &self.engine {
            options.insert("--engine".to_owned(), engine.clone());
        }
        if let Some(fec) = &self.fec {
            options.insert("--fec".to_owned(), fec.clone());
        }
        if let Some(comp) = &self.compression {
            options.insert("--compression".to_owned(), comp.clone());
        }
        if let Some(mtu) = self.device_mtu {
            options.insert("--device-mtu".to_owned(), mtu.to_string());
        }
        if let Some(pmtu) = self.path_mtu {
            options.insert("--path-mtu".to_owned(), pmtu.to_string());
        }
        let doc = ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubConnect,
            options,
        };
        doc.validate().map_err(err)?;
        Ok((doc, imported))
    }
}

/// Either a 1-to-1 Common share URI (`l2tunnel://v1/connect?...`) or a
/// multi-client Hub share URI (`l2tunnel://v1/hub-connect?...`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnyShareUri {
    /// 1-to-1 Common v1 profile (`l2tunnel://v1/connect?...`).
    Common(Box<ShareProfile>),
    /// Multi-client Hub v2 profile (`l2tunnel://v1/hub-connect?...`).
    Hub(Box<HubShareProfile>),
}

impl AnyShareUri {
    /// Dispatch and decode either `l2tunnel://v1/connect?...` or `l2tunnel://v1/hub-connect?...`.
    pub fn decode(raw: &str) -> Result<Self, ShareUriError> {
        let trimmed = raw.trim();
        let without_frag = trimmed.split_once('#').map_or(trimmed, |(h, _)| h);
        let head = without_frag
            .split_once('?')
            .map_or(without_frag, |(h, _)| h);
        if head.eq_ignore_ascii_case(HUB_SHARE_URI_PREFIX) {
            Ok(Self::Hub(Box::new(HubShareProfile::decode(trimmed)?)))
        } else if head.eq_ignore_ascii_case(SHARE_URI_PREFIX) {
            Ok(Self::Common(Box::new(ShareProfile::decode(trimmed)?)))
        } else {
            Err(err(format!(
                "unsupported share URI prefix (expected {SHARE_URI_PREFIX}?... or {HUB_SHARE_URI_PREFIX}?...)"
            )))
        }
    }
}

fn random_32_bytes() -> Result<Zeroizing<[u8; 32]>, ShareUriError> {
    let mut out = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *out)
        .map_err(|_| err("system randomness unavailable"))?;
    Ok(out)
}

fn read_raw_32(path: &Path) -> Result<[u8; 32], ShareUriError> {
    let bytes =
        std::fs::read(path).map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
    bytes
        .try_into()
        .map_err(|_| err(format!("{} must be exactly 32 bytes", path.display())))
}

/// Compute exact Swift compact-record outer overhead in bytes for a Common carrier so
/// wizard-generated and share-URI-imported `common-plan.json` plans match `transport_common_contract`.
pub(crate) fn common_plan_overhead_bytes(
    carrier: &str,
    cover: &str,
    is_ipv6: bool,
    bundle: Option<TlsBundle>,
) -> Option<u16> {
    match carrier {
        // Size newly generated Swift symbols for a single outer segment.
        // Account for IP, TCP with timestamps, compact protection, retained
        // framing, TLS 1.3 and the largest v4 bundle header. This is a sizing
        // hint, not a guarantee about MSS, coalescing or TLS segmentation.
        // Leave the negotiated path MTU and transport charges unchanged.
        "tcp" if bundle.is_some() => {
            let ip = if is_ipv6 { 40 } else { 20 };
            Some(ip + 32 + 21 + 5 + 22 + 51)
        }
        "tcp" | "https" => Some(91), // 70 charged overhead + 21 compact record protection
        "quic" => Some(if is_ipv6 { 213 } else { 193 }), // (48|28) + 144 wizard QUIC headroom + 21 compact record protection
        "raw-packet" => Some(if cover == "tls-like" { 66 } else { 61 }), // 40 + (5|0) + 21
        "openvpn-like" => Some(if is_ipv6 { 70 } else { 50 }), // (48|28) + 1 + 21
        "udp-obfs" => Some(if is_ipv6 { 77 } else { 57 }), // (48|28) + 8 salt + 21 compact record protection
        _ if is_ipv6 => Some(69), // 48 IPv6/UDP + 21 compact record protection
        _ => None,                // default_common_plan.json already uses 49 B (28 + 21)
    }
}

fn materialize_common_plan_for_carrier(
    dir: &Path,
    tun_mtu: u16,
    path_mtu: u16,
    tap_layer: bool,
    overhead_bytes: Option<u16>,
    bundle: Option<TlsBundle>,
) -> Result<PathBuf, ShareUriError> {
    let plan_bytes = generated_common_plan(tun_mtu, path_mtu, tap_layer, overhead_bytes, bundle)?;
    let path = dir.join("common-plan.json");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| err(format!("cannot write {}: {e}", path.display())))?;
    file.write_all(&plan_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| err(format!("cannot write {}: {e}", path.display())))?;
    Ok(path)
}

#[cfg(test)]
pub(crate) fn tune_default_plan_json_for_layer(
    tun_mtu: u16,
    path_mtu: u16,
    tap_layer: bool,
) -> Result<Vec<u8>, ShareUriError> {
    generated_common_plan(tun_mtu, path_mtu, tap_layer, None, None)
}

pub(crate) fn generated_common_plan(
    tun_mtu: u16,
    path_mtu: u16,
    tap_layer: bool,
    overhead_bytes: Option<u16>,
    bundle: Option<TlsBundle>,
) -> Result<Vec<u8>, ShareUriError> {
    if tun_mtu == 1500
        && path_mtu == 1500
        && !tap_layer
        && overhead_bytes.is_none()
        && bundle.is_none()
    {
        return Ok(DEFAULT_COMMON_PLAN_JSON.as_bytes().to_vec());
    }
    use l2tunnel::live_tuning::{self, Setting};
    use l2tunnel::record_configuration::{DESCRIPTOR_BYTES, Descriptor, Profile};
    use l2tunnel_management::Role;

    let mut doc: serde_json::Value = serde_json::from_str(DEFAULT_COMMON_PLAN_JSON)
        .map_err(|e| err(format!("invalid bundled default plan: {e}")))?;
    if bundle.is_some() {
        tls_bundle::set_deadlines(&mut doc).map_err(|e| err(e.to_string()))?;
    }
    let initial_idx = doc
        .get("initial_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let hex_str = doc
        .get("catalog")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.get(initial_idx))
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("bundled default plan missing initial descriptor"))?;
    let base_bytes = hex_decode_vec(hex_str)?;
    let base = Descriptor::decode(&base_bytes)
        .map_err(|e| err(format!("invalid bundled base descriptor: {e}")))?;
    let base_setting = live_tuning::setting(&base).map_err(|e| err(e.to_string()))?;
    let mut tuned = live_tuning::tune(
        &base,
        Setting {
            repair: base_setting.repair,
            device_mtu: tun_mtu,
            path_mtu,
        },
    )
    .map_err(|e| {
        err(format!(
            "cannot tune plan for mtu={tun_mtu}, pmtu={path_mtu}: {e}"
        ))
    })?;
    if let Some(ovh) = overhead_bytes {
        let datagram = usize::from(path_mtu)
            .checked_sub(usize::from(ovh))
            .ok_or_else(|| {
                err(format!(
                    "path_mtu {path_mtu} smaller than carrier overhead {ovh}"
                ))
            })?;
        if let Profile::Swift {
            mut forward,
            mut reverse,
        } = *tuned.profile()
        {
            forward.codec.datagram_bytes = datagram;
            reverse.codec.datagram_bytes = datagram;
            tuned = Descriptor::new(
                tuned.path_mtu(),
                tuned.duplex(),
                *tuned.direction(Role::Client).common(),
                *tuned.direction(Role::Server).common(),
                Profile::Swift { forward, reverse },
            )
            .map_err(|e| err(format!("cannot adjust plan carrier overhead: {e}")))?;
        }
    }
    if tap_layer {
        tuned = tuned
            .with_tap_layer()
            .map_err(|e| err(format!("cannot adapt plan descriptor for TAP layer: {e}")))?;
    }
    let mut tuned_bytes = [0u8; DESCRIPTOR_BYTES];
    tuned
        .encode_into(&mut tuned_bytes)
        .map_err(|e| err(format!("cannot encode tuned descriptor: {e}")))?;
    doc["catalog"] = serde_json::json!([hex_encode(&tuned_bytes)]);
    doc["initial_index"] = serde_json::json!(0);
    if let Some(native) = doc.get_mut("runtime").and_then(|r| r.get_mut("native")) {
        let min_pending = u64::from(tun_mtu) * 1024;
        let cur = native
            .get("pending_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if cur < min_pending {
            native["pending_bytes"] = serde_json::json!(min_pending);
        }
    }
    if (tun_mtu > 1500 || path_mtu > 1500)
        && let Some(tx) = doc.get_mut("transaction")
    {
        let scale = u64::from(tun_mtu.max(path_mtu)).div_ceil(1500);
        let cur = tx
            .get("retained_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let target = cur.saturating_mul(scale);
        if target > cur {
            tx["retained_bytes"] = serde_json::json!(target);
        }
    }
    serde_json::to_vec_pretty(&doc).map_err(|e| err(format!("cannot serialize tuned plan: {e}")))
}

fn hex_decode_vec(raw: &str) -> Result<Vec<u8>, ShareUriError> {
    if !raw.len().is_multiple_of(2) {
        return Err(err("odd-length hex string"));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        out.push((hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?);
    }
    Ok(out)
}

fn write_key_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, ShareUriError> {
    let path = dir.join(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| err(format!("cannot write {}: {e}", path.display())))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e: io::Error| err(format!("cannot write {}: {e}", path.display())))?;
    Ok(path)
}

fn validate_cidr(raw: &str) -> Result<(), ShareUriError> {
    let (ip_str, prefix_str) = raw
        .split_once('/')
        .ok_or_else(|| err(format!("invalid CIDR: {raw}")))?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| err(format!("invalid CIDR IP: {raw}")))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| err(format!("invalid CIDR prefix: {raw}")))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(err(format!("CIDR prefix out of range: {raw}")));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode_32(raw: &str) -> Result<[u8; 32], ShareUriError> {
    if raw.len() != 64 {
        return Err(err(format!("expected 64 hex chars, got {}", raw.len())));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ShareUriError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(err("invalid hex character")),
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, ShareUriError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(err("truncated percent-encoding"));
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| err("invalid UTF-8 in share URI"))
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(B64_TABLE[(n & 63) as usize] as char);
        }
        i += 3;
    }
    out
}

fn base64url_val(b: u8) -> Result<u8, ShareUriError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' | b'+' => Ok(62),
        b'_' | b'/' => Ok(63),
        _ => Err(err("invalid base64url character")),
    }
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, ShareUriError> {
    let stripped = input.trim_end_matches('=');
    let bytes = stripped.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(err("invalid base64url length"));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let v0 = base64url_val(bytes[i])? as u32;
        let v1 = base64url_val(bytes[i + 1])? as u32;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if rem >= 3 {
            let v2 = base64url_val(bytes[i + 2])? as u32;
            out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as u8);
            if rem >= 4 {
                let v3 = base64url_val(bytes[i + 3])? as u32;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
        i += 4;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_public_and_full_share_uri_round_trip() -> Result<(), ShareUriError> {
        let public = ShareProfile {
            name: Some("office".into()),
            layer: None,
            carrier: None,
            peer: "192.168.210.108:24461".into(),
            cover: "quic-like".into(),
            noise: "ik".into(),
            peer_pub: Some([0x11; 32]),
            sni: None,
            server_name: None,
            server_pin: None,
            ca_der: None,
            client_bind: None,
            tun_mtu: 1500,
            path_mtu: 1500,
            handshake_seconds: 30,
            tun: Some("10.236.0.2/30".into()),
            routes: vec!["0.0.0.0/0".into()],
            dns: vec!["1.1.1.1".into()],
            tune_repair: Some("off,1/8,1/4".into()),
            tune_device_mtu: None,
            tune_path_mtu: None,
            secrets: ShareSecrets::default(),
        };
        let uri = public.encode()?;
        // Exact canonical vector shared with Kotlin Android tests.
        assert_eq!(
            uri,
            "l2tunnel://v1/connect?name=office&peer=192.168.210.108%3A24461&cover=quic-like&noise=ik&peer_pub=1111111111111111111111111111111111111111111111111111111111111111&tun=10.236.0.2%2F30&routes=0.0.0.0%2F0&dns=1.1.1.1&tune_repair=off%2C1%2F8%2C1%2F4"
        );
        assert_eq!(ShareProfile::decode(&uri)?, public);

        let mut full = public;
        full.secrets = ShareSecrets {
            admission: Some([0x22; 32]),
            noise_private: Some([0x33; 32]),
            member_pk8: Some(vec![0x44; 48]),
            noise_psk: None,
        };
        let full_uri = full.encode()?;
        assert!(full_uri.contains("&adm=2222"));
        assert!(full_uri.contains("&key=3333"));
        assert!(full_uri.contains("&member="));
        assert_eq!(ShareProfile::decode(&full_uri)?, full);
        Ok(())
    }

    #[test]
    fn accepts_tap_and_raw_packet_and_refuses_bad_layer_oversize_duplicate_and_malformed_uris()
    -> Result<(), ShareUriError> {
        let tap_raw = ShareProfile::decode(
            "l2tunnel://v1/connect?name=root-tap&layer=tap&carrier=raw-packet&peer=192.168.1.1%3A443&cover=tls-like&sni=www.google.com",
        )?;
        assert_eq!(tap_raw.layer.as_deref(), Some("tap"));
        assert_eq!(tap_raw.carrier.as_deref(), Some("raw-packet"));
        let reencoded = tap_raw.encode()?;
        assert!(reencoded.contains("layer=tap"));
        assert!(reencoded.contains("carrier=raw-packet"));
        assert_eq!(ShareProfile::decode(&reencoded)?, tap_raw);

        assert!(
            ShareProfile::decode("l2tunnel://v1/connect?peer=192.168.1.1%3A24461&layer=l4")
                .is_err()
        );
        assert!(
            ShareProfile::decode(
                "l2tunnel://v1/connect?peer=192.168.1.1%3A24461&peer=192.168.1.2%3A24461"
            )
            .is_err()
        );
        assert!(ShareProfile::decode("https://example.com/?peer=1.2.3.4:1").is_err());
        assert!(
            ShareProfile::decode("l2tunnel://v1/connect?peer=192.168.1.1%3A24461&peer_pub=abcd")
                .is_err()
        );
        assert!(
            ShareProfile::decode(&format!(
                "l2tunnel://v1/connect?peer=1.2.3.4:1&name={}",
                "a".repeat(MAX_SHARE_URI_BYTES)
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn server_profile_derives_client_public_share_uri() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("l2t-share-srv-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let srv_priv = dir.join("noise-srv.key");
        let srv_pub = dir.join("noise-srv.pub");
        let adm = dir.join("admission.key");
        let pub_hex = crate::local::keys::generate(&crate::local::keys::KeyGeneration::Noise {
            private: srv_priv.clone(),
            public: srv_pub.clone(),
        })?
        .ok_or("missing pub")?;
        crate::local::keys::generate(&crate::local::keys::KeyGeneration::Secret {
            output: adm.clone(),
        })?;

        let mut options = BTreeMap::new();
        options.insert("--carrier".into(), "quic-like".into());
        options.insert("--layer".into(), "tun".into());
        options.insert("--udp-bind".into(), "192.168.210.108:24461".into());
        options.insert("--noise-profile".into(), "ik".into());
        options.insert(
            "--noise-private-key-file".into(),
            srv_priv.display().to_string(),
        );
        options.insert(
            "--session-admission-key-file".into(),
            adm.display().to_string(),
        );
        let doc = ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::Serve,
            options,
        };
        let public_only = ShareProfile::from_profile_document(Some("srv"), &doc, false)?;
        assert!(public_only.secrets.is_empty());
        assert_eq!(public_only.peer_pub.map(|k| hex_encode(&k)), Some(pub_hex));
        let with_adm = ShareProfile::from_profile_document(Some("srv"), &doc, true)?;
        assert!(with_adm.secrets.admission.is_some());
        assert!(with_adm.secrets.noise_private.is_none());
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn to_profile_document_materializes_default_and_jumbo_common_plans()
    -> Result<(), Box<dyn std::error::Error>> {
        let base_dir = std::env::temp_dir().join(format!("l2t-share-plan-{}", std::process::id()));
        let default_dir = base_dir.join("default");
        let jumbo_dir = base_dir.join("jumbo");

        let default_uri = "l2tunnel://v1/connect?name=demo&peer=192.168.210.108%3A24461&cover=quic-like&noise=ik&tun=192.168.236.2%2F30";
        let default_doc =
            ShareProfile::decode(default_uri)?.to_profile_document(Some(&default_dir))?;
        let default_plan_path = default_doc
            .options
            .get("--common-transaction-plan")
            .ok_or("missing --common-transaction-plan")?;
        assert!(Path::new(default_plan_path).is_file());
        assert_eq!(
            default_doc.options.get("--device").map(String::as_str),
            Some("l2t0")
        );
        let parsed_default =
            crate::secure_udp::common_cli::Plan::read(Path::new(default_plan_path))?;
        assert_eq!(parsed_default.initial().path_mtu(), 1500);

        let jumbo_uri = "l2tunnel://v1/connect?name=jumbo&peer=192.168.210.108%3A24461&cover=quic-like&noise=ik&mtu=4096&path_mtu=1300";
        let jumbo_doc = ShareProfile::decode(jumbo_uri)?.to_profile_document(Some(&jumbo_dir))?;
        let jumbo_plan_path = jumbo_doc
            .options
            .get("--common-transaction-plan")
            .ok_or("missing jumbo --common-transaction-plan")?;
        let parsed_jumbo = crate::secure_udp::common_cli::Plan::read(Path::new(jumbo_plan_path))?;
        let setting = l2tunnel::live_tuning::setting(&parsed_jumbo.initial())?;
        assert_eq!(setting.device_mtu, 4096);
        assert_eq!(setting.path_mtu, 1300);

        std::fs::remove_dir_all(&base_dir)?;
        Ok(())
    }

    #[test]
    fn canonical_hub_share_uri_public_and_provisioning_round_trip() -> Result<(), ShareUriError> {
        let tap_public = HubShareProfile {
            name: Some("branch-a".into()),
            layer: "tap".into(),
            carrier: "quic-like".into(),
            remote: "203.0.113.10:4433".into(),
            noise: "ik".into(),
            server_pub: [0x11; 32],
            device: Some("tap0".into()),
            sni: None,
            server_name: None,
            server_pin: None,
            ca_der: None,
            handshake_seconds: 15,
            tun: None,
            routes: Vec::new(),
            dns: Vec::new(),
            engine: None,
            fec: None,
            compression: None,
            device_mtu: None,
            path_mtu: None,
            quic_datagram: None,
            quic_cc: None,
            obfs_key: None,
            https_authority: None,
            https_path: None,
            tls_fragment_hello: None,
            quic_disguise: None,
            quic_wire_defense: None,
            quic_prefer_low_sport: None,
            tcp_raw_capsule: None,
            secrets: HubShareSecrets::default(),
        };
        let tap_uri = tap_public.encode()?;
        // Exact canonical vector shared with Kotlin Android tests.
        assert_eq!(
            tap_uri,
            "l2tunnel://v1/hub-connect?name=branch-a&layer=tap&carrier=quic-like&remote=203.0.113.10%3A4433&noise=ik&server_pub=1111111111111111111111111111111111111111111111111111111111111111&device=tap0"
        );
        assert_eq!(HubShareProfile::decode(&tap_uri)?, tap_public);
        let advanced = format!(
            "{tap_uri}&engine=packed&fec=1%2F8&comp=lz4&mtu=1600&path_mtu=1350&quic_dg=0&quic_cc=cubic&https_authority=example.test&https_path=%2Fdata&frag_hello=1&quic_disguise=h3&quic_defense=prelude&quic_low_sport=1&tcp_capsule=auto"
        );
        assert_eq!(HubShareProfile::decode(&advanced)?.encode()?, advanced);
        assert_eq!(
            AnyShareUri::decode(&tap_uri)?,
            AnyShareUri::Hub(Box::new(tap_public.clone()))
        );
        // Old 1-to-1 ShareProfile decoder must reject hub URIs cleanly.
        assert!(ShareProfile::decode(&tap_uri).is_err());

        let tun_tcp_full = HubShareProfile {
            name: Some("laptop-1".into()),
            layer: "tun".into(),
            carrier: "tcp".into(),
            remote: "203.0.113.10:8443".into(),
            noise: "ikpsk2".into(),
            server_pub: [0xaa; 32],
            device: Some("l2t0".into()),
            sni: Some("google.com".into()),
            server_name: Some("hub.l2tunnel.internal".into()),
            server_pin: Some([0xbb; 32]),
            ca_der: Some(vec![0x30, 0x82, 0x01, 0x0a, 0x01, 0x02]),
            handshake_seconds: 20,
            tun: Some("10.231.0.10/24".into()),
            routes: vec!["10.231.0.0/24".into(), "10.232.0.0/16".into()],
            dns: vec!["1.1.1.1".into()],
            engine: None,
            fec: None,
            compression: None,
            device_mtu: None,
            path_mtu: None,
            quic_datagram: None,
            quic_cc: None,
            obfs_key: None,
            https_authority: None,
            https_path: None,
            tls_fragment_hello: None,
            quic_disguise: None,
            quic_wire_defense: None,
            quic_prefer_low_sport: None,
            tcp_raw_capsule: None,
            secrets: HubShareSecrets {
                noise_private: Some([0x22; 32]),
                member_pk8: Some(vec![0x33; 48]),
                noise_psk: Some([0x44; 32]),
            },
        };
        let tun_uri = tun_tcp_full.encode()?;
        assert!(
            tun_uri.starts_with("l2tunnel://v1/hub-connect?name=laptop-1&layer=tun&carrier=tcp")
        );
        assert!(tun_uri.contains("&sni=google.com"));
        assert!(tun_uri.contains("&pin=bbbb"));
        assert!(tun_uri.contains("&ca="));
        assert!(tun_uri.contains("&hs=20"));
        assert!(tun_uri.contains("&key=2222"));
        assert!(tun_uri.contains("&member="));
        assert!(tun_uri.contains("&psk=4444"));
        assert_eq!(HubShareProfile::decode(&tun_uri)?, tun_tcp_full);
        // Debug redacts secrets.
        let dbg = format!("{:?}", tun_tcp_full.secrets);
        assert!(!dbg.contains("2222"));
        assert!(!dbg.contains("4444"));
        Ok(())
    }

    #[test]
    fn hub_share_uri_round_trips_real_hub_client_bundle() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::hub_config::{
            HubAddPeerRequest, HubDomainConfig, HubInitRequest, HubPeerL2Config,
            HubPeerPlacementConfig, add_hub_peer, init_hub_bundle,
        };

        let base = std::env::temp_dir().join(format!("l2t-hub-uri-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let srv_dir = base.join("server");
        let import_full_dir = base.join("import-full");
        let import_pub_dir = base.join("import-pub");

        init_hub_bundle(&HubInitRequest {
            output_dir: srv_dir.clone(),
            mode: "l2-vxlan".into(),
            client_to_client: "disabled".into(),
            noise_profile: "ikpsk2".into(),
            udp_bind: Some("127.0.0.1:4433".parse()?),
            tcp_bind: Some("127.0.0.1:8443".parse()?),
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: vec![HubDomainConfig {
                domain_id: 10,
                vni: Some(10010),
                stp: "bpdu-guard".into(),
                reject_recursive_vxlan: true,
                igmp_mld_snooping: false,
                max_frame_bytes: 1518,
                host_tap: None,
                external_vteps: Vec::new(),
            }],
            host_tuns: Vec::new(),
        })?;
        let added = add_hub_peer(&HubAddPeerRequest {
            hub_dir: srv_dir.clone(),
            name: "alice".into(),
            carrier: "tcp".into(),
            remote: "127.0.0.1:8443".parse()?,
            device: Some("tap0".into()),
            l2: Some(HubPeerL2Config {
                placement: HubPeerPlacementConfig::ForcedVni {
                    domain_id: 10,
                    vni: 10010,
                },
                client_isolation: false,
                max_macs: 64,
                allowed_macs: Vec::new(),
            }),
            l3: None,
            per_peer_device: None,
            sni: Some("google.com".into()),
        })?;

        let orig_cfg = HubClientFileConfig::load(&added.client_config)?;

        // 1. Full provisioning URI round-trips every secret + TLS CA DER + pin.
        let full_share =
            HubShareProfile::from_hub_client_config(Some("alice"), &orig_cfg, &srv_dir, true)?;
        let full_uri = full_share.encode()?;
        let decoded_full = HubShareProfile::decode(&full_uri)?;
        let imported_full = decoded_full.materialize_client_config(&import_full_dir, None, None)?;
        assert!(!imported_full.generated_keys);
        assert!(
            imported_full
                .tls_ca_der
                .as_ref()
                .is_some_and(|p| p.is_file())
        );
        let reloaded = HubClientFileConfig::load(&imported_full.client_config)?;
        assert_eq!(reloaded, orig_cfg);

        // 2. Public URI omits secrets and generates fresh local client keys on import.
        let pub_share =
            HubShareProfile::from_hub_client_config(Some("alice"), &orig_cfg, &srv_dir, false)?;
        assert!(pub_share.secrets.is_empty());
        let pub_uri = pub_share.encode()?;
        assert!(!pub_uri.contains("&key="));
        assert!(!pub_uri.contains("&member="));
        assert!(!pub_uri.contains("&psk="));
        let imported_pub = HubShareProfile::decode(&pub_uri)?.materialize_client_config(
            &import_pub_dir,
            Some("bob"),
            Some("tap1"),
        )?;
        assert!(imported_pub.generated_keys);
        assert_eq!(imported_pub.name, "bob");
        assert_eq!(imported_pub.client_noise_public_hex.len(), 64);
        assert_eq!(imported_pub.member_public_hex.len(), 64);
        let bob_cfg = HubClientFileConfig::load(&imported_pub.client_config)?;
        assert_eq!(bob_cfg.device.as_deref(), Some("tap1"));
        assert_ne!(
            bob_cfg.client_noise_secret_hex,
            orig_cfg.client_noise_secret_hex
        );
        assert_eq!(
            bob_cfg.server_noise_public_hex,
            orig_cfg.server_noise_public_hex
        );

        let export = |cfg: &HubClientFileConfig, private| {
            HubShareProfile::from_hub_client_config(Some("alice"), cfg, &srv_dir, private)
        };
        let mut keyed = orig_cfg.clone();
        keyed.obfs_key_hex = Some("ab".repeat(32));
        assert!(!export(&keyed, false)?.encode()?.contains("obfs_key="));
        for carrier in ["udp-obfs", "quic"] {
            keyed.carrier = carrier.into();
            if carrier == "quic" {
                keyed.quic_wire_defense = "obfs".into();
            }
            assert!(export(&keyed, false).is_err());
            let private = export(&keyed, true)?;
            assert_eq!(
                HubShareProfile::decode(&private.encode()?)?.obfs_key,
                Some([0xab; 32])
            );
            assert!(!format!("{private:?}").contains("171, 171"));
        }
        for mutate in [
            #[cfg(target_os = "linux")]
            |c: &mut HubClientFileConfig| {
                c.tcp_raw_capsule = "off".into();
                c.tcp_mss = Some(1100);
            },
            |c: &mut HubClientFileConfig| c.tx_mux_channels = 2,
            |c: &mut HubClientFileConfig| c.rx_mux_channels = 4,
            |c: &mut HubClientFileConfig| c.mux_mapping = "rr".into(),
            |c: &mut HubClientFileConfig| c.paired_downlink_carrier = Some("tcp".into()),
            |c: &mut HubClientFileConfig| c.protection = Some("aead".into()),
            |c: &mut HubClientFileConfig| c.rate_budget_bps = 123,
            |c: &mut HubClientFileConfig| c.auto_reconnect = true,
            |c: &mut HubClientFileConfig| c.raw_tls_like_cover = true,
            |c: &mut HubClientFileConfig| {
                c.vni = Some(1);
                c.vxlan_bind = Some(([127, 0, 0, 1], 4789).into());
                c.vxlan_peer = Some(([127, 0, 0, 1], 4790).into());
            },
        ] {
            let mut cfg = orig_cfg.clone();
            mutate(&mut cfg);
            for private in [false, true] {
                assert!(
                    matches!(export(&cfg, private), Err(e) if e.0.contains("cannot represent"))
                );
            }
        }
        std::fs::remove_dir_all(&base)?;
        Ok(())
    }

    #[test]
    fn hub_link_rejects_unbuildable_offers() {
        let base = format!(
            "l2tunnel://v1/hub-connect?layer=tap&carrier=quic-like&remote=1.2.3.4%3A4433&server_pub={}",
            "11".repeat(32)
        );
        let options = include_str!(
            "../../../../clients/android/app/src/test/resources/hub-invalid-options.txt"
        );
        assert_eq!(options.lines().count(), 13);
        assert!(HubShareProfile::decode(&base).is_ok());
        let accepted: Vec<_> = options
            .lines()
            .filter(|option| HubShareProfile::decode(&format!("{base}&{option}")).is_ok())
            .collect();
        assert!(
            accepted.is_empty(),
            "accepted unbuildable links: {accepted:?}"
        );
    }

    #[test]
    fn refuses_malformed_hub_share_uris() {
        let valid_pub = "11".repeat(32);
        // Missing server_pub
        assert!(
            HubShareProfile::decode(
                "l2tunnel://v1/hub-connect?layer=tap&carrier=quic-like&remote=1.2.3.4%3A4433"
            )
            .is_err()
        );
        // Invalid layer
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=l4&carrier=quic-like&remote=1.2.3.4%3A4433&server_pub={valid_pub}"
            ))
            .is_err()
        );
        // Supported Hub v2 carriers: openvpn-like & raw-packet decode cleanly!
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&carrier=openvpn-like&remote=1.2.3.4%3A4433&server_pub={valid_pub}"
            ))
            .is_ok()
        );
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&carrier=raw-packet&remote=1.2.3.4%3A443&server_pub={valid_pub}"
            ))
            .is_ok()
        );
        // Unsupported carrier
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&carrier=bogus-carrier&remote=1.2.3.4%3A4433&server_pub={valid_pub}"
            ))
            .is_err()
        );
        // psk with noise=ik
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&carrier=quic-like&remote=1.2.3.4%3A4433&noise=ik&server_pub={valid_pub}&psk={valid_pub}"
            ))
            .is_err()
        );
        // Unknown key
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&carrier=quic-like&remote=1.2.3.4%3A4433&server_pub={valid_pub}&adm={valid_pub}"
            ))
            .is_err()
        );
        // Duplicate key
        assert!(
            HubShareProfile::decode(&format!(
                "l2tunnel://v1/hub-connect?layer=tun&layer=tap&carrier=quic-like&remote=1.2.3.4%3A4433&server_pub={valid_pub}"
            ))
            .is_err()
        );
        // TCP hub URI without ca= fails materialization
        let tcp_no_ca = HubShareProfile::decode(&format!(
            "l2tunnel://v1/hub-connect?layer=tun&carrier=tcp&remote=127.0.0.1%3A8443&server_pub={valid_pub}"
        ));
        assert!(tcp_no_ca.is_ok());
        if let Ok(parsed) = tcp_no_ca {
            let tmp = std::env::temp_dir().join("l2t-hub-no-ca-test");
            assert!(parsed.materialize_client_config(&tmp, None, None).is_err());
        }
        // AnyShareUri rejects unknown prefix
        assert!(AnyShareUri::decode("l2tunnel://v2/hub?foo=bar").is_err());
    }

    #[test]
    fn default_common_plan_has_bounded_baseline_memory_and_tunes_across_mtus()
    -> Result<(), ShareUriError> {
        use l2tunnel::record_configuration::{Descriptor, Profile};
        let doc: serde_json::Value =
            serde_json::from_str(DEFAULT_COMMON_PLAN_JSON).map_err(|e| err(e.to_string()))?;
        let retained = doc["transaction"]["retained_bytes"]
            .as_u64()
            .ok_or_else(|| err("missing retained_bytes"))?;
        assert!(
            retained <= 64 * 1024 * 1024,
            "default retained_bytes should stay <= 64 MiB (got {retained})"
        );
        let hex_str = doc["catalog"][0]
            .as_str()
            .ok_or_else(|| err("missing catalog[0]"))?;
        let desc = Descriptor::decode(&hex_decode_vec(hex_str)?).map_err(|e| err(e.to_string()))?;
        match desc.profile() {
            Profile::Swift { forward, reverse } => {
                assert!(forward.channels <= 4);
                assert!(forward.channels * forward.codec.flow_sources <= 4096);
                assert_eq!(forward.channels, reverse.channels);
                assert_eq!(forward.codec.flow_sources, reverse.codec.flow_sources);
            }
            other => return Err(err(format!("unexpected default profile: {other:?}"))),
        }
        // Verify TUN + TAP tuning including constrained 1200 B path MTU and 9000 B jumbo inner MTU.
        for (dev_mtu, path_mtu, tap) in [
            (1500, 1500, false),
            (1500, 1200, false),
            (1500, 1400, false),
            (9000, 1500, false),
            (1500, 1500, true),
        ] {
            let bytes = tune_default_plan_json_for_layer(dev_mtu, path_mtu, tap)?;
            assert!(!bytes.is_empty());
        }
        Ok(())
    }
}
