//! One paired TLS preset shared by wizard generation and Common link import.
use super::{TlsBundle, WizardCarrier, WizardRequest, invalid};
use crate::local::share_uri::{common_plan_overhead_bytes, generated_common_plan};
use crate::secure_udp::{common_runtime_cli::read_document, maintained::Transport, maintained_cli};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

// Covers the tested 15 s outage plus rejoin and delivery time, while
// remaining shorter than the bundle's own retained-state lifetime.
const DEADLINE_US: u64 = 25_000_000;

pub(crate) fn dynamic_client(server: SocketAddr) -> SocketAddr {
    if server.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

pub(crate) fn validate_request(req: &WizardRequest) -> io::Result<()> {
    if req.carrier != WizardCarrier::Tcp {
        return Err(invalid("--bundle-lanes requires --carrier tcp"));
    }
    if req
        .client_bind
        .is_some_and(|bind| bind != dynamic_client(req.server_endpoint))
    {
        return Err(invalid(
            "TLS bundle requires a dynamic --client-bind of the same IP family",
        ));
    }
    if req.server_bind.is_some_and(|bind| {
        bind.is_ipv4() != req.server_endpoint.is_ipv4()
            || bind.port() == 0
            || bind.ip().is_unspecified()
            || bind.ip().is_multicast()
    }) {
        return Err(invalid(
            "TLS bundle requires a concrete --server-bind of the same IP family",
        ));
    }
    Ok(())
}

pub(crate) fn configure(options: &mut BTreeMap<String, String>) {
    options.insert("--tcp-raw-capsule".into(), "off".into());
    options.insert("--tls-fragment-hello".into(), "off".into());
}

pub(super) fn transport(width: TlsBundle) -> Value {
    json!({"kind":"tls_bundle","lanes":width.lanes(),"record_timeout_micros":DEADLINE_US})
}

/// Only for generation from the built-in template. The authenticated
/// runtime and manual plans must keep their exact configured deadlines.
pub(crate) fn set_deadlines(plan: &mut Value) -> io::Result<()> {
    let lifetime = &plan["runtime"]["lifetime"];
    let minimum = lifetime["ping_interval_micros"]
        .as_u64()
        .and_then(|ping| ping.checked_add(DEADLINE_US))
        .ok_or_else(|| invalid("invalid Common ping interval"))?;
    if lifetime["lease_micros"]
        .as_u64()
        .is_none_or(|lease| lease <= minimum)
    {
        return Err(invalid("Common lease too short for TLS bundle recovery"));
    }
    for path in [
        "/runtime/lifetime/pong_timeout_micros",
        "/runtime/streams/liveness/message_lifetime_micros",
    ] {
        let value = plan
            .pointer_mut(path)
            .ok_or_else(|| invalid("missing Common recovery deadline"))?;
        *value = json!(DEADLINE_US);
    }
    Ok(())
}

// A new carrier token makes older URI readers reject these links before
// writing a single-connection profile. The daemon still receives TCP.
pub(crate) fn uri_carrier(width: TlsBundle) -> &'static str {
    match width {
        TlsBundle::Two => "tcp-bundle-2",
        TlsBundle::Four => "tcp-bundle-4",
    }
}

pub(crate) fn from_carrier(carrier: &str) -> Option<TlsBundle> {
    [TlsBundle::Two, TlsBundle::Four]
        .into_iter()
        .find(|&width| uri_carrier(width) == carrier)
}

/// A link regenerates both documents. Refuse an export that would change
/// a custom bundle's policy or silently fall back to a single stream.
pub(crate) fn from_profile(
    options: &BTreeMap<String, String>,
    tap: bool,
    mtu: u16,
    path_mtu: u16,
    peer: &str,
) -> io::Result<Option<TlsBundle>> {
    let Some(policy_path) = options.get("--maintained-policy") else {
        return Ok(None);
    };
    let policy_bytes = read_document(Path::new(policy_path))?;
    // Existing v1 policies retain their own duplex, bind and timer choices.
    // Do not validate them against the full-duplex bundle template.
    #[derive(serde::Deserialize)]
    struct Header {
        version: u8,
        transport: Kind,
    }
    #[derive(serde::Deserialize)]
    struct Kind {
        kind: String,
    }
    let header: Header = serde_json::from_slice(&policy_bytes).map_err(io::Error::other)?;
    if header.version == 1 && header.transport.kind == "tls" {
        return Ok(None);
    }
    let policy = maintained_cli::read(
        &policy_bytes,
        crate::ConnectionConfig {
            layer: if tap {
                l2tunnel_device::PacketLayer::Ethernet
            } else {
                l2tunnel_device::PacketLayer::Ip
            },
            duplex: l2tunnel_core::Duplex::Full,
            max_packet: usize::from(mtu),
            compression: crate::Compression::None,
            handshake_timeout: Duration::from_secs(30),
        },
    )?;
    let Transport::TlsBundle { width, .. } = policy.transport else {
        return Err(invalid("expected a TLS bundle policy"));
    };
    let endpoint: SocketAddr = peer
        .parse()
        .map_err(|_| invalid("invalid TLS bundle peer"))?;
    let expected = super::build_maintained_policy_json(
        "tcp",
        dynamic_client(endpoint),
        endpoint,
        path_mtu,
        Some(width),
    )
    .map_err(invalid)?;
    let plan_path = options
        .get("--common-transaction-plan")
        .ok_or_else(|| invalid("missing TLS bundle Common plan"))?;
    let plan = read_document(Path::new(plan_path))?;
    let overhead = common_plan_overhead_bytes("tcp", "tls-like", endpoint.is_ipv6(), Some(width));
    let template = generated_common_plan(mtu, path_mtu, tap, overhead, Some(width))
        .map_err(io::Error::other)?;
    let document = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).map_err(io::Error::other);
    if options.get("--duplex").map(String::as_str) != Some("full")
        || options.get("--tcp-raw-capsule").map(String::as_str) != Some("off")
        || options
            .get("--tls-fragment-hello")
            .is_some_and(|v| v != "off")
        || document(&policy_bytes)? != document(&expected)?
        || document(&plan)? != document(&template)?
    {
        return Err(invalid(
            "cannot represent a custom TLS bundle in a Common share URI",
        ));
    }
    Ok(Some(width))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::share_uri::{DEFAULT_COMMON_PLAN_JSON, ShareProfile};
    use crate::local::wizard::{generate_pair, generate_pair_with_bundle};
    use std::fs;

    #[test]
    fn tls_bundle_wizard_and_share_agree() -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!(
            "l2t-wizard-tls-bundle-{}-{}",
            std::process::id(),
            super::super::hex_encode(&super::super::random_32()?[..8])
        ));
        let default: Value = serde_json::from_str(DEFAULT_COMMON_PLAN_JSON)?;
        for (width, server, client) in [
            (TlsBundle::Two, "192.0.2.3:443", "0.0.0.0:0"),
            (TlsBundle::Four, "[2001:db8::1]:443", "[::]:0"),
        ] {
            let dir = root.join(width.lanes().to_string());
            let mut req = WizardRequest::simple(
                "test-tls".into(),
                WizardCarrier::Tcp,
                server.parse()?,
                None,
                dir.clone(),
            );
            req.crawl = false;
            let generated = generate_pair_with_bundle(&req, Some(width))?;
            let ipv6 = req.server_endpoint.is_ipv6();
            let reserved = if ipv6 { 171 } else { 151 };
            assert_eq!(
                common_plan_overhead_bytes("tcp", "tls-like", ipv6, None),
                Some(91)
            );
            let sized = generated_common_plan(
                req.device_mtu,
                req.path_mtu,
                false,
                Some(reserved),
                Some(width),
            )?;
            let link = ShareProfile::decode(&generated.share_uri)?;
            let public = ShareProfile::decode(&generated.public_share_uri)?;
            assert!(public.secrets.is_empty());
            assert_eq!(link.carrier.as_deref(), Some(uri_carrier(width)));
            assert_eq!(public.carrier, link.carrier);
            assert_eq!(link.client_bind.as_deref(), Some(client));
            assert!(link.to_profile_document(None).is_err());
            let imported = link.to_profile_document(Some(&dir.join("import")))?;
            let mut expected_plan = None;
            for profile in [
                &generated.server_profile,
                &generated.client_profile,
                &imported,
            ] {
                profile.validate().map_err(invalid)?;
                let opts = &profile.options;
                assert_eq!(opts["--carrier"], "tcp");
                assert_eq!(opts["--tcp-raw-capsule"], "off");
                assert_eq!(opts["--tls-fragment-hello"], "off");
                let plan_bytes = fs::read(&opts["--common-transaction-plan"])?;
                assert_eq!(plan_bytes, sized);
                let plan: Value = serde_json::from_slice(&plan_bytes)?;
                let mut runtime = default["runtime"].clone();
                runtime["lifetime"]["pong_timeout_micros"] = json!(25_000_000);
                runtime["streams"]["liveness"]["message_lifetime_micros"] = json!(25_000_000);
                assert_eq!(plan["runtime"], runtime);
                assert_eq!(
                    expected_plan.get_or_insert_with(|| plan_bytes.clone()),
                    &plan_bytes
                );
                let policy: Value =
                    serde_json::from_slice(&fs::read(&opts["--maintained-policy"])?)?;
                assert_eq!(policy["version"], 2);
                assert_eq!(policy["first"]["client"], client);
                assert_eq!(policy["first"]["server"], server);
                assert!(policy["second"].is_null());
                assert_eq!(
                    policy["transport"],
                    json!({
                        "kind":"tls_bundle", "lanes":width.lanes(), "record_timeout_micros":25_000_000
                    })
                );
                let exported = ShareProfile::from_profile_document(None, profile, false)?;
                assert_eq!(exported.carrier, link.carrier);
                assert_eq!(exported.client_bind, link.client_bind);
                assert!(exported.secrets.is_empty());
            }
            let mut malformed = link.clone();
            malformed.client_bind = Some("127.0.0.1:43101".into());
            assert!(malformed.encode().is_err());
            assert!(
                ShareProfile::decode(
                    &generated
                        .public_share_uri
                        .replace(uri_carrier(width), "tcp-bundle-3")
                )
                .is_err()
            );
            let path = &imported.options["--common-transaction-plan"];
            let mut plan: Value = serde_json::from_slice(&fs::read(path)?)?;
            plan["runtime"]["lifetime"]["pong_timeout_micros"] = json!(9_000_000);
            fs::write(path, serde_json::to_vec(&plan)?)?;
            assert!(ShareProfile::from_profile_document(None, &imported, false).is_err());
        }

        let mut req = WizardRequest::simple(
            "legacy".into(),
            WizardCarrier::Tcp,
            "127.0.0.1:443".parse()?,
            None,
            root.join("legacy"),
        );
        req.crawl = false;
        req.client_bind = Some("127.0.0.1:43101".parse()?);
        assert!(generate_pair_with_bundle(&req, Some(TlsBundle::Two)).is_err());
        assert!(!req.output_dir.exists());
        let legacy = generate_pair(&req)?;
        let policy: Value =
            serde_json::from_slice(&fs::read(legacy.client_dir.join("maintained-policy.json"))?)?;
        assert_eq!(policy["version"], 1);
        assert_eq!(
            policy["transport"],
            json!({"kind":"tls","record_timeout_micros":5_000_000})
        );
        let plan: Value =
            serde_json::from_slice(&fs::read(legacy.client_dir.join("common-plan.json"))?)?;
        assert_eq!(plan["runtime"], default["runtime"]);
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
