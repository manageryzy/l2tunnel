//! Strict selection and bounded DTO projection; no network/device startup.
use super::*;
use crate::service::{ProxyCommonFrame, ProxyFrame, ProxyProfile};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

struct Temporary(PathBuf);
impl Temporary {
    fn new(bytes: &[u8]) -> io::Result<Self> {
        use std::io::Write;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let path = std::env::temp_dir().join(format!(
                "l2tunnel-common-proxy-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    let temporary = Self(path);
                    file.write_all(bytes)?;
                    return Ok(temporary);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("temporary fixture namespace exhausted"))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn options(plan: &Path, policy: &Path) -> BTreeMap<String, String> {
    [
        ("--carrier", "quic-like"),
        ("--record-profile", "common"),
        ("--traffic", "proxy"),
        ("--layer", "tun"),
        ("--duplex", "full"),
        ("--compression", "off"),
        ("--max-packet", "1280"),
        ("--udp-bind", "127.0.0.1:41921"),
        ("--udp-peer", "127.0.0.1:41922"),
        ("--noise-profile", "ik"),
        ("--noise-private-key-file", "/not-read/private"),
        ("--noise-peer-key-file", "/not-read/peer"),
        ("--identity", "/not-read/member"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .chain([
        (
            "--common-transaction-plan".into(),
            plan.to_string_lossy().into_owned(),
        ),
        (
            "--proxy-policy".into(),
            policy.to_string_lossy().into_owned(),
        ),
    ])
    .collect()
}
#[test]
fn fixed_common_proxy_selection_is_explicit_and_unsupported_shapes_refuse_before_file_reads()
-> io::Result<()> {
    let missing = Path::new("/not-read/common-proxy-policy");
    let base = options(missing, missing);
    let connection = configuration(&base)?;
    assert!(selection(&base, connection, true, &Carrier::OriginalUdp)?);
    assert!(!retained(&base)?);
    let mut closing = base.clone();
    closing.insert("--proxy-close".into(), "retained".into());
    assert!(selection(&closing, connection, true, &Carrier::OriginalUdp)? && retained(&closing)?);
    closing.insert("--proxy-close".into(), "unknown".into());
    assert_eq!(
        selection(&closing, connection, true, &Carrier::OriginalUdp)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let mut measured_without_retirement = base.clone();
    measured_without_retirement.insert("--traffic".into(), "proxy-measured".into());
    assert_eq!(
        super::super::selection_for("connect", &measured_without_retirement, connection, true)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let mut other_profile = base.clone();
    other_profile.insert("--record-profile".into(), "swift".into());
    assert_eq!(
        super::super::selection_for("connect", &other_profile, connection, true)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput),
    );
    assert_eq!(
        selection(&base, connection, true, &Carrier::OpenVpn)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert!(selection(&base, connection, true, &Carrier::RawPacket)?);
    let mut raw_measured = measured_without_retirement;
    raw_measured.insert("--proxy-close".into(), "retained".into());
    assert_eq!(
        selection(&raw_measured, connection, true, &Carrier::RawPacket)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let mut half = connection;
    half.duplex = Duplex::Half;
    assert!(selection(&base, half, true, &Carrier::OriginalUdp).is_err());
    let mut tap = connection;
    tap.layer = l2tunnel_device::PacketLayer::Ethernet;
    assert!(selection(&base, tap, true, &Carrier::OriginalUdp).is_err());
    let mut unknown = base.clone();
    unknown.insert("--unused-proxy-mode".into(), "on".into());
    assert_eq!(
        super::super::selection_for("connect", &unknown, connection, true)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let descriptor = crate::secure_udp::common_status::tests::descriptor(1_250_001)?;
    let mut encoded = [0; l2tunnel::record_configuration::DESCRIPTOR_BYTES];
    descriptor
        .encode_into(&mut encoded)
        .map_err(io::Error::other)?;
    let mut document = super::super::common_plan_fixture::template();
    document["backend"] = json!("common_records_v2");
    document["catalog"] = json!([encoded
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()]);
    document["rolling_work"] = Value::Null;
    let plan = Temporary::new(&serde_json::to_vec(&document).map_err(io::Error::other)?)?;
    let policy = Temporary::new(
        br#"{"version":1,"channels":1,"time_wait_reset":"maintained","routes":[]}"#,
    )?;
    let mut selected_options = options(plan.path(), policy.path());
    selected_options.insert("--max-packet".into(), "1500".into());
    let connection = configuration(&selected_options)?;
    let selected = super::super::selection_for("connect", &selected_options, connection, true)?
        .ok_or_else(|| input("explicit proxy not selected"))?;
    assert!(matches!(&selected.0, Choice::Proxy(_, _, _, false)));
    let mut retained_options = selected_options.clone();
    retained_options.insert("--proxy-close".into(), "retained".into());
    let retained_selection =
        super::super::selection_for("connect", &retained_options, connection, true)?
            .ok_or_else(|| input("explicit retained proxy not selected"))?;
    assert!(matches!(
        &retained_selection.0,
        Choice::Proxy(_, _, _, true)
    ));
    // A valid native Common catalog is not silently converted to proxy ownership.
    let peers = establish::Peers {
        initiator: hs::LocalSecret::new(zeroize::Zeroizing::new([21; 32])).public_key(),
        responder: hs::LocalSecret::new(zeroize::Zeroizing::new([22; 32])).public_key(),
    };
    let rejected = selected
        .build(
            connection,
            peers,
            l2tunnel_identity::MemberPublicKey([7; 32]),
        )
        .err()
        .ok_or_else(|| input("native Common catalog unexpectedly authorized proxy ownership"))?;
    assert_eq!(rejected.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        rejected.to_string(),
        "Common proxy record capacity differs from actor frames",
    );
    let wide = Temporary::new(
        br#"{"version":1,"channels":2,"time_wait_reset":"maintained","routes":[]}"#,
    )?;
    selected_options.insert(
        "--proxy-policy".into(),
        wide.path().to_string_lossy().into_owned(),
    );
    let wide = super::super::selection_for("connect", &selected_options, connection, true)?
        .ok_or_else(|| input("explicit two-channel proxy not selected"))?;
    assert!(matches!(
        &wide.0,
        Choice::Proxy(_, _, Policy::Fixed(settings), false) if settings.channels == 2
    ));
    let too_wide = Temporary::new(
        br#"{"version":1,"channels":257,"time_wait_reset":"maintained","routes":[]}"#,
    )?;
    selected_options.insert(
        "--proxy-policy".into(),
        too_wide.path().to_string_lossy().into_owned(),
    );
    assert!(super::super::selection_for("connect", &selected_options, connection, true).is_err());
    Ok(())
}
fn frame() -> io::Result<ProxyFrame> {
    Ok(ProxyFrame {
        requested_profile: ProxyProfile::FixedCredit,
        effective_profile: ProxyProfile::FixedCredit,
        requested_digest: l2tunnel_core::ConfigDigest([1; 32]),
        effective_digest: l2tunnel_core::ConfigDigest([2; 32]),
        runtime: None,
        measured: None,
        drain_accepted: false,
        releasing: false,
        release_deadline: None,
        released: false,
        terminal: None,
        service_terminal: None,
        exact_tcp_rwnd_control: false,
        common_record_composition: false,
        common: Some(ProxyCommonFrame {
            requested_configuration: security::ConfigDigest([3; 32]),
            effective_configuration: security::ConfigDigest([4; 32]),
            requested_carrier: [5; 32],
            effective_carrier: [6; 32],
            requested_cover: l2tunnel_cover::Appearance::QuicLike,
            effective_cover: None,
            compact_wire: None,
            maintained_request: None,
            maintained: None,
            local_addr: "127.0.0.1:41921".parse().map_err(io::Error::other)?,
            peer_addr: "127.0.0.1:41922".parse().map_err(io::Error::other)?,
            installed: false,
            running: false,
            epoch: None,
            liveness: transport::Liveness {
                last_verified_micros: Some(u64::MAX),
                ..Default::default()
            },
            hot_switch: false,
            socket_accepted_packets: 0,
            socket_accepted_ip_bytes: 0,
            graceful_close: false,
        }),
    })
}
#[test]
fn proxy_common_projection_preserves_actual_distinctions_and_legacy_omission_bytes()
-> io::Result<()> {
    let mut frame = frame()?;
    let status = frame.status();
    let common = status
        .common
        .as_ref()
        .ok_or_else(|| input("Common facts absent"))?;
    assert_ne!(
        common.requested_configuration,
        common.effective_configuration
    );
    assert_ne!(common.requested_carrier, common.effective_carrier);
    assert_ne!(common.requested_proxy_digest, common.effective_proxy_digest);
    assert_eq!(common.last_verified_micros, Some(u64::MAX));
    assert!(
        !common.installed
            && !common.running
            && !common.hot_switch
            && !common.graceful_close
            && !common.exact_tcp_rwnd_control
    );
    let text = serde_json::to_string(&status).map_err(io::Error::other)?;
    assert!(text.len() < 4096);
    assert_eq!(
        serde_json::from_str::<crate::local::ProxySnapshot>(&text).map_err(io::Error::other)?,
        status
    );
    let mut unknown = serde_json::to_value(&status).map_err(io::Error::other)?;
    unknown["common"]["untrusted_authority"] = json!(true);
    assert!(serde_json::from_value::<crate::local::ProxySnapshot>(unknown).is_err());
    frame.common = None;
    let legacy = frame.status();
    let actual = serde_json::to_string(&legacy).map_err(io::Error::other)?;
    let expected = format!(
        r#"{{"digest":"{}","drain_accepted":false,"runtime":null,"terminal":null}}"#,
        "02".repeat(32)
    );
    assert_eq!(actual, expected);
    assert!(legacy.common.is_none());
    assert_eq!(
        serde_json::from_str::<crate::local::ProxySnapshot>(&actual).map_err(io::Error::other)?,
        legacy
    );
    Ok(())
}

#[path = "common_proxy_measured_cli_tests.rs"]
mod measured;

#[test]
fn proxy_common_cover_status_preserves_pending_and_distinct_observations() -> io::Result<()> {
    use l2tunnel_cover::Appearance;
    let cases = [
        (Appearance::QuicLike, "quic-like"),
        (Appearance::MediaLike, "media-like"),
        (Appearance::TlsLike, "tls-like"),
        (Appearance::StunLike, "stun-like"),
    ];
    for (requested, name) in cases {
        let mut frame = frame()?;
        let Some(common) = frame.common.as_mut() else {
            return Err(input("missing fixture"));
        };
        common.requested_cover = requested;
        let pending = json!(frame.status());
        assert_eq!(pending["common"]["requested_cover"], name);
        assert!(pending["common"]["effective_cover"].is_null());
        for (actual, expected) in cases {
            let Some(common) = frame.common.as_mut() else {
                return Err(input("missing fixture"));
            };
            common.effective_cover = Some(actual);
            let status = frame.status();
            let mut wire = json!(status);
            assert_eq!(wire["common"]["requested_cover"], name);
            assert_eq!(wire["common"]["effective_cover"], expected);
            assert_eq!(
                serde_json::from_value::<crate::local::ProxySnapshot>(wire.clone())?,
                status
            );
            wire["common"]["effective_cover"] = json!("unknown");
            assert!(serde_json::from_value::<crate::local::ProxySnapshot>(wire).is_err());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn proxy_common_measured_cover_requires_a_driver_sample() {
    use crate::proxy_measured::LocalSnapshot;
    use l2tunnel_cover::Appearance;
    for (appearance, name) in [
        (Appearance::QuicLike, "quic_like"),
        (Appearance::MediaLike, "media_like"),
        (Appearance::TlsLike, "tls_like"),
        (Appearance::StunLike, "stun_like"),
    ] {
        let pending = LocalSnapshot::observed_common(
            l2tunnel_core::Duplex::Full,
            None,
            appearance,
            Some(appearance),
            None,
            false,
        );
        assert_eq!(json!(pending.capabilities.requested_udp_cover), name);
        assert!(pending.capabilities.effective_udp_cover.is_none());
        assert!(pending.capabilities.effective_carrier.is_none());
    }
}
