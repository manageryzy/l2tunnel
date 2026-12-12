//! Shared CLI, desktop and service profile preparation.
use super::invalid;
use super::schema::{HubClientFileConfig, HubServerFileConfig};
use std::io;
use std::path::{Path, PathBuf};

const HUB_CONNECT_PROFILE_OPTIONS: &[&str] = &[
    "--config",
    "--device",
    "--carrier",
    "--remote",
    "--engine",
    "--fec",
    "--compression",
    "--protection",
    "--device-mtu",
    "--path-mtu",
    "--rate-budget-bps",
    "--sni",
    "--quic-cc",
    "--quic-datagram",
    "--raw-tls-like-cover",
    "--vxlan-bind",
    "--vxlan-peer",
    "--vni",
    "--socks-bind",
    "--obfs-key-hex",
    "--https-authority",
    "--https-path",
    "--tls-fragment-hello",
    "--quic-disguise",
    "--quic-wire-defense",
    "--quic-prefer-low-sport",
    "--tcp-raw-capsule",
    "--tx-mux-channels",
    "--rx-mux-channels",
    "--mux-mapping",
    "--paired-downlink-carrier",
    "--paired-downlink-remote",
];

const HUB_SERVE_PROFILE_OPTIONS: &[&str] = &["--config", "--mode", "--hub-control-socket"];

/// Build a Hub client or Hub server [`crate::service::Prepared`] plan from a daemon
/// [`crate::local::ProfileDocument`]. Shared across Linux (`l2tunneld daemon`) and
/// Windows (`l2tunnel-windows` service) hosts.
pub fn prepare_hub_profile(
    document: &crate::local::ProfileDocument,
) -> io::Result<crate::service::Prepared> {
    prepare_hub_profile_with_attachment(document, None)
}

/// Build a Hub client or Hub server [`crate::service::Prepared`] plan with an optional
/// platform-specific [`crate::service::Attachment`] (used on Windows for Wintun adapters).
pub fn prepare_hub_profile_with_attachment(
    document: &crate::local::ProfileDocument,
    custom_attachment: Option<crate::service::Attachment>,
) -> io::Result<crate::service::Prepared> {
    use crate::local::{ProfileRole, SERVICE_OPTIONS};
    use crate::service::hub_backend::{HubClientPlan, HubServerPlan};

    document.validate().map_err(invalid)?;
    let options = &document.options;
    match document.role {
        ProfileRole::HubConnect => {
            if let Some(key) = options.keys().find(|k| {
                SERVICE_OPTIONS.contains(&k.as_str())
                    || !HUB_CONNECT_PROFILE_OPTIONS.contains(&k.as_str())
            }) {
                return Err(invalid(format!(
                    "{key} is not a hub-connect profile option"
                )));
            }
            let cfg_path = options
                .get("--config")
                .ok_or_else(|| invalid("hub-connect profile requires --config FILE"))?;
            let path = Path::new(cfg_path);
            let base_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let mut cfg = HubClientFileConfig::load(path)?;
            if let Some(dev) = options.get("--device") {
                cfg.device = Some(dev.clone());
            }
            if let Some(carrier) = options.get("--carrier") {
                cfg.carrier = carrier.clone();
            }
            if let Some(remote) = options.get("--remote") {
                cfg.remote = remote
                    .parse()
                    .map_err(|_| invalid("invalid --remote IP:PORT"))?;
            }
            if let Some(engine) = options.get("--engine") {
                cfg.engine = engine.clone();
            }
            if let Some(fec) = options.get("--fec") {
                cfg.fec = Some(fec.clone());
            }
            if let Some(comp) = options.get("--compression") {
                cfg.compression = comp.clone();
            }
            if let Some(prot) = options.get("--protection") {
                cfg.protection = Some(prot.clone());
            }
            if let Some(mtu) = options.get("--device-mtu") {
                cfg.device_mtu = mtu.parse().map_err(|_| invalid("invalid --device-mtu"))?;
            }
            if let Some(pmtu) = options.get("--path-mtu") {
                cfg.path_mtu = pmtu.parse().map_err(|_| invalid("invalid --path-mtu"))?;
            }
            if let Some(rate) = options.get("--rate-budget-bps") {
                cfg.rate_budget_bps = rate
                    .parse()
                    .map_err(|_| invalid("invalid --rate-budget-bps"))?;
            }
            if let Some(sni) = options.get("--sni") {
                cfg.sni = Some(sni.clone());
            }
            if let Some(cc) = options.get("--quic-cc") {
                cfg.quic_cc = cc.clone();
            }
            if let Some(dg) = options.get("--quic-datagram") {
                cfg.quic_datagram = matches!(dg.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(tls_cover) = options.get("--raw-tls-like-cover") {
                cfg.raw_tls_like_cover = matches!(tls_cover.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(bind) = options.get("--vxlan-bind") {
                cfg.vxlan_bind = Some(
                    bind.parse()
                        .map_err(|_| invalid("invalid --vxlan-bind IP:PORT"))?,
                );
            }
            if let Some(peer) = options.get("--vxlan-peer") {
                cfg.vxlan_peer = Some(
                    peer.parse()
                        .map_err(|_| invalid("invalid --vxlan-peer IP:PORT"))?,
                );
            }
            if let Some(vni) = options.get("--vni") {
                cfg.vni = Some(vni.parse().map_err(|_| invalid("invalid --vni"))?);
            }
            if let Some(socks) = options.get("--socks-bind") {
                cfg.socks_bind = Some(
                    socks
                        .parse()
                        .map_err(|_| invalid("invalid --socks-bind IP:PORT"))?,
                );
            }
            if let Some(key) = options.get("--obfs-key-hex") {
                cfg.obfs_key_hex = Some(key.clone());
            }
            if let Some(auth) = options.get("--https-authority") {
                cfg.https_authority = Some(auth.clone());
            }
            if let Some(p) = options.get("--https-path") {
                cfg.https_path = Some(p.clone());
            }
            if let Some(frag) = options.get("--tls-fragment-hello") {
                cfg.tls_fragment_hello = matches!(frag.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(d) = options.get("--quic-disguise") {
                cfg.quic_disguise = d.clone();
            }
            if let Some(def) = options.get("--quic-wire-defense") {
                cfg.quic_wire_defense = def.clone();
            }
            if let Some(ls) = options.get("--quic-prefer-low-sport") {
                cfg.quic_prefer_low_sport = matches!(ls.as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(cap) = options.get("--tcp-raw-capsule") {
                cfg.tcp_raw_capsule = cap.clone();
            }
            if let Some(tx) = options.get("--tx-mux-channels") {
                cfg.tx_mux_channels = tx
                    .parse()
                    .map_err(|_| invalid("invalid --tx-mux-channels"))?;
            }
            if let Some(rx) = options.get("--rx-mux-channels") {
                cfg.rx_mux_channels = rx
                    .parse()
                    .map_err(|_| invalid("invalid --rx-mux-channels"))?;
            }
            if let Some(map) = options.get("--mux-mapping") {
                cfg.mux_mapping = map.clone();
            }
            if let Some(dn_c) = options.get("--paired-downlink-carrier") {
                cfg.paired_downlink_carrier = Some(dn_c.clone());
            }
            if let Some(dn_r) = options.get("--paired-downlink-remote") {
                cfg.paired_downlink_remote = Some(
                    dn_r.parse()
                        .map_err(|_| invalid("invalid --paired-downlink-remote IP:PORT"))?,
                );
            }
            let (layer, _) = cfg.validate()?;
            let attachment = custom_attachment.unwrap_or_else(|| {
                crate::service::Attachment::new(layer, move || {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "hub-connect owns its device attachment",
                    ))
                })
            });
            crate::service::Prepared::hub_client(
                HubClientPlan {
                    base_dir,
                    config: cfg,
                },
                attachment,
            )
        }
        ProfileRole::HubServe => {
            if let Some(key) = options.keys().find(|k| {
                SERVICE_OPTIONS.contains(&k.as_str())
                    || !HUB_SERVE_PROFILE_OPTIONS.contains(&k.as_str())
            }) {
                return Err(invalid(format!("{key} is not a hub-serve profile option")));
            }
            let cfg_path = options
                .get("--config")
                .ok_or_else(|| invalid("hub-serve profile requires --config FILE"))?;
            let path = Path::new(cfg_path);
            let base_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let cfg = HubServerFileConfig::load(path)?;
            let control_socket = options.get("--hub-control-socket").map(PathBuf::from);
            crate::service::Prepared::hub_server(HubServerPlan {
                base_dir,
                config: cfg,
                control_socket,
            })
        }
        _ => Err(invalid("not a hub profile role")),
    }
}
