//! `hub` local CLI command group:
//! - `l2tunnelctl hub init --mode l2-switch|l2-vxlan|l2-per-peer-tap|l3-shared-tun|l3-per-peer-tun
//!       --output DIR [--udp-bind IP:PORT] [--tcp-bind IP:PORT] [--bundle-lanes 2|4] [--quic-bind IP:PORT]
//!       [--vxlan-bind IP:PORT] [--client-to-client disabled|kernel|hairpin] [--noise ik|ikpsk2]
//!       [--domain ID[:VNI[:TAP]]] [--host-tun VRF:DEV] [--json]`
//! - `l2tunnelctl hub add-peer --hub-dir DIR --name NAME --carrier quic-like|media-like|tls-like|tcp|quic
//!       --remote IP:PORT [--device DEV] [--domain-id ID] [--forced-vni VNI] [--client-isolation]
//!       [--allowed-ips CIDR,...] [--assigned-ipv4 IP] [--vrf-id N] [--routing-link-local]
//!       [--sni HOST] [--per-peer-device DEV] [--share-uri] [--include-secrets] [--json]`
//! - `l2tunnelctl hub share --config PATH [--name NAME] [--tun CIDR] [--routes CIDR,...]
//!       [--dns IP,...] [--include-secrets] [--json]`
//! - `l2tunnelctl hub import --uri URI|- --output DIR [--name NAME] [--device DEV] [--json]`
//! - `l2tunnelctl hub validate --config PATH [--json]`

use super::{Exit, Usage, usage};
#[cfg(unix)]
use crate::hub_config::hub_control_request;
use crate::hub_config::{
    HubAddPeerRequest, HubClientFileConfig, HubDomainConfig, HubExternalVtepConfig,
    HubHostTunConfig, HubInitRequest, HubPeerL2Config, HubPeerL3Config, HubPeerPlacementConfig,
    HubServerFileConfig, init_hub_with_tcp_bundle, prepare_hub_peer, remove_hub_peer,
};
use crate::local::share_uri::{HubShareProfile, MAX_SHARE_URI_BYTES};
use crate::local::validate_profile_name;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// Value options and flags accepted by `hub` subcommands.
pub(super) fn accepted(verb: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match verb {
        "init" => (
            &[
                "--mode",
                "--output",
                "--udp-bind",
                "--udp-obfs-bind",
                "--tcp-bind",
                "--bundle-lanes",
                "--https-bind",
                "--quic-bind",
                "--raw-bind",
                "--vxlan-bind",
                "--client-to-client",
                "--noise",
                "--domain",
                "--ext-vtep",
                "--host-tun",
            ],
            &["--igmp-snooping"],
        ),
        "add-peer" => (
            &[
                "--hub-dir",
                "--name",
                "--carrier",
                "--remote",
                "--device",
                "--domain-id",
                "--forced-vni",
                "--vlan-trunk",
                "--allowed-macs",
                "--max-macs",
                "--allowed-ips",
                "--assigned-ipv4",
                "--assigned-ipv6",
                "--vrf-id",
                "--sni",
                "--per-peer-device",
            ],
            &[
                "--client-isolation",
                "--routing-link-local",
                "--share-uri",
                "--include-secrets",
            ],
        ),
        "remove-peer" => (&["--hub-dir", "--name"], &[]),
        "share" => (
            &[
                "--config", "--name", "--tun", "--routes", "--dns", "--remote",
            ],
            &["--include-secrets"],
        ),
        "import" => (
            &["--uri", "--output", "--name", "--device"],
            &["--check-only"],
        ),
        "validate" => (&["--config"], &[]),
        "status" | "peers" | "fdb" => (&[], &[]),
        "kick" | "revoke-peer" => (&["--peer-id"], &[]),
        "unquarantine" => (&["--domain-id", "--peer-id"], &[]),
        _ => return None,
    })
}

/// Parsed `hub` subcommand (runs locally or queries a running `hub-serve --control-socket`).
#[derive(Debug, Eq, PartialEq)]
pub(super) enum HubCommand {
    Init(Box<HubInitRequest>, Option<l2tunnel_runtime::bundle::Width>),
    AddPeer {
        req: Box<HubAddPeerRequest>,
        share_uri: bool,
        include_secrets: bool,
    },
    RemovePeer {
        hub_dir: PathBuf,
        name: String,
    },
    Share {
        config: PathBuf,
        remote: Option<String>,
        name: Option<String>,
        tun: Option<String>,
        routes: Vec<String>,
        dns: Vec<String>,
        include_secrets: bool,
    },
    Import {
        uri: String,
        output: Option<PathBuf>,
        name: Option<String>,
        device: Option<String>,
    },
    Validate {
        config: PathBuf,
    },
    Control {
        socket: PathBuf,
        cmd: &'static str,
        domain_id: Option<u32>,
        peer_id: Option<u32>,
    },
}

fn parse_addr_opt(
    options: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<SocketAddr>, Usage> {
    options
        .get(key)
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .map_err(|_| usage(format!("invalid {key} (expected IP:PORT)")))
        })
        .transpose()
}

fn parse_domains(raw: Option<&String>) -> Result<Vec<HubDomainConfig>, Usage> {
    let Some(list) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in list.split(',').filter(|s| !s.trim().is_empty()) {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() > 3 {
            return Err(usage(format!(
                "invalid --domain '{entry}' (expected ID[:VNI[:TAP]])"
            )));
        }
        let domain_id: u32 = parts[0]
            .parse()
            .map_err(|_| usage(format!("invalid domain_id in '{entry}'")))?;
        let vni: Option<u32> = if parts.len() >= 2 && !parts[1].is_empty() {
            Some(
                parts[1]
                    .parse()
                    .map_err(|_| usage(format!("invalid VNI in '{entry}'")))?,
            )
        } else {
            None
        };
        let host_tap = if parts.len() >= 3 && !parts[2].is_empty() {
            Some(parts[2].to_owned())
        } else {
            None
        };
        out.push(HubDomainConfig {
            domain_id,
            vni,
            stp: "bpdu-guard".to_owned(),
            reject_recursive_vxlan: true,
            igmp_mld_snooping: false,
            max_frame_bytes: 1518,
            host_tap,
            external_vteps: Vec::new(),
        });
    }
    Ok(out)
}

fn parse_host_tuns(raw: Option<&String>) -> Result<Vec<HubHostTunConfig>, Usage> {
    let Some(list) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in list.split(',').filter(|s| !s.trim().is_empty()) {
        let (vrf_str, dev) = entry
            .split_once(':')
            .ok_or_else(|| usage(format!("invalid --host-tun '{entry}' (expected VRF:DEV)")))?;
        let vrf_id: u32 = vrf_str
            .parse()
            .map_err(|_| usage(format!("invalid VRF ID in '{entry}'")))?;
        out.push(HubHostTunConfig {
            vrf_id,
            device: dev.to_owned(),
        });
    }
    Ok(out)
}

/// Parse `l2tunnelctl hub ...`.
pub(super) fn parse(
    verb: &str,
    positional: &[String],
    options: &BTreeMap<String, String>,
    flag: impl Fn(&str) -> bool,
) -> Result<HubCommand, Usage> {
    if !positional.is_empty() {
        return Err(usage(format!(
            "unexpected positional argument {}",
            positional[0]
        )));
    }
    match verb {
        "init" => {
            let mode = options
                .get("--mode")
                .ok_or_else(|| usage("hub init requires --mode"))?
                .clone();
            let output_dir = PathBuf::from(
                options
                    .get("--output")
                    .ok_or_else(|| usage("hub init requires --output DIR"))?,
            );
            let client_to_client = options
                .get("--client-to-client")
                .cloned()
                .unwrap_or_else(|| "disabled".to_owned());
            let noise_profile = options
                .get("--noise")
                .cloned()
                .unwrap_or_else(|| "ik".to_owned());
            let udp_bind = parse_addr_opt(options, "--udp-bind")?;
            let udp_obfs_bind = parse_addr_opt(options, "--udp-obfs-bind")?;
            let tcp_bind = parse_addr_opt(options, "--tcp-bind")?;
            let width = super::parse_bundle_width(options.get("--bundle-lanes"))?;
            if width.is_some() && tcp_bind.is_none() {
                return Err(usage("--bundle-lanes requires --tcp-bind"));
            }
            let https_bind = parse_addr_opt(options, "--https-bind")?;
            let quic_bind = parse_addr_opt(options, "--quic-bind")?;
            let raw_bind = parse_addr_opt(options, "--raw-bind")?;
            let vxlan_bind = parse_addr_opt(options, "--vxlan-bind")?;
            let mut domains = parse_domains(options.get("--domain"))?;
            let igmp_snooping = flag("--igmp-snooping");
            if igmp_snooping && domains.is_empty() {
                return Err(usage("--igmp-snooping requires --domain"));
            }
            for d in &mut domains {
                d.igmp_mld_snooping = igmp_snooping;
            }
            if let Some(ext_raw) = options.get("--ext-vtep") {
                for entry in ext_raw.split(',').filter(|s| !s.trim().is_empty()) {
                    // Format: DOMAIN_ID:PEER_ID:IP:PORT
                    let mut parts = entry.splitn(3, ':');
                    let dom_id: u32 = parts
                        .next()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| usage(format!("invalid --ext-vtep '{entry}'")))?;
                    let peer_id: u32 = parts
                        .next()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| usage(format!("invalid --ext-vtep '{entry}'")))?;
                    let addr: SocketAddr = parts
                        .next()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| usage(format!("invalid --ext-vtep '{entry}'")))?;
                    let dom = domains
                        .iter_mut()
                        .find(|d| d.domain_id == dom_id)
                        .ok_or_else(|| {
                            usage(format!("--ext-vtep references unknown domain_id {dom_id}"))
                        })?;
                    dom.external_vteps
                        .push(HubExternalVtepConfig { peer_id, addr });
                }
            }
            let host_tuns = parse_host_tuns(options.get("--host-tun"))?;
            Ok(HubCommand::Init(
                Box::new(HubInitRequest {
                    output_dir,
                    mode,
                    client_to_client,
                    noise_profile,
                    udp_bind,
                    tcp_bind,
                    quic_bind,
                    raw_bind,
                    udp_obfs_bind,
                    https_bind,
                    vxlan_bind,
                    domains,
                    host_tuns,
                }),
                width,
            ))
        }
        "add-peer" => {
            let hub_dir = PathBuf::from(
                options
                    .get("--hub-dir")
                    .ok_or_else(|| usage("hub add-peer requires --hub-dir DIR"))?,
            );
            let name = options
                .get("--name")
                .ok_or_else(|| usage("hub add-peer requires --name NAME"))?
                .clone();
            let carrier = options
                .get("--carrier")
                .cloned()
                .unwrap_or_else(|| "quic-like".to_owned());
            let remote = parse_addr_opt(options, "--remote")?
                .ok_or_else(|| usage("hub add-peer requires --remote IP:PORT"))?;
            let device = options.get("--device").cloned();
            let sni = options.get("--sni").cloned();
            let per_peer_device = options.get("--per-peer-device").cloned();

            let domain_id: Option<u32> = options
                .get("--domain-id")
                .map(|v| v.parse().map_err(|_| usage("invalid --domain-id")))
                .transpose()?;
            let forced_vni: Option<u32> = options
                .get("--forced-vni")
                .map(|v| v.parse().map_err(|_| usage("invalid --forced-vni")))
                .transpose()?;
            let max_macs: usize = options
                .get("--max-macs")
                .map(|v| v.parse().map_err(|_| usage("invalid --max-macs")))
                .transpose()?
                .unwrap_or(64);
            let allowed_macs: Vec<String> = options
                .get("--allowed-macs")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let vlan_trunk = options
                .get("--vlan-trunk")
                .map(|raw| -> Result<BTreeMap<u16, (u32, u32)>, Usage> {
                    let mut map = BTreeMap::new();
                    for entry in raw.split(',').filter(|s| !s.trim().is_empty()) {
                        let parts: Vec<&str> = entry.split(':').collect();
                        if parts.len() != 3 {
                            return Err(usage(format!(
                                "invalid --vlan-trunk '{entry}' (expected VID:DOMAIN_ID:VNI)"
                            )));
                        }
                        let vid: u16 = parts[0]
                            .parse()
                            .map_err(|_| usage(format!("invalid VLAN ID in '{entry}'")))?;
                        let did: u32 = parts[1]
                            .parse()
                            .map_err(|_| usage(format!("invalid domain ID in '{entry}'")))?;
                        let vni: u32 = parts[2]
                            .parse()
                            .map_err(|_| usage(format!("invalid VNI in '{entry}'")))?;
                        map.insert(vid, (did, vni));
                    }
                    Ok(map)
                })
                .transpose()?;
            let l2 = if let Some(vlan_map) = vlan_trunk {
                if domain_id.is_some() || forced_vni.is_some() {
                    return Err(usage(
                        "--vlan-trunk cannot be combined with --domain-id or --forced-vni",
                    ));
                }
                Some(HubPeerL2Config {
                    placement: HubPeerPlacementConfig::VlanTrunkToVni {
                        vlan_map,
                        strip_outer_vlan: true,
                    },
                    client_isolation: flag("--client-isolation"),
                    max_macs,
                    allowed_macs,
                })
            } else {
                match (domain_id, forced_vni) {
                    (Some(did), Some(vni)) => Some(HubPeerL2Config {
                        placement: HubPeerPlacementConfig::ForcedVni {
                            domain_id: did,
                            vni,
                        },
                        client_isolation: flag("--client-isolation"),
                        max_macs,
                        allowed_macs,
                    }),
                    (Some(did), None) => Some(HubPeerL2Config {
                        placement: HubPeerPlacementConfig::BridgeDomain { domain_id: did },
                        client_isolation: flag("--client-isolation"),
                        max_macs,
                        allowed_macs,
                    }),
                    (None, Some(_)) => {
                        return Err(usage("--forced-vni also requires --domain-id"));
                    }
                    (None, None) => None,
                }
            };

            let allowed_ips: Vec<String> = options
                .get("--allowed-ips")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let assigned_ipv4: Option<Ipv4Addr> = options
                .get("--assigned-ipv4")
                .map(|v| v.parse().map_err(|_| usage("invalid --assigned-ipv4")))
                .transpose()?;
            let assigned_ipv6: Option<Ipv6Addr> = options
                .get("--assigned-ipv6")
                .map(|v| v.parse().map_err(|_| usage("invalid --assigned-ipv6")))
                .transpose()?;
            let vrf_id: u32 = options
                .get("--vrf-id")
                .map(|v| v.parse().map_err(|_| usage("invalid --vrf-id")))
                .transpose()?
                .unwrap_or(0);
            let routing_link_local_allow = flag("--routing-link-local");
            let l3 = if !allowed_ips.is_empty()
                || assigned_ipv4.is_some()
                || assigned_ipv6.is_some()
                || routing_link_local_allow
            {
                Some(HubPeerL3Config {
                    allowed_ips,
                    assigned_ipv4,
                    assigned_ipv6,
                    vrf_id,
                    routing_link_local_allow,
                })
            } else {
                None
            };

            Ok(HubCommand::AddPeer {
                req: Box::new(HubAddPeerRequest {
                    hub_dir,
                    name,
                    carrier,
                    remote,
                    device,
                    l2,
                    l3,
                    per_peer_device,
                    sni,
                }),
                share_uri: flag("--share-uri") || flag("--include-secrets"),
                include_secrets: flag("--include-secrets"),
            })
        }
        "remove-peer" => {
            let hub_dir = PathBuf::from(
                options
                    .get("--hub-dir")
                    .ok_or_else(|| usage("hub remove-peer requires --hub-dir DIR"))?,
            );
            let name = options
                .get("--name")
                .ok_or_else(|| usage("hub remove-peer requires --name NAME"))?
                .clone();
            Ok(HubCommand::RemovePeer { hub_dir, name })
        }
        "share" => {
            let config = PathBuf::from(
                options
                    .get("--config")
                    .ok_or_else(|| usage("hub share requires --config PATH"))?,
            );
            let name = options.get("--name").cloned();
            let tun = options.get("--tun").cloned();
            let routes = options
                .get("--routes")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let dns = options
                .get("--dns")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Ok(HubCommand::Share {
                config,
                remote: options.get("--remote").cloned(),
                name,
                tun,
                routes,
                dns,
                include_secrets: flag("--include-secrets"),
            })
        }
        "import" => {
            let uri = options
                .get("--uri")
                .ok_or_else(|| usage("hub import requires --uri URI (or --uri - for stdin)"))?
                .clone();
            let output = if flag("--check-only") {
                if ["--output", "--name", "--device"]
                    .iter()
                    .any(|k| options.contains_key(*k))
                {
                    return Err(usage(
                        "hub import --check-only does not write or override profiles",
                    ));
                }
                None
            } else {
                Some(PathBuf::from(options.get("--output").ok_or_else(|| {
                    usage("hub import requires --output DIR or --check-only")
                })?))
            };
            let name = options.get("--name").cloned();
            let device = options.get("--device").cloned();
            Ok(HubCommand::Import {
                uri,
                output,
                name,
                device,
            })
        }
        "validate" => {
            let config = PathBuf::from(
                options
                    .get("--config")
                    .ok_or_else(|| usage("hub validate requires --config PATH"))?,
            );
            Ok(HubCommand::Validate { config })
        }
        "status" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage("hub status requires --control-socket PATH"))?,
            );
            Ok(HubCommand::Control {
                socket,
                cmd: "status",
                domain_id: None,
                peer_id: None,
            })
        }
        "peers" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage("hub peers requires --control-socket PATH"))?,
            );
            Ok(HubCommand::Control {
                socket,
                cmd: "peers",
                domain_id: None,
                peer_id: None,
            })
        }
        "fdb" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage("hub fdb requires --control-socket PATH"))?,
            );
            Ok(HubCommand::Control {
                socket,
                cmd: "fdb",
                domain_id: None,
                peer_id: None,
            })
        }
        "kick" | "revoke-peer" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage(format!("hub {verb} requires --control-socket PATH")))?,
            );
            let peer_id: u32 = options
                .get("--peer-id")
                .ok_or_else(|| usage(format!("hub {verb} requires --peer-id ID")))?
                .parse()
                .map_err(|_| usage("invalid --peer-id"))?;
            Ok(HubCommand::Control {
                socket,
                cmd: if verb == "revoke-peer" {
                    "revoke_peer"
                } else {
                    "kick"
                },
                domain_id: None,
                peer_id: Some(peer_id),
            })
        }
        "unquarantine" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage("hub unquarantine requires --control-socket PATH"))?,
            );
            let domain_id: u32 = options
                .get("--domain-id")
                .ok_or_else(|| usage("hub unquarantine requires --domain-id ID"))?
                .parse()
                .map_err(|_| usage("invalid --domain-id"))?;
            let peer_id: u32 = options
                .get("--peer-id")
                .ok_or_else(|| usage("hub unquarantine requires --peer-id ID"))?
                .parse()
                .map_err(|_| usage("invalid --peer-id"))?;
            Ok(HubCommand::Control {
                socket,
                cmd: "unquarantine",
                domain_id: Some(domain_id),
                peer_id: Some(peer_id),
            })
        }
        _ => Err(usage(format!("unknown hub command {verb}"))),
    }
}

/// Execute a parsed `hub` command.
pub(super) fn run(cmd: HubCommand, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> Exit {
    match cmd {
        HubCommand::Init(req, width) => match init_hub_with_tcp_bundle(&req, width) {
            Ok(res) => {
                let write_res = if json {
                    serde_json::to_writer_pretty(&mut *out, &res)
                        .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                        .map_err(std::io::Error::other)
                } else {
                    writeln!(
                        out,
                        "Initialized {} hub at {} (client_to_client={})\n  server_noise_public: {}",
                        res.mode,
                        res.server_config.display(),
                        res.client_to_client,
                        res.server_noise_public_hex
                    )
                };
                if write_res.is_ok() {
                    Exit::Completed
                } else {
                    Exit::Failed
                }
            }
            Err(e) => {
                let _ = writeln!(err, "hub init failed: {e}");
                Exit::Failed
            }
        },
        HubCommand::AddPeer {
            req,
            share_uri,
            include_secrets,
        } => match prepare_hub_peer(&req, |cfg| {
            if !share_uri {
                return Ok(None);
            }
            HubShareProfile::from_hub_client_config(
                Some(&req.name),
                cfg,
                &req.hub_dir,
                include_secrets,
            )
            .and_then(|p| p.encode())
            .map(Some)
            .map_err(std::io::Error::other)
        }) {
            Ok((res, encoded_uri)) => {
                let write_res = if json {
                    let payload = if let Some(uri) = &encoded_uri {
                        serde_json::json!({
                            "peer_id": res.peer_id,
                            "name": res.name,
                            "client_config": res.client_config,
                            "server_config": res.server_config,
                            "share_uri": uri,
                            "includes_secrets": include_secrets,
                        })
                    } else {
                        serde_json::json!(res)
                    };
                    serde_json::to_writer_pretty(&mut *out, &payload)
                        .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                        .map_err(std::io::Error::other)
                } else {
                    let first = writeln!(
                        out,
                        "Added peer '{}' (id={}) -> {}",
                        res.name,
                        res.peer_id,
                        res.client_config.display()
                    );
                    if let (Ok(()), Some(uri)) = (&first, &encoded_uri) {
                        let kind = if include_secrets {
                            "provisioning (CONTAINS SECRETS)"
                        } else {
                            "public"
                        };
                        writeln!(out, "  share_uri ({kind}): {uri}")
                    } else {
                        first
                    }
                };
                if write_res.is_ok() {
                    Exit::Completed
                } else {
                    Exit::Failed
                }
            }
            Err(e) => {
                let _ = writeln!(err, "hub add-peer failed: {e}");
                Exit::Failed
            }
        },
        HubCommand::RemovePeer { hub_dir, name } => match remove_hub_peer(&hub_dir, &name) {
            Ok(res) => {
                let write_res = if json {
                    serde_json::to_writer_pretty(&mut *out, &res)
                        .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                        .map_err(std::io::Error::other)
                } else {
                    writeln!(
                        out,
                        "Removed peer '{}' (id={}) from {}",
                        res.name,
                        res.peer_id,
                        res.server_config.display()
                    )
                };
                if write_res.is_ok() {
                    Exit::Completed
                } else {
                    Exit::Failed
                }
            }
            Err(e) => {
                let _ = writeln!(err, "hub remove-peer failed: {e}");
                Exit::Failed
            }
        },
        HubCommand::Share {
            config,
            remote,
            name,
            tun,
            routes,
            dns,
            include_secrets,
        } => {
            let cli_cfg = match HubClientFileConfig::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    let _ = writeln!(err, "hub share failed: {e}");
                    return Exit::Failed;
                }
            };
            let base_dir = config.parent().unwrap_or_else(|| Path::new("."));
            let inferred_name = name.or_else(|| {
                config
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.strip_prefix("client-").unwrap_or(s))
                    .filter(|s| validate_profile_name(s).is_ok())
                    .map(str::to_owned)
            });
            let mut share = match HubShareProfile::from_hub_client_config(
                inferred_name.as_deref(),
                &cli_cfg,
                base_dir,
                include_secrets,
            ) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "hub share failed: {e}");
                    return Exit::Failed;
                }
            };
            if let Some(remote) = remote {
                if share.layer != "tun"
                    || share.carrier != "quic"
                    || crate::local::share_uri::hub_dns_endpoint(&remote).is_none()
                {
                    let _ = writeln!(
                        err,
                        "hub share --remote requires a QUIC TUN profile and a DNS hostname:port for Android"
                    );
                    return Exit::Failed;
                }
                share.remote = remote;
            }
            share.tun = tun;
            share.routes = routes;
            share.dns = dns;
            let encoded = match share.encode() {
                Ok(u) => u,
                Err(e) => {
                    let _ = writeln!(err, "hub share failed: {e}");
                    return Exit::Failed;
                }
            };
            let write_res = if json {
                let payload = serde_json::json!({
                    "uri": encoded,
                    "name": share.name,
                    "layer": share.layer,
                    "carrier": share.carrier,
                    "remote": share.remote,
                    "noise": share.noise,
                    "includes_secrets": include_secrets,
                });
                serde_json::to_writer_pretty(&mut *out, &payload)
                    .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                    .map_err(std::io::Error::other)
            } else {
                writeln!(out, "{encoded}")
            };
            if write_res.is_ok() {
                Exit::Completed
            } else {
                Exit::Failed
            }
        }
        HubCommand::Import {
            uri,
            output,
            name,
            device,
        } => {
            let raw_uri = if uri == "-" {
                let mut buf = String::new();
                let mut limited = std::io::stdin()
                    .lock()
                    .take(u64::try_from(MAX_SHARE_URI_BYTES + 64).unwrap_or(16_448));
                if let Err(e) = limited.read_to_string(&mut buf) {
                    let _ = writeln!(err, "hub import failed reading stdin: {e}");
                    return Exit::Failed;
                }
                buf
            } else {
                uri
            };
            let Some(output) = output else {
                let valid = HubShareProfile::decode(&raw_uri).is_ok_and(|p| {
                    let numeric = p
                        .remote
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|a| a.port() != 0);
                    let dns = p.carrier == "quic"
                        && p.layer == "tun"
                        && crate::local::share_uri::hub_dns_endpoint(&p.remote).is_some();
                    (numeric || dns) && (p.carrier != "quic" || p.ca_der.is_some())
                });
                if !valid {
                    let _ = writeln!(
                        err,
                        "Invalid Hub link, unsupported endpoint or missing QUIC trust root"
                    );
                    return Exit::Failed;
                }
                return if writeln!(
                    out,
                    "{}",
                    if json {
                        r#"{"valid":true}"#
                    } else {
                        "Valid Hub link syntax"
                    }
                )
                .is_ok()
                {
                    Exit::Completed
                } else {
                    Exit::Failed
                };
            };
            let parsed = match HubShareProfile::decode(&raw_uri) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "hub import failed: {e}");
                    return Exit::Failed;
                }
            };
            let res =
                match parsed.materialize_client_config(&output, name.as_deref(), device.as_deref())
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(err, "hub import failed: {e}");
                        return Exit::Failed;
                    }
                };
            let write_res = if json {
                serde_json::to_writer_pretty(&mut *out, &res)
                    .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                    .map_err(std::io::Error::other)
            } else {
                let mut r = writeln!(
                    out,
                    "Imported hub client '{}' (layer={}, carrier={}, remote={}) -> {}",
                    res.name,
                    res.layer,
                    res.carrier,
                    res.remote,
                    res.client_config.display()
                );
                if r.is_ok() {
                    r = writeln!(
                        out,
                        "  connect: l2tunneld hub-connect --config {}",
                        res.client_config.display()
                    );
                }
                if r.is_ok() && res.generated_keys {
                    r = writeln!(
                        out,
                        "  note: public URI imported; fresh local client keys generated. Register on hub-server.json:\n    noise_public_hex:  {}\n    member_public_hex: {}",
                        res.client_noise_public_hex, res.member_public_hex
                    );
                }
                r
            };
            if write_res.is_ok() {
                Exit::Completed
            } else {
                Exit::Failed
            }
        }
        HubCommand::Validate { config } => {
            if let Ok(srv) = HubServerFileConfig::load(&config) {
                let summary = serde_json::json!({
                    "valid": true,
                    "role": "server",
                    "mode": srv.mode,
                    "client_to_client": srv.client_to_client,
                    "domains": srv.domains.len(),
                    "peers": srv.peers.len(),
                });
                let write_res = if json {
                    writeln!(out, "{summary}")
                } else {
                    writeln!(
                        out,
                        "Valid hub server config (mode={}, domains={}, peers={}, client_to_client={})",
                        srv.mode,
                        srv.domains.len(),
                        srv.peers.len(),
                        srv.client_to_client
                    )
                };
                return if write_res.is_ok() {
                    Exit::Completed
                } else {
                    Exit::Failed
                };
            }
            match HubClientFileConfig::load(&config) {
                Ok(cli) => {
                    let summary = serde_json::json!({
                        "valid": true,
                        "role": "client",
                        "layer": cli.layer,
                        "carrier": cli.carrier,
                        "remote": cli.remote.to_string(),
                    });
                    let write_res = if json {
                        writeln!(out, "{summary}")
                    } else {
                        writeln!(
                            out,
                            "Valid hub client config (layer={}, carrier={}, remote={})",
                            cli.layer, cli.carrier, cli.remote
                        )
                    };
                    if write_res.is_ok() {
                        Exit::Completed
                    } else {
                        Exit::Failed
                    }
                }
                Err(e) => {
                    let _ = writeln!(err, "hub validate failed: {e}");
                    Exit::Failed
                }
            }
        }
        HubCommand::Control {
            socket,
            cmd,
            domain_id,
            peer_id,
        } => {
            #[cfg(unix)]
            {
                let mut map = serde_json::Map::new();
                map.insert("cmd".to_owned(), serde_json::json!(cmd));
                if let Some(did) = domain_id {
                    map.insert("domain_id".to_owned(), serde_json::json!(did));
                }
                if let Some(pid) = peer_id {
                    map.insert("peer_id".to_owned(), serde_json::json!(pid));
                }
                let req = serde_json::Value::Object(map);
                match hub_control_request(&socket, &req) {
                    Ok(reply) => {
                        let write_res = if json {
                            writeln!(out, "{reply}")
                        } else {
                            serde_json::to_writer_pretty(&mut *out, &reply)
                                .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                                .map_err(std::io::Error::other)
                        };
                        if write_res.is_ok()
                            && reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
                        {
                            Exit::Completed
                        } else {
                            Exit::Failed
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(err, "hub {cmd} failed: {e}");
                        Exit::Failed
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (socket, cmd, domain_id, peer_id, json, out);
                let _ = writeln!(err, "hub control socket is only supported on Unix");
                Exit::Failed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("l2t-hub-cli-{tag}-{nanos}"))
    }

    #[test]
    fn cli_hub_invalid_attachment_preserves_existing_bundle()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_dir("attachment");
        let options = BTreeMap::from([
            ("--mode".into(), "l2-switch".into()),
            ("--output".into(), dir.display().to_string()),
            ("--tcp-bind".into(), "127.0.0.1:4433".into()),
        ]);
        assert!(parse("init", &[], &options, |flag| flag == "--igmp-snooping").is_err());
        assert!(parse_domains(Some(&"1:23:tap0:extra".to_string())).is_err());
        use crate::hub_config::init_hub_bundle;
        let HubCommand::Init(mut req, None) =
            parse("init", &[], &options, |_| false).map_err(|u| u.0)?
        else {
            return Err("expected init".into());
        };
        init_hub_bundle(&req)?;
        let files = ["hub-server.json", "server.cert.der", "server.key.der"];
        let read = || {
            files
                .iter()
                .map(|name| std::fs::read(dir.join(name)))
                .collect::<std::io::Result<Vec<_>>>()
        };
        let before = read()?;
        req.host_tuns.push(HubHostTunConfig {
            vrf_id: 0,
            device: "tun0".into(),
        });
        assert!(init_hub_bundle(&req).is_err());
        assert!(read()? == before);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn cli_hub_add_peer_share_and_import_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_dir("share-import");
        let srv_dir = base.join("srv");
        let imp_dir = base.join("imp");

        // 1. hub init
        let mut init_opts = BTreeMap::new();
        init_opts.insert("--mode".into(), "l3-shared-tun".into());
        init_opts.insert("--output".into(), srv_dir.display().to_string());
        init_opts.insert("--udp-bind".into(), "127.0.0.1:4433".into());
        init_opts.insert("--quic-bind".into(), "127.0.0.1:1195".into());
        init_opts.insert("--noise".into(), "ikpsk2".into());
        init_opts.insert("--udp-obfs-bind".into(), "127.0.0.1:4434".into());
        let init_cmd = parse("init", &[], &init_opts, |_| false).map_err(|u| u.0)?;
        let (mut out, mut err_buf) = (Vec::new(), Vec::new());
        assert_eq!(run(init_cmd, true, &mut out, &mut err_buf), Exit::Completed);

        // 2. hub add-peer --share-uri --include-secrets --json
        let mut add_opts = BTreeMap::new();
        add_opts.insert("--hub-dir".into(), srv_dir.display().to_string());
        add_opts.insert("--name".into(), "alice".into());
        add_opts.insert("--carrier".into(), "quic-like".into());
        add_opts.insert("--remote".into(), "127.0.0.1:4433".into());
        add_opts.insert("--allowed-ips".into(), "10.231.0.10/32".into());
        let before = std::fs::read(srv_dir.join("hub-server.json"))?;
        let mut keyed = add_opts.clone();
        keyed.insert("--carrier".into(), "udp-obfs".into());
        let refused = parse("add-peer", &[], &keyed, |f| f == "--share-uri").map_err(|u| u.0)?;
        out.clear();
        assert_eq!(run(refused, true, &mut out, &mut err_buf), Exit::Failed);
        assert!(out.is_empty());
        assert!(std::str::from_utf8(&err_buf)?.contains("required obfuscation key"));
        assert!(before == std::fs::read(srv_dir.join("hub-server.json"))?);
        assert!(!srv_dir.join("client-alice.json").exists());

        let add_cmd = parse("add-peer", &[], &add_opts, |f| {
            matches!(f, "--share-uri" | "--include-secrets")
        })
        .map_err(|u| u.0)?;
        out.clear();
        err_buf.clear();
        assert_eq!(run(add_cmd, true, &mut out, &mut err_buf), Exit::Completed);
        let add_json: serde_json::Value = serde_json::from_slice(&out)?;
        let add_uri = add_json["share_uri"]
            .as_str()
            .ok_or("missing share_uri in add-peer JSON")?
            .to_owned();
        assert!(add_uri.starts_with("l2tunnel://v1/hub-connect?"));
        assert_eq!(add_json["includes_secrets"], serde_json::json!(true));

        let mut quic = add_opts.clone();
        quic.insert("--name".into(), "mobile".into());
        quic.insert("--carrier".into(), "quic".into());
        quic.insert("--allowed-ips".into(), "10.231.0.11/32".into());
        let cmd = parse("add-peer", &[], &quic, |_| false).map_err(|u| u.0)?;
        assert_eq!(run(cmd, true, &mut out, &mut err_buf), Exit::Completed);
        let profile = srv_dir.join("client-mobile.json");
        let original = std::fs::read(&profile)?;
        let mut opts = BTreeMap::from([
            ("--config".to_owned(), profile.display().to_string()),
            ("--remote".into(), "home.example.test:1195".into()),
        ]);
        let cmd = parse("share", &[], &opts, |_| false).map_err(|u| u.0)?;
        out.clear();
        assert_eq!(run(cmd, false, &mut out, &mut err_buf), Exit::Completed);
        let link = String::from_utf8(out.clone())?;
        assert!(link.contains("remote=home.example.test%3A1195"));
        let check = BTreeMap::from([("--uri".to_owned(), link)]);
        let cmd = parse("import", &[], &check, |k| k == "--check-only").map_err(|u| u.0)?;
        out.clear();
        assert_eq!(run(cmd, false, &mut out, &mut err_buf), Exit::Completed);
        assert_eq!(out, b"Valid Hub link syntax\n");
        for invalid in [
            "a..b:1195",
            "-bad.test:1195",
            "bad@test:1195",
            "host:65536",
            "127.0.0.1:0",
        ] {
            opts.insert("--remote".into(), invalid.to_owned());
            let cmd = parse("share", &[], &opts, |_| false).map_err(|u| u.0)?;
            assert_eq!(run(cmd, false, &mut out, &mut err_buf), Exit::Failed);
        }
        assert_eq!(std::fs::read(&profile)?, original);
        // 3. hub share (public by default -> omits secrets)
        let mut share_opts = BTreeMap::new();
        share_opts.insert(
            "--config".into(),
            srv_dir.join("client-alice.json").display().to_string(),
        );
        share_opts.insert("--tun".into(), "10.231.0.10/24".into());
        let share_cmd = parse("share", &[], &share_opts, |_| false).map_err(|u| u.0)?;
        out.clear();
        err_buf.clear();
        assert_eq!(
            run(share_cmd, false, &mut out, &mut err_buf),
            Exit::Completed
        );
        let pub_uri = String::from_utf8(out.clone())?.trim().to_owned();
        assert!(pub_uri.starts_with("l2tunnel://v1/hub-connect?name=alice&layer=tun"));
        assert!(pub_uri.contains("&tun=10.231.0.10%2F24"));
        assert!(!pub_uri.contains("&key="));
        assert!(!pub_uri.contains("&member="));
        assert!(!pub_uri.contains("&psk="));

        // 4. hub import (full provisioning URI -> matches original client-alice.json)
        let mut imp_opts = BTreeMap::new();
        imp_opts.insert("--uri".into(), add_uri);
        imp_opts.insert("--output".into(), imp_dir.display().to_string());
        let imp_cmd = parse("import", &[], &imp_opts, |_| false).map_err(|u| u.0)?;
        out.clear();
        err_buf.clear();
        assert_eq!(run(imp_cmd, true, &mut out, &mut err_buf), Exit::Completed);
        let imp_json: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(imp_json["generated_keys"], serde_json::json!(false));
        let orig = HubClientFileConfig::load(&srv_dir.join("client-alice.json"))?;
        let imported = HubClientFileConfig::load(&imp_dir.join("client-alice.json"))?;
        assert_eq!(orig, imported);

        std::fs::remove_dir_all(&base)?;
        Ok(())
    }
}
