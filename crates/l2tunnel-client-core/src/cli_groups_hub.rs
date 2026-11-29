//! `hub` local CLI command group:
//! - `l2tunnelctl hub init --mode l2-switch|l2-vxlan|l2-per-peer-tap|l3-shared-tun|l3-per-peer-tun
//!       --output DIR [--udp-bind IP:PORT] [--tcp-bind IP:PORT] [--vxlan-bind IP:PORT]
//!       [--client-to-client disabled|kernel|hairpin] [--noise ik|ikpsk2]
//!       [--domain ID[:VNI[:TAP]]] [--host-tun VRF:DEV] [--json]`
//! - `l2tunnelctl hub add-peer --hub-dir DIR --name NAME --carrier quic-like|media-like|tls-like|tcp
//!       --remote IP:PORT [--device DEV] [--domain-id ID] [--forced-vni VNI] [--client-isolation]
//!       [--allowed-ips CIDR,...] [--assigned-ipv4 IP] [--vrf-id N] [--routing-link-local]
//!       [--sni HOST] [--per-peer-device DEV] [--json]`
//! - `l2tunnelctl hub validate --config PATH [--json]`

use super::{Exit, Usage, usage};
#[cfg(unix)]
use crate::hub_config::hub_control_request;
use crate::hub_config::{
    HubAddPeerRequest, HubClientFileConfig, HubDomainConfig, HubExternalVtepConfig,
    HubHostTunConfig, HubInitRequest, HubPeerL2Config, HubPeerL3Config, HubPeerPlacementConfig,
    HubServerFileConfig, add_hub_peer, init_hub_bundle, remove_hub_peer,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

/// Value options and flags accepted by `hub` subcommands.
pub(super) fn accepted(verb: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match verb {
        "init" => (
            &[
                "--mode",
                "--output",
                "--udp-bind",
                "--tcp-bind",
                "--quic-bind",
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
            &["--client-isolation", "--routing-link-local"],
        ),
        "remove-peer" => (&["--hub-dir", "--name"], &[]),
        "validate" => (&["--config"], &[]),
        "status" | "peers" | "fdb" => (&[], &[]),
        "kick" => (&["--peer-id"], &[]),
        "unquarantine" => (&["--domain-id", "--peer-id"], &[]),
        _ => return None,
    })
}

/// Parsed `hub` subcommand (runs locally or queries a running `hub-serve --control-socket`).
#[derive(Debug, Eq, PartialEq)]
pub(super) enum HubCommand {
    Init(Box<HubInitRequest>),
    AddPeer(Box<HubAddPeerRequest>),
    RemovePeer {
        hub_dir: PathBuf,
        name: String,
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
            let tcp_bind = parse_addr_opt(options, "--tcp-bind")?;
            let quic_bind = parse_addr_opt(options, "--quic-bind")?;
            let vxlan_bind = parse_addr_opt(options, "--vxlan-bind")?;
            let mut domains = parse_domains(options.get("--domain"))?;
            let igmp_snooping = flag("--igmp-snooping");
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
            Ok(HubCommand::Init(Box::new(HubInitRequest {
                output_dir,
                mode,
                client_to_client,
                noise_profile,
                udp_bind,
                tcp_bind,
                quic_bind,
                vxlan_bind,
                domains,
                host_tuns,
            })))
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

            Ok(HubCommand::AddPeer(Box::new(HubAddPeerRequest {
                hub_dir,
                name,
                carrier,
                remote,
                device,
                l2,
                l3,
                per_peer_device,
                sni,
            })))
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
        "kick" => {
            let socket = PathBuf::from(
                options
                    .get("--control-socket")
                    .ok_or_else(|| usage("hub kick requires --control-socket PATH"))?,
            );
            let peer_id: u32 = options
                .get("--peer-id")
                .ok_or_else(|| usage("hub kick requires --peer-id ID"))?
                .parse()
                .map_err(|_| usage("invalid --peer-id"))?;
            Ok(HubCommand::Control {
                socket,
                cmd: "kick",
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
        HubCommand::Init(req) => match init_hub_bundle(&req) {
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
        HubCommand::AddPeer(req) => match add_hub_peer(&req) {
            Ok(res) => {
                let write_res = if json {
                    serde_json::to_writer_pretty(&mut *out, &res)
                        .and_then(|()| writeln!(out).map_err(serde_json::Error::io))
                        .map_err(std::io::Error::other)
                } else {
                    writeln!(
                        out,
                        "Added peer '{}' (id={}) -> {}",
                        res.name,
                        res.peer_id,
                        res.client_config.display()
                    )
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
