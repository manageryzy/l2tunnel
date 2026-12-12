//! Linux server and local administration socket.
use super::diagnostics::snapshot_to_json;
use super::invalid;
use super::parse::{decode_hex_32, parse_cidr, parse_mac};
use super::schema::{HubPeerFileConfig, HubPeerPlacementConfig, HubServerFileConfig};
use l2tunnel_handshake::Profile as NoiseProfile;
use l2tunnel_hub::{
    HubPeerId, NoiseKey, PeerL2Policy, PeerL3Policy, PeerQuotas, PeerRecord, PeerVxlanPlacement,
    StpPortMode,
};
use l2tunnel_identity::MemberPublicKey;
use l2tunnel_runtime::hub::HubServer;
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::DomainId;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use zeroize::Zeroizing;

fn build_peer_record_from_file(
    peer: &HubPeerFileConfig,
    profile: NoiseProfile,
) -> io::Result<(PeerRecord, Option<Zeroizing<[u8; 32]>>)> {
    let noise_pub = decode_hex_32(&peer.noise_public_hex, "noise_public_hex")?;
    let member_pub = decode_hex_32(&peer.member_public_hex, "member_public_hex")?;
    let psk = if matches!(profile, NoiseProfile::IkPsk2) {
        let psk_raw = peer
            .psk_hex
            .as_deref()
            .ok_or_else(|| invalid(format!("peer '{}' missing psk_hex for ikpsk2", peer.name)))?;
        Some(Zeroizing::new(decode_hex_32(psk_raw, "psk_hex")?))
    } else if let Some(psk_raw) = &peer.psk_hex {
        Some(Zeroizing::new(decode_hex_32(psk_raw, "psk_hex")?))
    } else {
        None
    };

    let l2 = match &peer.l2 {
        Some(cfg) => {
            let placement = match &cfg.placement {
                HubPeerPlacementConfig::BridgeDomain { domain_id } => {
                    PeerVxlanPlacement::BridgeDomain(DomainId(*domain_id))
                }
                HubPeerPlacementConfig::ForcedVni { domain_id, vni } => {
                    let parsed_vni = Vni::new(*vni)
                        .map_err(|e| invalid(format!("invalid forced_vni {vni}: {e:?}")))?;
                    PeerVxlanPlacement::ForcedVni {
                        domain: DomainId(*domain_id),
                        vni: parsed_vni,
                    }
                }
                HubPeerPlacementConfig::VlanTrunkToVni {
                    vlan_map,
                    strip_outer_vlan,
                } => {
                    let mut mapped = BTreeMap::new();
                    for (&vid, &(dom_id, raw_vni)) in vlan_map {
                        let v = Vni::new(raw_vni)
                            .map_err(|e| invalid(format!("invalid trunk VNI {raw_vni}: {e:?}")))?;
                        mapped.insert(vid, (DomainId(dom_id), v));
                    }
                    PeerVxlanPlacement::VlanTrunkToVni {
                        vlan_map: mapped,
                        strip_outer_vlan: *strip_outer_vlan,
                    }
                }
            };
            let allowed_macs = if cfg.allowed_macs.is_empty() {
                None
            } else {
                let mut set = BTreeSet::new();
                for m in &cfg.allowed_macs {
                    set.insert(parse_mac(m)?);
                }
                Some(set)
            };
            Some(PeerL2Policy {
                placement,
                stp_mode: StpPortMode::BpduGuard,
                client_isolation: cfg.client_isolation,
                max_macs: cfg.max_macs,
                allowed_macs,
            })
        }
        None => None,
    };

    let l3 = match &peer.l3 {
        Some(cfg) => {
            let mut prefixes = Vec::with_capacity(cfg.allowed_ips.len());
            for cidr in &cfg.allowed_ips {
                prefixes.push(parse_cidr(cidr)?);
            }
            Some(PeerL3Policy {
                allowed_ips: prefixes,
                assigned_ipv4: cfg.assigned_ipv4,
                assigned_ipv6: cfg.assigned_ipv6,
                vrf_id: cfg.vrf_id,
                routing_link_local_allow: cfg.routing_link_local_allow,
            })
        }
        None => None,
    };

    let mut quotas = PeerQuotas::default();
    if let Some(cap) = peer.max_bps
        && cap > 0
    {
        quotas.max_bps = cap;
    }
    Ok((
        PeerRecord {
            id: HubPeerId(peer.id),
            name: peer.name.clone(),
            noise_key: NoiseKey(noise_pub),
            member_key: MemberPublicKey(member_pub),
            l2,
            l3,
            quotas,
        },
        psk,
    ))
}

/// Run a live multi-client hub server from `config_path` (Linux), with optional Unix control socket.
pub async fn run_hub_serve(config_path: &Path, control_socket: Option<&Path>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubServerFileConfig::load(config_path)?;
    let (_, noise_profile, _) = file_cfg.validate()?;
    let (server_cfg, fabric) = file_cfg.build_runtime(base_dir)?;
    let server = std::sync::Arc::new(HubServer::start(server_cfg, fabric).await?);

    let ctrl_task = if let Some(sock_path) = control_socket {
        if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
        let srv = std::sync::Arc::clone(&server);
        Some(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let srv = std::sync::Arc::clone(&srv);
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let resp = match serde_json::from_str::<serde_json::Value>(line.trim()) {
                        Ok(val) => match val.get("cmd").and_then(|c| c.as_str()) {
                            Some("status") => match srv.snapshot().await {
                                Ok(snap) => snapshot_to_json(&snap),
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("peers") => match srv.snapshot().await {
                                Ok(snap) => {
                                    let full = snapshot_to_json(&snap);
                                    serde_json::json!({
                                        "ok": true,
                                        "active_sessions": full["active_sessions"],
                                        "peer_bindings": full["peer_bindings"],
                                        "peer_metrics": full["peer_metrics"],
                                    })
                                }
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("fdb") => match srv.snapshot().await {
                                Ok(snap) => {
                                    let full = snapshot_to_json(&snap);
                                    serde_json::json!({
                                        "ok": true,
                                        "fdb": full["fdb"],
                                    })
                                }
                                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                            },
                            Some("kick") => match val
                                .get("peer_id")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok())
                            {
                                Some(pid) => match srv.kick_peer(HubPeerId(pid)).await {
                                    Ok(removed) => serde_json::json!({
                                        "ok": true,
                                        "peer_id": pid,
                                        "removed": removed,
                                    }),
                                    Err(e) => {
                                        serde_json::json!({"ok": false, "error": e.to_string()})
                                    }
                                },
                                None => {
                                    serde_json::json!({"ok": false, "error": "missing peer_id"})
                                }
                            },
                            Some("add_peer") => match val.get("peer").cloned() {
                                Some(peer_val) => {
                                    match serde_json::from_value::<HubPeerFileConfig>(peer_val) {
                                        Ok(peer_cfg) => {
                                            match build_peer_record_from_file(
                                                &peer_cfg,
                                                noise_profile,
                                            ) {
                                                Ok((rec, psk)) => {
                                                    let pid = rec.id.0;
                                                    match srv.add_peer_live(rec, psk).await {
                                                        Ok(()) => serde_json::json!({
                                                            "ok": true,
                                                            "peer_id": pid,
                                                            "name": peer_cfg.name,
                                                        }),
                                                        Err(e) => serde_json::json!({
                                                            "ok": false,
                                                            "error": e.to_string(),
                                                        }),
                                                    }
                                                }
                                                Err(e) => serde_json::json!({
                                                    "ok": false,
                                                    "error": e.to_string(),
                                                }),
                                            }
                                        }
                                        Err(e) => serde_json::json!({
                                            "ok": false,
                                            "error": format!("invalid peer object: {e}"),
                                        }),
                                    }
                                }
                                None => serde_json::json!({
                                    "ok": false,
                                    "error": "add_peer requires peer object",
                                }),
                            },
                            Some("revoke_peer") => match val
                                .get("peer_id")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok())
                            {
                                Some(pid) => match srv.revoke_peer_live(HubPeerId(pid)).await {
                                    Ok(removed) => serde_json::json!({
                                        "ok": true,
                                        "peer_id": pid,
                                        "removed": removed,
                                    }),
                                    Err(e) => {
                                        serde_json::json!({"ok": false, "error": e.to_string()})
                                    }
                                },
                                None => {
                                    serde_json::json!({"ok": false, "error": "missing peer_id"})
                                }
                            },
                            Some("unquarantine") => {
                                let domain_id = val
                                    .get("domain_id")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                let peer_id = val
                                    .get("peer_id")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                match (domain_id, peer_id) {
                                    (Some(did), Some(pid)) => {
                                        match srv
                                            .unquarantine_port(DomainId(did), HubPeerId(pid))
                                            .await
                                        {
                                            Ok(cleared) => serde_json::json!({
                                                "ok": true,
                                                "domain_id": did,
                                                "peer_id": pid,
                                                "cleared": cleared,
                                            }),
                                            Err(e) => {
                                                serde_json::json!({"ok": false, "error": e.to_string()})
                                            }
                                        }
                                    }
                                    _ => {
                                        serde_json::json!({"ok": false, "error": "unquarantine requires domain_id and peer_id"})
                                    }
                                }
                            }
                            _ => serde_json::json!({"ok": false, "error": "unknown hub command"}),
                        },
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": format!("bad JSON: {e}")})
                        }
                    };
                    if let Ok(mut encoded) = serde_json::to_string(&resp) {
                        encoded.push('\n');
                        let _ = w.write_all(encoded.as_bytes()).await;
                        let _ = w.flush().await;
                    }
                });
            }
        }))
    } else {
        None
    };

    let ready = serde_json::json!({
        "event": "hub_ready",
        "mode": file_cfg.mode,
        "client_to_client": file_cfg.client_to_client,
        "udp_addr": server.udp_addr().map(|a| a.to_string()),
        "tcp_addr": server.tcp_addr().map(|a| a.to_string()),
        "quic_addr": server.quic_addr().map(|a| a.to_string()),
        "raw_addr": server.raw_addr().map(|a| a.to_string()),
        "control_socket": control_socket.map(|p| p.display().to_string()),
        "configured_peers": file_cfg.peers.len(),
    });
    println!("{ready}");
    let _ = io::stdout().flush();
    std::future::pending::<()>().await;
    if let Some(t) = ctrl_task {
        t.abort();
    }
    Ok(())
}
