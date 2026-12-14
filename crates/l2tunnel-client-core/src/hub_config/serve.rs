//! Linux server and local administration socket.
use super::diagnostics::snapshot_to_json;
use super::schema::{HubPeerFileConfig, HubServerFileConfig};
use l2tunnel_hub::HubPeerId;
use l2tunnel_runtime::hub::HubServer;
use l2tunnel_vxlan::vtep::DomainId;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Run a live multi-client hub server from `config_path` (Linux), with optional Unix control socket.
pub async fn run_hub_serve(config_path: &Path, control_socket: Option<&Path>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubServerFileConfig::read_file(config_path)?;
    let (server_cfg, fabric, policy) = file_cfg.build_with_policy(base_dir)?;
    let policy = std::sync::Arc::new(policy);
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
                let policy = std::sync::Arc::clone(&policy);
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
                                        Ok(peer_cfg) => match policy.prepare_live(&peer_cfg) {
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
                                        },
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
