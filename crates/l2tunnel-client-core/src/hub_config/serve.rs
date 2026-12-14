//! Linux server and local administration socket.
use super::diagnostics::snapshot_to_json;
use super::invalid;
use super::schema::{HubPeerFileConfig, HubServerFileConfig};
use super::server::PeerPolicy;
use crate::local::Server;
use l2tunnel_hub::HubPeerId;
use l2tunnel_runtime::hub::HubServer;
use l2tunnel_vxlan::vtep::DomainId;
use serde_json::{Value, json};
use std::io::{self, Write};
use std::path::Path;
use tokio::signal::unix::{SignalKind, signal};

/// Run a live multi-client hub server from `config_path` (Linux), with optional Unix control socket.
pub async fn run_hub_serve(config_path: &Path, control_socket: Option<&Path>) -> io::Result<()> {
    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubServerFileConfig::read_file(config_path)?;
    let (server_cfg, fabric, policy) = file_cfg.build_with_policy(base_dir)?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let admin = control_socket.map(Server::bind_hub).transpose()?;
    let server = HubServer::start(server_cfg, fabric).await?;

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
    let result = async {
        writeln!(io::stdout(), "{ready}")?;
        io::stdout().flush()?;
        let stop = async {
            tokio::select! {
                _ = interrupt.recv() => (),
                _ = terminate.recv() => (),
            }
        };
        if let Some(socket) = &admin {
            tokio::select! {
                biased;
                () = stop => Ok(()),
                result = socket.serve_hub_lines(|request| async {
                    dispatch(&server, &policy, request).await.unwrap_or_else(|error|
                        json!({"ok": false, "error": error.to_string()}))
                }) => result,
            }
        } else {
            stop.await;
            Ok(())
        }
    }
    .await;
    // Stop accepting and drop all pending requests before joining the Hub.
    drop(admin);
    server.shutdown().await;
    result
}

async fn dispatch(
    server: &HubServer,
    policy: &PeerPolicy,
    mut request: Value,
) -> io::Result<Value> {
    let id = |name: &str| {
        request
            .get(name)?
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
    };
    match request.get("cmd").and_then(Value::as_str) {
        Some(cmd @ ("status" | "peers" | "fdb")) => {
            let mut snapshot = snapshot_to_json(&server.snapshot().await?);
            Ok(match cmd {
                "peers" => json!({
                    "ok": true,
                    "active_sessions": snapshot["active_sessions"].take(),
                    "peer_bindings": snapshot["peer_bindings"].take(),
                    "peer_metrics": snapshot["peer_metrics"].take(),
                }),
                "fdb" => json!({"ok":true, "fdb":snapshot["fdb"].take()}),
                _ => snapshot,
            })
        }
        Some(cmd @ ("kick" | "revoke_peer")) => {
            let pid = id("peer_id").ok_or_else(|| invalid("missing peer_id"))?;
            let removed = if cmd == "kick" {
                server.kick_peer(HubPeerId(pid)).await?
            } else {
                server.revoke_peer_live(HubPeerId(pid)).await?
            };
            Ok(json!({"ok": true, "peer_id":pid, "removed":removed}))
        }
        Some("add_peer") => {
            let peer = request
                .get_mut("peer")
                .ok_or_else(|| invalid("add_peer requires peer object"))?;
            let peer: HubPeerFileConfig = serde_json::from_value(peer.take())
                .map_err(|e| invalid(format!("invalid peer object: {e}")))?;
            let (record, psk) = policy.prepare_live(&peer)?;
            let pid = record.id.0;
            server.add_peer_live(record, psk).await?;
            Ok(json!({"ok":true, "peer_id":pid, "name":peer.name}))
        }
        Some("unquarantine") => {
            let (domain, peer) = id("domain_id")
                .zip(id("peer_id"))
                .ok_or_else(|| invalid("unquarantine requires domain_id and peer_id"))?;
            let cleared = server
                .unquarantine_port(DomainId(domain), HubPeerId(peer))
                .await?;
            Ok(json!({"ok":true, "domain_id": domain, "peer_id": peer, "cleared": cleared}))
        }
        _ => Err(invalid("unknown hub command")),
    }
}
