//! Linux client attachment and reconnect policy.
use super::diagnostics::{assigned_debug_json, hub_termination_json, hub_termination_to_io_result};
use super::schema::HubClientFileConfig;
use super::{HubAttachment, HubForwardExit, HubPacketCounts};
use crate::local::Server;
use l2tunnel_runtime::hub::{HubClientControl, HubSessionTermination};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::Instant;

/// One authenticated session. Kernel TUN drops happen outside this accounting.
#[derive(Default, serde::Serialize)]
struct AttachmentTotals {
    device_read: u64,
    admitted: u64,
    admitted_bytes: u64,
    admission_refused: u64,
    received: u64,
    device_written: u64,
    write_failed: u64,
    peak_read_batch: u64,
}

impl AttachmentTotals {
    fn record(&mut self, batch: HubPacketCounts) {
        // Count failures per turn. Subtracting saturated lifetime totals loses failures.
        self.admission_refused = self
            .admission_refused
            .saturating_add(batch.device_read.saturating_sub(batch.admitted));
        self.write_failed = self
            .write_failed
            .saturating_add(batch.received.saturating_sub(batch.device_written));
        self.peak_read_batch = self.peak_read_batch.max(batch.device_read);
        self.device_read = self.device_read.saturating_add(batch.device_read);
        self.admitted = self.admitted.saturating_add(batch.admitted);
        self.admitted_bytes = self.admitted_bytes.saturating_add(batch.admitted_bytes);
        self.received = self.received.saturating_add(batch.received);
        self.device_written = self.device_written.saturating_add(batch.device_written);
    }
}

fn disconnect_event(
    term: &HubSessionTermination,
    attachment: Option<AttachmentTotals>,
) -> serde_json::Value {
    let mut event = hub_termination_json(term);
    if let Some(totals) = attachment {
        event["attachment"] = serde_json::json!(totals);
    }
    event
}

/// Run a live multi-client hub client from `config_path`, attaching the local Linux TAP/TUN
/// or driverless VXLAN device BEFORE printing the read-only server-assigned debug info
/// (`forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `negotiated`).
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns a non-zero `Err` for idle expiry, local device closure, peer closure,
/// or I/O errors when `auto_reconnect == false`.
pub async fn run_hub_connect(config_path: &Path) -> io::Result<()> {
    run_hub_connect_with_status(config_path, None).await
}

struct LiveClient {
    control: HubClientControl,
    since: Instant,
}

fn status(request: &serde_json::Value, live: Option<&LiveClient>) -> serde_json::Value {
    use super::diagnostics::{peer_binding_json, peer_metrics_json};
    use serde_json::json;

    if request != &json!({"cmd": "status"}) {
        return json!({"ok": false, "error": "Hub client accepts only status"});
    }
    let Some(live) = live else {
        return json!({"ok": false, "error": "Hub client is not connected"});
    };
    let binding = live.control.lane_binding();
    let metrics = live.control.metrics();
    // Telemetry starts empty. Both legacy and v2 publish epoch one or
    // later once a lane has actually sampled its pipeline.
    if metrics.record_epoch == 0 {
        return json!({"ok": false, "error": "Waiting for initial Hub client counters"});
    }
    let peer = binding.peer_id.0.to_string();
    json!({
        "ok": true,
        "role": "client",
        "raw_ingress": live.control.raw_ingress().map(super::diagnostics::raw_ingress_json),
        "session_elapsed_us": u64::try_from(live.since.elapsed().as_micros()).unwrap_or(u64::MAX),
        "peer_bindings": {(peer.clone()): peer_binding_json(&binding, false)},
        "peer_metrics": {(peer): peer_metrics_json(&metrics)},
    })
}

pub(crate) async fn run_hub_connect_with_status(
    config_path: &Path,
    control_socket: Option<&Path>,
) -> io::Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let stop = async {
        tokio::select! {
            _ = interrupt.recv() => (),
            _ = terminate.recv() => (),
        }
    };
    run_until(config_path, control_socket, stop).await
}

async fn run_until(
    config_path: &Path,
    control_socket: Option<&Path>,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let socket = control_socket.map(Server::bind_hub).transpose()?;
    let live = socket.as_ref().map(|_| watch::Sender::new(None));
    let (shutdown, stopped) = watch::channel(false);
    let session = run_sessions(config_path, stopped, live.as_ref());
    tokio::pin!(session);
    let result = tokio::select! {
        result = &mut session => return result,
        () = stop => Ok(()),
        result = async {
            if let (Some(server), Some(state)) = (&socket, &live) {
                server.serve_hub_lines(|request| {
                    std::future::ready(status(&request, state.borrow().as_ref()))
                }).await
            } else {
                std::future::pending().await
            }
        } => result,
    };
    // Stop accepting requests before reaping both lanes, even on listener failure.
    drop(socket);
    shutdown.send_replace(true);
    session.await?;
    result
}

/// Run a live multi-client hub client from `config_path` with an explicit shutdown watch.
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns `Ok(())` only on intentional shutdown (returning a non-zero `Err` for
/// idle expiry, local device closure, peer closure, or I/O errors when `auto_reconnect == false`).
pub async fn run_hub_connect_with_shutdown(
    config_path: &Path,
    sig_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    run_sessions(config_path, sig_rx, None).await
}

async fn run_sessions(
    config_path: &Path,
    mut sig_rx: watch::Receiver<bool>,
    live: Option<&watch::Sender<Option<LiveClient>>>,
) -> io::Result<()> {
    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let file_cfg = HubClientFileConfig::load(config_path)?;
    let (layer, _) = file_cfg.validate()?;

    let mut local_dev = if let Some((device, _)) = HubAttachment::vxlan(&file_cfg)? {
        device
    } else if let Some(dev_name) = &file_cfg.device {
        let dev = l2tunnel_platform_linux::TunTap::attach(dev_name, layer)?;
        HubAttachment::native(crate::native::Native::new(dev))?
    } else {
        HubAttachment::headless()
    };
    let mut backoff = Duration::from_secs(1);
    loop {
        if *sig_rx.borrow() || sig_rx.has_changed().is_err() {
            return Ok(());
        }
        let connecting = serde_json::json!({
            "event": "hub_connecting",
            "layer": file_cfg.layer,
            "carrier": file_cfg.carrier,
            "remote": file_cfg.remote.to_string(),
            "paired": file_cfg.is_paired(),
            "tx_mux_channels": file_cfg.tx_mux_channels,
            "rx_mux_channels": file_cfg.rx_mux_channels,
            "noise_profile": file_cfg.noise_profile,
            "engine": file_cfg.engine,
            "handshake_timeout_secs": file_cfg.handshake_timeout_secs,
            "sni_enabled": file_cfg.sni.is_some(),
        });
        eprintln!("{connecting}");
        let _ = io::stderr().flush();
        let plan = file_cfg.connection_plan(base_dir)?;
        let connect_res = tokio::select! {
            biased;
            _ = sig_rx.wait_for(|stop| *stop) => return Ok(()),
            result = plan.connect() => result,
        };
        let mut client = match connect_res {
            Ok(c) => {
                backoff = Duration::from_secs(1);
                c
            }
            Err(e) => {
                let err_event = serde_json::json!({
                    "event": "hub_error",
                    "carrier": file_cfg.carrier,
                    "remote": file_cfg.remote.to_string(),
                    "error": e.to_string(),
                });
                eprintln!("{err_event}");
                let _ = io::stderr().flush();
                if !file_cfg.auto_reconnect {
                    return Err(e);
                }
                tokio::select! {
                    _ = sig_rx.wait_for(|stop| *stop) => return Ok(()),
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
                continue;
            }
        };

        if let Some(state) = live {
            state.send_replace(Some(LiveClient {
                control: client.control(),
                since: Instant::now(),
            }));
        }
        let banner = assigned_debug_json(client.assigned_debug_info());
        println!("{banner}");
        let _ = io::stdout().flush();

        let mut totals = AttachmentTotals::default();
        let end = tokio::select! {
            biased;
            _ = sig_rx.wait_for(|stop| *stop) => HubForwardExit::Shutdown,
            exit = local_dev.forward(&mut client, |batch| totals.record(batch)) => exit,
        };
        if let Some(state) = live {
            state.send_replace(None);
        }
        let term = super::runner::finish_session(client, end).await;
        let disconnected = disconnect_event(&term, local_dev.attached().then_some(totals));
        eprintln!("{disconnected}");
        let _ = io::stderr().flush();

        if end == HubForwardExit::Shutdown {
            return Ok(());
        }
        if matches!(
            end,
            HubForwardExit::DeviceClosed | HubForwardExit::DeviceError(_)
        ) || !file_cfg.auto_reconnect
        {
            return hub_termination_to_io_result(&term);
        }
        tokio::select! {
            _ = sig_rx.wait_for(|stop| *stop) => return Ok(()),
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_runtime::hub::HubSessionExitReason;

    #[test]
    fn inactive_client_never_returns_stale_metrics() {
        let unavailable = status(&serde_json::json!({"cmd":"status"}), None);
        assert_eq!(unavailable["ok"], false);
        assert!(unavailable.get("peer_metrics").is_none());
        assert_eq!(unavailable["error"], "Hub client is not connected");
    }

    #[tokio::test]
    async fn paired_status_is_read_only_and_closes_pending_requests() -> io::Result<()> {
        use crate::hub_config::{HubServerFileConfig, client_fixture, hub_control_request};
        use l2tunnel_runtime::hub::HubServer;
        use serde_json::json;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::AsyncReadExt;

        let (dir, peer) = client_fixture("client-status")?;
        let (server_config, fabric) =
            HubServerFileConfig::load(&peer.server_config)?.build_runtime(&dir)?;
        let server = HubServer::start(server_config, fabric).await?;
        let mut cfg = HubClientFileConfig::load(&peer.client_config)?;
        cfg.remote = server
            .udp_addr()
            .ok_or_else(|| io::Error::other("no UDP"))?;
        cfg.paired_downlink_carrier = Some(cfg.carrier.clone());
        // Headless sessions have no application packets to drive the first sample.
        cfg.keepalive_secs = 1;
        cfg.tx_mux_channels = 4;
        cfg.rx_mux_channels = 2;
        fs::write(&peer.client_config, serde_json::to_vec(&cfg)?)?;
        let socket = dir.join("run/client.sock");
        let request = |cmd: serde_json::Value| {
            let path = socket.clone();
            async move { tokio::task::spawn_blocking(move || hub_control_request(&path, &cmd)).await? }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let run = run_until(&peer.client_config, Some(&socket), async {
            let _ = stopped.await;
        });
        tokio::pin!(run);
        let check = async {
            let sample = loop {
                if socket.exists() {
                    let reply = request(json!({"cmd":"status"})).await?;
                    if reply["ok"] == true {
                        break reply;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(fs::metadata(&socket)?.permissions().mode() & 0o777, 0o600);
            assert_eq!(sample["role"], "client");
            let id = peer.peer_id.to_string();
            let binding = &sample["peer_bindings"][&id];
            assert_eq!(binding["active_outer_connections"], 2);
            let down = &binding["downlink_data_lane"];
            assert!(down["cid"].is_string());
            assert_ne!(down["cid"], binding["uplink_data_lane"]["cid"]);
            assert!(down.get("generation").is_none());
            assert!(down.get("last_authenticated_micros").is_none());
            let counters = &sample["peer_metrics"][&id];
            assert_eq!(counters["record_epoch"], 1);
            assert_eq!(counters["tx_mux_channels"], 4);
            assert_eq!(counters["rx_mux_channels"], 2);
            for field in ["wire_rx_packets", "swift_recovered", "swift_duplicates"] {
                assert!(counters[field].is_u64());
            }
            for bad in [
                json!({"cmd":"kick","peer_id":peer.peer_id}),
                json!({"cmd":"status","extra":1}),
            ] {
                assert_eq!(request(bad).await?["ok"], false);
            }
            let mut pending = tokio::net::UnixStream::connect(&socket).await?;
            let next = request(json!({"cmd":"status"})).await?;
            assert_eq!(sample["peer_bindings"], next["peer_bindings"]);
            assert!(sample["session_elapsed_us"].as_u64() < next["session_elapsed_us"].as_u64());
            stop.send(())
                .map_err(|_| io::Error::other("lost shutdown"))?;
            let mut buf = [0; 1];
            assert_eq!(pending.read(&mut buf).await?, 0);
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::try_join!(run, check)
        })
        .await??;
        assert!(!socket.exists());
        server.shutdown().await;
        fs::remove_dir_all(dir)
    }

    fn termination() -> HubSessionTermination {
        HubSessionTermination {
            reason: HubSessionExitReason::DeviceClosed,
            since_last_authenticated_rx_micros: 42,
            session_uptime_micros: 150,
        }
    }

    #[test]
    fn disconnect_preserves_reason_and_distinguishes_local_refusals() {
        let mut totals = AttachmentTotals::default();
        totals.record(HubPacketCounts {
            device_read: 3,
            admitted: 2,
            admitted_bytes: 1500,
            ..Default::default()
        });
        totals.record(HubPacketCounts {
            received: 6,
            device_written: 4,
            ..Default::default()
        });
        totals.record(HubPacketCounts {
            device_read: 1,
            admitted: 1,
            admitted_bytes: 200,
            ..Default::default()
        });
        let term = termination();
        let mut event = disconnect_event(&term, Some(totals));
        let counts = event
            .as_object_mut()
            .and_then(|map| map.remove("attachment"));
        assert_eq!(event, hub_termination_json(&term));
        assert_eq!(
            counts,
            Some(serde_json::json!({
                "device_read": 4, "admitted": 3, "admitted_bytes": 1700, "admission_refused": 1,
                "received": 6, "device_written": 4, "write_failed": 2, "peak_read_batch": 3,
            }))
        );
    }

    #[test]
    fn unattached_and_quiet_devices_are_distinct() {
        let term = termination();
        assert_eq!(disconnect_event(&term, None), hub_termination_json(&term));
        let quiet = disconnect_event(&term, Some(AttachmentTotals::default()));
        assert_eq!(quiet["attachment"]["device_read"], 0);
        assert_eq!(quiet["attachment"]["device_written"], 0);
    }

    #[test]
    fn saturation_does_not_hide_new_refusals_or_failed_writes() {
        let mut totals = AttachmentTotals::default();
        totals.record(HubPacketCounts {
            device_read: u64::MAX,
            admitted: u64::MAX,
            admitted_bytes: u64::MAX,
            received: u64::MAX,
            device_written: u64::MAX,
        });
        totals.record(HubPacketCounts {
            device_read: 2,
            admitted: 1,
            admitted_bytes: 1,
            received: 3,
            device_written: 1,
        });
        assert_eq!(totals.admission_refused, 1);
        assert_eq!(totals.write_failed, 2);
        assert_eq!(totals.admitted_bytes, u64::MAX);
    }
}
