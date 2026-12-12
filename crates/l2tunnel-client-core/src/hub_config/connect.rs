//! Linux client attachment and reconnect policy.
use super::diagnostics::{assigned_debug_json, hub_termination_json, hub_termination_to_io_result};
use super::schema::HubClientFileConfig;
use super::{HubAttachment, HubForwardExit};
use l2tunnel_runtime::hub::{HubClient, HubSessionExitReason};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

/// Run a live multi-client hub client from `config_path`, attaching the local Linux TAP/TUN
/// or driverless VXLAN device BEFORE printing the read-only server-assigned debug info
/// (`forced_vni`, `domain_id`, `vrf_id`, `assigned_ipv4/v6`, `isolated`, `negotiated`).
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns a non-zero `Err` for idle expiry, local device closure, peer closure,
/// or I/O errors when `auto_reconnect == false`.
pub async fn run_hub_connect(config_path: &Path) -> io::Result<()> {
    let (_sig_tx, sig_rx) = tokio::sync::watch::channel(false);
    run_hub_connect_with_shutdown(config_path, sig_rx).await
}

/// Run a live multi-client hub client from `config_path` with an explicit shutdown watch.
///
/// Emits exactly one structured `"hub_disconnected"` JSON event on every terminal session
/// exit and returns `Ok(())` only on intentional shutdown (returning a non-zero `Err` for
/// idle expiry, local device closure, peer closure, or I/O errors when `auto_reconnect == false`).
pub async fn run_hub_connect_with_shutdown(
    config_path: &Path,
    mut sig_rx: tokio::sync::watch::Receiver<bool>,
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
        let connect_res = if file_cfg.is_paired() {
            let (up_cfg, dn_cfg) = file_cfg.build_paired_client_configs(base_dir)?;
            HubClient::connect_pair(up_cfg, dn_cfg).await
        } else {
            let client_cfg = file_cfg.build_client_config(base_dir)?;
            HubClient::connect(client_cfg).await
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
                    _ = sig_rx.changed() => {
                        if *sig_rx.borrow() || sig_rx.has_changed().is_err() {
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
                continue;
            }
        };

        let banner = assigned_debug_json(client.assigned_debug_info());
        println!("{banner}");
        let _ = io::stdout().flush();

        let end = tokio::select! {
            _ = sig_rx.wait_for(|stop| *stop) => None,
            exit = local_dev.forward(&mut client, |_| {}) => Some(exit),
        };
        let dev_eof = end == Some(HubForwardExit::DeviceClosed);
        let intentional_shutdown = end.is_none();
        let term = if intentional_shutdown {
            let mut closed = client.close_with_reason().await;
            closed.reason = HubSessionExitReason::Shutdown;
            closed
        } else if dev_eof {
            let mut closed = client.close_with_reason().await;
            closed.reason = HubSessionExitReason::DeviceClosed;
            closed
        } else if let Some(existing) = client.termination() {
            let _ = client.close_with_reason().await;
            existing
        } else {
            client.wait_for_termination().await
        };

        let disconnected = hub_termination_json(&term);
        eprintln!("{disconnected}");
        let _ = io::stderr().flush();

        if intentional_shutdown {
            return Ok(());
        }
        if dev_eof || !file_cfg.auto_reconnect {
            return hub_termination_to_io_result(&term);
        }
        tokio::select! {
            _ = sig_rx.changed() => {
                if *sig_rx.borrow() || sig_rx.has_changed().is_err() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
    }
}
