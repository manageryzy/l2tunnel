//! Linux client attachment and reconnect policy.
use super::diagnostics::{assigned_debug_json, hub_termination_json, hub_termination_to_io_result};
use super::schema::HubClientFileConfig;
use super::{HubAttachment, HubForwardExit, HubPacketCounts};
use l2tunnel_runtime::hub::HubSessionTermination;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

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
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let session = run_hub_connect_with_shutdown(config_path, stopped);
    tokio::pin!(session);
    tokio::select! {
        result = &mut session => return result,
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    // The session owner still has to reap both lanes and emit its final counts.
    stop.send_replace(true);
    session.await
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

        let banner = assigned_debug_json(client.assigned_debug_info());
        println!("{banner}");
        let _ = io::stdout().flush();

        let mut totals = AttachmentTotals::default();
        let end = tokio::select! {
            biased;
            _ = sig_rx.wait_for(|stop| *stop) => HubForwardExit::Shutdown,
            exit = local_dev.forward(&mut client, |batch| totals.record(batch)) => exit,
        };
        let term = super::runner::finish_session(client, end).await;
        let disconnected = disconnect_event(&term, local_dev.attached().then_some(totals));
        eprintln!("{disconnected}");
        let _ = io::stderr().flush();

        if end == HubForwardExit::Shutdown {
            return Ok(());
        }
        if end == HubForwardExit::DeviceClosed || !file_cfg.auto_reconnect {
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
