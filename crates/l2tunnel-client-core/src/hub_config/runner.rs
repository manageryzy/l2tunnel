//! Standalone session ownership, shutdown and reconnect policy.
use super::HubForwardExit;
use super::diagnostics::{hub_termination_json, hub_termination_to_io_result};
#[cfg(unix)]
use super::invalid;
use l2tunnel_runtime::hub::{HubClient, HubSessionExitReason, HubSessionTermination};
use std::io;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

/// Send one newline-delimited JSON command to a standalone Hub socket. Clients support only `status`.
#[cfg(unix)]
pub fn hub_control_request(
    socket_path: &Path,
    request: &serde_json::Value,
) -> io::Result<serde_json::Value> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
    if line.len() > super::HUB_REQUEST_LIMIT {
        return Err(invalid("hub control request exceeds bound"));
    }
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.take((super::HUB_REPLY_LIMIT + 1) as u64));
    let mut reply = Vec::new();
    let n = reader.read_until(b'\n', &mut reply)?;
    if reply.strip_suffix(b"\n").unwrap_or(&reply).len() > super::HUB_REPLY_LIMIT {
        return Err(invalid("hub control reply exceeds bound"));
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "hub control socket closed without reply",
        ));
    }
    serde_json::from_slice(&reply).map_err(|e| invalid(format!("invalid hub control reply: {e}")))
}

/// Reap both lanes and preserve the cause observed before requesting shutdown.
/// A paired delivery channel can close while the primary is still alive.
pub async fn finish_session(client: HubClient, end: HubForwardExit) -> HubSessionTermination {
    if end == HubForwardExit::SessionEnded {
        if let Some(existing) = client.termination() {
            client.close().await;
            return existing;
        }
        let control = client.control();
        if !control.is_paired() {
            return client.wait_for_termination().await;
        }
        // The paired receive channel belongs to the downlink. Reap the
        // surviving primary and read the downlink reason after both joins.
        let primary = client.close_with_reason().await;
        return control.downlink_termination().unwrap_or(primary);
    }
    let mut closed = client.close_with_reason().await;
    closed.reason = match end {
        HubForwardExit::Shutdown => HubSessionExitReason::Shutdown,
        HubForwardExit::DeviceError(kind) => HubSessionExitReason::Io {
            kind,
            detail: "Hub attachment I/O failed",
        },
        _ => HubSessionExitReason::DeviceClosed,
    };
    closed
}

/// Drive a connected [`HubClient`] session with an optional local packet channel and
/// explicit shutdown watch, returning the exact typed [`HubSessionTermination`], its
/// single structured JSON disconnect event, and the mapped `io::Result<()>` (`Ok(())`
/// only for intentional shutdown).
pub async fn drive_hub_client_session(
    mut client: HubClient,
    mut device_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    device_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> (HubSessionTermination, serde_json::Value, io::Result<()>) {
    let mut pkt_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let end = loop {
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => break HubForwardExit::Shutdown,
            n = client.recv_many_packets(&mut pkt_batch, 64) => {
                if n == 0 {
                    break HubForwardExit::SessionEnded;
                }
                if let Some(tx) = &device_tx {
                    for pkt in pkt_batch.drain(..) {
                        let _ = tx.try_send(pkt);
                    }
                } else {
                    pkt_batch.clear();
                }
            }
            maybe_pkt = async {
                if let Some(rx) = &mut device_rx {
                    rx.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                match maybe_pkt {
                    Some(pkt) => {
                        let _ = client.send_packet(pkt);
                    }
                    None => break HubForwardExit::DeviceClosed,
                }
            }
        }
    };

    let term = finish_session(client, end).await;
    let event = hub_termination_json(&term);
    let outcome = hub_termination_to_io_result(&term);
    (term, event, outcome)
}
