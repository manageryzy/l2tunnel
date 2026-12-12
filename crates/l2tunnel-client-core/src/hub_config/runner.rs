//! Standalone session ownership, shutdown and reconnect policy.
use super::diagnostics::{hub_termination_json, hub_termination_to_io_result};
#[cfg(unix)]
use super::invalid;
use l2tunnel_runtime::hub::{HubClient, HubSessionExitReason, HubSessionTermination};
use std::io;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

/// Send one newline-delimited JSON admin command to a running `l2tunneld hub-serve --control-socket`.
#[cfg(unix)]
pub fn hub_control_request(
    socket_path: &Path,
    request: &serde_json::Value,
) -> io::Result<serde_json::Value> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = serde_json::to_string(request).map_err(io::Error::other)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let n = reader.read_line(&mut reply)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "hub control socket closed without reply",
        ));
    }
    serde_json::from_str(&reply).map_err(|e| invalid(format!("invalid hub control reply: {e}")))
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
    let mut local_dev_closed = false;
    let mut intentional_shutdown = false;

    loop {
        if *shutdown.borrow() {
            intentional_shutdown = true;
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    intentional_shutdown = true;
                    break;
                }
            }
            n = client.recv_many_packets(&mut pkt_batch, 64) => {
                if n == 0 {
                    break;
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
                    None => {
                        local_dev_closed = true;
                        break;
                    }
                }
            }
        }
    }

    let term = if intentional_shutdown {
        let mut closed = client.close_with_reason().await;
        closed.reason = HubSessionExitReason::Shutdown;
        closed
    } else if local_dev_closed {
        let mut closed = client.close_with_reason().await;
        closed.reason = HubSessionExitReason::DeviceClosed;
        closed
    } else if let Some(existing) = client.termination() {
        let _ = client.close_with_reason().await;
        existing
    } else {
        client.wait_for_termination().await
    };
    let event = hub_termination_json(&term);
    let outcome = hub_termination_to_io_result(&term);
    (term, event, outcome)
}
