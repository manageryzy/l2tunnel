//! Obfuscated UDP client setup.

use super::*;
use tokio::time::Instant;

pub(super) async fn connect_hub_udp_obfs(
    setup: ClientSetup,
    remote: SocketAddr,
    key: Zeroizing<[u8; 32]>,
) -> io::Result<HubClient> {
    let obfs = Arc::new(
        l2tunnel_security::udp_obfs::UdpObfs::new(&key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?,
    );
    let (socket, protect_socket) = setup.udp(remote).await?;
    let layer = setup.layer;
    let overall_deadline = setup.budget.end;
    let (mut exchange, m1_body) = setup.datagram(None)?;
    const RETRY_INITIAL: Duration = Duration::from_millis(250);
    const RETRY_MAX: Duration = Duration::from_secs(2);
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut retry_delay = RETRY_INITIAL;

    let (assigned, cconf_body) = 'm2_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("hub udp-obfs handshake timed out at stage=m2_wait (remote={remote})"),
            ));
        }
        let m1_wire = obfs_carrier::seal_obfs_handshake(&obfs, &m1_body)?;
        socket.send_to(&m1_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(obfs_carrier::OpenedObfsPacket::Handshake(body)) =
                        obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n2], &mut open_buf)
                    else {
                        continue;
                    };
                    let Some(payload) = exchange.reply(HUB_MSG_M2, body) else {
                        continue;
                    };
                    break 'm2_exchange exchange.datagram_response(payload)?;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
    };

    retry_delay = RETRY_INITIAL;
    let Established {
        assigned,
        mut pipeline,
        crypto,
    } = 'sconf_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("hub udp-obfs handshake timed out at stage=s_conf_wait (remote={remote})"),
            ));
        }
        let cconf_wire = obfs_carrier::seal_obfs_handshake(&obfs, &cconf_body)?;
        socket.send_to(&cconf_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n3, _))) => {
                    let Some(obfs_carrier::OpenedObfsPacket::Handshake(body)) =
                        obfs_carrier::open_obfs_packet(&obfs, &rx_buf[..n3], &mut open_buf)
                    else {
                        continue;
                    };
                    let Some(payload) = exchange.reply(HUB_MSG_S_CONF, body) else {
                        continue;
                    };
                    break 'sconf_exchange exchange.finish(assigned, payload)?;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
    };

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
    let task_telemetry = telemetry.clone();
    let server_cid = assigned.assigned_cid.0;

    let task = tokio::spawn(async move {
        session_runner::run_udp_obfs_client_session(
            socket,
            remote,
            obfs,
            server_cid,
            pipeline,
            crypto,
            vport,
            protect_socket,
            task_telemetry,
            cmd_rx,
            shutdown_rx,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::UdpObfs,
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}
