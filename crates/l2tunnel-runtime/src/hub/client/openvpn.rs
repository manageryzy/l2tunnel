//! OpenVPN-like client setup.

use super::*;
use tokio::time::Instant;

pub(super) async fn connect_hub_openvpn(
    setup: ClientSetup,
    remote: SocketAddr,
) -> io::Result<HubClient> {
    let (socket, protect_socket) = setup.udp(remote).await?;
    let layer = setup.layer;
    let overall_deadline = setup.budget.end;
    let client_sid = random_bytes::<8>()?;

    let (mut exchange, m1_body) = setup.datagram(None)?;
    const HUB_OVPN_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_OVPN_RETRY_MAX: Duration = Duration::from_secs(2);
    const HUB_OVPN_RESET_WAIT: Duration = Duration::from_millis(200);

    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];

    // Send a standard 14-byte empty P_CONTROL_HARD_RESET_CLIENT_V2 prelude before
    // transmitting Noise M1 in P_CONTROL_V1. Falls back to legacy embedded 0x38(M1)
    // automatically if a pre-v0.3.4 server does not answer the empty hard-reset.
    let mut reset_wire = Vec::with_capacity(14);
    openvpn_carrier::encode_openvpn_handshake(
        openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2,
        client_sid,
        None,
        0,
        &[],
        &mut reset_wire,
    )?;
    let mut prelude_server_sid: Option<[u8; 8]> = None;
    'hard_reset: for _ in 0..2 {
        if Instant::now() >= overall_deadline {
            break;
        }
        socket.send_to(&reset_wire, remote).await?;
        let wait_until = (Instant::now() + HUB_OVPN_RESET_WAIT).min(overall_deadline);
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((nr, _))) => {
                    if let Some(openvpn_carrier::PeekedOpenVpn::Handshake {
                        opcode: openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2,
                        sender_sid,
                        body,
                    }) = openvpn_carrier::peek_openvpn_udp(&rx_buf[..nr])
                        && body.is_empty()
                    {
                        prelude_server_sid = Some(sender_sid);
                        break 'hard_reset;
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
    }

    let mut m1_wire = Vec::with_capacity(m1_body.len() + 32);
    let used_standard_reset = if let Some(srv_reset_sid) = prelude_server_sid {
        let mut ack_wire = Vec::with_capacity(22);
        openvpn_carrier::encode_openvpn_ack(client_sid, srv_reset_sid, 0, &mut ack_wire)?;
        let _ = socket.send_to(&ack_wire, remote).await;
        openvpn_carrier::encode_openvpn_handshake(
            openvpn_carrier::OVPN_OP_CONTROL,
            client_sid,
            None,
            1,
            &m1_body,
            &mut m1_wire,
        )?;
        true
    } else {
        openvpn_carrier::encode_openvpn_handshake(
            openvpn_carrier::OVPN_OP_HARD_RESET_CLIENT_V2,
            client_sid,
            None,
            0,
            &m1_body,
            &mut m1_wire,
        )?;
        false
    };

    let mut m1_attempts = 0u32;
    let mut retry_delay = HUB_OVPN_RETRY_INITIAL;
    let ((assigned, cconf_body), server_sid) = 'm2_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub OpenVPN-like handshake timed out at stage=m2_wait (remote={remote}, attempts={m1_attempts})"
                ),
            ));
        }
        m1_attempts = m1_attempts.saturating_add(1);
        socket.send_to(&m1_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(openvpn_carrier::PeekedOpenVpn::Handshake {
                        opcode,
                        sender_sid,
                        body,
                    }) = openvpn_carrier::peek_openvpn_udp(&rx_buf[..n2])
                    else {
                        continue;
                    };
                    let valid_m2_op = opcode == openvpn_carrier::OVPN_OP_HARD_RESET_SERVER_V2
                        || (used_standard_reset && opcode == openvpn_carrier::OVPN_OP_CONTROL);
                    if !valid_m2_op {
                        continue;
                    }
                    let Some(payload) = exchange.reply(HUB_MSG_M2, body) else {
                        continue;
                    };
                    break 'm2_exchange (exchange.datagram_response(payload)?, sender_sid);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
    };

    let mut cconf_wire = Vec::with_capacity(cconf_body.len() + 32);
    let (cconf_ack_id, cconf_pkt_id) = if used_standard_reset { (1, 2) } else { (0, 1) };
    openvpn_carrier::encode_openvpn_handshake(
        openvpn_carrier::OVPN_OP_CONTROL,
        client_sid,
        Some((server_sid, cconf_ack_id)),
        cconf_pkt_id,
        &cconf_body,
        &mut cconf_wire,
    )?;

    let mut cconf_attempts = 0u32;
    let mut retry_delay = HUB_OVPN_RETRY_INITIAL;
    let Established {
        assigned,
        mut pipeline,
        crypto,
    } = 'sconf_exchange: loop {
        if Instant::now() >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub OpenVPN-like handshake timed out at stage=s_conf_wait (remote={remote}, attempts={cconf_attempts})"
                ),
            ));
        }
        cconf_attempts = cconf_attempts.saturating_add(1);
        socket.send_to(&cconf_wire, remote).await?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((ns, _))) => {
                    let Some(openvpn_carrier::PeekedOpenVpn::Handshake { opcode, body, .. }) =
                        openvpn_carrier::peek_openvpn_udp(&rx_buf[..ns])
                    else {
                        continue;
                    };
                    if opcode != openvpn_carrier::OVPN_OP_CONTROL {
                        continue;
                    }
                    let Some(payload) = exchange.reply(HUB_MSG_S_CONF, body) else {
                        continue;
                    };
                    break 'sconf_exchange exchange.finish(assigned, payload)?;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
    };

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
    let task_telemetry = telemetry.clone();
    let peer_id24 = openvpn_carrier::ovpn_peer_id24(assigned.assigned_ssrc.0);

    let task = tokio::spawn(async move {
        session_runner::run_openvpn_client_session(
            socket,
            remote,
            peer_id24,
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
        ActiveCarrier::OpenVpnLike,
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}
