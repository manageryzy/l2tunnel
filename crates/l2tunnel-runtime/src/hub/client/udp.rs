//! UDP handshake and client socket setup.

use super::*;
use tokio::time::Instant;

pub(super) async fn connect_hub_udp(
    setup: ClientSetup,
    remote: SocketAddr,
    appearance: Appearance,
) -> io::Result<HubClient> {
    connect_hub_udp_inner(
        setup,
        remote,
        appearance,
        |sock, buf, dst| sock.try_send_to(buf, dst),
        HubUdpFlowRecoveryConfig::default(),
    )
    .await
}

pub(super) async fn connect_hub_udp_inner<S>(
    setup: ClientSetup,
    remote: SocketAddr,
    appearance: Appearance,
    send_wire: S,
    recovery_cfg: HubUdpFlowRecoveryConfig,
) -> io::Result<HubClient>
where
    S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize> + Send + 'static,
{
    let (socket, protect_socket) = setup.udp(remote).await?;
    let layer = setup.layer;
    let overall_deadline = setup.budget.end;
    let client_cid = u64::from_be_bytes(random_bytes::<8>()?).max(1);
    let client_ssrc = u32::from_be_bytes(random_bytes::<4>()?).max(1);

    let mut identifiers = [0u8; 12];
    identifiers[..8].copy_from_slice(&client_cid.to_be_bytes());
    identifiers[8..].copy_from_slice(&client_ssrc.to_be_bytes());
    let started = setup.budget.started;
    let (mut exchange, m1_body) = setup.datagram(Some(identifiers))?;
    const HUB_UDP_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_UDP_RETRY_MAX: Duration = Duration::from_secs(2);

    let hs_send_cover = cover_for_session(appearance, client_cid, 0, client_ssrc, 0)?;
    let mut wire_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let n1 = hs_send_cover
        .encode(
            PacketMeta {
                phase: CoverPhase::Handshake,
                packet_number: CoverPacketNumber(1),
                media_timestamp: MediaTimestamp(1),
            },
            &m1_body,
            &mut wire_buf,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let m1_wire = wire_buf[..n1].to_vec();

    // Stage 0 (stun-like only): best-effort 1-RTT bare RFC 8489 STUN Binding exchange
    // (`0x0001` -> `0x0101` with `XOR-MAPPED-ADDRESS` + `FINGERPRINT`) before Noise M1.
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    if appearance == Appearance::StunLike
        && let Ok(txid) = random_bytes::<12>()
    {
        let mut probe = [0u8; l2tunnel_cover::stun::BARE_REQUEST_BYTES];
        if let Ok(pn) = l2tunnel_cover::stun::encode_bare_binding_request(txid, &mut probe)
            && socket.send_to(&probe[..pn], remote).await.is_ok()
        {
            let probe_wait = Duration::from_millis(350)
                .min(overall_deadline.saturating_duration_since(Instant::now()));
            let probe_deadline = Instant::now() + probe_wait;
            loop {
                let rem = probe_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, socket.recv_from(&mut rx_buf)).await {
                    Ok(Ok((rn, _)))
                        if l2tunnel_cover::stun::decode_message(&rx_buf[..rn]).is_ok_and(|d| {
                            d.has_fingerprint
                                && d.msg_type == l2tunnel_cover::stun::MSG_BINDING_RESPONSE
                                && d.transaction_id == txid
                        }) =>
                    {
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    _ => break,
                }
            }
        }
    }

    // Stage 1: M1 -> M2 with bounded deadline-driven retries.
    let mut m1_attempts: u32 = 0;
    let mut retry_delay = HUB_UDP_RETRY_INITIAL;
    let (assigned, cconf_body) = 'm2_exchange: loop {
        let now = Instant::now();
        if now >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub UDP handshake failed at stage=m2_wait (remote={remote}, m1_attempts={m1_attempts}, elapsed_ms={})",
                    started.elapsed().as_millis()
                ),
            ));
        }
        m1_attempts = m1_attempts.saturating_add(1);
        socket.send_to(&m1_wire, remote).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("hub UDP handshake failed at stage=m1_send (remote={remote}, attempt={m1_attempts}): {e}"),
            )
        })?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((n2, _))) => {
                    let Some(peek2) = peek_udp_cover(&rx_buf[..n2]) else {
                        continue;
                    };
                    let Ok(hs_recv_cover) = cover_for_session(
                        appearance,
                        client_cid,
                        peek2.src_cid.unwrap_or(0),
                        client_ssrc,
                        peek2.ssrc.unwrap_or(0),
                    ) else {
                        continue;
                    };
                    let Ok(dec2) = hs_recv_cover.decode(&rx_buf[..n2]) else {
                        continue;
                    };
                    let Some(payload) = exchange.reply(HUB_MSG_M2, dec2.protected) else {
                        continue;
                    };
                    break 'm2_exchange exchange.datagram_response(payload)?;
                }
                Ok(Err(e)) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("hub UDP handshake failed at stage=m2_wait (remote={remote}): {e}"),
                    ));
                }
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_UDP_RETRY_MAX);
    };

    let sess_cover = cover_for_session(
        appearance,
        client_cid,
        assigned.assigned_cid.0,
        assigned.assigned_ssrc.0,
        assigned.assigned_ssrc.0,
    )?;
    let nc = sess_cover
        .encode(
            PacketMeta {
                phase: CoverPhase::Handshake,
                packet_number: CoverPacketNumber(2),
                media_timestamp: MediaTimestamp(2),
            },
            &cconf_body,
            &mut wire_buf,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let cconf_wire = wire_buf[..nc].to_vec();

    // Stage 2: C_CONF -> S_CONF with bounded deadline-driven retries (recovers dropped C_CONF or S_CONF).
    let mut cconf_attempts: u32 = 0;
    let mut retry_delay = HUB_UDP_RETRY_INITIAL;
    let Established {
        assigned,
        mut pipeline,
        crypto,
    } = 'sconf_exchange: loop {
        let now = Instant::now();
        if now >= overall_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "hub UDP handshake failed at stage=s_conf_wait (remote={remote}, c_conf_attempts={cconf_attempts}, elapsed_ms={})",
                    started.elapsed().as_millis()
                ),
            ));
        }
        cconf_attempts = cconf_attempts.saturating_add(1);
        socket.send_to(&cconf_wire, remote).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("hub UDP handshake failed at stage=c_conf_send (remote={remote}, attempt={cconf_attempts}): {e}"),
            )
        })?;
        let step_deadline = (Instant::now() + retry_delay).min(overall_deadline);
        loop {
            let remaining = step_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
                Ok(Ok((ns, _))) => {
                    let Ok(decs) = sess_cover.decode(&rx_buf[..ns]) else {
                        continue;
                    };
                    let Some(payload) = exchange.reply(HUB_MSG_S_CONF, decs.protected) else {
                        continue;
                    };
                    break 'sconf_exchange exchange.finish(assigned, payload)?;
                }
                Ok(Err(e)) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "hub UDP handshake failed at stage=s_conf_wait (remote={remote}): {e}"
                        ),
                    ));
                }
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_UDP_RETRY_MAX);
    };

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
    let task_telemetry = telemetry.clone();
    let server_cid = assigned.assigned_cid.0;
    let server_ssrc = assigned.assigned_ssrc.0;

    let task = tokio::spawn(async move {
        let _ = session_runner::run_udp_client_session_with_sender(
            socket,
            remote,
            sess_cover,
            client_cid,
            server_cid,
            server_ssrc,
            pipeline,
            crypto,
            vport,
            |app, lcid, pcid, ssrc_val| cover_for_session(app, lcid, pcid, ssrc_val, ssrc_val).ok(),
            protect_socket,
            send_wire,
            recovery_cfg,
            task_telemetry,
            cmd_rx,
            shutdown_rx,
        )
        .await;
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        active_carrier_for_appearance(appearance),
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}
