//! OpenVPN-like client setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_openvpn(
    layer: PacketLayer,
    remote: SocketAddr,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().map_err(io::Error::other)?
    } else {
        "0.0.0.0:0".parse().map_err(io::Error::other)?
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    tune_udp_socket_buffers(&socket, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
    #[cfg(unix)]
    apply_protector(&protector, &socket)?;
    #[cfg(not(unix))]
    let _ = &protector;

    let session_id = SessionId(random_bytes::<16>()?);
    let client_sid = random_bytes::<8>()?;

    let local_secret = LocalSecret::new(Zeroizing::new(*client_noise_secret));
    let client_noise_pub = local_secret.public_key();
    let id_key = IdentityKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let transcript = member_transcript(session_id, client_noise_pub, server_noise_public);
    let sig = id_key
        .sign(&transcript)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut init_payload = Vec::with_capacity(
        96 + if transport_offer.is_some() {
            HUB_CLIENT_OFFER_V2_BYTES
        } else {
            0
        },
    );
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);
    if let Some(mut offer) = transport_offer {
        if let Some(mtu) = observed_ipv4_route_mtu(remote) {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
        if offer.timestamp_secs == 0 {
            offer.timestamp_secs = unix_now_secs();
            if offer.timestamp_secs != 0 {
                offer.handshake_salt = random_bytes::<8>()?;
            }
        }
        let encoded = offer.encode_wire().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        init_payload.extend_from_slice(&encoded);
    }

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x55; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        local_secret,
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    initiator
        .set_initiation_payload(&init_payload)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut m1_body = Vec::with_capacity(21 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);

    const HUB_OVPN_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_OVPN_RETRY_MAX: Duration = Duration::from_secs(2);
    const HUB_OVPN_RESET_WAIT: Duration = Duration::from_millis(200);
    let started = Instant::now();
    let overall_deadline = started + handshake_timeout;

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
    let (assigned, server_sid) = 'm2_exchange: loop {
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
                    if !valid_m2_op
                        || body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_M2
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_response(Time(120), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub OpenVPN-like m2 auth failed: {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                        })?;
                    break 'm2_exchange (info, sender_sid);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
    };

    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut cconf_body = Vec::with_capacity(21 + fc.bytes);
    cconf_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    cconf_body.push(HUB_MSG_C_CONF);
    cconf_body.extend_from_slice(&session_id.0);
    cconf_body.extend_from_slice(&cconf_buf[..fc.bytes]);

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
    'sconf_exchange: loop {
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
                    if opcode != openvpn_carrier::OVPN_OP_CONTROL
                        || body.len() < 21
                        || body[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || body[4] != HUB_MSG_S_CONF
                        || body[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_confirmation(Time(140), &body[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub OpenVPN-like s_conf auth failed: {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(HUB_OVPN_RETRY_MAX);
    }

    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let mut pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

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
            move |sock| {
                #[cfg(unix)]
                {
                    apply_protector(&protector, sock)
                }
                #[cfg(not(unix))]
                {
                    let _ = (&protector, sock);
                    Ok(())
                }
            },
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
