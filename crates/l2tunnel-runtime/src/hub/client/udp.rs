//! UDP handshake and client socket setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_udp(
    layer: PacketLayer,
    remote: SocketAddr,
    appearance: Appearance,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    connect_hub_udp_inner(
        layer,
        remote,
        appearance,
        noise_profile,
        client_noise_secret,
        server_noise_public,
        psk,
        member_pkcs8,
        handshake_timeout,
        transport_offer,
        protector,
        |sock, buf, dst| sock.try_send_to(buf, dst),
        HubUdpFlowRecoveryConfig::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_udp_inner<S>(
    layer: PacketLayer,
    remote: SocketAddr,
    appearance: Appearance,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
    send_wire: S,
    recovery_cfg: HubUdpFlowRecoveryConfig,
) -> io::Result<HubClient>
where
    S: FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize> + Send + 'static,
{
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
    let client_cid = u64::from_be_bytes(random_bytes::<8>()?).max(1);
    let client_ssrc = u32::from_be_bytes(random_bytes::<4>()?).max(1);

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
            carrier: [appearance as u8; 32],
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
    let mut m1_body = Vec::with_capacity(21 + 12 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&client_cid.to_be_bytes());
    m1_body.extend_from_slice(&client_ssrc.to_be_bytes());
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);

    const HUB_UDP_RETRY_INITIAL: Duration = Duration::from_millis(250);
    const HUB_UDP_RETRY_MAX: Duration = Duration::from_secs(2);

    let started = Instant::now();
    let overall_deadline = started + handshake_timeout;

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
    let assigned = 'm2_exchange: loop {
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
                    if dec2.protected.len() < 21
                        || dec2.protected[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || dec2.protected[4] != HUB_MSG_M2
                        || dec2.protected[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_response(Time(120), &dec2.protected[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub UDP handshake failed at stage=m2_auth (remote={remote}): {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("hub UDP handshake failed at stage=m2_metadata: {e:?}"),
                            )
                        })?;
                    break 'm2_exchange info;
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
    'sconf_exchange: loop {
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
                    if decs.protected.len() < 21
                        || decs.protected[0..4] != HUB_UDP_HANDSHAKE_MAGIC
                        || decs.protected[4] != HUB_MSG_S_CONF
                        || decs.protected[5..21] != session_id.0
                    {
                        continue;
                    }
                    initiator
                        .read_confirmation(Time(140), &decs.protected[21..])
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("hub UDP handshake failed at stage=s_conf_auth (remote={remote}): {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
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
