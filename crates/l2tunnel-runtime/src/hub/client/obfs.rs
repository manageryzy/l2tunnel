//! Obfuscated UDP client setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_udp_obfs(
    layer: PacketLayer,
    remote: SocketAddr,
    key: Zeroizing<[u8; 32]>,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let obfs = Arc::new(
        l2tunnel_security::udp_obfs::UdpObfs::new(&key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?,
    );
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
            carrier: [0x66; 32],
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

    const RETRY_INITIAL: Duration = Duration::from_millis(250);
    const RETRY_MAX: Duration = Duration::from_secs(2);
    let overall_deadline = Instant::now() + handshake_timeout;
    let mut rx_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut open_buf = vec![0u8; MAX_HUB_DATAGRAM];
    let mut retry_delay = RETRY_INITIAL;

    let assigned = 'm2_exchange: loop {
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
                    if body.len() < 21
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
                                format!("hub udp-obfs m2 auth failed: {e:?}"),
                            )
                        })?;
                    let info =
                        AssignedDebugInfo::decode(initiator.response_metadata()).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("hub udp-obfs m2 metadata failed: {e:?}"),
                            )
                        })?;
                    break 'm2_exchange info;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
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

    retry_delay = RETRY_INITIAL;
    'sconf_exchange: loop {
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
                    if body.len() < 21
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
                                format!("hub udp-obfs s_conf auth failed: {e:?}"),
                            )
                        })?;
                    break 'sconf_exchange;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        retry_delay = retry_delay.saturating_mul(2).min(RETRY_MAX);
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

    let task = tokio::spawn(async move {
        session_runner::run_udp_obfs_client_session(
            socket,
            remote,
            obfs,
            server_cid,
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
        ActiveCarrier::UdpObfs,
        remote,
        telemetry,
        cmd_tx,
        true,
        shutdown_tx,
        task,
    ))
}
