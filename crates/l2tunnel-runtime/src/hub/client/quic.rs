//! QUIC client connection and session setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_quic(
    layer: PacketLayer,
    remote: SocketAddr,
    qcfg: QuicClientConfig,
    server_name: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    let (std_sock, _sport_le_dport) =
        l2tunnel_quic::bind_client_udp_for_remote(remote, qcfg.prefer_low_sport())?;
    tune_udp_socket_buffers(&std_sock, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
    #[cfg(unix)]
    apply_protector(&protector, &std_sock)?;
    #[cfg(not(unix))]
    let _ = &protector;
    let endpoint = QuicClientEndpoint::from_std_socket(std_sock, &qcfg)
        .map_err(|e| io::Error::other(format!("hub QUIC client bind: {e}")))?;
    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let session_cfg = SessionConfig {
        layer,
        digest: ConfigDigest([0x42; 32]),
    };
    let conn = endpoint
        .connect(remote, server_name, &member, session_cfg)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e}")))?;
    let session_id = SessionId(conn.info().session_id);
    let (mut control, dg_tx, dg_rx) = conn.into_parts();

    let deadline = Time(
        100u64.saturating_add(u64::try_from(handshake_timeout.as_micros()).unwrap_or(10_000_000)),
    );
    let hub_cfg = HubConfig {
        profile: noise_profile,
        binding: HubBinding {
            session: session_id,
            configuration: [0x42; 32],
            carrier: [0x88; 32],
            outer: [0x24; 32],
        },
        deadline,
    };
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        hub_cfg,
        LocalSecret::new(Zeroizing::new(*client_noise_secret)),
        server_noise_public,
        psk.map(|p| Psk::new(Zeroizing::new(*p))),
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    if let Some(offer) = transport_offer {
        let encoded = offer.encode().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        initiator
            .set_initiation_payload(&encoded)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut control, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut control, 512).await?;
    initiator
        .read_response(Time(120), &m2)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let assigned = AssignedDebugInfo::decode(initiator.response_metadata())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    let policy_digest = policy_digest_from_metadata(initiator.response_metadata());
    initiator
        .set_policy_digest(policy_digest)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut cconf_buf = [0u8; 256];
    let fc = initiator
        .write_confirmation(Time(130), &mut cconf_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    write_framed(&mut control, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut control, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::ChaCha20Poly1305, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (ctrl_r, ctrl_w) = control.into_split();

    let task = tokio::spawn(async move {
        if negotiated.is_some_and(|n| n.use_quic_datagram) {
            session_runner::run_quic_datagram_session(
                ctrl_r,
                ctrl_w,
                dg_tx,
                dg_rx,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        } else {
            session_runner::run_stream_session(
                ctrl_r,
                ctrl_w,
                pipeline,
                crypto,
                vport,
                move |packet| {
                    let _ = to_fabric.try_send(packet);
                },
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
            )
            .await;
        }
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::Quic,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}
