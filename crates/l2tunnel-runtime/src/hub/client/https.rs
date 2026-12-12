//! HTTPS client setup.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_hub_https(
    layer: PacketLayer,
    remote: SocketAddr,
    tls: l2tunnel_https::ClientTls,
    server_name: &str,
    authority: &str,
    path: &str,
    noise_profile: NoiseProfile,
    client_noise_secret: Zeroizing<[u8; 32]>,
    server_noise_public: PeerKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    member_pkcs8: Zeroizing<Vec<u8>>,
    handshake_timeout: Duration,
    mut transport_offer: Option<HubClientOffer>,
    protector: MaybeProtector,
) -> io::Result<HubClient> {
    if let Some(offer) = transport_offer.as_mut() {
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
    }
    let tcp = {
        #[cfg(unix)]
        {
            if let Some(cb) = &protector {
                let sock = if remote.is_ipv6() {
                    tokio::net::TcpSocket::new_v6()?
                } else {
                    tokio::net::TcpSocket::new_v4()?
                };
                cb(std::os::fd::AsFd::as_fd(&sock))?;
                tokio::time::timeout(handshake_timeout, sock.connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                    })??
            } else {
                tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                    })??
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &protector;
            tokio::time::timeout(handshake_timeout, TcpStream::connect(remote))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "hub HTTPS connect timeout")
                })??
        }
    };
    tune_tcp_stream(&tcp);
    let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(&tcp, HUB_TCP_NOTSENT_LOWAT);

    let member = MemberKey::from_pkcs8(&member_pkcs8)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let h2_cfg = build_hub_https_config(layer, authority, path)?;
    let verify_name = l2tunnel_https::ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPS server_name"))?;
    let setup_deadline = tokio::time::Instant::now() + handshake_timeout;
    let sess = l2tunnel_https::client_full(tcp, &tls, verify_name, &member, h2_cfg, setup_deadline)
        .await?;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let session_id = SessionId(info.session_id);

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
    write_framed(&mut h2_io, &m1_buf[..f1.bytes]).await?;

    let m2 = read_framed(&mut h2_io, 512).await?;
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
    write_framed(&mut h2_io, &cconf_buf[..fc.bytes]).await?;

    let sconf = read_framed(&mut h2_io, 256).await?;
    initiator
        .read_confirmation(Time(140), &sconf)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let est = initiator
        .finish_with_confirmation(Time(150))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root = est.root;
    let negotiated = assigned.negotiated;
    let suite = negotiated.map_or(HubProtectionSuite::OuterTransportOnly, |n| n.protection);
    let crypto = HubDataCrypto::from_root(&mut root, suite)?;
    let pipeline = HubSessionPipeline::new_with_role(layer, negotiated, 0, true, 0)?;

    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let to_fabric = vport.to_fabric_sender();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::new(negotiated);
    let task_telemetry = telemetry.clone();
    let (reader, writer) = tokio::io::split(h2_io);
    let task = tokio::spawn(async move {
        session_runner::run_stream_session(
            reader,
            writer,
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
    });

    Ok(HubClient::from_parts(
        assigned,
        port_handle,
        ActiveCarrier::HttpsH2,
        remote,
        telemetry,
        cmd_tx,
        false,
        shutdown_tx,
        task,
    ))
}
