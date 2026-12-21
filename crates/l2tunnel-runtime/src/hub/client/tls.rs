//! TLS stream, fragmented stream and negotiated packet setup.

use super::*;

fn auth_error(error: l2tunnel_auth::Error) -> io::Error {
    match error {
        l2tunnel_auth::Error::Io(error) => deadline::handshake_error(error),
        other => io::Error::new(io::ErrorKind::PermissionDenied, format!("{other:?}")),
    }
}

impl ClientSetup {
    pub async fn authenticate<S: AsyncReadExt + AsyncWriteExt + Unpin>(
        &self,
        io: S,
        tls: &ClientTls,
        server_name: &str,
    ) -> io::Result<l2tunnel_auth::AuthenticatedIo<S>> {
        client_connect_io(
            io,
            tls,
            server_name,
            &self.member()?,
            self.session_config(),
            self.budget.remaining()?,
        )
        .await
        .map_err(auth_error)
    }
}

pub(super) async fn connect_hub_tcp(
    mut setup: ClientSetup,
    remote: SocketAddr,
    tcp_mss: Option<HubTcpMss>,
    tls: ClientTls,
    server_name: &str,
    width: Option<crate::bundle::Width>,
) -> io::Result<HubClient> {
    if let Some(lanes) = crate::bundle::resolve(width)? {
        return connect_bundle(setup, remote, tcp_mss, tls, server_name, lanes).await;
    }
    let tcp = setup.tcp(remote, tcp_mss).await?;
    if tls.fragment_hello() {
        setup.disable_capsule();
        let tcp = l2tunnel_auth::fragment::FragmentingIo::new(tcp, true);
        let mut io = setup.authenticate(tcp, &tls, server_name).await?;
        let session = SessionId(io.info().session_id);
        return setup.stream(&mut io, session).await?.launch_stream(io);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let raw_client = if setup
        .offer
        .is_some_and(|o| o.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE != 0)
    {
        tcp.local_addr().ok().and_then(|local| {
            tcp_capsule::TcpCapsuleClientRaw::try_open(local, remote, &setup.protector)
        })
    } else {
        None
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if raw_client.is_some() {
        use std::os::fd::AsFd;
        setup.clamp_mtu(l2tunnel_platform_linux::query_socket_ip_mtu(tcp.as_fd()).ok());
    } else {
        setup.disable_capsule();
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    setup.disable_capsule();

    let mut tls_io = setup.authenticate(tcp, &tls, server_name).await?;
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    let session_id = SessionId(tls_io.info().session_id);
    let established = setup.stream(&mut tls_io, session_id).await?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if established
        .assigned
        .negotiated
        .is_some_and(|n| n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE != 0)
        && let Some(mut rc) = raw_client
    {
        rc.observe_handshake_seq();
        tcp_capsule::silence_authenticated_tcp(&tls_io)?;
        // Emit one immediate KeepalivePing raw capsule so the server observes our first
        // authenticated raw packet within 1 RTT and immediately silences its TcpStream too.
        return established.launch(move |mut lane| async move {
            let deliver = lane.vport.client_delivery();
            lane.pipeline
                .queue_control(&session_pipeline::HubControlMsg::KeepalivePing {
                    seq: 1,
                    tx_micros: 0,
                });
            let (local_v4, remote_v4, seq, ack, raw_sock, pkt_rx, reader_task) =
                rc.into_reader(lane.shutdown.clone());
            let held_tls = tls_io;
            session_runner::run_fake_tcp_packet_session(
                local_v4,
                remote_v4,
                seq,
                ack,
                true,
                lane.pipeline,
                lane.crypto,
                lane.vport,
                pkt_rx,
                move |pkt| raw_sock.send_to(pkt, remote_v4).map(|_| ()),
                deliver,
                lane.telemetry,
                Some(lane.commands),
                lane.shutdown,
                None,
                None,
            )
            .await;
            reader_task.abort();
            drop(held_tls);
        });
    }
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    established.launch_stream(tls_io)
}

fn bundle_config(
    layer: PacketLayer,
    lanes: usize,
    fragment_hello: bool,
    offer: Option<HubClientOffer>,
    require_offer: bool,
) -> io::Result<SessionConfig> {
    if require_offer && offer.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP bundles require a Hub v2 transport offer",
        ));
    }
    if fragment_hello
        || offer.is_some_and(|offer| {
            offer.lane_role != HubLaneRole::FullDuplex
                || offer.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE != 0
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Hub bundles require full-duplex TCP/TLS, tcp_raw_capsule=off and no ClientHello fragmentation",
        ));
    }
    bundle_tls_config(layer, lanes)
}

/// One authenticated parent and one Noise session, regardless of physical lane count.
async fn connect_bundle(
    setup: ClientSetup,
    remote: SocketAddr,
    tcp_mss: Option<HubTcpMss>,
    tls: ClientTls,
    server_name: &str,
    lanes: usize,
) -> io::Result<HubClient> {
    let config = bundle_config(
        setup.layer,
        lanes,
        tls.fragment_hello(),
        setup.offer,
        setup.require_bundle_offer,
    )?;
    let member = Arc::new(setup.member()?);
    let server_name: Arc<str> = server_name.into();
    #[cfg(unix)]
    let protector = setup.protector.clone();
    let timeout = setup.budget.end.duration_since(setup.budget.started);
    // The enclosing Budget::connect bounds the entire first setup. Rejoins
    // reuse its duration, never its already expired absolute deadline.
    let dial = move || {
        let tls = tls.clone();
        let server_name = Arc::clone(&server_name);
        let member = Arc::clone(&member);
        #[cfg(unix)]
        let protector = protector.clone();
        async move {
            let tcp = socket::dial_tcp(
                remote,
                tcp_mss,
                #[cfg(unix)]
                &protector,
                None,
            )
            .await?;
            let io = client_connect_io(tcp, &tls, &server_name, &member, config, timeout)
                .await
                .map_err(auth_error)?;
            let _ = io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
            Ok::<_, io::Error>(io)
        }
    };
    let first = dial().await?;
    let session = SessionId(first.info().session_id);
    let mut bundle = crate::bundle::connect(first, lanes, dial)
        .await
        .map_err(deadline::handshake_error)?;
    let established = setup.stream(&mut bundle, session).await?;
    let monitor = bundle.monitor();
    let mut client = established.launch(move |lane| {
        let deliver = lane.vport.client_delivery();
        session_runner::run_bundle_session(
            bundle,
            lane.pipeline,
            lane.crypto,
            lane.vport,
            deliver,
            lane.telemetry,
            Some(lane.commands),
            lane.shutdown,
            None,
        )
    })?;
    client.primary.bundle = Some(monitor);
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_profile_binds_lane_count_and_requires_standard_tls() -> io::Result<()> {
        let profile =
            |n, fragmented, offer| bundle_config(PacketLayer::Ip, n, fragmented, offer, false);
        let dual = profile(2, false, None)?;
        let four = profile(4, false, None)?;
        assert_ne!(dual.digest, four.digest);
        assert_ne!(dual.digest, ConfigDigest([0x42; 32]));
        assert_ne!(four.digest, ConfigDigest([0x42; 32]));
        for invalid in [0, 1, 3, 5, usize::MAX] {
            assert!(profile(invalid, false, None).is_err());
        }
        assert!(profile(2, true, None).is_err());
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        assert_eq!(profile(2, false, Some(offer))?, dual);
        for (width, expected) in [(2, dual), (4, four)] {
            assert!(bundle_config(PacketLayer::Ip, width, false, None, true).is_err());
            assert_eq!(
                bundle_config(PacketLayer::Ip, width, false, Some(offer), true)?,
                expected
            );
        }
        offer.capabilities |= l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        assert!(profile(2, false, Some(offer)).is_err());
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        for role in [HubLaneRole::PairedUplink, HubLaneRole::PairedDownlink] {
            offer.lane_role = role;
            assert!(profile(2, false, Some(offer)).is_err());
        }
        Ok(())
    }

    #[test]
    fn explicit_bundle_rejects_legacy_or_incompatible_assignment() -> io::Result<()> {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
        offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        let mut profile = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::TcpTls,
            None,
        )
        .ok_or_else(|| io::Error::other("TLS negotiation"))?;
        validate_bundle_assignment(Some(profile))?;
        assert!(validate_bundle_assignment(None).is_err());
        profile.capabilities |= l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        assert!(validate_bundle_assignment(Some(profile)).is_err());
        profile.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        for role in [HubLaneRole::PairedUplink, HubLaneRole::PairedDownlink] {
            profile.lane_role = role;
            assert!(validate_bundle_assignment(Some(profile)).is_err());
        }
        Ok(())
    }
}
