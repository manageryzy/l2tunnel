//! TLS stream, fragmented stream and negotiated packet setup.

use super::*;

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
        .map_err(|error| match error {
            l2tunnel_auth::Error::Io(error) => deadline::handshake_error(error),
            other => io::Error::new(io::ErrorKind::PermissionDenied, format!("{other:?}")),
        })
    }
}

pub(super) async fn connect_hub_tcp(
    mut setup: ClientSetup,
    remote: SocketAddr,
    tcp_mss: Option<HubTcpMss>,
    tls: ClientTls,
    server_name: &str,
) -> io::Result<HubClient> {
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
