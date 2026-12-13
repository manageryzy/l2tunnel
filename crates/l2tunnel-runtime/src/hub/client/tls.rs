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
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))
    }
}

pub(super) async fn connect_hub_tcp(
    mut setup: ClientSetup,
    remote: SocketAddr,
    tls: ClientTls,
    server_name: &str,
) -> io::Result<HubClient> {
    let tcp = setup.tcp(remote).await?;
    let layer = setup.layer;
    if tls.fragment_hello() {
        setup.disable_capsule();
        let tcp = l2tunnel_auth::fragment::FragmentingIo::new(tcp, true);
        let mut io = setup.authenticate(tcp, &tls, server_name).await?;
        let session = SessionId(io.info().session_id);
        return setup.stream(&mut io, session).await?.launch_stream(
            layer,
            remote,
            ActiveCarrier::TcpTls,
            io,
        );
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
        let Established {
            assigned,
            mut pipeline,
            crypto,
        } = established;
        let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
        let deliver = vport.client_delivery();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
        let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
        let task_telemetry = telemetry.clone();
        rc.observe_handshake_seq();
        tcp_capsule::silence_authenticated_tcp(&tls_io)?;
        // Emit one immediate KeepalivePing raw capsule so the server observes our first
        // authenticated raw packet within 1 RTT and immediately silences its TcpStream too.
        pipeline.queue_control(&session_pipeline::HubControlMsg::KeepalivePing {
            seq: 1,
            tx_micros: 0,
        });
        let (local_v4, remote_v4, seq, ack, raw_sock, pkt_rx, reader_task) =
            rc.into_reader(shutdown_rx.clone());
        let held_tls = tls_io;
        let task = tokio::spawn(async move {
            session_runner::run_fake_tcp_packet_session(
                local_v4,
                remote_v4,
                seq,
                ack,
                true,
                pipeline,
                crypto,
                vport,
                pkt_rx,
                move |pkt| raw_sock.send_to(pkt, remote_v4).map(|_| ()),
                deliver,
                task_telemetry,
                Some(cmd_rx),
                shutdown_rx,
                None,
                None,
            )
            .await;
            reader_task.abort();
            drop(held_tls);
        });
        return Ok(HubClient::from_parts(
            assigned,
            port_handle,
            ActiveCarrier::TcpTls,
            remote,
            telemetry,
            cmd_tx,
            false,
            shutdown_tx,
            task,
        ));
    }
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    established.launch_stream(layer, remote, ActiveCarrier::TcpTls, tls_io)
}

impl Established {
    pub(super) fn launch_stream<S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
        self,
        layer: PacketLayer,
        remote: SocketAddr,
        carrier: ActiveCarrier,
        io: S,
    ) -> io::Result<HubClient> {
        let Self {
            assigned,
            mut pipeline,
            crypto,
        } = self;
        let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
        let deliver = vport.client_delivery();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
        let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
        let task_telemetry = telemetry.clone();
        let (reader, writer) = tokio::io::split(io);
        let task = tokio::spawn(async move {
            session_runner::run_stream_session(
                reader,
                writer,
                pipeline,
                crypto,
                vport,
                deliver,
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
            carrier,
            remote,
            telemetry,
            cmd_tx,
            false,
            shutdown_tx,
            task,
        ))
    }
}
