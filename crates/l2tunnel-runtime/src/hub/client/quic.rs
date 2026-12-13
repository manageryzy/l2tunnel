//! QUIC client connection and session setup.

use super::*;

pub(super) async fn connect_hub_quic(
    setup: ClientSetup,
    remote: SocketAddr,
    qcfg: QuicClientConfig,
    server_name: &str,
) -> io::Result<HubClient> {
    let (std_sock, _sport_le_dport) =
        l2tunnel_quic::bind_client_udp_for_remote(remote, qcfg.prefer_low_sport())?;
    tune_udp_socket_buffers(&std_sock, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
    #[cfg(unix)]
    apply_protector(&setup.protector, &std_sock)?;
    let endpoint = QuicClientEndpoint::from_std_socket(std_sock, &qcfg)
        .map_err(|e| io::Error::other(format!("hub QUIC client bind: {e}")))?;
    let layer = setup.layer;
    let member = setup.member()?;
    let session_cfg = setup.session_config();
    let conn = endpoint
        .connect(remote, server_name, &member, session_cfg)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e}")))?;
    let session_id = SessionId(conn.info().session_id);
    let (mut control, dg_tx, dg_rx) = conn.into_parts();

    let Established {
        assigned,
        mut pipeline,
        crypto,
    } = setup.stream(&mut control, session_id).await?;
    let negotiated = assigned.negotiated;
    let (vport, port_handle) = virtual_port_pair(layer, HUB_PORT_QUEUE_CAPACITY)?;
    let deliver = vport.client_delivery();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel::<HubClientCommand>(32);
    let telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &vport);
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
                deliver,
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
                deliver,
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
