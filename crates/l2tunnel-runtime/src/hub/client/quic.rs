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
    // The separate IPv4 route lookup cannot represent a protected socket's route.
    #[cfg(target_os = "linux")]
    let udp_limit = if setup.protector.is_none() {
        observed_ipv4_route_mtu(remote).map(|mtu| mtu.saturating_sub(20 + 8))
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let udp_limit = None;
    let endpoint = QuicClientEndpoint::from_std_socket_with_udp_limit(std_sock, &qcfg, udp_limit)
        .map_err(|e| io::Error::other(format!("hub QUIC client bind: {e}")))?;
    let member = setup.member()?;
    let session_cfg = setup.session_config();
    let conn = endpoint
        .connect(remote, server_name, &member, session_cfg)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e}")))?;
    let session_id = SessionId(conn.info().session_id);
    let (mut control, dg_tx, dg_rx) = conn.into_parts();

    let established = setup.stream(&mut control, session_id).await?;
    let (ctrl_r, ctrl_w) = control.into_split();

    let negotiated = established.assigned.negotiated;
    established.launch(move |lane| async move {
        let deliver = lane.vport.client_delivery();
        if negotiated.is_some_and(|n| n.use_quic_datagram) {
            session_runner::run_quic_datagram_session(
                ctrl_r,
                ctrl_w,
                dg_tx,
                dg_rx,
                lane.pipeline,
                lane.crypto,
                lane.vport,
                deliver,
                lane.telemetry,
                Some(lane.commands),
                lane.shutdown,
                None,
            )
            .await;
        } else {
            session_runner::run_stream_session(
                ctrl_r,
                ctrl_w,
                lane.pipeline,
                lane.crypto,
                lane.vport,
                deliver,
                lane.telemetry,
                Some(lane.commands),
                lane.shutdown,
                None,
            )
            .await;
        }
    })
}
