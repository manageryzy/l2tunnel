//! HTTPS client setup.

use super::*;

pub(super) async fn connect_hub_https(
    mut setup: ClientSetup,
    remote: SocketAddr,
    tcp_mss: Option<HubTcpMss>,
    tls: l2tunnel_https::ClientTls,
    server_name: &str,
    authority: &str,
    path: &str,
) -> io::Result<HubClient> {
    setup.disable_capsule();
    let layer = setup.layer;
    let tcp = setup.tcp(remote, tcp_mss).await?;
    let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(&tcp, HUB_TCP_NOTSENT_LOWAT);

    let member = setup.member()?;
    let h2_cfg = build_hub_https_config(layer, authority, path)?;
    let verify_name = l2tunnel_https::ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPS server_name"))?;
    let setup_deadline = setup.budget.end;
    let sess = l2tunnel_https::client_full(tcp, &tls, verify_name, &member, h2_cfg, setup_deadline)
        .await
        .map_err(deadline::handshake_error)?;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let session_id = SessionId(info.session_id);

    setup
        .stream(&mut h2_io, session_id)
        .await?
        .launch_stream(h2_io)
}
