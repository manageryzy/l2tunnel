//! Ordinary client sockets. QUIC keeps its own source-port selection.

use super::*;

impl ClientSetup {
    pub(super) async fn tcp(
        &self,
        remote: SocketAddr,
        tcp_mss: Option<HubTcpMss>,
    ) -> io::Result<TcpStream> {
        dial_tcp(
            remote,
            tcp_mss,
            #[cfg(unix)]
            &self.protector,
            Some(self.budget),
        )
        .await
    }

    pub(super) async fn udp(
        &self,
        remote: SocketAddr,
    ) -> io::Result<(UdpSocket, impl Fn(&UdpSocket) -> io::Result<()> + use<>)> {
        let bind = if remote.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        tune_udp_socket_buffers(&socket, HUB_CLIENT_UDP_RCVBUF, HUB_CLIENT_UDP_SNDBUF);
        #[cfg(unix)]
        let protect = {
            let protector = self.protector.clone();
            move |sock: &UdpSocket| apply_protector(&protector, sock)
        };
        #[cfg(not(unix))]
        let protect = |_: &UdpSocket| Ok(());
        protect(&socket)?;
        self.budget.remaining()?;
        Ok((socket, protect))
    }
}

/// Keep MSS, pre-connect protection and tuning identical on a replacement socket.
/// The bundle supervisor owns deadlines for replacements.
pub(super) async fn dial_tcp(
    remote: SocketAddr,
    tcp_mss: Option<HubTcpMss>,
    #[cfg(unix)] protector: &MaybeProtector,
    budget: Option<Budget>,
) -> io::Result<TcpStream> {
    let socket = if remote.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    apply_protector(protector, &socket)?;
    // TCP advertises MSS in the SYN. Applying this after connect is too late.
    if let Some(mss) = tcp_mss {
        #[cfg(target_os = "linux")]
        socket2::SockRef::from(&socket).set_tcp_mss(u32::from(mss.bytes()))?;
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("tcp_mss={} requires Linux", mss.bytes()),
        ));
    }
    if let Some(budget) = budget {
        budget.remaining()?;
    }
    let tcp = socket
        .connect(remote)
        .await
        .map_err(deadline::connect_error)?;
    tune_tcp_stream(&tcp);
    Ok(tcp)
}
