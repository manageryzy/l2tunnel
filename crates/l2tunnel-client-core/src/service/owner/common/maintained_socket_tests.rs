//! Linux socket lifecycle evidence, separate from same-four-tuple TLS reconnection.
use super::{OuterRetries, remaining, tls_client_socket, tls_error, transport_error};
use std::io::{self, BufRead};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::Instant;

#[tokio::test]
async fn maintained_outer_recovers_refused_connect_and_early_tls_close() -> io::Result<()> {
    use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls, SessionConfig};

    let name = "common.l2tunnel.internal";
    let cert =
        rcgen::generate_simple_self_signed(vec![name.to_owned()]).map_err(io::Error::other)?;
    let chain = [cert.cert.der().to_vec()];
    let client = ClientTls::from_der_roots(&chain).map_err(tls_error)?;
    let server =
        ServerTls::from_der(&chain, &cert.signing_key.serialize_der()).map_err(tls_error)?;
    let key = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8().map_err(tls_error)?)
        .map_err(tls_error)?;
    let members = MemberAllowlist::new(&[key.public_key()]).map_err(tls_error)?;
    let config = SessionConfig {
        layer: l2tunnel_device::PacketLayer::Ip,
        digest: l2tunnel_core::ConfigDigest([3; 32]),
    };

    // Reserve the destination without listening until the first refused SYN.
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let socket = TcpSocket::new_v4()?;
    socket.bind(bind)?;
    let address = socket.local_addr()?;
    let ready = tokio::sync::Notify::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let accept = async {
        ready.notified().await;
        let listener = socket.listen(4)?;
        // The first listener closes during ClientHello. The replacement must
        // perform actual TLS and verify the expected member before returning.
        let (mut first, _) = listener.accept().await?;
        first.read_exact(&mut [0; 1]).await?;
        first.shutdown().await?;
        drop(first);
        let (tcp, _) = listener.accept().await?;
        l2tunnel_auth::server_accept_io(tcp, &server, &members, config, remaining(deadline)?)
            .await
            .map_err(tls_error)
    };
    let mut retries = OuterRetries::default();
    let connect = retries.open(
        deadline,
        || ready.notify_one(),
        || async {
            let socket = tls_client_socket(bind)?;
            socket.bind(bind)?;
            let stream = socket.connect(address).await.map_err(transport_error)?;
            l2tunnel_auth::client_connect_io(
                stream,
                &client,
                name,
                &key,
                config,
                remaining(deadline)?,
            )
            .await
            .map_err(tls_error)
        },
    );
    let (peer, local) =
        tokio::time::timeout_at(deadline, async { tokio::try_join!(accept, connect) })
            .await
            .map_err(io::Error::other)??;
    assert_eq!(retries.used, 2);
    assert_eq!(peer.info().session_id, local.info().session_id);
    assert_eq!(peer.info().member, key.public_key());
    Ok(())
}

#[tokio::test]
async fn maintained_outer_https_early_close_reopens_and_verifies_membership() -> io::Result<()> {
    use l2tunnel_auth::{MemberAllowlist, MemberKey, SessionConfig};
    use l2tunnel_https::{
        ClientTls, Config, Duplex, ServerName, ServerTls, client_full, server_full,
    };

    let host = "common.l2tunnel.internal";
    let cert =
        rcgen::generate_simple_self_signed(vec![host.to_owned()]).map_err(io::Error::other)?;
    let chain = [cert.cert.der().to_vec()];
    let client = ClientTls::from_der_roots(&chain)?;
    let server = ServerTls::from_der(&chain, &cert.signing_key.serialize_der())?;
    let key = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8().map_err(tls_error)?)
        .map_err(tls_error)?;
    let members = MemberAllowlist::new(&[key.public_key()]).map_err(tls_error)?;
    let config = Config::new(
        host,
        "/stream",
        SessionConfig {
            layer: l2tunnel_device::PacketLayer::Ip,
            digest: l2tunnel_core::ConfigDigest([4; 32]),
        },
        Duplex::Full,
        16_384,
        Duration::from_secs(1),
        Duration::from_secs(10),
    )?;
    let name = ServerName::try_from(host).map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut retries = OuterRetries::default();
    let mut first = true;
    let (local, peer) = retries
        .open(
            deadline,
            || {},
            || {
                let (a, b) = tokio::io::duplex(65536);
                let connect = client_full(a, &client, name.clone(), &key, config.clone(), deadline);
                let accept = server_full(b, &server, &members, config.clone(), deadline);
                let interrupt = std::mem::take(&mut first);
                async move {
                    if interrupt {
                        // Close the first transport before it can return a TLS proof.
                        drop(accept);
                        return match connect.await {
                            Err(error) => Err(transport_error(error)),
                            Ok(_) => Err(io::Error::other("HTTPS accepted a closed transport")),
                        };
                    }
                    tokio::try_join!(connect, accept)
                }
            },
        )
        .await?;
    assert_eq!(retries.used, 1);
    let (_, local) = local.into_full_stream()?;
    let (_, peer) = peer.into_full_stream()?;
    assert_eq!(peer.session_id, local.session_id);
    assert_eq!(peer.member, key.public_key());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn maintained_outer_retries_only_typed_interruptions_within_original_budget() -> io::Result<()>
{
    use io::ErrorKind::*;
    use l2tunnel_auth::Error;

    let start = Instant::now();
    let deadline = start + Duration::from_secs(2);
    let mut retries = OuterRetries::default();
    for error in [
        tls_error(Error::MemberDenied),
        tls_error(Error::BindingMismatch),
        tls_error(Error::InvalidProof),
        tls_error(Error::Io(InvalidData.into())),
        transport_error(PermissionDenied.into()),
        transport_error(InvalidInput.into()),
        // Local socket or protector errors have no transport marker.
        io::Error::from(ConnectionRefused),
    ] {
        let mut first = Some(error);
        let result = retries
            .open(
                deadline,
                || {},
                || std::future::ready(first.take().map_or(Ok(()), Err)),
            )
            .await;
        assert!(result.is_err());
    }
    assert_eq!(retries.used, 0);
    let disconnect = || std::future::ready(Err::<(), _>(transport_error(ConnectionReset.into())));
    let result = retries
        .open(start + Duration::from_millis(90), || {}, disconnect)
        .await;
    assert_eq!(result.err().map(|e| e.kind()), Some(ConnectionReset));
    assert_eq!(Instant::now(), start);
    let result = retries.open(deadline, || {}, disconnect).await;
    assert_eq!(result.err().map(|e| e.kind()), Some(ConnectionReset));
    assert_eq!(retries.used, 4);
    let end = Instant::now();
    assert!(end < deadline);
    assert!(retries.open(deadline, || {}, disconnect).await.is_err());
    assert_eq!(Instant::now(), end);
    Ok(())
}

fn proc_address(address: SocketAddr) -> io::Result<String> {
    let SocketAddr::V4(address) = address else {
        return Err(io::Error::other("TIME_WAIT fixture requires IPv4"));
    };
    Ok(format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(address.ip().octets()),
        address.port(),
    ))
}

fn exact_tuple_state(local: SocketAddr, peer: SocketAddr) -> io::Result<Option<String>> {
    let local = proc_address(local)?;
    let peer = proc_address(peer)?;
    let table = std::io::BufReader::new(std::fs::File::open("/proc/net/tcp")?);
    for line in table.lines() {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        let _ = fields.next();
        if fields.next() == Some(local.as_str()) && fields.next() == Some(peer.as_str()) {
            return Ok(fields.next().map(str::to_owned));
        }
    }
    Ok(None)
}

#[tokio::test]
async fn tls_client_socket_rebinds_proven_time_wait_without_claiming_same_tuple_connect()
-> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let peer = listener.local_addr()?;
        let socket = tls_client_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let local = socket.local_addr()?;
        let mut client = socket.connect(peer).await?;
        let (mut server, observed_client) = listener.accept().await?;
        assert_eq!(observed_client, local);

        // Client FIN is observed before the server sends its FIN. Both reads
        // consume EOF, so dropping these owners does not discard unread data.
        client.shutdown().await?;
        assert_eq!(server.read(&mut [0; 1]).await?, 0);
        server.shutdown().await?;
        assert_eq!(client.read(&mut [0; 1]).await?, 0);
        drop(client);
        drop(server);
        assert_eq!(exact_tuple_state(local, peer)?.as_deref(), Some("06"));

        // This comparison isolates bind reuse while the exact original tuple
        // remains in TIME_WAIT. No sleep, retry, or kernel policy change is used.
        let no_reuse = TcpSocket::new_v4()?;
        assert_eq!(
            no_reuse.bind(local).err().map(|error| error.kind()),
            Some(io::ErrorKind::AddrInUse),
        );
        let replacement = tls_client_socket(local)?;
        replacement.bind(local)?;
        assert_eq!(replacement.local_addr()?, local);
        assert_eq!(exact_tuple_state(local, peer)?.as_deref(), Some("06"));

        // Reusing a bound client port does not permit taking a live listener's
        // address. An actual same-four-tuple connect/TLS result remains covered
        // separately by the shared-service reconnect fixture.
        let occupied = tls_client_socket(peer)?;
        assert_eq!(
            occupied.bind(peer).err().map(|error| error.kind()),
            Some(io::ErrorKind::AddrInUse),
        );
        Ok(())
    })
    .await
    .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
}
