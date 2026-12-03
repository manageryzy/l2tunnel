use super::*;
use l2tunnel_auth::{MemberAllowlist, MemberKey};
use l2tunnel_device::PacketLayer;
use rustls::pki_types::ServerName;
use std::{future::poll_fn, task::Poll};
use tokio::{
    io::duplex,
    time::{Instant, timeout},
};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn fixture() -> Result<(ClientTls, ServerTls, MemberKey, MemberAllowlist)> {
    let cert = rcgen::generate_simple_self_signed(vec!["lab.invalid".into()])?;
    let chain = vec![cert.cert.der().to_vec()];
    let member = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8()?)?;
    let members = MemberAllowlist::new(&[member.public_key()])?;
    Ok((
        ClientTls::from_der_roots(&chain)?,
        ServerTls::from_der(&chain, &cert.signing_key.serialize_der())?,
        member,
        members,
    ))
}
fn config(duplex: Duplex) -> io::Result<Config> {
    Config::new(
        "lab.invalid",
        "/stream",
        SessionConfig {
            layer: PacketLayer::Ip,
            digest: ConfigDigest([6; 32]),
        },
        duplex,
        16384,
        Duration::from_secs(2),
        Duration::from_secs(10),
    )
}
#[tokio::test]
async fn original_tls_http_full_half_exchange_exact_records() -> Result {
    for mode in [Duplex::Full, Duplex::Half] {
        for capacity in [256, 65536] {
            let (ct, st, key, members) = fixture()?;
            let config = config(mode)?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let name = ServerName::try_from("lab.invalid")?.to_owned();
            let (a, b) = duplex(capacity);
            let (c, d) = duplex(capacity);
            let (mut client, mut server) = if mode == Duplex::Full {
                let (c, s) = tokio::join!(
                    client_full(a, &ct, name, &key, config.clone(), deadline),
                    server_full(b, &st, &members, config, deadline)
                );
                (c?, s?)
            } else {
                let (c, s) = tokio::join!(
                    client_half([a, c], &ct, name, &key, config.clone(), deadline),
                    server_half([b, d], &st, &members, config, deadline)
                );
                (c?, s?)
            };
            assert_eq!(
                client.info().count(),
                if mode == Duplex::Full { 1 } else { 2 }
            );
            let first = vec![23; 16384];
            let second = vec![77; 12001];
            client.stage_record(&first)?;
            server.stage_record(&second)?;
            timeout(
                Duration::from_secs(3),
                poll_fn(|cx| {
                    for side in [&mut client, &mut server] {
                        if let Poll::Ready(result) = side.poll_progress(cx) {
                            result?;
                        }
                    }
                    if client.record().is_some() && server.record().is_some() {
                        Poll::Ready(Ok::<(), io::Error>(()))
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await??;
            assert_eq!(client.record(), Some(second.as_slice()));
            assert_eq!(server.record(), Some(first.as_slice()));
            assert!(
                client
                    .lanes
                    .as_ref()
                    .is_some_and(|l| l[client.receive_lane()].body.held == second.len() + 4)
            );
            client.consume_record()?;
            server.consume_record()?;
            assert_eq!(
                client
                    .lanes
                    .as_ref()
                    .map(|l| l[client.receive_lane()].body.held),
                Some(0)
            );
        }
    }
    Ok(())
}
#[tokio::test]
async fn wrong_certificate_name_or_configuration_drops_original_tls() -> Result {
    for wrong_name in [false, true] {
        let (ct, st, key, members) = fixture()?;
        let (a, b) = duplex(4096);
        let deadline = Instant::now() + Duration::from_secs(1);
        let client = config(Duplex::Full)?;
        let mut server = client.clone();
        if !wrong_name {
            server.session.digest = ConfigDigest([9; 32]);
        }
        let name = ServerName::try_from(if wrong_name {
            "wrong.invalid"
        } else {
            "lab.invalid"
        })?
        .to_owned();
        let (c, s) = tokio::join!(
            client_full(a, &ct, name, &key, client, deadline),
            server_full(b, &st, &members, server, deadline)
        );
        assert!(c.is_err());
        assert!(s.is_err());
    }
    Ok(())
}
#[tokio::test]
async fn expired_deadline_and_invalid_configuration_never_poll_input() -> Result {
    struct Never;
    impl AsyncRead for Never {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("unexpected IO")))
        }
    }
    impl AsyncWrite for Never {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::other("unexpected IO")))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("unexpected IO")))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("unexpected IO")))
        }
    }
    let (ct, _, key, _) = fixture()?;
    let e = client_full(
        Never,
        &ct,
        ServerName::try_from("lab.invalid")?.to_owned(),
        &key,
        config(Duplex::Full)?,
        Instant::now(),
    )
    .await
    .err()
    .ok_or("accepted expired setup")?;
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    let base = config(Duplex::Full)?.session;
    for size in [0, 16385, usize::MAX] {
        assert!(
            Config::new(
                "lab.invalid",
                "/stream",
                base,
                Duplex::Full,
                size,
                Duration::from_secs(1),
                Duration::from_secs(10)
            )
            .is_err()
        );
    }
    Ok(())
}

async fn pair(
    mode: Duplex,
) -> Result<(
    Session<tokio::io::DuplexStream>,
    Session<tokio::io::DuplexStream>,
)> {
    let (ct, st, key, members) = fixture()?;
    let config = config(mode)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let (a, b) = duplex(256);
    let (c, d) = duplex(256);
    let name = ServerName::try_from("lab.invalid")?.to_owned();
    let (c, s) = if mode == Duplex::Full {
        tokio::join!(
            client_full(a, &ct, name, &key, config.clone(), deadline),
            server_full(b, &st, &members, config, deadline)
        )
    } else {
        tokio::join!(
            client_half([a, c], &ct, name, &key, config.clone(), deadline),
            server_half([b, d], &st, &members, config, deadline)
        )
    };
    Ok((c?, s?))
}
#[tokio::test]
async fn malformed_length_wrong_half_lane_reset_and_eof_fail_closed() -> Result {
    for case in 0..4 {
        let mode = if case == 1 {
            Duplex::Half
        } else {
            Duplex::Full
        };
        let (mut client, mut server) = pair(mode).await?;
        if case == 3 {
            drop(client);
        } else {
            let lane = usize::from(case == 1);
            let body = &mut client.lanes.as_mut().ok_or("missing client")?[lane].body;
            if case == 2 {
                body.send.send_reset(h2::Reason::CANCEL);
            } else {
                body.send
                    .send_data(bytes::Bytes::from_static(&[255; 4]), false)?;
            }
            poll_fn(|cx| {
                for _ in 0..4 {
                    if let Poll::Ready(Err(_)) = client.poll_progress(cx) {
                        break;
                    }
                }
                Poll::Ready(())
            })
            .await;
            // Keep the original driver running while the recipient sees the bad bytes.
            let result = timeout(
                Duration::from_secs(1),
                poll_fn(|cx| {
                    let _ = client.poll_progress(cx);
                    match server.poll_progress(cx) {
                        Poll::Ready(Err(e)) => Poll::Ready(e),
                        _ => Poll::Pending,
                    }
                }),
            )
            .await?;
            assert!(matches!(
                result.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::Other | io::ErrorKind::UnexpectedEof
            ));
            assert!(server.stopped());
            continue;
        }
        let e = timeout(
            Duration::from_secs(1),
            poll_fn(|cx| match server.poll_progress(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(e),
                _ => Poll::Pending,
            }),
        )
        .await?;
        assert!(matches!(
            e.kind(),
            io::ErrorKind::Other | io::ErrorKind::UnexpectedEof
        ));
        assert!(server.stopped());
    }
    Ok(())
}
#[tokio::test]
async fn stalled_receiver_keeps_actual_http_window_used_and_consumption_reopens_it() -> Result {
    let (mut client, mut server) = pair(Duplex::Full).await?;
    let body = vec![99; 16384];
    let mut staged = 0;
    timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            if client.out.is_none() && staged < 6 {
                client.stage_record(&body)?;
                staged += 1;
            }
            for s in [&mut client, &mut server] {
                if let Poll::Ready(result) = s.poll_progress(cx) {
                    result?;
                }
            }
            let capacity = server
                .lanes
                .as_mut()
                .ok_or_else(|| io::Error::other("server stopped"))?[0]
                .body
                .recv
                .flow_control()
                .used_capacity();
            if capacity >= 60000 && client.out.is_some() {
                Poll::Ready(Ok::<(), io::Error>(()))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }),
    )
    .await??;
    assert_eq!(server.record(), Some(body.as_slice()));
    let held = server.lanes.as_ref().ok_or("stopped")?[0].body.held;
    assert_eq!(held, body.len() + 4);
    for _ in 0..4 {
        poll_fn(|cx| {
            let _ = client.poll_progress(cx);
            let _ = server.poll_progress(cx);
            Poll::Ready(())
        })
        .await;
        assert_eq!(server.lanes.as_ref().ok_or("stopped")?[0].body.held, held);
    }
    let mut consumed = 0;
    timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            for s in [&mut client, &mut server] {
                if let Poll::Ready(result) = s.poll_progress(cx) {
                    result?;
                }
            }
            if server.record().is_some() {
                assert_eq!(server.record(), Some(body.as_slice()));
                server.consume_record()?;
                consumed += 1;
            }
            if client.out.is_none() && consumed == staged {
                Poll::Ready(Ok::<(), io::Error>(()))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }),
    )
    .await??;
    Ok(())
}
#[tokio::test]
async fn cancellation_and_partial_half_expiry_drop_every_original_owner() -> Result {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Owned {
        io: tokio::io::DuplexStream,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for Owned {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl AsyncRead for Owned {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, b)
        }
    }
    impl AsyncWrite for Owned {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, b)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
    let (ct, _, key, _) = fixture()?;
    for cancel in [true, false] {
        let drops = Arc::new(AtomicUsize::new(0));
        let (a, _b) = duplex(64);
        let (c, _d) = duplex(64);
        let ios = [
            Owned {
                io: a,
                drops: drops.clone(),
            },
            Owned {
                io: c,
                drops: drops.clone(),
            },
        ];
        let future = client_half(
            ios,
            &ct,
            ServerName::try_from("lab.invalid")?.to_owned(),
            &key,
            config(Duplex::Half)?,
            Instant::now() + Duration::from_millis(20),
        );
        let mut future = Box::pin(future);
        if cancel {
            poll_fn(|cx| {
                assert!(future.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        } else {
            let result = future.as_mut().await;
            assert_eq!(
                result.err().ok_or("unexpected accepted owners")?.kind(),
                io::ErrorKind::TimedOut
            );
        }
        drop(future);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }
    Ok(())
}
#[tokio::test]
async fn swapped_original_half_lane_order_cannot_join() -> Result {
    let (ct, st, key, members) = fixture()?;
    let config = config(Duplex::Half)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let (a, b) = duplex(256);
    let (c, d) = duplex(256);
    let (c, s) = tokio::join!(
        client_half(
            [a, c],
            &ct,
            ServerName::try_from("lab.invalid")?.to_owned(),
            &key,
            config.clone(),
            deadline
        ),
        server_half([d, b], &st, &members, config, deadline)
    );
    assert!(c.is_err());
    assert!(s.is_err());
    Ok(())
}

#[tokio::test]
async fn expired_lease_or_operation_cannot_stage_or_consume_records() -> Result {
    for operation in [false, true] {
        let (mut client, _server) = pair(Duplex::Full).await?;
        if operation {
            client.operation = Some(Box::pin(tokio::time::sleep(Duration::from_secs(1))));
            client
                .operation
                .as_mut()
                .ok_or("timer")?
                .as_mut()
                .reset(Instant::now());
        } else {
            client.lease.as_mut().reset(Instant::now());
        }
        assert_eq!(
            client.stage_record(b"late").err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(client.stopped());
    }
    let (mut client, mut server) = pair(Duplex::Full).await?;
    client.stage_record(b"held record")?;
    timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            let _ = client.poll_progress(cx);
            if let Poll::Ready(Err(e)) = server.poll_progress(cx) {
                return Poll::Ready(Err(e));
            }
            if server.record().is_some() {
                Poll::Ready(Ok::<(), io::Error>(()))
            } else {
                Poll::Pending
            }
        }),
    )
    .await??;
    // A complete unconsumed record retains receive credit and is lease-bounded;
    // local staging/partial-record operation timers make no peer delivery claim.
    assert!(server.operation.is_none());
    server.lease.as_mut().reset(Instant::now());
    assert_eq!(
        server.consume_record().err().map(|e| e.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    assert!(server.stopped());
    Ok(())
}
#[tokio::test]
async fn maintained_tcp_socket_continues_tls_http_data_on_original_connections() -> Result {
    use tokio::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    for mode in [Duplex::Full, Duplex::Half] {
        let (ct, st, key, members) = fixture()?;
        let config = config(mode)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let (a, b) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (a, b) = (a?, b?.0);
        let (c, d) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (c, d) = (c?, d?.0);
        assert_eq!(a.local_addr()?, b.peer_addr()?);
        assert_eq!(c.local_addr()?, d.peer_addr()?);
        let name = ServerName::try_from("lab.invalid")?.to_owned();
        let (c, s) = if mode == Duplex::Full {
            tokio::join!(
                client_full(a, &ct, name, &key, config.clone(), deadline),
                server_full(b, &st, &members, config, deadline)
            )
        } else {
            tokio::join!(
                client_half([a, c], &ct, name, &key, config.clone(), deadline),
                server_half([b, d], &st, &members, config, deadline)
            )
        };
        let (mut client, mut server) = (c?, s?);
        client.stage_record(b"client original TCP TLS HTTP2 DATA")?;
        server.stage_record(b"server original TCP TLS HTTP2 DATA")?;
        timeout(
            Duration::from_secs(1),
            poll_fn(|cx| {
                for side in [&mut client, &mut server] {
                    if let Poll::Ready(result) = side.poll_progress(cx) {
                        result?;
                    }
                }
                if client.record().is_some() && server.record().is_some() {
                    Poll::Ready(Ok::<(), io::Error>(()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await??;
        assert_eq!(
            client.record(),
            Some(b"server original TCP TLS HTTP2 DATA".as_slice())
        );
        assert_eq!(
            server.record(),
            Some(b"client original TCP TLS HTTP2 DATA".as_slice())
        );
    }
    Ok(())
}
#[tokio::test]
async fn shutdown_pending_retry_emits_end_stream_once() -> Result {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Gate {
        io: tokio::io::DuplexStream,
        blocked: Arc<AtomicBool>,
    }
    impl AsyncRead for Gate {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, out)
        }
    }
    impl AsyncWrite for Gate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.blocked.load(Ordering::Relaxed) {
                Poll::Pending
            } else {
                Pin::new(&mut self.io).poll_flush(cx)
            }
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
    let (ct, st, key, members) = fixture()?;
    let config = config(Duplex::Full)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let (a, b) = duplex(256);
    let blocked = Arc::new(AtomicBool::new(false));
    let (c, s) = tokio::join!(
        client_full(
            Gate {
                io: a,
                blocked: blocked.clone()
            },
            &ct,
            ServerName::try_from("lab.invalid")?.to_owned(),
            &key,
            config.clone(),
            deadline
        ),
        server_full(
            Gate {
                io: b,
                blocked: Arc::new(AtomicBool::new(false))
            },
            &st,
            &members,
            config,
            deadline
        )
    );
    let (mut client, mut server) = (c?, s?);
    blocked.store(true, Ordering::Relaxed);
    poll_fn(|cx| {
        assert!(
            Pin::new(
                &mut client
                    .lanes
                    .as_mut()
                    .ok_or_else(|| io::Error::other("client"))?[0]
                    .body
            )
            .poll_shutdown(cx)
            .is_pending()
        );
        Poll::Ready(Ok::<(), io::Error>(()))
    })
    .await?;
    blocked.store(false, Ordering::Relaxed);
    timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            server
                .lanes
                .as_mut()
                .ok_or_else(|| io::Error::other("server"))?[0]
                .body
                .driver
                .poll(cx)?;
            Pin::new(
                &mut client
                    .lanes
                    .as_mut()
                    .ok_or_else(|| io::Error::other("client"))?[0]
                    .body,
            )
            .poll_shutdown(cx)
        }),
    )
    .await??;
    Ok(())
}

#[tokio::test]
async fn sni_pin_fragmented_client_hello_h2_stream_and_decoy_upstream_work_end_to_end() -> Result {
    use l2tunnel_auth::{ClientSni, ServerIdentity};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // 1. Start a tiny loopback HTTP/1.1 decoy upstream server.
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_addr = decoy_listener.local_addr()?;
    let decoy_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = decoy_listener.accept().await else {
                break;
            };
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 26\r\nConnection: close\r\n\r\n<html>decoy-ok-page</html>";
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });

    // 2. Build server cert, leaf pin, named SNI + ClientHello fragmentation client, and decoy server.
    let cert = rcgen::generate_simple_self_signed(vec!["lab.invalid".into()])?;
    let der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let mut pin = [0u8; 32];
    pin.copy_from_slice(digest(&SHA256, &der).as_ref());
    let member = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8()?)?;
    let members = MemberAllowlist::new(&[member.public_key()])?;

    let server_tls = ServerTls::from_der(std::slice::from_ref(&der), &key_der)?
        .with_decoy(DecoyPolicy::UpstreamHttp { target: decoy_addr })?
        .with_window_size(1024 * 1024)?;
    let client_tls = ClientTls::from_der_roots_with_policy(
        std::slice::from_ref(&der),
        ClientSni::named("front.example.com").map_err(io::Error::other)?,
        Some(ServerIdentity(pin)),
        true,
    )?
    .with_window_size(1024 * 1024)?;

    // 3. Capturing wrapper confirms ClientHello SNI is split across multiple TLS 0x16 records.
    struct WireTap {
        inner: tokio::io::DuplexStream,
        written: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl AsyncRead for WireTap {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for WireTap {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.inner).poll_write(cx, data) {
                Poll::Ready(Ok(n)) => {
                    if let Ok(mut w) = self.written.lock() {
                        w.push(data[..n].to_vec());
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let cfg = config(Duplex::Full)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let name = ServerName::try_from("lab.invalid")?.to_owned();
    let (a, b) = duplex(65536);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let tap = WireTap {
        inner: a,
        written: Arc::clone(&writes),
    };
    let (c_sess, s_sess) = tokio::try_join!(
        client_full(
            tap,
            &client_tls,
            name.clone(),
            &member,
            cfg.clone(),
            deadline
        ),
        server_full(b, &server_tls, &members, cfg.clone(), deadline),
    )?;
    // Verify fragmented ClientHello on wire: at least 3 initial 0x16 writes and zero single
    // write containing the contiguous SNI hostname.
    {
        let chunks = writes.lock().map_err(|_| io::Error::other("lock"))?;
        assert!(chunks.len() >= 3);
        for chunk in chunks.iter().take(3) {
            assert_eq!(chunk[0], 0x16);
            assert!(
                !chunk
                    .windows(b"front.example.com".len())
                    .any(|w| w == b"front.example.com"),
                "fragmented ClientHello must split SNI across records"
            );
        }
    }

    // Verify H2Stream AsyncRead/AsyncWrite full-duplex transfer!
    let (mut c_stream, _) = c_sess.into_full_stream()?;
    let (mut s_stream, _) = s_sess.into_full_stream()?;
    let (wr, rd) = tokio::join!(
        async {
            c_stream.write_all(b"hello-h2-stream").await?;
            c_stream.flush().await?;
            let mut back = [0u8; 15];
            c_stream.read_exact(&mut back).await?;
            Ok::<[u8; 15], io::Error>(back)
        },
        async {
            let mut got = [0u8; 15];
            s_stream.read_exact(&mut got).await?;
            s_stream.write_all(b"reply-h2-stream").await?;
            s_stream.flush().await?;
            Ok::<[u8; 15], io::Error>(got)
        }
    );
    assert_eq!(&rd?, b"hello-h2-stream");
    assert_eq!(&wr?, b"reply-h2-stream");

    // 4. Wrong leaf pin MUST fail closed.
    let bad_pin_tls = ClientTls::from_der_roots_with_policy(
        std::slice::from_ref(&der),
        ClientSni::named("front.example.com").map_err(io::Error::other)?,
        Some(ServerIdentity([0xFF; 32])),
        true,
    )?;
    let (pa, pb) = duplex(65536);
    let (pc, ps) = tokio::join!(
        client_full(
            pa,
            &bad_pin_tls,
            name.clone(),
            &member,
            cfg.clone(),
            deadline
        ),
        server_full(pb, &server_tls, &members, cfg.clone(), deadline),
    );
    assert!(
        pc.is_err() && ps.is_err(),
        "wrong leaf pin must be rejected"
    );

    // 5. Unauthorized HTTP/2 GET / probe receives the real upstream decoy HTML page!
    let srv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let srv_addr = srv_listener.local_addr()?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(der.clone()))?;
    let mut probe_h2_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    probe_h2_tls.alpn_protocols = vec![b"h2".to_vec()];
    let probe_h2_connector = tokio_rustls::TlsConnector::from(Arc::new(probe_h2_tls));

    let (cli_tcp, srv_accept) = tokio::join!(TcpStream::connect(srv_addr), srv_listener.accept());
    let (cli_tcp, (srv_tcp, _)) = (cli_tcp?, srv_accept?);
    let probe_h2_fut = async {
        let tls = probe_h2_connector.connect(name.clone(), cli_tcp).await?;
        let (mut send_req, conn) = h2::client::handshake(tls).await?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method("GET")
            .uri("https://lab.invalid/")
            .body(())?;
        let (resp_fut, _) = send_req.send_request(req, true)?;
        let resp = resp_fut.await?;
        let status = resp.status();
        let mut body = resp.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            bytes.extend_from_slice(&chunk?);
        }
        let _ = driver.await;
        Ok::<(http::StatusCode, Vec<u8>), Box<dyn std::error::Error + Send + Sync>>((status, bytes))
    };
    let (srv_res, probe_res) = tokio::join!(
        server_full(srv_tcp, &server_tls, &members, cfg.clone(), deadline),
        probe_h2_fut,
    );
    assert!(srv_res.is_err());
    let (h2_status, h2_body) = probe_res?;
    assert_eq!(h2_status, http::StatusCode::OK);
    assert_eq!(&h2_body, b"<html>decoy-ok-page</html>");

    // 6. Unauthorized HTTP/1.1 GET / probe ALSO receives the real upstream decoy HTML page!
    let mut probe_h1_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    probe_h1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let probe_h1_connector = tokio_rustls::TlsConnector::from(Arc::new(probe_h1_tls));

    let (cli_tcp1, srv_accept1) = tokio::join!(TcpStream::connect(srv_addr), srv_listener.accept());
    let (cli_tcp1, (srv_tcp1, _)) = (cli_tcp1?, srv_accept1?);
    let probe_h1_fut = async {
        let mut tls = probe_h1_connector.connect(name, cli_tcp1).await?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: lab.invalid\r\nConnection: close\r\n\r\n")
            .await?;
        tls.flush().await?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await?;
        Ok::<Vec<u8>, io::Error>(resp)
    };
    let (srv_res1, probe_res1) = tokio::join!(
        server_full(srv_tcp1, &server_tls, &members, cfg, deadline),
        probe_h1_fut,
    );
    assert!(srv_res1.is_err());
    let h1_bytes = probe_res1?;
    let h1_resp = String::from_utf8_lossy(&h1_bytes);
    assert!(h1_resp.starts_with("HTTP/1.1 200 OK"), "got: {h1_resp}");
    assert!(
        h1_resp.ends_with("<html>decoy-ok-page</html>"),
        "got: {h1_resp}"
    );

    let _ = decoy_task.await;
    Ok(())
}
