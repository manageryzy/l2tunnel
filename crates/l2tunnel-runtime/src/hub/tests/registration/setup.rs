use super::*;

async fn stalled_lane(paired: bool, cancel: bool) -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (server, _, _) = fx
        .start_l3_server(HubServerTransportPolicy::default(), 200_000_000)
        .await?;
    let remote = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP listener"))?;
    let mut up = fx.alice_tcp_cfg(remote, None);
    let mut stalled = fx.alice_tcp_cfg(listener.local_addr()?, None);
    let budget = Duration::from_millis(700);
    if !cancel {
        if paired {
            up.handshake_timeout = budget;
        } else {
            stalled.handshake_timeout = budget;
        }
    }
    let accept = async {
        let allowed = Membership::new(fx.registry(200_000_000)?, BTreeMap::new())?.allowlist();
        let (stream, _) = listener.accept().await?;
        let mut tls = server_accept_io(
            stream,
            &fx.server_tls,
            &allowed,
            SessionConfig {
                layer: PacketLayer::Ip,
                digest: ConfigDigest([0x42; 32]),
            },
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(
            !read_framed(&mut tls, MAX_INITIATION_BYTES)
                .await?
                .is_empty()
        );
        Ok::<_, io::Error>(tls)
    };
    {
        let setup = async move {
            if paired {
                HubClient::connect_pair(up, stalled).await
            } else {
                HubClient::connect(stalled).await
            }
        };
        tokio::pin!(setup);
        // Hold the authenticated stream open without ever writing M2.
        let _tls = tokio::select! {
            result = &mut setup => return Err(result.err().unwrap_or_else(|| io::Error::other("connected without M2"))),
            result = accept => result?,
            () = tokio::time::sleep(Duration::from_secs(2)) => return Err(io::Error::other("missing M1")),
        };
        if paired {
            assert_eq!(server.snapshot().await?.active_sessions.len(), 1);
        }
        if !cancel {
            let result = tokio::time::timeout(Duration::from_secs(2), &mut setup)
                .await
                .map_err(|_| io::Error::other("client exceeded setup deadline"))?;
            assert_eq!(
                result.err().map(|e| e.kind()),
                Some(io::ErrorKind::TimedOut)
            );
        }
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = server.snapshot().await?;
            if snapshot.active_sessions.is_empty() && snapshot.peer_bindings.is_empty() {
                return Ok::<_, io::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| io::Error::other("uplink survived partial pair"))??;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn direct_deadline_covers_noise_after_tls() -> io::Result<()> {
    stalled_lane(false, false).await
}

#[tokio::test]
async fn pair_deadline_covers_downlink_and_releases_uplink() -> io::Result<()> {
    stalled_lane(true, false).await
}

#[tokio::test]
async fn cancelling_second_handshake_releases_uplink() -> io::Result<()> {
    stalled_lane(true, true).await
}

#[tokio::test]
async fn invalid_budgets_fail_before_socket_setup() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let remote = "127.0.0.1:0".parse().map_err(io::Error::other)?;
    for timeout in [Duration::ZERO, Duration::MAX] {
        let mut cfg = fx.alice_udp_cfg(remote, None);
        cfg.handshake_timeout = timeout;
        assert_eq!(
            HubClient::connect(cfg).await.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn paired_protector_survives_fragmented_tls_and_udp_rebind() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let (server, _, _) = fx
        .start_l3_server(HubServerTransportPolicy::default(), 200_000_000)
        .await?;
    let tcp = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP listener"))?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let mut down = fx.alice_tcp_cfg(tcp, None);
    if let HubClientCarrier::TcpTls { tls, .. } = &mut down.carrier {
        *tls = tls.clone().with_fragment_hello(true);
    }
    let (tx, mut protected) = mpsc::channel(4);
    let client = HubClient::connect_pair_with_socket_protector(
        fx.alice_udp_cfg(udp, None),
        down,
        Some(Arc::new(move |_| tx.try_send(()).map_err(io::Error::other))),
    )
    .await?;
    assert_eq!(protected.len(), 2);
    protected.try_recv().map_err(io::Error::other)?;
    protected.try_recv().map_err(io::Error::other)?;
    client
        .roam_udp_socket("127.0.0.1:0".parse().map_err(io::Error::other)?)
        .await?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), protected.recv())
            .await
            .map_err(io::Error::other)?,
        Some(())
    );
    client.close().await;
    server.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn tcp_protection_failure_precedes_connect() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let result = HubClient::connect_with_socket_protector(
        fx.alice_tcp_cfg(listener.local_addr()?, None),
        Some(Arc::new(|_| Err(io::ErrorKind::PermissionDenied.into()))),
    )
    .await;
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    Ok(())
}
