//! A restored path can accept new TCP tuples while existing handshakes
//! still wait for a lost challenge. Exercise the actual slot supervisors.
use super::*;
use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls, SessionConfig};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// Authenticate all sockets under the same identity first. A replacement
// still has to verify the parent, fresh exporters and both directions of
// the challenge. Each dial gets its own real loopback TCP connection.
async fn connections(count: usize) -> TestResult<Vec<(Conn, Conn)>> {
    let host = "bundle.test";
    let certificate = rcgen::generate_simple_self_signed(vec![host.to_owned()])?;
    let chain = [certificate.cert.der().to_vec()];
    let server = ServerTls::from_der(&chain, &certificate.signing_key.serialize_der())?;
    let client = ClientTls::from_der_roots(&chain)?;
    let member = MemberKey::from_pkcs8(&Zeroizing::new(MemberKey::generate_pkcs8()?))?;
    let allow = MemberAllowlist::new(&[member.public_key()])?;
    let config = SessionConfig {
        layer: l2tunnel_device::PacketLayer::Ip,
        digest: l2tunnel_core::ConfigDigest([7; 32]),
    };
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let (a, (b, _)) = tokio::try_join!(
            tokio::net::TcpStream::connect(listen.local_addr()?),
            listen.accept()
        )?;
        a.set_nodelay(true)?;
        b.set_nodelay(true)?;
        pairs.push(tokio::try_join!(
            l2tunnel_auth::client_connect(a, &client, host, &member, config, JOIN),
            l2tunnel_auth::server_accept(b, &server, &allow, config, JOIN),
        )?);
    }
    Ok(pairs)
}

async fn exchange(client: &mut Bond, server: &mut Bond, marker: u8) -> io::Result<()> {
    server.write_all(&[marker]).await?;
    server.flush().await?;
    assert_eq!(client.read_u8().await?, marker);
    client.write_all(&[!marker]).await?;
    client.flush().await?;
    assert_eq!(server.read_u8().await?, !marker);
    Ok(())
}

async fn stale_challenges(n: usize) -> TestResult {
    let mut pairs = connections(3 * n).await?.into_iter();
    let (first, peer) = pairs.next().ok_or_else(closed)?;
    let parent = first.info().session_id;
    let mut originals = vec![socket2::SockRef::from(peer.tcp_ref()).try_clone()?];
    let (tx, mut rx) = mpsc::channel(n);
    let pairs = Mutex::new(pairs);
    let dial = move || {
        let pair = pairs.lock().ok().and_then(|mut remaining| remaining.next());
        let tx = tx.clone();
        async move {
            let (client, server) = pair.ok_or_else(closed)?;
            tx.send(server).await.map_err(|_| closed())?;
            Ok(client)
        }
    };
    let pool = Pool::default();
    let (mut client, server) = tokio::try_join!(connect(first, n, dial), pool.accept(peer, n))?;
    let mut server = server.ok_or_else(invalid)?;
    for _ in 1..n {
        let c = rx.recv().await.ok_or_else(closed)?;
        originals.push(socket2::SockRef::from(c.tcp_ref()).try_clone()?);
        pool.accept_rejoin(c, n).await?;
    }
    let monitor = client.monitor();
    while monitor.slots().len() != n || server.monitor().slots().len() != n {
        tokio::task::yield_now().await;
    }
    let initial = monitor.slots();
    exchange(&mut client, &mut server, 0x11).await?;
    for socket in originals {
        socket.shutdown(std::net::Shutdown::Both)?;
    }

    // Consume the complete request on every first replacement, but
    // withhold all nonces. Keep the sockets open through useful delivery.
    let mut held = Vec::with_capacity(n);
    let mut blocked = vec![0; n];
    for _ in 0..n {
        let mut c = rx.recv().await.ok_or_else(closed)?;
        let mut header = [0; 20];
        let mut id = [0; 16];
        c.read_exact(&mut header).await?;
        c.read_exact(&mut id).await?;
        let slot = usize::from(c.read_u8().await?);
        let generation = c.read_u64().await?;
        assert_eq!(header, preface(n, REJOIN));
        assert_eq!(id, parent);
        assert!(slot < n);
        assert_eq!(blocked[slot], 0);
        assert_eq!(generation, initial[slot].generation + 1);
        blocked[slot] = generation;
        held.push(c);
    }
    // The last worker exit and the scheduler's Down event are distinct.
    // Wait for both views to retire the old sockets before restoring dials.
    while !monitor.slots().is_empty() || !server.monitor().slots().is_empty() {
        tokio::task::yield_now().await;
    }

    // No socket I/O is required during the wait for the next dial. Advance
    // Tokio's clock automatically only here, then run real I/O again.
    tokio::time::pause();
    let deadline = Instant::now() + Duration::from_secs(3);
    let next = timeout_at(deadline, rx.recv()).await;
    tokio::time::resume();
    let fresh = next
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{n} slots still waiting for stale challenges after restoration"),
            )
        })?
        .ok_or_else(closed)?;
    timeout_at(deadline, async {
        pool.accept_rejoin(fresh, n).await?;
        exchange(&mut client, &mut server, 0x22).await
    })
    .await??;
    assert!(Instant::now() < deadline);
    assert_eq!(client.info().session_id, parent);
    assert_eq!(server.info().session_id, parent);
    let live = monitor.slots();
    assert_eq!(live.len(), 1);
    assert!(live[0].generation > blocked[live[0].slot]);
    drop(held);
    Ok(())
}

#[tokio::test]
async fn stale_first_challenges_do_not_delay_fresh_delivery_two_slots() -> TestResult {
    timeout_at(
        Instant::now() + Duration::from_secs(15),
        stale_challenges(2),
    )
    .await?
}

#[tokio::test]
async fn stale_first_challenges_do_not_delay_fresh_delivery_four_slots() -> TestResult {
    timeout_at(
        Instant::now() + Duration::from_secs(15),
        stale_challenges(4),
    )
    .await?
}

#[tokio::test(start_paused = true)]
async fn progress_elsewhere_preserves_slow_challenge_and_original_deadline() -> TestResult {
    let start = Instant::now();
    let active = monitor::Publisher::new(2);
    let refresh = JoinRefresh::default();
    let addr = SocketAddr::from(([127, 0, 0, 1], 4040));
    active.install(1, 1, Some((addr, addr)));
    let completes = async {
        tokio::time::sleep(REJOIN_PROBE * 2).await;
        Ok(())
    };
    wait_for_join(completes, start + JOIN, &active.0, 0, &refresh).await?;
    let deadline = Instant::now() + JOIN;
    let result =
        wait_for_join::<()>(std::future::pending(), deadline, &active.0, 0, &refresh).await;
    assert!(result.is_err());
    assert_eq!(Instant::now(), deadline);
    Ok(())
}

#[test]
fn only_one_pending_slot_can_claim_an_early_retry_per_interval() {
    let start = Instant::now();
    let sockets = monitor::Publisher::new(4);
    let refresh = JoinRefresh::default();
    let addr = SocketAddr::from(([127, 0, 0, 1], 4040));
    sockets.install(1, 1, Some((addr, addr)));
    assert!(!refresh.claim(&sockets.0, 3, start));
    sockets.suspect(1, true);
    assert!(refresh.claim(&sockets.0, 3, start));
    assert!(!refresh.claim(&sockets.0, 1, start));
    assert!(!refresh.claim(&sockets.0, 3, start + REJOIN_PROBE));
    assert!(refresh.claim(&sockets.0, 1, start + REJOIN_PROBE));
    assert!(refresh.claim(&sockets.0, 3, start + REJOIN_PROBE + JOIN));
}

#[tokio::test(start_paused = true)]
async fn only_usable_slot_can_complete_its_next_slow_join() -> TestResult {
    let start = Instant::now();
    let sockets = monitor::Publisher::new(2);
    let refresh = JoinRefresh::default();
    let blocked = wait_for_join::<()>(
        std::future::pending(),
        start + JOIN,
        &sockets.0,
        1,
        &refresh,
    )
    .await;
    assert!(blocked.is_err());
    assert_eq!(Instant::now(), start + REJOIN_PROBE);
    let slow = async {
        tokio::time::sleep(Duration::from_millis(1400)).await;
        Ok(())
    };
    wait_for_join(slow, Instant::now() + JOIN, &sockets.0, 1, &refresh).await?;
    assert_eq!(Instant::now(), start + Duration::from_millis(2600));
    Ok(())
}
