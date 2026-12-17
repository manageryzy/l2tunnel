use super::*;

fn sessions() -> io::Result<Mutex<SessionTable>> {
    Ok(Mutex::new(
        SessionTable::new(4).map_err(|e| io::Error::other(format!("{e:?}")))?,
    ))
}

async fn received(socket: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    Ok(buf[..n].to_vec())
}

#[tokio::test]
async fn cached_bytes_replay_only_for_matching_request_source_and_generation() -> io::Result<()> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = client.local_addr()?;
    let stats = HubUdpStats::default();
    let sessions = sessions()?;
    let mut cache = Handshakes::new(&server, &stats, &sessions, Duration::from_secs(30));
    let req = Request::new([2; 16], addr, b"M1");
    assert!(cache.begin(req).await);
    cache.respond(req, vec![0, 42, 255], 17).await;
    assert_eq!(received(&client).await?, [0, 42, 255]);
    let created = cache.pending[&req.id].created;
    assert!(
        !cache
            .begin(Request {
                source: server.local_addr()?,
                ..req
            })
            .await
    );
    assert!(!cache.begin(Request::new(req.id, addr, b"different")).await);
    assert!(!cache.begin(req).await);
    assert_eq!(received(&client).await?, [0, 42, 255]);
    assert_eq!(cache.pending[&req.id].created, created);
    let second = Request::new(req.id, addr, b"C_CONF");
    assert_eq!(cache.confirm(second).await, Some((17, created)));

    let activate = || -> io::Result<LaneKey> {
        let mut table = sessions.lock().map_err(|_| io::Error::other("sessions"))?;
        let (session, _) = table
            .activate(
                HubPeerId(1),
                SessionCid(42),
                SessionSsrc(43),
                ActiveCarrier::QuicLike,
                addr,
                1,
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        Ok(session.into())
    };
    let lane = activate()?;
    cache.complete(second, vec![7, 0, 9], lane).await;
    assert_eq!(received(&client).await?, [7, 0, 9]);
    assert!(!cache.begin(req).await);
    assert!(cache.confirm(req).await.is_none());
    assert!(
        cache
            .confirm(Request {
                source: server.local_addr()?,
                ..second
            })
            .await
            .is_none()
    );
    assert!(cache.confirm(second).await.is_none());
    assert_eq!(received(&client).await?, [7, 0, 9]);
    let replacement = activate()?;
    assert_ne!(replacement.generation, lane.generation);
    assert!(cache.confirm(second).await.is_none());
    let totals = stats.snapshot();
    assert_eq!(
        (totals.m1_replayed, totals.m1_rejected, totals.m2_sent),
        (1, 3, 2)
    );
    assert_eq!(
        (
            totals.s_conf_replayed,
            totals.c_conf_rejected,
            totals.s_conf_sent
        ),
        (1, 3, 2)
    );
    Ok(())
}

#[tokio::test]
async fn quotas_expire_at_the_deadline_without_refreshing_on_retry() -> io::Result<()> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = client.local_addr()?;
    let stats = HubUdpStats::default();
    let sessions = sessions()?;
    let timeout = Duration::from_secs(30);
    let mut cache = Handshakes::new(&server, &stats, &sessions, timeout);
    let request = |i: usize| Request::new((i as u128).to_be_bytes(), addr, b"init");
    for i in 0..MAX_PENDING_HANDSHAKES_PER_IP {
        let req = request(i);
        assert!(cache.begin(req).await);
        cache.respond(req, vec![4], ()).await;
    }
    assert!(!cache.begin(request(MAX_PENDING_HANDSHAKES_PER_IP)).await);
    let first = request(0);
    let deadline = cache.pending[&first.id].created + timeout;
    assert!(!cache.begin(first).await);
    cache.expire(deadline - Duration::from_nanos(1));
    assert_eq!(cache.pending.len(), MAX_PENDING_HANDSHAKES_PER_IP);
    cache.expire(deadline);
    assert!(!cache.pending.contains_key(&first.id));
    assert!(cache.begin(request(MAX_PENDING_HANDSHAKES_PER_IP)).await);
    cache.expire(Instant::now() + timeout);
    assert!(cache.pending.is_empty());
    assert_eq!(
        stats.snapshot().handshakes_expired,
        MAX_PENDING_HANDSHAKES_PER_IP as u64
    );
    Ok(())
}

#[tokio::test]
async fn confirmations_replace_by_lane_and_evict_oldest_at_capacity() -> io::Result<()> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = client.local_addr()?;
    let stats = HubUdpStats::default();
    let sessions = sessions()?;
    let timeout = Duration::from_secs(30);
    let mut cache = Handshakes::<()>::new(&server, &stats, &sessions, timeout);
    let request = |i: usize| Request::new((i as u128).to_be_bytes(), addr, b"confirm");
    let key = |id| LaneKey {
        peer_id: HubPeerId(id),
        lane_id: HubLaneId::PRIMARY,
        generation: 1,
    };
    for i in 1..=MAX_PENDING_HANDSHAKES_TOTAL + 1 {
        cache.complete(request(i), vec![7], key(i as u32)).await;
    }
    assert_eq!(cache.completed.len(), MAX_PENDING_HANDSHAKES_TOTAL);
    assert!(!cache.completed.contains_key(&request(1).id));
    let next = request(MAX_PENDING_HANDSHAKES_TOTAL + 2);
    cache
        .complete(
            next,
            vec![8],
            LaneKey {
                generation: 2,
                ..key(2)
            },
        )
        .await;
    assert_eq!(cache.completed.len(), MAX_PENDING_HANDSHAKES_TOTAL);
    assert!(!cache.completed.contains_key(&request(2).id));
    assert!(cache.completed.contains_key(&request(3).id));
    let deadline = cache.completed[&next.id].created + timeout;
    cache.expire(deadline);
    assert!(cache.completed.is_empty());
    Ok(())
}
