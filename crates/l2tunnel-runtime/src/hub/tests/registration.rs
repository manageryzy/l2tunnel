use super::*;

#[tokio::test]
async fn fabric_refusal_never_confirms_or_publishes_a_lane() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    // Both valid identities carry only L3 policy. An L2 switch cannot attach them.
    let mut cfg = fx.l3_config(HubServerTransportPolicy::default(), 200_000_000)?;
    cfg.mode = HubFabricMode::L2Switch;
    let fabric = HubFabric::new(cfg.mode)?;
    let server = HubServer::start(cfg, fabric).await?;
    let tcp = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("missing TCP listener"))?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP listener"))?;
    let mut stream = fx.alice_tcp_cfg(
        tcp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::TcpTls)),
    );
    let mut datagram = fx.bob_udp_cfg(
        udp,
        Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    );
    stream.layer = PacketLayer::Ethernet;
    datagram.layer = PacketLayer::Ethernet;
    datagram.handshake_timeout = Duration::from_millis(600);
    let (a, b) = tokio::join!(HubClient::connect(stream), HubClient::connect(datagram));
    let snapshot = server.snapshot().await?;
    server.shutdown().await;
    assert!(a.is_err(), "stream confirmed rejected lane");
    assert!(b.is_err(), "datagram confirmed rejected lane");
    assert_eq!(snapshot.udp.s_conf_sent, 0);
    assert!(snapshot.udp.c_conf_rejected > 0);
    assert!(snapshot.active_sessions.is_empty());
    assert!(snapshot.peer_bindings.is_empty());
    assert!(snapshot.peer_metrics.is_empty());
    Ok(())
}

#[tokio::test]
async fn lane_cleanup_survives_saturation_replacement_and_lost_reply() -> io::Result<()> {
    let fx = ParityFixture::new()?;
    let registry = fx.registry(200_000_000)?;
    let record = registry
        .get(HubPeerId(1))
        .cloned()
        .ok_or_else(|| io::Error::other("missing peer"))?;
    let sessions = Arc::new(Mutex::new(
        SessionTable::new(2).map_err(|e| io::Error::other(format!("{e:?}")))?,
    ));
    let registry = Arc::new(RwLock::new(registry));
    let (tx, mut rx) = mpsc::channel(3);
    let mut lanes = LaneRegistry::new(&sessions, &registry, &tx);
    let mut fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let start = |id: u32| {
        let tx = tx.clone();
        let record = record.clone();
        async move {
            let mut pipeline =
                HubSessionPipeline::new_with_role(PacketLayer::Ip, None, 0, false, 0)?;
            register_lane(
                &tx,
                record,
                &mut pipeline,
                LaneEndpoint {
                    cid: SessionCid(u64::from(id)),
                    ssrc: SessionSsrc(id),
                    carrier: ActiveCarrier::QuicLike,
                    remote_addr: "127.0.0.1:42000".parse().map_err(io::Error::other)?,
                    now_micros: 0,
                },
            )
            .await
        }
    };
    let attach = |lanes: &mut LaneRegistry, fabric: &mut HubFabric, command| {
        let Some(FabricCommand::AttachClientLane(request)) = command else {
            return Err(io::Error::other("missing lane request"));
        };
        lanes.attach(fabric, *request);
        Ok(())
    };
    let pending = tokio::spawn(start(1));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    let old = pending.await??;
    let pending = tokio::spawn(start(2));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    let new = pending.await??;
    assert!(*old.1.cancel_rx.borrow());
    assert!(!lanes.is_current(old.1.guard.key));
    assert!(lanes.is_current(new.1.guard.key));
    let (reply, _) = tokio::sync::oneshot::channel();
    tx.try_send(FabricCommand::Snapshot { reply })
        .map_err(|_| io::Error::other("no snapshot slot"))?;
    assert_eq!(tx.capacity(), 0);
    drop(old);
    drop(new);
    assert!(matches!(rx.try_recv(), Ok(FabricCommand::Snapshot { .. })));
    for remaining in [1, 0] {
        let Ok(FabricCommand::FinishLane(key)) = rx.try_recv() else {
            return Err(io::Error::other("missing cleanup"));
        };
        lanes.finish(&mut fabric, key);
        assert_eq!(lanes.snapshot()?.peer_metrics.len(), remaining);
    }
    assert_eq!(tx.capacity(), 3);
    // Abort before accepting the request, then after sending success but
    // before the waiting task polls it. Neither case can leave a live lane.
    let pending = tokio::spawn(start(3));
    let request = rx.recv().await;
    pending.abort();
    assert!(pending.await.is_err());
    attach(&mut lanes, &mut fabric, request)?;
    assert!(rx.is_empty());
    let pending = tokio::spawn(start(4));
    attach(&mut lanes, &mut fabric, rx.recv().await)?;
    pending.abort();
    assert!(pending.await.is_err());
    let Ok(FabricCommand::FinishLane(key)) = rx.try_recv() else {
        return Err(io::Error::other("lost attachment reply leaked a lane"));
    };
    lanes.finish(&mut fabric, key);
    assert_eq!(
        sessions
            .lock()
            .map_err(|_| io::Error::other("sessions"))?
            .iter()
            .count(),
        0
    );
    assert!(lanes.snapshot()?.peer_metrics.is_empty());
    assert_eq!(tx.capacity(), 3);
    Ok(())
}
