//! Exercise both authenticated lane dispatchers, including dropped, duplicate
//! and late controls. No runtime tasks or clock sleeps are needed.
use super::*;
use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

struct Lane {
    client: HubSessionPipeline,
    server: HubSessionPipeline,
    result: oneshot::Receiver<Report>,
    original: Profile,
}
fn lane(role: HubLaneRole, cap: u64, change: Change, gate: Arc<Decision>) -> io::Result<Lane> {
    let offer = HubClientOffer {
        lane_role: role,
        ..Default::default()
    };
    let profile = Profile::negotiate(
        Some(&offer),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::QuicLike,
        None,
    )
    .ok_or_else(reject)?;
    let mut client = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, true, 0)?;
    let server = HubSessionPipeline::new_with_role(PacketLayer::Ip, Some(profile), 0, false, cap)?;
    let (tx, result) = oneshot::channel();
    client.begin_pair(
        0,
        PairCommand::new(1, change, gate, SharedPeerTelemetry::new(Some(profile)), tx),
    );
    Ok(Lane {
        client,
        server,
        result,
        original: profile,
    })
}
fn pair(change: Change, caps: [u64; 2]) -> io::Result<[Lane; 2]> {
    let gate = Arc::new(Decision::default());
    let up = lane(HubLaneRole::PairedUplink, caps[0], change, gate.clone())?;
    let down = lane(HubLaneRole::PairedDownlink, caps[1], change, gate)?;
    up.server.pair_link().bind(&down.server.pair_link());
    Ok([up, down])
}

fn take(p: &mut HubSessionPipeline, now: u64, phase: Phase) -> io::Result<Vec<u8>> {
    let f = p
        .poll_outbound(now)
        .ok_or_else(|| io::Error::other(format!("missing {phase:?}")))?;
    assert!(f.strong_control);
    assert!(
        matches!(HubControlMsg::decode(&f.bytes[1..]),Some(HubControlMsg::Paired(frame)) if frame.phase==phase)
    );
    Ok(f.bytes)
}
fn put(p: &mut HubSessionPipeline, now: u64, bytes: &[u8]) {
    p.on_wire_payload(now, bytes, true, &mut Vec::new(), &mut Vec::new());
}
fn prepare(l: &mut Lane) -> io::Result<()> {
    let req = take(&mut l.client, 0, Phase::Prepare)?;
    put(&mut l.server, 1, &req);
    let ready = take(&mut l.server, 1, Phase::Ready)?;
    put(&mut l.client, 2, &ready);
    put(&mut l.client, 3, &ready);
    Ok(())
}

#[test]
fn paired_one_commit_cannot_mutate_either_lane_and_one_proof_finishes_both() -> io::Result<()> {
    let mut lanes = pair(Change::Rates(40_000_000, 20_000_000), [30_000_000; 2])?;
    let [a, b] = &mut lanes;
    prepare(a)?;
    assert!(a.client.poll_outbound(4).is_none());
    prepare(b)?;
    let first = take(&mut a.client, 2000, Phase::Commit)?;
    put(&mut a.server, 2001, &first);
    put(&mut a.server, 2002, &first);
    assert_eq!(a.server.negotiated(), Some(a.original));
    assert_eq!(b.server.negotiated(), Some(b.original));
    let second = take(&mut b.client, 2000, Phase::Commit)?;
    let mut bad = second.clone();
    bad[13] ^= 1;
    put(&mut b.server, 2003, &bad);
    assert_eq!(b.server.negotiated(), Some(b.original));
    put(&mut b.server, 2004, &second);
    // No service turn on the first worker between the decision and these reads.
    assert_eq!(
        a.server.negotiated().map(|p| p.rate_budget_bps),
        Some(30_000_000)
    );
    assert_eq!(a.server.metrics().receive_rate_budget_bps, 30_000_000);
    assert_eq!(
        a.server.metrics().rate_budget_bps,
        b.server.metrics().rate_budget_bps
    );
    let lost = take(&mut b.server, 2005, Phase::Applied)?;
    put(&mut b.server, 2006, &second);
    assert_eq!(take(&mut b.server, 2006, Phase::Applied)?, lost);
    let proof = take(&mut a.server, 2006, Phase::Applied)?;
    put(&mut a.client, 2007, &proof);
    assert_eq!(b.client.negotiated(), b.server.negotiated());
    for lane in lanes.iter_mut() {
        lane.client.expire_switch(2010);
        let (_, p) = lane.result.try_recv().map_err(io::Error::other)??;
        assert_eq!(
            (p.rate_budget_bps, p.receive_rate_budget_bps),
            (30_000_000, 20_000_000)
        );
        assert_eq!(lane.client.negotiated(), lane.server.negotiated());
        assert_eq!(lane.client.record_epoch(), 1);
    }
    Ok(())
}

#[test]
fn paired_grant_disagreement_aborts_before_commit() -> io::Result<()> {
    let mut lanes = pair(
        Change::Rates(40_000_000, 20_000_000),
        [30_000_000, 25_000_000],
    )?;
    for lane in &mut lanes {
        prepare(lane)?;
    }
    for lane in &mut lanes {
        lane.client.expire_switch(20);
        assert!(lane.result.try_recv().map_err(io::Error::other)?.is_err());
        lane.server.expire_switch(LIMIT + 1);
        assert_eq!(lane.client.negotiated(), Some(lane.original));
        assert_eq!(lane.server.negotiated(), Some(lane.original));
        assert!(!lane.client.requires_reconnect());
    }
    Ok(())
}

#[test]
fn paired_expiry_or_generation_loss_withdraws_both_record_votes() -> io::Result<()> {
    for replace in [false, true] {
        let mut lanes = pair(
            Change::Record(
                HubDataPlaneMode::Direct,
                1,
                1,
                HubMuxMapping::default(),
                0,
                1,
                HubCompression::None,
            ),
            [0; 2],
        )?;
        let [a, b] = &mut lanes;
        prepare(a)?;
        prepare(b)?;
        let first = take(&mut a.client, 2010, Phase::Commit)?;
        let second = take(&mut b.client, 2010, Phase::Commit)?;
        put(&mut a.server, 2020, &first);
        if replace {
            a.server.pair_link().disconnect();
        } else {
            a.server.expire_switch(LIMIT + 1);
        }
        put(
            &mut b.server,
            if replace { 2021 } else { LIMIT + 1 },
            &second,
        );
        for lane in &mut lanes {
            lane.server.expire_switch(LIMIT + 2);
            assert_eq!(lane.server.negotiated(), Some(lane.original));
            assert_eq!(lane.server.record_epoch(), 1);
            assert!(!lane.server.switching());
        }
    }
    Ok(())
}

#[test]
fn paired_no_proof_by_expiry_stops_both_lanes_without_undoing_the_server_commit() -> io::Result<()>
{
    let mut lanes = pair(Change::Rates(40_000_000, 20_000_000), [0; 2])?;
    for lane in &mut lanes {
        prepare(lane)?;
    }
    for lane in &mut lanes {
        let commit = take(&mut lane.client, 2000, Phase::Commit)?;
        put(&mut lane.server, 2001, &commit);
    }
    for lane in &mut lanes {
        let proof = take(&mut lane.server, 2002, Phase::Applied)?;
        if lane.original.lane_role == HubLaneRole::PairedUplink {
            assert!(lane.client.enqueue_inner_packet(2003, b"held"));
        }
        // A late proof must not revive a lane or release its held packets.
        put(&mut lane.client, LIMIT, &proof);
        assert!(lane.client.requires_reconnect());
        assert!(!lane.client.enqueue_inner_packet(LIMIT + 1, b"later"));
        assert!(lane.client.poll_outbound(LIMIT + 1).is_none());
        assert_eq!(lane.client.negotiated(), Some(lane.original));
        let result = lane.result.try_recv().map_err(io::Error::other)?;
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::ConnectionAborted)
        );
        lane.server.expire_switch(LIMIT + 2);
        assert_eq!(
            lane.server.negotiated().map(|p| p.rate_budget_bps),
            Some(40_000_000)
        );
    }
    Ok(())
}
