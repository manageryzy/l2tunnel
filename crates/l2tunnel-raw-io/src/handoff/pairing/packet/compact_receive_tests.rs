//! Extra reads must use the original gate, budget and verifier.
use super::*;

type ReceivePair = (
    PacketCarrier<Link>,
    PacketCarrier<Link>,
    tokio::sync::mpsc::Sender<Vec<u8>>,
    Arc<support::Probe>,
);

async fn receive_pair() -> R<ReceivePair> {
    let (c, s, member, allow) = support::fixture()?;
    let (a, b, probes) = support::inputs(false);
    let RawInputs::Full(input) = &a else {
        return Err("expected Full lane".into());
    };
    // Inject transport faults below both authenticated owners.
    let wire = input.io.outgoing.clone();
    let client = begin_packet_client(
        wrap(a, Arc::new(Fault::default())),
        &c,
        "tunnel.test",
        &member,
        config(),
    )?;
    let server = begin_packet_server(wrap(b, Arc::new(Fault::default())), &s, &allow, config())?;
    let (mut a, mut b) = tokio::try_join!(client, server)?;
    for owner in [&mut a, &mut b] {
        assert!(matches!(
            owner.try_receive_final(PairLane::First),
            Err(Error::Configuration)
        ));
        owner.enable_final_records([0x42; 32], |_, bytes| bytes == b"setup-tail")?;
    }
    for _ in 0..3 {
        tick(&mut a, &mut b).await?;
    }
    Ok((a, b, wire, probes[1].clone()))
}

#[tokio::test(start_paused = true)]
async fn compact_final_raw_receive_burst_spends_only_remaining_quota() -> R {
    let (_peer, mut receiver, wire, probe) = receive_pair().await?;
    let lane = PairLane::First;
    // Spend one unit on a real send. Leave the next send staged and unsent.
    make_final(&mut receiver, lane, FinalKind::Data, None)?;
    assert!(receiver.flush_pending_final(lane)?);
    assert!(receiver.take_sent_record(lane)?.is_some());
    make_final(&mut receiver, lane, FinalKind::Data, None)?;
    let before = Instant::now();
    let sends = probe.sent.load(Ordering::SeqCst);
    let initial_reads = probe.received.load(Ordering::SeqCst);
    receiver.try_receive_final(lane)?;
    let reads = probe.received.load(Ordering::SeqCst);
    assert_eq!(reads, initial_reads + 1);
    assert!(receiver.final_input(lane)?.is_none());
    let quota = lock(&receiver.budget)?.quota;
    assert!(!receiver.work_deferred()?);
    assert!(quota > 2 && quota % 2 == 1);
    assert!(matches!(
        receiver.try_receive_final(PairLane::Second),
        Err(Error::Configuration)
    ));
    // More input than this turn can read. A malformed packet still costs
    // both receive and authentication units, and never triggers another read.
    for _ in 0..32 {
        wire.try_send(vec![0; 12])?;
    }
    for i in 1_usize..=32 {
        receiver.try_receive_final(lane)?;
        assert_eq!(
            probe.received.load(Ordering::SeqCst),
            reads + i.min(quota / 2)
        );
    }
    assert_eq!(Instant::now(), before);
    assert_eq!(lock(&receiver.budget)?.quota, 1);
    assert!(receiver.work_deferred()?);
    assert_eq!(probe.sent.load(Ordering::SeqCst), sends);
    assert!(receiver.take_sent_record(lane)?.is_none());
    assert!(receiver.final_input(lane)?.is_none());
    // The last unit remains usable by the original pending send.
    assert!(receiver.flush_pending_final(lane)?);
    assert_eq!(probe.sent.load(Ordering::SeqCst), sends + 1);
    assert!(receiver.take_sent_record(lane)?.is_some());
    assert!(receiver.take_sent_record(lane)?.is_none());
    assert_eq!(lock(&receiver.budget)?.quota, 0);
    receiver.try_receive_final(lane)?;
    assert_eq!(probe.received.load(Ordering::SeqCst), reads + quota / 2);
    let _ = receiver.poll_progress(&mut Context::from_waker(std::task::Waker::noop()));
    assert!(!receiver.work_deferred()?);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn compact_final_raw_receive_rejects_bad_checksum_verdict_and_replay() -> R {
    let (mut sender, mut receiver, wire, probe) = receive_pair().await?;
    let lane = PairLane::First;
    let (metadata, original) = make_final(&mut sender, lane, FinalKind::Data, None)?;
    let config = lock(&sender.lanes[0].as_ref().ok_or("sender")?.io.state)?.config;
    let state = receiver.lanes[0]
        .as_ref()
        .ok_or("receiver")?
        .io
        .state
        .clone();
    let reads = probe.received.load(Ordering::SeqCst);
    let rejected = lock(&state)?.rejected_packets;
    let mut damaged = original.clone();
    damaged[36] ^= 1; // TCP checksum
    wire.try_send(damaged)?;
    let mut payload = original[40..].to_vec();
    payload[5] ^= 1; // stale authentication tag, but correct transport checksum
    let mut forged = vec![0; original.len()];
    packet::encode(
        config,
        metadata.sequence,
        metadata.acknowledgment,
        metadata.window,
        &payload,
        &mut forged,
    )?;
    wire.try_send(forged)?;
    assert!(sender.flush_pending_final(lane)?);
    wire.try_send(original)?;
    receiver.try_receive_final(lane)?;
    assert_eq!(probe.received.load(Ordering::SeqCst), reads + 1);
    assert_eq!(lock(&state)?.rejected_packets, rejected + 1);
    assert!(receiver.final_input(lane)?.is_none());
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[0x61; 32]);
    for valid in [false, true] {
        receiver.try_receive_final(lane)?;
        let input = receiver.final_input(lane)?.ok_or("missing candidate")?;
        assert_eq!(input.metadata(), metadata);
        let mut authenticated = metadata.aad().to_vec();
        authenticated.extend_from_slice(&input.bytes()[..5]);
        let verified = ring::hmac::verify(&key, &authenticated, &input.bytes()[5..]).is_ok();
        assert_eq!(verified, valid);
        drop(input);
        lock(&state)?.validate_final(metadata)?;
        receiver.commit_final_input(
            lane,
            metadata,
            verified.then_some(FinalAcceptance::record((), true)),
        )?;
    }
    assert!(matches!(
        lock(&state)?.validate_final(metadata),
        Err(Error::Proof)
    ));
    receiver.try_receive_final(lane)?;
    assert_eq!(probe.received.load(Ordering::SeqCst), reads + 4);
    assert!(receiver.final_input(lane)?.is_none());
    assert!(receiver.take_sent_record(lane)?.is_none());
    Ok(())
}
