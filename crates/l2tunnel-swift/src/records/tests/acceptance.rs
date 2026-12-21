//! Actual Swift preparation, authentication input and delayed carrier ownership.
use super::*;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
fn prepared(
    engine: &mut Engine,
    now: u64,
    number: u64,
    allow: bool,
) -> TestResult<(PreparedOutput, Vec<u8>)> {
    let maximum = engine.send_config().codec.datagram_bytes;
    let emission = engine
        .prepare_emission_with_limits(now, RecordNumber(number), allow, maximum, maximum)?
        .ok_or("actual prepared output")?;
    let bytes = emission.body().to_vec();
    Ok((engine.pending_output().ok_or("retained witness")?, bytes))
}
fn offer(engine: &mut Engine, now: u64, counter: u32) -> TestResult<Vec<u8>> {
    let native = packet(40_000, counter, 20);
    engine.offer_on_channel_identified(now, ChannelId::new(0).ok_or("channel")?, &native)?;
    Ok(native)
}
fn feedback(base: u32, end: u32, requests: &[u16]) -> Vec<u8> {
    let mut body = vec![crate::KIND_FEEDBACK];
    body.extend_from_slice(&base.to_be_bytes());
    body.extend_from_slice(&end.to_be_bytes());
    body.extend_from_slice(&(requests.len() as u16).to_be_bytes());
    body.push(requests.len() as u8);
    for offset in requests {
        body.extend_from_slice(&offset.to_be_bytes());
    }
    body
}
fn reserved(config: Config) -> TestResult<crate::storage::Owned> {
    let plan = crate::storage::Plan::for_engine(config, config)?;
    Ok(crate::storage::Owned::new(
        plan,
        crate::storage::Limits {
            capacity_bytes: plan.capacity_bytes() + std::mem::size_of::<crate::storage::Owned>(),
        },
    )?)
}
#[test]
fn parked_source_allows_only_other_senders_and_either_completion_order() -> TestResult {
    for first_paid_first in [true, false] {
        let c = config(2);
        let mut engine = Engine::new(c)?;
        offer(&mut engine, 10, 0)?;
        let (first, body) = prepared(&mut engine, 10, 1, true)?;
        let extent = Some((
            ChannelId::new(0).ok_or("channel")?,
            body.len() - crate::SOURCE_HEADER,
        ));
        assert_eq!(engine.original_extent(first), extent);
        engine.park_output(first)?;
        assert_eq!(engine.park_output(first), Err(Error::OutputToken));
        assert_eq!(engine.pending_output(), None);
        assert_eq!(engine.parked_output(), Some(first));
        offer(&mut engine, 11, 1)?;
        assert!(!engine.data_ready(100_000));
        assert_eq!(engine.data_deadline(), None);
        assert!(
            engine
                .prepare_emission_with_limits(11, RecordNumber(2), true, 256, 256)?
                .is_none()
        );
        assert_eq!(
            engine.poll(11, RecordNumber(2), true),
            Err(Error::OutputToken)
        );
        let sibling = ChannelId::new(1).ok_or("channel")?;
        assert!(matches!(
            engine.offer_on_channel_identified(12, sibling, &packet(40_001, 0, 20))?,
            IdentifiedAdmission::Accepted(_)
        ));
        assert!(engine.data_ready(12));
        let (second, bytes) = prepared(&mut engine, 12, 2, true)?;
        assert_eq!(engine.pending_output_channel(second), Some(sibling));
        assert_eq!(engine.original_extent(first), extent);
        assert_eq!(
            engine.original_extent(second),
            Some((sibling, bytes.len() - crate::SOURCE_HEADER))
        );
        assert_eq!(engine.park_output(second), Err(Error::OutputToken));
        assert_eq!(
            engine.confirm_output_at(14, 9, first),
            Err(Error::OutputTime)
        );
        assert_eq!(
            engine.confirm_output_at(14, 15, second),
            Err(Error::OutputTime)
        );
        assert_eq!(engine.parked_output(), Some(first));
        assert_eq!(engine.pending_output(), Some(second));
        if first_paid_first {
            engine.confirm_output_at(20, 18, first)?;
            assert_eq!(engine.parked_output(), None);
            assert_eq!(engine.original_extent(first), None);
            assert_eq!(prepared(&mut engine, 21, 3, true)?, (second, bytes));
            engine.confirm_output_at(30, 25, second)?;
        } else {
            engine.confirm_output_at(20, 18, second)?;
            assert_eq!(engine.parked_output(), Some(first));
            assert_eq!(engine.pending_output(), None);
            assert!(!engine.data_ready(20));
            engine.confirm_output_at(30, 25, first)?;
        }
        assert_eq!(
            engine.confirm_output_at(31, 25, first),
            Err(Error::OutputToken)
        );
        assert_eq!(
            engine.confirm_output_at(31, 25, second),
            Err(Error::OutputToken)
        );
        let (next, _) = prepared(&mut engine, 32, 3, true)?;
        assert_eq!(engine.pending_output_channel(next), ChannelId::new(0));
    }
    Ok(())
}

#[test]
fn parked_source_keeps_feedback_live_and_survives_early_ack() -> TestResult {
    let c = config(1);
    let mut engine = Engine::new(c)?;
    let mut peer = Engine::new(c)?;
    let original = offer(&mut engine, 10, 0)?;
    let (first, mut bytes) = prepared(&mut engine, 10, 1, true)?;
    engine.park_output(first)?;
    peer.accept(11, RecordNumber(1), &mut bytes)?;
    assert_eq!(peer.pop()?, Some(original.as_slice()));
    let reverse = offer(&mut peer, 12, 0)?;
    engine.accept(13, RecordNumber(1), &mut body(&mut peer, 12, 1, true)?)?;
    assert_eq!(engine.pop()?, Some(reverse.as_slice()));
    assert!(engine.pop()?.is_none());
    assert!(engine.feedback_ready(1000));
    assert!(engine.feedback_opportunity().is_some());
    let (report, mut report_bytes) = prepared(&mut engine, 1000, 2, false)?;
    assert!(engine.pending_feedback(report));
    engine.accept(1001, RecordNumber(2), &mut body(&mut peer, 1000, 2, false)?)?;
    assert_eq!(engine.unconfirmed(), 0);
    assert!(!engine.send_drained());
    engine.confirm_output_at(1002, 1000, report)?;
    assert!(!engine.send_drained());
    assert!(!engine.receive_drained());
    assert_eq!(
        engine.replace_send(c, RecordNumber(3)),
        Err(Error::NotDrained)
    );
    assert_eq!(
        engine.replace_receive(c, RecordNumber(3)),
        Err(Error::NotDrained)
    );
    engine.confirm_output_at(1003, 11, first)?;
    assert_eq!(engine.unconfirmed(), 0);
    assert!(engine.send_drained());
    assert!(engine.receive_drained());
    assert_eq!(engine.data_deadline(), None);
    peer.accept(1004, RecordNumber(2), &mut report_bytes)?;
    assert_eq!(peer.unconfirmed(), 0);
    Ok(())
}

#[test]
fn parked_repair_blocks_requested_retry_on_that_sender_until_receipt() -> TestResult {
    let mut c = config(1);
    c.codec.repair_numerator = 1;
    let mut engine = Engine::new(c)?;
    offer(&mut engine, 10, 0)?;
    body(&mut engine, 10, 1, true)?;
    let (repair, _) = prepared(&mut engine, 11, 2, true)?;
    assert_eq!(repair.kind(), EmissionKind::Repair);
    engine.park_output(repair)?;
    assert_eq!(engine.original_extent(repair), None);
    engine.accept(20, RecordNumber(3), &mut feedback(0, 1, &[0]))?;
    assert!(!engine.data_ready(21));
    assert_eq!(engine.data_deadline(), None);
    assert!(
        engine
            .prepare_emission_with_limits(21, RecordNumber(3), true, 256, 256)?
            .is_none()
    );
    engine.confirm_output_at(22, 12, repair)?;
    assert!(engine.data_ready(23));
    let (retry, _) = prepared(&mut engine, 23, 3, true)?;
    assert_eq!(retry.kind(), EmissionKind::Source);
    assert_eq!(engine.original_extent(retry), None);
    assert_eq!(engine.pending_output_channel(retry), ChannelId::new(0));
    Ok(())
}
#[test]
fn pending_channel_tracks_original_mux_and_expires_with_its_witness() -> TestResult {
    let mut sender = Engine::new(config(4))?;
    let native = packet(40_000, 0, 20);
    let mut previous = None;
    // Deliberately give identical bytes to all four original MUX owners.
    for (number, index) in [3, 1, 2, 0].into_iter().enumerate() {
        let channel = ChannelId::new(index).ok_or("channel")?;
        assert!(matches!(
            sender.offer_on_channel_identified(10, channel, &native)?,
            IdentifiedAdmission::Accepted(identity) if identity.channel == channel
        ));
        let (witness, bytes) = prepared(&mut sender, 10, 11 + number as u64, true)?;
        assert_eq!(witness.kind(), EmissionKind::Source);
        assert_eq!(usize::from(bytes[0] >> 2), index);
        assert_eq!(sender.pending_output_channel(witness), Some(channel));
        assert!(!sender.pending_feedback(witness));
        if let Some(stale) = previous {
            assert_eq!(sender.pending_output_channel(stale), None);
        }
        assert_eq!(prepared(&mut sender, 10, 100, false)?, (witness, bytes));
        assert_eq!(sender.pending_output_channel(witness), Some(channel));
        sender.confirm_output_at(10, 10, witness)?;
        assert_eq!(sender.pending_output_channel(witness), None);
        previous = Some(witness);
    }
    Ok(())
}
#[test]
fn prepared_source_and_retry_use_actual_acceptance_and_suppress_pending_attempts() -> TestResult {
    let mut owned = reserved(config(1))?;
    let original = owned.usage();
    let native = packet(40_000, 0, 20);
    owned.entry().offer(10, &native)?;
    let bytes = {
        let mut entry = owned.entry();
        entry
            .prepare_emission_with_limits(10, RecordNumber(1), true, 256, 256)?
            .ok_or("first source")?
            .body()
            .to_vec()
    };
    let first = owned.engine().pending_output().ok_or("first witness")?;
    assert!(owned.engine().data_deadline().is_none());
    assert!(!owned.engine().data_ready(10_000));
    assert!(bytes.len() < 256, "short source stays short");
    assert_eq!(owned.engine().senders[0].stats().smoothed_rtt_micros, 0);
    owned.entry().confirm_output_at(10_001, 10_000, first)?;
    owned
        .entry()
        .accept(20_000, RecordNumber(10), &mut feedback(0, 1, &[0]))?;
    assert_eq!(
        owned.engine().senders[0].stats().smoothed_rtt_micros,
        10_000
    );
    assert_eq!(
        owned.engine().senders[0].observation().retransmit_pending,
        1
    );
    let retry_bytes = owned
        .entry()
        .prepare_emission_with_limits(20_000, RecordNumber(2), true, 256, 256)?
        .ok_or("requested retry")?
        .body()
        .to_vec();
    let retry = owned.engine().pending_output().ok_or("retry witness")?;
    assert_eq!(
        owned.engine().pending_output_channel(retry),
        ChannelId::new(0)
    );
    assert_eq!(retry_bytes, bytes);
    owned
        .entry()
        .accept(40_000, RecordNumber(11), &mut feedback(0, 1, &[0]))?;
    assert_eq!(
        owned.engine().senders[0].observation().retransmit_pending,
        0
    );
    let repeated = owned
        .entry()
        .prepare_emission_with_limits(40_001, RecordNumber(999), false, 0, 0)?
        .ok_or("same pending record")?
        .body()
        .to_vec();
    assert_eq!(repeated, retry_bytes);
    assert_eq!(owned.engine().pending_output(), Some(retry));
    owned.entry().confirm_output_at(50_001, 50_000, retry)?;
    owned
        .entry()
        .accept(59_999, RecordNumber(12), &mut feedback(0, 1, &[0]))?;
    assert_eq!(
        owned.engine().senders[0].observation().retransmit_pending,
        0
    );
    owned
        .entry()
        .accept(60_000, RecordNumber(13), &mut feedback(0, 1, &[0]))?;
    assert_eq!(
        owned.engine().senders[0].observation().retransmit_pending,
        1
    );
    assert_eq!(owned.usage(), original);
    Ok(())
}
#[test]
fn older_copy_ack_cannot_consume_pending_retry_or_enable_epoch_drain() -> TestResult {
    let mut engine = Engine::new(config(1))?;
    offer(&mut engine, 10, 0)?;
    let (first, _) = prepared(&mut engine, 10, 1, true)?;
    assert_eq!(
        engine.confirm_output_at(99, 100, first),
        Err(Error::OutputTime)
    );
    assert_eq!(engine.pending_output(), Some(first));
    engine.confirm_output_at(100, 100, first)?;
    engine.accept(200, RecordNumber(10), &mut feedback(0, 1, &[0]))?;
    let (retry, _) = prepared(&mut engine, 200, 2, true)?;
    engine.accept(300, RecordNumber(11), &mut feedback(1, 1, &[]))?;
    assert_eq!(engine.unconfirmed(), 0);
    assert!(!engine.send_drained());
    assert_eq!(
        engine.replace_send(config(1), RecordNumber(12)),
        Err(Error::NotDrained)
    );
    assert_eq!(engine.pending_output(), Some(retry));
    engine.confirm_output_at(400, 250, retry)?;
    assert!(engine.send_drained());
    assert_eq!(engine.unconfirmed(), 0);
    assert!(engine.data_deadline().is_none());
    assert_eq!(
        engine.confirm_output_at(400, 250, retry),
        Err(Error::OutputToken)
    );
    Ok(())
}
#[test]
fn earned_and_tail_repairs_keep_exact_seed_bytes_and_recover_lost_short_source() -> TestResult {
    for numerator in [0, 1] {
        let mut c = config(1);
        c.codec.repair_numerator = numerator;
        c.codec.repair_denominator = 1;
        let mut sender = Engine::new(c)?;
        let mut reference = Engine::new(c)?;
        let mut receiver = Engine::new(c)?;
        let native = offer(&mut sender, 10, 0)?;
        offer(&mut reference, 10, 0)?;
        let (source, source_bytes) = prepared(&mut sender, 10, 1, true)?;
        assert_eq!(body(&mut reference, 1000, 1, true)?, source_bytes);
        sender.confirm_output_at(1000, 1000, source)?;
        let due = if numerator == 0 { 2000 } else { 1001 };
        let (repair, wire) = prepared(&mut sender, due, 2, true)?;
        assert_eq!(repair.kind(), EmissionKind::Repair);
        assert_eq!(sender.pending_output_channel(repair), ChannelId::new(0));
        assert!(!sender.pending_feedback(repair));
        assert_eq!(body(&mut reference, due, 2, true)?, wire);
        assert_eq!(prepared(&mut sender, 6000, 999, false)?.0, repair);
        // The source was deliberately lost; one actual GF equation restores it.
        receiver.accept(6000, RecordNumber(2), &mut wire.clone())?;
        assert_eq!(receiver.pop()?.ok_or("GF-restored short native")?, native);
        sender.confirm_output_at(6000, 5000, repair)?;
        if numerator == 0 {
            assert_eq!(sender.senders[0].deadline(), Some(15_000));
        }
    }
    Ok(())
}
#[test]
fn delayed_tail_acceptance_cannot_overwrite_newer_feedback_probe_state() -> TestResult {
    let mut sender = Engine::new(config(1))?;
    offer(&mut sender, 10, 0)?;
    let (first, _) = prepared(&mut sender, 10, 1, true)?;
    sender.confirm_output_at(1000, 1000, first)?;
    let (tail, _) = prepared(&mut sender, 2000, 2, true)?;
    sender.accept(5500, RecordNumber(20), &mut feedback(0, 1, &[]))?;
    let newer = sender.senders[0].deadline();
    assert_eq!(newer, Some(15_500));
    sender.confirm_output_at(6000, 5000, tail)?;
    assert_eq!(sender.senders[0].deadline(), newer);
    Ok(())
}
#[test]
fn frozen_feedback_commits_only_its_report_and_preserves_new_dirty_event() -> TestResult {
    let mut sender = Engine::new(config(1))?;
    let mut receiver = Engine::new(config(1))?;
    offer(&mut sender, 0, 0)?;
    let _lost = body(&mut sender, 0, 1, true)?;
    offer(&mut sender, 10, 1)?;
    receiver.accept(20, RecordNumber(2), &mut body(&mut sender, 10, 2, true)?)?;
    let (report, original) = prepared(&mut receiver, 100, 10, false)?;
    assert_eq!(receiver.pending_output_channel(report), None);
    assert!(receiver.pending_feedback(report));
    assert_eq!(receiver.park_output(report), Err(Error::OutputToken));
    assert_eq!(receiver.parked_output(), None);
    assert!(receiver.pending_feedback(report));
    assert!(!receiver.feedback_ready(200));
    assert!(receiver.feedback_deadline().is_none());
    assert!(receiver.feedback_opportunity().is_none());
    assert_eq!(u32::from_be_bytes(original[5..9].try_into()?), 2);
    assert_eq!(original[11], 0);
    offer(&mut sender, 110, 2)?;
    receiver.accept(150, RecordNumber(3), &mut body(&mut sender, 110, 3, true)?)?;
    assert_eq!(prepared(&mut receiver, 200, 11, false)?.1, original);
    assert!(receiver.pending_feedback(report));
    receiver.confirm_output_at(200, 120, report)?;
    assert!(!receiver.pending_feedback(report));
    let (next, bytes) = prepared(&mut receiver, 220, 11, false)?;
    assert!(!receiver.pending_feedback(report));
    assert!(receiver.pending_feedback(next));
    assert_eq!(u32::from_be_bytes(bytes[5..9].try_into()?), 3);
    assert_eq!(
        bytes[11], 0,
        "later source was not in the frozen reported_end"
    );
    receiver.confirm_output_at(220, 220, next)?;
    Ok(())
}
