//! Compare numbered Swift bodies at the Hub envelope boundary. Channel zero
//! is unmodified by Common. Hub feedback carries no seed.
use super::*;
use l2tunnel_swift::{
    header,
    records::{self, EmissionKind, Engine, RecordNumber},
};

const MODES: [HubDataPlaneMode; 2] = [HubDataPlaneMode::SwiftArq, HubDataPlaneMode::SwiftFec];

struct Pair {
    hub: HubSessionPipeline,
    common: Engine,
}

impl Pair {
    fn new(profile: HubNegotiatedProfile) -> TestResult<Self> {
        let codec = swift_config_for(&profile, 1)?;
        Ok(Self {
            hub: HubSessionPipeline::new(PacketLayer::Ethernet, Some(profile), 0)?,
            common: Engine::new(records::Config {
                codec,
                channels: 1,
                layer: records::Layer::Ethernet,
                max_native: codec.max_packet - header::MAX_EXPANSION,
            })?,
        })
    }
    fn emit(&mut self, now: u64, number: RecordNumber) -> TestResult<Option<Vec<u8>>> {
        let hub = self.hub.poll_outbound(now);
        let limit = self.common.body_limit();
        let emission = self
            .common
            .prepare_emission_with_limits(now, number, true, limit, limit)?;
        let (hub, emission) = match (hub, emission) {
            (None, None) => return Ok(None),
            (Some(hub), Some(emission)) => (hub, emission),
            _ => return Err(format!("readiness differs at {now} us").into()),
        };
        let feedback = emission.kind() == EmissionKind::Feedback;
        assert_eq!(hub.strong_control, feedback);
        let data = if feedback {
            assert_eq!(hub.bytes[0], TAG_SWIFT_FEEDBACK);
            &hub.bytes[1..]
        } else {
            assert_eq!(hub.bytes[0], TAG_SWIFT_DATA);
            assert_eq!(hub.bytes[1..9], number.0.to_be_bytes());
            &hub.bytes[9..]
        };
        assert!(data == emission.body(), "wire mismatch at {now} us");
        let witness = self.common.pending_output().ok_or("missing pending body")?;
        self.common.confirm_output_at(now, now, witness)?;
        Ok(Some(hub.bytes))
    }

    fn accept(&mut self, now: u64, mut wire: Vec<u8>, delivered: &mut Vec<Vec<u8>>) -> TestResult {
        let start = delivered.len();
        self.hub
            .on_wire_payload(now, &wire, true, delivered, &mut Vec::new());
        if wire[0] == TAG_SWIFT_FEEDBACK {
            self.common.accept(now, RecordNumber(now), &mut wire[1..])?;
        } else {
            let seed = RecordNumber(u64::from_be_bytes(wire[1..9].try_into()?));
            self.common.accept(now, seed, &mut wire[9..])?;
        }
        for packet in &delivered[start..] {
            assert_eq!(self.common.pop()?, Some(packet.as_slice()));
        }
        assert_eq!(self.common.pop()?, None);
        Ok(())
    }
}

// Both engines emit 0 || packet for a non-context literal that Hub
// leaves uncompressed under LZ4. Exercise only that intersection here.
fn compare_literals(mode: HubDataPlaneMode, loss: bool) -> TestResult {
    let profile = negotiate_with(mode, HubCompression::Lz4)?;
    assert_ne!(profile.capabilities & capabilities::LZ4_COMPRESSION, 0);
    let mut tx = Pair::new(profile)?;
    let mut rx = Pair::new(profile)?;
    let mut inputs = Vec::new();
    for id in 0..100 {
        let mut packet = frame(id, 60); // Below Hub's compression threshold.
        packet[12..14].copy_from_slice(&[0x88, 0xb5]);
        assert!(tx.hub.enqueue_inner_packet(0, &packet));
        let records::ObservedAdmission::Accepted { encoding, .. } =
            tx.common.offer_observed(0, &packet)?
        else {
            return Err("Swift admission".into());
        };
        assert_eq!(encoding.kind, header::EncodingKind::Literal);
        inputs.push(packet);
    }
    let mut delivered = Vec::new();
    let mut seed = 1;
    let mut held = None;
    for now in (1000..=60000).step_by(1000) {
        if let Some(wire) = tx.emit(now, RecordNumber(seed))? {
            assert_eq!(wire[0], TAG_SWIFT_DATA);
            match (loss, seed) {
                (true, 1) => (),
                (true, 2) => held = Some(wire),
                _ => {
                    rx.accept(now, wire, &mut delivered)?;
                    if let Some(earlier) = held.take() {
                        rx.accept(now, earlier, &mut delivered)?;
                    }
                }
            }
            seed += 1;
        }
        // Let the first repair arrive before soliciting retransmissions.
        if now >= 5000
            && let Some(feedback) = rx.emit(now, RecordNumber(now))?
        {
            assert_eq!(feedback[0], TAG_SWIFT_FEEDBACK);
            tx.accept(now, feedback, &mut Vec::new())?;
        }
    }
    let sent = tx.common.stats().sender;
    let received = rx.common.stats().receiver;
    assert_eq!(tx.hub.swift_sender.as_ref().ok_or("sender")?.stats(), sent);
    assert_eq!(
        rx.hub.swift_receiver.as_ref().ok_or("receiver")?.stats(),
        received
    );
    assert!(sent.sources >= 3 && received.feedback > 0 && held.is_none());
    if loss {
        if mode == HubDataPlaneMode::SwiftArq {
            assert!(sent.retransmits > 0);
        } else {
            assert!(sent.repairs > 0 && received.recovered > 0);
        }
    }
    assert!(
        delivered == inputs,
        "delivery mismatch {mode:?} {sent:?} {received:?}"
    );
    assert!(tx.common.send_drained() && rx.common.receive_drained());
    Ok(())
}

#[test]
fn swift_lz4_literal_recovery_trace() -> TestResult {
    for mode in MODES {
        compare_literals(mode, false)?;
        compare_literals(mode, true)?;
    }
    Ok(())
}

// Both matched paths must round-trip. Check the result of substituting a
// Common body behind the unchanged Hub envelope separately.
fn compare_framing(
    mode: HubDataPlaneMode,
    compression: HubCompression,
    packet: &[u8],
    expected: header::EncodingKind,
) -> TestResult {
    let profile = negotiate_with(mode, compression)?;
    let mut tx = Pair::new(profile)?;
    let mut rx = Pair::new(profile)?;
    let mut mixed = HubSessionPipeline::new(PacketLayer::Ethernet, Some(profile), 0)?;
    assert!(tx.hub.enqueue_inner_packet(0, packet));
    let records::ObservedAdmission::Accepted { encoding, .. } =
        tx.common.offer_observed(0, packet)?
    else {
        return Err("Swift admission".into());
    };
    assert_eq!(encoding.kind, expected);
    let mut wire = tx.hub.poll_outbound(1000).ok_or("missing source")?.bytes;
    assert_eq!(wire[0], TAG_SWIFT_DATA);
    let seed = RecordNumber(u64::from_be_bytes(wire[1..9].try_into()?));
    let mut body = tx
        .common
        .poll(1000, seed, true)?
        .ok_or("missing candidate")?
        .to_vec();
    assert_ne!(wire[9..], body);

    let mut delivered = Vec::new();
    rx.hub
        .on_wire_payload(1000, &wire, true, &mut delivered, &mut Vec::new());
    assert_eq!(delivered, [packet]);
    wire.truncate(9);
    wire.extend_from_slice(&body);
    rx.common.accept(1000, seed, &mut body)?;
    assert_eq!(rx.common.pop()?, Some(packet));
    delivered.clear();
    mixed.on_wire_payload(1000, &wire, true, &mut delivered, &mut Vec::new());
    match (compression, expected) {
        (HubCompression::None, _) => {
            // Hub interprets Common's literal tag as part of the destination MAC.
            assert_eq!(delivered, [[&[0][..], packet].concat()]);
        }
        (_, header::EncodingKind::LiteralContext) => {
            // Tag one selects LZ4 in Hub and a context update in Common.
            assert!(delivered.is_empty());
            assert_eq!(mixed.metrics.rx_drops, 1);
        }
        _ => assert_eq!(delivered, [packet]),
    }
    Ok(())
}

#[test]
fn swift_owner_requires_explicit_header_compatibility() -> TestResult {
    let mut literal = frame(17, 512);
    literal[12..14].copy_from_slice(&[0x88, 0xb5]);
    for mode in MODES {
        // The compressible frame has a different Hub body in both profiles.
        for compression in [HubCompression::None, HubCompression::Lz4] {
            compare_framing(mode, compression, &literal, header::EncodingKind::Literal)?;
        }
        compare_framing(
            mode,
            HubCompression::Lz4,
            &frame(18, 60),
            header::EncodingKind::LiteralContext,
        )?;
    }
    Ok(())
}

#[test]
fn final_ack_and_next_send_in_one_tick_recover_in_both_owners() -> TestResult {
    for mode in MODES {
        let profile = negotiate_with(mode, HubCompression::Lz4)?;
        let mut tx = Pair::new(profile)?;
        let mut rx = Pair::new(profile)?;
        let mut delivered = Vec::new();
        let mut expected = Vec::new();
        let mut offer = |tx: &mut Pair, id, now| -> TestResult {
            let mut packet = frame(id, 60);
            packet[12..14].copy_from_slice(&[0x88, 0xb5]);
            assert!(tx.hub.enqueue_inner_packet(now, &packet));
            assert!(matches!(
                tx.common.offer_observed(now, &packet)?,
                records::ObservedAdmission::Accepted { .. }
            ));
            expected.push(packet);
            Ok(())
        };
        offer(&mut tx, 1, 0)?;
        let first = tx.emit(1000, RecordNumber(1))?.ok_or("initial source")?;
        rx.accept(47_000, first, &mut delivered)?;
        let ack = rx.emit(47_000, RecordNumber(1))?.ok_or("first ACK")?;

        // The second packet is due to flush when feedback retires the first.
        offer(&mut tx, 2, 92_000)?;
        tx.accept(93_000, ack, &mut Vec::new())?;
        assert!(tx.emit(93_000, RecordNumber(2))?.is_some()); // lost
        let due = tx.common.data_deadline().ok_or("missing tail probe")?;
        assert_eq!(tx.hub.next_deadline_micros(93_000), Some(due));
        assert!(tx.emit(due - 1, RecordNumber(3))?.is_none());
        let probe = tx.emit(due, RecordNumber(3))?.ok_or("missing repair")?;
        rx.accept(due + 46_000, probe, &mut delivered)?;
        assert_eq!(delivered, expected);
        let ack = rx.emit(due + 46_000, RecordNumber(2))?.ok_or("final ACK")?;
        tx.accept(due + 92_000, ack, &mut Vec::new())?;
        assert!(tx.common.send_drained());
        assert_eq!(
            tx.hub
                .swift_observation()
                .ok_or("Swift sender")?
                .unconfirmed,
            0
        );
    }
    Ok(())
}
