use super::*;

// Independent byte vectors cover each existing kind, both meter lengths,
// every truncated prefix, bad magic, unknown tags and trailing garbage.
fn exact(msg: HubControlMsg, kind: u8, body: &[u8]) {
    let mut wire = vec![b'L', b'H', kind];
    wire.extend_from_slice(body);
    assert_eq!(msg.encode(), wire);
    let mut tagged = vec![6];
    tagged.extend_from_slice(&wire);
    assert_eq!(msg.encode_frame(wire.len()), Err(HubError::Capacity));
    assert_eq!(msg.encode_frame(tagged.len()), Ok(tagged));
    assert_eq!(HubControlMsg::decode(&wire), Some(msg));
    for n in 0..wire.len() {
        if kind == 7 && n == 151 {
            continue; // The v1 response is a valid prefix of v2.
        }
        assert!(
            HubControlMsg::decode(&wire[..n]).is_none(),
            "kind {kind}, length {n}"
        );
    }
    for bad in [0, 1, 2] {
        let mut corrupted = wire.clone();
        corrupted[bad] = 0xff;
        assert!(HubControlMsg::decode(&corrupted).is_none());
    }
    wire.push(0);
    assert!(HubControlMsg::decode(&wire).is_none());
}

#[test]
fn keepalive_credit_and_tests() {
    let seq = 0x0102030405060708;
    let time = 0x1112131415161718;
    let bytes = &[1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 24];
    exact(
        HubControlMsg::KeepalivePing {
            seq,
            tx_micros: time,
        },
        1,
        bytes,
    );
    exact(
        HubControlMsg::KeepalivePong {
            seq,
            echo_tx_micros: time,
        },
        2,
        bytes,
    );
    exact(
        HubControlMsg::CreditUpdate {
            window_bytes: 0x05060708,
            drain_bps: time,
        },
        3,
        &bytes[4..],
    );
    exact(
        HubControlMsg::TunnelTest {
            test_id: 0x01020304,
            kind: 3,
            seq,
            value: time,
            payload: vec![0xaa, 0xbb],
        },
        10,
        &[
            1, 2, 3, 4, 3, 1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 24, 0, 2, 0xaa, 0xbb,
        ],
    );
}

#[test]
fn tuning_covers_and_budgets() {
    let req_id = 0x01020304;
    let compression = HubCompression::Lz4;
    let rate = 0x0102030405060708;
    let other = 0x1112131415161718;
    exact(
        HubControlMsg::LiveTuneRequest {
            req_id,
            fec_num: 1,
            fec_den: 4,
            compression,
            device_mtu: 1500,
            path_mtu: 1400,
            rate_budget_bps: rate,
        },
        4,
        &[
            1, 2, 3, 4, 0, 1, 0, 4, 1, 5, 220, 5, 120, 1, 2, 3, 4, 5, 6, 7, 8,
        ],
    );
    exact(
        HubControlMsg::LiveTuneAck {
            req_id,
            accepted: false,
            fec_num: 1,
            fec_den: 4,
            compression,
            device_mtu: 1500,
            path_mtu: 1400,
            rate_budget_bps: rate,
        },
        5,
        &[
            1, 2, 3, 4, 0, 0, 1, 0, 4, 1, 5, 220, 5, 120, 1, 2, 3, 4, 5, 6, 7, 8,
        ],
    );
    exact(
        HubControlMsg::CoverSwitchRequest {
            req_id,
            appearance: 3,
        },
        8,
        &[1, 2, 3, 4, 3],
    );
    exact(
        HubControlMsg::CoverSwitchAck {
            req_id,
            accepted: true,
            appearance: 2,
        },
        9,
        &[1, 2, 3, 4, 1, 2],
    );
    exact(
        HubControlMsg::RateBudgetRequest {
            req_id,
            send_rate_bps: rate,
            receive_rate_bps: other,
        },
        15,
        &[
            1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 24,
        ],
    );
    exact(
        HubControlMsg::RateBudgetAck {
            req_id,
            accepted: true,
            effective_send_rate_bps: rate,
            effective_receive_rate_bps: other,
        },
        16,
        &[
            1, 2, 3, 4, 1, 1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 24,
        ],
    );
}

#[test]
fn epoch_transitions() {
    let req_id = 0x01020304;
    let next_epoch = 0x05060708;
    let config_digest = std::array::from_fn(|i| i as u8);
    let body = |prefix: &[u8]| [prefix, &config_digest].concat();
    exact(
        HubControlMsg::RecordSwitchPrepare {
            req_id,
            next_epoch,
            mode: HubDataPlaneMode::Packed,
            tx_mux_channels: 3,
            rx_mux_channels: 5,
            mux_mapping: HubMuxMapping::ConnectionRoundRobin,
            fec_num: 1,
            fec_den: 4,
            compression: HubCompression::Lz4,
            config_digest,
        },
        11,
        &body(&[1, 2, 3, 4, 5, 6, 7, 8, 4, 3, 5, 1, 0, 1, 0, 4, 1]),
    );
    exact(
        HubControlMsg::RecordSwitchReady {
            req_id,
            next_epoch,
            accepted: false,
            config_digest,
        },
        12,
        &body(&[1, 2, 3, 4, 5, 6, 7, 8, 0]),
    );
    exact(
        HubControlMsg::RecordSwitchCommit {
            req_id,
            next_epoch,
            config_digest,
        },
        13,
        &body(&[1, 2, 3, 4, 5, 6, 7, 8]),
    );
    exact(
        HubControlMsg::RecordSwitchCommitAck {
            req_id,
            next_epoch,
            applied: true,
            config_digest,
        },
        14,
        &body(&[1, 2, 3, 4, 5, 6, 7, 8, 1]),
    );
}

#[test]
fn both_meter_generations() {
    let req_id = 0x01020304;
    exact(HubControlMsg::MetersRequest { req_id }, 6, &[1, 2, 3, 4]);
    let metrics = HubPeerMetrics {
        tx_packets: 1,
        tx_bytes: 2,
        rx_packets: 3,
        rx_bytes: 4,
        wire_tx_packets: 5,
        wire_tx_bytes: 6,
        wire_rx_packets: 7,
        wire_rx_bytes: 8,
        tx_drops: 9,
        rx_drops: 10,
        rtt_micros: 11,
        swift_sources: 12,
        swift_repairs: 13,
        swift_retransmits: 14,
        swift_recovered: 15,
        swift_duplicates: 16,
        rate_budget_bps: 17,
        fec_numerator: 1,
        fec_denominator: 4,
        device_mtu: 1500,
        path_mtu: 1400,
        receive_rate_budget_bps: 18,
        mux_admitted_packets: 19,
        record_epoch: 20,
        tx_mux_channels: 3,
        rx_mux_channels: 5,
    };
    let mut legacy = Vec::new();
    for v in 1u8..=17 {
        legacy.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, v]);
    }
    legacy.extend_from_slice(&[0, 1, 0, 4, 5, 220, 5, 120]);
    assert_eq!(metrics.encode_legacy(), legacy);
    let v1 = HubPeerMetrics {
        receive_rate_budget_bps: 17,
        mux_admitted_packets: 0,
        record_epoch: 1,
        tx_mux_channels: 1,
        rx_mux_channels: 1,
        ..metrics
    };
    let old = [&[b'L', b'H', 7, 1, 2, 3, 4][..], &legacy].concat();
    assert_eq!(
        HubControlMsg::decode(&old),
        Some(HubControlMsg::MetersResponse {
            req_id,
            metrics: v1
        })
    );
    let mut body = old[3..].to_vec();
    body.extend_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 19, 0, 0, 0, 20, 3, 5,
    ]);
    exact(HubControlMsg::MetersResponse { req_id, metrics }, 7, &body);
}

#[test]
fn invalid_flags_and_enum_tags() {
    for (kind, len, offset) in [
        (4, 21, 8),
        (5, 22, 4),
        (5, 22, 9),
        (9, 6, 4),
        (11, 49, 8),
        (11, 49, 11),
        (11, 49, 16),
        (12, 41, 8),
        (14, 41, 8),
        (16, 21, 4),
    ] {
        let mut wire = vec![b'L', b'H', kind];
        wire.resize(3 + len, 0);
        assert!(HubControlMsg::decode(&wire).is_some());
        wire[3 + offset] = 0xff;
        assert!(HubControlMsg::decode(&wire).is_none());
    }
}

#[test]
fn test_frame_boundaries_are_exact() {
    let chunk = |n| HubControlMsg::TunnelTest {
        test_id: 5,
        kind: 5,
        seq: 42,
        value: 0,
        payload: vec![1; n],
    };
    for limit in [0, 26] {
        assert_eq!(chunk(0).encode_frame(limit), Err(HubError::Capacity));
    }
    for (limit, n) in [
        (27, 0),
        (28, 1),
        (512, 485),
        (1226, 1199),
        (1227, 1200),
        (usize::MAX, 1200),
    ] {
        assert_eq!(HubControlMsg::test_payload_limit(limit), n);
        let msg = chunk(n);
        let frame = msg.encode_frame(limit);
        assert_eq!(frame.as_ref().map(Vec::len), Ok(n + 27));
        assert_eq!(
            frame.ok().and_then(|b| HubControlMsg::decode(&b[1..])),
            Some(msg)
        );
        assert_eq!(chunk(n + 1).encode_frame(limit), Err(HubError::Capacity));
    }
    let mut legacy = chunk(1201).encode();
    assert_eq!(legacy, chunk(1200).encode());
    legacy[24..26].copy_from_slice(&1201u16.to_be_bytes());
    legacy.push(1);
    assert!(HubControlMsg::decode(&legacy).is_none());
}

#[test]
fn paired_frames_have_exact_lengths_and_canonical_phase_tags() {
    let mut frame = PairFrame {
        phase: PairPhase::Prepare,
        id: 1,
        epoch: 2,
        digest: [7; 32],
        change: PairChange::Rates(3, 4),
    };
    let mut body = vec![1, 0, 0, 0, 1, 0, 0, 0, 2];
    body.extend([7; 32]);
    body.push(1);
    body.extend(3_u64.to_be_bytes());
    body.extend(4_u64.to_be_bytes());
    exact(HubControlMsg::Paired(frame), 17, &body);
    for change in [
        PairChange::Tune(1, 4, HubCompression::Lz4, 1500, 1350, 1),
        PairChange::Record(
            HubDataPlaneMode::Direct,
            1,
            1,
            HubMuxMapping::default(),
            0,
            1,
            HubCompression::Lz4,
        ),
    ] {
        frame.change = change;
        for phase in [
            PairPhase::Ready,
            PairPhase::Commit,
            PairPhase::Applied,
            PairPhase::Refused,
        ] {
            frame.phase = phase;
            let wire = HubControlMsg::Paired(frame).encode();
            exact(HubControlMsg::Paired(frame), 17, &wire[3..]);
            for pos in [3, 7, 11, 44] {
                let mut bad = wire.clone();
                bad[pos] = 0;
                assert!(HubControlMsg::decode(&bad).is_none());
            }
        }
    }
}
