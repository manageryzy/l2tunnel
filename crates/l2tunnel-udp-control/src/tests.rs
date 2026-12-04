#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;

fn config() -> Config {
    Config::new(
        Path {
            client: "127.0.0.1:31001".parse().unwrap(),
            server: "127.0.0.1:31002".parse().unwrap(),
        },
        [9; 32],
        7,
    )
    .unwrap()
}
fn gates(config: Config, nonce: u8) -> (ClientGate, ServerGate) {
    (
        ClientGate::new(config, Secret::new([1; 32]), [nonce; 16], Duration::ZERO).unwrap(),
        ServerGate::new(
            config,
            Secret::new([1; 32]),
            Secret::new([2; 32]),
            Duration::ZERO,
        )
        .unwrap(),
    )
}
fn exchange(
    config: Config,
    client: &mut ClientGate,
    server: &mut ServerGate,
    now: Duration,
) -> (PathTicket, PathTicket, GateFrame) {
    let hello = client.poll(now).unwrap().unwrap();
    let GateEvent::Retry(retry) = server
        .receive(config.path.client, &hello, [3; 16], now)
        .unwrap()
    else {
        panic!("expected retry")
    };
    let client_ticket = client
        .receive_retry(config.path.server, &retry, now)
        .unwrap()
        .unwrap();
    let echo = client.poll(now).unwrap().unwrap();
    let GateEvent::Accepted(server_ticket) = server
        .receive(config.path.client, &echo, [4; 16], now)
        .unwrap()
    else {
        panic!("expected ticket")
    };
    assert_eq!(client_ticket.session(), server_ticket.session());
    (client_ticket, server_ticket, echo)
}
fn engines(config: Config) -> (ControlEngine, ControlEngine) {
    let (mut client, mut server) = gates(config, 8);
    let (a, b, _) = exchange(config, &mut client, &mut server, Duration::ZERO);
    (
        ControlEngine::new(a, Duration::ZERO).unwrap(),
        ControlEngine::new(b, Duration::ZERO).unwrap(),
    )
}

#[test]
fn gate_cookie_replay_quarantine_and_absolute_deadline() {
    let config = config();
    let (mut client, mut server) = gates(config, 8);
    let (a, b, echo) = exchange(config, &mut client, &mut server, Duration::ZERO);
    assert_eq!(b.deadline(), config.handshake_timeout);
    assert!(
        matches!(server.receive(config.path.client, &echo, [4; 16], Duration::from_secs(1)).unwrap(), GateEvent::Duplicate(id) if id == a.session())
    );
    server.finish(a.session(), Duration::from_secs(1)).unwrap();
    assert_eq!(server.statistics().retained_sessions, 1);
    assert!(matches!(
        server
            .receive(config.path.client, &echo, [4; 16], Duration::from_secs(2))
            .unwrap(),
        GateEvent::Ignored
    ));
    server.expire(config.cookie_ttl).unwrap();
    assert_eq!(server.statistics().retained_sessions, 0);
    assert!(matches!(
        server
            .receive(config.path.client, &echo, [4; 16], config.cookie_ttl)
            .unwrap(),
        GateEvent::Ignored
    ));
    assert!(matches!(
        server.expire(Duration::ZERO),
        Err(Error::TimeRegression)
    ));
    assert!(matches!(
        client.poll(config.handshake_timeout),
        Err(Error::Expired)
    ));
}

#[test]
fn gate_truncation_mac_tuple_profile_and_amplification_quota() {
    let mut config = config();
    config.gate_responses = 2;
    let (mut client, mut server) = gates(config, 8);
    let hello = client.poll(Duration::ZERO).unwrap().unwrap();
    for length in 0..GATE_BYTES {
        assert!(matches!(
            server
                .receive(
                    config.path.client,
                    &hello[..length],
                    [3; 16],
                    Duration::ZERO
                )
                .unwrap(),
            GateEvent::Ignored
        ));
    }
    for index in [0, 1, 2, 3, 4, 8, 48, 112, 143] {
        let mut forged = hello;
        forged[index] ^= 1;
        assert!(matches!(
            server
                .receive(config.path.client, &forged, [3; 16], Duration::ZERO)
                .unwrap(),
            GateEvent::Ignored
        ));
    }
    assert!(matches!(
        server
            .receive(config.path.server, &hello, [3; 16], Duration::ZERO)
            .unwrap(),
        GateEvent::Ignored
    ));
    for expected in [true, true, false] {
        assert_eq!(
            matches!(
                server
                    .receive(config.path.client, &hello, [3; 16], Duration::ZERO)
                    .unwrap(),
                GateEvent::Retry(_)
            ),
            expected
        );
    }
    let stats = server.statistics();
    assert_eq!(stats.response_bytes, 288);
    assert_eq!(stats.validated_request_bytes, 432);
    assert_eq!(stats.retained_sessions, 0);
    assert!(matches!(
        server
            .receive(config.path.client, &hello, [3; 16], config.interval)
            .unwrap(),
        GateEvent::Retry(_)
    ));
}

#[test]
fn gate_capacity_retry_attempts_and_config_arithmetic_are_bounded() {
    let mut config = config();
    config.pending_sessions = 1;
    let (mut client, mut server) = gates(config, 8);
    let (_, _, _) = exchange(config, &mut client, &mut server, Duration::ZERO);
    let mut second =
        ClientGate::new(config, Secret::new([1; 32]), [9; 16], Duration::ZERO).unwrap();
    let hello = second.poll(Duration::ZERO).unwrap().unwrap();
    assert!(matches!(
        server
            .receive(config.path.client, &hello, [3; 16], Duration::ZERO)
            .unwrap(),
        GateEvent::Ignored
    ));
    assert_eq!(server.statistics().retained_sessions, 1);
    let mut short = config;
    short.gate_attempts = 1;
    let (mut client, _) = gates(short, 7);
    client.poll(Duration::ZERO).unwrap();
    assert_eq!(client.poll(short.initial_rto), Err(Error::RetryExhausted));
    let mut invalid = config;
    invalid.outer_overhead = usize::MAX;
    assert_eq!(invalid.profile_digest(), Err(Error::Configuration));
    assert!(matches!(
        ClientGate::new(config, Secret::new([1; 32]), [9; 16], Duration::MAX),
        Err(Error::TimeOverflow)
    ));
}

#[test]
fn forged_cookie_even_with_admission_key_cannot_allocate() {
    let config = config();
    let (mut client, mut server) = gates(config, 8);
    let hello = client.poll(Duration::ZERO).unwrap().unwrap();
    let GateEvent::Retry(retry) = server
        .receive(config.path.client, &hello, [3; 16], Duration::ZERO)
        .unwrap()
    else {
        panic!("retry")
    };
    client
        .receive_retry(config.path.server, &retry, Duration::ZERO)
        .unwrap();
    let mut echo = client.poll(Duration::ZERO).unwrap().unwrap();
    echo[80] ^= 1;
    let tag = mac_family(
        &Secret::new([1; 32]),
        b"l2tunnel/openvpn-like/admission/v1\0",
        &echo[..112],
        config.path,
    );
    echo[112..].copy_from_slice(&tag);
    assert!(matches!(
        server
            .receive(config.path.client, &echo, [4; 16], Duration::ZERO)
            .unwrap(),
        GateEvent::Ignored
    ));
    assert_eq!(server.statistics().retained_sessions, 0);
}

#[test]
fn control_integrity_context_replay_and_partial_read() {
    let config = config();
    let (mut a, mut b) = engines(config);
    assert_eq!(
        a.write(b"arbitrary secret TLS bytes", Duration::ZERO)
            .unwrap(),
        26
    );
    let mut buffer = vec![0; a.max_datagram_bytes()];
    assert_eq!(
        a.poll(Duration::ZERO, &mut buffer[..10]),
        Err(Error::OutputTooSmall)
    );
    assert_eq!(a.statistics().transmitted_packets, 0);
    let length = a.poll(Duration::ZERO, &mut buffer).unwrap().unwrap();
    let packet = &buffer[..length];
    for cut in 0..length {
        assert!(
            b.receive(config.path.client, &packet[..cut], Duration::ZERO)
                .is_err()
        );
    }
    let mut changed = packet.to_vec();
    changed[40] ^= 1;
    assert_eq!(
        b.receive(config.path.client, &changed, Duration::ZERO),
        Err(Error::Authentication)
    );
    assert_eq!(
        a.receive(config.path.server, packet, Duration::ZERO),
        Err(Error::Malformed)
    );
    assert_eq!(
        b.receive(config.path.server, packet, Duration::ZERO),
        Err(Error::Malformed)
    );
    assert_eq!(
        b.receive(config.path.client, packet, Duration::ZERO)
            .unwrap(),
        ReceiveOutcome::Fresh
    );
    assert_eq!(
        b.receive(config.path.client, packet, Duration::ZERO)
            .unwrap(),
        ReceiveOutcome::Replay
    );
    let mut output = Vec::new();
    let mut piece = [0; 3];
    loop {
        let count = b.read(&mut piece, Duration::ZERO).unwrap();
        if count == 0 {
            break;
        }
        output.extend_from_slice(&piece[..count]);
    }
    assert_eq!(output, b"arbitrary secret TLS bytes");
    assert_eq!(b.statistics().receive_bytes, 0);
    assert_eq!(b.statistics().received_packets, 1);
    assert_eq!(b.statistics().replay_packets, 1);
    assert_eq!(
        a.statistics().transmitted_ip_bytes,
        (length + config.outer_overhead) as u64
    );
}

#[test]
fn control_credit_reserve_and_retry_use_fresh_outer_numbers() {
    let mut config = config();
    config.control_packets = 2;
    config.control_bytes = config.path_mtu + config.ack_charge();
    let (mut a, mut b) = engines(config);
    let mut buffer = vec![0; a.max_datagram_bytes()];
    a.write(b"left", Duration::ZERO).unwrap();
    a.write(b"next", Duration::ZERO).unwrap();
    b.write(b"right", Duration::ZERO).unwrap();
    let n = a.poll(Duration::ZERO, &mut buffer).unwrap().unwrap();
    let first = buffer[..n].to_vec();
    b.receive(config.path.client, &first, Duration::ZERO)
        .unwrap();
    assert!(a.poll(Duration::ZERO, &mut buffer).unwrap().is_none());
    let n = b.poll(Duration::ZERO, &mut buffer).unwrap().unwrap();
    a.receive(config.path.server, &buffer[..n], Duration::ZERO)
        .unwrap();
    let n = a.poll(config.arq.ack_delay, &mut buffer).unwrap().unwrap();
    assert_eq!(buffer[0], 40); // Reserved feedback progresses despite exhausted source allowance.
    b.receive(config.path.client, &buffer[..n], config.arq.ack_delay)
        .unwrap();
    assert_eq!(a.statistics().transmitted_packets, 2);
    // Drop B's ACK for A; the eventual source retry keeps bytes but has a new outer PN.
    let n = a
        .poll(config.arq.initial_rto, &mut buffer)
        .unwrap()
        .unwrap();
    assert_ne!(&buffer[20..28], &first[20..28]);
    assert_eq!(&buffer[32..n - 32], &first[32..first.len() - 32]);
    assert_eq!(
        b.receive(config.path.client, &buffer[..n], config.arq.initial_rto)
            .unwrap(),
        ReceiveOutcome::Fresh
    );
}

#[test]
fn bidirectional_independent_bytes_survive_drops_reordering_and_duplicates() {
    let config = config();
    let (mut a, mut b) = engines(config);
    let left: Vec<_> = (0..40_000).map(|n| (n * 37) as u8).collect();
    let right: Vec<_> = (0..27_000).map(|n| (n * 71 + 13) as u8).collect();
    let (mut left_at, mut right_at) = (0, 0);
    let (mut got_left, mut got_right) = (Vec::new(), Vec::new());
    let mut network: Vec<(usize, bool, Vec<u8>)> = Vec::new();
    let mut emitted = 0;
    let mut scratch = vec![0; a.max_datagram_bytes()];
    for tick in 0..20_000 {
        let now = Duration::from_millis(tick as u64);
        left_at += a.write(&left[left_at..], now).unwrap();
        right_at += b.write(&right[right_at..], now).unwrap();
        for (toward_b, engine) in [(true, &mut a), (false, &mut b)] {
            for _ in 0..8 {
                let Some(n) = engine.poll(now, &mut scratch).unwrap() else {
                    break;
                };
                emitted += 1;
                if emitted % 7 == 0 {
                    continue;
                }
                network.push((tick + emitted % 11, toward_b, scratch[..n].to_vec()));
                if emitted % 13 == 0 {
                    network.push((tick + 13, toward_b, scratch[..n].to_vec()));
                }
            }
        }
        let mut index = network.len();
        while index > 0 {
            index -= 1;
            if network[index].0 > tick {
                continue;
            }
            let (_, toward_b, bytes) = network.swap_remove(index);
            let (target, peer) = if toward_b {
                (&mut b, config.path.client)
            } else {
                (&mut a, config.path.server)
            };
            target.receive(peer, &bytes, now).unwrap();
        }
        let mut piece = [0; 113];
        for (engine, output) in [(&mut b, &mut got_left), (&mut a, &mut got_right)] {
            for _ in 0..64 {
                let n = engine.read(&mut piece, now).unwrap();
                if n == 0 {
                    break;
                }
                output.extend_from_slice(&piece[..n]);
            }
            assert!(engine.statistics().send_bytes <= config.arq.send_bytes);
            assert!(
                engine.statistics().receive_bytes
                    <= config.arq.receive_bytes + config.arq.max_source_bytes
            );
        }
        if got_left.len() == left.len()
            && got_right.len() == right.len()
            && a.drained()
            && b.drained()
        {
            break;
        }
    }
    assert_eq!(got_left, left);
    assert_eq!(got_right, right);
    assert!(a.drained() && b.drained());
    assert!(emitted > (left.len() + right.len()) / config.arq.max_source_bytes);
}

#[test]
fn no_reader_and_no_ack_remain_bounded_and_fail_explicitly() {
    let mut config = config();
    config.arq.max_retries = 0;
    let (mut a, mut b) = engines(config);
    let source = vec![7; config.arq.max_source_bytes];
    for _ in 0..config.arq.send_records {
        assert_eq!(a.write(&source, Duration::ZERO).unwrap(), source.len());
    }
    assert_eq!(a.write(&source, Duration::ZERO).unwrap(), 0);
    let mut packet = vec![0; a.max_datagram_bytes()];
    let n = a.poll(Duration::ZERO, &mut packet).unwrap().unwrap();
    b.receive(config.path.client, &packet[..n], Duration::ZERO)
        .unwrap();
    assert_eq!(b.statistics().receive_bytes, source.len());
    assert!(matches!(
        a.poll(config.arq.initial_rto, &mut packet),
        Err(Error::Recovery(RecoveryError::RetryExhausted { .. }))
    ));
    assert_eq!(
        b.read(&mut [0; 1], config.handshake_timeout),
        Err(Error::Expired)
    );
}

#[test]
fn trusted_one_shot_promotion_preserves_packet_replay_recovery_and_absolute_expiry() {
    let config = config();
    let (mut a, mut b) = engines(config);
    a.write(b"retained before actual authentication", Duration::ZERO)
        .unwrap();
    let mut buffer = vec![0; a.max_datagram_bytes()];
    let n = a.poll(Duration::ZERO, &mut buffer).unwrap().unwrap();
    let first = buffer[..n].to_vec();
    b.receive(config.path.client, &first, Duration::ZERO)
        .unwrap();
    let original = a.statistics();
    let now = Duration::from_secs(1);
    let lease = Duration::from_secs(3600);
    a.promote_authenticated(lease, now).unwrap();
    b.promote_authenticated(lease, now).unwrap();
    assert_eq!(a.statistics(), original);
    assert_eq!(a.bootstrap_deadline(), config.handshake_timeout);
    assert_eq!(a.absolute_deadline(), now + lease);
    assert_eq!(
        a.promote_authenticated(lease, now),
        Err(Error::AlreadyPromoted)
    );
    let after_bootstrap = config.handshake_timeout + Duration::from_secs(1);
    let n = a.poll(after_bootstrap, &mut buffer).unwrap().unwrap();
    assert_ne!(&first[20..28], &buffer[20..28]);
    assert_eq!(&first[32..first.len() - 32], &buffer[32..n - 32]);
    assert_eq!(
        b.receive(config.path.client, &first, after_bootstrap)
            .unwrap(),
        ReceiveOutcome::Replay
    );
    assert_eq!(
        b.receive(config.path.client, &buffer[..n], after_bootstrap)
            .unwrap(),
        ReceiveOutcome::Fresh
    );
    let near_expiry = b.absolute_deadline() - Duration::from_micros(1);
    assert_eq!(
        b.receive(config.path.client, &first, near_expiry).unwrap(),
        ReceiveOutcome::Replay
    );
    assert_eq!(b.absolute_deadline(), now + lease);
    assert_eq!(b.read(&mut [0; 1], now + lease), Err(Error::Expired));
}

#[test]
fn promotion_rejects_late_regressed_invalid_and_overflow_without_changing_deadline() {
    let config = config();
    let (mut a, _) = engines(config);
    let original = a.absolute_deadline();
    assert_eq!(
        a.promote_authenticated(Duration::from_secs(3600), original),
        Err(Error::Expired)
    );
    assert_eq!(
        a.promote_authenticated(Duration::ZERO, Duration::ZERO),
        Err(Error::Configuration)
    );
    assert_eq!(
        a.promote_authenticated(Duration::from_secs(86_401), Duration::ZERO),
        Err(Error::Configuration)
    );
    a.write(b"x", Duration::from_secs(1)).unwrap();
    assert_eq!(
        a.promote_authenticated(Duration::from_secs(3600), Duration::ZERO),
        Err(Error::TimeRegression)
    );
    assert_eq!(a.absolute_deadline(), original);
    let now = Duration::from_micros(u64::MAX - 60_000_000);
    let mut client = ClientGate::new(config, Secret::new([1; 32]), [8; 16], now).unwrap();
    let mut server =
        ServerGate::new(config, Secret::new([1; 32]), Secret::new([2; 32]), now).unwrap();
    let (ticket, _, _) = exchange(config, &mut client, &mut server, now);
    let mut engine = ControlEngine::new(ticket, now).unwrap();
    let original = engine.absolute_deadline();
    assert_eq!(
        engine.promote_authenticated(Duration::from_secs(3600), now),
        Err(Error::TimeOverflow)
    );
    assert_eq!(engine.absolute_deadline(), original);
}

#[test]
fn dynamic_nat_client_binds_cookie_to_observed_source_address() -> Result<(), Error> {
    let mut cfg = config();
    cfg.path.client = "0.0.0.0:0".parse().map_err(|_| Error::Configuration)?;
    assert!(cfg.path.is_dynamic_client());
    let now = Duration::from_millis(10);
    let mut client = ClientGate::new(cfg, Secret::new([1; 32]), [9; 16], now)?;
    let mut server = ServerGate::new(cfg, Secret::new([1; 32]), Secret::new([2; 32]), now)?;

    let nat_a: SocketAddr = "192.168.210.172:54866"
        .parse()
        .map_err(|_| Error::Configuration)?;
    let nat_spoof: SocketAddr = "192.168.210.172:54867"
        .parse()
        .map_err(|_| Error::Configuration)?;

    let hello = client.poll(now)?.ok_or(Error::Malformed)?;
    let GateEvent::Retry(retry) = server.receive(nat_a, &hello, [7; 16], now)? else {
        panic!("expected Retry for dynamic NAT client");
    };
    let client_ticket = client
        .receive_retry(cfg.path.server, &retry, now)?
        .ok_or(Error::Malformed)?;
    let echo = client.poll(now)?.ok_or(Error::Malformed)?;

    // Echo replayed from a different NAT port must be ignored because the cookie binds nat_a.
    assert!(matches!(
        server.receive(nat_spoof, &echo, [8; 16], now)?,
        GateEvent::Ignored
    ));
    // Echo from the real NAT address succeeds and yields matching control engines.
    let GateEvent::Accepted(server_ticket) = server.receive(nat_a, &echo, [8; 16], now)? else {
        panic!("expected Accepted from observed NAT source");
    };
    let mut c_eng = ControlEngine::new(client_ticket, now)?;
    let mut s_eng = ControlEngine::new(server_ticket, now)?;
    assert_eq!(c_eng.write(b"mobile-nat-ok", now)?, 13);
    let mut buf = vec![0; c_eng.max_datagram_bytes()];
    let n = c_eng.poll(now, &mut buf)?.ok_or(Error::Malformed)?;
    assert_eq!(s_eng.receive(nat_a, &buf[..n], now)?, ReceiveOutcome::Fresh);
    let mut out = [0; 32];
    let got = s_eng.read(&mut out, now)?;
    assert_eq!(&out[..got], b"mobile-nat-ok");
    Ok(())
}

#[test]
fn hello_v2_blocks_legacy_cross_ip_delayed_and_post_restart_replays() -> Result<(), Error> {
    let mut cfg = config();
    cfg.path.client = "0.0.0.0:0".parse().map_err(|_| Error::Configuration)?;
    let policy = HelloReplayPolicy::default_hardened();
    let now = Duration::from_millis(10);
    let wall_t0: u64 = 1_750_000_000;

    let nat_client: SocketAddr = "198.51.100.10:41234"
        .parse()
        .map_err(|_| Error::Configuration)?;
    let prober_ip: SocketAddr = "203.0.113.99:55123"
        .parse()
        .map_err(|_| Error::Configuration)?;

    let mut server = ServerGate::with_replay_policy(
        cfg,
        Secret::new([1; 32]),
        Secret::new([2; 32]),
        now,
        policy,
    )?;

    // Legacy untimestamped Hello v1 is silently ignored when replay policy is active.
    let mut legacy_client = ClientGate::new(cfg, Secret::new([1; 32]), [11; 16], now)?;
    let legacy_hello = legacy_client.poll(now)?.ok_or(Error::Malformed)?;
    assert!(matches!(
        server.receive_with_wall_time(nat_client, &legacy_hello, [3; 16], now, Some(wall_t0))?,
        GateEvent::Ignored
    ));

    // Zero timestamp rejected at construction; invalid policies rejected.
    assert_eq!(
        ClientGate::new_timestamped(cfg, Secret::new([1; 32]), [12; 16], now, 0).err(),
        Some(Error::Configuration)
    );
    assert_eq!(
        ServerGate::with_replay_policy(
            cfg,
            Secret::new([1; 32]),
            Secret::new([2; 32]),
            now,
            HelloReplayPolicy {
                max_skew_secs: 0,
                seen_capacity: 16,
            },
        )
        .err(),
        Some(Error::Configuration)
    );

    // Valid HelloV2 succeeds.
    let mut client =
        ClientGate::new_timestamped(cfg, Secret::new([1; 32]), [12; 16], now, wall_t0)?;
    let hello_v2 = client.poll(now)?.ok_or(Error::Malformed)?;
    assert_eq!(hello_v2[2], 5);
    let GateEvent::Retry(retry) =
        server.receive_with_wall_time(nat_client, &hello_v2, [4; 16], now, Some(wall_t0))?
    else {
        panic!("expected Retry for fresh HelloV2");
    };

    // Immediate cross-IP active-probe replay (0.28 s) is silently dropped.
    let t_280ms = now + Duration::from_millis(280);
    assert!(matches!(
        server.receive_with_wall_time(prober_ip, &hello_v2, [5; 16], t_280ms, Some(wall_t0))?,
        GateEvent::Ignored
    ));

    // Legitimate same-endpoint retry (lost Retry) within handshake_timeout still works.
    let t_retry = now + Duration::from_millis(400);
    assert!(matches!(
        server.receive_with_wall_time(nat_client, &hello_v2, [6; 16], t_retry, Some(wall_t0))?,
        GateEvent::Retry(_)
    ));

    // Complete Echo handshake.
    let client_ticket = client
        .receive_retry(cfg.path.server, &retry, t_retry)?
        .ok_or(Error::Malformed)?;
    let echo = client.poll(t_retry)?.ok_or(Error::Malformed)?;
    let GateEvent::Accepted(server_ticket) =
        server.receive_with_wall_time(nat_client, &echo, [7; 16], t_retry, Some(wall_t0))?
    else {
        panic!("expected Accepted after HelloV2 Retry");
    };
    assert_eq!(client_ticket.session(), server_ticket.session());

    // Once accepted, replaying HelloV2 even from the same IP is ignored.
    let t_1s = now + Duration::from_secs(1);
    assert!(matches!(
        server.receive_with_wall_time(nat_client, &hello_v2, [8; 16], t_1s, Some(wall_t0 + 1))?,
        GateEvent::Ignored
    ));

    // Delayed replay at 31 s (after handshake_timeout pruned `entries`, still inside ±120 s) is ignored.
    let t_31s = now + Duration::from_secs(31);
    assert!(matches!(
        server.receive_with_wall_time(nat_client, &hello_v2, [9; 16], t_31s, Some(wall_t0 + 31))?,
        GateEvent::Ignored
    ));

    // Delayed replay at 121 s and 570 h is ignored even after restart.
    for delay_secs in [121u64, 570 * 3600] {
        let mut restarted = ServerGate::with_replay_policy(
            cfg,
            Secret::new([1; 32]),
            Secret::new([2; 32]),
            Duration::ZERO,
            policy,
        )?;
        assert!(matches!(
            restarted.receive_with_wall_time(
                prober_ip,
                &hello_v2,
                [10; 16],
                Duration::ZERO,
                Some(wall_t0 + delay_secs),
            )?,
            GateEvent::Ignored
        ));
    }

    // Mutating the timestamp invalidates HMAC-SHA256 silently.
    let mut forged = hello_v2;
    forged[47] ^= 1;
    assert!(matches!(
        server.receive_with_wall_time(nat_client, &forged, [11; 16], t_31s, Some(wall_t0 + 31))?,
        GateEvent::Ignored
    ));

    // Backward compatibility: legacy server (no replay_policy) still accepts HelloV2.
    let mut legacy_server = ServerGate::new(cfg, Secret::new([1; 32]), Secret::new([2; 32]), now)?;
    assert!(matches!(
        legacy_server.receive(nat_client, &hello_v2, [12; 16], now)?,
        GateEvent::Retry(_)
    ));
    Ok(())
}

#[test]
fn dnat_translated_server_address_completes_gate_and_control_exchange() -> Result<(), Error> {
    let mut cli_cfg = config();
    cli_cfg.path = Path {
        client: "198.51.100.2:43101".parse().unwrap(),
        server: "203.0.113.10:24900".parse().unwrap(),
    };
    let mut srv_cfg = cli_cfg;
    srv_cfg.path = Path {
        client: "198.51.100.2:43101".parse().unwrap(),
        server: "10.99.0.2:24900".parse().unwrap(),
    };
    assert_eq!(cli_cfg.profile_digest()?, srv_cfg.profile_digest()?);

    let mut client = ClientGate::new(cli_cfg, Secret::new([1; 32]), [9; 16], Duration::ZERO)?;
    let mut server = ServerGate::new(
        srv_cfg,
        Secret::new([1; 32]),
        Secret::new([2; 32]),
        Duration::ZERO,
    )?;
    let hello = client.poll(Duration::ZERO)?.ok_or(Error::Malformed)?;
    let GateEvent::Retry(retry) =
        server.receive(srv_cfg.path.client, &hello, [3; 16], Duration::ZERO)?
    else {
        panic!("expected Retry across DNAT");
    };
    let cli_ticket = client
        .receive_retry(cli_cfg.path.server, &retry, Duration::ZERO)?
        .ok_or(Error::Malformed)?;
    let echo = client.poll(Duration::ZERO)?.ok_or(Error::Malformed)?;
    let GateEvent::Accepted(srv_ticket) =
        server.receive(srv_cfg.path.client, &echo, [4; 16], Duration::ZERO)?
    else {
        panic!("expected Accepted across DNAT");
    };
    assert_eq!(cli_ticket.session(), srv_ticket.session());

    // ControlEngine records also authenticate cleanly across DNAT.
    let mut cli_ctrl = ControlEngine::new(cli_ticket, Duration::ZERO)?;
    let mut srv_ctrl = ControlEngine::new(srv_ticket, Duration::ZERO)?;
    let mut buf = vec![0; cli_ctrl.max_datagram_bytes()];
    assert_eq!(cli_ctrl.write(b"dnat-payload", Duration::ZERO)?, 12);
    let n = cli_ctrl
        .poll(Duration::ZERO, &mut buf)?
        .ok_or(Error::Malformed)?;
    assert_eq!(
        srv_ctrl.receive(srv_cfg.path.client, &buf[..n], Duration::ZERO)?,
        ReceiveOutcome::Fresh
    );
    let mut out = [0; 32];
    let got = srv_ctrl.read(&mut out, Duration::ZERO)?;
    assert_eq!(&out[..got], b"dnat-payload");

    // Cross-family mismatch still diverges profile_digest and fails gate authentication.
    let v6_cfg = Config::new(
        Path {
            client: "[2001:db8::2]:43101".parse().unwrap(),
            server: "[2001:db8::1]:24900".parse().unwrap(),
        },
        [9; 32],
        7,
    )?;
    assert_ne!(cli_cfg.profile_digest()?, v6_cfg.profile_digest()?);
    Ok(())
}
