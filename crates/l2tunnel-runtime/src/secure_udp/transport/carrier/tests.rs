//! Actual socket/ticket adapter cases, separate from Common authority installation.
use super::*;
use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls};
use l2tunnel_openvpn::{
    WireBudget,
    wire_carrier::{ClientCredentials, ServerCredentials, common as raw},
};
use tokio::{net::UdpSocket, time::timeout_at};
type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult<T = ()> = Result<T, TestError>;
fn config() -> raw::Config {
    raw::Config {
        base: l2tunnel_auth::SessionConfig {
            layer: PacketLayer::Ip,
            digest: core::ConfigDigest([7; 32]),
        },
        path_mtu: 1280,
        outer_overhead_bytes: 29,
        max_record_bytes: 1024,
        control_arq: recovery::ArqConfig {
            max_source_bytes: 512,
            send_bytes: 4096,
            receive_bytes: 4096,
            send_records: 8,
            receive_records: 8,
            initial_rto: Duration::from_millis(20),
            maximum_rto: Duration::from_millis(200),
            ack_delay: Duration::from_millis(1),
            max_retries: 8,
        },
        handshake_timeout: Duration::from_secs(3),
        lifetime: Duration::from_secs(10),
        packet_slots: 8,
        stream_bytes: 16384,
        poll_interval: Duration::from_millis(1),
        work_limit: 16,
        wire_budget: WireBudget {
            interval: Duration::from_millis(10),
            packets: 32,
            ip_bytes: 40960,
            reserved_control_packets: 4,
            reserved_control_bytes: 5120,
            maximum_control_packets: 16,
        },
    }
}
async fn sockets() -> io::Result<(UdpSocket, UdpSocket)> {
    let a = UdpSocket::bind("127.0.0.1:0").await?;
    let b = UdpSocket::bind("127.0.0.1:0").await?;
    a.connect(b.local_addr()?).await?;
    b.connect(a.local_addr()?).await?;
    Ok((a, b))
}

#[tokio::test]
async fn udp_receive_consumes_one_quota_slot_per_datagram() -> TestResult {
    use security::udp_obfs::UdpObfs;
    for peeked in [false, true] {
        let (a, b) = sockets().await?;
        let wrapper = std::sync::Arc::new(UdpObfs::new(&[7; 32])?);
        let valid = wrapper.seal_vec([5; 8], b"test record")?;
        let until = Instant::now() + Duration::from_secs(1);
        for bytes in [b"".as_slice(), &[0; 8], valid.as_slice()] {
            timeout_at(until, a.send(bytes)).await??;
        }
        timeout_at(until, b.readable()).await??;
        let mut owner: IoOwner = IoOwner::from_udp(b, Some(wrapper));
        let mut observed = peeked;
        let mut output = [0; 128];
        for expected in [b"".as_slice(), b"", b"test record"] {
            let (bytes, received, framing) = owner
                .receive_after_selection(&mut output, &mut observed)
                .await?;
            assert_eq!(&output[..bytes], expected);
            assert!(received.is_none() && framing.is_none());
            assert_eq!(observed, peeked);
        }
        assert!(
            matches!(owner.receive_after_selection(&mut output, &mut observed).await,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(!observed);
    }
    Ok(())
}

#[tokio::test]
async fn udp_receipt_matches_socket_payload_and_retains_record_length() -> TestResult {
    use security::udp_obfs::UdpObfs;
    for wrapped in [false, true] {
        let (a, b) = sockets().await?;
        let obfs = wrapped
            .then(|| UdpObfs::new(&[7; 32]))
            .transpose()?
            .map(std::sync::Arc::new);
        let mut owner = UdpIo::new_with_obfs(a, obfs.clone());
        let until = Instant::now() + Duration::from_secs(1);
        timeout_at(until, owner.writable()).await??;
        let body = b"test record";
        let SendProgress::Whole { receipt, late } = udp_write(&mut owner, body, until)? else {
            return Err("UDP receipt missing".into());
        };
        assert!(!late);
        let mut wire = [0; 128];
        let n = timeout_at(until, b.recv(&mut wire)).await??;
        if let Some(obfs) = obfs {
            let mut plain = [0; 128];
            let size = obfs.open(&wire[..n], &mut plain)?;
            assert_eq!(&plain[..size], body);
        } else {
            assert_eq!(&wire[..n], body);
        }
        assert_eq!(receipt.record_bytes, body.len());
        assert_eq!(receipt.udp_bytes, Some(n));
        assert_eq!(receipt.socket_ip_bytes, Some(n + 28));
        assert_eq!(receipt.charged_bytes, n + 28);
        assert_eq!(
            udp_write(&mut owner, body, Instant::now())
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            b.try_recv(&mut wire).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn maintained_receive_batch_promotes_ready_frames_without_renewing_arrival() -> TestResult {
    use tokio::io::AsyncWriteExt;

    // Synthetic byte-stream framing isolates batching. Actual authenticated
    // TLS/QUIC service fixtures separately exercise the complete public path.
    let (mut carrier, mut peer) = crate::secure_udp::maintained_io::test_framing_carrier(128)?;
    carrier.select_final_records(carrier.setup_deadline())?;
    let mut socket: IoOwner = IoOwner::Maintained(MaintainedIo::new(carrier)?);
    let start = Instant::now();
    for index in 0..3u8 {
        let mut frame = [0; 14];
        frame[..4].copy_from_slice(&10u32.to_be_bytes());
        frame[4] = 1;
        frame[5] = 0x80;
        frame[13] = index;
        peer.write_all(&frame).await?;
    }
    socket.ready(true).await?;
    tokio::time::advance(Duration::from_millis(5)).await;
    let mut output = [0; 1024];
    // Consume exactly this caller's existing two-record budget. The third
    // ready frame must remain with its actual owner for the next batch.
    for index in 0..2u8 {
        let (bytes, received, framing) = socket.try_receive_at_ready(&mut output).await?;
        assert_eq!(bytes, 9);
        assert_eq!(framing, Some(InputFraming::Final));
        assert_eq!(output[8], index);
        let received = received.ok_or("maintained original arrival timestamp missing")?;
        assert!(received <= Instant::now());
        if index == 0 {
            assert_eq!(
                received, start,
                "cached arrival cannot become dispatch time"
            );
        }
    }
    let (bytes, received, framing) = socket.try_receive_at_ready(&mut output).await?;
    assert_eq!(bytes, 9);
    assert_eq!(framing, Some(InputFraming::Final));
    assert_eq!(output[8], 2);
    assert!(received.is_some_and(|at| at <= Instant::now()));
    let before_empty = Instant::now();
    assert_eq!(
        socket
            .try_receive_at_ready(&mut output)
            .await
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert_eq!(Instant::now(), before_empty, "empty input must never wait");
    assert!(!socket.receive_ready());
    Ok(())
}

#[tokio::test]
async fn actual_outer_io_keeps_separate_tickets_and_only_reports_whole_original_socket_writes()
-> TestResult {
    let cert = rcgen::generate_simple_self_signed(vec!["driver-carrier.test".to_owned()])?;
    let roots = vec![cert.cert.der().to_vec()];
    let client_tls = ClientTls::from_der_roots(&roots)?;
    let server_tls = ServerTls::from_der(&roots, &cert.signing_key.serialize_der())?;
    let member = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8()?)?;
    let members = MemberAllowlist::new(&[member.public_key()])?;
    let (a, b) = sockets().await?;
    let addresses = (a.local_addr()?, b.local_addr()?);
    let cap = Instant::now() + Duration::from_secs(3);
    let (a, b) = tokio::try_join!(
        raw::client_connect_until(
            a,
            config(),
            ClientCredentials {
                tls: &client_tls,
                server_name: "driver-carrier.test",
                member: &member
            },
            cap
        ),
        raw::server_accept_until(
            b,
            config(),
            ServerCredentials {
                tls: &server_tls,
                members: &members
            },
            cap
        )
    )?;
    let original = OriginalDatagram::openvpn(a)?;
    let plan = Plan::for_original(&original)?;
    let mut a = IoOwner::from_original(original)?;
    let mut b = IoOwner::from_original(OriginalDatagram::openvpn(b)?)?;
    assert_eq!(
        a.adapter_usage()?,
        Usage {
            capacity_bytes: plan.capacity_bytes(),
            allocations: 3
        }
    );
    assert_eq!(a.addresses()?, addresses);
    assert_eq!(b.addresses()?, (addresses.1, addresses.0));
    assert_eq!(a.extra_wire_bytes(), 1);
    assert_eq!(a.ip_wire_bytes()?, 29);
    assert_eq!(a.maximum_datagram_bytes(), Some(1024));
    let identity = UserIdentity {
        user_order: None,
        scope: Scope {
            epoch: security::Epoch(7),
            configuration: security::ConfigDigest([3; 32]),
        },
        number: security::PacketNumber(99),
        bytes: 4,
        deadline: cap,
    };
    assert!(matches!(
        a.try_user(identity, b"user")?,
        SendProgress::Pending
    ));
    assert!(a.user_pending());
    assert!(
        a.try_user(
            UserIdentity {
                number: security::PacketNumber(100),
                ..identity
            },
            b"user"
        )
        .is_err()
    );
    assert!(matches!(
        a.stage_control(b"control", 7 + 29, cap)?,
        SendProgress::Pending
    ));
    assert!(a.control_pending());
    assert!(a.stage_control(b"overwrite", 9 + 29, cap).is_err());
    let (mut user, mut control) = (false, false);
    for _ in 0..8 {
        timeout_at(cap, a.ready(false)).await??;
        if let Some((actual, progress)) = a.take_user()? {
            assert_eq!(actual, identity);
            let SendProgress::Whole { receipt, late } = progress else {
                return Err("queue admission became completion".into());
            };
            assert_eq!(
                (
                    receipt.record_bytes,
                    receipt.udp_bytes,
                    receipt.charged_bytes
                ),
                (4, Some(5), 33)
            );
            assert!(!late);
            assert!(receipt.accepted_at < cap);
            user = true;
        }
        if let Some((progress, cost)) = a.take_control()? {
            let SendProgress::Whole { receipt, late } = progress else {
                return Err("missing actual Control write".into());
            };
            assert_eq!(
                (
                    receipt.record_bytes,
                    receipt.udp_bytes,
                    receipt.charged_bytes,
                    cost
                ),
                (7, Some(8), 36, 36)
            );
            assert!(!late);
            control = true;
        }
        if user && control {
            break;
        }
    }
    assert!(user && control);
    assert!(a.take_user()?.is_none());
    assert!(a.take_control()?.is_none());
    let mut bodies = Vec::new();
    let mut input = [0; 1025];
    for _ in 0..2 {
        timeout_at(cap, b.ready(true)).await??;
        let length = b.try_receive(&mut input)?;
        bodies.push(input[..length].to_vec());
    }
    bodies.sort();
    assert_eq!(bodies, vec![b"control".to_vec(), b"user".to_vec()]);
    assert_eq!(
        a.adapter_usage()?,
        Usage {
            capacity_bytes: plan.capacity_bytes(),
            allocations: 3
        }
    );
    Ok(())
}

#[tokio::test]
async fn physical_late_projection_retains_actual_whole_udp_fact_without_success_relabeling()
-> TestResult {
    let (a, b) = sockets().await?;
    let a = OriginalDatagram::udp(a, 1280, 1024, 1)?;
    let cap = Instant::now() + Duration::from_secs(1);
    let mut ticket = a.begin_send(SendClass::User, b"fact", cap)?;
    let receipt = a.wait_send(&mut ticket).await?;
    let mut input = [0; 32];
    assert_eq!(timeout_at(cap, b.recv(&mut input)).await??, 4);
    // The write is real; only the typed late-result projection is injected here.
    let progress = complete(Err(SendFailure::Expired {
        accepted: Some(receipt),
    }))?;
    let SendProgress::Whole {
        receipt: observed,
        late,
    } = progress
    else {
        return Err("lost physical fact".into());
    };
    assert_eq!(observed, receipt.into());
    assert!(late);
    assert_eq!(
        complete(Err(SendFailure::Expired { accepted: None }))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[tokio::test]
async fn bundled_user_admission_wakes_once_and_feedback_can_reuse_its_number() -> TestResult {
    use crate::bundle::UserOrder::{Channel, Feedback};
    use crate::secure_udp::maintained_io::test_tls_carrier;
    for feedback in [Some(Feedback), None] {
        let (client, server) = crate::retained_tls::test_bundle_pair().await?;
        let mut sender = test_tls_carrier(client)?;
        let mut peer = test_tls_carrier(server)?;
        sender.select_final_records(sender.setup_deadline())?;
        peer.select_final_records(peer.setup_deadline())?;
        let mut socket: IoOwner = IoOwner::Maintained(MaintainedIo::new(sender)?);
        let cap = Instant::now() + Duration::from_millis(950);
        let data = UserIdentity {
            scope: Scope {
                epoch: security::Epoch(7),
                configuration: security::ConfigDigest([3; 32]),
            },
            user_order: Some(Channel(1)),
            number: security::PacketNumber(0),
            bytes: 9,
            deadline: cap,
        };
        let ack = UserIdentity {
            user_order: feedback,
            ..data
        };
        assert!(matches!(
            socket.try_user(data, &[1; 9])?,
            SendProgress::Pending
        ));
        assert!(!socket.can_park_user(data));
        assert!(socket.park_user(data, || Ok(())).is_err());
        // Current-thread execution keeps the physical TLS task from flushing
        // before we can inspect the immediate post-admission readiness edge.
        let IoOwner::Maintained(values) = &mut socket else {
            return Err("missing maintained owner".into());
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            values[0].poll_ready(&mut cx, false),
            Poll::Ready(Ok(()))
        ));
        assert!(values[0].poll_ready(&mut cx, false).is_pending());
        assert!(!socket.maintained_receipt_ready());
        assert!(socket.can_park_user(data));
        assert!(!socket.can_park_user(ack));
        assert!(socket.park_user(ack, || Ok(())).is_err());
        socket.park_user(data, || Ok(()))?;
        assert!(!socket.user_pending());
        assert_eq!(socket.deadline(), Some(cap));
        assert!(socket.try_user(data, &[1; 9]).is_err());
        assert!(matches!(
            socket.try_user(ack, &[2; 9])?,
            SendProgress::Pending
        ));
        assert!(socket.user_pending());
        assert!(socket.park_user(ack, || Ok(())).is_err());
        assert!(matches!(
            socket.stage_control(&[3; 7], 76, cap)?,
            SendProgress::Pending
        ));
        let mut settled = [false; 3];
        while !settled.iter().all(|&done| done) {
            timeout_at(cap, socket.ready(false)).await??;
            assert!(socket.maintained_receipt_ready());
            for (index, original, completion) in [
                (0, data, socket.take_parked_user()?),
                (1, ack, socket.take_user()?),
            ] {
                if let Some((identity, progress)) = completion {
                    assert!(!settled[index]);
                    assert_eq!(identity, original);
                    let SendProgress::Whole {
                        receipt,
                        late: false,
                    } = progress
                    else {
                        return Err("missing on-time User receipt".into());
                    };
                    assert_eq!(receipt.deadline, cap);
                    assert_eq!(receipt.record_bytes, 9);
                    assert_eq!(receipt.charged_bytes, 78);
                    settled[index] = true;
                }
            }
            if let Some((progress, cost)) = socket.take_control()? {
                assert!(!settled[2]);
                assert_eq!(cost, 76);
                assert!(matches!(progress, SendProgress::Whole { late: false, .. }));
                settled[2] = true;
            }
        }
        assert!(!socket.maintained_receipt_ready());
        assert!(socket.take_parked_user()?.is_none());
        assert!(socket.take_user()?.is_none());
        assert!(socket.take_control()?.is_none());
        assert!(socket.deadline().is_none());
        let mut bodies = Vec::new();
        for _ in 0..3 {
            let mut input = [0u8; 1024];
            let received = peer.recv(&mut input, cap).await?;
            bodies.push(input[..received.bytes].to_vec());
        }
        bodies.sort_unstable();
        assert_eq!(bodies, [vec![1; 9], vec![2; 9], vec![3; 7]]);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn maintained_retained_receipt_precedes_yield_without_polling_new_io() -> TestResult {
    use std::{cell::Cell, pin::Pin, task::Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

    // This uses an actual retained framing write, not fabricated acceptance.
    // Authentication and Driver correlation/cap behavior retain their existing
    // integration tests; this case isolates the scheduler boundary itself.
    for (cancel_first, late) in [(true, false), (false, false), (false, true)] {
        let (mut carrier, mut peer) = crate::secure_udp::maintained_io::test_framing_carrier(128)?;
        carrier.select_final_records(carrier.setup_deadline())?;
        let mut socket: IoOwner = IoOwner::Maintained(MaintainedIo::new(carrier)?);
        let start = Instant::now();
        let cap = start + Duration::from_millis(50);
        let body = [0x80, 0, 0, 0, 0, 0, 0, 0, 1];
        let identity = UserIdentity {
            user_order: None,
            scope: Scope {
                epoch: security::Epoch(7),
                configuration: security::ConfigDigest([3; 32]),
            },
            number: security::PacketNumber(99),
            bytes: body.len(),
            deadline: cap,
        };
        assert!(matches!(
            socket.try_user(identity, &body)?,
            SendProgress::Pending
        ));
        socket.ready(false).await?;
        assert!(socket.maintained_receipt_ready());
        let accepted = socket.user_accepted_at().ok_or("whole receipt absent")?;
        assert!(accepted < cap);
        let mut first = [0; 14];
        peer.read_exact(&mut first).await?;
        assert_eq!(&first[5..], &body);

        // Admission of another class is allowed, but no I/O for it may be polled
        // by the settlement-before-yield path.
        let control = [0; 21];
        assert!(matches!(
            socket.stage_control(&control, control.len() + 69, cap)?,
            SendProgress::Pending
        ));
        tokio::time::advance(Duration::from_millis(if late { 50 } else { 49 })).await;
        let observed = Cell::new(None);
        let settlements = Cell::new(0);
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let mut cancel = Some(cancel);
        if cancel_first {
            cancel
                .take()
                .ok_or("cancel sender")?
                .send(())
                .map_err(|_| "cancel")?;
        }
        let shutdown = async move {
            let _ = cancelled.await;
        };
        tokio::pin!(shutdown);
        {
            let boundary =
                super::super::begin_driver_turn(&mut socket, shutdown.as_mut(), |socket| {
                    settlements.set(settlements.get() + 1);
                    assert!(socket.take_control()?.is_none());
                    let (actual, result) = socket.take_user()?.ok_or_else(|| {
                        io::Error::other("retained whole receipt was not settled")
                    })?;
                    assert_eq!(actual, identity);
                    let SendProgress::Whole {
                        receipt,
                        late: physical_late,
                    } = result
                    else {
                        return Err(io::Error::other("lost whole receipt"));
                    };
                    assert!(!physical_late);
                    assert_eq!(receipt.accepted_at, accepted);
                    assert_eq!(receipt.record_bytes, body.len());
                    let now = Instant::now();
                    observed.set(Some(now));
                    if now >= identity.deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Ok(())
                });
            tokio::pin!(boundary);
            let first_poll =
                std::future::poll_fn(|cx| Poll::Ready(boundary.as_mut().poll(cx))).await;
            if cancel_first {
                assert!(matches!(first_poll, Poll::Ready(Ok(true))));
                assert_eq!(settlements.get(), 0);
            } else if late {
                assert!(
                    matches!(first_poll, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
                );
                assert_eq!(settlements.get(), 1);
                assert_eq!(observed.get(), Some(cap));
            } else {
                assert!(first_poll.is_pending(), "the cooperative yield remains");
                assert_eq!(settlements.get(), 1, "receipt settles before the yield");
                assert_eq!(observed.get(), Some(start + Duration::from_millis(49)));
                cancel
                    .take()
                    .ok_or("cancel sender")?
                    .send(())
                    .map_err(|_| "cancel")?;
                assert!(boundary.await?, "cancellation is rechecked after yielding");
            }
        }
        assert!(socket.take_control()?.is_none());
        if cancel_first {
            assert!(
                socket.take_user()?.is_some(),
                "cancellation leaves terminal settlement intact"
            );
        } else {
            assert!(
                socket.take_user()?.is_none(),
                "receipt is consumed exactly once"
            );
        }
        let mut byte = [0];
        let mut input = ReadBuf::new(&mut byte);
        let next =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut peer).poll_read(cx, &mut input)))
                .await;
        assert!(
            next.is_pending(),
            "settlement never writes the queued Control"
        );
        assert!(input.filled().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn bundle_inline_progress_keeps_the_live_waker_across_user_handoff() -> TestResult {
    use crate::bundle::UserOrder::Channel;
    use crate::secure_udp::maintained_io::test_tls_carrier;
    use std::sync::Arc;
    use std::task::{Wake, Waker};
    struct Signal(tokio::sync::Notify);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }
    let signal = Arc::new(Signal(tokio::sync::Notify::new()));
    let waker = Waker::from(Arc::clone(&signal));
    let (client, server) = crate::retained_tls::test_bundle_pair().await?;
    let mut sender = test_tls_carrier(client)?;
    let mut peer = test_tls_carrier(server)?;
    sender.select_final_records(sender.setup_deadline())?;
    peer.select_final_records(peer.setup_deadline())?;
    let mut socket: IoOwner = IoOwner::Maintained(MaintainedIo::new(sender)?);
    let cap = Instant::now() + Duration::from_secs(2);
    let data = UserIdentity {
        scope: Scope {
            epoch: security::Epoch(7),
            configuration: security::ConfigDigest([3; 32]),
        },
        user_order: Some(Channel(1)),
        number: security::PacketNumber(1),
        bytes: 9,
        deadline: cap,
    };
    let other = UserIdentity {
        user_order: Some(Channel(2)),
        number: security::PacketNumber(2),
        ..data
    };
    assert!(matches!(
        socket.try_user(data, &[1; 9])?,
        SendProgress::Pending
    ));
    assert!(!socket.assist_user(&waker)?);
    socket.park_user(data, || Ok(()))?;
    assert!(matches!(
        socket.try_user(other, &[2; 9])?,
        SendProgress::Pending
    ));
    assert!(!socket.assist_user(&waker)?);
    let mut done = [false; 2];
    while done != [true; 2] {
        // No readiness poll or periodic timer rescues a lost registration.
        timeout_at(cap, signal.0.notified()).await?;
        socket.assist_user(&waker)?;
        for (i, id, outcome) in [
            (0, data, socket.take_parked_user()?),
            (1, other, socket.take_user()?),
        ] {
            if let Some((actual, progress)) = outcome {
                assert!(!done[i]);
                assert_eq!(actual, id);
                assert!(matches!(progress, SendProgress::Whole { late: false, .. }));
                done[i] = true;
            }
        }
    }
    assert!(socket.deadline().is_none());
    let mut bodies = Vec::new();
    for _ in 0..2 {
        let mut input = [0u8; 1024];
        let received = peer.recv(&mut input, cap).await?;
        bodies.push(input[..received.bytes].to_vec());
    }
    bodies.sort_unstable();
    assert_eq!(bodies, [vec![1; 9], vec![2; 9]]);
    Ok(())
}
