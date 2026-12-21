//! Tests exercise the actual encrypted packet loop without a privileged socket.
use super::super::raw_carrier::{encode_fake_tcp_packet, parse_ipv4_tcp, unwrap_fake_tcp_payload};
use super::*;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::timeout;

pub(super) fn crypto_pair() -> io::Result<(HubDataCrypto, HubDataCrypto)> {
    let binding = l2tunnel_security::SessionBinding {
        session: l2tunnel_security::SessionId([0x44; 16]),
        transcript: [0x33; 32],
    };
    let mut root_a = l2tunnel_security::SessionRoot::from_split_keys(
        Zeroizing::new([0x5a; 32]),
        Zeroizing::new([0xa5; 32]),
        binding,
        l2tunnel_security::Role::Initiator,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root_b = l2tunnel_security::SessionRoot::from_split_keys(
        Zeroizing::new([0x5a; 32]),
        Zeroizing::new([0xa5; 32]),
        binding,
        l2tunnel_security::Role::Responder,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let crypto_a = HubDataCrypto::from_root(&mut root_a, HubProtectionSuite::ChaCha20Poly1305)?;
    let crypto_b = HubDataCrypto::from_root(&mut root_b, HubProtectionSuite::ChaCha20Poly1305)?;
    Ok((crypto_a, crypto_b))
}

fn direct() -> io::Result<HubSessionPipeline> {
    let mut offer = HubClientOffer::for_carrier(ActiveCarrier::RawPacket);
    offer.preferred_mode = HubDataPlaneMode::Direct;
    let neg = HubNegotiatedProfile::negotiate(
        Some(&offer),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::RawPacket,
        None,
    );
    assert_eq!(neg.map(|p| p.mode), Some(HubDataPlaneMode::Direct));
    HubSessionPipeline::new(PacketLayer::Ip, neg, 0)
}

fn addresses() -> (SocketAddrV4, SocketAddrV4) {
    (
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 4000),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 4001),
    )
}

#[tokio::test]
async fn blocked_tail_keeps_ciphertext_while_rx_progresses_and_rejects_replay() -> io::Result<()> {
    let (local, remote) = addresses();
    let (sender, mut peer) = crypto_pair()?;
    let (vport, handle) = virtual_port_pair(PacketLayer::Ip, 16)?;
    let (ingress, rx) = mpsc::channel(8);
    let (sent, mut wire) = mpsc::channel(8);
    let (stop, shutdown) = watch::channel(false);
    let mut reverse = direct()?;
    let reply = ipv4_pkt(*remote.ip(), *local.ip(), 17, 64, 7001);
    assert!(reverse.enqueue_inner_packet(1, &reply));
    let frame = reverse
        .poll_outbound(10_000)
        .ok_or_else(|| io::Error::other("missing reverse frame"))?;
    let mut sealed = [0u8; 2048];
    let len = peer.seal(&frame.bytes, frame.strong_control, &mut sealed)?;
    let mut inbound = Vec::new();
    // Only the first packet may advance ACK. Replaying its sealed body with a
    // different outer sequence or corrupting it must not move the frontier.
    for seq in [2000, 80_000, 90_000] {
        let mut packet = Vec::new();
        if seq == 90_000 {
            sealed[len - 1] ^= 1;
        }
        encode_fake_tcp_packet(
            remote,
            local,
            1,
            seq,
            1000,
            true,
            &sealed[..len],
            &mut packet,
        )?;
        inbound.push(packet);
    }
    let expected_ack = 2000
        + parse_ipv4_tcp(&inbound[0])
            .ok_or_else(|| io::Error::other("bad fixture"))?
            .payload
            .len() as u32;
    let received = Arc::new(AtomicBool::new(false));
    let ready = Arc::clone(&received);
    let mut first = None;
    let mut tries = 0;
    let pipe = direct()?;
    let telemetry = SharedPeerTelemetry::new(pipe.negotiated());
    let task = tokio::spawn(session_runner::run_fake_tcp_packet_session(
        local,
        remote,
        1000,
        2000,
        true,
        pipe,
        sender,
        vport,
        rx,
        move |pkt| {
            tries += 1;
            if tries == 1 {
                first = Some(pkt.to_vec());
                for packet in inbound.drain(..) {
                    ingress.try_send(packet).map_err(io::Error::other)?;
                }
                return Err(io::ErrorKind::WouldBlock.into());
            }
            if let Some(original) = &first {
                assert_eq!(original, pkt);
                if tries == 2 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if !ready.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                first = None;
            }
            sent.try_send(pkt.to_vec()).map_err(io::Error::other)
        },
        move |pkt| {
            assert_eq!(pkt, reply);
            assert!(!received.swap(true, Ordering::AcqRel));
        },
        telemetry,
        None,
        shutdown,
        None,
        None,
    ));
    let tail = ipv4_pkt(*local.ip(), *remote.ip(), 17, 64, 7000);
    assert!(handle.try_send_to_client(tail.clone()));
    let mut next_seq = 1000u32;
    for data in [true, false] {
        let packet = timeout(Duration::from_secs(1), wire.recv())
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("missing packet"))?;
        let parsed = parse_ipv4_tcp(&packet).ok_or_else(|| io::Error::other("bad raw packet"))?;
        assert_eq!(parsed.seq, next_seq);
        if data {
            assert_eq!(parsed.ack, 2000);
            next_seq = next_seq.wrapping_add(parsed.payload.len() as u32);
            let protected = unwrap_fake_tcp_payload(parsed.payload, true)
                .ok_or_else(|| io::Error::other("missing payload"))?;
            let mut plain = [0u8; 2048];
            let (n, strong) = peer.open(protected, &mut plain)?;
            let mut delivered = Vec::new();
            reverse.on_wire_payload(20_000, &plain[..n], strong, &mut delivered, &mut Vec::new());
            assert_eq!(delivered.as_slice(), std::slice::from_ref(&tail));
        } else {
            assert!(parsed.payload.is_empty());
            assert_eq!(parsed.ack, expected_ack);
        }
    }
    stop.send(true).map_err(io::Error::other)?;
    task.await.map_err(io::Error::other)?;
    assert!(wire.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn pending_send_preserves_cancel_short_write_and_original_deadline() -> io::Result<()> {
    let (local, remote) = addresses();
    for kind in [
        None,
        Some(io::ErrorKind::WriteZero),
        Some(io::ErrorKind::TimedOut),
    ] {
        let (sender, _) = crypto_pair()?;
        let (vport, handle) = virtual_port_pair(PacketLayer::Ip, 16)?;
        let (_ingress, rx) = mpsc::channel(8);
        let (_stop, shutdown) = watch::channel(false);
        let (cancel, watch_cancel) = watch::channel(false);
        let pipe = direct()?;
        let telemetry = SharedPeerTelemetry::new(pipe.negotiated());
        let mut attempts = 0;
        let start = std::time::Instant::now();
        assert!(handle.try_send_to_client(ipv4_pkt(*local.ip(), *remote.ip(), 17, 64, 7000)));
        let run = session_runner::run_fake_tcp_packet_session(
            local,
            remote,
            1000,
            2000,
            false,
            pipe,
            sender,
            vport,
            rx,
            |_| {
                attempts += 1;
                if kind.is_none() {
                    cancel.send(true).map_err(io::Error::other)?;
                }
                if kind == Some(io::ErrorKind::WriteZero) {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Err(io::ErrorKind::WouldBlock.into())
            },
            |_| {},
            telemetry.clone(),
            None,
            shutdown,
            Some(watch_cancel),
            None,
        );
        let limit = if kind == Some(io::ErrorKind::TimedOut) {
            7
        } else {
            1
        };
        timeout(Duration::from_secs(limit), run)
            .await
            .map_err(io::Error::other)?;
        let reason = telemetry
            .termination()
            .ok_or_else(|| io::Error::other("missing termination"))?
            .reason;
        if let Some(expected) = kind {
            assert!(
                matches!(reason,session_runner::HubSessionExitReason::Io{kind,..} if kind==expected)
            );
        } else {
            assert_eq!(reason, session_runner::HubSessionExitReason::Cancelled);
        }
        if kind == Some(io::ErrorKind::TimedOut) {
            assert!(start.elapsed() >= Duration::from_secs(5));
            assert!((2..=5001).contains(&attempts));
        } else {
            assert_eq!(attempts, 1);
        }
    }
    Ok(())
}
