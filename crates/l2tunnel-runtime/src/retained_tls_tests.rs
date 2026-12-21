use super::*;
use l2tunnel_auth::{
    ClientTls, MemberAllowlist, MemberKey, ServerTls, client_connect, server_accept,
};
use l2tunnel_core::ConfigDigest;
use l2tunnel_device::PacketLayer;
use std::{future::poll_fn, task::Waker};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn attach_buffer_metrics(adapter: &mut Adapter) -> io::Result<std::path::PathBuf> {
    let path = std::env::temp_dir().join(format!(
        "l2tunnel-tls-buffer-{}-{}.bmetrics",
        std::process::id(),
        adapter.owner
    ));
    adapter.metrics = Some(Observer::for_test(Instant::now(), path.clone())?);
    Ok(path)
}

#[tokio::test(start_paused = true)]
async fn retained_tls_buffer_metrics_observe_actual_refusal_until_progress() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(3)?;
    let path = attach_buffer_metrics(&mut adapter)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut token = adapter.try_send(Class::User, &[7], deadline, Framing::Final)?;
    assert_eq!(
        adapter
            .try_send(Class::User, &[8], deadline, Framing::Final)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
    peer.read_exact(&mut [0; 3]).await?;
    tokio::time::advance(Duration::from_millis(5)).await;
    assert!(matches!(
        adapter.poll_send(&mut cx, &mut token),
        Poll::Ready(Ok(_))
    ));
    let metrics = adapter.metrics.as_mut().ok_or("metrics missing")?;
    let now = metrics.now();
    let write = metrics
        .collector()
        .reason(
            lane_key(Site::TlsWrite, 0, MetricClass::User),
            Reason::IoPending,
            now,
        )
        .map_err(|_| "invalid write observation")?;
    assert_eq!(
        (
            write.refusals,
            write.blocked.episodes,
            write.blocked.completed_us
        ),
        (2, 1, 15_000)
    );
    let slot = metrics
        .collector()
        .reason(submission_key(Class::User), Reason::QueueFull, now)
        .map_err(|_| "invalid slot observation")?;
    assert_eq!(
        (slot.blocked.episodes, slot.blocked.completed_us),
        (1, 15_000)
    );
    assert_eq!(
        metrics
            .collector()
            .owner(now)
            .map(|owner| owner.blocked.completed_us),
        Ok(15_000)
    );
    assert_eq!(
        metrics
            .collector()
            .key(submission_key(Class::User))
            .bytes
            .high_water,
        Some(6)
    );
    // Idle reads produce no inferred receive-blocking episode.
    assert_eq!(
        metrics
            .collector()
            .reason(
                lane_key(Site::TlsInput, 0, MetricClass::Shared),
                Reason::IoPending,
                now
            )
            .map(|state| state.observed),
        Ok(false)
    );
    drop(adapter);
    std::fs::remove_file(path)?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_tls_buffer_metrics_censor_original_timeout_without_fake_progress() -> TestResult {
    let (mut adapter, _peer) = framing_pair(1)?;
    let path = attach_buffer_metrics(&mut adapter)?;
    let deadline = Instant::now() + Duration::from_millis(20);
    let mut token = adapter.try_send(Class::User, &[7], deadline, Framing::Final)?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(
        matches!(adapter.poll_send(&mut cx, &mut token), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    tokio::time::advance(Duration::from_millis(20)).await;
    let metrics = adapter.metrics.as_mut().ok_or("metrics missing")?;
    let now = metrics.now();
    let state = metrics
        .collector()
        .reason(
            lane_key(Site::TlsWrite, 0, MetricClass::User),
            Reason::IoPending,
            now,
        )
        .map_err(|_| "invalid censored observation")?;
    assert_eq!(
        (
            state.blocked.completed_episodes,
            state.blocked.censored_episodes,
            state.blocked.censored_us,
            state.blocked.open_us
        ),
        (0, 1, 20_000, None)
    );
    assert_eq!(
        metrics.collector().owner(now).map(|owner| owner.invalid),
        Ok(crate::buffer_metrics::Invalid::default())
    );
    drop(adapter);
    std::fs::remove_file(path)?;
    Ok(())
}

fn limits() -> Limits {
    Limits {
        max_record_bytes: 1024,
        record_timeout: Duration::from_secs(1),
    }
}

#[tokio::test(start_paused = true)]
async fn retained_tls_queued_control_waits_for_original_writer_selection() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(3)?;
    let path = attach_buffer_metrics(&mut adapter)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut user = adapter.try_send(Class::User, &[7], deadline, Framing::Final)?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(adapter.poll_send(&mut cx, &mut user).is_pending());
    let control = adapter.try_send(Class::Control, &[8], deadline, Framing::Final)?;
    let original = control.operation_deadline();
    assert!(adapter.poll_progress(&mut cx).is_pending());
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(adapter.poll_progress(&mut cx).is_pending());
    peer.read_exact(&mut [0; 3]).await?;
    tokio::time::advance(Duration::from_millis(5)).await;
    assert!(matches!(
        adapter.poll_send(&mut cx, &mut user),
        Poll::Ready(Ok(_))
    ));
    // User completion alone does not select Control. Selection, not another
    // class's progress or a fresh timer, ends this ownership wait.
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(adapter.poll_progress(&mut cx).is_pending());
    assert_eq!(adapter.lanes[0].active, Some(Class::Control));
    assert_eq!(control.operation_deadline(), original);
    let metrics = adapter.metrics.as_mut().ok_or("metrics missing")?;
    let now = metrics.now();
    let state = metrics
        .collector()
        .reason(
            lane_key(Site::TlsWrite, 0, MetricClass::Management),
            Reason::Dependency,
            now,
        )
        .map_err(|_| "invalid ownership wait")?;
    assert_eq!(
        (
            state.blocked.episodes,
            state.blocked.completed_us,
            state.blocked.open_us
        ),
        (1, 16_000, None)
    );
    let blocked = metrics
        .collector()
        .reason(
            lane_key(Site::TlsWrite, 0, MetricClass::Management),
            Reason::IoPending,
            now,
        )
        .map_err(|_| "invalid Control write wait")?;
    assert_eq!(blocked.blocked.open_us, Some(0));
    drop(adapter);
    std::fs::remove_file(path)?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_tls_partial_input_dependency_excludes_idle_and_censors_original_cap() -> TestResult
{
    let (mut adapter, mut peer) = framing_pair(64)?;
    let path = attach_buffer_metrics(&mut adapter)?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(adapter.poll_progress(&mut cx).is_pending());
    tokio::time::advance(Duration::from_millis(5)).await;
    peer.write_all(&[0, 0]).await?;
    assert!(matches!(
        adapter.poll_progress(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let original = adapter
        .next_deadline()
        .ok_or("missing original input cap")?;
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(adapter.poll_progress(&mut cx).is_pending());
    peer.write_all(&[0, 2, 1, 9]).await?;
    let mut received = [0; 32];
    assert!(matches!(
        adapter.poll_receive(&mut cx, &mut received),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(received[0], 9);
    peer.write_all(&[0]).await?;
    assert!(matches!(
        adapter.poll_progress(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let second = adapter.next_deadline().ok_or("missing next input cap")?;
    assert_eq!(second - original, Duration::from_millis(10));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        matches!(adapter.poll_progress(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    let metrics = adapter.metrics.as_mut().ok_or("metrics missing")?;
    let now = metrics.now();
    let state = metrics
        .collector()
        .reason(
            lane_key(Site::TlsInput, 0, MetricClass::Shared),
            Reason::Dependency,
            now,
        )
        .map_err(|_| "invalid incomplete input wait")?;
    assert_eq!(
        (
            state.blocked.episodes,
            state.blocked.completed_us,
            state.blocked.censored_us
        ),
        (2, 10_000, 1_000_000)
    );
    assert_eq!(state.blocked.open_us, None);
    drop(adapter);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn retained_tls_unsent_threshold_is_checked_local_record_geometry() -> TestResult {
    assert_eq!(tcp_notsent_lowat_bytes(1430)?, 2870);
    assert_eq!(tcp_notsent_lowat_bytes(1)?, 12);
    assert_eq!(tcp_notsent_lowat_bytes(MAX_RECORD_BYTES)?, 131080);
    for size in [0, MAX_RECORD_BYTES + 1, usize::MAX] {
        assert_eq!(
            tcp_notsent_lowat_bytes(size)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}
fn config() -> l2tunnel_auth::SessionConfig {
    l2tunnel_auth::SessionConfig {
        layer: PacketLayer::Ethernet,
        digest: ConfigDigest([0x63; 32]),
    }
}
type AuthenticatedPair = (AuthenticatedConnection, AuthenticatedConnection);
async fn authenticated_pairs(
    count: usize,
) -> Result<Vec<AuthenticatedPair>, Box<dyn std::error::Error + Send + Sync>> {
    let certificate = rcgen::generate_simple_self_signed(vec!["retained.test".to_owned()])?;
    let chain = vec![certificate.cert.der().to_vec()];
    let client_tls = ClientTls::from_der_roots(&chain)?;
    let server_tls = ServerTls::from_der(&chain, &certificate.signing_key.serialize_der())?;
    let member = MemberKey::from_pkcs8(&MemberKey::generate_pkcs8()?)?;
    let members = MemberAllowlist::new(&[member.public_key()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut connections = Vec::new();
    for _ in 0..count {
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        client.set_nodelay(true)?;
        server.set_nodelay(true)?;
        connections.push(tokio::try_join!(
            client_connect(
                client,
                &client_tls,
                "retained.test",
                &member,
                config(),
                Duration::from_secs(4)
            ),
            server_accept(
                server,
                &server_tls,
                &members,
                config(),
                Duration::from_secs(4)
            )
        )?);
    }
    Ok(connections)
}

async fn real_links(
    duplex: Duplex,
) -> Result<(Link, Link), Box<dyn std::error::Error + Send + Sync>> {
    let setup_deadline = Instant::now() + Duration::from_secs(5);
    let mut connections = authenticated_pairs(if duplex == Duplex::Half { 2 } else { 1 })
        .await?
        .into_iter();
    let (client, server) = connections
        .next()
        .ok_or_else(|| invalid("missing actual TLS pair"))?;
    for connection in [&client, &server] {
        assert_eq!(
            connection
                .configure_tcp_notsent_lowat(0)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    if duplex == Duplex::Full {
        Ok((
            Link::full(client, setup_deadline, limits())?,
            Link::full(server, setup_deadline, limits())?,
        ))
    } else {
        let (second_client, second_server) = connections
            .next()
            .ok_or_else(|| invalid("missing actual second TLS pair"))?;
        Ok(tokio::try_join!(
            client_pair(client, second_client, setup_deadline, limits()),
            server_pair(server, second_server, setup_deadline, limits())
        )?)
    }
}
fn adapter(link: Link) -> io::Result<Adapter> {
    let plan = Plan::new(&link, limits())?;
    Adapter::new(link, plan)
}

#[tokio::test]
async fn retained_tls_real_full_half_keep_original_membership_lanes_and_framed_receipts()
-> TestResult {
    for duplex in [Duplex::Full, Duplex::Half] {
        let (client_link, server_link) = real_links(duplex).await?;
        let a = client_link.info();
        let b = server_link.info();
        assert_eq!(a.first.session.session_id, b.first.session.session_id);
        assert_eq!(a.first.local_addr, b.first.peer_addr);
        assert_eq!(a.first.peer_addr, b.first.local_addr);
        assert_eq!(a.first.session.member, b.first.session.member);
        assert_eq!(a.first.session.config, config());
        assert_eq!(a.role, Role::Initiator);
        assert_eq!(b.role, Role::Responder);
        assert_eq!(a.duplex, duplex);
        let expected_lowat = if cfg!(any(target_os = "linux", target_os = "android")) {
            Some(limits().tcp_notsent_lowat_bytes()?)
        } else {
            None
        };
        for lane in [Some(a.first), a.second, Some(b.first), b.second]
            .into_iter()
            .flatten()
        {
            assert_eq!(lane.tcp_notsent_lowat_bytes, expected_lowat);
        }
        let different_limits = Limits {
            max_record_bytes: limits().max_record_bytes - 1,
            ..limits()
        };
        assert_eq!(
            Plan::new(&client_link, different_limits)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            client_link
                .policy_digest(different_limits)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        if let (Some(a), Some(b)) = (a.second, b.second) {
            assert_eq!(a.session.session_id, b.session.session_id);
            assert_eq!(a.local_addr, b.peer_addr);
        }
        let mut client = adapter(client_link)?;
        let mut server = adapter(server_link)?;
        for framing in [Framing::Bootstrap, Framing::Final] {
            let deadline = Instant::now() + Duration::from_millis(500);
            let mut ca = client.try_send(Class::User, b"client user", deadline, framing)?;
            let mut cb = client.try_send(Class::Control, b"client control", deadline, framing)?;
            let serial = client.next;
            assert_eq!(
                client
                    .try_send(Class::User, b"duplicate", deadline, framing)
                    .err()
                    .map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
            assert_eq!(client.next, serial);
            let mut sa = server.try_send(Class::User, b"server user", deadline, framing)?;
            let mut sb = server.try_send(Class::Control, b"server control", deadline, framing)?;
            let (client_receipt, server_receipt) = tokio::try_join!(
                poll_fn(|cx| client.poll_send(cx, &mut ca)),
                poll_fn(|cx| server.poll_send(cx, &mut sa))
            )?;
            assert_eq!(client_receipt.boundary, SendBoundary::TlsStreamFlushed);
            assert_eq!(client_receipt.record_bytes, 11);
            assert_eq!(client_receipt.framed_bytes, 16);
            assert_eq!(client_receipt.deadline, deadline);
            assert!(!client_receipt.late);
            assert_eq!(client_receipt.lane, 0);
            assert_eq!(server_receipt.lane, usize::from(duplex == Duplex::Half));
            let (client_control, server_control) = tokio::try_join!(
                poll_fn(|cx| client.poll_send(cx, &mut cb)),
                poll_fn(|cx| server.poll_send(cx, &mut sb))
            )?;
            assert_eq!(client_control.framed_bytes, 19);
            assert_eq!(client_control.lane, server_control.lane);
            let mut client_records = Vec::new();
            let mut server_records = Vec::new();
            for _ in 0..2 {
                let mut a = [0; 1024];
                let mut b = [0; 1024];
                let (ca, sb) = tokio::try_join!(
                    poll_fn(|cx| client.poll_receive(cx, &mut a)),
                    poll_fn(|cx| server.poll_receive(cx, &mut b))
                )?;
                assert_eq!(ca.framing, framing);
                assert_eq!(sb.framing, framing);
                client_records.push(a[..ca.bytes].to_vec());
                server_records.push(b[..sb.bytes].to_vec());
            }
            assert!(client_records.iter().any(|p| p == b"server user"));
            assert!(client_records.iter().any(|p| p == b"server control"));
            assert!(server_records.iter().any(|p| p == b"client user"));
            assert!(server_records.iter().any(|p| p == b"client control"));
        }
    }
    Ok(())
}

// Synthetic streams exercise only the private framing machine. Public construction
// remains restricted to actual member-authenticated original TCP/TLS connections.
pub(super) fn framing_pair(capacity: usize) -> io::Result<(Adapter, DuplexStream)> {
    let (local, peer) = tokio::io::duplex(capacity);
    let (reader, writer) = tokio::io::split(local);
    let session = SessionInfo {
        session_id: [1; 16],
        peer_member: None,
        member: l2tunnel_auth::MemberPublicKey([2; 32]),
        server: l2tunnel_auth::ServerIdentity([3; 32]),
        config: config(),
    };
    let link = Link {
        inner: Connection::Stream(crate::Link {
            reader: Box::pin(reader),
            writer: Box::pin(writer),
            reverse_reader: None,
            reverse_writer: None,
            layer: PacketLayer::Ethernet,
        }),
        info: Info {
            first: LaneInfo {
                session,
                local_addr: "127.0.0.1:10000".parse().map_err(io::Error::other)?,
                peer_addr: "127.0.0.1:10001".parse().map_err(io::Error::other)?,
                tcp_notsent_lowat_bytes: None,
            },
            second: None,
            role: Role::Initiator,
            duplex: Duplex::Full,
        },
        setup_deadline: Instant::now() + Duration::from_secs(10),
        is_https: false,
        bundle: None,
        limits: limits(),
        capsule: None,
    };
    Ok((adapter(link)?, peer))
}

#[tokio::test(start_paused = true)]
async fn retained_tls_partial_write_keeps_exact_bytes_token_and_original_cap() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(3)?;
    let deadline = Instant::now() + Duration::from_millis(500);
    let body = [0xa5; 64];
    let mut token = adapter.try_send(Class::User, &body, deadline, Framing::Final)?;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
    let offset = adapter.output[0].pending.as_ref().map(|p| p.offset);
    assert_eq!(offset, Some(3));
    let cap = adapter.next_deadline();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_millis(10)).await;
        assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
        assert_eq!(adapter.output[0].pending.as_ref().map(|p| p.offset), offset);
        assert_eq!(adapter.next_deadline(), cap);
    }
    let mut received = vec![0; body.len() + FRAMING_BYTES];
    let (receipt, _) = tokio::try_join!(
        poll_fn(|cx| adapter.poll_send(cx, &mut token)),
        peer.read_exact(&mut received)
    )?;
    assert_eq!(receipt.deadline, deadline);
    assert_eq!(received[..4], 65_u32.to_be_bytes());
    assert_eq!(received[4], Framing::Final.byte());
    assert_eq!(received[5..], body);
    assert!(
        matches!(adapter.poll_send(&mut cx, &mut token), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_tls_partial_write_original_expiry_is_terminal_and_releases_stream() -> TestResult
{
    let (mut adapter, mut peer) = framing_pair(1)?;
    let deadline = Instant::now() + Duration::from_millis(20);
    let mut token = adapter.try_send(Class::User, &[9; 20], deadline, Framing::Final)?;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(adapter.poll_send(&mut cx, &mut token).is_pending());
    assert_eq!(
        adapter.output[0].pending.as_ref().map(|p| p.offset),
        Some(1)
    );
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(
        matches!(adapter.poll_send(&mut cx, &mut token), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!(adapter.lanes.is_empty());
    assert_eq!(
        adapter.check_failure().err().map(|e| e.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    let mut remaining = Vec::new();
    peer.read_to_end(&mut remaining).await?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        adapter
            .try_send(
                Class::Control,
                b"new",
                deadline + Duration::from_secs(1),
                Framing::Final
            )
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_tls_partial_prefix_and_body_do_not_restart_receive_deadline() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(64)?;
    let frame = [0, 0, 0, 4, 1, 7, 8, 9];
    peer.write_all(&frame[..2]).await?;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut output = [0; 16];
    assert!(adapter.poll_receive(&mut cx, &mut output).is_pending());
    assert_eq!(adapter.earliest_input_at(), None);
    let deadline = adapter
        .next_deadline()
        .ok_or_else(|| invalid("missing partial input cap"))?;
    tokio::time::advance(Duration::from_millis(400)).await;
    peer.write_all(&frame[2..6]).await?;
    assert!(adapter.poll_receive(&mut cx, &mut output).is_pending());
    assert_eq!(adapter.lanes[0].input.prefix_used, FRAMING_BYTES);
    assert_eq!(adapter.lanes[0].input.body_used, 1);
    assert_eq!(adapter.next_deadline(), Some(deadline));
    tokio::time::advance(deadline - Instant::now()).await;
    assert!(
        matches!(adapter.poll_receive(&mut cx, &mut output), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!(adapter.lanes.is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_tls_completed_input_timestamp_is_read_only_until_delivery() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(64)?;
    peer.write_all(&[0, 0, 0, 4, 1, 7, 8, 9]).await?;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let observed = Instant::now();
    assert!(matches!(
        adapter.poll_progress(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(adapter.earliest_input_at(), Some(observed));
    let pending = adapter.lanes[0].input.body_used;
    tokio::time::advance(Duration::from_millis(20)).await;
    assert_eq!(adapter.earliest_input_at(), Some(observed));
    assert_eq!(adapter.lanes[0].input.body_used, pending);
    let mut output = [0; 16];
    let received = poll_fn(|cx| adapter.poll_receive(cx, &mut output)).await?;
    assert_eq!(received.received_at, observed);
    assert_eq!(&output[..received.bytes], &[7, 8, 9]);
    assert_eq!(adapter.earliest_input_at(), None);
    Ok(())
}

#[tokio::test]
async fn retained_tls_invalid_lengths_phase_and_partial_eof_release_before_delivery() -> TestResult
{
    for frame in [
        vec![0, 0, 0, 1, 1],
        vec![0, 0, 4, 2, 1],
        vec![0, 0, 0, 2, 2],
    ] {
        let (mut adapter, mut peer) = framing_pair(64)?;
        peer.write_all(&frame).await?;
        let mut output = [0; 1024];
        let error = poll_fn(|cx| adapter.poll_receive(cx, &mut output))
            .await
            .err()
            .ok_or("invalid framing must be rejected")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!adapter.peer_close_error(&error));
        assert!(adapter.lanes.is_empty());
    }
    let (mut adapter, mut peer) = framing_pair(64)?;
    peer.write_all(&[0, 0, 0, 5, 1, 7]).await?;
    drop(peer);
    let mut output = [0; 1024];
    let error = poll_fn(|cx| adapter.poll_receive(cx, &mut output))
        .await
        .err()
        .ok_or("a truncated frame must be rejected")?;
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(!adapter.peer_close_error(&error));
    assert!(adapter.lanes.is_empty());
    Ok(())
}

#[tokio::test]
async fn retained_tls_boundary_eof_preserves_typed_owner_close() -> TestResult {
    let (mut adapter, mut peer) = framing_pair(64)?;
    peer.shutdown().await?;
    let mut output = [0; 64];
    let error = poll_fn(|cx| adapter.poll_receive(cx, &mut output))
        .await
        .err()
        .ok_or("the original stream has ended")?;
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(adapter.peer_close_error(&error));
    assert!(adapter.retained_output_empty());
    assert!(!adapter.peer_close_error(&io::ErrorKind::UnexpectedEof.into()));
    let repeated = poll_fn(|cx| adapter.poll_receive(cx, &mut output))
        .await
        .err()
        .ok_or("the first failure remains terminal")?;
    assert!(adapter.peer_close_error(&repeated));
    Ok(())
}

#[tokio::test]
async fn retained_tls_reserved_control_and_user_alternate_without_reframing_or_extra_slots()
-> TestResult {
    let (mut adapter, mut peer) = framing_pair(256)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut user = adapter.try_send(Class::User, b"user", deadline, Framing::Final)?;
    let mut control = adapter.try_send(Class::Control, b"control1", deadline, Framing::Final)?;
    poll_fn(|cx| adapter.poll_send(cx, &mut control)).await?;
    let mut second = adapter.try_send(Class::Control, b"control2", deadline, Framing::Final)?;
    poll_fn(|cx| adapter.poll_send(cx, &mut user)).await?;
    poll_fn(|cx| adapter.poll_send(cx, &mut second)).await?;
    for expected in [b"control1".as_slice(), b"user", b"control2"] {
        let length = peer.read_u32().await? as usize;
        assert_eq!(length, expected.len() + 1);
        assert_eq!(peer.read_u8().await?, Framing::Final.byte());
        let mut bytes = vec![0; length - 1];
        peer.read_exact(&mut bytes).await?;
        assert_eq!(bytes, expected);
    }
    let actual = std::mem::size_of::<Adapter>()
        + adapter.lanes.capacity() * std::mem::size_of::<Lane>()
        + adapter
            .lanes
            .iter()
            .map(|lane| lane.input.bytes.capacity())
            .sum::<usize>()
        + adapter
            .output
            .iter()
            .map(|output| output.bytes.capacity())
            .sum::<usize>();
    assert_eq!(actual, adapter.plan().capacity_bytes());
    assert_eq!(adapter.plan().allocations(), 4);
    Ok(())
}

#[tokio::test]
async fn retained_tls_tokens_cannot_be_rebound_to_another_actual_adapter() -> TestResult {
    let (mut first, _peer_first) = framing_pair(64)?;
    let (mut second, _peer_second) = framing_pair(64)?;
    let mut token = first.try_send(
        Class::User,
        b"data",
        Instant::now() + Duration::from_secs(1),
        Framing::Final,
    )?;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
        matches!(second.poll_send(&mut cx, &mut token), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::InvalidInput)
    );
    assert!(!token.consumed);
    let receipt = poll_fn(|cx| first.poll_send(cx, &mut token)).await?;
    assert_eq!(receipt.record_bytes, 4);
    assert!(token.consumed);
    Ok(())
}

// Hold one writer after its immutable submission. An independent writer must
// still obtain a real flush receipt with its original deadline.
#[derive(Default)]
struct RecordProbe {
    channel: Option<crate::bundle::UserOrder>,
    fenced: bool,
    hold_write: bool,
    hold_flush: bool,
    partial: bool,
    submitted: Vec<(bool, Vec<u8>)>,
}
impl WholeRecord for RecordProbe {
    fn ordering(&mut self, enabled: bool, channel: Option<crate::bundle::UserOrder>) {
        self.channel = channel;
        self.fenced = enabled;
    }
}
impl AsyncWrite for RecordProbe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.hold_write {
            return Poll::Pending;
        }
        let fenced = self.fenced;
        self.submitted.push((fenced, data.to_vec()));
        Poll::Ready(Ok(data.len() - usize::from(self.partial)))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hold_flush {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn bundle_class_flush_is_independent_and_never_reissues_a_record() -> TestResult {
    for (stalled, healthy) in [(Class::User, Class::Control), (Class::Control, Class::User)] {
        for hold_write in [false, true] {
            let (mut adapter, _peer) = framing_pair(64)?;
            let mut writers: [RecordProbe; 2] = Default::default();
            let deadline = Instant::now() + Duration::from_millis(40);
            let first = adapter.try_send(stalled, b"x", deadline, Framing::Final)?;
            writers[stalled.index()].hold_write = hold_write;
            writers[stalled.index()].hold_flush = true;
            let mut cx = Context::from_waker(Waker::noop());
            poll_records(
                &mut writers,
                0,
                &mut adapter.output,
                &mut adapter.metrics,
                &mut cx,
            )?;
            let second = adapter.try_send(healthy, b"test", deadline, Framing::Final)?;
            assert!(poll_records(
                &mut writers,
                0,
                &mut adapter.output,
                &mut adapter.metrics,
                &mut cx
            )?);
            let receipt = adapter.output[healthy.index()]
                .pending
                .as_ref()
                .and_then(|p| p.receipt)
                .ok_or("healthy receipt missing")?;
            assert_eq!(receipt.operation_deadline, second.operation_deadline());
            assert_eq!(receipt.boundary, SendBoundary::TlsStreamFlushed);
            assert_eq!(receipt.framed_bytes, 9);
            assert_eq!(
                writers[healthy.index()].submitted,
                [(false, b"\0\0\0\x05\x01test".to_vec())]
            );
            assert_eq!(adapter.next_deadline(), Some(first.operation_deadline()));
            assert!(
                adapter.output[stalled.index()]
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.receipt.is_none())
            );
            writers[stalled.index()].hold_write = false;
            writers[stalled.index()].hold_flush = false;
            assert!(poll_records(
                &mut writers,
                0,
                &mut adapter.output,
                &mut adapter.metrics,
                &mut cx
            )?);
            assert_eq!(
                writers[stalled.index()].submitted,
                [(false, b"\0\0\0\x02\x01x".to_vec())]
            );
            assert_eq!(adapter.next_deadline(), None);
            assert_eq!(writers[healthy.index()].submitted.len(), 1);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn bundle_bootstrap_fences_both_classes_before_and_after() -> TestResult {
    for (first, second) in [(Class::User, Class::Control), (Class::Control, Class::User)] {
        for (a, b) in [
            (Framing::Bootstrap, Framing::Final),
            (Framing::Final, Framing::Bootstrap),
        ] {
            let (mut adapter, _peer) = framing_pair(64)?;
            let mut writers: [RecordProbe; 2] = Default::default();
            let deadline = Instant::now() + Duration::from_millis(40);
            adapter.try_send(first, b"1", deadline, a)?;
            adapter.try_send(second, b"2", deadline, b)?;
            let mut cx = Context::from_waker(Waker::noop());
            writers[first.index()].hold_flush = true;
            poll_records(
                &mut writers,
                0,
                &mut adapter.output,
                &mut adapter.metrics,
                &mut cx,
            )?;
            assert_eq!(writers[first.index()].submitted.len(), 1);
            assert_eq!(writers[first.index()].fenced, a == Framing::Bootstrap);
            assert!(writers[second.index()].submitted.is_empty());
            writers[first.index()].hold_flush = false;
            for _ in 0..2 {
                poll_records(
                    &mut writers,
                    0,
                    &mut adapter.output,
                    &mut adapter.metrics,
                    &mut cx,
                )?;
            }
            assert_eq!(writers[first.index()].submitted.len(), 1);
            assert_eq!(writers[second.index()].submitted.len(), 1);
            assert_eq!(writers[second.index()].fenced, b == Framing::Bootstrap);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn bundle_rejects_partial_admission_and_expired_original_record() -> TestResult {
    for partial in [true, false] {
        let (mut adapter, _peer) = framing_pair(64)?;
        let mut writers: [RecordProbe; 2] = Default::default();
        let deadline = Instant::now() + Duration::from_millis(10);
        adapter.try_send(Class::User, b"record", deadline, Framing::Final)?;
        writers[0].partial = partial;
        if !partial {
            tokio::time::advance(Duration::from_millis(11)).await;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let err = poll_records(
            &mut writers,
            0,
            &mut adapter.output,
            &mut adapter.metrics,
            &mut cx,
        )
        .err()
        .ok_or("unexpected record success")?;
        assert_eq!(
            err.kind(),
            if partial {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::TimedOut
            }
        );
        assert_eq!(writers[0].submitted.len(), usize::from(partial));
        assert!(
            adapter.output[0]
                .pending
                .as_ref()
                .is_some_and(|p| p.receipt.is_none())
        );
    }
    Ok(())
}

#[test]
fn bundle_record_framing_limit_includes_the_entire_prefix() -> TestResult {
    let mut local = limits();
    local.max_record_bytes = crate::bundle::CHUNK - FRAMING_BYTES;
    assert!(record_capable(local));
    let narrow = transport_policy(Duplex::Full, local, Some(2))?;
    local.max_record_bytes += 1;
    assert!(!record_capable(local));
    assert_ne!(narrow, transport_policy(Duplex::Full, local, Some(2))?);
    assert_eq!(
        transport_policy(Duplex::Full, local, None)?,
        policy_digest(Duplex::Full, local)?
    );
    Ok(())
}

// The new client's worker cannot run until this current-thread test yields.
// This exposes a complete accepted submission with its physical flush pending.
pub(crate) async fn test_bundle_pair()
-> Result<(Adapter, Adapter), Box<dyn std::error::Error + Send + Sync>> {
    let (first, listener) = authenticated_pairs(1).await?.pop().ok_or("no TLS pair")?;
    let pool = crate::bundle::Pool::default();
    let cap = Instant::now() + Duration::from_secs(5);
    let (client, server) = tokio::try_join!(
        crate::bundle::connect(first, 2, || async {
            Err(io::Error::other("test has one active lane"))
        }),
        pool.accept(listener, 2)
    )?;
    Ok((
        adapter(Link::full_bundle(client, None, cap, limits())?)?,
        adapter(Link::full_bundle(
            server.ok_or("missing bond")?,
            None,
            cap,
            limits(),
        )?)?,
    ))
}

#[tokio::test]
async fn bundle_parked_user_pays_exact_receipts_in_either_order_and_reuses_both_tracks()
-> TestResult {
    use crate::bundle::UserOrder::Channel;
    let (mut sender, mut receiver) = super::test_bundle_pair().await?;
    let slab = sender.output[0].bytes.as_ptr();
    let mut cx = Context::from_waker(Waker::noop());
    let limit = Instant::now() + Duration::from_secs(5);
    for round in 0..4u8 {
        let cap = Instant::now() + Duration::from_millis(950);
        let mut first = sender.try_send_ordered(
            Class::User,
            &[round; 25],
            cap,
            Framing::Final,
            Some(Channel(1)),
        )?;
        assert!(!sender.can_park_user(&first));
        assert!(sender.park_user(&first, || Ok(())).is_err());
        if round == 0 {
            assert!(sender.poll_send(&mut cx, &mut first).is_pending());
        } else {
            // An already-running worker may flush inline. Stop between
            // acceptance and the first flush poll for deterministic swaps.
            let Writer::Records(writers) = &mut sender.lanes[0].writer else {
                return Err("expected bundle".into());
            };
            let output = &mut sender.output[0];
            let pending = output.pending.as_mut().ok_or("missing pending user")?;
            writers[0].ordering(false, pending.user_order);
            let Poll::Ready(Ok(n)) =
                Pin::new(&mut writers[0]).poll_write(&mut cx, &output.bytes[..pending.length])
            else {
                return Err("expected complete admission".into());
            };
            pending.offset = n;
        }
        assert!(sender.can_park_user(&first));
        assert!(!receiver.can_park_user(&first));
        assert!(!sender.receipt_ready(&first));
        sender.park_user(&first, || Ok(()))?;
        assert_eq!(sender.output[0].bytes.as_ptr(), slab);
        assert!(sender.output[0].pending.is_none());
        assert!(!sender.retained_output_empty());
        assert!(!sender.all_tls_outputs_flushed());
        assert_eq!(sender.next_deadline(), Some(first.operation_deadline()));
        assert!(!sender.can_park_user(&first));
        let mut second = sender.try_send_ordered(
            Class::User,
            &[round + 10; 10],
            limit,
            Framing::Final,
            Some(Channel(2)),
        )?;
        let mut control =
            sender.try_send(Class::Control, &[round + 20; 7], limit, Framing::Final)?;
        assert!(!sender.can_park_user(&control));
        if round == 0 {
            assert!(sender.poll_send(&mut cx, &mut second).is_pending());
            assert!(sender.park_user(&second, || Ok(())).is_err());
            assert_eq!(sender.next_deadline(), Some(first.operation_deadline()));
        }
        assert_eq!(
            sender
                .try_send(Class::User, b"busy", limit, Framing::Final)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        let mut order = [(&mut first, 25), (&mut second, 10), (&mut control, 7)];
        if round % 2 == 0 {
            order.reverse();
        }
        for (ticket, len) in order {
            let receipt = timeout_at(limit, poll_fn(|cx| sender.poll_send(cx, ticket))).await??;
            assert_eq!(receipt.record_bytes, len);
            assert_eq!(receipt.framed_bytes, len + FRAMING_BYTES);
            assert_eq!(receipt.deadline, ticket.deadline());
            assert_eq!(receipt.operation_deadline, ticket.operation_deadline());
            assert_eq!(receipt.boundary, SendBoundary::TlsStreamFlushed);
            assert!(!receipt.late);
            assert!(!sender.receipt_ready(ticket));
            assert!(matches!(
                sender.poll_send(&mut cx, ticket),
                Poll::Ready(Err(_))
            ));
        }
        assert!(sender.retained_output_empty());
        assert!(sender.all_tls_outputs_flushed());
        let mut bodies = Vec::new();
        for _ in 0..3 {
            let mut body = [0; 1024];
            let received =
                timeout_at(limit, poll_fn(|cx| receiver.poll_receive(cx, &mut body))).await??;
            bodies.push(body[..received.bytes].to_vec());
        }
        bodies.sort_unstable();
        assert_eq!(
            bodies,
            [vec![round; 25], vec![round + 10; 10], vec![round + 20; 7]]
        );
    }
    Ok(())
}

#[tokio::test]
async fn bundle_parked_deadline_survives_cancelled_wait_and_stops_the_owner() -> TestResult {
    use crate::bundle::UserOrder::Channel;
    let (mut sender, _receiver) = super::test_bundle_pair().await?;
    tokio::time::pause();
    let cap = Instant::now() + Duration::from_millis(30);
    let mut first =
        sender.try_send_ordered(Class::User, b"x", cap, Framing::Final, Some(Channel(0)))?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(sender.poll_send(&mut cx, &mut first).is_pending());
    sender.park_user(&first, || Ok(()))?;
    let mut second = sender.try_send_ordered(
        Class::User,
        b"other",
        cap + Duration::from_secs(1),
        Framing::Final,
        Some(Channel(1)),
    )?;
    assert!(sender.poll_send(&mut cx, &mut first).is_pending());
    assert_eq!(sender.next_deadline(), Some(cap));
    tokio::time::advance(Duration::from_millis(30)).await;
    for ticket in [&mut second, &mut first] {
        assert!(!sender.receipt_ready(ticket));
        assert!(
            matches!(sender.poll_send(&mut cx, ticket), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
    }
    assert!(sender.retained_output_empty());
    assert!(sender.spare_user.is_none());
    Ok(())
}

#[tokio::test]
async fn bundle_only_parks_trusted_channels_and_preserves_a_paid_ticket_after_failure() -> TestResult
{
    use crate::bundle::UserOrder::{Channel, Feedback};
    for order in [None, Some(Feedback), Some(Channel(8)), Some(Channel(9))] {
        let (mut sender, _peer) = super::test_bundle_pair().await?;
        let cap = Instant::now() + Duration::from_secs(1);
        let mut ticket =
            sender.try_send_ordered(Class::User, b"retained", cap, Framing::Final, order)?;
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sender.poll_send(&mut cx, &mut ticket).is_pending());
        if matches!(order, Some(Channel(_))) {
            sender.park_user(&ticket, || Ok(()))?;
        } else {
            assert!(sender.park_user(&ticket, || Ok(())).is_err());
        }
        timeout_at(
            cap,
            poll_fn(|cx| {
                if let Poll::Ready(Err(error)) = sender.poll_progress(cx) {
                    return Poll::Ready(Err(error));
                }
                if sender.receipt_ready(&ticket) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }),
        )
        .await??;
        assert!(!sender.can_park_user(&ticket));
        assert!(sender.next_deadline().is_none());
        if order == Some(Channel(9)) {
            // Settling an observed receipt during cancellation cannot drive
            // a previously unsubmitted sibling or create another receipt.
            let mut control = sender.try_send(Class::Control, b"unsent", cap, Framing::Final)?;
            assert!(matches!(
                sender.poll_send(&mut cx, &mut ticket),
                Poll::Ready(Ok(_))
            ));
            assert!(!sender.receipt_ready(&control));
            assert_eq!(sender.output[1].pending.as_ref().map(|p| p.offset), Some(0));
            let _ = sender.fail(invalid("cancel after collection"), "test");
            assert!(matches!(
                sender.poll_send(&mut cx, &mut control),
                Poll::Ready(Err(_))
            ));
            assert!(sender.retained_output_empty());
            continue;
        }
        let _ = sender.fail(invalid("terminal after paid flush"), "test");
        assert!(sender.receipt_ready(&ticket));
        assert!(
            matches!(sender.poll_send(&mut cx, &mut ticket), Poll::Ready(Ok(r)) if r.record_bytes == 8 && !r.late)
        );
        assert!(sender.retained_output_empty());
    }
    Ok(())
}

async fn exchange_bundle_pair(
    sender: &mut Adapter,
    receiver: &mut Adapter,
    marker: u8,
) -> TestResult {
    let cap = Instant::now() + Duration::from_secs(3);
    let mut data = sender.try_send(Class::User, &[marker; 1024], cap, Framing::Final)?;
    let mut control = sender.try_send(Class::Control, &[marker; 8], cap, Framing::Final)?;
    for (ticket, size) in [(&mut data, 1024), (&mut control, 8)] {
        let receipt = poll_fn(|cx| sender.poll_send(cx, ticket)).await?;
        assert_eq!(receipt.record_bytes, size);
        assert!(!receipt.late);
    }
    let mut lengths = Vec::new();
    for _ in 0..2 {
        let mut body = [0; 1024];
        let received = poll_fn(|cx| receiver.poll_receive(cx, &mut body)).await?;
        assert_eq!(received.framing, Framing::Final);
        assert!(body[..received.bytes].iter().all(|&b| b == marker));
        lengths.push(received.bytes);
    }
    lengths.sort_unstable();
    assert_eq!(lengths, [8, 1024]);
    Ok(())
}

#[tokio::test]
async fn bundle_retained_tls_survives_real_primary_close_without_replacement() -> TestResult {
    for n in [2, 4] {
        let mut peers = authenticated_pairs(n).await?.into_iter();
        let (first, listener) = peers.next().ok_or("no real TLS pair")?;
        let failed = socket2::SockRef::from(first.tcp_ref()).try_clone()?;
        let (clients, servers): (Vec<_>, Vec<_>) = peers.unzip();
        let clients = std::sync::Mutex::new(clients);
        let pool = crate::bundle::Pool::default();
        let dial = move || {
            let next = clients.lock().ok().and_then(|mut pool| pool.pop());
            async move { next.ok_or_else(|| io::Error::other("all test sockets consumed")) }
        };
        let cap = Instant::now() + Duration::from_secs(10);
        let (client, server) = tokio::try_join!(
            crate::bundle::connect(first, n, dial),
            pool.accept(listener, n)
        )?;
        let server = server.ok_or("missing parent bond")?;
        // Dial consumes the vector backwards. Each socket must complete a
        // fresh exporter-bound proof before its supervisor can carry records.
        for peer in servers.into_iter().rev() {
            pool.accept_rejoin(peer, n).await?;
        }
        let mut client = adapter(Link::full_bundle(client, None, cap, limits())?)?;
        let mut server = adapter(Link::full_bundle(server, None, cap, limits())?)?;
        assert_eq!(
            client.policy_digest()?,
            transport_policy(Duplex::Full, limits(), Some(n))?
        );
        let id = client.info().first.session.session_id;
        timeout_at(cap, async {
            exchange_bundle_pair(&mut client, &mut server, 1).await?;
            failed.shutdown(std::net::Shutdown::Both)?;
            exchange_bundle_pair(&mut client, &mut server, 2).await?;
            exchange_bundle_pair(&mut server, &mut client, 3).await
        })
        .await??;
        assert_eq!(id, server.info().first.session.session_id);
        assert!(client.retained_output_empty() && server.retained_output_empty());
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn bundle_user_order_stays_bound_across_pending_and_busy_retries() -> TestResult {
    use crate::bundle::UserOrder::{Channel, Feedback};
    let (mut adapter, _peer) = framing_pair(64)?;
    let mut writers: [RecordProbe; 2] = Default::default();
    let cap = Instant::now() + Duration::from_secs(1);
    for (class, framing, id) in [
        (Class::User, Framing::Bootstrap, 0),
        (Class::Control, Framing::Final, 0),
        (Class::User, Framing::Final, 1024),
    ] {
        assert!(
            adapter
                .try_send_ordered(class, b"x", cap, framing, Some(Channel(id)))
                .is_err()
        );
    }
    assert!(adapter.retained_output_empty());
    writers[0].hold_write = true;
    let mut token =
        adapter.try_send_ordered(Class::User, b"x", cap, Framing::Final, Some(Channel(1023)))?;
    let mut cx = Context::from_waker(Waker::noop());
    poll_records(
        &mut writers,
        0,
        &mut adapter.output,
        &mut adapter.metrics,
        &mut cx,
    )?;
    assert_eq!(writers[0].channel, Some(Channel(1023)));
    assert!(
        matches!(adapter.try_send_ordered(Class::User,b"y",cap,Framing::Final,Some(Channel(0))),Err(err) if err.kind()==io::ErrorKind::WouldBlock)
    );
    writers[0].hold_write = false;
    poll_records(
        &mut writers,
        0,
        &mut adapter.output,
        &mut adapter.metrics,
        &mut cx,
    )?;
    assert_eq!(writers[0].channel, Some(Channel(1023)));
    assert_eq!(writers[0].submitted.len(), 1);
    let receipt = poll_fn(|cx| adapter.poll_send(cx, &mut token)).await?;
    assert_eq!(receipt.record_bytes, 1);
    let mut feedback =
        adapter.try_send_ordered(Class::User, b"f", cap, Framing::Final, Some(Feedback))?;
    poll_records(
        &mut writers,
        0,
        &mut adapter.output,
        &mut adapter.metrics,
        &mut cx,
    )?;
    assert_eq!(writers[0].channel, Some(Feedback));
    poll_fn(|cx| adapter.poll_send(cx, &mut feedback)).await?;
    let _barrier = adapter.try_send(Class::User, b"z", cap, Framing::Final)?;
    poll_records(
        &mut writers,
        0,
        &mut adapter.output,
        &mut adapter.metrics,
        &mut cx,
    )?;
    assert_eq!(writers[0].channel, None);
    Ok(())
}

#[tokio::test]
async fn bundle_monitor_survives_split_without_holding_authenticated_sockets() -> TestResult {
    for n in [2, 4] {
        let (first, listener) = authenticated_pairs(1).await?.pop().ok_or("no TLS pair")?;
        let expected = (first.local_addr()?, first.peer_addr()?);
        let pool = crate::bundle::Pool::default();
        let (client, server) = tokio::try_join!(
            crate::bundle::connect(first, n, || async {
                Err(io::Error::other("no other test socket"))
            }),
            pool.accept(listener, n)
        )?;
        let cap = Instant::now() + Duration::from_secs(5);
        let link = Link::full_bundle(client, None, cap, limits())?;
        let server = server.ok_or("no server")?;
        let view = link.bundle_monitor().ok_or("no client monitor")?;
        let remote = server.monitor();
        assert_eq!(view.width(), n);
        let running = adapter(link)?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while view.slots().is_empty() || remote.slots().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let client_slot = view.slots()[0];
        let server_slot = remote.slots()[0];
        assert_eq!((client_slot.slot, client_slot.generation), (0, 0));
        assert_eq!((client_slot.local, client_slot.peer), expected);
        assert_eq!((server_slot.peer, server_slot.local), expected);
        drop((running, server));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !view.slots().is_empty() || !remote.slots().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
    }
    Ok(())
}
