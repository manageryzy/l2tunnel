//! Real Unix-socket tests of version-5 dispatch and bounded concurrency.
use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncReadExt;

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "l2t-ops-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn socket(&self) -> PathBuf {
        self.0.join("api.sock")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}
fn legacy_status() -> Request {
    Request {
        version: VERSION,
        action: Action::Status {},
    }
}

#[tokio::test]
async fn service_endpoint_serves_version5_and_legacy_side_by_side() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let (handle, run) = crate::service::channel();
    let instance = handle.instance();
    let task = tokio::spawn(async move { server.serve_service(handle).await });
    let reply =
        request_operation(&path, &OperationRequest::new(OperationAction::Status {})).await?;
    assert!(reply.ok);
    assert_eq!(reply.service, Some(ServiceId(instance)));
    assert_eq!(
        reply.status.map(|status| status.phase),
        Some("disconnected".to_owned())
    );
    // Legacy requests keep their own dispatcher and reply type.
    let legacy = request(&path, &legacy_status()).await?;
    assert_eq!(legacy.version, VERSION);
    task.abort();
    let _cancelled = task.await;
    drop(run);
    Ok(())
}

#[tokio::test]
async fn handler_only_endpoint_refuses_version5_explicitly() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let task = tokio::spawn(async move {
        server
            .serve(|request| async move {
                Response {
                    version: request.version,
                    ok: true,
                    code: "ok".into(),
                    state: None,
                }
            })
            .await
    });
    let reply =
        request_operation(&path, &OperationRequest::new(OperationAction::Status {})).await?;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "unsupported_version")
    );
    assert_eq!(reply.service, None);
    task.abort();
    let _cancelled = task.await;
    Ok(())
}

#[tokio::test]
async fn status_is_answered_while_another_request_is_held() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let (release, released) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        server
            .serve(move |request| {
                let mut released = released.clone();
                async move {
                    if matches!(request.action, Action::Disconnect {}) {
                        let _ = released.wait_for(|value| *value).await;
                    }
                    Response {
                        version: request.version,
                        ok: true,
                        code: format!("{:?}", request.action),
                        state: None,
                    }
                }
            })
            .await
    });
    let held_path = path.clone();
    let held = tokio::spawn(async move {
        request(
            &held_path,
            &Request {
                version: VERSION,
                action: Action::Disconnect {},
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let status = tokio::time::timeout(Duration::from_secs(2), request(&path, &legacy_status()))
        .await
        .map_err(|_| io::Error::other("status blocked behind a held request"))??;
    assert_eq!(status.code, "Status");
    assert!(!held.is_finished());
    let _ = release.send(true);
    let held = held.await.map_err(io::Error::other)??;
    assert_eq!(held.code, "Disconnect");
    task.abort();
    let _cancelled = task.await;
    Ok(())
}

#[tokio::test]
async fn connections_beyond_the_bound_are_closed_without_reply() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let task = tokio::spawn(async move {
        server
            .serve(|request| async move {
                Response {
                    version: request.version,
                    ok: true,
                    code: "ok".into(),
                    state: None,
                }
            })
            .await
    });
    // Idle clients occupy every slot until their read bound expires.
    let mut idle = Vec::new();
    for _ in 0..CONCURRENT_CONNECTIONS {
        idle.push(UnixStream::connect(&path).await?);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut extra = UnixStream::connect(&path).await?;
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut byte))
        .await
        .map_err(|_| io::Error::other("excess connection was not closed"))?;
    assert!(matches!(read, Ok(0) | Err(_)));
    // Releasing the idle clients frees their slots for a real request.
    drop(idle);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(request(&path, &legacy_status()).await?.ok);
    task.abort();
    let _cancelled = task.await;
    Ok(())
}

#[tokio::test]
async fn disconnected_events_waiters_release_connection_slots_immediately() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let (handle, run) = crate::service::channel();
    let task = tokio::spawn(async move { server.serve_service(handle).await });
    // Fill every server slot with 30 s Events long-poll clients.
    let mut waiters = Vec::new();
    for _ in 0..CONCURRENT_CONNECTIONS {
        let mut stream = UnixStream::connect(&path).await?;
        let req = OperationRequest::new(OperationAction::Events {
            after: 0,
            limit: EVENTS_LIMIT,
            timeout_ms: WAIT_LIMIT_MS,
            service: None,
        });
        write_json(&mut stream, &req, REQUEST_LIMIT).await?;
        waiters.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Closing every waiting client must free the slots immediately (well under 30 s).
    drop(waiters);
    let reply = tokio::time::timeout(
        Duration::from_secs(2),
        request_operation(&path, &OperationRequest::new(OperationAction::Status {})),
    )
    .await
    .map_err(|_| io::Error::other("slots were not released after client disconnect"))??;
    assert!(reply.ok);
    task.abort();
    let _cancelled = task.await;
    drop(run);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn deterministic_read_timeout_reclaims_slot_without_disrupting_service() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let (handle, run) = crate::service::channel();
    let task = tokio::spawn(async move { server.serve_service(handle).await });

    // Fill every concurrency slot with silent clients that never send a frame.
    let mut stalled = Vec::new();
    for _ in 0..CONCURRENT_CONNECTIONS {
        stalled.push(UnixStream::connect(&path).await?);
    }
    // Wait until the server has accepted all 8 sockets and rejected a 9th,
    // proving all 8 slots are occupied with armed 5-second read timeouts.
    let mut occupied = false;
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    {
        let mut probe = UnixStream::connect(&path).await?;
        let mut byte = [0u8; 1];
        if matches!(probe.read(&mut byte).await, Ok(0) | Err(_)) {
            occupied = true;
        }
    }
    assert!(occupied, "expected all 8 server slots to be occupied");
    // Advance virtual time past the 5-second per-connection read bound deterministically.
    tokio::time::advance(Duration::from_secs(6)).await;
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    // Resume wall clock so real Unix socket I/O does not auto-advance client timeouts.
    tokio::time::resume();
    // Even while stalled clients still hold their fds open, every slot was reclaimed.
    let reply =
        request_operation(&path, &OperationRequest::new(OperationAction::Status {})).await?;
    assert!(reply.ok);
    drop(stalled);
    task.abort();
    let _cancelled = task.await;
    drop(run);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn deterministic_client_timeout_reports_timed_out_for_stalled_handler() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let task = tokio::spawn(async move {
        server
            .serve(|_request| async move { std::future::pending::<Response>().await })
            .await
    });
    let client_path = path.clone();
    let pending = tokio::spawn(async move { request(&client_path, &legacy_status()).await });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    // Advance past the client's 10-second exchange deadline deterministically.
    tokio::time::advance(Duration::from_secs(11)).await;
    let outcome = pending.await.map_err(io::Error::other)?;
    assert_eq!(
        outcome.as_ref().err().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "stalled server must trigger deterministic client timeout: {outcome:?}"
    );
    task.abort();
    let _cancelled = task.await;
    Ok(())
}

#[tokio::test]
async fn simultaneous_local_clients_are_all_served_within_concurrency_bound() -> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind(&path)?;
    let (handle, run) = crate::service::channel();
    let task = tokio::spawn(async move { server.serve_service(handle).await });

    // Launch CONCURRENT_CONNECTIONS simultaneous v5 clients against the real service.
    let mut joins = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    for idx in 0..CONCURRENT_CONNECTIONS {
        let client_path = path.clone();
        joins.push(tokio::spawn(async move {
            let action = if idx % 2 == 0 {
                OperationAction::Status {}
            } else {
                OperationAction::ServiceInfo {}
            };
            request_operation(&client_path, &OperationRequest::new(action)).await
        }));
    }
    for join in joins {
        let reply = join.await.map_err(io::Error::other)??;
        assert!(reply.ok, "simultaneous local client failed: {reply:?}");
    }
    task.abort();
    let _cancelled = task.await;
    drop(run);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hub_control_owns_only_the_bound_socket() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let directory = Directory::new()?;
    let path = directory.socket();
    std::fs::write(&path, b"keep")?;
    assert!(Server::bind_hub(&path).is_err());
    assert_eq!(std::fs::read(&path)?, b"keep");
    std::fs::remove_file(&path)?;
    // Standalone Hub permits /run-style parents without weakening local v5.
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755))?;
    assert!(Server::bind(&path).is_err());
    let first = Server::bind_hub(&path)?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(Server::bind_hub(&path).is_err());
    std::fs::remove_file(&path)?;
    let second = Server::bind_hub(&path)?;
    drop(first);
    assert!(path.exists());
    drop(second);
    assert!(!path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hub_control_limits_lines_and_cancels_partial_readers() -> io::Result<()> {
    use crate::hub_config::HUB_REQUEST_LIMIT;
    let directory = Directory::new()?;
    let path = directory.socket();
    let server = Server::bind_hub(&path)?;
    let mut partial = UnixStream::connect(&path).await?;
    partial.write_all(b"{").await?;
    let exchange = |line: Vec<u8>| {
        let path = &path;
        async move {
            let mut client = UnixStream::connect(path).await?;
            client.write_all(&line).await?;
            client.shutdown().await?;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await?;
            Ok::<_, io::Error>(reply)
        }
    };
    let check = async {
        assert_eq!(
            exchange(b"{\"cmd\":\"status\"}\n".to_vec()).await?,
            b"{\"cmd\":\"status\"}\n"
        );
        let bad = exchange(b"bad\n".to_vec()).await?;
        let error: serde_json::Value = serde_json::from_slice(&bad)?;
        assert_eq!(error["ok"], false);
        assert!(
            error["error"]
                .as_str()
                .is_some_and(|s| s.starts_with("bad JSON:"))
        );
        let mut line = vec![b' '; HUB_REQUEST_LIMIT + 1];
        line[0] = b'1';
        // A valid JSON prefix must never dispatch on truncation.
        assert!(exchange(line.clone()).await?.is_empty());
        line[HUB_REQUEST_LIMIT] = b'\n';
        assert_eq!(exchange(line).await?, b"1\n");
        assert_eq!(exchange(b"true".to_vec()).await?, b"true\n");
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = server.serve_hub_lines(std::future::ready) => return result.and(Err(io::Error::other("listener stopped"))),
        result = check => result?,
    }
    drop(server);
    assert!(!path.exists());
    assert_eq!(partial.read(&mut [0; 1]).await?, 0);
    Ok(())
}
