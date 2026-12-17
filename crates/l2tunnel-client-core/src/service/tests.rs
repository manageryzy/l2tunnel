//! Real unprivileged TLS lifecycle and bounded replay regressions.
use super::*;
#[cfg(unix)]
use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls};
#[cfg(unix)]
use l2tunnel_core::Duplex;
#[cfg(unix)]
use l2tunnel_device::{PacketDevice, PacketLayer};
#[cfg(unix)]
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
    time::Duration,
};
#[cfg(unix)]
use tokio::time::timeout;
type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T = ()> = std::result::Result<T, Error>;
#[cfg(unix)]
mod secure_udp;
#[cfg(unix)]
fn cfg(duplex: Duplex) -> ConnectionConfig {
    ConnectionConfig {
        layer: PacketLayer::Ip,
        duplex,
        max_packet: 1600,
        compression: crate::Compression::None,
        handshake_timeout: Duration::from_secs(3),
    }
}
fn submit(error: SubmitError) -> io::Error {
    io::Error::other(format!("unexpected service result: {error:?}"))
}
#[cfg(unix)]
async fn drive_once(run: &mut Pin<Box<Run>>) {
    std::future::poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}
#[tokio::test]
async fn mixed_terminal_history_retires_each_range_independently() -> Result {
    let (handle, _run) = channel();
    {
        let mut state = handle.0.lock();
        state.last_key = 2;
        for generation in [FIRST_RECOVERY, 1]
            .into_iter()
            .chain((1..=RETAINED as u64).map(|id| FIRST_RECOVERY + id))
        {
            state.record_terminal(TerminalRecord {
                generation: OperationId(generation),
                terminal: Terminal::Aborted,
                proxy_close_report: None,
            });
        }
        state.snapshot.generation = Some(OperationId(2));
        assert_eq!(state.terminals.capacity(), RETAINED);
    }
    for id in [1, FIRST_RECOVERY] {
        assert_eq!(
            handle.wait_stopped(OperationId(id)).await,
            Err(SubmitError::Expired)
        );
    }
    assert_eq!(
        handle
            .wait_stopped(OperationId(FIRST_RECOVERY + 1))
            .await
            .map_err(submit)?,
        Terminal::Aborted
    );
    assert_eq!(
        handle.proxy_close_report(OperationId(2)).map_err(submit)?,
        None
    );
    assert_eq!(
        handle.wait_stopped(OperationId(3)).await,
        Err(SubmitError::FutureKey)
    );
    Ok(())
}

#[tokio::test]
async fn dropping_full_terminal_history_keeps_capacity_and_latest_retired_results() -> Result {
    let (handle, run) = channel();
    // Seed the legal full-history teardown metadata. Actual TLS/device owner
    // release is independently covered by the lifecycle integration tests above.
    let original_capacity = {
        let mut state = handle.0.lock();
        for id in 1..=RETAINED as u64 {
            state.terminals.push_back(TerminalRecord {
                generation: OperationId(id),
                terminal: Terminal::Aborted,
                proxy_close_report: None,
            });
        }
        state.last_key = RETAINED as u64 + 1;
        state.snapshot.generation = Some(OperationId(state.last_key));
        state.snapshot.phase = Phase::Connected;
        state.terminals.capacity()
    };
    assert_eq!(original_capacity, RETAINED);
    drop(run);
    {
        let state = handle.0.lock();
        assert_eq!(state.terminals.len(), RETAINED);
        assert_eq!(
            state.terminals.capacity(),
            original_capacity,
            "teardown expanded bounded terminal storage"
        );
        assert_eq!(
            state
                .terminals
                .front()
                .map(|record| record.generation.value()),
            Some(2)
        );
        assert_eq!(
            state
                .terminals
                .back()
                .map(|record| record.generation.value()),
            Some(RETAINED as u64 + 1)
        );
    }
    assert_eq!(
        handle.wait_stopped(OperationId(1)).await,
        Err(SubmitError::Expired)
    );
    assert_eq!(
        handle.wait_stopped(OperationId(17)).await.map_err(submit)?,
        Terminal::Aborted
    );
    assert_eq!(
        handle
            .wait_stopped(OperationId(RETAINED as u64 + 1))
            .await
            .map_err(submit)?,
        Terminal::Aborted
    );
    Ok(())
}
