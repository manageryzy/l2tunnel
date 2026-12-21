//! Additional authenticated TLS sockets for an existing full-duplex Common peer.
//! One retained Common owner keeps the original proof, transaction and device.
use super::{Settings, invalid, tls_client_socket, tls_error};
use crate::service::{Client, Server};
use l2tunnel_auth::{AuthenticatedConnection, SessionConfig};
use l2tunnel_hub::TcpRawCapsuleMode;
use l2tunnel_runtime::{
    bundle,
    retained_tls::{Limits, Link},
};
use l2tunnel_udp_control::Path;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

const HANDSHAKE: Duration = Duration::from_secs(5);
const MAX_JOIN_HANDSHAKES: usize = 4;
// A full outage can trap every server handshake on a different old tuple.
// Recycle only the last admission after the client's first 1.2 s retry.
// The other three can still complete slow authentication. Never reserve a
// fifth socket or give an unauthenticated peer a way to skip verification.
const LAST_JOIN_WAIT: Duration = Duration::from_millis(1500);

// Reserve before spawning. A completed task can still occupy a JoinSet
// entry, but its regular permit is immediately available to a replacement.
// With four tasks at most, only one can lack a regular permit.
fn reserve_join<T>(
    regular: Arc<Semaphore>,
    available: impl FnOnce() -> bool,
    join: impl std::future::Future<Output = io::Result<T>>,
) -> impl std::future::Future<Output = io::Result<T>> {
    let permit = Arc::clone(&regular).try_acquire_owned().ok();
    async move {
        let result = admit_join(
            permit.is_none(),
            || regular.available_permits() > 0 || available(),
            join,
        )
        .await;
        drop(permit);
        result
    }
}

async fn admit_join<T>(
    full: bool,
    available: impl FnOnce() -> bool,
    join: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let deadline = Instant::now() + HANDSHAKE;
    tokio::pin!(join);
    if full {
        if let Ok(result) = timeout(LAST_JOIN_WAIT, &mut join).await {
            return result;
        }
        if !available() {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    timeout_at(deadline, join)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

pub(super) fn validate(settings: Settings, capsule: TcpRawCapsuleMode) -> io::Result<()> {
    if settings.second.is_some() || !settings.first.is_dynamic_client() {
        return Err(invalid(
            "Common TLS bundle requires full duplex and an explicit dynamic client address",
        ));
    }
    if capsule != TcpRawCapsuleMode::Off {
        return Err(invalid("Common TLS bundle requires tcp_raw_capsule=off"));
    }
    Ok(())
}

pub(super) async fn client(
    first: AuthenticatedConnection,
    count: usize,
    path: Path,
    credentials: &Client,
    deadline: Instant,
    limits: Limits,
) -> io::Result<Link> {
    let config = first.info().config;
    let lowat = limits.tcp_notsent_lowat_bytes()?;
    let actual = first.configure_tcp_notsent_lowat(lowat)?;
    let tls = credentials.tls.clone();
    let member = credentials.member.clone();
    let name = credentials.server_name.clone();
    let dial = move || {
        let tls = tls.clone();
        let member = member.clone();
        let name = name.clone();
        async move {
            let socket = tls_client_socket(path.client)?;
            socket.bind(path.client)?;
            let stream = socket.connect(path.server).await?;
            if !path.matches_observed(stream.local_addr()?, stream.peer_addr()?) {
                return Err(invalid("actual Common bundle client endpoints differ"));
            }
            stream.set_nodelay(true)?;
            let conn =
                l2tunnel_auth::client_connect(stream, &tls, &name, &member, config, HANDSHAKE)
                    .await
                    .map_err(tls_error)?;
            conn.configure_tcp_notsent_lowat(lowat)?;
            Ok(conn)
        }
    };
    let bond = timeout_at(deadline, bundle::connect(first, count, dial))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    Link::full_bundle(bond, actual, deadline, limits)
}

pub(super) async fn server(
    first: AuthenticatedConnection,
    count: usize,
    listener: TcpListener,
    path: Path,
    credentials: &Server,
    deadline: Instant,
    limits: Limits,
) -> io::Result<Link> {
    let config = first.info().config;
    let lowat = limits.tcp_notsent_lowat_bytes()?;
    let actual = first.configure_tcp_notsent_lowat(lowat)?;
    let pool = bundle::Pool::default();
    let mut bond = timeout_at(deadline, pool.accept(first, count))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??
        .ok_or_else(|| invalid("expected an initial Common bundle connection"))?;
    let joins = Listener {
        pool,
        count,
        path,
        config,
        tls: credentials.tls.clone(),
        members: credentials.members.clone(),
        lowat,
    };
    bond.spawn(joins.run(listener, bond.monitor()));
    Link::full_bundle(bond, actual, deadline, limits)
}

#[derive(Clone)]
struct Listener {
    pool: bundle::Pool,
    count: usize,
    path: Path,
    config: SessionConfig,
    tls: l2tunnel_auth::ServerTls,
    members: l2tunnel_auth::MemberAllowlist,
    lowat: u32,
}
impl Listener {
    async fn run(self, listener: TcpListener, monitor: bundle::Monitor) {
        // The listener is owned by the bonded session. Dropping the owner cancels
        // both pending accepts and this bounded collection of TLS handshakes.
        let mut tasks = JoinSet::new();
        let regular = Arc::new(Semaphore::new(MAX_JOIN_HANDSHAKES - 1));
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                result = listener.accept(), if tasks.len() < MAX_JOIN_HANDSHAKES => {
                    let Ok((stream, _)) = result else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let active = monitor.clone();
                    tasks.spawn(reserve_join(
                        Arc::clone(&regular),
                        move || active.slots().iter().any(|s| !s.suspect),
                        self.clone().join(stream),
                    ));
                }
            }
        }
    }
    async fn join(self, stream: tokio::net::TcpStream) -> io::Result<()> {
        if !self
            .path
            .matches_observed(stream.peer_addr()?, stream.local_addr()?)
        {
            return Err(invalid("actual Common bundle server endpoints differ"));
        }
        stream.set_nodelay(true)?;
        let connection =
            l2tunnel_auth::server_accept(stream, &self.tls, &self.members, self.config, HANDSHAKE)
                .await
                .map_err(tls_error)?;
        connection.configure_tcp_notsent_lowat(self.lowat)?;
        self.pool.accept_rejoin(connection, self.count).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn common_bundle_admission_reuses_permits_and_rechecks_pressure() {
        let regular = Arc::new(Semaphore::new(MAX_JOIN_HANDSHAKES - 1));
        let reserve = || reserve_join::<()>(Arc::clone(&regular), || false, std::future::pending());
        let held = [reserve(), reserve()];
        let third = reserve();
        let fourth = reserve();
        assert_eq!(regular.available_permits(), 0);

        // Cancellation before the first poll must release the regular
        // permit even while the original fourth task is still pending.
        drop(third);
        assert_eq!(regular.available_permits(), 1);
        let replacement = reserve();
        let start = Instant::now();
        let (recycled, result) = tokio::join!(
            async {
                assert_eq!(
                    fourth.await.map_err(|e| e.kind()),
                    Err(io::ErrorKind::TimedOut)
                );
                Instant::now()
            },
            replacement
        );
        assert_eq!(recycled - start, LAST_JOIN_WAIT);
        assert_eq!(result.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
        assert_eq!(Instant::now() - start, HANDSHAKE);

        // Without a replacement, pressure has eased by the early timer.
        // Preserve the fourth task's original deadline and partial work.
        let third = reserve();
        let fourth = reserve();
        let start = Instant::now();
        let (result, ()) = tokio::join!(fourth, async {
            tokio::time::sleep(LAST_JOIN_WAIT / 2).await;
            drop(third);
        });
        assert_eq!(result.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
        assert_eq!(Instant::now() - start, HANDSHAKE);
        drop(held);
        assert_eq!(regular.available_permits(), MAX_JOIN_HANDSHAKES - 1);
    }

    #[tokio::test(start_paused = true)]
    async fn common_bundle_admission_recycles_only_the_last_waiter_during_an_outage() {
        for (full, available, wait) in [
            (true, false, LAST_JOIN_WAIT),
            (false, false, HANDSHAKE),
            (true, true, HANDSHAKE),
        ] {
            let start = Instant::now();
            let result = admit_join::<()>(full, || available, std::future::pending()).await;
            assert_eq!(result.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
            assert_eq!(Instant::now().duration_since(start), wait);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn common_bundle_admission_preserves_partial_work_and_authentication_errors() {
        let start = Instant::now();
        let work = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Err::<(), _>(io::ErrorKind::PermissionDenied.into())
        };
        let result = admit_join(true, || true, work).await;
        assert_eq!(
            result.map_err(|e| e.kind()),
            Err(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(Instant::now().duration_since(start), Duration::from_secs(2));
        let complete = admit_join(true, || false, async { Ok(123) }).await;
        assert_eq!(complete.ok(), Some(123));
    }
}
