//! Actual original maintained TLS/QUIC owners through the shared Common lifecycle.
use super::*;
use crate::secure_udp::maintained::{
    Client as OuterClient, Server as OuterServer, Settings, Transport,
};
use l2tunnel_runtime::{bundle::Monitor, retained_tls, secure_udp::maintained_io};
use tokio::net::TcpListener;

#[path = "maintained_bundle.rs"]
mod physical;

#[cfg(all(test, target_os = "linux"))]
#[path = "maintained_socket_tests.rs"]
mod socket_tests;

fn tls_client_socket(local: std::net::SocketAddr) -> io::Result<tokio::net::TcpSocket> {
    let socket = if local.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    // Fixed client ports can remain in TIME_WAIT after an orderly close. Linux
    // requires reuse on both the original socket and its replacement, before bind.
    // Windows gives this option different active-address ownership semantics.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    Ok(socket)
}

pub(in crate::service::owner) async fn establish(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    requested: Arc<CommonProfile>,
) -> io::Result<Active> {
    #[cfg(windows)]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    let Authenticated {
        effective,
        parts,
        contract,
    } = authenticate(shared, plan, accepted, deadline, requested).await?;
    let info = parts.info;
    #[cfg(not(windows))]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    #[cfg(windows)]
    check(deadline)?;
    let (backend, requests) = backend_and_controls(plan, accepted, effective, info);
    let runtime = make_runtime_on_maintained(
        device,
        parts,
        contract,
        requests,
        backend.clone(),
        shared.clone(),
    );
    ready(shared, accepted, deadline, backend, runtime).await
}

pub(in crate::service::owner) fn authenticate<'a>(
    shared: &'a Arc<Shared>,
    plan: &'a Prepared,
    accepted: Accepted,
    deadline: Instant,
    requested: Arc<CommonProfile>,
) -> Authenticating<'a, member::maintained::InitialParts> {
    Box::pin(async move {
        let role = match &plan.data.endpoint {
            Endpoint::CommonMaintainedClient { .. } => Role::Initiator,
            Endpoint::CommonMaintainedServer(_) => Role::Responder,
            _ => return Err(invalid("missing independent outer/common credentials")),
        };
        let mut retries = OuterRetries::default();
        let mut budget = initial::budget(&requested, deadline, role);
        loop {
            let (outer, monitor) =
                establish_outer(shared, plan, accepted, deadline, &requested, &mut retries).await?;
            check(deadline)?;
            // Only the real completed TLS/QUIC owner supplies this proof. The original plan
            // remains immutable; all subsequent validation uses the effective profile.
            let effective =
                Arc::new(requested.bind_maintained_with_monitor(outer.authenticated(), monitor)?);
            let result =
                initial::maintained(shared, plan, accepted, &mut budget, role, effective, outer)
                    .await;
            if !initial::retry(shared, &mut budget, result.as_ref().err()).await {
                return result;
            }
        }
    })
}

// Perform eager fallible Driver construction before readiness polling, keeping
// its constructor frames outside the selected service future's poll nesting.
#[inline(never)]
fn make_runtime_on_maintained(
    device: crate::native::Native,
    parts: member::maintained::InitialParts,
    contract: transport::CommonTransactionContract,
    requests: transport::CommonControlRequests,
    sink: Arc<SecureUdpCommonBackend>,
    changed: Arc<Shared>,
) -> RunFuture {
    let runtime = transport::run_common_on_maintained(
        device,
        parts,
        contract,
        Some(requests),
        std::future::pending::<()>(),
        publish_to(sink, changed),
    );
    Box::pin(async move {
        let stopped = runtime.await?;
        Err(secure_udp_termination(stopped.reason))
    })
}

fn remaining(deadline: Instant) -> io::Result<std::time::Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(expired)
}

// Mark interruptions at the transport boundary only. A matching error kind
// from binding a local socket or checking a proof must not reopen the lanes.
#[derive(Debug)]
struct InterruptedOuter(io::Error);

impl std::fmt::Display for InterruptedOuter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for InterruptedOuter {}

fn transport_error(error: io::Error) -> io::Error {
    use io::ErrorKind::*;
    match error.kind() {
        ConnectionRefused | ConnectionAborted | ConnectionReset | UnexpectedEof | BrokenPipe => {
            io::Error::new(error.kind(), InterruptedOuter(error))
        }
        _ => error,
    }
}

fn tls_error(error: l2tunnel_auth::Error) -> io::Error {
    match error {
        l2tunnel_auth::Error::Io(error) => transport_error(error),
        error => io::Error::other(error),
    }
}

// One allowance across both directions and any later fresh inner handshake.
#[derive(Default)]
struct OuterRetries {
    used: usize,
}

impl OuterRetries {
    async fn open<T, F: std::future::Future<Output = io::Result<T>>>(
        &mut self,
        deadline: Instant,
        clear_listener: impl Fn(),
        mut open: impl FnMut() -> F,
    ) -> io::Result<T> {
        const BACKOFF_MS: [u64; 4] = [100, 250, 500, 1000];
        loop {
            check(deadline)?;
            let interrupted = match open().await {
                Ok(link) => return Ok(link),
                Err(error) => error.downcast::<InterruptedOuter>()?,
            };
            let Some(&ms) = BACKOFF_MS.get(self.used) else {
                return Err(interrupted.0);
            };
            let delay = std::time::Duration::from_millis(ms);
            if remaining(deadline)? <= delay {
                return Err(interrupted.0);
            }
            self.used += 1;
            clear_listener();
            tokio::time::sleep(delay).await;
        }
    }
}

async fn establish_outer(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    profile: &crate::secure_udp::common_transaction_profile::Profile,
    retries: &mut OuterRetries,
) -> io::Result<(authentication::maintained::Outer, Option<Monitor>)> {
    let settings = profile
        .maintained_settings()
        .ok_or_else(|| invalid("maintained selection absent"))?;
    let request = settings.request(profile.connection())?;
    let base = profile.maintained_session()?;
    let capacity = profile.parameters().retained_bytes;
    setup::stage(shared, accepted.operation, SetupStage::SocketBind);
    let clear_listener = || {
        if matches!(&plan.data.endpoint, Endpoint::CommonMaintainedServer(_)) {
            shared.lock().snapshot.listening = None;
            shared.changed();
        }
    };
    let mut monitor = None;
    let owner = match settings.transport {
        Transport::Tls(limits) | Transport::TlsBundle { limits, .. } => {
            let link = retries
                .open(deadline, clear_listener, || {
                    tls_lanes(shared, plan, accepted, deadline, settings, base)
                })
                .await?;
            monitor = link.bundle_monitor();
            maintained_io::Carrier::tls(link, limits, request, base, capacity)?
        }
        Transport::Https(limits) => {
            let (link, lane_cfg) = retries
                .open(deadline, clear_listener, || {
                    https_lane(shared, plan, accepted, deadline, settings, base)
                })
                .await?;
            maintained_io::Carrier::https(link, limits, request, base, lane_cfg, capacity)?
        }
        Transport::Quic(profiles) => {
            let values =
                quic_lanes(shared, plan, accepted, deadline, settings, profiles, base).await?;
            maintained_io::Carrier::quic(values, request, base, capacity)?
        }
    };
    let outer =
        authentication::maintained::Outer::from_carrier(owner).map_err(authentication_error)?;
    Ok((outer, monitor))
}
async fn tls_lanes(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    settings: Settings,
    base: l2tunnel_auth::SessionConfig,
) -> io::Result<retained_tls::Link> {
    let (limits, bundle_lanes) = settings.tls_settings()?;
    if bundle_lanes.is_some() {
        physical::validate(settings, plan.hardening.tcp_raw_capsule)?;
    }
    let trace_socket_error = |stage: &str,
                              local: std::net::SocketAddr,
                              peer: std::net::SocketAddr,
                              error: &io::Error| {
        if std::env::var_os("L2TUNNEL_TRACE_FAILURE").is_some() {
            eprintln!(
                "Common TLS socket failure: operation={:?} stage={stage} local={local} peer={peer} kind={:?} errno={:?}",
                accepted.operation,
                error.kind(),
                error.raw_os_error(),
            );
        }
    };
    let paths = [Some(settings.first), settings.second];
    let allow_capsule = plan.hardening.tcp_raw_capsule != l2tunnel_hub::TcpRawCapsuleMode::Off;
    let mut lanes = Vec::with_capacity(if settings.second.is_some() { 2 } else { 1 });
    let mut capsule_config: Option<retained_tls::RawCapsuleConfig> = None;
    match &plan.data.endpoint {
        Endpoint::CommonMaintainedClient {
            outer: OuterClient::Tls(credentials),
            ..
        } => {
            if bundle_lanes.is_some() && credentials.tls.fragment_hello() {
                return Err(invalid("Common TLS bundle requires unfragmented TLS"));
            }
            if settings.second.is_none() && credentials.tls.fragment_hello() {
                let path = settings.first;
                check(deadline)?;
                let socket = tls_client_socket(path.client)?;
                setup::stage(shared, accepted.operation, SetupStage::SocketBind);
                socket.bind(path.client).inspect_err(|error| {
                    trace_socket_error("client-bind", path.client, path.server, error);
                })?;
                setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
                let stream = socket
                    .connect(path.server)
                    .await
                    .inspect_err(|error| {
                        trace_socket_error("client-connect", path.client, path.server, error);
                    })
                    .map_err(transport_error)?;
                check(deadline)?;
                let local_addr = stream.local_addr()?;
                let peer_addr = stream.peer_addr()?;
                if !path.matches_observed(local_addr, peer_addr) {
                    return Err(invalid("actual TLS client endpoints differ"));
                }
                stream.set_nodelay(true)?;
                let lowat_bytes = l2tunnel_auth::configure_tcp_stream_notsent_lowat(
                    &stream,
                    limits.tcp_notsent_lowat_bytes()?,
                )?;
                let frag = l2tunnel_auth::fragment::FragmentingIo::new(stream, true);
                let connection = l2tunnel_auth::client_connect_io(
                    frag,
                    &credentials.tls,
                    &credentials.server_name,
                    &credentials.member,
                    base,
                    remaining(deadline)?,
                )
                .await
                .map_err(tls_error)?;
                check(deadline)?;
                let mut link = retained_tls::Link::full_generic(
                    connection,
                    local_addr,
                    peer_addr,
                    lowat_bytes,
                    deadline,
                    limits,
                )?;
                if allow_capsule {
                    link = link.with_raw_capsule(retained_tls::RawCapsuleConfig::decline(true));
                }
                return Ok(link);
            }
            for path in paths.into_iter().flatten() {
                check(deadline)?;
                let socket = tls_client_socket(path.client)?;
                setup::stage(shared, accepted.operation, SetupStage::SocketBind);
                socket.bind(path.client).inspect_err(|error| {
                    trace_socket_error("client-bind", path.client, path.server, error);
                })?;
                setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
                let stream = socket
                    .connect(path.server)
                    .await
                    .inspect_err(|error| {
                        trace_socket_error("client-connect", path.client, path.server, error);
                    })
                    .map_err(transport_error)?;
                check(deadline)?;
                let local_addr = stream.local_addr()?;
                let peer_addr = stream.peer_addr()?;
                if !path.matches_observed(local_addr, peer_addr) {
                    return Err(invalid("actual TLS client endpoints differ"));
                }
                stream.set_nodelay(true)?;
                if allow_capsule && settings.second.is_none() && capsule_config.is_none() {
                    capsule_config = Some(retained_tls::RawCapsuleConfig::probe(
                        true, local_addr, peer_addr, &stream,
                    ));
                }
                let connection = l2tunnel_auth::client_connect(
                    stream,
                    &credentials.tls,
                    &credentials.server_name,
                    &credentials.member,
                    base,
                    remaining(deadline)?,
                )
                .await
                .map_err(tls_error)?;
                check(deadline)?;
                if let Some(count) = bundle_lanes {
                    return physical::client(
                        connection,
                        count,
                        path,
                        credentials,
                        deadline,
                        limits,
                    )
                    .await;
                }
                lanes.push(connection);
            }
        }
        Endpoint::CommonMaintainedServer(server) => {
            let OuterServer::Tls(credentials) = &server.outer else {
                return Err(invalid("TLS server credentials absent"));
            };
            let mut listeners = Vec::with_capacity(lanes.capacity());
            for path in paths.into_iter().flatten() {
                let listener = TcpListener::bind(path.server).await.inspect_err(|error| {
                    trace_socket_error("server-bind", path.server, path.client, error);
                })?;
                listeners.push((listener, path));
                check(deadline)?;
            }
            shared.lock().snapshot.listening = Some(Listening {
                operation: accepted.operation,
                address: listeners
                    .first()
                    .ok_or_else(|| invalid("missing first TLS listener"))?
                    .0
                    .local_addr()?,
            });
            shared.changed();
            for (listener, path) in listeners {
                let (stream, peer) = listener
                    .accept()
                    .await
                    .inspect_err(|error| {
                        trace_socket_error("server-accept", path.server, path.client, error);
                    })
                    .map_err(transport_error)?;
                check(deadline)?;
                let local_addr = stream.local_addr()?;
                if !path.matches_observed(peer, local_addr) {
                    return Err(invalid("actual TLS server endpoints differ"));
                }
                stream.set_nodelay(true)?;
                if settings.second.is_none() && capsule_config.is_none() {
                    capsule_config = Some(if allow_capsule {
                        retained_tls::RawCapsuleConfig::probe(false, local_addr, peer, &stream)
                    } else {
                        retained_tls::RawCapsuleConfig::passive_server_decline()
                    });
                }
                let connection = l2tunnel_auth::server_accept(
                    stream,
                    &credentials.tls,
                    &credentials.members,
                    base,
                    remaining(deadline)?,
                )
                .await
                .map_err(tls_error)?;
                check(deadline)?;
                if let Some(count) = bundle_lanes {
                    return physical::server(
                        connection,
                        count,
                        listener,
                        path,
                        credentials,
                        deadline,
                        limits,
                    )
                    .await;
                }
                lanes.push(connection);
            }
        }
        _ => return Err(invalid("maintained TLS credentials absent")),
    }
    let mut lanes = lanes.into_iter();
    let first = lanes
        .next()
        .ok_or_else(|| invalid("missing first TLS lane"))?;
    match lanes.next() {
        None => {
            let mut link = retained_tls::Link::full(first, deadline, limits)?;
            if let Some(cfg) = capsule_config {
                link = link.with_raw_capsule(cfg);
            }
            Ok(link)
        }
        Some(second) => {
            if matches!(&plan.data.endpoint, Endpoint::CommonMaintainedClient { .. }) {
                retained_tls::client_pair(first, second, deadline, limits).await
            } else {
                retained_tls::server_pair(first, second, deadline, limits).await
            }
        }
    }
}
async fn https_lane(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    settings: Settings,
    base: l2tunnel_auth::SessionConfig,
) -> io::Result<(retained_tls::Link, l2tunnel_auth::SessionConfig)> {
    let Transport::Https(limits) = settings.transport else {
        return Err(invalid("HTTPS framing limits absent"));
    };
    let path = settings.first;
    let h2_op = limits.record_timeout.clamp(
        std::time::Duration::from_millis(10),
        std::time::Duration::from_secs(60),
    );
    match &plan.data.endpoint {
        Endpoint::CommonMaintainedClient {
            outer:
                OuterClient::Https {
                    tls,
                    server_name,
                    authority,
                    path: h2_path,
                    member,
                },
            ..
        } => {
            check(deadline)?;
            let socket = tls_client_socket(path.client)?;
            setup::stage(shared, accepted.operation, SetupStage::SocketBind);
            socket.bind(path.client)?;
            setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
            let stream = socket.connect(path.server).await.map_err(transport_error)?;
            check(deadline)?;
            let local_addr = stream.local_addr()?;
            let peer_addr = stream.peer_addr()?;
            if !path.matches_observed(local_addr, peer_addr) {
                return Err(invalid("actual HTTPS client endpoints differ"));
            }
            stream.set_nodelay(true)?;
            let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(
                &stream,
                limits.tcp_notsent_lowat_bytes()?.max(16 * 1024),
            );
            let h2_cfg = l2tunnel_https::Config::new(
                authority,
                h2_path,
                base,
                l2tunnel_https::Duplex::Full,
                16_384,
                h2_op,
                std::time::Duration::from_secs(3600),
            )?;
            let lane_cfg = h2_cfg.session_config();
            let verify_name = l2tunnel_https::ServerName::try_from(server_name.clone())
                .map_err(|_| invalid("invalid HTTPS server_name"))?;
            let sess =
                l2tunnel_https::client_full(stream, tls, verify_name, member, h2_cfg, deadline)
                    .await
                    .map_err(transport_error)?;
            let (h2_io, _) = sess.into_full_stream()?;
            check(deadline)?;
            let link =
                retained_tls::Link::full_https(h2_io, local_addr, peer_addr, deadline, limits)?;
            Ok((link, lane_cfg))
        }
        Endpoint::CommonMaintainedServer(server) => {
            let OuterServer::Https {
                tls,
                authority,
                path: h2_path,
                members,
            } = &server.outer
            else {
                return Err(invalid("HTTPS server credentials absent"));
            };
            let listener = TcpListener::bind(path.server).await?;
            check(deadline)?;
            shared.lock().snapshot.listening = Some(Listening {
                operation: accepted.operation,
                address: listener.local_addr()?,
            });
            shared.changed();
            let h2_cfg = l2tunnel_https::Config::new(
                authority,
                h2_path,
                base,
                l2tunnel_https::Duplex::Full,
                16_384,
                h2_op,
                std::time::Duration::from_secs(3600),
            )?;
            let lane_cfg = h2_cfg.session_config();
            // Accept loop: unauthenticated active probers get decoy HTTP/1.1 or HTTP/2 responses
            // while the server keeps listening for the real member within the setup deadline.
            loop {
                check(deadline)?;
                let (stream, peer) = tokio::time::timeout_at(deadline, listener.accept())
                    .await
                    .map_err(|_| expired())?
                    .map_err(transport_error)?;
                check(deadline)?;
                let local_addr = stream.local_addr()?;
                stream.set_nodelay(true)?;
                let _ = l2tunnel_auth::configure_tcp_stream_notsent_lowat(
                    &stream,
                    limits.tcp_notsent_lowat_bytes()?.max(16 * 1024),
                );
                if !path.is_dynamic_client() && peer != path.client {
                    // Serve decoy to foreign active probers without failing setup.
                    let tls_clone = tls.clone();
                    let members_clone = members.clone();
                    let cfg_clone = h2_cfg.clone();
                    let probe_deadline = Instant::now()
                        + std::time::Duration::from_secs(4).min(remaining(deadline)?);
                    tokio::spawn(async move {
                        let _ = l2tunnel_https::server_full(
                            stream,
                            &tls_clone,
                            &members_clone,
                            cfg_clone,
                            probe_deadline,
                        )
                        .await;
                    });
                    continue;
                }
                if !path.matches_observed(peer, local_addr) {
                    return Err(invalid("actual HTTPS server endpoints differ"));
                }
                match l2tunnel_https::server_full(stream, tls, members, h2_cfg.clone(), deadline)
                    .await
                {
                    Ok(sess) => {
                        let (h2_io, _) = sess.into_full_stream()?;
                        check(deadline)?;
                        let link = retained_tls::Link::full_https(
                            h2_io, local_addr, peer, deadline, limits,
                        )?;
                        return Ok((link, lane_cfg));
                    }
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        // Unauthenticated decoy probe from same IP — keep listening until deadline.
                        continue;
                    }
                    Err(e) => return Err(transport_error(e)),
                }
            }
        }
        _ => Err(invalid("maintained HTTPS credentials absent")),
    }
}

async fn quic_lanes(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    settings: Settings,
    profiles: [Option<l2tunnel_quic::Profile>; 2],
    base: l2tunnel_auth::SessionConfig,
) -> io::Result<Vec<l2tunnel_quic::common::Carrier>> {
    let first_profile = profiles[0].ok_or_else(|| invalid("missing QUIC profile"))?;
    let expected = [first_profile, profiles[1].unwrap_or(first_profile)];
    let count = if settings.second.is_some() { 2 } else { 1 };
    let limits = l2tunnel_quic::EndpointLimits {
        max_connections: 1,
        pending_connections: 4,
        handshake_timeout: remaining(deadline)?,
    };
    let paths = [Some(settings.first), settings.second];
    let mut values = Vec::with_capacity(count);
    match &plan.data.endpoint {
        Endpoint::CommonMaintainedClient {
            outer:
                OuterClient::Quic {
                    roots,
                    sni,
                    server_pin,
                    server_name,
                    member,
                },
            ..
        } => {
            let mut endpoints = Vec::with_capacity(count);
            for (path, profile) in paths.into_iter().flatten().zip(expected) {
                let config = l2tunnel_quic::ClientConfig::from_der_roots_with_policy(
                    roots,
                    sni.clone(),
                    *server_pin,
                    profile,
                    limits,
                )
                .and_then(|cfg| {
                    cfg.with_transport_tuning(
                        l2tunnel_quic::TransportTuning::high_throughput_common(),
                    )
                })
                .and_then(|cfg| cfg.with_disguise(plan.hardening.quic_disguise.clone()))
                .and_then(|cfg| cfg.with_wire_defense(plan.hardening.quic_wire_defense.clone()))
                .map(|cfg| cfg.with_prefer_low_sport(plan.hardening.quic_prefer_low_sport))
                .map_err(io::Error::other)?;
                let ep = if path.client.port() == 0 && plan.hardening.quic_prefer_low_sport {
                    l2tunnel_quic::ClientEndpoint::bind_for_remote(
                        path.server,
                        plan.hardening.quic_prefer_low_sport,
                        &config,
                    )
                    .map(|(ep, _)| ep)
                } else {
                    l2tunnel_quic::ClientEndpoint::bind(path.client, &config)
                }
                .map_err(io::Error::other)?;
                endpoints.push((ep, path));
                check(deadline)?;
            }
            for (endpoint, path) in endpoints {
                let value = endpoint
                    .connect(path.server, server_name, member, base)
                    .await
                    .map_err(io::Error::other)?;
                check(deadline)?;
                let local_addr = value.local_addr().map_err(io::Error::other)?;
                let peer_addr = value.peer_addr();
                if !path.matches_observed(local_addr, peer_addr) {
                    return Err(invalid("actual QUIC client endpoints differ"));
                }
                values.push(value);
            }
        }
        Endpoint::CommonMaintainedServer(server) => {
            let OuterServer::Quic {
                certs,
                key,
                members,
            } = &server.outer
            else {
                return Err(invalid("QUIC server credentials absent"));
            };
            let mut endpoints = Vec::with_capacity(count);
            for (path, profile) in paths.into_iter().flatten().zip(expected) {
                let config = l2tunnel_quic::ServerConfig::from_der(certs, key, profile, limits)
                    .and_then(|cfg| {
                        cfg.with_transport_tuning(
                            l2tunnel_quic::TransportTuning::high_throughput_common(),
                        )
                    })
                    .and_then(|cfg| cfg.with_disguise(plan.hardening.quic_disguise.clone()))
                    .and_then(|cfg| cfg.with_wire_defense(plan.hardening.quic_wire_defense.clone()))
                    .map_err(io::Error::other)?;
                endpoints.push((
                    l2tunnel_quic::ServerEndpoint::bind(path.server, &config)
                        .map_err(io::Error::other)?,
                    path,
                ));
                check(deadline)?;
            }
            shared.lock().snapshot.listening = Some(Listening {
                operation: accepted.operation,
                address: endpoints
                    .first()
                    .ok_or_else(|| invalid("missing first QUIC listener"))?
                    .0
                    .local_addr()
                    .map_err(io::Error::other)?,
            });
            shared.changed();
            for (endpoint, path) in endpoints {
                let value = endpoint
                    .accept(members, base)
                    .await
                    .map_err(io::Error::other)?;
                check(deadline)?;
                let local_addr = value.local_addr().map_err(io::Error::other)?;
                let peer_addr = value.peer_addr();
                if !path.matches_observed(peer_addr, local_addr) {
                    return Err(invalid("actual QUIC server endpoints differ"));
                }
                values.push(value);
            }
        }
        _ => return Err(invalid("maintained QUIC credentials absent")),
    }
    let mut values = values.into_iter();
    let first = values
        .next()
        .ok_or_else(|| invalid("missing QUIC first lane"))?;
    match values.next() {
        None => Ok(vec![
            l2tunnel_quic::common::Carrier::new(first, expected[0], base, deadline)
                .map_err(io::Error::other)?,
        ]),
        Some(second) => {
            let paired =
                if matches!(&plan.data.endpoint, Endpoint::CommonMaintainedClient { .. }) {
                    l2tunnel_quic::common::client_pair(first, second, expected, base, deadline)
                        .await
                } else {
                    l2tunnel_quic::common::server_pair(first, second, expected, base, deadline)
                        .await
                }
                .map_err(io::Error::other)?;
            Ok(Vec::from(paired))
        }
    }
}
