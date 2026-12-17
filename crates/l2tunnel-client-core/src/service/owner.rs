use super::*;
use prepared::{Endpoint, Transport};
use std::task::Poll;
mod common;
mod hub;
mod proxy;
pub(super) struct Active {
    runtime: RunFuture,
    backend: ObservedBackend,
    generation: OperationId,
}
fn cancelled(shared: &Shared, id: OperationId) -> bool {
    shared
        .lock()
        .entries
        .iter()
        .any(|e| e.accepted.operation == id && e.cancel)
}
pub(super) fn finish(shared: &Shared, id: OperationId, result: Completed) {
    let mut state = shared.lock();
    let failed = matches!(result, Completed::Failed(_))
        || (state.backend.is_none()
            && matches!(state.snapshot.terminal, Some(Terminal::Failed(_))));
    state.snapshot.operation = None;
    if state.backend.is_none() {
        state.snapshot.listening = None;
    }
    // A device or route change never changes the session phase.
    let host_change = state.entries.iter().any(|entry| {
        entry.accepted.operation == id
            && matches!(
                entry.fingerprint,
                Fingerprint::Host(_) | Fingerprint::Profile(_)
            )
    });
    state.snapshot.phase = if host_change {
        state.snapshot.phase
    } else if matches!(&state.backend, Some(ObservedBackend::Proxy(backend)) if backend.awaiting_release())
    {
        Phase::Failed
    } else if state.backend.is_some() {
        Phase::Connected
    } else if failed {
        Phase::Failed
    } else {
        Phase::Disconnected
    };
    if let Some(entry) = state
        .entries
        .iter_mut()
        .find(|e| e.accepted.operation == id)
    {
        if let Some(record) = &mut entry.setup {
            record.complete(&result, entry.accepted, Instant::now());
        }
        entry.result = Some(result);
    }
    drop(state);
    shared.changed();
}
/// Disconnect, replace and stop must all release the same original
/// generation. Never publish a proxy abort while its children still run.
async fn release(
    shared: &Shared,
    active: &mut Option<Active>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    if let Some(session) = active.as_mut() {
        if matches!(session.backend, ObservedBackend::Proxy(_)) {
            if let Err(error) = proxy::stop(session, deadline).await {
                proxy::retain_or_stop(shared, active, error.kind());
                return Err(error);
            }
        } else {
            hub::join(session).await;
        }
    }
    if active.is_some() {
        stopped(shared, active, Terminal::Aborted);
    }
    Ok(())
}

fn stopped(shared: &Shared, active: &mut Option<Active>, terminal: Terminal) -> &'static str {
    let generation = active.as_ref().map(|a| a.generation);
    let observation = active.as_ref().and_then(|a| a.backend.observe());
    let reason = recovery::classify_stop_reason(observation.as_ref(), terminal);
    let released_hub = matches!(observation, Some(Observation::HubClient(_)));
    let proxy_close_report = observation
        .as_ref()
        .and_then(Observation::proxy)
        .and_then(|frame| match (&frame.terminal, terminal) {
            (Some(local::ProxyTerminal::Closed { report }), Terminal::Closed) if frame.released => {
                Some(report.clone())
            }
            _ => None,
        });
    // Drop inline device and socket owners after any managed task joins
    // and before publishing release or reconnect.
    drop(active.take());
    // Routes and SOCKS5 listeners belong to this session; release them on end.
    shared.socks.stop_listener();
    if generation.is_some()
        && let Some(host) = shared.host.get()
    {
        host.session_ended();
    }
    let mut state = shared.lock();
    state.backend = None;
    state.snapshot.runtime = observation;
    if let Some(observation) = &mut state.snapshot.runtime {
        observation.record_service_terminal(terminal);
    }
    state.snapshot.listening = None;
    if let Some(generation) = generation {
        state.record_terminal(TerminalRecord {
            generation,
            terminal,
            proxy_close_report,
        });
        state.snapshot.terminal = Some(terminal);
        state.terminal_reason = Some(reason.to_owned());
    }
    if state.snapshot.operation.is_none() {
        state.snapshot.phase = match terminal {
            Terminal::Failed(_) => Phase::Failed,
            _ => Phase::Disconnected,
        };
    }
    drop(state);
    if released_hub && let Some(observer) = &shared.hub_observer {
        observer(None);
    }
    shared.changed();
    reason
}
fn failed(error: io::Error) -> Completed {
    #[cfg(test)]
    eprintln!("shared service setup failed: {error:?}");
    Completed::Failed(Failure { kind: error.kind() })
}
fn expired() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "original accepted service setup deadline",
    )
}
fn check(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(expired())
    } else {
        Ok(())
    }
}
// Keep the existing one setup allocation at the selected backend boundary.
// A single async dispatch union otherwise retains the largest unused backend's
// poll scratch while Common eagerly constructs its actual reserved Driver.
type SetupFuture = Pin<Box<dyn Future<Output = io::Result<Active>> + Send>>;

fn begin_setup(shared: &Shared, accepted: Accepted) -> io::Result<Instant> {
    let deadline = accepted.deadline.ok_or_else(expired)?;
    check(deadline)?;
    shared.lock().snapshot.phase = Phase::Authenticating;
    shared.changed();
    Ok(deadline)
}

pub(super) fn establish(shared: Arc<Shared>, plan: Prepared, accepted: Accepted) -> SetupFuture {
    // Every selected future performs its original cap/phase transition on first
    // poll. Selection itself starts no I/O, attachment or authentication work.
    macro_rules! selected {
        ($deadline:ident, $setup:expr) => {
            Box::pin(async move {
                let $deadline = begin_setup(&shared, accepted)?;
                let result = tokio::time::timeout_at($deadline, $setup)
                    .await
                    .map_err(|_| expired())?;
                if let Err(error) = check($deadline) {
                    if let Ok(mut session) = result {
                        hub::join(&mut session).await;
                    }
                    return Err(error);
                }
                result
            }) as SetupFuture
        };
    }
    match plan.data.transport.clone() {
        #[cfg(unix)]
        Transport::ProxyCommon(profile) => selected!(
            deadline,
            proxy::common(&shared, &plan, accepted, deadline, profile)
        ),
        #[cfg(unix)]
        Transport::ProxyCommonMaintained(profile) => selected!(
            deadline,
            proxy::maintained::common(&shared, &plan, accepted, deadline, profile)
        ),
        #[cfg(unix)]
        Transport::ProxyCommonRaw {
            profile,
            raw,
            opener,
        } => selected!(
            deadline,
            proxy::raw::common(&shared, &plan, accepted, deadline, profile, raw, opener)
        ),
        Transport::SecureUdpCommon(profile) => selected!(
            deadline,
            common::establish(&shared, &plan, accepted, deadline, profile)
        ),
        #[cfg(any(unix, windows))]
        Transport::SecureUdpCommonMaintained(profile) => selected!(
            deadline,
            common::maintained::establish(&shared, &plan, accepted, deadline, profile)
        ),
        #[cfg(unix)]
        Transport::SecureUdpCommonRaw {
            profile,
            raw,
            opener,
        } => selected!(
            deadline,
            common::raw::establish(&shared, &plan, accepted, deadline, profile, raw, opener)
        ),
        #[cfg(any(unix, windows))]
        Transport::SecureUdpCommonCarrier { profile, outer } => selected!(
            deadline,
            common::carrier::establish(&shared, &plan, accepted, deadline, profile, *outer)
        ),
        Transport::HubClient(hub_plan) => selected!(
            deadline,
            Box::pin(hub::establish_client(
                &shared, &plan, accepted, deadline, hub_plan
            ))
        ),
        Transport::HubServer(hub_plan) => selected!(
            deadline,
            Box::pin(hub::establish_server(&shared, accepted, deadline, hub_plan))
        ),
    }
}

async fn authenticate_selected_secure_udp(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    selected: crate::secure_udp::Settings,
    common: Option<&crate::secure_udp::common_transaction_profile::Profile>,
) -> io::Result<crate::secure_udp::Session> {
    let mut budget = l2tunnel_runtime::secure_udp::establish::UdpSetupBudget::new(
        deadline,
        selected.gate,
        selected.membership.max_attempts,
        matches!(&plan.data.endpoint, Endpoint::SecureServer(_)),
    );
    loop {
        let result =
            authenticate_udp_attempt(shared, plan, accepted, &mut budget, selected, common).await;
        if result.is_ok() || !budget.take_restart() {
            return result;
        }
        // The old socket, Noise secrets and member proof have been dropped.
        // Binding again also unpins a dynamic responder's previous NAT peer.
        shared.lock().snapshot.listening = None;
        shared.changed();
    }
}

async fn authenticate_udp_attempt(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    budget: &mut l2tunnel_runtime::secure_udp::establish::UdpSetupBudget,
    selected: crate::secure_udp::Settings,
    common: Option<&crate::secure_udp::common_transaction_profile::Profile>,
) -> io::Result<crate::secure_udp::Session> {
    use l2tunnel_runtime::secure_udp::establish;
    use l2tunnel_security::Role;
    let deadline = budget.deadline();
    let role = match &plan.data.endpoint {
        Endpoint::SecureClient(_) => Role::Initiator,
        Endpoint::SecureServer(_) => Role::Responder,
        #[cfg(any(unix, windows))]
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing explicit Noise credentials",
            ));
        }
    };
    let (local, peer) = match role {
        Role::Initiator => (selected.gate.path.client, selected.gate.path.server),
        Role::Responder => (selected.gate.path.server, selected.gate.path.client),
    };
    check(deadline)?;
    setup::stage(shared, accepted.operation, SetupStage::SocketBind);
    let socket = tokio::net::UdpSocket::bind(local).await.inspect_err(|_| {
        setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
    })?;
    if let Some(protect) = &plan.udp_socket_protector {
        protect(&socket).await.inspect_err(|_| {
            setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
        })?;
        check(deadline)?;
    }
    setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
    if !(role == Role::Responder && selected.gate.path.is_dynamic_client()) {
        socket.connect(peer).await.inspect_err(|_| {
            setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
        })?;
    }
    check(deadline)?;
    if role == Role::Responder {
        shared.lock().snapshot.listening = Some(Listening {
            operation: accepted.operation,
            address: socket.local_addr()?,
        });
        shared.changed();
    }
    let mut entropy = establish::RuntimeEntropy::new();
    let mut observe = |value| setup::runtime(shared, accepted.operation, value);
    let session = match &plan.data.endpoint {
        Endpoint::SecureClient(credentials) => {
            if let Some(profile) = common {
                crate::secure_udp::connect_common_observed_with_obfs(
                    socket,
                    profile,
                    credentials.noise().attempt(),
                    credentials.member(),
                    credentials.admission(),
                    budget.into(),
                    &mut entropy,
                    &mut observe,
                    plan.hardening.udp_obfs.clone(),
                )
                .await?
            } else {
                crate::secure_udp::connect_observed(
                    socket,
                    selected,
                    credentials.noise().attempt(),
                    credentials.member(),
                    credentials.admission(),
                    deadline,
                    &mut entropy,
                    &mut observe,
                )
                .await?
            }
        }
        Endpoint::SecureServer(server) => {
            // This owner survives cancellation and every reconnect of this plan.
            setup::stage(shared, accepted.operation, SetupStage::AdmissionOwner);
            let mut admission = server.admission.lock().await;
            check(deadline)?;
            if admission.is_none() {
                setup::stage(shared, accepted.operation, SetupStage::Configuration);
                let mut server_owner = if let Some(profile) = common {
                    crate::secure_udp::Server::new_common(
                        profile,
                        server.credentials.noise().peers(role),
                        server.credentials.admission(),
                        server.credentials.cookie(),
                        Instant::now(),
                    )?
                } else {
                    crate::secure_udp::Server::new(
                        selected,
                        server.credentials.noise().peers(role),
                        server.credentials.admission(),
                        server.credentials.cookie(),
                        Instant::now(),
                    )?
                };
                if let Some(window_secs) = plan.hardening.udp_replay_window_secs {
                    if window_secs == 0 {
                        server_owner.set_replay_policy(None)?;
                    } else {
                        let mut rp = l2tunnel_udp_control::HelloReplayPolicy::default_hardened();
                        rp.max_skew_secs = window_secs;
                        server_owner.set_replay_policy(Some(rp))?;
                    }
                }
                *admission = Some(server_owner);
            }
            let owner = admission
                .as_mut()
                .ok_or_else(|| io::Error::other("missing retained admission owner"))?;
            owner.set_udp_obfs(plan.hardening.udp_obfs.clone());
            owner
                .accept_with_profile(
                    socket,
                    server.credentials.noise().attempt(),
                    budget.into(),
                    &mut entropy,
                    &mut observe,
                    common,
                )
                .await?
        }
        #[cfg(any(unix, windows))]
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "prepared endpoint/backend mismatch",
            ));
        }
    };
    check(deadline)?;
    Ok(session)
}
fn secure_udp_termination(
    reason: l2tunnel_runtime::secure_udp::transport::StopReason,
) -> io::Error {
    use l2tunnel_runtime::secure_udp::transport::StopReason;
    let kind = match reason {
        StopReason::Cancelled => io::ErrorKind::Interrupted,
        StopReason::LeaseExpired
        | StopReason::PeerTimeout
        | StopReason::NativeStall
        | StopReason::PolicyTimeout => io::ErrorKind::TimedOut,
        StopReason::Io(kind) => kind,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, "secure UDP runtime terminated")
}

// One commit point for cancellation, generation, profile and actual readiness.
async fn publish_ready(shared: &Shared, mut session: Active, accepted: Accepted) -> Option<Active> {
    let rejected = {
        let state = shared.lock();
        if accepted
            .deadline
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            failed(expired())
        } else if state
            .entries
            .iter()
            .any(|entry| entry.accepted.operation == accepted.operation && entry.cancel)
        {
            Completed::Cancelled
        } else {
            return Some(commit_ready(shared, state, session, accepted));
        }
    };
    hub::join(&mut session).await;
    drop(session);
    finish(shared, accepted.operation, rejected);
    None
}
fn commit_ready(
    shared: &Shared,
    mut state: events::StateGuard<'_>,
    session: Active,
    accepted: Accepted,
) -> Active {
    if let Some(entry) = state
        .entries
        .iter_mut()
        .find(|entry| entry.accepted.operation == accepted.operation)
    {
        let result = Completed::Connected {
            generation: accepted.operation,
        };
        if let Some(record) = &mut entry.setup {
            record.complete(&result, entry.accepted, Instant::now());
        }
        entry.result = Some(result);
    }
    install_ready(shared, state, session)
}

// Automatic attempts have no user request entry. Publish their status and
// the new generation under one lock without touching the command ledger.
async fn finish_recovery(
    shared: &Shared,
    accepted: Accepted,
    result: Option<io::Result<Active>>,
) -> Option<Active> {
    let (rejected, cancelled) = {
        let mut state = shared.lock();
        let cancelled = result.is_none() || state.queued.is_some();
        let session = result.and_then(Result::ok);
        if cancelled {
            state.recovery.cancel();
            (session, true)
        } else if let Some(session) = session {
            if !matches!(session.backend, ObservedBackend::Proxy(_))
                && accepted.deadline.is_some_and(|at| Instant::now() < at)
            {
                state.recovery.mark_recovered();
                return Some(install_ready(shared, state, session));
            }
            (Some(session), false)
        } else {
            (None, false)
        }
    };
    if let Some(mut session) = rejected {
        hub::join(&mut session).await;
    }
    if !cancelled {
        let mut state = shared.lock();
        if state.queued.is_some() {
            state.recovery.cancel();
        } else {
            state.snapshot.listening = None;
            state.snapshot.phase = Phase::Failed;
            if state.recovery.record_attempt_failure() {
                state.terminal_reason = Some("recovery_exhausted".into());
            }
        }
    }
    shared.changed();
    None
}

fn install_ready(shared: &Shared, mut state: events::StateGuard<'_>, session: Active) -> Active {
    if !matches!(session.backend, ObservedBackend::HubServer(_)) {
        state.snapshot.listening = None;
    }
    state.snapshot.runtime = session.backend.observe();
    state.backend = Some(session.backend.clone());
    state.snapshot.generation = Some(session.generation);
    state.connected_at = Some(Instant::now());
    state.snapshot.terminal = None;
    state.terminal_reason = None;
    state.snapshot.operation = None;
    state.snapshot.phase = Phase::Connected;
    drop(state);
    if let ObservedBackend::HubClient(client) = &session.backend
        && let Some(observer) = &shared.hub_observer
    {
        observer(Some(Arc::clone(client)));
    }
    shared.changed();
    session
}
pub(super) async fn run(shared: Arc<Shared>) -> io::Result<()> {
    let mut active: Option<Active> = None;
    loop {
        let job = shared.lock().queued.take();
        if let Some(Job { accepted, command }) = job {
            if cancelled(&shared, accepted.operation) {
                drop(command);
                finish(&shared, accepted.operation, Completed::Cancelled);
                continue;
            }
            match command {
                Command::Disconnect => {
                    shared.lock().recovery.cancel();
                    if let Err(error) = release(&shared, &mut active, accepted.deadline).await {
                        finish(&shared, accepted.operation, failed(error));
                        continue;
                    }
                    finish(&shared, accepted.operation, Completed::Aborted);
                }
                Command::Common(configuration) => {
                    let Some(session) = active.as_mut() else {
                        finish(&shared, accepted.operation, Completed::OutcomeUnknown);
                        continue;
                    };
                    let ObservedBackend::SecureUdpCommon(backend) = &session.backend else {
                        finish(&shared, accepted.operation, Completed::OutcomeUnknown);
                        continue;
                    };
                    let backend = backend.clone();
                    let apply = common::apply(&backend, configuration);
                    tokio::pin!(apply);
                    let result = tokio::select! {
                        result = &mut apply => result,
                        result = &mut session.runtime => {
                            let failure = Failure {
                                kind: result.err().map_or(io::ErrorKind::UnexpectedEof, |error| error.kind()),
                            };
                            stopped(&shared, &mut active, Terminal::Failed(failure));
                            Completed::OutcomeUnknown
                        }
                    };
                    finish(&shared, accepted.operation, result);
                }
                Command::ConnectionReuse(request) => {
                    let Some(session) = active.as_mut() else {
                        finish(&shared, accepted.operation, Completed::OutcomeUnknown);
                        continue;
                    };
                    let ObservedBackend::SecureUdpCommon(backend) = &session.backend else {
                        finish(&shared, accepted.operation, Completed::OutcomeUnknown);
                        continue;
                    };
                    let backend = backend.clone();
                    let Some(deadline) = accepted.deadline else {
                        finish(&shared, accepted.operation, Completed::OutcomeUnknown);
                        continue;
                    };
                    let apply = connection_reuse::apply(&backend, request, deadline);
                    tokio::pin!(apply);
                    let result = tokio::select! {
                        result = &mut apply => result,
                        result = &mut session.runtime => {
                            let failure = Failure {
                                kind: result.err().map_or(io::ErrorKind::UnexpectedEof, |error| error.kind()),
                            };
                            stopped(&shared, &mut active, Terminal::Failed(failure));
                            Completed::OutcomeUnknown
                        }
                    };
                    finish(&shared, accepted.operation, result);
                }
                Command::Connect(plan) | Command::Reconnect(plan) => {
                    shared.lock().recovery.cancel();
                    // An expired queued reconnect must not abort the still-live
                    // old generation before its original permission is checked.
                    if accepted
                        .deadline
                        .is_none_or(|deadline| Instant::now() >= deadline)
                    {
                        drop(plan);
                        finish(&shared, accepted.operation, failed(expired()));
                        continue;
                    }
                    if let Err(error) = release(&shared, &mut active, accepted.deadline).await {
                        drop(plan);
                        finish(&shared, accepted.operation, failed(error));
                        continue;
                    }
                    let mut setup = establish(shared.clone(), plan, accepted);
                    let result = loop {
                        if cancelled(&shared, accepted.operation) {
                            break None;
                        }
                        tokio::select! {
                            result=&mut setup=>break Some(result),
                            ()=shared.wake.notified()=>{},
                        }
                    };
                    // Release partial setup owners before publishing cancellation.
                    drop(setup);
                    let result = match result {
                        None => Completed::Cancelled,
                        Some(Err(error)) => {
                            if cancelled(&shared, accepted.operation) {
                                Completed::Cancelled
                            } else {
                                // A hosted replacement may lose the network after
                                // releasing the previous generation. Keep its keyed
                                // failure and start a separate bounded outage episode.
                                #[cfg(unix)]
                                if recovery::transient_connect_error(error.kind()) {
                                    let mut state = shared.lock();
                                    if state.snapshot.generation.is_some()
                                        && state.plan.as_ref().and_then(Prepared::hosted).is_some()
                                    {
                                        state
                                            .recovery
                                            .schedule_on_stop("io_error", local::Role::Client);
                                    }
                                }
                                failed(error)
                            }
                        }
                        Some(Ok(mut session)) => {
                            if matches!(session.backend, ObservedBackend::Proxy(_)) {
                                let ready = proxy::ready(&shared, &mut session, accepted).await;
                                let result = match ready {
                                    Ok(()) => match proxy::publish(&shared, session, accepted) {
                                        proxy::Publication::Ready(session) => {
                                            active = Some(session);
                                            continue;
                                        }
                                        proxy::Publication::Cancelled(session) => {
                                            active = Some(session);
                                            Completed::Cancelled
                                        }
                                        proxy::Publication::Expired(session) => {
                                            active = Some(session);
                                            failed(expired())
                                        }
                                    },
                                    Err(error) => {
                                        active = Some(session);
                                        if cancelled(&shared, accepted.operation) {
                                            Completed::Cancelled
                                        } else {
                                            failed(error)
                                        }
                                    }
                                };
                                let result =
                                    match release(&shared, &mut active, accepted.deadline).await {
                                        Ok(()) => result,
                                        Err(error) => failed(error),
                                    };
                                finish(&shared, accepted.operation, result);
                                continue;
                            }
                            if let Some(session) = publish_ready(&shared, session, accepted).await {
                                active = Some(session);
                            }
                            continue;
                        }
                    };
                    finish(&shared, accepted.operation, result);
                }
                Command::Host(change) => {
                    let handle = Handle(shared.clone());
                    let result = match handle.host() {
                        Some(host) => {
                            let context = host::HostContext {
                                peer: handle.peer_address(),
                            };
                            host.apply(change, context).await
                        }
                        None => Err("no device/route host is attached to this service".into()),
                    };
                    finish(&shared, accepted.operation, Completed::Host(result));
                }
                Command::Stop => {
                    shared.lock().recovery.cancel();
                    if let Err(error) = release(&shared, &mut active, accepted.deadline).await {
                        finish(&shared, accepted.operation, failed(error));
                        continue;
                    }
                    // The process exits next: release session routes first.
                    if let Some(host) = shared.host.get() {
                        host.release().await;
                    }
                    finish(&shared, accepted.operation, Completed::Aborted);
                    if let Some(stop) = shared.stop.get() {
                        stop.send_replace(true);
                    }
                }
                Command::Profile(change) => {
                    let result = match shared.profiles.get() {
                        Some(store) => store.apply(change),
                        None => Err("no profile store is attached to this service".into()),
                    };
                    finish(&shared, accepted.operation, Completed::Profile(result));
                }
                Command::Apply(request) => {
                    let Some(session) = active.as_mut() else {
                        finish(
                            &shared,
                            accepted.operation,
                            Completed::Failed(Failure {
                                kind: io::ErrorKind::NotConnected,
                            }),
                        );
                        continue;
                    };
                    if let ObservedBackend::Proxy(backend) = &session.backend {
                        let result = proxy::apply(&shared, backend, &request);
                        finish(&shared, accepted.operation, result);
                        continue;
                    }
                    finish(
                        &shared,
                        accepted.operation,
                        Completed::Failed(Failure {
                            kind: io::ErrorKind::Unsupported,
                        }),
                    );
                }
            }
        } else if let Some(session) = active.as_mut() {
            if let ObservedBackend::Proxy(backend) = &session.backend {
                // An already expired operation may still own joining children.
                // Retry only its retained command; never create a new deadline.
                let _ = backend.drive_abort();
            }
            tokio::select! {
                ()=shared.wake.notified()=>{},
                result=&mut session.runtime=>{
                    if !shared.lock().claim_runtime_exit() {
                        // The accepted disconnect owns release. If its proxy path needs
                        // the driver's result, reuse this result without polling twice.
                        session.runtime = Box::pin(std::future::ready(result));
                        continue;
                    }
                    let clean = result.is_ok() && matches!(&session.backend,
                        ObservedBackend::Proxy(backend) if backend.clean_closed());
                    let terminal = if clean { Terminal::Closed } else {
                        Terminal::Failed(Failure { kind: result.err().map_or(io::ErrorKind::UnexpectedEof, |error| error.kind()) })
                    };
                    let reason = stopped(&shared, &mut active, terminal);
                    let scheduled = {
                        let mut state = shared.lock();
                        if let Some(role) = state.plan.as_ref().map(Prepared::role) {
                            state.recovery.schedule_on_stop(reason, role)
                        } else {
                            false
                        }
                    };
                    if scheduled {
                        shared.changed();
                    }
                },
            }
        } else {
            let next_retry = shared.lock().recovery.next_retry();
            if let Some(retry_at) = next_retry {
                tokio::select! {
                    () = shared.wake.notified() => {
                        continue;
                    }
                    () = tokio::time::sleep_until(retry_at) => {}
                }
                let attempt_plan = {
                    let mut state = shared.lock();
                    if state.queued.is_some() {
                        None
                    } else if let Some(plan) = state.plan.clone()
                        && let Some(operation) = state.recovery.next_generation()
                        && state.recovery.take_due()
                    {
                        let accepted = Accepted {
                            operation,
                            deadline: Instant::now().checked_add(plan.setup_timeout()),
                        };
                        state.snapshot.phase = Phase::Authenticating;
                        state.snapshot.operation = None;
                        Some((plan, accepted))
                    } else {
                        None
                    }
                };
                let Some((plan, accepted)) = attempt_plan else {
                    continue;
                };
                shared.changed();
                let mut setup = establish(shared.clone(), plan, accepted);
                let result = loop {
                    if shared.lock().queued.is_some() {
                        break None;
                    }
                    tokio::select! {
                        result = &mut setup => break Some(result),
                        () = shared.wake.notified() => {},
                    }
                };
                drop(setup);
                active = finish_recovery(&shared, accepted, result).await;
            } else {
                shared.wake.notified().await;
            }
        }
    }
}
