//! Common backend using the original service actor and UDP factory.

use super::*;
use crate::secure_udp::common_transaction_profile::Profile as CommonProfile;
#[cfg(any(unix, windows))]
use l2tunnel_runtime::secure_udp::establish as authentication;
use l2tunnel_runtime::secure_udp::member;
use l2tunnel_security::Role;

use l2tunnel::record_configuration::Configuration;
use l2tunnel_runtime::secure_udp::transport;

#[cfg(any(unix, windows))]
use crate::secure_udp::live_tuning;

// Finish polling authentication before constructing the runtime. Each carrier
// hands its original, concrete I/O owner to the device or proxy exactly once.
#[cfg(any(unix, windows))]
pub(super) struct Authenticated<Parts> {
    pub(super) effective: Arc<CommonProfile>,
    pub(super) parts: Parts,
    pub(super) contract: transport::CommonTransactionContract,
}

#[cfg(any(unix, windows))]
type Authenticating<'a, Parts> = std::pin::Pin<
    Box<dyn std::future::Future<Output = io::Result<Authenticated<Parts>>> + Send + 'a>,
>;

// Each completed outer proof changes the Noise prologue. Recheck the
// original deadline after waiting for the slot, then replace its quarantine
// only on successful construction. Hold the guard through accept_initial.
#[cfg(any(unix, windows))]
fn fresh_admission<T>(
    mut guard: tokio::sync::MutexGuard<'_, Option<T>>,
    deadline: Instant,
    create: impl FnOnce() -> Result<T, authentication::Error>,
) -> io::Result<tokio::sync::MappedMutexGuard<'_, T>> {
    check(deadline)?;
    *guard = Some(create().map_err(authentication_error)?);
    tokio::sync::MutexGuard::try_map(guard, Option::as_mut)
        .map_err(|_| io::Error::other("missing outer-bound admission owner"))
}

#[cfg(any(unix, windows))]
pub(super) mod carrier;
#[cfg(any(unix, windows))]
mod initial;
#[cfg(any(unix, windows))]
pub(super) mod maintained;
#[cfg(unix)]
pub(super) mod raw;

#[cfg(any(unix, windows))]
fn member_settings(
    effective: &CommonProfile,
    binding: l2tunnel_security::SessionBinding,
    authenticated: l2tunnel_handshake::Binding,
    peers: authentication::Peers,
) -> member::Settings {
    let policy = effective.settings().membership;
    member::Settings {
        context: l2tunnel_identity::Context {
            session: binding.session,
            transcript: binding.transcript,
            configuration: authenticated.configuration,
            carrier: authenticated.carrier,
            outer: authenticated.outer,
            initiator_noise: l2tunnel_identity::NoisePublicKey(peers.initiator.0),
            responder_noise: l2tunnel_identity::NoisePublicKey(peers.responder.0),
        },
        retry_interval: policy.retry_interval,
        max_attempts: policy.max_attempts,
        receive_interval: policy.receive_interval,
        receive_packets_per_interval: policy.receive_packets_per_interval,
    }
}

// Validate the actual authenticated identity against the effective catalog
// before opening a Unix device or making the generation visible.
fn checked_contract(
    effective: &CommonProfile,
    role: Role,
    info: &member::Info,
    message: &'static str,
) -> io::Result<transport::CommonTransactionContract> {
    let contract = effective.runtime_contract(role)?;
    if info.role != role
        || info.peers != effective.peers()
        || info.authenticated.configuration != contract.expected_configuration().0
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, message));
    }
    Ok(contract)
}

fn backend_and_controls(
    plan: &Prepared,
    accepted: Accepted,
    effective: Arc<CommonProfile>,
    info: member::Info,
) -> (
    Arc<SecureUdpCommonBackend>,
    transport::CommonControlRequests,
) {
    let (switcher, requests) = transport::common_channel();
    // The responder may receive a test offer before any local API query.
    switcher.tunnel_test_address_check(Arc::new(crate::service::tunnel_tests_local::host_uses));
    let requests = crate::service::device_mtu::tune(&plan.data.attachment, &effective, requests);
    let backend = Arc::new(SecureUdpCommonBackend {
        requested: effective,
        info,
        sample: Mutex::new(None),
        switcher,
        generation: accepted.operation.value(),
    });
    (backend, requests)
}

#[cfg(any(unix, windows))]
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
#[cfg(any(unix, windows))]
fn authentication_error(error: authentication::Error) -> io::Error {
    let kind = match &error {
        authentication::Error::Deadline => io::ErrorKind::TimedOut,
        authentication::Error::Configuration(_) => io::ErrorKind::InvalidInput,
        authentication::Error::Io(error) => error.kind(),
        _ => io::ErrorKind::PermissionDenied,
    };
    io::Error::new(kind, error)
}

async fn attach_device(
    shared: &Shared,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
) -> io::Result<crate::native::Native> {
    setup::stage(shared, accepted.operation, SetupStage::Attachment);
    let device = plan.open_common_native().await.inspect_err(|_| {
        setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
    })?;
    check(deadline)?;
    Ok(device)
}

fn publish_to(
    sink: Arc<SecureUdpCommonBackend>,
    changed: Arc<Shared>,
) -> impl Fn(&transport::CommonSnapshot) {
    move |snapshot| {
        sink.store(snapshot);
        changed.changed();
    }
}

#[cfg(any(unix, windows))]
fn carrier_contract(
    effective: Arc<CommonProfile>,
    catalog: Option<l2tunnel::record_configuration::Catalog>,
    role: Role,
    info: &member::Info,
) -> io::Result<(Arc<CommonProfile>, transport::CommonTransactionContract)> {
    let effective = match catalog {
        Some(catalog) => Arc::new(effective.with_live_catalog(catalog)?),
        None => effective,
    };
    let contract = checked_contract(
        &effective,
        role,
        info,
        "actual carrier authentication differs from effective common plan",
    )?;
    Ok((effective, contract))
}

pub(super) async fn establish(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    profile: Arc<CommonProfile>,
) -> io::Result<Active> {
    // On Windows, creating a Wintun adapter (PnP driver init + IPv4 setup) can
    // take several seconds. Open it before starting the handshake so the remote
    // peer never exhausts its ~4.85 s initial control-stream retries while
    // waiting for local Wintun setup; if authentication fails, `device` drops cleanly.
    #[cfg(windows)]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    let session = authenticate_selected_secure_udp(
        shared,
        plan,
        accepted,
        deadline,
        profile.settings(),
        Some(profile.as_ref()),
    )
    .await?;
    let info = session.info();
    setup::stage(shared, accepted.operation, SetupStage::Configuration);
    // A tuned session switches within the catalog both ends generated.
    let profile = match session.live_catalog() {
        Some(catalog) => Arc::new(profile.with_live_catalog(catalog.clone())?),
        None => profile,
    };
    let contract = checked_contract(
        &profile,
        info.role,
        &info,
        "actual authentication differs from the complete Common plan",
    )?;
    let parts = session.into_parts();
    #[cfg(not(windows))]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    #[cfg(windows)]
    check(deadline)?;
    let (backend, requests) = backend_and_controls(plan, accepted, profile, info);
    let requests = match &plan.udp_socket_protector {
        Some(protector) => requests.with_udp_socket_protector(protector.clone()),
        None => requests,
    };
    let sink = backend.clone();
    let changed = shared.clone();
    let runtime = make_runtime(device, parts, contract, requests, sink, changed);
    ready(shared, accepted, deadline, backend, runtime).await
}

async fn ready(
    shared: &Arc<Shared>,
    accepted: Accepted,
    deadline: Instant,
    backend: Arc<SecureUdpCommonBackend>,
    mut runtime: RunFuture,
) -> io::Result<Active> {
    setup::stage(shared, accepted.operation, SetupStage::DriverReadiness);
    use l2tunnel_runtime::initialization_timing::{
        Outcome as TimingOutcome, Owner as TimingOwner, Stage as TimingStage, Timing,
    };
    let mut timing = Timing::from_environment(TimingOwner::CommonReadiness, Instant::now());
    timing.enter_at(TimingStage::FirstRunning, Instant::now());
    let result = std::future::poll_fn(|cx| match runtime.as_mut().poll(cx) {
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Common secure UDP runtime ended during readiness",
        ))),
        Poll::Pending if backend.read(|s| s.running) == Some(true) => Poll::Ready(Ok(())),
        Poll::Pending => Poll::Pending,
    })
    .await
    .inspect_err(|_| {
        setup::reason(
            shared,
            accepted.operation,
            SetupFailureReason::ReadinessEnded,
        );
    });
    timing.end_at(
        Instant::now(),
        if result.is_ok() {
            TimingOutcome::Complete
        } else {
            TimingOutcome::Failed
        },
    );
    result?;
    check(deadline)?;
    Ok(Active {
        runtime,
        backend: ObservedBackend::SecureUdpCommon(backend),
        generation: accepted.operation,
    })
}

// run_common completes actual fallible runtime construction here, before the
// service readiness poll. The existing boxed service future owns its small
// continuation and the same Driver cell; no independent task is scheduled.
#[inline(never)]
fn make_runtime(
    device: crate::native::Native,
    parts: l2tunnel_runtime::secure_udp::member::Parts,
    contract: transport::CommonTransactionContract,
    requests: transport::CommonControlRequests,
    sink: Arc<SecureUdpCommonBackend>,
    changed: Arc<Shared>,
) -> RunFuture {
    let runtime = transport::run_common(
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

pub(super) async fn apply(
    backend: &SecureUdpCommonBackend,
    configuration: Configuration,
) -> Completed {
    let outcome = backend.switcher.switch(configuration).await;
    match outcome {
        Ok(epoch) => {
            if backend.read(|s| s.epoch == epoch && s.current == configuration) != Some(true) {
                return Completed::OutcomeUnknown;
            }
        }
        Err(transport::SwitchError::Closed) => return Completed::OutcomeUnknown,
        Err(_) => {}
    }
    Completed::Common {
        configuration,
        outcome,
    }
}

#[cfg(all(test, any(unix, windows)))]
mod admission_tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::Mutex;

    #[tokio::test(start_paused = true)]
    async fn deadline_is_rechecked_after_waiting_for_the_proof_slot() {
        let slot = Mutex::new(Some(1));
        let held = slot.lock().await;
        let interval = Duration::from_secs(1);
        let deadline = Instant::now() + interval;
        let acquire = async { fresh_admission(slot.lock().await, deadline, || Ok(2)) };
        let release = async {
            tokio::time::sleep(interval).await;
            drop(held);
        };
        let (result, ()) = tokio::join!(biased; acquire, release);
        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(*slot.lock().await, Some(1));
    }

    #[tokio::test]
    async fn only_a_successful_replacement_owns_the_slot_through_accept() -> io::Result<()> {
        let slot = Mutex::new(Some(1));
        let deadline = Instant::now() + Duration::from_secs(60);
        let failed = fresh_admission(slot.lock().await, deadline, || {
            Err(authentication::Error::Deadline)
        });
        assert_eq!(
            failed.err().map(|error| error.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(*slot.lock().await, Some(1));
        let mut current = fresh_admission(slot.lock().await, deadline, || Ok(2))?;
        assert_eq!(*current, 2);
        assert!(slot.try_lock().is_err());
        *current = 3;
        drop(current);
        assert_eq!(*slot.lock().await, Some(3));
        Ok(())
    }
}
