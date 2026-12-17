//! Actual original OpenVPN owner through the shared Common service lifecycle.
use super::*;
use l2tunnel_openvpn::wire_carrier::{self, common as opaque};

pub(in crate::service::owner) async fn establish(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    requested: Arc<CommonProfile>,
    outer_config: opaque::Config,
) -> io::Result<Active> {
    #[cfg(windows)]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    let Authenticated {
        effective,
        parts,
        contract,
    } = authenticate(shared, plan, accepted, deadline, requested, outer_config).await?;
    let info = parts.info;
    #[cfg(not(windows))]
    let device = attach_device(shared, plan, accepted, deadline).await?;
    #[cfg(windows)]
    check(deadline)?;
    let (backend, requests) = backend_and_controls(plan, accepted, effective, info);
    let runtime = make_runtime_on_carrier(
        device,
        parts,
        contract,
        requests,
        backend.clone(),
        shared.clone(),
    );
    ready(shared, accepted, deadline, backend, runtime).await
}

fn authenticate<'a>(
    shared: &'a Arc<Shared>,
    plan: &'a Prepared,
    accepted: Accepted,
    deadline: Instant,
    requested: Arc<CommonProfile>,
    outer_config: opaque::Config,
) -> Authenticating<'a, member::carrier::InitialParts> {
    Box::pin(async move {
        let role = match &plan.data.endpoint {
            Endpoint::CommonCarrierClient { .. } => Role::Initiator,
            Endpoint::CommonCarrierServer(_) => Role::Responder,
            _ => return Err(invalid("missing independent outer/common credentials")),
        };
        let mut budget = initial::budget(&requested, deadline, role);
        loop {
            let path = requested.settings().gate.path;
            let (local, peer) = match role {
                Role::Initiator => (path.client, path.server),
                Role::Responder => (path.server, path.client),
            };
            check(deadline)?;
            setup::stage(shared, accepted.operation, SetupStage::SocketBind);
            let socket = tokio::net::UdpSocket::bind(local).await.inspect_err(|_| {
                setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
            })?;
            setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
            socket.connect(peer).await.inspect_err(|_| {
                setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
            })?;
            check(deadline)?;
            if role == Role::Responder {
                shared.lock().snapshot.listening = Some(Listening {
                    operation: accepted.operation,
                    address: socket.local_addr()?,
                });
                shared.changed();
            }
            setup::stage(shared, accepted.operation, SetupStage::Configuration);
            let outer = match &plan.data.endpoint {
                Endpoint::CommonCarrierClient { outer, .. } => {
                    authentication::carrier::Outer::client(
                        socket,
                        outer_config,
                        wire_carrier::ClientCredentials {
                            tls: &outer.tls,
                            server_name: &outer.server_name,
                            member: &outer.member,
                        },
                        deadline,
                    )
                    .await
                }
                Endpoint::CommonCarrierServer(server) => {
                    authentication::carrier::Outer::server(
                        socket,
                        outer_config,
                        wire_carrier::ServerCredentials {
                            tls: &server.outer.tls,
                            members: &server.outer.members,
                        },
                        deadline,
                    )
                    .await
                }
                _ => return Err(invalid("prepared outer endpoint/backend mismatch")),
            }
            .map_err(authentication_error)?;
            check(deadline)?;
            // Only the real completed TLS owner supplies this proof. The original plan
            // remains immutable; all subsequent validation uses the effective profile.
            let effective = Arc::new(requested.bind_outer(outer.authenticated())?);
            let result =
                initial::carrier(shared, plan, accepted, &mut budget, role, effective, outer).await;
            if !initial::retry(shared, &mut budget, result.as_ref().err()).await {
                return result;
            }
        }
    })
}

// Perform eager fallible Driver construction before readiness polling, keeping
// its constructor frames outside the selected service future's poll nesting.
#[inline(never)]
fn make_runtime_on_carrier(
    device: crate::native::Native,
    parts: member::carrier::InitialParts,
    contract: transport::CommonTransactionContract,
    requests: transport::CommonControlRequests,
    sink: Arc<SecureUdpCommonBackend>,
    changed: Arc<Shared>,
) -> RunFuture {
    let runtime = transport::run_common_on_carrier(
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
