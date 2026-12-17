//! Common Noise and membership after the selected outer proof is bound.
use super::*;
#[cfg(unix)]
use crate::raw_packet::common::PacketOwner;

enum Membership<'a> {
    Prove(&'a l2tunnel_identity::IdentityKey),
    Verify,
}

// The three runtime modules expose the same initial operations on distinct
// proof, admission and I/O types. Generate a typed function per module so a
// raw owner cannot be handed to TLS, or a quarantine to the wrong carrier.
macro_rules! initial_handshake {
    ($module:ident, $client:ident, $server:ident, $admission:ident, $outer:ty => $parts:ty) => {
        pub(super) async fn $module(
            shared: &Arc<Shared>,
            plan: &Prepared,
            accepted: Accepted,
            budget: &mut authentication::UdpSetupBudget,
            role: Role,
            effective: Arc<CommonProfile>,
            outer: $outer,
        ) -> io::Result<Authenticated<$parts>> {
            let deadline = budget.deadline();
            let config = effective.establish_config(role)?;
            let mut entropy = authentication::RuntimeEntropy::new();
            let mut observe = |value| setup::runtime(shared, accepted.operation, value);
            let (established, live_catalog, membership) = match &plan.data.endpoint {
                Endpoint::$client { inner, .. } => {
                    let proposal = live_tuning::proposal(&effective)?;
                    let established = outer
                        .connect_initial(
                            config,
                            inner.noise().attempt(),
                            inner.admission(),
                            &mut entropy,
                            authentication::InitialSetup::new(&mut observe, budget),
                            live_tuning::client_tuning(proposal.as_ref()),
                        )
                        .await;
                    (
                        established,
                        proposal.map(|offer| offer.catalog),
                        Membership::Prove(inner.member()),
                    )
                }
                Endpoint::$server(server) => {
                    setup::stage(shared, accepted.operation, SetupStage::AdmissionOwner);
                    // Keep the proof-specific slot through Noise accept only.
                    let mut admission =
                        fresh_admission(server.admission.lock().await, deadline, || {
                            authentication::$module::$admission::new(
                                &outer,
                                config,
                                server.inner.noise().peers(role),
                                server.inner.admission(),
                                server.inner.cookie(),
                                Instant::now(),
                            )
                        })?;
                    let mut catalog = None;
                    let established = outer
                        .accept_initial(
                            server.inner.noise().attempt(),
                            &mut admission,
                            &mut entropy,
                            authentication::InitialSetup::new(&mut observe, budget),
                            authentication::Tuning::Judge(&mut live_tuning::server_judge(
                                Some(&effective),
                                &mut catalog,
                            )),
                        )
                        .await;
                    (established, catalog, Membership::Verify)
                }
                _ => return Err(invalid("prepared inner endpoint/backend mismatch")),
            };
            let established = established.map_err(authentication_error)?;
            let settings = member_settings(
                &effective,
                established.binding(),
                established.authenticated(),
                established.peers(),
            );
            let session = match membership {
                Membership::Prove(key) => {
                    member::$module::connect_initial(
                        established,
                        key,
                        settings,
                        authentication::InitialSetup::new(&mut observe, budget),
                    )
                    .await?
                }
                Membership::Verify => {
                    let members = l2tunnel_identity::Allowlist::new(&[effective.settings().member])
                        .map_err(io::Error::other)?;
                    member::$module::accept_initial(
                        established,
                        members,
                        settings,
                        authentication::InitialSetup::new(&mut observe, budget),
                    )
                    .await?
                }
            };
            check(deadline)?;
            let info = session.info();
            setup::stage(shared, accepted.operation, SetupStage::Configuration);
            let (effective, contract) = carrier_contract(effective, live_catalog, role, &info)?;
            let parts = session.into_parts();
            Ok(Authenticated {
                effective,
                parts,
                contract,
            })
        }
    };
}

initial_handshake!(
    carrier,
    CommonCarrierClient,
    CommonCarrierServer,
    InitialServerAdmission,
    authentication::carrier::Outer => member::carrier::InitialParts
);
initial_handshake!(
    maintained,
    CommonMaintainedClient,
    CommonMaintainedServer,
    InitialServerAdmission,
    authentication::maintained::Outer => member::maintained::InitialParts
);
#[cfg(unix)]
initial_handshake!(
    raw_carrier,
    CommonRawClient,
    CommonRawServer,
    RawInitialServerAdmission,
    authentication::raw_carrier::RawOuter<PacketOwner> => member::raw_carrier::RawInitialParts<PacketOwner>
);

/// Once TLS or the raw carrier has supplied a proof, that proof and all inner
/// state must be replaced together. Never put device handoff in this loop.
pub(super) fn budget(
    requested: &CommonProfile,
    deadline: Instant,
    role: Role,
) -> authentication::UdpSetupBudget {
    let settings = requested.settings();
    authentication::UdpSetupBudget::new(
        deadline,
        settings.gate,
        settings.membership.max_attempts,
        role == Role::Responder,
    )
}

pub(super) async fn retry(
    shared: &Shared,
    budget: &mut authentication::UdpSetupBudget,
    error: Option<&io::Error>,
) -> bool {
    let Some(error) = error else { return false };
    budget.interrupted(error);
    if !budget.take_restart() {
        return false;
    }
    shared.lock().snapshot.listening = None;
    shared.changed();
    // Let the dropped carrier's background owner release its socket.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    true
}
