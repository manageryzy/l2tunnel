//! Existing proxy actors using the actual authenticated retained TLS/QUIC owner.
use super::*;

pub(in crate::service::owner) async fn common(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    profile: Arc<crate::secure_udp::common_transaction_profile::Profile>,
) -> io::Result<Active> {
    let requested = profile.clone();
    let super::super::common::Authenticated {
        effective,
        parts,
        contract,
    } = super::super::common::maintained::authenticate(shared, plan, accepted, deadline, profile)
        .await?;
    let info = parts.info;
    let profile = effective;
    let policy = session::Policy::select(&profile, "missing maintained Common proxy policy")?;
    let carrier = profile.establish_config(info.role)?.binding.carrier;
    setup::stage(shared, accepted.operation, SetupStage::Attachment);
    let device = plan.open()?;
    check(deadline)?;
    let frame = session::frame(
        &profile,
        requested.requested_configuration()?,
        carrier,
        &info,
        profile.proxy_retirement(),
    )?;
    let (backend, controller) = policy.bind(frame);
    let session = session::Session::new(backend, shared, accepted);
    let observe = session.observe();
    Ok(match controller {
        session::Controller::Measured(config, control) => {
            session.active(runtime::common::run_measured_on_maintained(
                device,
                parts,
                contract,
                config.clone(),
                control,
                None,
                observe,
            ))
        }
        session::Controller::Fixed(config, control) => {
            session.active(runtime::common::run_on_maintained(
                device,
                parts,
                contract,
                config.clone(),
                control,
                None,
                observe,
            ))
        }
    })
}
