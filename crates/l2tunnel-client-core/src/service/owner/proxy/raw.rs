//! Fixed proxy on the same actual original raw TLS/Noise/member owner.
use super::*;
use crate::raw_packet::common::{PacketOpener, PacketOwner, Settings as RawSettings};
use l2tunnel_runtime::secure_udp::{member, transport};

/// Selected setup only; Run retains Active before starting actor child I/O.
pub(in crate::service::owner) async fn common(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    requested: Arc<crate::secure_udp::common_transaction_profile::Profile>,
    raw: Arc<RawSettings>,
    opener: PacketOpener,
) -> io::Result<Active> {
    let super::super::common::Authenticated {
        effective,
        parts,
        contract,
    } = super::super::common::raw::authenticate(
        shared,
        plan,
        accepted,
        deadline,
        requested.clone(),
        raw,
        opener,
    )
    .await?;
    let info = parts.info();
    let config = effective.proxy_config().cloned().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing explicit raw Common proxy policy",
        )
    })?;
    if effective.proxy_measured_config().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw Common proxy measured controller is not installed",
        ));
    }
    let digest = runtime::session_config(&config)?.digest;
    let carrier = effective.establish_config(info.role)?.binding.carrier;
    check(deadline)?;
    setup::stage(shared, accepted.operation, SetupStage::Attachment);
    let device = plan.open().inspect_err(|_| {
        setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
    })?;
    check(deadline)?;
    let frame = session::frame(
        &requested,
        requested.requested_configuration()?,
        carrier,
        &info,
        effective.proxy_retirement(),
    )?;
    let (backend, control) = session::fixed(&config, digest, frame);
    let session = session::Session::new(backend, shared, accepted);
    Ok(make_runtime(
        device, parts, contract, config, control, session,
    ))
}

// Keep eager fallible Driver construction outside readiness poll nesting. No
// extra task/FSM or loss of original accepted setup deadline is introduced.
#[inline(never)]
fn make_runtime(
    device: crate::service::prepared::Device,
    parts: member::raw_carrier::RawInitialParts<PacketOwner>,
    contract: transport::CommonTransactionContract,
    config: runtime::Config,
    control: runtime::Control,
    session: session::Session,
) -> Active {
    let driver = runtime::common::run_on_raw(
        device,
        parts,
        contract,
        config,
        control,
        None,
        session.observe(),
    );
    session.active(driver)
}
