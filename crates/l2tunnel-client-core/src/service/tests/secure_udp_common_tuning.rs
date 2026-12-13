//! Common v5 controls over authenticated, manually selected record catalogs.
use super::*;
use crate::local::{OperationAction, OperationRequest, TuningSetting};

fn with_repairs(base: &Descriptor, repairs: usize, flush_ms: u64) -> Result<Descriptor> {
    let mut profile = *base.profile();
    let directions = match &mut profile {
        common::Profile::Aligned { forward, reverse } => [forward, reverse],
        common::Profile::Packed { forward, reverse } => [&mut forward.base, &mut reverse.base],
        _ => return Err("expected reliable records".into()),
    };
    for direction in directions {
        let policy = &mut direction.recovery;
        policy.repair_symbols = repairs;
        policy.fec.max_symbols_per_generation = policy.fec.block.max_sources + repairs;
        policy.flush_after = Duration::from_millis(flush_ms);
    }
    Ok(Descriptor::new(
        base.path_mtu(),
        base.duplex(),
        *base.direction(DataRole::Client).common(),
        *base.direction(DataRole::Server).common(),
        profile,
    )?)
}

fn mixed_pair(hosts: &[Arc<Host>; 2], packed: bool) -> Result<([Prepared; 2], [Configuration; 2])> {
    let CommonPlans {
        plans,
        profile: old,
        configurations: [_, aligned, packed_config],
        ..
    } = common_plans(l2tunnel_cover::Appearance::QuicLike, hosts)?;
    let (base, other) = if packed {
        (packed_config, aligned)
    } else {
        (aligned, packed_config)
    };
    let initial = *base.descriptor();
    let target = with_repairs(&initial, 3, 1)?;
    let fallback = with_repairs(other.descriptor(), 2, 1)?;
    // Two off entries differ only by flush time. Both families have a
    // 3/2 choice. Only the other family has a 2/2 choice.
    let catalog = Catalog::new(
        initial,
        &[
            initial,
            with_repairs(&initial, 0, 1)?,
            with_repairs(&initial, 0, 2)?,
            target,
            with_repairs(other.descriptor(), 3, 1)?,
            fallback,
        ],
    )?;
    let profile = common_transaction_profile::Profile::new(
        old.connection(),
        old.settings(),
        old.peers(),
        old.runtime_contract(Role::Initiator)?.resources(),
        old.runtime_contract(Role::Responder)?.resources(),
        catalog,
        old.parameters(),
    )?;
    let expected = [
        Configuration::new(profile.envelope(), target)?,
        Configuration::new(profile.envelope(), fallback)?,
    ];
    Ok((prepare_common_pair(plans, &profile)?, expected))
}

async fn check_controls(packed: bool) -> Result {
    let hosts = support::hosts();
    let ([left, right], expected) = mixed_pair(&hosts, packed)?;
    let (client, run) = channel();
    let (server, peer_run) = channel();
    let task = tokio::spawn(run);
    let peer = tokio::spawn(peer_run);
    let a = client
        .connect(left, client.next_key().map_err(submit)?)
        .map_err(submit)?;
    let b = server
        .connect(right, server.next_key().map_err(submit)?)
        .map_err(submit)?;
    tokio::try_join!(connected(&client, a), connected(&server, b))?;
    let epoch = common_frame(&client)?
        .runtime
        .ok_or("missing epoch")?
        .epoch
        .0;
    let directory = ApiDirectory::new()?;
    let path = directory.0.join("tuning.sock");
    let api = local::Server::bind(&path)?;
    let served = client.clone();
    let api_task = tokio::spawn(async move { api.serve_service(served).await });
    let get = OperationRequest::new(OperationAction::TuningGet {});
    let view = local::request_operation(&path, &get)
        .await?
        .tuning
        .ok_or("missing choices")?;
    assert!(!view.live);
    let current = view.current.ok_or("missing current")?;
    assert_eq!(current.repair, "1/2");
    let handles = [client, server];
    let switch = |request_key, repair: &str| {
        OperationRequest::new(OperationAction::TuningSwitch {
            request_key,
            setting: TuningSetting {
                repair: repair.into(),
                ..current.clone()
            },
        })
    };
    let key = handles[0].next_key().map_err(submit)?;
    for (repair, code) in [
        ("off", "ambiguous_setting"),
        ("3/3", "not_in_catalog"),
        ("1/0", "invalid_setting"),
    ] {
        let refused = local::request_operation(&path, &switch(key.value(), repair)).await?;
        assert_eq!((refused.ok, refused.code.as_str()), (false, code));
        assert_eq!(handles[0].next_key().map_err(submit)?, key);
    }
    assert_eq!(view.repair, ["1/2", "3/2"]);
    assert_eq!(view.entries.len(), 2);

    // Prefer the active family, then exercise the documented explicit
    // single-member fallback which is never shown on the quick controls.
    for (stage, repair, target) in [(1, "3/2", expected[0]), (2, "2/2", expected[1])] {
        let key = handles[0].next_key().map_err(submit)?;
        let request = switch(key.value(), repair);
        let reply = local::request_operation(&path, &request).await?;
        assert!(reply.ok, "{reply:?}");
        let operation = reply.operation.ok_or("missing operation")?.id;
        let wait = OperationRequest::new(OperationAction::OperationWait {
            operation,
            timeout_ms: 3000,
            service: reply.service,
        });
        let done = local::request_operation(&path, &wait).await?;
        assert_eq!(
            done.operation.as_ref().map(|op| op.state.as_str()),
            Some("completed"),
            "{done:?}"
        );
        let repeated = local::request_operation(&path, &request).await?;
        assert!(repeated.ok);
        assert_eq!(repeated.operation.map(|op| op.id), Some(operation));
        let after = local::request_operation(&path, &get)
            .await?
            .tuning
            .ok_or("missing updated view")?;
        assert_eq!(after.current.map(|s| s.repair).as_deref(), Some(repair));
        let next_epoch = epoch + u64::from(stage);
        await_common(&handles[1], target, next_epoch, 0, None).await?;
        exchange_stage(&hosts, &handles, target, next_epoch, stage).await?;
    }
    api_task.abort();
    task.abort();
    peer.abort();
    Ok(())
}

#[tokio::test]
async fn aligned_manual_tuning_round_trips_only_resolvable_settings() -> Result {
    timeout(Duration::from_secs(12), Box::pin(check_controls(false))).await?
}

#[tokio::test]
async fn packed_manual_tuning_round_trips_only_resolvable_settings() -> Result {
    timeout(Duration::from_secs(12), Box::pin(check_controls(true))).await?
}
