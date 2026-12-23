//! Multi-client Hub v2 client & server establishment and packet-loop owners inside
//! `l2tunneld daemon` (`service::owner`).

use super::*;
use crate::hub_config::{HubAttachment, finish_session};
use crate::service::hub_backend::{
    HubClientBackend, HubClientPlan, HubServerBackend, HubServerPlan,
};
use l2tunnel_runtime::hub::{HubClient, HubServer};
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// Ask both lanes to exit even if a control or test handle outlives the
/// service. On abrupt owner cancellation only the signal can be guaranteed.
fn stop_client(backend: &HubClientBackend) {
    backend.stop.notify_one();
    backend.tests().close();
    backend.control().request_shutdown();
}

impl Drop for Active {
    fn drop(&mut self) {
        if let ObservedBackend::HubClient(backend) = &self.backend {
            stop_client(backend);
        }
    }
}

/// Join the original tasks before dropping their handles. Release may use
/// up a reconnect's remaining time. The new setup keeps its original deadline.
pub(super) async fn join(session: &mut Active) {
    match &session.backend {
        ObservedBackend::HubClient(client) => stop_client(client),
        ObservedBackend::HubServer(server) => server.stop.notify_one(),
        _ => return,
    }
    // The command owns local abort. Natural exits are recorded in the
    // backend before this future returns, including concurrent peer closure.
    let _ = session.runtime.as_mut().await;
}

#[cfg(unix)]
async fn resolve_host(
    lookup: &crate::service::HubLookup,
    deadline: Instant,
) -> io::Result<std::net::Ipv4Addr> {
    let mut waits = [200, 500].into_iter();
    loop {
        check(deadline)?;
        let fetch = Arc::clone(lookup);
        match tokio::task::spawn_blocking(move || fetch())
            .await
            .map_err(io::Error::other)?
        {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrNotAvailable
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                let Some(ms) = waits.next() else {
                    return Err(e);
                };
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            result => return result,
        }
    }
}

pub(super) async fn establish_client(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    hub_plan: Arc<HubClientPlan>,
) -> io::Result<Active> {
    setup::stage(shared, accepted.operation, SetupStage::Configuration);
    #[cfg(unix)]
    let mut destination = hub_plan.config.remote;
    #[cfg(unix)]
    let connection = match plan.hosted() {
        Some(host) => {
            let mut attempt = host.connection.clone();
            if let Some(lookup) = &host.lookup {
                setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
                let ip = resolve_host(lookup, deadline).await.inspect_err(|_| {
                    setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
                })?;
                attempt.resolve_quic(ip)?;
                destination.set_ip(ip.into());
            }
            attempt
        }
        None => hub_plan.config.connection_plan(&hub_plan.base_dir)?,
    };
    #[cfg(not(unix))]
    let connection = hub_plan.config.connection_plan(&hub_plan.base_dir)?;
    let _layer = connection.layer();
    check(deadline)?;

    setup::stage(shared, accepted.operation, SetupStage::Attachment);
    let (mut local_dev, local_label) = {
        #[cfg(unix)]
        if let Some(host) = plan.hosted() {
            let lease = Arc::clone(&host.device)
                .try_lock_owned()
                .map_err(|_| io::Error::other("hosted Hub device still in use"))?;
            (
                ClientDevice::Retained(lease, host.ready.clone()),
                hub_plan.config.layer.clone(),
            )
        } else {
            open_device(plan, &hub_plan, _layer).await?
        }
        #[cfg(not(unix))]
        open_device(plan, &hub_plan, _layer).await?
    };
    check(deadline)?;

    setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
    #[cfg(unix)]
    let connect =
        connection.connect_with_socket_protector(plan.hosted().and_then(|h| h.protector.clone()));
    #[cfg(not(unix))]
    let connect = connection.connect();
    let client = connect.await.inspect_err(|_| {
        setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
    })?;
    if let Err(error) = check(deadline) {
        client.close().await;
        return Err(error);
    }

    let backend = HubClientBackend::new(
        client.control(),
        &hub_plan.config,
        local_label,
        local_dev.device().attached(),
        accepted.operation.value(),
    );
    #[cfg(unix)]
    let backend = backend.with_destination(destination);
    let backend = Arc::new(backend);

    let run_backend = Arc::clone(&backend);
    let run_shared = Arc::clone(shared);
    let runtime: RunFuture =
        Box::pin(
            async move { run_hub_client_loop(client, local_dev, run_backend, run_shared).await },
        );

    Ok(Active {
        runtime,
        backend: ObservedBackend::HubClient(backend),
        generation: accepted.operation,
    })
}

enum ClientDevice {
    Owned(HubAttachment),
    #[cfg(unix)]
    Retained(
        tokio::sync::OwnedMutexGuard<HubAttachment>,
        tokio::sync::watch::Receiver<bool>,
    ),
}

impl ClientDevice {
    fn device(&mut self) -> &mut HubAttachment {
        match self {
            Self::Owned(device) => device,
            #[cfg(unix)]
            Self::Retained(lease, _) => lease,
        }
    }
}

async fn open_device(
    plan: &Prepared,
    hub_plan: &HubClientPlan,
    _layer: l2tunnel_device::PacketLayer,
) -> io::Result<(ClientDevice, String)> {
    let (device, label) = if let Some(vxlan) = HubAttachment::vxlan(&hub_plan.config)? {
        vxlan
    } else if let Some(dev_name) = &hub_plan.config.device {
        #[cfg(target_os = "linux")]
        {
            let dev = l2tunnel_platform_linux::TunTap::attach(dev_name, _layer)?;
            (
                HubAttachment::native(crate::native::Native::new(dev))?,
                dev_name.clone(),
            )
        }
        #[cfg(windows)]
        {
            let native = plan.open_common_native().await?;
            (HubAttachment::native(native)?, dev_name.clone())
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (plan, _layer);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "OS device '{dev_name}' attachment is not supported on this platform; use vxlan_bind/vxlan_peer/vni"
                ),
            ));
        }
    } else {
        #[cfg(windows)]
        let _ = plan;
        #[cfg(not(windows))]
        let _ = (plan, _layer);
        (HubAttachment::headless(), "headless".to_owned())
    };
    Ok((ClientDevice::Owned(device), label))
}

async fn run_hub_client_loop(
    mut client: HubClient,
    mut local_dev: ClientDevice,
    backend: Arc<HubClientBackend>,
    shared: Arc<Shared>,
) -> io::Result<()> {
    let mut ui_tick = tokio::time::interval(Duration::from_millis(250));
    ui_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Never consume a device packet until the platform acknowledges
    // readiness. Join must also be able to reap a never-published setup.
    #[cfg(unix)]
    if let ClientDevice::Retained(_, ready) = &mut local_dev {
        let acknowledged = tokio::select! {
            biased;
            ()=backend.stop.notified()=>false,
            result=ready.wait_for(|ok|*ok)=>result.is_ok(),
        };
        if !acknowledged {
            let term = finish_session(client, crate::hub_config::HubForwardExit::Shutdown).await;
            backend.record_termination(term);
            return Ok(());
        }
    }
    let end = {
        let forward = local_dev
            .device()
            .forward(&mut client, |counts| backend.measurements.record(counts));
        tokio::pin!(forward);
        loop {
            tokio::select! {
                end = &mut forward => break end,
                _ = ui_tick.tick() => {shared.changed();}
            }
        }
    };

    let term = finish_session(client, end).await;
    backend.record_termination(term.clone());
    shared.changed();
    crate::hub_config::hub_termination_to_io_result(&term)
}

pub(super) async fn establish_server(
    shared: &Arc<Shared>,
    accepted: Accepted,
    deadline: Instant,
    hub_plan: Arc<HubServerPlan>,
) -> io::Result<Active> {
    setup::stage(shared, accepted.operation, SetupStage::Configuration);
    let (mode, _, _) = hub_plan.config.validate()?;
    let (server_cfg, fabric) = hub_plan.config.build_runtime(&hub_plan.base_dir)?;
    check(deadline)?;

    setup::stage(shared, accepted.operation, SetupStage::SocketBind);
    let server = HubServer::start(server_cfg, fabric)
        .await
        .inspect_err(|_| {
            setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
        })?;
    if let Err(error) = check(deadline) {
        server.shutdown().await;
        return Err(error);
    }

    if let Some(addr) = server
        .quic_addr()
        .or_else(|| server.https_addr())
        .or_else(|| server.udp_obfs_addr())
        .or_else(|| server.udp_addr())
        .or_else(|| server.tcp_addr())
        .or_else(|| server.raw_addr())
    {
        shared.lock().snapshot.listening = Some(Listening {
            operation: accepted.operation,
            address: addr,
        });
        shared.changed();
    }

    let layer = match mode.packet_layer() {
        l2tunnel_device::PacketLayer::Ethernet => "tap".to_owned(),
        l2tunnel_device::PacketLayer::Ip => "tun".to_owned(),
    };
    let backend = Arc::new(HubServerBackend::new(
        &server,
        hub_plan.config.mode.clone(),
        layer,
        hub_plan.config.peers.len(),
        accepted.operation.value(),
    ));
    if let Ok(snap) = server.snapshot_with_connections().await {
        backend.store_snapshot(snap);
    }

    let run_backend = Arc::clone(&backend);
    let run_shared = Arc::clone(shared);
    let runtime: RunFuture = Box::pin(async move {
        let result = tokio::select! {
            biased;
            _ = run_backend.stop.notified() => Ok(()),
            error = async {
                let mut tick = tokio::time::interval(Duration::from_millis(500));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    match server.snapshot_with_connections().await {
                        Ok(snap) => {
                            run_backend.store_snapshot(snap);
                            run_shared.changed();
                        }
                        Err(error) => break error,
                    }
                }
            } => Err(error),
        };
        server.shutdown().await;
        result
    });

    Ok(Active {
        runtime,
        backend: ObservedBackend::HubServer(backend),
        generation: accepted.operation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub_config::{HubServerFileConfig, client_fixture, prepare_hub_profile};
    use crate::local::{PROFILE_VERSION, ProfileDocument, ProfileRole};
    use l2tunnel_runtime::hub::HubSessionExitReason;

    #[tokio::test]
    async fn hub_owner_reaps_unpublished_listeners_before_retry() -> io::Result<()> {
        let (dir, peer) = client_fixture("late-ready")?;
        let plan = Arc::new(HubServerPlan {
            config: HubServerFileConfig::load(&peer.server_config)?,
            base_dir: dir.clone(),
            control_socket: None,
        });
        for automatic in [false, true] {
            let (handle, _run) = channel();
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(5))
                .ok_or_else(expired)?;
            let mut accepted = Accepted {
                operation: OperationId(1),
                deadline: Some(deadline),
            };
            let session =
                establish_server(&handle.0, accepted, deadline, Arc::clone(&plan)).await?;
            let address = handle
                .snapshot()
                .listening
                .ok_or_else(|| io::Error::other("missing listener"))?
                .address;
            accepted.deadline = Some(Instant::now());
            let published = if automatic {
                finish_recovery(&handle.0, accepted, Some(Ok(session))).await
            } else {
                publish_ready(&handle.0, session, accepted).await
            };
            assert!(published.is_none());
            assert!(handle.snapshot().listening.is_none());
            let _rebound = std::net::UdpSocket::bind(address)?;
        }
        std::fs::remove_dir_all(dir)
    }

    #[tokio::test]
    async fn hub_owner_abort_stops_both_lanes_with_retained_control() -> io::Result<()> {
        let (dir, peer) = client_fixture("retained-pair")?;
        let (config, fabric) =
            HubServerFileConfig::load(&peer.server_config)?.build_runtime(&dir)?;
        let server = HubServer::start(config, fabric).await?;
        let addr = server
            .udp_addr()
            .ok_or_else(|| io::Error::other("missing listener"))?
            .to_string();
        let plan = prepare_hub_profile(&ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::HubConnect,
            options: [
                (
                    "--config".to_owned(),
                    peer.client_config.to_string_lossy().into_owned(),
                ),
                ("--remote".to_owned(), addr.clone()),
                (
                    "--paired-downlink-carrier".to_owned(),
                    "quic-like".to_owned(),
                ),
                ("--paired-downlink-remote".to_owned(), addr),
            ]
            .into(),
        })?;
        let (handle, run) = channel();
        let owner = tokio::spawn(run);
        let submit = |e: SubmitError| io::Error::other(format!("{e:?}"));
        let accepted = handle
            .connect(plan, handle.next_key().map_err(submit)?)
            .map_err(submit)?;
        let ready = handle.wait(accepted.operation).await.map_err(submit)?;
        assert!(matches!(ready, Completed::Connected { .. }), "{ready:?}");
        let Some(ObservedBackend::HubClient(backend)) = handle.0.lock().backend.clone() else {
            return Err(io::Error::other("missing Hub backend"));
        };
        let control = backend.control();
        assert!(control.is_paired());
        assert!(control.termination().is_none() && control.downlink_termination().is_none());
        owner.abort();
        assert!(matches!(owner.await, Err(e) if e.is_cancelled()));
        tokio::time::timeout(Duration::from_secs(2), async {
            while control.termination().is_none() || control.downlink_termination().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        for end in [control.termination(), control.downlink_termination()] {
            assert_eq!(end.map(|t| t.reason), Some(HubSessionExitReason::Shutdown));
        }
        server.shutdown().await;
        std::fs::remove_dir_all(dir)
    }
}
