//! Multi-client Hub v2 client & server establishment and packet-loop owners inside
//! `l2tunneld daemon` (`service::owner`).

use super::*;
use crate::service::hub_backend::{
    HubClientBackend, HubClientPlan, HubServerBackend, HubServerPlan,
};
use l2tunnel_device::PacketDevice;
use l2tunnel_platform_vxlan::{VxlanConfig, VxlanDevice};
use l2tunnel_runtime::hub::{HubClient, HubServer, HubSessionExitReason};
use l2tunnel_vxlan::Vni;
use std::io;
use std::sync::Arc;
use std::time::Duration;

enum DaemonHubDevice {
    #[cfg(target_os = "linux")]
    LinuxTunTap(tokio::io::unix::AsyncFd<l2tunnel_platform_linux::TunTap>),
    #[cfg(windows)]
    WindowsNative(crate::native::Native),
    Vxlan(VxlanDevice),
    None,
}

pub(super) async fn establish_client(
    shared: &Arc<Shared>,
    plan: &Prepared,
    accepted: Accepted,
    deadline: Instant,
    hub_plan: Arc<HubClientPlan>,
) -> io::Result<Active> {
    setup::stage(shared, accepted.operation, SetupStage::Configuration);
    let (_layer, _) = hub_plan.config.validate()?;
    let paired_configs = if hub_plan.config.is_paired() {
        Some(
            hub_plan
                .config
                .build_paired_client_configs(&hub_plan.base_dir)?,
        )
    } else {
        None
    };
    let single_cfg = if paired_configs.is_none() {
        Some(hub_plan.config.build_client_config(&hub_plan.base_dir)?)
    } else {
        None
    };
    check(deadline)?;

    setup::stage(shared, accepted.operation, SetupStage::Attachment);
    let (local_dev, local_label) = if let (Some(bind), Some(peer), Some(raw_vni)) = (
        hub_plan.config.vxlan_bind,
        hub_plan.config.vxlan_peer,
        hub_plan.config.vni,
    ) {
        let vni = Vni::new(raw_vni).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("vni {raw_vni}: {e:?}"))
        })?;
        let max_frame =
            usize::from(hub_plan.config.device_mtu.saturating_add(18)).clamp(1518, 9216);
        let vxlan = VxlanDevice::bind(
            bind,
            VxlanConfig {
                peer,
                vni,
                max_frame_bytes: max_frame,
                receive_budget: 256,
            },
        )?;
        (
            DaemonHubDevice::Vxlan(vxlan),
            format!("vxlan:{bind}/vni:{raw_vni}"),
        )
    } else if let Some(dev_name) = &hub_plan.config.device {
        #[cfg(target_os = "linux")]
        {
            let dev = l2tunnel_platform_linux::TunTap::attach(dev_name, _layer)?;
            let async_fd =
                tokio::io::unix::AsyncFd::with_interest(dev, tokio::io::Interest::READABLE)?;
            (DaemonHubDevice::LinuxTunTap(async_fd), dev_name.clone())
        }
        #[cfg(windows)]
        {
            let native = plan.open_common_native().await?;
            (DaemonHubDevice::WindowsNative(native), dev_name.clone())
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
        (DaemonHubDevice::None, "headless".to_owned())
    };
    check(deadline)?;

    setup::stage(shared, accepted.operation, SetupStage::SocketConnect);
    let client = if let Some((uplink_cfg, downlink_cfg)) = paired_configs {
        HubClient::connect_pair(uplink_cfg, downlink_cfg)
            .await
            .inspect_err(|_| {
                setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
            })?
    } else {
        let cfg = single_cfg.ok_or_else(|| io::Error::other("missing hub client config"))?;
        HubClient::connect(cfg).await.inspect_err(|_| {
            setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
        })?
    };
    check(deadline)?;

    let control = client.control();
    let neg_capsule = control
        .negotiated_profile()
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    let carrier_warnings = crate::local::carrier_posture_warnings(
        &hub_plan.config.carrier,
        Some(hub_plan.config.remote.port()),
        hub_plan.config.sni.is_some(),
        neg_capsule,
        Some(&hub_plan.config.quic_wire_defense),
        hub_plan.config.quic_prefer_low_sport,
    );
    let backend = Arc::new(HubClientBackend::new(
        control,
        hub_plan.config.carrier.clone(),
        hub_plan.config.layer.clone(),
        hub_plan.config.remote,
        local_label,
        accepted.operation.value(),
        carrier_warnings,
    ));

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

async fn run_hub_client_loop(
    mut client: HubClient,
    mut local_dev: DaemonHubDevice,
    backend: Arc<HubClientBackend>,
    shared: Arc<Shared>,
) -> io::Result<()> {
    let mut rx_buf = vec![0u8; l2tunnel_device::READ_BUFFER_BYTES];
    let mut pkt_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut ui_tick = tokio::time::interval(Duration::from_millis(250));
    ui_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut local_dev_closed = false;

    match &mut local_dev {
        DaemonHubDevice::None => loop {
            tokio::select! {
                n = client.recv_many_packets(&mut pkt_batch, 64) => {
                    if n == 0 {
                        break;
                    }
                    pkt_batch.clear();
                }
                _ = ui_tick.tick() => {
                    shared.changed();
                }
            }
        },
        #[cfg(target_os = "linux")]
        DaemonHubDevice::LinuxTunTap(dev_async) => loop {
            tokio::select! {
                n = client.recv_many_packets(&mut pkt_batch, 64) => {
                    if n == 0 {
                        break;
                    }
                    let dev_mut = dev_async.get_mut();
                    let mut written = 0u64;
                    for pkt in pkt_batch.drain(..) {
                        if dev_mut.transmit(&pkt).is_ok() {
                            written += 1;
                        }
                    }
                    if written > 0 {
                        backend.record_device_written(written);
                    }
                }
                ready = dev_async.readable_mut() => {
                    let Ok(mut guard) = ready else {
                        local_dev_closed = true;
                        break;
                    };
                    let mut eof = false;
                    let mut read_cnt = 0u64;
                    for _ in 0..256 {
                        match guard.get_inner_mut().receive(&mut rx_buf) {
                            Ok(Some(n)) => {
                                read_cnt += 1;
                                let _ = client.send_packet(rx_buf[..n].to_vec());
                            }
                            Ok(None) => {
                                guard.clear_ready();
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                eof = true;
                                break;
                            }
                            Err(_) => {
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                    if read_cnt > 0 {
                        backend.record_device_read(read_cnt);
                    }
                    if eof {
                        local_dev_closed = true;
                        break;
                    }
                }
                _ = ui_tick.tick() => {
                    shared.changed();
                }
            }
        },
        #[cfg(windows)]
        DaemonHubDevice::WindowsNative(native) => {
            let mut poll = tokio::time::interval(Duration::from_micros(250));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    n = client.recv_many_packets(&mut pkt_batch, 64) => {
                        if n == 0 {
                            break;
                        }
                        let mut written = 0u64;
                        for pkt in pkt_batch.drain(..) {
                            if native.transmit(&pkt).is_ok() {
                                written += 1;
                            }
                        }
                        if written > 0 {
                            backend.record_device_written(written);
                        }
                    }
                    _ = poll.tick() => {
                        let mut read_cnt = 0u64;
                        for _ in 0..256 {
                            match native.receive(&mut rx_buf) {
                                Ok(Some(n)) => {
                                    read_cnt += 1;
                                    let _ = client.send_packet(rx_buf[..n].to_vec());
                                }
                                Ok(None) => break,
                                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                    local_dev_closed = true;
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if read_cnt > 0 {
                            backend.record_device_read(read_cnt);
                        }
                        if local_dev_closed {
                            break;
                        }
                    }
                    _ = ui_tick.tick() => {
                        shared.changed();
                    }
                }
            }
        }
        DaemonHubDevice::Vxlan(vxlan) => {
            let mut poll = tokio::time::interval(Duration::from_micros(250));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    n = client.recv_many_packets(&mut pkt_batch, 64) => {
                        if n == 0 {
                            break;
                        }
                        let mut written = 0u64;
                        for pkt in pkt_batch.drain(..) {
                            if vxlan.transmit(&pkt).is_ok() {
                                written += 1;
                            }
                        }
                        if written > 0 {
                            backend.record_device_written(written);
                        }
                    }
                    _ = poll.tick() => {
                        let mut read_cnt = 0u64;
                        for _ in 0..256 {
                            match vxlan.receive(&mut rx_buf) {
                                Ok(Some(n)) => {
                                    read_cnt += 1;
                                    let _ = client.send_packet(rx_buf[..n].to_vec());
                                }
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                        if read_cnt > 0 {
                            backend.record_device_read(read_cnt);
                        }
                    }
                    _ = ui_tick.tick() => {
                        shared.changed();
                    }
                }
            }
        }
    }

    let term = if local_dev_closed {
        let mut closed = client.close_with_reason().await;
        closed.reason = HubSessionExitReason::DeviceClosed;
        closed
    } else if let Some(existing) = client.termination() {
        let _ = client.close_with_reason().await;
        existing
    } else {
        client.close_with_reason().await
    };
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
    let server = Arc::new(
        HubServer::start(server_cfg, fabric)
            .await
            .inspect_err(|_| {
                setup::reason(shared, accepted.operation, SetupFailureReason::LocalIo);
            })?,
    );
    check(deadline)?;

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
        Arc::clone(&server),
        hub_plan.config.mode.clone(),
        layer,
        hub_plan.config.peers.len(),
        accepted.operation.value(),
    ));
    if let Ok(snap) = server.snapshot().await {
        backend.store_snapshot(snap);
    }

    let run_backend = Arc::clone(&backend);
    let run_shared = Arc::clone(shared);
    let runtime: RunFuture = Box::pin(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            match run_backend.server().snapshot().await {
                Ok(snap) => {
                    run_backend.store_snapshot(snap);
                    run_shared.changed();
                }
                Err(_) => break,
            }
        }
        Ok(())
    });

    Ok(Active {
        runtime,
        backend: ObservedBackend::HubServer(backend),
        generation: accepted.operation,
    })
}
