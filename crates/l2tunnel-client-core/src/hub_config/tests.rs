//! Profile, provisioning and service integration fixtures.
use super::profile::prepare_hub_profile;
use super::provision::{
    HubAddPeerRequest, HubInitRequest, add_hub_peer, init_hub_bundle, remove_hub_peer,
};
use super::runner::drive_hub_client_session;
use super::schema::{
    HubClientFileConfig, HubDomainConfig, HubPeerL2Config, HubPeerL3Config, HubPeerPlacementConfig,
    HubServerFileConfig,
};
use crate::carriers::CARRIER_IDS;
use l2tunnel_hub::{ActiveCarrier, HubPeerId};
use l2tunnel_router::ClientToClientMode;
use l2tunnel_runtime::hub::{
    HubClient, HubClientConfig, HubFabricMode, HubServer, HubSessionExitReason,
};
use l2tunnel_vxlan::vtep::Mac;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("l2t-hub-cfg-{tag}-{nanos}"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn hub_init_and_add_peer_mixed_carriers_and_forced_vni() -> io::Result<()> {
    let dir = temp_dir("vxlan")?;
    let init = init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l2-vxlan".to_owned(),
        client_to_client: "disabled".to_owned(),
        noise_profile: "ikpsk2".to_owned(),
        udp_bind: Some("127.0.0.1:4433".parse().map_err(io::Error::other)?),
        tcp_bind: Some("127.0.0.1:8443".parse().map_err(io::Error::other)?),
        quic_bind: Some("127.0.0.1:8444".parse().map_err(io::Error::other)?),
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: Some("127.0.0.1:4789".parse().map_err(io::Error::other)?),
        domains: vec![
            HubDomainConfig {
                domain_id: 10,
                vni: Some(10010),
                stp: "bpdu-guard".to_owned(),
                reject_recursive_vxlan: true,
                igmp_mld_snooping: false,
                max_frame_bytes: 1518,
                host_tap: None,
                external_vteps: Vec::new(),
            },
            HubDomainConfig {
                domain_id: 20,
                vni: Some(20020),
                stp: "bpdu-guard".to_owned(),
                reject_recursive_vxlan: true,
                igmp_mld_snooping: false,
                max_frame_bytes: 1518,
                host_tap: None,
                external_vteps: Vec::new(),
            },
        ],
        host_tuns: Vec::new(),
    })?;
    assert!(init.server_pin_sha256.is_some());

    let alice = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "alice".to_owned(),
        carrier: "quic-like".to_owned(),
        remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
        device: Some("l2t-alice".to_owned()),
        l2: Some(HubPeerL2Config {
            placement: HubPeerPlacementConfig::ForcedVni {
                domain_id: 10,
                vni: 10010,
            },
            client_isolation: false,
            max_macs: 32,
            allowed_macs: vec!["02:aa:00:00:00:01".to_owned()],
        }),
        l3: None,
        per_peer_device: None,
        sni: None,
    })?;
    assert_eq!(alice.peer_id, 1);

    let bob = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "bob".to_owned(),
        carrier: "tcp".to_owned(),
        remote: "127.0.0.1:8443".parse().map_err(io::Error::other)?,
        device: Some("l2t-bob".to_owned()),
        l2: Some(HubPeerL2Config {
            placement: HubPeerPlacementConfig::ForcedVni {
                domain_id: 10,
                vni: 10010,
            },
            client_isolation: false,
            max_macs: 32,
            allowed_macs: Vec::new(),
        }),
        l3: None,
        per_peer_device: None,
        sni: Some("google.com".to_owned()),
    })?;
    assert_eq!(bob.peer_id, 2);

    // Add a VLAN-to-VNI trunk peer mapped cleanly to both configured domains.
    let mut trunk_map = BTreeMap::new();
    trunk_map.insert(100, (10, 10010));
    trunk_map.insert(200, (20, 20020));
    let trunk = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "trunk1".to_owned(),
        carrier: "quic".to_owned(),
        remote: "127.0.0.1:8444".parse().map_err(io::Error::other)?,
        device: None,
        l2: Some(HubPeerL2Config {
            placement: HubPeerPlacementConfig::VlanTrunkToVni {
                vlan_map: trunk_map,
                strip_outer_vlan: true,
            },
            client_isolation: false,
            max_macs: 64,
            allowed_macs: Vec::new(),
        }),
        l3: None,
        per_peer_device: None,
        sni: None,
    })?;
    assert_eq!(trunk.peer_id, 3);

    // Reject peer with mismatched forced VNI.
    let bad = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "mallory".to_owned(),
        carrier: "tls-like".to_owned(),
        remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
        device: None,
        l2: Some(HubPeerL2Config {
            placement: HubPeerPlacementConfig::ForcedVni {
                domain_id: 10,
                vni: 99999,
            },
            client_isolation: false,
            max_macs: 16,
            allowed_macs: Vec::new(),
        }),
        l3: None,
        per_peer_device: None,
        sni: None,
    });
    assert!(bad.is_err());

    // Reject peer with invalid MAC syntax.
    let bad_mac = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "badmac".to_owned(),
        carrier: "quic-like".to_owned(),
        remote: "127.0.0.1:4433".parse().map_err(io::Error::other)?,
        device: None,
        l2: Some(HubPeerL2Config {
            placement: HubPeerPlacementConfig::ForcedVni {
                domain_id: 10,
                vni: 10010,
            },
            client_isolation: false,
            max_macs: 16,
            allowed_macs: vec!["not-a-mac".to_owned()],
        }),
        l3: None,
        per_peer_device: None,
        sni: None,
    });
    assert!(bad_mac.is_err());

    let loaded_srv = HubServerFileConfig::load(&init.server_config)?;
    assert_eq!(loaded_srv.peers.len(), 3);
    let (_, _, reg) = loaded_srv.validate()?;
    let alice_rec = reg
        .get(HubPeerId(1))
        .ok_or_else(|| io::Error::other("missing alice"))?;
    assert!(
        alice_rec
            .l2
            .as_ref()
            .and_then(|l| l.allowed_macs.as_ref())
            .is_some_and(|s| s.contains(&Mac([0x02, 0xaa, 0, 0, 0, 1])))
    );

    // Remove trunk1 cleanly and confirm both hub-server.json and client-trunk1.json updated.
    let rem = remove_hub_peer(&dir, "trunk1")?;
    assert_eq!(rem.peer_id, 3);
    assert!(rem.client_config_removed);
    assert!(!trunk.client_config.exists());
    assert_eq!(
        HubServerFileConfig::load(&init.server_config)?.peers.len(),
        2
    );

    let loaded_bob = HubClientFileConfig::load(&bob.client_config)?;
    assert_eq!(loaded_bob.sni.as_deref(), Some("google.com"));
    assert!(loaded_bob.server_pin_sha256.is_some());
    for carrier in crate::carriers::CARRIERS {
        let mut cfg = loaded_bob.clone();
        cfg.carrier = carrier.id.to_owned();
        cfg.obfs_key_hex = (carrier.hub == ActiveCarrier::UdpObfs).then(|| "aa".repeat(32));
        let built = cfg.build_client_config(&dir)?;
        assert_eq!(built.carrier.active_carrier(), carrier.hub);
        cfg.tls_ca_der = None;
        assert_eq!(cfg.validate().is_err(), carrier.hub_requires_ca());
    }

    // Every mixed pair must preserve the exact remote and offer for each
    // direction. No sockets or native devices are opened by this matrix.
    let mut cfg = loaded_bob.clone();
    cfg.tx_mux_channels = 4;
    cfg.rx_mux_channels = 2;
    cfg.obfs_key_hex = Some("aa".repeat(32));
    let other = "127.0.0.1:8199".parse().map_err(io::Error::other)?;
    cfg.paired_downlink_remote = Some(other);
    for up in crate::carriers::CARRIERS {
        cfg.carrier = up.id.into();
        for down in crate::carriers::CARRIERS {
            cfg.paired_downlink_carrier = Some(down.id.into());
            let (primary, secondary) = cfg.build_paired_client_configs(&dir)?;
            for (lane, carrier, address) in [(primary, up, cfg.remote), (secondary, down, other)] {
                assert_eq!(lane.carrier.active_carrier(), carrier.hub);
                assert_eq!(lane.carrier.remote_addr(), address);
                let offer = lane
                    .transport_offer
                    .ok_or_else(|| io::Error::other("no offer"))?;
                assert_eq!((offer.tx_mux_channels, offer.rx_mux_channels), (4, 2));
                let mut single = loaded_bob.clone();
                single.carrier = carrier.id.into();
                single.tx_mux_channels = 4;
                single.rx_mux_channels = 2;
                assert_eq!(Some(offer), single.build_transport_offer()?);
            }
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn l3_shared_tun_defaults_to_disabled_client_to_client() -> io::Result<()> {
    let dir = temp_dir("l3")?;
    let init = init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l3-shared-tun".to_owned(),
        client_to_client: "disabled".to_owned(),
        noise_profile: "ik".to_owned(),
        udp_bind: Some("127.0.0.1:4434".parse().map_err(io::Error::other)?),
        tcp_bind: None,
        quic_bind: None,
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: None,
        domains: Vec::new(),
        host_tuns: Vec::new(),
    })?;
    let loaded = HubServerFileConfig::load(&init.server_config)?;
    let (mode, _, _) = loaded.validate()?;
    assert_eq!(
        mode,
        HubFabricMode::L3SharedTun(ClientToClientMode::Disabled)
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

async fn check_hub_tests(handle: &crate::service::Handle) -> io::Result<()> {
    use crate::local::tunnel_test::{Direction, TestPhase, TestRequest, TestState};
    use crate::local::{OperationAction as Action, OperationReply, OperationRequest};

    fn report(reply: &OperationReply) -> io::Result<&TestState> {
        if !reply.ok {
            return Err(io::Error::other(reply.code.clone()));
        }
        reply
            .test
            .as_deref()
            .and_then(|r| r.test.as_ref())
            .ok_or_else(|| io::Error::other("missing Hub test report"))
    }
    let call = |action| {
        Box::pin(async move {
            Box::new(
                handle
                    .operations_request(OperationRequest::new(action))
                    .await,
            )
        })
    };
    let ping = |count, interval_ms| Action::TestStart {
        test: TestRequest::Ping { count, interval_ms },
    };
    let speed = |streams, duration_ms| Action::TestStart {
        test: TestRequest::Speed {
            direction: Direction::Upload,
            streams,
            duration_ms,
        },
    };
    let wait = |id| Action::TestGet {
        id: Some(id),
        timeout_ms: 5000,
    };
    let cancel = |id| Action::TestCancel { id };

    let id = report(call(ping(3, 100)).await.as_ref())?.id;
    let wrong = call(cancel(id + 1)).await;
    assert!(!wrong.ok && wrong.code == "unknown_test");
    let busy = call(ping(2, 100)).await;
    assert!(!busy.ok && busy.code == "busy");
    let done = call(wait(id)).await;
    let measured = report(&done)?;
    assert_eq!(measured.state, TestPhase::Completed);
    assert!(measured.elapsed_ms >= 200);
    assert!(
        measured
            .ping
            .as_ref()
            .is_some_and(|p| p.sent == 3 && p.received == 3 && p.rtts_us.len() == 3)
    );

    for (streams, duration, code) in [
        (2, 1000, "unsupported_streams"),
        (1, 10001, "unsupported_duration"),
    ] {
        let refused = call(speed(streams, duration)).await;
        assert!(!refused.ok && refused.code == code, "{refused:?}");
    }
    let id = report(call(speed(1, 1000)).await.as_ref())?.id;
    let done = call(wait(id)).await;
    let result = report(&done)?;
    assert_eq!(result.state, TestPhase::Completed);
    assert!(result.bytes > 0);
    assert!(result.samples.is_empty(), "Hub reports an aggregate only");

    let first = report(call(ping(100, 1000)).await.as_ref())?.id;
    let replace = async {
        assert!(call(cancel(first)).await.ok);
        call(ping(100, 1000)).await
    };
    let (ended, next) = tokio::join!(biased; call(wait(first)),replace);
    assert_eq!(report(&ended)?.id, first);
    assert_eq!(report(&ended)?.state, TestPhase::Cancelled);
    let second = report(&next)?.id;
    assert_ne!(first, second);
    assert!(!call(cancel(first)).await.ok);
    assert_eq!(
        report(call(cancel(second)).await.as_ref())?.state,
        TestPhase::Cancelled
    );
    Ok(())
}

fn submit_error(e: crate::service::SubmitError) -> io::Error {
    io::Error::other(format!("Hub operation: {e:?}"))
}

async fn disconnect_hub(handle: &crate::service::Handle) -> io::Result<()> {
    use crate::service::{Completed, Observation, Terminal};
    let before = handle.snapshot();
    let generation = before
        .generation
        .ok_or_else(|| io::Error::other("no live generation"))?;
    let accepted = handle
        .disconnect(handle.next_key().map_err(submit_error)?)
        .map_err(submit_error)?;
    let result = tokio::time::timeout(Duration::from_secs(3), handle.wait(accepted.operation))
        .await?
        .map_err(submit_error)?;
    assert!(matches!(result, Completed::Aborted), "{result:?}");
    assert_eq!(
        handle
            .wait_stopped(generation)
            .await
            .map_err(submit_error)?,
        Terminal::Aborted
    );
    let after = handle.snapshot();
    assert!(after.listening.is_none());
    match after.runtime {
        Some(Observation::HubClient(frame)) => {
            assert_eq!(frame.status.exit_reason.as_deref(), Some("shutdown"));
            assert_eq!(frame.status.outer_connections, Some(0));
            assert_eq!(frame.service_terminal, Some(Terminal::Aborted));
            assert_eq!(
                frame.termination.map(|t| t.reason),
                Some(HubSessionExitReason::Shutdown)
            );
        }
        Some(Observation::HubServer(frame)) => {
            assert_eq!(frame.service_terminal, Some(Terminal::Aborted));
            let address = before
                .listening
                .ok_or_else(|| io::Error::other("no listener"))?
                .address;
            let _socket = std::net::UdpSocket::bind(address)?;
        }
        _ => return Err(io::Error::other("missing Hub terminal observation")),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn standalone_shutdown_interrupts_inflight_hub_handshake() -> io::Result<()> {
    let (dir, peer) = client_fixture("stop-handshake")?;
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let mut config = HubClientFileConfig::load(&peer.client_config)?;
    config.remote = silent.local_addr()?;
    config.handshake_timeout_secs = 30;
    fs::write(&peer.client_config, serde_json::to_vec(&config)?)?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let run = super::run_hub_connect_with_shutdown(&peer.client_config, stopped);
    tokio::pin!(run);
    let mut packet = [0; 2048];
    tokio::select! {
        result = &mut run => return Err(io::Error::other(format!("unexpected exit: {result:?}"))),
        first = tokio::time::timeout(Duration::from_secs(2), silent.recv(&mut packet)) => {
            assert!(first?? > 0);
        }
    }
    stop.send(true).map_err(io::Error::other)?;
    tokio::time::timeout(Duration::from_secs(1), run).await??;
    fs::remove_dir_all(dir)
}

#[tokio::test]
async fn daemon_hub_listener_replacement_joins_before_rebinding() -> io::Result<()> {
    use crate::service::{self, Completed, Prepared, Terminal, hub_backend::HubServerPlan};
    let (dir, peer) = client_fixture("replace-listener")?;
    let mut config = HubServerFileConfig::load(&peer.server_config)?;
    let plan = |config| {
        Prepared::hub_server(HubServerPlan {
            base_dir: dir.clone(),
            config,
            control_socket: None,
        })
    };
    let (handle, run) = service::channel();
    let task = tokio::spawn(run);
    let mut stop = handle.enable_stop();
    let first = handle
        .connect(
            plan(config.clone())?,
            handle.next_key().map_err(submit_error)?,
        )
        .map_err(submit_error)?;
    let connected = handle.wait(first.operation).await.map_err(submit_error)?;
    assert!(
        matches!(connected, Completed::Connected { .. }),
        "{connected:?}"
    );
    let addr = handle
        .snapshot()
        .listening
        .ok_or_else(|| io::Error::other("no UDP address"))?
        .address;
    config.udp_bind = Some(addr);
    let second = handle
        .reconnect(plan(config)?, handle.next_key().map_err(submit_error)?)
        .map_err(submit_error)?;
    let replacement = tokio::time::timeout(Duration::from_secs(3), handle.wait(second.operation))
        .await?
        .map_err(submit_error)?;
    assert!(
        matches!(replacement, Completed::Connected { generation } if generation == second.operation),
        "{replacement:?}"
    );
    assert_eq!(
        handle
            .wait_stopped(first.operation)
            .await
            .map_err(submit_error)?,
        Terminal::Aborted
    );
    assert_eq!(handle.snapshot().listening.map(|s| s.address), Some(addr));
    let last = handle
        .stop(handle.next_key().map_err(submit_error)?)
        .map_err(submit_error)?;
    tokio::time::timeout(Duration::from_secs(3), stop.changed())
        .await?
        .map_err(io::Error::other)?;
    assert!(*stop.borrow());
    assert!(matches!(
        handle.wait(last.operation).await.map_err(submit_error)?,
        Completed::Aborted
    ));
    let _socket = std::net::UdpSocket::bind(addr)?;
    task.abort();
    let _ = task.await;
    fs::remove_dir_all(dir)
}

#[tokio::test]
async fn daemon_service_local_api_v5_drives_hub_server_and_hub_client() -> io::Result<()> {
    use crate::local::{
        OPERATIONS_VERSION, OperationAction, OperationRequest, PROFILE_VERSION, ProfileDocument,
        ProfileRole, TuningSetting,
    };
    use crate::service;

    let dir = temp_dir("daemon-v5")?;
    let init = init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l3-shared-tun".to_owned(),
        client_to_client: "hairpin".to_owned(),
        noise_profile: "ik".to_owned(),
        udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
        tcp_bind: None,
        quic_bind: None,
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: None,
        domains: Vec::new(),
        host_tuns: Vec::new(),
    })?;
    let alice = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "alice".to_owned(),
        carrier: "quic-like".to_owned(),
        remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
        device: None,
        l2: None,
        l3: Some(HubPeerL3Config {
            allowed_ips: vec!["10.231.9.10/32".to_owned()],
            assigned_ipv4: Some(Ipv4Addr::new(10, 231, 9, 10)),
            assigned_ipv6: None,
            vrf_id: 0,
            routing_link_local_allow: false,
        }),
        per_peer_device: None,
        sni: None,
    })?;

    // 1. Start HubServer inside a unified daemon `service::channel()`!
    let mut srv_opts = BTreeMap::new();
    srv_opts.insert(
        "--config".to_owned(),
        init.server_config.to_string_lossy().into_owned(),
    );
    let srv_doc = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubServe,
        options: srv_opts,
    };
    let srv_plan = prepare_hub_profile(&srv_doc)?;
    let (srv_handle, srv_run) = service::channel();
    let srv_task = tokio::spawn(srv_run);
    let srv_key = srv_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let srv_acc = srv_handle
        .connect(srv_plan, srv_key)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let _ = srv_handle.wait(srv_acc.operation).await;
    let srv_status = srv_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Status {},
        })
        .await;
    assert!(srv_status.ok);
    let listen_addr = srv_status
        .status
        .as_ref()
        .and_then(|s| s.listening.clone())
        .ok_or_else(|| io::Error::other("hub-serve missing listening addr"))?;

    // 2. Connect HubClient inside a second unified daemon `service::channel()`!
    let mut cli_opts = BTreeMap::new();
    cli_opts.insert(
        "--config".to_owned(),
        alice.client_config.to_string_lossy().into_owned(),
    );
    cli_opts.insert("--remote".to_owned(), listen_addr);
    let cli_doc = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubConnect,
        options: cli_opts,
    };
    let cli_plan = prepare_hub_profile(&cli_doc)?;
    let (cli_handle, cli_run) = service::channel();
    let cli_task = tokio::spawn(cli_run);
    let cli_key = cli_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let cli_acc = cli_handle
        .connect(cli_plan, cli_key)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let _ = cli_handle.wait(cli_acc.operation).await;

    // Verify Local API v5 status (HubStatusSnapshot), metrics, local + remote meters,
    // live carrier cover switch, live tuning, rate budget, and in-band ping + speed test!
    let st = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Status {},
        })
        .await;
    assert!(st.ok);
    let hub_obs = st
        .status
        .as_ref()
        .and_then(|s| s.observation.as_ref())
        .and_then(|o| o.hub.as_ref())
        .ok_or_else(|| io::Error::other("missing hub observation"))?;
    assert_eq!(hub_obs.peer_name.as_deref(), Some("alice"));
    assert_eq!(hub_obs.assigned_ipv4.as_deref(), Some("10.231.9.10"));

    let sw = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::CarrierSwitch {
                target: "media-like".to_owned(),
            },
        })
        .await;
    assert!(sw.ok, "carrier switch failed: {sw:?}");
    let view = sw
        .carrier_switch
        .ok_or_else(|| io::Error::other("missing carrier choices"))?;
    assert_eq!(view.current_cover.as_deref(), Some("media-like"));
    assert_eq!(view.choices.len(), CARRIER_IDS.len());
    assert_eq!(view.choices.iter().filter(|c| c.available).count(), 4);

    let tune_key = cli_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .value();
    let tuned = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::TuningSwitch {
                request_key: tune_key,
                setting: TuningSetting {
                    repair: "1/4".to_owned(),
                    device_mtu: 4096,
                    path_mtu: 1400,
                },
            },
        })
        .await;
    assert!(tuned.ok, "live tuning failed: {tuned:?}");
    let request = TuningSetting {
        repair: "1/4".into(),
        device_mtu: 4096,
        path_mtu: 1400,
    };
    assert!(tuned.confirms_hub_tuning(&request));
    assert!(!tuned.confirms_hub_tuning(&TuningSetting {
        device_mtu: 1500,
        ..request.clone()
    }));
    let mut incomplete = tuned.clone();
    incomplete.tuning = None;
    assert!(!incomplete.confirms_hub_tuning(&request));
    incomplete.tuning = tuned.tuning.clone();
    if let Some(status) = &mut incomplete.status {
        status.phase = "stopping".to_owned();
    }
    assert!(!incomplete.confirms_hub_tuning(&request));
    incomplete.status = None;
    assert!(!incomplete.confirms_hub_tuning(&request));
    let tuning = tuned
        .tuning
        .ok_or_else(|| io::Error::other("missing tuning view"))?;
    let confirmed = tuning
        .current
        .ok_or_else(|| io::Error::other("missing confirmed setting"))?;
    assert_eq!(confirmed.device_mtu, 4096);
    assert!(tuning.entries.contains(&confirmed));
    assert_eq!(tuning.path_mtu, [1400]);

    // The grouped CLI must accept synchronous Hub confirmation without
    // waiting on a Common operation id. Exercise the actual v5 socket.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let socket = dir.join("api.sock");
        let server = crate::local::Server::bind(&socket)?;
        let served = cli_handle.clone();
        let task = tokio::spawn(async move { server.serve_service(served).await });
        let (exit, stats) = tokio::task::spawn_blocking(move || {
            let stats = crate::cli::main_entry(
                [
                    "stats",
                    "show",
                    "--control-socket",
                    &socket.to_string_lossy(),
                ]
                .map(str::to_owned),
            );
            let exit = crate::cli::main_entry(
                [
                    "tune",
                    "set",
                    "--repair",
                    "1/8",
                    "--watch",
                    "3",
                    "--control-socket",
                    &socket.to_string_lossy(),
                ]
                .map(str::to_owned),
            );
            (exit, stats)
        })
        .await
        .map_err(io::Error::other)?;
        task.abort();
        assert_eq!(stats, std::process::ExitCode::SUCCESS);
        assert_eq!(exit, std::process::ExitCode::SUCCESS);
        let after = cli_handle
            .operations_request(OperationRequest::new(OperationAction::TuningGet {}))
            .await;
        let effective = after
            .tuning
            .and_then(|view| view.current)
            .ok_or_else(|| io::Error::other("missing effective CLI setting"))?;
        assert_eq!(
            effective,
            TuningSetting {
                repair: "1/8".into(),
                ..confirmed
            }
        );
    }

    let rb = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::RateBudgetSet {
                send_rate: 12_500_000,
                receive_rate: 12_500_000,
            },
        })
        .await;
    assert!(rb.ok, "rate budget failed: {rb:?}");

    let rm = cli_handle
        .meters_remote("", None, 32)
        .await
        .map_err(|e| io::Error::other(format!("remote meters failed: {e}")))?;
    assert!(!rm.entries.is_empty());
    assert!(
        rm.entries
            .iter()
            .all(|entry| !entry.path.starts_with("runtime.device.")
                && entry.path != "meta.sampled_us")
    );
    assert_eq!(rm.age_ms, None);
    for handle in [&cli_handle, &srv_handle] {
        let reply = handle
            .operations_request(OperationRequest::new(OperationAction::Metrics {}))
            .await;
        let metrics = reply
            .metrics
            .as_deref()
            .ok_or_else(|| io::Error::other("missing metrics"))?;
        let page = reply
            .meters
            .as_deref()
            .ok_or_else(|| io::Error::other("missing Hub registers"))?;
        assert_eq!(
            (page.generation, page.sampled_ms),
            (metrics.generation, metrics.sampled_ms)
        );
        assert!(page.next.is_none());
        assert!(metrics.device.is_none() && metrics.wire.is_none());
        for name in ["wire", "device", "channel_counters", "flow_counters"] {
            assert!(metrics.unreported.iter().any(|entry| entry == name));
        }
        assert!(
            page.entries
                .iter()
                .any(|entry| entry.path == "runtime.wire.hub.sent_packets")
        );
        assert!(
            !page
                .entries
                .iter()
                .any(|entry| entry.path.starts_with("runtime.device."))
        );
        if metrics.lanes.is_empty() {
            assert!(!page.entries.iter().any(
                |entry| entry.path.starts_with("hub.mtu.") || entry.path == "hub.record.epoch"
            ));
        } else {
            assert_eq!(metrics.lanes[0].carrier, "media-like");
        }
    }

    // One full-duplex lane owns all of this peer's wire counters.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let reply = srv_handle
            .operations_request(OperationRequest::new(OperationAction::SessionList {}))
            .await;
        if let Some([session]) = reply.sessions.as_deref()
            && session.sent_bytes.is_some()
            && session.received_bytes.is_some()
        {
            assert_eq!(session.connected_ms, None);
            assert!(
                session
                    .member
                    .as_deref()
                    .is_some_and(|id| id.starts_with("peer-"))
            );
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::other("missing full-duplex Hub session counters"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Poll the API exercise separately from the large setup future.
    let tests = cli_handle.clone();
    tokio::spawn(async move { check_hub_tests(&tests).await })
        .await
        .map_err(io::Error::other)??;

    disconnect_hub(&cli_handle).await?;
    disconnect_hub(&srv_handle).await?;
    cli_task.abort();
    srv_task.abort();
    let _ = tokio::join!(cli_task, srv_task);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn daemon_local_api_v5_asymmetric_rate_budget_directional_mux_and_paired_bindings()
-> io::Result<()> {
    use crate::local::{
        OPERATIONS_VERSION, OperationAction, OperationRequest, PROFILE_VERSION, ProfileDocument,
        ProfileRole,
    };
    use crate::service;

    let dir = temp_dir("daemon-v5-parity")?;
    let init = init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l3-shared-tun".to_owned(),
        client_to_client: "hairpin".to_owned(),
        noise_profile: "ik".to_owned(),
        udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
        tcp_bind: None,
        quic_bind: None,
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: None,
        domains: Vec::new(),
        host_tuns: Vec::new(),
    })?;
    let alice = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "alice".to_owned(),
        carrier: "quic-like".to_owned(),
        remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
        device: None,
        l2: None,
        l3: Some(HubPeerL3Config {
            allowed_ips: vec!["10.232.9.10/32".to_owned()],
            assigned_ipv4: Some(Ipv4Addr::new(10, 232, 9, 10)),
            assigned_ipv6: None,
            vrf_id: 0,
            routing_link_local_allow: false,
        }),
        per_peer_device: None,
        sni: None,
    })?;

    // 1. Start HubServer inside a unified daemon `service::channel()`.
    let mut srv_opts = BTreeMap::new();
    srv_opts.insert(
        "--config".to_owned(),
        init.server_config.to_string_lossy().into_owned(),
    );
    let srv_plan = prepare_hub_profile(&ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubServe,
        options: srv_opts,
    })?;
    let (srv_handle, srv_run) = service::channel();
    let srv_task = tokio::spawn(srv_run);
    let srv_key = srv_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let srv_acc = srv_handle
        .connect(srv_plan, srv_key)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let _ = srv_handle.wait(srv_acc.operation).await;
    let srv_status = srv_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Status {},
        })
        .await;
    assert!(srv_status.ok);
    let listen_addr = srv_status
        .status
        .as_ref()
        .and_then(|s| s.listening.clone())
        .ok_or_else(|| io::Error::other("hub-serve missing listening addr"))?;

    // 2. Connect paired two-connection HubClient with asymmetric logical MUX channels (4 tx / 2 rx).
    let mut cli_opts = BTreeMap::new();
    cli_opts.insert(
        "--config".to_owned(),
        alice.client_config.to_string_lossy().into_owned(),
    );
    cli_opts.insert("--remote".to_owned(), listen_addr.clone());
    cli_opts.insert(
        "--paired-downlink-carrier".to_owned(),
        "quic-like".to_owned(),
    );
    cli_opts.insert("--paired-downlink-remote".to_owned(), listen_addr);
    cli_opts.insert("--tx-mux-channels".to_owned(), "4".to_owned());
    cli_opts.insert("--rx-mux-channels".to_owned(), "2".to_owned());
    cli_opts.insert("--mux-mapping".to_owned(), "round-robin".to_owned());
    let cli_plan = prepare_hub_profile(&ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubConnect,
        options: cli_opts,
    })?;
    let (cli_handle, cli_run) = service::channel();
    let cli_task = tokio::spawn(cli_run);
    let cli_key = cli_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let cli_acc = cli_handle
        .connect(cli_plan, cli_key)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let _ = cli_handle.wait(cli_acc.operation).await;

    // Verify explicit outer connections (2), lane states (active), and logical MUX counts (4/2).
    let st = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Status {},
        })
        .await;
    assert!(st.ok);
    let hub_obs = st
        .status
        .as_ref()
        .and_then(|s| s.observation.as_ref())
        .and_then(|o| o.hub.as_ref())
        .ok_or_else(|| io::Error::other("missing hub client observation"))?;
    assert_eq!(hub_obs.outer_connections, Some(2));
    assert_eq!(hub_obs.tx_mux_channels, Some(4));
    assert_eq!(hub_obs.rx_mux_channels, Some(2));
    assert_eq!(
        hub_obs.mux_mapping.as_deref(),
        Some("connection-round-robin")
    );
    assert_eq!(hub_obs.control_lane_state.as_deref(), Some("active"));
    assert_eq!(hub_obs.uplink_lane_state.as_deref(), Some("active"));
    assert_eq!(hub_obs.downlink_lane_state.as_deref(), Some("active"));

    // Verify independent live send/receive RateBudgetSet (20 Mbps send / 80 Mbps receive).
    let rb = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::RateBudgetSet {
                send_rate: 2_500_000,
                receive_rate: 10_000_000,
            },
        })
        .await;
    assert!(rb.ok, "asymmetric rate budget failed: {rb:?}");

    let metrics_rep = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Metrics {},
        })
        .await;
    assert!(metrics_rep.ok);
    let metrics = metrics_rep
        .metrics
        .as_ref()
        .ok_or_else(|| io::Error::other("missing metrics"))?;
    assert_eq!(metrics.selected_send_rate, Some(2_500_000));
    assert_eq!(metrics.selected_receive_rate, Some(10_000_000));
    // Logical MUX channels (4/2) are distinct from outer connections (lanes.len() == 2).
    assert_eq!(metrics.send_channels, Some(4));
    assert_eq!(metrics.receive_channels, Some(2));
    assert_eq!(metrics.lanes.len(), 2);
    assert!(
        metrics.lanes.iter().all(|lane| lane.wire.is_none()),
        "paired totals cannot belong to lane zero"
    );
    assert!(
        metrics
            .unreported
            .iter()
            .any(|name| name == "lane_counters")
    );

    let st_after = cli_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::Status {},
        })
        .await;
    let hub_after = st_after
        .status
        .as_ref()
        .and_then(|s| s.observation.as_ref())
        .and_then(|o| o.hub.as_ref())
        .ok_or_else(|| io::Error::other("missing hub status after budget"))?;
    assert_eq!(hub_after.rate_budget_bps, 20_000_000);
    assert_eq!(hub_after.receive_rate_budget_bps, 80_000_000);

    // Server sees 1 distinct logical peer with 2 active outer lane sessions once its snapshot ticks.
    let srv_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let srv_hub = loop {
        let srv_st = srv_handle
            .operations_request(OperationRequest {
                version: OPERATIONS_VERSION,
                action: OperationAction::Status {},
            })
            .await;
        let hub = srv_st
            .status
            .as_ref()
            .and_then(|s| s.observation.as_ref())
            .and_then(|o| o.hub.as_ref())
            .cloned()
            .ok_or_else(|| io::Error::other("missing hub server status"))?;
        if hub.active_peers == 1 && hub.outer_connections == Some(2) {
            break hub;
        }
        if tokio::time::Instant::now() >= srv_deadline {
            break hub;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(srv_hub.active_peers, 1);
    assert_eq!(srv_hub.outer_connections, Some(2));
    assert_eq!((srv_hub.device_mtu, srv_hub.path_mtu), (0, 0));
    assert!(!srv_hub.quic_datagram);
    assert!(srv_hub.engine.is_none());

    let srv_sessions = srv_handle
        .operations_request(OperationRequest {
            version: OPERATIONS_VERSION,
            action: OperationAction::SessionList {},
        })
        .await;
    assert!(srv_sessions.ok);
    assert_eq!(
        srv_sessions.sessions.as_ref().map(Vec::len),
        Some(2),
        "server sessions list should expose both paired outer lanes"
    );
    // The v5 point-to-point kick has no peer selector. It must not
    // reconnect a Hub listener or consume a fresh request key.
    let key = srv_handle
        .next_key()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let kick = srv_handle
        .operations_request(OperationRequest::new(OperationAction::SessionKick {
            request_key: key.value(),
        }))
        .await;
    let after = srv_handle
        .operations_request(OperationRequest::new(OperationAction::SessionList {}))
        .await;

    let skey = srv_handle.next_key().map_err(submit_error)?;
    disconnect_hub(&cli_handle).await?;
    disconnect_hub(&srv_handle).await?;
    cli_task.abort();
    srv_task.abort();
    let _ = tokio::join!(cli_task, srv_task);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(kick.code, "unsupported");
    assert!(!kick.ok);
    assert_eq!(skey, key);
    assert!(after.ok);
    assert_eq!(after.sessions, srv_sessions.sessions);
    for lane in srv_sessions.sessions.unwrap_or_default() {
        assert_eq!((lane.sent_bytes, lane.received_bytes), (None, None));
        assert_eq!(lane.connected_ms, None);
    }
    Ok(())
}

pub(crate) fn client_fixture(tag: &str) -> io::Result<(PathBuf, super::HubAddPeerResult)> {
    client_fixture_on(tag, "quic-like")
}

#[test]
fn bundle_hub_files_require_compatible_profiles_and_propagate_width() -> io::Result<()> {
    use l2tunnel_runtime::{bundle::Width, hub::HubClientCarrier};
    let dir = temp_dir("tls-bundle-config")?;
    init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l3-shared-tun".to_owned(),
        client_to_client: "hairpin".to_owned(),
        noise_profile: "ik".to_owned(),
        udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
        tcp_bind: Some("127.0.0.1:4433".parse().map_err(io::Error::other)?),
        quic_bind: None,
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: None,
        domains: Vec::new(),
        host_tuns: Vec::new(),
    })?;
    let path = dir.join("hub-server.json");
    let mut server = HubServerFileConfig::load(&path)?;
    server.tcp_bundle_lanes = Some(4);
    assert!(server.validate().is_err());
    server.version = super::HUB_BUNDLE_CONFIG_VERSION;
    for bad in [None, Some(0), Some(1), Some(3), Some(8)] {
        server.tcp_bundle_lanes = bad;
        assert!(server.validate().is_err());
    }
    server.tcp_bundle_lanes = Some(4);
    server.validate()?;
    let mut no_tcp = server.clone();
    no_tcp.tcp_bind = None;
    assert!(no_tcp.validate().is_err());
    std::fs::write(&path, serde_json::to_vec(&server)?)?;
    let alice = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "alice".to_owned(),
        carrier: "tcp".to_owned(),
        remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
        device: None,
        l2: None,
        l3: Some(HubPeerL3Config {
            allowed_ips: vec!["10.233.9.10/32".to_owned()],
            assigned_ipv4: Some(Ipv4Addr::new(10, 233, 9, 10)),
            assigned_ipv6: None,
            vrf_id: 0,
            routing_link_local_allow: false,
        }),
        per_peer_device: None,
        sni: None,
    })?;

    let config = HubClientFileConfig::load(&alice.client_config)?;
    assert_eq!(config.tcp_bundle_lanes, Some(4));
    assert_eq!(config.version, super::HUB_BUNDLE_CONFIG_VERSION);
    assert!(config.build_transport_offer()?.is_some());
    let mut legacy = config.clone();
    legacy.engine = "legacy".into();
    assert!(legacy.validate().is_err());
    assert!(legacy.build_transport_offer().is_err());
    legacy.version = 1;
    legacy.tcp_bundle_lanes = None;
    legacy.validate()?;
    assert!(legacy.build_transport_offer()?.is_none());
    let (actual, _) = HubServerFileConfig::load(&path)?.build_runtime(&dir)?;
    assert_eq!(actual.tcp_bundle, Some(Width::Four));
    assert!(matches!(
        config.build_client_config(&dir)?.carrier,
        HubClientCarrier::TcpTls {
            tcp_bundle: Some(Width::Four),
            ..
        }
    ));
    for bad in [
        HubClientFileConfig {
            version: 1,
            ..config.clone()
        },
        HubClientFileConfig {
            tcp_bundle_lanes: None,
            ..config.clone()
        },
        HubClientFileConfig {
            tcp_bundle_lanes: Some(3),
            ..config.clone()
        },
        HubClientFileConfig {
            tls_fragment_hello: true,
            ..config.clone()
        },
        HubClientFileConfig {
            paired_downlink_remote: Some(config.remote),
            ..config.clone()
        },
        HubClientFileConfig {
            carrier: "quic-like".into(),
            ..config.clone()
        },
        HubClientFileConfig {
            tcp_raw_capsule: "auto".into(),
            ..config.clone()
        },
    ] {
        assert!(bad.validate().is_err());
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

fn client_fixture_on(tag: &str, carrier: &str) -> io::Result<(PathBuf, super::HubAddPeerResult)> {
    let dir = temp_dir(tag)?;
    init_hub_bundle(&HubInitRequest {
        output_dir: dir.clone(),
        mode: "l3-shared-tun".to_owned(),
        client_to_client: "hairpin".to_owned(),
        noise_profile: "ik".to_owned(),
        udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
        tcp_bind: None,
        quic_bind: if carrier == "quic" {
            Some("127.0.0.1:0".parse().map_err(io::Error::other)?)
        } else {
            None
        },
        raw_bind: None,
        udp_obfs_bind: None,
        https_bind: None,
        vxlan_bind: None,
        domains: Vec::new(),
        host_tuns: Vec::new(),
    })?;
    let alice = add_hub_peer(&HubAddPeerRequest {
        hub_dir: dir.clone(),
        name: "alice".to_owned(),
        carrier: carrier.to_owned(),
        remote: "127.0.0.1:1".parse().map_err(io::Error::other)?,
        device: None,
        l2: None,
        l3: Some(HubPeerL3Config {
            allowed_ips: vec!["10.233.9.10/32".to_owned()],
            assigned_ipv4: Some(Ipv4Addr::new(10, 233, 9, 10)),
            assigned_ipv6: None,
            vrf_id: 0,
            routing_link_local_allow: false,
        }),
        per_peer_device: None,
        sni: None,
    })?;

    Ok((dir, alice))
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hub_listener_status_tracks_quic_channels_not_socket_availability() -> io::Result<()> {
    use crate::service::hub_backend::HubServerBackend;
    let (dir, alice) = client_fixture_on("listener-status", "quic")?;
    for datagram in [false, true] {
        let file = HubServerFileConfig::load(&alice.server_config)?;
        let (config, fabric) = file.build_runtime(&dir)?;
        let server = HubServer::start(config, fabric).await?;
        let backend = HubServerBackend::new(&server, file.mode, "tun".into(), file.peers.len(), 1);
        let mut profile = HubClientFileConfig::load(&alice.client_config)?;
        profile.remote = server
            .quic_addr()
            .ok_or_else(|| io::Error::other("no QUIC socket"))?;
        profile.quic_datagram = datagram;
        profile.engine = "direct".into();
        assert_eq!(backend.hub_status().outer_connections, None);
        let idle_sample = server.snapshot_with_connections().await?;
        backend.store_snapshot((idle_sample.0.clone(), 255));
        assert_eq!(backend.hub_status().outer_connections, Some(255));
        backend.store_snapshot((idle_sample.0.clone(), 256));
        assert_eq!(backend.hub_status().outer_connections, None);
        backend.store_snapshot(idle_sample);
        let idle = backend.hub_status();
        let client = profile.connection_plan(&dir)?.connect().await?;
        let negotiated = client
            .control()
            .negotiated_profile()
            .ok_or_else(|| io::Error::other("no negotiated profile"))?;
        backend.store_snapshot(server.snapshot_with_connections().await?);
        let active = backend.hub_status();
        client.close().await;
        server.shutdown().await;
        assert_eq!(
            active,
            backend.hub_status(),
            "last sample survives shutdown"
        );
        assert_eq!(negotiated.use_quic_datagram, datagram);
        assert_eq!(idle.outer_connections, Some(0));
        assert!(!idle.quic_datagram, "listening has no active channels");
        assert_eq!(active.active_peers, 1);
        assert_eq!(active.outer_connections, Some(1));
        assert_eq!(active.quic_datagram, datagram);
        for status in [idle, active] {
            assert_eq!((status.device_mtu, status.path_mtu), (0, 0));
            assert!(status.engine.is_none());
            assert!(status.fec.is_none());
        }
    }
    fs::remove_dir_all(dir)
}

#[test]
fn hub_profile_refuses_out_of_range_offer_before_setup() -> io::Result<()> {
    use l2tunnel_hub::MAX_HUB_RATE_BUDGET_BPS;
    let (dir, alice) = client_fixture("offer-limits")?;
    let mut file = HubClientFileConfig::load(&alice.client_config)?;
    file.rate_budget_bps = MAX_HUB_RATE_BUDGET_BPS;
    file.keepalive_secs = 300;
    file.idle_timeout_secs = 3600;
    file.validate()?;
    let offer = file
        .build_transport_offer()?
        .ok_or_else(|| io::Error::other("missing offer"))?;
    offer.validate().map_err(io::Error::other)?;
    let mut accepted = vec![];
    for (name, invalid) in [
        (
            "rate",
            HubClientFileConfig {
                rate_budget_bps: MAX_HUB_RATE_BUDGET_BPS + 1,
                ..file.clone()
            },
        ),
        (
            "keepalive",
            HubClientFileConfig {
                keepalive_secs: 301,
                ..file.clone()
            },
        ),
        (
            "idle",
            HubClientFileConfig {
                idle_timeout_secs: 3601,
                ..file.clone()
            },
        ),
    ] {
        for (path, ok) in [
            ("file", invalid.validate().is_ok()),
            ("offer", invalid.build_transport_offer().is_ok()),
            ("plan", invalid.connection_plan(&dir).is_ok()),
        ] {
            if ok {
                accepted.push((name, path));
            }
        }
    }
    let mut server = HubServerFileConfig::load(&alice.server_config)?;
    server.default_rate_budget_bps = MAX_HUB_RATE_BUDGET_BPS;
    server.validate()?;
    server.default_rate_budget_bps += 1;
    if server.validate().is_ok() {
        accepted.push(("rate", "server"));
    }
    fs::remove_dir_all(dir)?;
    assert!(accepted.is_empty(), "{accepted:?}");
    Ok(())
}

#[test]
fn configured_engines_resolve_to_exact_carrier_offers() -> io::Result<()> {
    use l2tunnel_hub::HubDataPlaneMode;
    let (dir, alice) = client_fixture("engine-offers")?;
    let mut file = HubClientFileConfig::load(&alice.client_config)?;
    for carrier in crate::carriers::CARRIERS {
        file.carrier = carrier.id.into();
        for id in super::HUB_ENGINES {
            file.engine = id.into();
            let offered = file
                .build_transport_offer()?
                .map(|offer| offer.preferred_mode);
            let expected = match (carrier.hub, id) {
                (_, "legacy") => None,
                (ActiveCarrier::HttpsH2, "swift-fec") => Some(HubDataPlaneMode::Direct),
                _ => Some(
                    HubDataPlaneMode::parse_str(id)
                        .map_err(|_| io::Error::other("unknown engine"))?,
                ),
            };
            assert_eq!(offered, expected, "{} {id}", carrier.id);
        }
    }
    for id in ["arq", "aligned-fec", "proxy", "future"] {
        assert!(super::parse_hub_engine(id).is_err());
    }
    for id in ["", " SWIFT-FEC "] {
        assert_eq!(
            super::parse_hub_engine(id)?,
            Some(HubDataPlaneMode::SwiftFec)
        );
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn hub_tcp_mss_validates_lanes_and_preserves_old_profiles() -> io::Result<()> {
    use crate::local::{PROFILE_VERSION, ProfileDocument, ProfileRole};
    use l2tunnel_runtime::hub::{HubClientCarrier, HubTcpMss};

    let (dir, alice) = client_fixture_on("tcp-mss", "quic")?;
    let mut cfg = HubClientFileConfig::load(&alice.client_config)?;
    assert_eq!(cfg.tcp_mss, None);
    assert!(serde_json::to_value(&cfg)?.get("tcp_mss").is_none());
    cfg.tcp_mss = Some(1100);
    assert!(cfg.validate().is_err());
    cfg.paired_downlink_carrier = Some("tcp".into());
    for capsule in ["on", "auto"] {
        cfg.tcp_raw_capsule = capsule.into();
        assert!(cfg.validate().is_err());
    }
    cfg.tcp_raw_capsule = "off".into();
    for limit in [0, 535, 1461, u16::MAX] {
        cfg.tcp_mss = Some(limit);
        assert!(cfg.validate().is_err());
    }
    cfg.tcp_mss = Some(1100);
    let (primary, secondary) = cfg.build_paired_client_configs(&dir)?;
    assert!(matches!(primary.carrier, HubClientCarrier::Quic { .. }));
    let requested = Some(HubTcpMss::new(1100)?);
    assert!(
        matches!(secondary.carrier, HubClientCarrier::TcpTls { tcp_mss, .. } if tcp_mss == requested)
    );
    cfg.paired_downlink_carrier = None;
    cfg.carrier = "https".into();
    let https = cfg.build_client_config(&dir)?;
    assert!(
        matches!(https.carrier, HubClientCarrier::HttpsH2 { tcp_mss, .. } if tcp_mss == requested)
    );

    let mut doc = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubConnect,
        options: BTreeMap::from([
            (
                "--config".into(),
                alice.client_config.to_string_lossy().into_owned(),
            ),
            ("--carrier".into(), "tcp".into()),
            ("--tcp-raw-capsule".into(), "off".into()),
            ("--tcp-mss".into(), "800".into()),
        ]),
    };
    prepare_hub_profile(&doc)?;
    let mut overridden = doc.clone();
    overridden
        .options
        .insert("--remote".into(), "192.0.2.14:4242".into());
    overridden
        .options
        .insert("--device-mtu".into(), "1400".into());
    let mut called = false;
    super::prepare_hub_profile_with_factory(&overridden, |config, _| {
        called = true;
        assert_eq!(config.remote.to_string(), "192.0.2.14:4242");
        assert_eq!(config.device_mtu, 1400);
        Ok(None)
    })?;
    assert!(called);
    for bad in ["535", "65536", "invalid"] {
        doc.options.insert("--tcp-mss".into(), bad.into());
        assert!(prepare_hub_profile(&doc).is_err());
    }
    fs::remove_dir_all(dir)
}

#[test]
fn paired_profile_validates_both_lanes_before_setup() -> io::Result<()> {
    use crate::local::{PROFILE_VERSION, ProfileDocument, ProfileRole};
    let (dir, alice) = client_fixture("paired-validation")?;
    let base = HubClientFileConfig::load(&alice.client_config)?;
    let doc = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubConnect,
        options: BTreeMap::from([(
            "--config".into(),
            alice.client_config.to_string_lossy().into_owned(),
        )]),
    };
    let mut accepted = Vec::new();
    for (name, carrier) in [
        ("missing key", "udp-obfs"),
        ("zero key", "udp-obfs"),
        ("invalid path", "https"),
        ("unreadable CA", "tcp"),
    ] {
        let mut cfg = base.clone();
        cfg.paired_downlink_carrier = Some(carrier.into());
        cfg.tls_ca_der = Some("missing.der".into());
        if name == "zero key" {
            cfg.obfs_key_hex = Some("00".repeat(32));
        }
        if name == "invalid path" {
            cfg.https_path = Some("not-a-path".into());
        }
        assert!(cfg.connection_plan(&dir).is_err());
        if name != "unreadable CA" && cfg.validate().is_ok() {
            accepted.push(("validate", name));
        }
        fs::write(&alice.client_config, serde_json::to_vec(&cfg)?)?;
        if prepare_hub_profile(&doc).is_ok() {
            accepted.push(("prepare", name));
        }
    }
    let mut cfg = base;
    cfg.paired_downlink_remote = Some("127.0.0.1:4567".parse().map_err(io::Error::other)?);
    fs::write(&alice.client_config, serde_json::to_vec(&cfg)?)?;
    prepare_hub_profile(&doc)?;
    let (up, down) = cfg.build_paired_client_configs(&dir)?;
    assert_eq!(up.carrier.active_carrier(), down.carrier.active_carrier());
    assert_eq!(Some(down.carrier.remote_addr()), cfg.paired_downlink_remote);
    fs::remove_dir_all(dir)?;
    assert!(
        accepted.is_empty(),
        "accepted broken downlink: {accepted:?}"
    );
    Ok(())
}

#[test]
fn profile_flags_preserve_defaults_and_parse_explicit_values() -> io::Result<()> {
    use crate::local::bool_option;
    let mut flags = BTreeMap::new();
    for default in [true, false] {
        assert_eq!(bool_option(&flags, "--flag", default)?, default);
    }
    for (expected, values) in [
        (true, ["1", " true ", "YES", "on"]),
        (false, ["0", "FALSE", "no", "off"]),
    ] {
        for value in values {
            flags.insert("--flag".into(), value.into());
            assert_eq!(bool_option(&flags, "--flag", !expected)?, expected);
        }
    }
    Ok(())
}

#[test]
fn profile_refuses_unapplied_options() -> io::Result<()> {
    use crate::local::{PROFILE_VERSION, ProfileDocument, ProfileRole};
    let (dir, alice) = client_fixture("profile-validation")?;
    let client = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubConnect,
        options: BTreeMap::from([(
            "--config".into(),
            alice.client_config.to_string_lossy().into_owned(),
        )]),
    };
    let server = ProfileDocument {
        version: PROFILE_VERSION,
        role: ProfileRole::HubServe,
        options: BTreeMap::from([(
            "--config".into(),
            alice.server_config.to_string_lossy().into_owned(),
        )]),
    };
    let mut accepted = Vec::new();
    for (doc, key, value) in [
        (&client, "--quic-datagram", "tru"),
        (&client, "--raw-tls-like-cover", "maybe"),
        (&client, "--tls-fragment-hello", "2"),
        (&client, "--quic-prefer-low-sport", "unspecified"),
        (&client, "--socks-bind", "127.0.0.1:1080"),
        (&server, "--mode", "l2-switch"),
    ] {
        let mut requested = doc.clone();
        requested.options.insert(key.into(), value.into());
        match prepare_hub_profile(&requested) {
            Ok(_) => accepted.push(key),
            Err(err) => assert!(err.to_string().contains(key), "{key}: {err}"),
        }
    }
    let mut matching = server;
    matching
        .options
        .insert("--mode".into(), "l3-shared-tun".into());
    prepare_hub_profile(&matching)?;
    prepare_hub_profile(&client)?;
    let mut cfg = HubClientFileConfig::load(&alice.client_config)?;
    cfg.socks_bind = Some("127.0.0.1:1080".parse().map_err(io::Error::other)?);
    if cfg.validate().is_ok() {
        accepted.push("socks_bind");
    }
    fs::remove_dir_all(dir)?;
    assert!(
        accepted.is_empty(),
        "accepted without applying: {accepted:?}"
    );
    Ok(())
}

#[tokio::test]
async fn drive_hub_client_session_exit_reasons_and_proxy_scope_validation() -> io::Result<()> {
    let (dir, alice) = client_fixture("exit-reasons")?;
    // 1. Validate TCP-proxy record-profile scope rejection and catalog engine acceptance.
    let base_cli = HubClientFileConfig::load(&alice.client_config)?;
    for rejected in ["proxy", "tcp-proxy", "measured-proxy", "new_proxy"] {
        let mut bad = base_cli.clone();
        bad.engine = rejected.to_owned();
        let err = match bad.validate() {
            Err(err) => err,
            Ok(_) => {
                return Err(io::Error::other(
                    "TCP-proxy engine must be explicitly rejected in Hub config",
                ));
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    for accepted in ["aligned", "packed", "swift-fec", "swift-arq", "direct"] {
        let mut good = base_cli.clone();
        good.engine = accepted.to_owned();
        good.tx_mux_channels = 4;
        good.rx_mux_channels = 2;
        good.validate()?;
    }

    // 2. Start HubServer with fast idle timeout for deterministic exit-reason verification.
    let srv_file = HubServerFileConfig::load(&alice.server_config)?;
    let (mut srv_cfg, fabric) = srv_file.build_runtime(&dir)?;
    srv_cfg.transport_policy.default_keepalive_secs = 0;
    srv_cfg.transport_policy.default_idle_timeout_secs = 1;
    let server = HubServer::start(srv_cfg, fabric).await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing udp_addr"))?;

    let make_client = |keepalive: u16, idle: u16| -> io::Result<HubClientConfig> {
        let mut f = base_cli.clone();
        f.remote = udp_addr;
        let mut cfg = f.build_client_config(&dir)?;
        if let Some(offer) = cfg.transport_offer.as_mut() {
            offer.keepalive_secs = keepalive;
            offer.idle_timeout_secs = idle;
        }
        Ok(cfg)
    };

    // Case A: Idle expiry -> single hub_disconnected event + non-zero TimedOut Err.
    let cli_idle = HubClient::connect(make_client(0, 1)?).await?;
    let (_sd_tx_a, sd_rx_a) = tokio::sync::watch::channel(false);
    let (term_a, ev_a, res_a) = tokio::time::timeout(
        Duration::from_secs(4),
        drive_hub_client_session(cli_idle, None, None, sd_rx_a),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle driver timeout"))?;
    assert_eq!(term_a.reason.code(), "idle_timeout");
    assert!(term_a.since_last_authenticated_rx_micros >= 1_000_000);
    assert_eq!(ev_a["event"], "hub_disconnected");
    assert_eq!(ev_a["reason"], "idle_timeout");
    let err_a = match res_a {
        Err(err) => err,
        Ok(()) => return Err(io::Error::other("idle expiry must return Err")),
    };
    assert_eq!(err_a.kind(), io::ErrorKind::TimedOut);

    // Case B: Local device closure -> single hub_disconnected event + non-zero BrokenPipe Err.
    let cli_dev = HubClient::connect(make_client(5, 30)?).await?;
    let (dev_in_tx, dev_in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let (_sd_tx_b, sd_rx_b) = tokio::sync::watch::channel(false);
    drop(dev_in_tx);
    let (term_b, ev_b, res_b) = tokio::time::timeout(
        Duration::from_secs(3),
        drive_hub_client_session(cli_dev, Some(dev_in_rx), None, sd_rx_b),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "device-closed driver timeout"))?;
    assert_eq!(term_b.reason, HubSessionExitReason::DeviceClosed);
    assert_eq!(ev_b["event"], "hub_disconnected");
    assert_eq!(ev_b["reason"], "device_closed");
    let err_b = match res_b {
        Err(err) => err,
        Ok(()) => return Err(io::Error::other("device closure must return Err")),
    };
    assert_eq!(err_b.kind(), io::ErrorKind::BrokenPipe);

    // Case C: Intentional shutdown -> single hub_disconnected event + Ok(()).
    let cli_sd = HubClient::connect(make_client(5, 30)?).await?;
    let (sd_tx_c, sd_rx_c) = tokio::sync::watch::channel(false);
    let driver = tokio::spawn(drive_hub_client_session(cli_sd, None, None, sd_rx_c));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = sd_tx_c.send(true);
    let (term_c, ev_c, res_c) = tokio::time::timeout(Duration::from_secs(3), driver)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shutdown driver timeout"))?
        .map_err(|e| io::Error::other(format!("driver panicked: {e}")))?;
    assert_eq!(term_c.reason, HubSessionExitReason::Shutdown);
    assert_eq!(ev_c["event"], "hub_disconnected");
    assert_eq!(ev_c["reason"], "shutdown");
    assert!(res_c.is_ok(), "intentional shutdown must return Ok(())");

    // Exact passthrough has no negotiated MUX, MTU or switch epoch.
    let mut legacy = base_cli.clone();
    legacy.engine = "legacy".into();
    legacy.remote = udp_addr;
    let client = legacy.connection_plan(&dir)?.connect().await?;
    let backend = crate::service::hub_backend::HubClientBackend::new(
        client.control(),
        &legacy,
        "test".into(),
        false,
        8,
    );
    let frame = backend.observe();
    assert_eq!(frame.status.engine.as_deref(), Some("legacy"));
    assert_eq!(frame.status.tx_mux_channels, None);
    assert_eq!(frame.status.rx_mux_channels, None);
    assert_eq!(frame.status.record_epoch, None);
    assert_eq!((frame.status.device_mtu, frame.status.path_mtu), (0, 0));
    client.close().await;
    assert_eq!(backend.observe().to_local_snapshot().phase, "stopped");

    // Losing the controlling watch must not spin on a permanently ready receiver.
    let mut owner_file = base_cli.clone();
    owner_file.remote = udp_addr;
    let client = owner_file.connection_plan(&dir)?.connect().await?;
    let (owner, commands) = tokio::sync::watch::channel(false);
    drop(owner);
    let (term, event, result) = tokio::time::timeout(
        Duration::from_secs(2),
        drive_hub_client_session(client, None, None, commands),
    )
    .await?;
    assert_eq!(term.reason, HubSessionExitReason::Shutdown);
    assert_eq!(event["reason"], term.reason.code());
    result?;

    // A stopped downlink cannot leave the driver waiting for the primary.
    owner_file.paired_downlink_remote = Some(udp_addr);
    owner_file.engine = "direct".to_owned();
    let pair = owner_file.connection_plan(&dir)?.connect().await?;
    let control = pair.control();
    assert!(control.is_paired());
    pair.interrupt_downlink()?;
    let (_owner, commands) = tokio::sync::watch::channel(false);
    let (term, event, result) = tokio::time::timeout(
        Duration::from_secs(2),
        drive_hub_client_session(pair, None, None, commands),
    )
    .await?;
    assert!(control.termination().is_some());
    assert_eq!(
        control.downlink_termination().as_ref().map(|t| &t.reason),
        Some(&term.reason)
    );
    assert_eq!(event["reason"], term.reason.code());
    assert_eq!(result.is_ok(), term.reason.is_intentional());

    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hub_cover_choices_follow_active_framing_even_when_roaming_is_available() -> io::Result<()>
{
    use crate::carriers::CoverSession;
    use l2tunnel_cover::Appearance;

    let (dir, alice) = client_fixture("cover-framing")?;
    let mut file = HubServerFileConfig::load(&alice.server_config)?;
    file.udp_obfs_bind = Some("127.0.0.1:0".parse().map_err(io::Error::other)?);
    file.udp_obfs_key_hex = Some("7a".repeat(32));
    let (cfg, fabric) = file.build_runtime(&dir)?;
    let server = HubServer::start(cfg, fabric).await?;
    let udp = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing UDP"))?;
    let obfs = server
        .udp_obfs_addr()
        .ok_or_else(|| io::Error::other("missing UDP-obfs"))?;
    let mut observed = Vec::new();
    for (name, remote) in [
        ("quic-like", udp),
        ("openvpn-like", udp),
        ("udp-obfs", obfs),
    ] {
        let mut profile = HubClientFileConfig::load(&alice.client_config)?;
        profile.carrier = name.into();
        profile.remote = remote;
        if name == "udp-obfs" {
            profile.obfs_key_hex = file.udp_obfs_key_hex.clone();
        }
        let client = profile.connection_plan(&dir)?.connect().await?;
        let control = client.control();
        assert!(control.is_udp());
        let scope = CoverSession::hub(Some(&control));
        let count = scope.choices().iter().filter(|c| c.available).count();
        // A zero budget distinguishes local refusal from a queued request.
        let kind = control
            .switch_udp_cover(Appearance::MediaLike, Duration::ZERO)
            .await
            .err()
            .map(|e| e.kind());
        let original = crate::carriers::HubCarrierStatus::observe(&control);
        assert_eq!(original.id, name);
        assert_eq!(original.switches, 0);
        assert_eq!(original.udp_cover, (name == "quic-like").then_some(name));
        if name == "quic-like" {
            let backend = crate::service::hub_backend::HubClientBackend::new(
                control.clone(),
                &profile,
                "headless".into(),
                false,
                1,
            );
            let id = control.assigned_debug_info().peer_id;
            for (index, target) in [
                Appearance::MediaLike,
                Appearance::TlsLike,
                Appearance::StunLike,
                Appearance::QuicLike,
            ]
            .into_iter()
            .enumerate()
            {
                let name =
                    l2tunnel_runtime::secure_udp::transport::CarrierTarget::from_appearance(target)
                        .as_str();
                let active = super::parse_hub_carrier(name)?;
                client
                    .switch_udp_cover(target, Duration::from_secs(3))
                    .await?;
                let view = backend.carrier_switch_view();
                assert_eq!(view.switches, index as u64 + 1);
                assert_eq!(view.current_cover.as_deref(), Some(name));
                assert_eq!(backend.observe().status.carrier, name);
                let snapshot = server.snapshot().await?;
                assert_eq!(
                    snapshot
                        .active_sessions
                        .iter()
                        .find(|s| s.peer_id == id)
                        .map(|s| s.carrier),
                    Some(active)
                );
                for lanes in [
                    client.lane_binding(),
                    control.lane_binding(),
                    snapshot.peer_bindings[&id],
                ] {
                    for binding in [
                        lanes.control_lane,
                        lanes.uplink_data_lane,
                        lanes.downlink_data_lane,
                    ] {
                        assert_eq!(binding.map(|b| b.carrier), Some(active));
                    }
                }
            }
        }
        observed.push((name, scope, count, kind));
        client.close().await;
    }
    server.shutdown().await;
    fs::remove_dir_all(dir)?;
    assert_eq!(
        observed,
        [
            (
                "quic-like",
                CoverSession::HubClient,
                4,
                Some(io::ErrorKind::TimedOut)
            ),
            (
                "openvpn-like",
                CoverSession::Reconnect,
                0,
                Some(io::ErrorKind::Unsupported)
            ),
            (
                "udp-obfs",
                CoverSession::Reconnect,
                0,
                Some(io::ErrorKind::Unsupported)
            ),
        ]
    );
    Ok(())
}

#[test]
fn fixed_vxlan_attachment_pins_the_offered_mtu() -> io::Result<()> {
    let (dir, peer) = client_fixture("vxlan-mtu")?;
    let mut cfg = HubClientFileConfig::load(&peer.client_config)?;
    cfg.layer = "tap".into();
    cfg.engine = "swift-fec".into();
    cfg.carrier = "quic-like".into();
    cfg.vxlan_bind = Some("127.0.0.1:40401".parse().map_err(io::Error::other)?);
    cfg.vxlan_peer = Some("127.0.0.1:40402".parse().map_err(io::Error::other)?);
    cfg.vni = Some(17);
    cfg.validate()?;
    let offer = cfg
        .build_transport_offer()?
        .ok_or_else(|| io::Error::other("missing offer"))?;
    assert_eq!(
        offer.capabilities & l2tunnel_hub::capabilities::SWIFT_DEVICE_MTU,
        0
    );
    fs::remove_dir_all(dir)
}
