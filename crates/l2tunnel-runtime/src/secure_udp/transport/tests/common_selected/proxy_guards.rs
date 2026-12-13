//! Immutable proxy boundaries use the real catalog and existing transaction owner.
use super::*;
use l2tunnel::record_configuration as c;
use l2tunnel_core::traffic;
use l2tunnel_pipeline as pipeline;

fn descriptor(proxy: bool) -> Result<c::Descriptor> {
    let original = udp_values(cover::Appearance::QuicLike)?[1];
    let old = original.descriptor();
    let c::Profile::Aligned {
        mut forward,
        mut reverse,
    } = *old.profile()
    else {
        return Err("Aligned fixture missing".into());
    };
    for value in [&mut forward, &mut reverse] {
        value.native_policy = l2tunnel_aligned::NativePolicy::RawIp;
        value.receiver.channels = 1;
        value.receiver.body.max_frame_bytes = 96;
        value.receiver.body.elide_payload_length = false;
        value.receiver.body.predictive = false;
        value.receiver.body.timestamp_pair_dictionary = false;
        value.receiver.body.independent_short_frame_bytes = 0;
        value.recovery.repair_symbols = 0;
    }
    let direction = |role| -> Result<c::CommonDirection> {
        let old = old.direction(role).common();
        let mut queues = old.pipeline();
        queues.flows.channels = 1;
        queues.parse.max_packet_bytes = 96;
        queues.profile = pipeline::Profile::TunDrr(pipeline::TunQosConfig {
            base_quantum_bytes: 1500,
            max_weight: 1,
            per_flow: queues.queue,
        });
        Ok(c::CommonDirection::new(
            traffic::TrafficPolicy {
                layer: traffic::NetworkLayer::Tun,
                tcp: if proxy {
                    traffic::TcpControl::SplitTcpProxy
                } else {
                    traffic::TcpControl::System
                },
                qos: traffic::Qos::WeightedDeficit,
            },
            queues,
            old.bytes_per_second(),
            old.burst_bytes(),
            old.native_window(),
        )?)
    };
    Ok(c::Descriptor::new(
        old.path_mtu(),
        old.duplex(),
        direction(mg::Role::Client)?,
        direction(mg::Role::Server)?,
        c::Profile::Aligned { forward, reverse },
    )?)
}

#[test]
fn native_adapter_rejects_unbound_bound_and_later_proxy_catalog_entries() -> Result {
    let native = descriptor(false)?;
    let proxy = descriptor(true)?;
    let contract = |initial, values: &[c::Descriptor]| -> Result<CommonTransactionContract> {
        Ok(contracts_with_catalog(
            cover::Appearance::QuicLike,
            Catalog::new(initial, values)?,
            16,
        )?[0]
            .clone())
    };
    contract(native, &[native])?.require_native_adapter()?;
    for value in [
        contract(proxy, &[proxy])?,
        contract(proxy, &[proxy])?.with_proxy_binding(core::ConfigDigest([0x77; 32]))?,
        contract(native, &[native, proxy])?,
    ] {
        let error = value
            .require_native_adapter()
            .err()
            .ok_or("proxy native adapter accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
    Ok(())
}

#[tokio::test]
async fn proxy_local_switch_refuses_same_configuration_without_new_generation() -> Result {
    let descriptor = descriptor(true)?;
    let contracts = contracts_with_catalog(
        cover::Appearance::QuicLike,
        Catalog::new(descriptor, &[descriptor])?,
        16,
    )?;
    let contracts = [
        contracts[0]
            .clone()
            .with_proxy_binding(core::ConfigDigest([0x77; 32]))?,
        contracts[1]
            .clone()
            .with_proxy_binding(core::ConfigDigest([0x77; 32]))?,
    ];
    let mut fixture = Fixture::from_contracts(cover::Appearance::QuicLike, contracts).await?;
    let endpoint = &mut fixture.endpoints[0];
    let current = *endpoint.driver.transaction.current();
    let epoch = endpoint.driver.transaction.epoch();
    let before = endpoint.driver.transaction.usage();
    let (reply, mut result) = oneshot::channel();
    endpoint
        .driver
        .request_common(fixture.now, current, reply)?;
    assert_eq!(result.try_recv()?, Err(SwitchError::Invalid));
    assert_eq!(endpoint.driver.transaction.epoch(), epoch);
    assert_eq!(endpoint.driver.transaction.usage(), before);
    assert!(endpoint.driver.transaction.peer().operation().is_none());
    assert!(
        endpoint
            .driver
            .common
            .as_ref()
            .ok_or("Common missing")?
            .request
            .is_none()
    );
    Ok(())
}
#[tokio::test]
async fn proxy_record_port_keeps_the_member_udp_wrapper() -> Result {
    use crate::proxy::common_bridge;
    use l2tunnel_security::udp_obfs::UdpObfs;
    let kind = cover::Appearance::QuicLike;
    let proxy = descriptor(true)?;
    let [client, server] = contracts_with_catalog(kind, Catalog::new(proxy, &[proxy])?, 16)?;
    let binding = core::ConfigDigest([0x77; 32]);
    let client = client.with_proxy_binding(binding)?;
    let server = server.with_proxy_binding(binding)?;
    let (mut parts, peer) = parts_pair_with_configuration(
        kind,
        Some([client.cover(), server.cover()]),
        client.expected_configuration(),
    )
    .await?;
    // Exercise the member-to-runtime handoff independently of the handshake.
    let wrapper = std::sync::Arc::new(UdpObfs::new(&[7; 32])?);
    parts.udp_obfs = Some(wrapper.clone());
    let (socket, mut receiver) =
        Driver::new_common(peer, server, Instant::now(), |socket, driver| {
            Ok((socket, Box::new(driver)))
        })?;
    let (port, _stream, bridge) = common_bridge::pair(96, Duration::from_secs(1))?;
    let running = run_common_proxy_records(
        port,
        bridge,
        parts,
        client,
        None,
        std::future::pending(),
        |_| {},
    );
    let check = async {
        let mut wire = [0; 2048];
        let mut plain = [0; 2048];
        loop {
            let n = socket.recv(&mut wire).await?;
            let at = Instant::now();
            let now = clock(receiver.origin, at)?;
            let mut verified = |packet: &[u8]| {
                receiver.receive_selected_inner_carrier(
                    packet,
                    now,
                    now,
                    at,
                    at,
                    None,
                    None,
                    |_| Ok(()),
                )
            };
            assert!(
                !verified(&wire[..n])?,
                "proxy sent an unwrapped authenticated record"
            );
            if let Ok(size) = wrapper.open(&wire[..n], &mut plain)
                && verified(&plain[..size])?
            {
                return Ok::<(), io::Error>(());
            }
        }
    };
    tokio::select! {
        result = running => { result?; return Err("proxy stopped before first record".into()); }
        result = tokio::time::timeout(Duration::from_secs(1),check) => result??,
    }
    Ok(())
}
