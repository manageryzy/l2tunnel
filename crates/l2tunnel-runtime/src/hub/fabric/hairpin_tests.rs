use super::*;
use crate::hub::virtual_port::VirtualPort;
use l2tunnel_hub::{IpPrefix, PeerQuotas};
use std::net::Ipv4Addr;

const SOURCE: HubPeerId = HubPeerId(1);
const TARGET: HubPeerId = HubPeerId(2);
const HEALTHY: HubPeerId = HubPeerId(3);

fn routed(policy: ClientToClientMode) -> io::Result<HubFabric> {
    let mut fabric = HubFabric::new(HubFabricMode::L3SharedTun(policy))?;
    let router = fabric
        .l3_router
        .as_mut()
        .ok_or_else(|| io::Error::other("missing router"))?;
    for id in 1u8..=3 {
        let prefix = IpPrefix::v4(Ipv4Addr::new(10, 0, 0, id), 32)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        router
            .add_peer(HubPeerId(u32::from(id)), 0, vec![prefix], false)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }
    Ok(fabric)
}

fn downlink(fabric: &mut HubFabric, id: HubPeerId) -> io::Result<(VirtualPort, FabricPortSender)> {
    let (port, sender) = VirtualPort::for_peer(
        PacketLayer::Ip,
        PeerQuotas {
            max_port_queue_packets: 16,
            max_port_queue_bytes: 4096,
            ..PeerQuotas::default()
        },
    )?;
    fabric.clients.insert(id, sender.clone());
    Ok((port, sender))
}

fn udp(dst: u8, len: u16) -> Vec<u8> {
    let mut packet = vec![0; usize::from(len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, dst]);
    packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    packet
}

#[test]
fn terminal_routes_distinguish_each_handoff_from_native_writes() -> io::Result<()> {
    let mut fabric = routed(ClientToClientMode::UserspaceHairpin)?;
    let route =
        |fabric: &mut HubFabric, dst, len| fabric.route_client_packet(SOURCE, &udp(dst, len));
    assert_eq!(
        fabric.route_client_packet(SOURCE, &[1]),
        Outcome::PolicyDrop
    );
    assert_eq!(route(&mut fabric, 9, 64), Outcome::NativeMissing);
    assert_eq!(route(&mut fabric, 2, 64), Outcome::ForwardMissing);
    let (target, _) = downlink(&mut fabric, TARGET)?;
    for _ in 0..16 {
        assert_eq!(route(&mut fabric, 2, 64), Outcome::ForwardAccepted);
    }
    assert_eq!(route(&mut fabric, 2, 64), Outcome::ForwardFull);
    assert_eq!(route(&mut fabric, 2, 4096), Outcome::ForwardBytes);
    drop(target);
    assert_eq!(route(&mut fabric, 2, 64), Outcome::ForwardClosed);
    assert_eq!(fabric.stats_snapshot().host_device.written_packets, 0);
    assert_eq!(
        fabric.hairpin_handoff_stats(),
        HairpinHandoffStats {
            accepted: 16,
            full: 2,
            unavailable: 2
        }
    );
    Ok(())
}

#[test]
fn packet_and_byte_pressure_do_not_block_other_hairpins() -> io::Result<()> {
    for (length, capacity) in [(64, 16u64), (2048, 2)] {
        let mut fabric = routed(ClientToClientMode::UserspaceHairpin)?;
        let (mut target, target_stats) = downlink(&mut fabric, TARGET)?;
        let (mut healthy, healthy_stats) = downlink(&mut fabric, HEALTHY)?;
        let packet = udp(2, length);
        for _ in 0..=capacity {
            fabric.handle_client_packet(SOURCE, &packet);
        }
        assert_eq!(target_stats.stats().tx_to_client_packets, capacity);
        assert_eq!(target_stats.stats().dropped_egress_full, 1);
        let other = udp(3, 96);
        fabric.handle_client_packet(SOURCE, &other);
        assert_eq!(healthy.try_recv_from_fabric(), Some(other));
        assert_eq!(healthy_stats.stats().dropped_egress_full, 0);
        // Releasing one queued packet restores both its slot and byte credit.
        assert_eq!(target.try_recv_from_fabric().as_ref(), Some(&packet));
        fabric.handle_client_packet(SOURCE, &packet);
        assert_eq!(target_stats.stats().tx_to_client_packets, capacity + 1);
        assert_eq!(
            fabric.hairpin_handoff_stats(),
            HairpinHandoffStats {
                accepted: capacity + 2,
                full: 1,
                unavailable: 0
            }
        );
        let snapshot = fabric.stats_snapshot();
        let routes = snapshot
            .l3
            .ok_or_else(|| io::Error::other("missing L3 stats"))?;
        assert_eq!(routes.hairpinned_client_to_client, capacity + 3);
        assert_eq!(snapshot.host_device, HostDeviceStats::default());
    }
    Ok(())
}

#[test]
fn missing_and_closed_downlinks_do_not_acquire_custody() -> io::Result<()> {
    let mut fabric = routed(ClientToClientMode::UserspaceHairpin)?;
    let packet = udp(2, 64);
    let (mut detached, _) = downlink(&mut fabric, TARGET)?;
    fabric.detach_client_downlink(TARGET);
    fabric.handle_client_packet(SOURCE, &packet);
    assert!(detached.try_recv_from_fabric().is_none());
    let (closed, counters) = downlink(&mut fabric, TARGET)?;
    drop(closed);
    fabric.handle_client_packet(SOURCE, &packet);
    assert_eq!(counters.stats().dropped_egress_full, 0);
    assert_eq!(fabric.hairpin_handoff_stats().unavailable, 2);
    // Quota admission still precedes the queue's closed-receiver check.
    fabric.handle_client_packet(SOURCE, &udp(2, 4097));
    assert_eq!(counters.stats().dropped_egress_full, 1);
    assert_eq!(counters.stats().tx_to_client_packets, 0);
    let (mut replacement, _) = downlink(&mut fabric, TARGET)?;
    assert!(replacement.try_recv_from_fabric().is_none());
    fabric.handle_client_packet(SOURCE, &packet);
    assert_eq!(replacement.try_recv_from_fabric(), Some(packet));
    assert!(replacement.try_recv_from_fabric().is_none());
    assert_eq!(
        fabric.hairpin_handoff_stats(),
        HairpinHandoffStats {
            accepted: 1,
            full: 1,
            unavailable: 2
        }
    );
    Ok(())
}

#[test]
fn policy_rejections_and_host_routes_are_not_peer_handoffs() -> io::Result<()> {
    for policy in [
        ClientToClientMode::Disabled,
        ClientToClientMode::UserspaceHairpin,
    ] {
        let mut fabric = routed(policy)?;
        let (mut target, _) = downlink(&mut fabric, TARGET)?;
        fabric.handle_client_packet(SOURCE, &[]);
        fabric.handle_client_packet(HEALTHY, &udp(2, 64));
        fabric.handle_client_packet(SOURCE, &udp(9, 64));
        if policy == ClientToClientMode::Disabled {
            fabric.handle_client_packet(SOURCE, &udp(2, 64));
        }
        assert!(target.try_recv_from_fabric().is_none());
        assert_eq!(
            fabric.hairpin_handoff_stats(),
            HairpinHandoffStats::default()
        );
        let snapshot = fabric.stats_snapshot();
        let routes = snapshot
            .l3
            .ok_or_else(|| io::Error::other("missing L3 stats"))?;
        assert_eq!(routes.dropped_malformed, 1);
        assert_eq!(routes.dropped_spoofed_source, 1);
        assert_eq!(
            routes.dropped_client_to_client,
            u64::from(policy == ClientToClientMode::Disabled)
        );
        assert_eq!(routes.hairpinned_client_to_client, 0);
        assert_eq!(snapshot.host_device.unattached_drops, 1);
    }
    Ok(())
}

#[test]
fn hairpin_outcomes_saturate_independently() {
    let mut stats = HairpinHandoffStats {
        accepted: u64::MAX,
        full: u64::MAX - 1,
        unavailable: u64::MAX - 2,
    };
    for _ in 0..3 {
        stats.record(PortAdmission::Accepted);
        stats.record(PortAdmission::Full);
        stats.record(PortAdmission::Unavailable);
    }
    assert_eq!(
        (stats.accepted, stats.full, stats.unavailable),
        (u64::MAX, u64::MAX, u64::MAX)
    );
}
