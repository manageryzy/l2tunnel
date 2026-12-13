use super::*;
use crate::hub::virtual_port_pair;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Source {
    layer: PacketLayer,
    reads: Arc<AtomicUsize>,
    tag: u8,
}

impl PacketDevice for Source {
    type Error = io::Error;

    fn layer(&self) -> PacketLayer {
        self.layer
    }

    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let index = self.reads.fetch_add(1, Ordering::Relaxed);
        buffer[..40].fill(0);
        buffer[0] = 0x45;
        buffer[2..4].copy_from_slice(&40u16.to_be_bytes());
        buffer[8] = 64;
        buffer[9] = 17;
        buffer[12..16].copy_from_slice(&[10, 0, 0, 1]);
        buffer[16..20].copy_from_slice(&[10, 0, 0, self.tag]);
        buffer[32..40].copy_from_slice(&(index as u64).to_be_bytes());
        Ok(Some(40))
    }

    fn transmit(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

fn source(layer: PacketLayer, tag: u8) -> (Box<Source>, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    (
        Box::new(Source {
            layer,
            tag,
            reads: Arc::clone(&reads),
        }),
        reads,
    )
}

#[test]
fn full_peer_does_not_starve_another_device_even_with_one_read_per_turn() -> io::Result<()> {
    for mode in [HubFabricMode::L2PerPeerTap, HubFabricMode::L3PerPeerTun] {
        let mut fabric = HubFabric::new(mode)?;
        let layer = mode.packet_layer();
        let (_stalled, stalled_handle) = virtual_port_pair(layer, 16)?;
        let (mut healthy, healthy_handle) = virtual_port_pair(layer, 16)?;
        let (first, first_reads) = source(layer, 2);
        let (second, second_reads) = source(layer, 3);
        fabric.attach_per_peer_device(HubPeerId(1), first)?;
        fabric.attach_per_peer_device(HubPeerId(2), second)?;
        fabric
            .clients
            .insert(HubPeerId(1), stalled_handle.sender_clone());
        fabric
            .clients
            .insert(HubPeerId(2), healthy_handle.sender_clone());
        assert_eq!(fabric.poll_host_uplinks(0), 0);
        for i in 0..32u64 {
            assert_eq!(fabric.poll_host_uplinks(1), 1);
            assert_eq!(fabric.poll_host_uplinks(1), 1);
            let packet = healthy
                .try_recv_from_fabric()
                .ok_or_else(|| io::Error::other("starved peer"))?;
            assert_eq!(packet[19], 3);
            assert_eq!(packet[32..], i.to_be_bytes());
        }
        assert_eq!(first_reads.load(Ordering::Relaxed), 32);
        assert_eq!(second_reads.load(Ordering::Relaxed), 32);
        assert_eq!(stalled_handle.stats().dropped_egress_full, 16);
        assert_eq!(healthy_handle.stats().dropped_egress_full, 0);
    }
    Ok(())
}

#[test]
fn host_tuns_share_each_batch_and_replacement_keeps_one_slot() -> io::Result<()> {
    let mut fabric = HubFabric::new(HubFabricMode::L3SharedTun(ClientToClientMode::Disabled))?;
    let (old, old_reads) = source(PacketLayer::Ip, 1);
    fabric.attach_host_tun(1, old)?;
    let (first, a) = source(PacketLayer::Ip, 2);
    let (second, b) = source(PacketLayer::Ip, 3);
    fabric.attach_host_tun(1, first)?;
    fabric.attach_host_tun(2, second)?;
    assert_eq!(fabric.poll_host_uplinks(512), 512);
    assert_eq!(old_reads.load(Ordering::Relaxed), 0);
    assert_eq!(a.load(Ordering::Relaxed), 256);
    assert_eq!(b.load(Ordering::Relaxed), 256);
    Ok(())
}

#[test]
fn busy_device_can_use_idle_shares() -> io::Result<()> {
    let mut fabric = HubFabric::new(HubFabricMode::L3PerPeerTun)?;
    let (busy, reads) = source(PacketLayer::Ip, 1);
    fabric.attach_per_peer_device(HubPeerId(1), busy)?;
    let (idle, _handle) = virtual_port_pair(PacketLayer::Ip, 16)?;
    fabric.attach_per_peer_device(HubPeerId(2), Box::new(idle))?;
    assert_eq!(fabric.poll_host_uplinks(513), 513);
    assert_eq!(reads.load(Ordering::Relaxed), 513);
    Ok(())
}
