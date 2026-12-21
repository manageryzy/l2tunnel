use super::*;
use crate::hub::{FabricCommand, HubFabric, HubFabricMode, VirtualPort};
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_hub::{HubLaneId, HubPeerId, PeerQuotas};
use std::io;
use tokio::sync::mpsc;

fn source(generation: u64) -> LaneKey {
    LaneKey {
        peer_id: HubPeerId(7),
        lane_id: HubLaneId::PRIMARY,
        generation,
    }
}

fn port(layer: PacketLayer) -> io::Result<VirtualPort> {
    Ok(VirtualPort::for_peer(
        layer,
        PeerQuotas {
            max_port_queue_packets: 16,
            max_port_queue_bytes: 4096,
            ..PeerQuotas::default()
        },
    )?
    .0)
}

fn command(rx: &mut mpsc::Receiver<FabricCommand>) -> io::Result<FabricCommand> {
    rx.try_recv().map_err(io::Error::other)
}

fn ledger(cmd: &FabricCommand) -> io::Result<Arc<Ledger>> {
    let FabricCommand::ClientPacket {
        terminal: Some(t), ..
    } = cmd
    else {
        return Err(io::Error::other("missing terminal"));
    };
    t.ledger.clone().ok_or(io::ErrorKind::InvalidData.into())
}

fn settle(f: &mut HubFabric, cmd: FabricCommand, current: bool) -> io::Result<()> {
    let FabricCommand::ClientPacket {
        source,
        packet,
        terminal,
        ..
    } = cmd
    else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    f.settle_client_packet(source, &packet.bytes, current, terminal);
    Ok(())
}

fn check(l: &Ledger, expected: &[(Outcome, u64, u64)]) {
    assert_eq!(l.pending.pair(), (0, 0));
    let mut offered = (0, 0);
    let mut outcomes = [(0, 0); OUTCOMES];
    for &(outcome, n, bytes) in expected {
        offered.0 += n;
        offered.1 += bytes;
        outcomes[outcome as usize] = (n, bytes);
    }
    assert_eq!(l.offered.pair(), offered);
    assert_eq!(l.ended.each_ref().map(Counts::pair), outcomes);
}

#[test]
fn ordinary_and_ethernet_queues_have_no_bundle_ledger() -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel(3);
    let ip = port(PacketLayer::Ip)?;
    ip.server_delivery(source(1), tx.clone(), None)(vec![1]);
    ip.bundle_delivery(source(2), tx.clone(), false)(vec![2]);
    port(PacketLayer::Ethernet)?.bundle_delivery(source(3), tx, true)(vec![3]);
    for _ in 0..3 {
        assert!(matches!(
            command(&mut rx)?,
            FabricCommand::ClientPacket { terminal: None, .. }
        ));
    }
    Ok(())
}

#[test]
fn refusal_and_cancel_refund_exact_credits_without_success() -> io::Result<()> {
    let p = port(PacketLayer::Ip)?;
    let (tx, mut rx) = mpsc::channel(16);
    let receive = p.bundle_delivery(source(4), tx.clone(), true);
    for _ in 0..16 {
        receive(vec![0; 64]);
    }
    receive(vec![0; 3]); // Peer packet quota precedes shared capacity.
    let dequeued = command(&mut rx)?;
    let l = ledger(&dequeued)?;
    assert_eq!(l.pending.pair(), (16, 1024));
    drop(dequeued);
    receive(vec![1; 4096]); // Bytes still held by fifteen commands.
    tx.try_send(FabricCommand::FinishLane(source(5)))
        .map_err(|_| io::ErrorKind::InvalidData)?;
    receive(vec![2; 10]); // Peer credit available, inbox still full.
    drop(rx);
    assert_eq!(l.pending.pair(), (0, 0));
    receive(vec![3; 4096]); // Fully refunded. Only the closed inbox refuses.
    assert_eq!(l.peak.pair(), (16, 1024));
    check(
        &l,
        &[
            (Outcome::IngressPackets, 1, 3),
            (Outcome::IngressBytes, 1, 4096),
            (Outcome::InboxFull, 1, 10),
            (Outcome::InboxClosed, 1, 4096),
            (Outcome::Cancelled, 16, 1024),
        ],
    );
    assert_eq!(p.stats().rx_from_client_packets, 16);
    assert_eq!(p.stats().dropped_ingress_full, 3);
    Ok(())
}

struct Device(Option<io::ErrorKind>);
impl PacketDevice for Device {
    type Error = io::Error;
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }
    fn transmit(&mut self, _: &[u8]) -> io::Result<()> {
        self.0.map_or(Ok(()), |kind| Err(kind.into()))
    }
}

#[test]
fn only_a_complete_current_device_write_counts() -> io::Result<()> {
    let mut f = HubFabric::new(HubFabricMode::L3PerPeerTun)?;
    let (tx, mut rx) = mpsc::channel(8);
    let p = port(PacketLayer::Ip)?;
    let old = p.bundle_delivery(source(1), tx.clone(), true);
    let new = p.bundle_delivery(source(2), tx, true);
    old(vec![0; 17]);
    let stale = command(&mut rx)?;
    let first = ledger(&stale)?;
    new(vec![1; 18]);
    let missing = command(&mut rx)?;
    let l = ledger(&missing)?;
    settle(&mut f, missing, true)?;
    for (kind, n) in [
        (Some(io::ErrorKind::WouldBlock), 19),
        (Some(io::ErrorKind::WriteZero), 20),
        (None, 21),
    ] {
        f.attach_per_peer_device(source(2).peer_id, Box::new(Device(kind)))?;
        new(vec![2; n]);
        settle(&mut f, command(&mut rx)?, true)?;
    }
    settle(&mut f, stale, false)?;
    check(&first, &[(Outcome::Stale, 1, 17)]);
    check(
        &l,
        &[
            (Outcome::NativeMissing, 1, 18),
            (Outcome::NativeFull, 1, 19),
            (Outcome::NativeError, 1, 20),
            (Outcome::NativeWritten, 1, 21),
        ],
    );
    let stats = f.stats_snapshot().host_device;
    assert_eq!(
        (
            stats.written_packets,
            stats.backpressure_drops,
            stats.write_errors,
            stats.unattached_drops
        ),
        (1, 1, 1, 1)
    );
    let mut row = vec![];
    l.report_to(&mut row)?;
    let line = std::str::from_utf8(&row).map_err(io::Error::other)?;
    assert!(line.starts_with(&format!(
        "BOND_TERMINAL 7 {} 2 4 78 0 0 1 21 ",
        HubLaneId::PRIMARY.0
    )));
    assert_eq!(line.split_whitespace().count(), 10 + OUTCOMES * 2);
    Ok(())
}
