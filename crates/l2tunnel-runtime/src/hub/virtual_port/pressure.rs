use super::*;
use l2tunnel_hub::{HubLaneId, HubPeerId};

fn source(id: u32) -> LaneKey {
    LaneKey {
        peer_id: HubPeerId(id),
        lane_id: HubLaneId::PRIMARY,
        generation: 1,
    }
}

fn peer() -> io::Result<(VirtualPort, FabricPortSender)> {
    VirtualPort::for_peer(
        PacketLayer::Ip,
        PeerQuotas {
            max_port_queue_packets: 16,
            max_port_queue_bytes: 4096,
            ..PeerQuotas::default()
        },
    )
}

#[test]
fn packet_quota_is_a_ceiling() -> io::Result<()> {
    let (_port, sender) = peer()?;
    for _ in 0..16 {
        assert!(sender.try_send(vec![1; 64]));
    }
    assert!(!sender.try_send(vec![2; 64]));
    assert_eq!(sender.stats().dropped_egress_full, 1);
    Ok(())
}

#[tokio::test]
async fn bytes_return_on_all_receive_paths() -> io::Result<()> {
    let (mut port, tx) = peer()?;
    assert!(!tx.try_send(vec![0; 4097]));
    assert!(tx.try_send(vec![1; 4096]));
    assert!(!tx.clone().try_send(vec![0]));
    assert_eq!(port.try_recv_from_fabric(), Some(vec![1; 4096]));
    assert!(tx.try_send(vec![2; 4096]));
    assert_eq!(port.recv_from_fabric().await, Some(vec![2; 4096]));
    assert!(tx.try_send(vec![3; 4096]));
    assert!(port.receive(&mut [0; 40]).is_err());
    assert!(tx.try_send(vec![4; 4095]));
    assert!(tx.try_send(vec![5]));
    let mut batch = vec![vec![9]];
    assert_eq!(port.recv_many_from_fabric(&mut batch, 2).await, 2);
    assert_eq!(batch, [vec![9], vec![4; 4095], vec![5]]);
    assert!(tx.try_send(vec![6; 4096]));
    assert_eq!(tx.stats().tx_to_client_bytes, 5 * 4096);
    assert_eq!(tx.stats().dropped_egress_full, 2);
    Ok(())
}

#[test]
fn saturated_peer_cannot_fill_the_shared_inbox() -> io::Result<()> {
    let (a, _) = peer()?;
    let (b, _) = peer()?;
    let (tx, mut rx) = mpsc::channel(32);
    let alice = a.server_delivery(source(1), tx.clone(), None);
    let bob = b.server_delivery(source(2), tx, None);
    for _ in 0..17 {
        alice(vec![1; 64]);
    }
    bob(vec![2; 4096]);
    bob(vec![3]);
    assert_eq!(rx.len(), 17);
    for _ in 0..16 {
        assert!(matches!(
            rx.try_recv(),
            Ok(FabricCommand::ClientPacket {
                source: LaneKey {
                    peer_id: HubPeerId(1),
                    ..
                },
                ..
            })
        ));
    }
    assert!(matches!(
        rx.try_recv(),
        Ok(FabricCommand::ClientPacket {
            source: LaneKey {
                peer_id: HubPeerId(2),
                ..
            },
            ..
        })
    ));
    alice(vec![1; 4096]);
    bob(vec![2; 4096]);
    assert_eq!(rx.len(), 2);
    assert_eq!(a.stats().dropped_ingress_full, 1);
    assert_eq!(b.stats().dropped_ingress_full, 1);
    Ok(())
}

#[test]
fn packet_device_reports_backpressure_and_disconnection() -> io::Result<()> {
    let (mut port, handle) = virtual_port_pair(PacketLayer::Ip, 16)?;
    for _ in 0..16 {
        port.transmit(&[0; 64])?;
    }
    assert_eq!(
        port.transmit(&[0; 64]).err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    drop(handle);
    assert_eq!(
        port.transmit(&[0; 64]).err().map(|e| e.kind()),
        Some(io::ErrorKind::BrokenPipe)
    );
    assert_eq!(port.stats().dropped_ingress_full, 1);
    Ok(())
}

#[test]
fn paired_counters_follow_the_active_halves() -> io::Result<()> {
    let (mut up, uplink) = virtual_port_pair(PacketLayer::Ip, 16)?;
    let (down, downlink) = virtual_port_pair(PacketLayer::Ip, 16)?;
    let mut paired = FabricPortHandle::combine_paired(uplink, downlink)?;
    let sender = paired.sender_clone();
    let receive = down.client_delivery();
    assert!(sender.try_send(vec![1; 24]));
    assert_eq!(up.try_recv_from_fabric(), Some(vec![1; 24]));
    for _ in 0..17 {
        receive(vec![2; 65]);
    }
    assert_eq!(paired.try_recv_from_client()?, Some(vec![2; 65]));
    assert_eq!(paired.stats(), sender.stats());
    assert_eq!(
        paired.stats(),
        VirtualPortStats {
            tx_to_client_packets: 1,
            tx_to_client_bytes: 24,
            rx_from_client_packets: 16,
            rx_from_client_bytes: 16 * 65,
            dropped_ingress_full: 1,
            dropped_egress_full: 0,
        }
    );
    Ok(())
}

#[test]
fn rejected_and_cancelled_commands_refund_both_credits() -> io::Result<()> {
    let (port, sender) = peer()?;
    let (tx, mut rx) = mpsc::channel(1);
    let receive = port.server_delivery(source(1), tx.clone(), None);
    let other = port.server_delivery(source(1), tx, None);
    receive(vec![1]);
    for _ in 0..20 {
        other(vec![2; 4095]);
    }
    assert!(rx.try_recv().is_ok());
    other(vec![3; 4096]);
    assert!(sender.try_send(vec![4; 4096]));
    drop(rx);
    receive(vec![5; 4096]);
    let quota = port.ingress.as_ref().ok_or(io::ErrorKind::InvalidData)?;
    assert_eq!(quota.packets.available_permits(), 16);
    assert_eq!(quota.bytes.available_permits(), 4096);
    assert_eq!(port.stats().dropped_ingress_full, 20);
    assert_eq!(port.stats().rx_from_client_bytes, 4097);
    drop(port);
    assert!(!sender.try_send(vec![6; 4096]));
    assert_eq!(sender.stats().dropped_egress_full, 0);
    Ok(())
}

#[test]
fn meters_count_only_admitted_payload_and_do_not_accumulate_on_read() -> io::Result<()> {
    use crate::hub::{HubSessionPipeline, session_runner::SharedPeerTelemetry};
    let mut pipeline = HubSessionPipeline::new_with_role(PacketLayer::Ip, None, 0, false, 0)?;
    let (port, _) = peer()?;
    let _telemetry = SharedPeerTelemetry::for_port(&mut pipeline, &port);
    let (tx, mut rx) = mpsc::channel(1);
    let receive = port.server_delivery(source(1), tx, None);
    receive(vec![1; 4096]);
    receive(vec![2]);
    let first = pipeline.metrics();
    assert_eq!(
        (first.rx_packets, first.rx_bytes, first.rx_drops),
        (1, 4096, 1)
    );
    assert!(rx.try_recv().is_ok());
    receive(vec![3; 64]);
    let second = pipeline.metrics();
    assert_eq!(
        (second.rx_packets, second.rx_bytes, second.rx_drops),
        (2, 4160, 1)
    );
    Ok(())
}
