//! Bounded virtual [`l2tunnel_device::PacketDevice`] port isolating each authenticated client session
//! from the shared multi-client L2/VXLAN/L3 server fabric.
//!
//! If one client stalls, the fabric drops at that client's bounded egress queue
//! (`try_send_to_client`) and increments its drop counter without ever blocking
//! other clients or the shared switch/router event loop.

use l2tunnel_device::{PacketDevice, PacketLayer};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

/// Shared atomic statistics for one virtual port.
#[derive(Debug, Default)]
pub struct VirtualPortCounters {
    /// Packets delivered from client session into the hub fabric.
    pub rx_from_client_packets: AtomicU64,
    /// Bytes delivered from client session into the hub fabric.
    pub rx_from_client_bytes: AtomicU64,
    /// Packets enqueued from the hub fabric toward the client session.
    pub tx_to_client_packets: AtomicU64,
    /// Bytes enqueued from the hub fabric toward the client session.
    pub tx_to_client_bytes: AtomicU64,
    /// Packets dropped because the client's egress queue was full (backpressure isolation).
    pub dropped_egress_full: AtomicU64,
    /// Packets dropped because the hub fabric's ingress queue was full.
    pub dropped_ingress_full: AtomicU64,
}

/// Snapshot of [`VirtualPortCounters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtualPortStats {
    /// Packets delivered from client session into the hub fabric.
    pub rx_from_client_packets: u64,
    /// Bytes delivered from client session into the hub fabric.
    pub rx_from_client_bytes: u64,
    /// Packets enqueued from the hub fabric toward the client session.
    pub tx_to_client_packets: u64,
    /// Bytes enqueued from the hub fabric toward the client session.
    pub tx_to_client_bytes: u64,
    /// Packets dropped because the client's egress queue was full.
    pub dropped_egress_full: u64,
    /// Packets dropped because the hub fabric's ingress queue was full.
    pub dropped_ingress_full: u64,
}

impl VirtualPortCounters {
    /// Capture an atomic snapshot.
    pub fn snapshot(&self) -> VirtualPortStats {
        VirtualPortStats {
            rx_from_client_packets: self.rx_from_client_packets.load(Ordering::Relaxed),
            rx_from_client_bytes: self.rx_from_client_bytes.load(Ordering::Relaxed),
            tx_to_client_packets: self.tx_to_client_packets.load(Ordering::Relaxed),
            tx_to_client_bytes: self.tx_to_client_bytes.load(Ordering::Relaxed),
            dropped_egress_full: self.dropped_egress_full.load(Ordering::Relaxed),
            dropped_ingress_full: self.dropped_ingress_full.load(Ordering::Relaxed),
        }
    }
}

/// Client-session-side handle implementing [`PacketDevice`].
pub struct VirtualPort {
    layer: PacketLayer,
    from_fabric: mpsc::Receiver<Vec<u8>>,
    to_fabric: mpsc::Sender<Vec<u8>>,
    counters: Arc<VirtualPortCounters>,
}

/// Hub-fabric-side handle connected to one client's [`VirtualPort`].
pub struct FabricPortHandle {
    layer: PacketLayer,
    to_client: mpsc::Sender<Vec<u8>>,
    from_client: mpsc::Receiver<Vec<u8>>,
    counters: Arc<VirtualPortCounters>,
}

/// Create a bounded `VirtualPort` <-> `FabricPortHandle` pair (`capacity` in `16..=4096`).
pub fn virtual_port_pair(
    layer: PacketLayer,
    capacity: usize,
) -> io::Result<(VirtualPort, FabricPortHandle)> {
    if !(16..=4096).contains(&capacity) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "virtual port queue capacity must be within 16..=4096",
        ));
    }
    let (to_client, from_fabric) = mpsc::channel(capacity);
    let (to_fabric, from_client) = mpsc::channel(capacity);
    let counters = Arc::new(VirtualPortCounters::default());
    Ok((
        VirtualPort {
            layer,
            from_fabric,
            to_fabric,
            counters: Arc::clone(&counters),
        },
        FabricPortHandle {
            layer,
            to_client,
            from_client,
            counters,
        },
    ))
}

impl VirtualPort {
    /// Observe port counters.
    pub fn stats(&self) -> VirtualPortStats {
        self.counters.snapshot()
    }

    /// Clone the bounded `to_fabric` sender for cancel-safe split reader/writer tasks.
    pub fn to_fabric_sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.to_fabric.clone()
    }

    /// Async receive of the next packet dispatched from the hub fabric to this client.
    pub async fn recv_from_fabric(&mut self) -> Option<Vec<u8>> {
        self.from_fabric.recv().await
    }

    /// Nonblocking drain of an already-queued packet from the hub fabric (for batching).
    pub fn try_recv_from_fabric(&mut self) -> Option<Vec<u8>> {
        self.from_fabric.try_recv().ok()
    }

    /// Async batch receive of up to `limit` packets dispatched from the hub fabric.
    pub async fn recv_many_from_fabric(&mut self, buf: &mut Vec<Vec<u8>>, limit: usize) -> usize {
        self.from_fabric.recv_many(buf, limit).await
    }

    /// Nonblocking enqueue of a packet received from the client into the hub fabric.
    pub fn try_send_to_fabric(&self, packet: Vec<u8>) -> bool {
        let len = packet.len() as u64;
        match self.to_fabric.try_send(packet) {
            Ok(()) => {
                self.counters
                    .rx_from_client_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.counters
                    .rx_from_client_bytes
                    .fetch_add(len, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.counters
                    .dropped_ingress_full
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

impl PacketDevice for VirtualPort {
    type Error = io::Error;

    fn layer(&self) -> PacketLayer {
        self.layer
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        match self.from_fabric.try_recv() {
            Ok(packet) => {
                if packet.len() > buffer.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "virtual port packet exceeds caller buffer",
                    ));
                }
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(Some(packet.len()))
            }
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hub fabric disconnected",
            )),
        }
    }

    fn transmit(&mut self, packet: &[u8]) -> Result<(), Self::Error> {
        let _ = self.try_send_to_fabric(packet.to_vec());
        Ok(())
    }
}

impl FabricPortHandle {
    /// Combine an uplink lane's outbound sender with a downlink lane's inbound receiver into one
    /// logical peer [`FabricPortHandle`] for opt-in paired two-connection Hub clients.
    pub fn combine_paired(uplink: Self, downlink: Self) -> io::Result<Self> {
        if uplink.layer != downlink.layer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "paired uplink and downlink virtual ports have mismatched packet layers",
            ));
        }
        Ok(Self {
            layer: uplink.layer,
            to_client: uplink.to_client,
            from_client: downlink.from_client,
            counters: uplink.counters,
        })
    }

    /// Layer of packets carried on this port.
    pub const fn layer(&self) -> PacketLayer {
        self.layer
    }

    /// Nonblocking drop-tail delivery from the hub fabric to this client session.
    ///
    /// Never awaits; if the client is stalled, the packet is dropped and counted.
    pub fn try_send_to_client(&self, packet: Vec<u8>) -> bool {
        let len = packet.len() as u64;
        match self.to_client.try_send(packet) {
            Ok(()) => {
                self.counters
                    .tx_to_client_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.counters
                    .tx_to_client_bytes
                    .fetch_add(len, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.counters
                    .dropped_egress_full
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Nonblocking poll for a packet sent by the client session into the fabric.
    pub fn try_recv_from_client(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        match self.from_client.try_recv() {
            Ok(pkt) => Ok(Some(pkt)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client session closed",
            )),
        }
    }

    /// Async receive of the next packet sent by the client session.
    pub async fn recv_from_client(&mut self) -> Option<Vec<u8>> {
        self.from_client.recv().await
    }

    /// Async batch receive of up to `limit` packets sent by the client session.
    pub async fn recv_many_from_client(&mut self, buf: &mut Vec<Vec<u8>>, limit: usize) -> usize {
        self.from_client.recv_many(buf, limit).await
    }

    /// Clone a lightweight drop-tail sender for multi-consumer fabric dispatch.
    pub fn sender_clone(&self) -> FabricPortSender {
        FabricPortSender {
            to_client: self.to_client.clone(),
            counters: Arc::clone(&self.counters),
        }
    }

    /// Observe atomic port counters.
    pub fn stats(&self) -> VirtualPortStats {
        self.counters.snapshot()
    }
}

/// Cloneable nonblocking drop-tail sender from the fabric to one client session.
#[derive(Clone)]
pub struct FabricPortSender {
    to_client: mpsc::Sender<Vec<u8>>,
    counters: Arc<VirtualPortCounters>,
}

impl FabricPortSender {
    /// Enqueue `packet` to the client without blocking; drops tail on congestion.
    pub fn try_send(&self, packet: Vec<u8>) -> bool {
        let len = packet.len() as u64;
        match self.to_client.try_send(packet) {
            Ok(()) => {
                self.counters
                    .tx_to_client_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.counters
                    .tx_to_client_bytes
                    .fetch_add(len, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.counters
                    .dropped_egress_full
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Observe atomic port counters.
    pub fn stats(&self) -> VirtualPortStats {
        self.counters.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_client_drops_at_own_port_without_blocking_fabric() -> io::Result<()> {
        let (mut port, handle) = virtual_port_pair(PacketLayer::Ethernet, 16)?;
        for i in 0..16u8 {
            assert!(handle.try_send_to_client(vec![i; 64]));
        }
        // 17th packet drops nonblockingly rather than stalling the fabric.
        assert!(!handle.try_send_to_client(vec![99; 64]));
        assert_eq!(handle.stats().tx_to_client_packets, 16);
        assert_eq!(handle.stats().dropped_egress_full, 1);

        let mut buf = [0u8; 128];
        let n = port.receive(&mut buf)?;
        assert_eq!(n, Some(64));
        assert_eq!(buf[0], 0);
        Ok(())
    }
}
