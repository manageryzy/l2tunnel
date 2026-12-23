//! Bounded virtual [`l2tunnel_device::PacketDevice`] port isolating each authenticated client session
//! from the shared multi-client L2/VXLAN/L3 server fabric.
//!
//! If one client stalls, the fabric drops at that client's bounded egress queue
//! (`try_send_to_client`) and increments its drop counter without ever blocking
//! other clients or the shared switch/router event loop.

use super::{
    FabricCommand, HubUdpStats, LaneKey,
    terminal::{Ledger, Outcome},
};
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_hub::PeerQuotas;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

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

// Credits live exactly as long as the queued payload, including on a
// closed receiver or an unsuccessful submission to the fabric owner.
pub(crate) struct QueuedPacket {
    pub(super) bytes: Vec<u8>,
    _byte_credit: Option<OwnedSemaphorePermit>,
}

impl QueuedPacket {
    fn new(bytes: Vec<u8>, limit: Option<&Arc<Semaphore>>) -> Option<Self> {
        let credit = match limit {
            Some(pool) => Some(
                Arc::clone(pool)
                    .try_acquire_many_owned(u32::try_from(bytes.len()).ok()?)
                    .ok()?,
            ),
            None => None,
        };
        Some(Self {
            bytes,
            _byte_credit: credit,
        })
    }
}

#[derive(Clone)]
struct IngressQuota {
    packets: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

/// Client-session-side handle implementing [`PacketDevice`].
pub struct VirtualPort {
    layer: PacketLayer,
    from_fabric: mpsc::Receiver<QueuedPacket>,
    batch: Vec<QueuedPacket>,
    to_fabric: mpsc::Sender<Vec<u8>>,
    counters: Arc<VirtualPortCounters>,
    ingress: Option<IngressQuota>,
}

/// Hub-fabric-side handle connected to one client's [`VirtualPort`].
pub struct FabricPortHandle {
    layer: PacketLayer,
    sender: FabricPortSender,
    from_client: mpsc::Receiver<Vec<u8>>,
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
            batch: Vec::new(),
            ingress: None,
            to_fabric,
            counters: Arc::clone(&counters),
        },
        FabricPortHandle {
            layer,
            sender: FabricPortSender {
                to_client,
                egress: Arc::clone(&counters),
                ingress: counters,
                bytes: None,
            },
            from_client,
        },
    ))
}

impl VirtualPort {
    /// Server queues use the peer's ceilings in each direction. The shared
    /// command inbox also needs a per-peer slot limit before submission.
    pub(super) fn for_peer(
        layer: PacketLayer,
        quotas: PeerQuotas,
    ) -> io::Result<(Self, FabricPortSender)> {
        let capacity = quotas.max_port_queue_packets.min(4096);
        let bytes = quotas.max_port_queue_bytes.min(Semaphore::MAX_PERMITS);
        let (mut port, mut handle) = virtual_port_pair(layer, capacity)?;
        handle.sender.bytes = Some(Arc::new(Semaphore::new(bytes)));
        port.ingress = Some(IngressQuota {
            packets: Arc::new(Semaphore::new(capacity)),
            bytes: Arc::new(Semaphore::new(bytes)),
        });
        Ok((port, handle.sender))
    }

    pub(super) fn ingress_occupancy(&self) -> (usize, usize) {
        let limit = self.to_fabric.max_capacity();
        (limit - self.to_fabric.capacity(), limit)
    }

    /// Wait for room on the dedicated client port. Drop the temporary
    /// permits before using the usual, metered delivery callback.
    pub(super) async fn wait_for_ingress(&self, count: usize) {
        drop(self.to_fabric.reserve_many(count).await);
    }

    pub(super) fn capacity(&self) -> usize {
        self.from_fabric.max_capacity()
    }

    pub(super) fn server_delivery(
        &self,
        source: LaneKey,
        tx: mpsc::Sender<FabricCommand>,
        stats: Option<Arc<HubUdpStats>>,
    ) -> impl Fn(Vec<u8>) + use<> {
        self.delivery(source, tx, stats, None)
    }

    pub(super) fn bundle_delivery(
        &self,
        source: LaneKey,
        tx: mpsc::Sender<FabricCommand>,
        metrics: bool,
    ) -> impl Fn(Vec<u8>) + use<> {
        let ledger = (metrics && self.layer == PacketLayer::Ip).then(|| Ledger::new(source));
        self.delivery(source, tx, None, ledger)
    }

    fn delivery(
        &self,
        source: LaneKey,
        tx: mpsc::Sender<FabricCommand>,
        stats: Option<Arc<HubUdpStats>>,
        ledger: Option<Arc<Ledger>>,
    ) -> impl Fn(Vec<u8>) + use<> {
        let quota = self.ingress.clone();
        let counters = Arc::clone(&self.counters);
        move |bytes| {
            let len = bytes.len();
            let reject = |reason| {
                if reason != Outcome::InboxClosed {
                    counters
                        .dropped_ingress_full
                        .fetch_add(1, Ordering::Relaxed);
                }
                if let Some(ledger) = &ledger {
                    ledger.reject(reason, len as u64);
                }
            };
            let Some((quota, slot)) = quota.as_ref().and_then(|q| {
                Arc::clone(&q.packets)
                    .try_acquire_owned()
                    .ok()
                    .map(|s| (q, s))
            }) else {
                reject(Outcome::IngressPackets);
                return;
            };
            let Some(packet) = QueuedPacket::new(bytes, Some(&quota.bytes)) else {
                reject(Outcome::IngressBytes);
                return;
            };
            let permit = match tx.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(_)) => return reject(Outcome::InboxFull),
                Err(mpsc::error::TrySendError::Closed(_)) => return reject(Outcome::InboxClosed),
            };
            permit.send(FabricCommand::ClientPacket {
                source,
                packet,
                _slot: slot,
                terminal: ledger.as_ref().map(|l| l.admit(len as u64)),
            });
            counters.accept(len);
            if let Some(ref udp) = stats {
                udp.rx_forwarded_to_fabric.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn client_delivery(&self) -> impl Fn(Vec<u8>) + use<> {
        let tx = self.to_fabric.clone();
        let counters = Arc::clone(&self.counters);
        move |packet| {
            let len = packet.len();
            let _ = counters.submit_ingress(&tx, packet, len);
        }
    }

    pub(super) fn counters(&self) -> Arc<VirtualPortCounters> {
        Arc::clone(&self.counters)
    }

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
        self.from_fabric.recv().await.map(|packet| packet.bytes)
    }

    /// Nonblocking drain of an already-queued packet from the hub fabric (for batching).
    pub fn try_recv_from_fabric(&mut self) -> Option<Vec<u8>> {
        self.from_fabric.try_recv().ok().map(|packet| packet.bytes)
    }

    /// Async batch receive of up to `limit` packets dispatched from the hub fabric.
    pub async fn recv_many_from_fabric(&mut self, buf: &mut Vec<Vec<u8>>, limit: usize) -> usize {
        let count = self.from_fabric.recv_many(&mut self.batch, limit).await;
        buf.extend(self.batch.drain(..).map(|packet| packet.bytes));
        count
    }

    /// Nonblocking enqueue of a packet received from the client into the hub fabric.
    pub fn try_send_to_fabric(&self, packet: Vec<u8>) -> bool {
        let len = packet.len();
        self.counters
            .submit_ingress(&self.to_fabric, packet, len)
            .is_ok()
    }
}

impl VirtualPortCounters {
    fn accept(&self, len: usize) {
        self.rx_from_client_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_from_client_bytes
            .fetch_add(len as u64, Ordering::Relaxed);
    }

    fn submit_ingress<T>(&self, tx: &mpsc::Sender<T>, packet: T, len: usize) -> io::Result<()> {
        match tx.try_send(packet) {
            Ok(()) => {
                self.accept(len);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped_ingress_full.fetch_add(1, Ordering::Relaxed);
                Err(io::ErrorKind::WouldBlock.into())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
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
            Ok(QueuedPacket { bytes: packet, .. }) => {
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
        self.counters
            .submit_ingress(&self.to_fabric, packet.to_vec(), packet.len())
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
            sender: FabricPortSender {
                ingress: downlink.sender.ingress,
                ..uplink.sender
            },
            from_client: downlink.from_client,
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
        self.sender.try_send(packet)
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
        self.sender.clone()
    }

    /// Observe atomic port counters.
    pub fn stats(&self) -> VirtualPortStats {
        self.sender.stats()
    }
}

/// Cloneable nonblocking drop-tail sender from the fabric to one client session.
#[derive(Clone)]
pub struct FabricPortSender {
    to_client: mpsc::Sender<QueuedPacket>,
    egress: Arc<VirtualPortCounters>,
    ingress: Arc<VirtualPortCounters>,
    bytes: Option<Arc<Semaphore>>,
}

/// Outcome at the destination queue, before any device or socket write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PortAdmission {
    Accepted,
    Full,
    ByteLimit,
    Closed,
    Unavailable,
}

impl FabricPortSender {
    /// Enqueue `packet` to the client without blocking. Only a full queue
    /// or an exhausted byte budget counts as congestion.
    pub fn try_send(&self, packet: Vec<u8>) -> bool {
        self.try_send_outcome(packet) == PortAdmission::Accepted
    }

    pub(super) fn try_send_outcome(&self, packet: Vec<u8>) -> PortAdmission {
        let len = packet.len();
        let Some(packet) = QueuedPacket::new(packet, self.bytes.as_ref()) else {
            self.egress
                .dropped_egress_full
                .fetch_add(1, Ordering::Relaxed);
            return PortAdmission::ByteLimit;
        };
        match self.to_client.try_send(packet) {
            Ok(()) => {
                self.egress
                    .tx_to_client_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.egress
                    .tx_to_client_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
                PortAdmission::Accepted
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.egress
                    .dropped_egress_full
                    .fetch_add(1, Ordering::Relaxed);
                PortAdmission::Full
            }
            Err(mpsc::error::TrySendError::Closed(_)) => PortAdmission::Closed,
        }
    }

    /// Follow the actual receiving half when two directional ports are paired.
    pub fn stats(&self) -> VirtualPortStats {
        let mut stats = self.egress.snapshot();
        if !Arc::ptr_eq(&self.ingress, &self.egress) {
            let inbound = self.ingress.snapshot();
            stats.rx_from_client_packets = inbound.rx_from_client_packets;
            stats.rx_from_client_bytes = inbound.rx_from_client_bytes;
            stats.dropped_ingress_full = inbound.dropped_ingress_full;
        }
        stats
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

#[cfg(test)]
mod pressure;
