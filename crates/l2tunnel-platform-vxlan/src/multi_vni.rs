//! Shared single-socket multi-VNI UDP VXLAN host adapter (RFC 7348).
//!
//! Lifts the single-domain limitation of [`crate::vtep::VxlanVtepDevice`] so a
//! multi-client hub server can share one UDP/4789 underlay socket across up to
//! 4096 distinct isolated VNIs simultaneously, demultiplexing incoming VXLAN
//! datagrams by `(source_vtep_ip, vni)` and encapsulating egress Ethernet frames
//! with each domain's server-enforced VNI.

use crate::{MAX_FRAME_BYTES, invalid};
use l2tunnel_vxlan::vtep::{DomainId, PeerId as VtepPeerId};
use l2tunnel_vxlan::{HEADER_LEN, Vni, decode, encode};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// Decoded and peer-authorized VXLAN frame received from the underlay UDP socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiVniIngress {
    /// Authorized bridge domain matching `vni`.
    pub domain: DomainId,
    /// Validated 24-bit VNI.
    pub vni: Vni,
    /// Authorized remote VTEP peer ID.
    pub peer: VtepPeerId,
    /// Actual UDP source address observed.
    pub remote_addr: SocketAddr,
    /// Complete inner Ethernet frame bytes.
    pub frame: Vec<u8>,
}

/// Saturating counters for [`MultiVniVtepHost`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MultiVniHostStats {
    /// Raw UDP datagrams read from socket.
    pub rx_datagrams: u64,
    /// Authorized VXLAN frames delivered to switch fabric.
    pub rx_accepted: u64,
    /// Datagrams dropped for unknown/unauthorized VNI.
    pub rx_dropped_vni: u64,
    /// Datagrams dropped for unauthorized remote VTEP IP.
    pub rx_dropped_peer: u64,
    /// Datagrams dropped for malformed VXLAN header or oversize.
    pub rx_dropped_malformed: u64,
    /// Encapsulated VXLAN datagrams sent.
    pub tx_datagrams: u64,
    /// Transmit errors or unknown peer/domain drops.
    pub tx_errors: u64,
}

/// Shared nonblocking UDP/4789 host adapter serving multiple isolated VNIs.
pub struct MultiVniVtepHost {
    socket: UdpSocket,
    local_addr: SocketAddr,
    max_frame_bytes: usize,
    vni_to_domain: BTreeMap<Vni, DomainId>,
    domain_to_vni: BTreeMap<DomainId, Vni>,
    peers_by_id: BTreeMap<VtepPeerId, SocketAddr>,
    domain_peers: BTreeMap<DomainId, BTreeSet<VtepPeerId>>,
    ip_to_peers: BTreeMap<IpAddr, Vec<VtepPeerId>>,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    stats: MultiVniHostStats,
}

impl MultiVniVtepHost {
    /// Bind an unconnected nonblocking UDP socket for shared multi-VNI VXLAN I/O.
    pub fn bind(bind_addr: SocketAddr, max_frame_bytes: usize) -> io::Result<Self> {
        if !(14..=MAX_FRAME_BYTES).contains(&max_frame_bytes) {
            return Err(invalid("invalid multi-VNI max_frame_bytes"));
        }
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;
        let cap = max_frame_bytes
            .checked_add(HEADER_LEN)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("VXLAN buffer overflow"))?;
        Ok(Self {
            socket,
            local_addr,
            max_frame_bytes,
            vni_to_domain: BTreeMap::new(),
            domain_to_vni: BTreeMap::new(),
            peers_by_id: BTreeMap::new(),
            domain_peers: BTreeMap::new(),
            ip_to_peers: BTreeMap::new(),
            rx_buf: vec![0u8; cap],
            tx_buf: vec![0u8; max_frame_bytes + HEADER_LEN],
            stats: MultiVniHostStats::default(),
        })
    }

    /// Actual local bound socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Authorize a `(DomainId, Vni)` mapping on this shared socket.
    pub fn register_domain(&mut self, domain: DomainId, vni: Vni) -> io::Result<()> {
        if self.vni_to_domain.contains_key(&vni) || self.domain_to_vni.contains_key(&domain) {
            return Err(invalid("duplicate VNI or domain on multi-VNI host"));
        }
        self.vni_to_domain.insert(vni, domain);
        self.domain_to_vni.insert(domain, vni);
        self.domain_peers.entry(domain).or_default();
        Ok(())
    }

    /// Authorize an external VTEP endpoint `addr` as `peer` on `domain`.
    pub fn register_peer(
        &mut self,
        domain: DomainId,
        peer: VtepPeerId,
        addr: SocketAddr,
    ) -> io::Result<()> {
        let commit = self.prepare_peer(domain, peer, addr)?;
        commit();
        Ok(())
    }

    /// Check a remote endpoint against either the proposed bind address
    /// or the actual socket, and any address already assigned to this peer.
    pub fn validate_peer_address(
        local: SocketAddr,
        addr: SocketAddr,
        previous: Option<SocketAddr>,
    ) -> io::Result<()> {
        if addr == local || addr.port() == 0 || addr.ip().is_unspecified() {
            return Err(invalid("invalid or self-loop VTEP peer address"));
        }
        if addr.is_ipv6() != local.is_ipv6() {
            return Err(invalid("VTEP peer address family mismatch"));
        }
        if let Some(existing) = previous
            && existing != addr
        {
            return Err(invalid("conflicting address for VTEP peer ID"));
        }
        Ok(())
    }

    /// Reserve exclusive access until the caller has attached the switch port.
    /// Dropping the returned commit leaves every registration unchanged.
    pub fn prepare_peer(
        &mut self,
        domain: DomainId,
        peer: VtepPeerId,
        addr: SocketAddr,
    ) -> io::Result<impl FnOnce() + '_> {
        if !self.domain_to_vni.contains_key(&domain) {
            return Err(invalid("unknown domain for VTEP peer"));
        }
        Self::validate_peer_address(self.local_addr, addr, self.peers_by_id.get(&peer).copied())?;
        Ok(move || {
            self.peers_by_id.insert(peer, addr);
            self.domain_peers.entry(domain).or_default().insert(peer);
            let list = self.ip_to_peers.entry(addr.ip()).or_default();
            if !list.contains(&peer) {
                list.push(peer);
            }
        })
    }

    /// Try to receive and validate one VXLAN datagram without blocking.
    pub fn try_recv(&mut self) -> io::Result<Option<MultiVniIngress>> {
        let (len, src) = match self.socket.recv_from(&mut self.rx_buf) {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };
        self.stats.rx_datagrams = self.stats.rx_datagrams.saturating_add(1);
        if len > self.max_frame_bytes + HEADER_LEN {
            self.stats.rx_dropped_malformed = self.stats.rx_dropped_malformed.saturating_add(1);
            return Ok(None);
        }
        let Ok(pkt) = decode(&self.rx_buf[..len], self.max_frame_bytes) else {
            self.stats.rx_dropped_malformed = self.stats.rx_dropped_malformed.saturating_add(1);
            return Ok(None);
        };
        let Some(&domain) = self.vni_to_domain.get(&pkt.vni) else {
            self.stats.rx_dropped_vni = self.stats.rx_dropped_vni.saturating_add(1);
            return Ok(None);
        };
        let authorized_peer = self.match_authorized_peer(domain, src);
        let Some(peer) = authorized_peer else {
            self.stats.rx_dropped_peer = self.stats.rx_dropped_peer.saturating_add(1);
            return Ok(None);
        };
        self.stats.rx_accepted = self.stats.rx_accepted.saturating_add(1);
        Ok(Some(MultiVniIngress {
            domain,
            vni: pkt.vni,
            peer,
            remote_addr: src,
            frame: pkt.ethernet.to_vec(),
        }))
    }

    /// Encapsulate an Ethernet frame with `vni` and transmit to authorized `peer`.
    pub fn send_to_peer(&mut self, vni: Vni, peer: VtepPeerId, frame: &[u8]) -> io::Result<usize> {
        let Some(&domain) = self.vni_to_domain.get(&vni) else {
            self.stats.tx_errors = self.stats.tx_errors.saturating_add(1);
            return Err(invalid("unauthorized VNI on multi-VNI send"));
        };
        let allowed = self
            .domain_peers
            .get(&domain)
            .is_some_and(|set| set.contains(&peer));
        let Some(&addr) = allowed.then(|| self.peers_by_id.get(&peer)).flatten() else {
            self.stats.tx_errors = self.stats.tx_errors.saturating_add(1);
            return Err(invalid("peer not authorized on VNI domain"));
        };
        if frame.len() > self.max_frame_bytes {
            self.stats.tx_errors = self.stats.tx_errors.saturating_add(1);
            return Err(invalid("frame exceeds multi-VNI host MTU"));
        }
        let encoded_len =
            encode(vni, frame, &mut self.tx_buf).map_err(|_| invalid("VXLAN encode failed"))?;
        let sent = self.socket.send_to(&self.tx_buf[..encoded_len], addr)?;
        self.stats.tx_datagrams = self.stats.tx_datagrams.saturating_add(1);
        Ok(sent)
    }

    /// Observe saturating multi-VNI host counters.
    pub const fn stats(&self) -> MultiVniHostStats {
        self.stats
    }

    fn match_authorized_peer(&self, domain: DomainId, src: SocketAddr) -> Option<VtepPeerId> {
        let allowed = self.domain_peers.get(&domain)?;
        let candidates = self.ip_to_peers.get(&src.ip())?;
        // 1. Exact SocketAddr match inside `domain` wins immediately.
        for &peer in candidates {
            if allowed.contains(&peer) && self.peers_by_id.get(&peer) == Some(&src) {
                return Some(peer);
            }
        }
        // 2. Reject if `src` is the exact registered endpoint of a peer NOT authorized for `domain`
        //    (e.g. a loopback peer on Domain 10 attempting to spoof Domain 20).
        if candidates
            .iter()
            .any(|peer| !allowed.contains(peer) && self.peers_by_id.get(peer) == Some(&src))
        {
            return None;
        }
        // 3. RFC 7348 §5 allows VTEPs (including Linux kernel VXLAN) to transmit from an
        //    ephemeral source port. Allow IP-only match when exactly one peer at `src.ip()`
        //    is authorized for this VNI `domain`.
        let mut matched: Option<VtepPeerId> = None;
        for &peer in candidates {
            if allowed.contains(&peer) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(peer);
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_socket_demultiplexes_two_isolated_vnis() -> io::Result<()> {
        let mut hub =
            MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
        let mut peer_a =
            MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
        let mut peer_b =
            MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;

        let vni10 = Vni::new(10010).map_err(|_| invalid("vni"))?;
        let vni20 = Vni::new(20020).map_err(|_| invalid("vni"))?;
        hub.register_domain(DomainId(10), vni10)?;
        hub.register_domain(DomainId(20), vni20)?;
        hub.register_peer(DomainId(10), VtepPeerId(1), peer_a.local_addr())?;
        hub.register_peer(DomainId(20), VtepPeerId(2), peer_b.local_addr())?;

        peer_a.register_domain(DomainId(10), vni10)?;
        peer_a.register_peer(DomainId(10), VtepPeerId(99), hub.local_addr())?;
        peer_b.register_domain(DomainId(20), vni20)?;
        peer_b.register_peer(DomainId(20), VtepPeerId(99), hub.local_addr())?;

        let frame_a = vec![0xaa; 64];
        let frame_b = vec![0xbb; 64];
        peer_a.send_to_peer(vni10, VtepPeerId(99), &frame_a)?;
        peer_b.send_to_peer(vni20, VtepPeerId(99), &frame_b)?;

        let mut received = Vec::new();
        for _ in 0..10 {
            if let Some(msg) = hub.try_recv()? {
                received.push(msg);
                if received.len() == 2 {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(received.len(), 2);
        assert!(
            received
                .iter()
                .any(|m| m.vni == vni10 && m.peer == VtepPeerId(1) && m.frame == frame_a)
        );
        assert!(
            received
                .iter()
                .any(|m| m.vni == vni20 && m.peer == VtepPeerId(2) && m.frame == frame_b)
        );

        // Peer A cannot send into VNI 20020 (dropped as unauthorized peer on domain 20).
        let mut raw_bad = vec![0u8; 64 + HEADER_LEN];
        let n = encode(vni20, &frame_a, &mut raw_bad).map_err(|_| invalid("enc"))?;
        peer_a.socket.send_to(&raw_bad[..n], hub.local_addr())?;
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(hub.try_recv()?.is_none());
        assert_eq!(hub.stats().rx_dropped_peer, 1);
        Ok(())
    }

    #[test]
    fn shared_vtep_ip_across_two_vnis_accepts_rfc7348_ephemeral_source_port() -> io::Result<()> {
        let mut hub =
            MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
        let hub_addr = hub.local_addr();
        let vni10 = Vni::new(10010).map_err(|e| io::Error::other(format!("{e:?}")))?;
        let vni20 = Vni::new(20020).map_err(|e| io::Error::other(format!("{e:?}")))?;
        hub.register_domain(DomainId(10), vni10)?;
        hub.register_domain(DomainId(20), vni20)?;
        // One external host IP (127.0.0.1:4789) serving both VNI 10010 and VNI 20020.
        let ext_fixed: SocketAddr = "127.0.0.1:4789".parse().map_err(io::Error::other)?;
        hub.register_peer(DomainId(10), VtepPeerId(101), ext_fixed)?;
        hub.register_peer(DomainId(20), VtepPeerId(202), ext_fixed)?;

        // Ephemeral UDP source port (RFC 7348 §5, as Linux kernel vxlan does) -> accepted on VNI 10010!
        let eph = UdpSocket::bind("127.0.0.1:0")?;
        let mut wire = [0u8; 128];
        let frame = [0x22u8; 64];
        let n = encode(vni10, &frame, &mut wire).map_err(|e| io::Error::other(format!("{e:?}")))?;
        eph.send_to(&wire[..n], hub_addr)?;
        std::thread::sleep(std::time::Duration::from_millis(10));
        let got = hub
            .try_recv()?
            .ok_or_else(|| io::Error::other("missed ephemeral-port VXLAN datagram"))?;
        assert_eq!(got.domain, DomainId(10));
        assert_eq!(got.peer, VtepPeerId(101));
        assert_eq!(got.frame, frame);
        Ok(())
    }
}
