//! Pure-Rust QUIC UDP wire-defense wrappers (`AsyncUdpSocket`) and client port
//! selection helpers (`sport <= dport`).
//!
//! Preserves maintained Quinn TLS 1.3, `TunnelBbr`, raw RFC 9221 `DATAGRAM`, and
//! connection migration while implementing:
//! - [`QuicWireDefense::DummyPrelude`]: emits one non-QUIC random prelude datagram
//!   (`first_byte & 0xC0 == 0x00`) per destination 4-tuple (60 s TTL, naturally
//!   re-firing after NAT migration) before the first QUIC Initial; the server
//!   silently strips prelude datagrams before Quinn.
//! - [`QuicWireDefense::KeyedObfs`] (keyed per-datagram ChaCha20 XOR via
//!   [`l2tunnel_security::udp_obfs::UdpObfs`]): masks every QUIC packet including
//!   Initial / version headers into uniform-entropy UDP datagrams.
//! - [`QuicWireDefense::StunPrelude`]: RFC 7983 multiplexed RFC 8489 STUN Binding
//!   exchange (`0x0001` / `0x0101` with `XOR-MAPPED-ADDRESS` and `FINGERPRINT`)
//!   before QUIC Initial plus periodic RFC 7675 consent refreshes, with zero
//!   per-packet overhead on QUIC datagrams.
//! - [`QuicWireDefense::StunCover`]: per-datagram RFC 8489 STUN Binding
//!   encapsulation (`0x0001` / `0x0101` with paired transaction IDs,
//!   `XOR-MAPPED-ADDRESS`, RFC 5780 `PADDING`, and `FINGERPRINT`).
//! - [`QuicWireDefense::StunAuto`]: server-side RFC 7983 auto-demultiplexing
//!   supporting standard QUIC, `stun-prelude`, and `stun` clients simultaneously
//!   on the same UDP socket (acts as `StunPrelude` if selected on a client).
//! - [`bind_client_udp_for_remote`]: samples local ephemeral ports with
//!   `sport <= dport` when `dport > 1024`.

use l2tunnel_cover::stun::{
    self, ATTR_PADDING, BARE_REQUEST_BYTES, BARE_RESPONSE_V6_BYTES, MSG_BINDING_REQUEST,
    MSG_BINDING_RESPONSE, MappedAddr, RESPONSE_V6_PAYLOAD_MAX_OVERHEAD,
};
use l2tunnel_security::udp_obfs::{OBFS_SALT_BYTES, UdpObfs};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

/// Default minimum random dummy-prelude payload length in bytes.
pub const DEFAULT_PRELUDE_MIN_BYTES: usize = 32;
/// Default maximum random dummy-prelude payload length in bytes.
pub const DEFAULT_PRELUDE_MAX_BYTES: usize = 128;
/// Maximum allowed dummy-prelude payload length in bytes.
pub const MAX_PRELUDE_BYTES: usize = 512;
const PRELUDE_TTL: Duration = Duration::from_secs(60);
const PRELUDE_MAX_DESTS: usize = 256;
/// RFC 7675 STUN consent freshness interval (slightly under the 30 s default).
const STUN_CONSENT_INTERVAL: Duration = Duration::from_secs(25);
/// Minimum interval between server-initiated reverse STUN Binding checks per peer.
const STUN_REVERSE_CHECK_COOLDOWN: Duration = Duration::from_secs(10);
/// Maximum concurrent peer entries tracked for STUN transaction pairing and auto-demux.
const MAX_STUN_PEERS: usize = 4096;
/// Idle expiration for tracked STUN peer entries.
const STUN_PEER_TTL: Duration = Duration::from_secs(180);
/// Bounded recent unmatched inbound STUN Binding Request transaction IDs per peer.
const MAX_PENDING_TXIDS: usize = 64;
/// Bounded recent outbound prelude transaction IDs per destination.
const MAX_PRELUDE_TXIDS: usize = 4;
/// Stack-allocated STUN wrap buffer threshold to avoid per-packet heap allocation on the hot path.
const STUN_STACK_BUF_BYTES: usize = 2048;

/// Outer UDP wire defense applied beneath Quinn's [`AsyncUdpSocket`] boundary.
#[derive(Clone, Default, Eq, PartialEq)]
pub enum QuicWireDefense {
    /// Standard unmodified RFC 9000 QUIC UDP datagrams.
    #[default]
    Standard,
    /// Emit one random non-QUIC prelude datagram (`byte[0] & 0xC0 == 0x00`) per
    /// destination 4-tuple (60 s TTL) before the first QUIC Initial.
    /// Server silently discards prelude packets before Quinn sees them.
    DummyPrelude {
        /// Minimum prelude length in bytes (`1..=max_bytes`).
        min_bytes: usize,
        /// Maximum prelude length in bytes (`min_bytes..=512`).
        max_bytes: usize,
    },
    /// Full-packet ChaCha20 XOR obfuscation (`UdpObfs`, +8 B random salt per packet),
    /// masking QUIC headers on the wire.
    KeyedObfs {
        /// 32-byte non-zero pre-shared obfuscation key.
        key: Zeroizing<[u8; 32]>,
    },
    /// RFC 7983 multiplexed RFC 8489 STUN Binding exchange before QUIC Initial plus
    /// periodic RFC 7675 consent refreshes, with zero per-packet data overhead.
    StunPrelude,
    /// Per-datagram RFC 8489 STUN Binding encapsulation (`0x0001` / `0x0101` with paired
    /// transaction IDs, `XOR-MAPPED-ADDRESS`, `PADDING`, and `FINGERPRINT`).
    StunCover,
    /// Server-side RFC 7983 auto-demultiplexing serving `Standard`, `StunPrelude`, and
    /// `StunCover` clients concurrently on the same UDP port. On a client endpoint this
    /// behaves identically to [`QuicWireDefense::StunPrelude`].
    StunAuto,
}

impl fmt::Debug for QuicWireDefense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => f.write_str("QuicWireDefense::Standard"),
            Self::DummyPrelude {
                min_bytes,
                max_bytes,
            } => f
                .debug_struct("QuicWireDefense::DummyPrelude")
                .field("min_bytes", min_bytes)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::KeyedObfs { .. } => f.write_str("QuicWireDefense::KeyedObfs([REDACTED])"),
            Self::StunPrelude => f.write_str("QuicWireDefense::StunPrelude"),
            Self::StunCover => f.write_str("QuicWireDefense::StunCover"),
            Self::StunAuto => f.write_str("QuicWireDefense::StunAuto"),
        }
    }
}

impl QuicWireDefense {
    /// Default dummy prelude (`32..=128` random non-QUIC bytes).
    pub const fn default_prelude() -> Self {
        Self::DummyPrelude {
            min_bytes: DEFAULT_PRELUDE_MIN_BYTES,
            max_bytes: DEFAULT_PRELUDE_MAX_BYTES,
        }
    }

    /// Extra outer wire bytes added to every QUIC UDP datagram.
    pub const fn wire_overhead_bytes(&self) -> usize {
        match self {
            Self::Standard | Self::DummyPrelude { .. } | Self::StunPrelude => 0,
            Self::KeyedObfs { .. } => OBFS_SALT_BYTES,
            Self::StunCover | Self::StunAuto => RESPONSE_V6_PAYLOAD_MAX_OVERHEAD,
        }
    }

    /// Whether RFC 9287 Fixed-Bit greasing must be disabled for clean RFC 7983 demultiplexing.
    pub const fn requires_fixed_quic_bit(&self) -> bool {
        matches!(
            self,
            Self::DummyPrelude { .. } | Self::StunPrelude | Self::StunCover | Self::StunAuto
        )
    }

    /// Validate bounds and key non-zeroness.
    pub fn validate(&self) -> Result<(), crate::Error> {
        match self {
            Self::Standard | Self::StunPrelude | Self::StunCover | Self::StunAuto => Ok(()),
            Self::DummyPrelude {
                min_bytes,
                max_bytes,
            } => {
                if *min_bytes == 0 || *min_bytes > *max_bytes || *max_bytes > MAX_PRELUDE_BYTES {
                    return Err(crate::Error::Configuration(
                        "invalid QUIC dummy prelude length range",
                    ));
                }
                Ok(())
            }
            Self::KeyedObfs { key } => {
                UdpObfs::new(key).map_err(|_| {
                    crate::Error::Configuration("invalid all-zero QUIC obfuscation key")
                })?;
                Ok(())
            }
        }
    }
}

/// Bind a client UDP socket matching `remote`'s address family, optionally sampling
/// local source ports satisfying `sport <= dport`.
///
/// Returns `(socket, sport_le_dport)` where `sport_le_dport` reports honestly whether
/// the bound local port satisfies `sport <= remote.port()`. Falls back cleanly to OS
/// ephemeral port allocation if sampling cannot bind a port `<= dport` or `dport <= 1024`.
pub fn bind_client_udp_for_remote(
    remote: SocketAddr,
    prefer_sport_le_dport: bool,
) -> io::Result<(std::net::UdpSocket, bool)> {
    let any_ip: IpAddr = if remote.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let dport = remote.port();
    if prefer_sport_le_dport && dport > 1024 {
        let low = 1025u16;
        let span = u32::from(dport.saturating_sub(low)).saturating_add(1);
        let rng = SystemRandom::new();
        let mut raw = [0u8; 4];
        for _ in 0..32 {
            if rng.fill(&mut raw).is_err() {
                break;
            }
            let offset = (u32::from_be_bytes(raw) % span) as u16;
            let candidate = low.saturating_add(offset);
            if let Ok(sock) = std::net::UdpSocket::bind(SocketAddr::new(any_ip, candidate)) {
                let actual = sock.local_addr()?.port();
                return Ok((sock, actual <= dport));
            }
        }
    }
    let sock = std::net::UdpSocket::bind(SocketAddr::new(any_ip, 0))?;
    let actual = sock.local_addr()?.port();
    Ok((sock, actual <= dport))
}

#[derive(Default)]
struct PreludePeerEntry {
    last_sent: Option<Instant>,
    last_confirmed: Option<Instant>,
    pending_txids: VecDeque<[u8; 12]>,
}

/// Shared handle coordinating a bounded client-side RFC 8489 STUN Binding exchange
/// on the exact bound Quinn UDP socket before `ClientEndpoint::connect` emits QUIC Initial.
#[derive(Default)]
pub(super) struct StunPreludeController {
    socket: Mutex<Option<Arc<dyn AsyncUdpSocket>>>,
    peers: Mutex<HashMap<SocketAddr, PreludePeerEntry>>,
    notify: Notify,
}

impl fmt::Debug for StunPreludeController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StunPreludeController")
    }
}

impl StunPreludeController {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn attach_socket(&self, socket: Arc<dyn AsyncUdpSocket>) {
        let mut guard = match self.socket.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = Some(socket);
    }

    fn record_outbound_txid(&self, peer: SocketAddr, txid: [u8; 12], now: Instant) {
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if map.len() >= PRELUDE_MAX_DESTS && !map.contains_key(&peer) {
            map.retain(|_, entry| {
                entry
                    .last_sent
                    .is_some_and(|ts| now.saturating_duration_since(ts) < STUN_PEER_TTL)
            });
            if map.len() >= PRELUDE_MAX_DESTS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_sent)
                    .map(|(addr, _)| *addr)
            {
                map.remove(&oldest);
            }
        }
        let entry = map.entry(peer).or_default();
        entry.last_sent = Some(now);
        if entry.pending_txids.len() >= MAX_PRELUDE_TXIDS {
            entry.pending_txids.pop_front();
        }
        entry.pending_txids.push_back(txid);
    }

    fn needs_consent_refresh(&self, peer: SocketAddr, now: Instant) -> bool {
        let map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get(&peer)
            .and_then(|entry| entry.last_sent)
            .is_none_or(|ts| now.saturating_duration_since(ts) >= STUN_CONSENT_INTERVAL)
    }

    fn is_confirmed_since(&self, peer: SocketAddr, since: Instant) -> bool {
        let map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get(&peer)
            .and_then(|entry| entry.last_confirmed)
            .is_some_and(|ts| ts >= since)
    }

    fn on_binding_response(&self, src: SocketAddr, txid: [u8; 12]) {
        let now = Instant::now();
        let matched = {
            let mut map = match self.peers.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let lookup_key = if map.contains_key(&src) {
                Some(src)
            } else {
                // Handle dual-stack IPv4-mapped IPv6 addresses reported by `recvmsg`.
                unmap_v4_addr(src).filter(|v4| map.contains_key(v4))
            };
            if let Some(key) = lookup_key
                && let Some(entry) = map.get_mut(&key)
                && let Some(pos) = entry.pending_txids.iter().position(|t| *t == txid)
            {
                entry.pending_txids.remove(pos);
                entry.last_confirmed = Some(now);
                entry.last_sent = Some(now);
                true
            } else {
                false
            }
        };
        if matched {
            self.notify.notify_waiters();
        }
    }

    fn send_bare_request(&self, sock: &dyn AsyncUdpSocket, peer: SocketAddr) -> io::Result<()> {
        let txid = random_txid()?;
        let mut req = [0_u8; BARE_REQUEST_BYTES];
        let n = stun::encode_bare_binding_request(txid, &mut req)
            .map_err(|e| io::Error::other(format!("stun request encode: {e:?}")))?;
        let now = Instant::now();
        self.record_outbound_txid(peer, txid, now);
        let tx = Transmit {
            destination: peer,
            ecn: None,
            contents: &req[..n],
            segment_size: None,
            src_ip: None,
        };
        match sock.try_send(&tx) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(mut map) = self.peers.lock()
                    && let Some(entry) = map.get_mut(&peer)
                {
                    entry.pending_txids.retain(|t| *t != txid);
                    if entry.pending_txids.is_empty() {
                        entry.last_sent = None;
                    }
                }
                Err(e)
            }
            Err(_) => Ok(()),
        }
    }

    /// Perform up to two RFC 8489 STUN Binding Request/Response probes on the bound socket
    /// before QUIC Initial is transmitted. Always returns within `max_wait` (best-effort so
    /// a lost probe never blocks QUIC indefinitely).
    pub(super) async fn perform_exchange(&self, peer: SocketAddr, max_wait: Duration) {
        if max_wait.is_zero() {
            return;
        }
        let sock = {
            let guard = match self.socket.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.clone()
        };
        let Some(sock) = sock else {
            return;
        };
        let started = Instant::now();
        let deadline = started + max_wait;
        let attempt_wait =
            (max_wait / 2).clamp(Duration::from_millis(80), Duration::from_millis(350));

        for _ in 0..2 {
            let now = Instant::now();
            if now >= deadline || self.is_confirmed_since(peer, started) {
                return;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Err(err) = self.send_bare_request(sock.as_ref(), peer) {
                if err.kind() == io::ErrorKind::WouldBlock {
                    tokio::time::sleep(Duration::from_millis(20).min(deadline - now)).await;
                    continue;
                }
                return;
            }
            if self.is_confirmed_since(peer, started) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = attempt_wait.min(remaining);
            if wait.is_zero() {
                return;
            }
            let _ = tokio::time::timeout(wait, notified).await;
            if self.is_confirmed_since(peer, started) {
                return;
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PeerWireMode {
    Plain,
    StunCover,
}

struct StunPeerState {
    mode: PeerWireMode,
    last_seen: Instant,
    last_reverse_check: Option<Instant>,
    pending_txids: VecDeque<[u8; 12]>,
}

impl StunPeerState {
    fn new(mode: PeerWireMode, now: Instant) -> Self {
        Self {
            mode,
            last_seen: now,
            last_reverse_check: None,
            pending_txids: VecDeque::new(),
        }
    }

    fn push_txid(&mut self, txid: [u8; 12]) {
        if self.pending_txids.len() >= MAX_PENDING_TXIDS {
            self.pending_txids.pop_front();
        }
        self.pending_txids.push_back(txid);
    }
}

#[derive(Default)]
struct StunPeerTable {
    peers: Mutex<HashMap<SocketAddr, StunPeerState>>,
}

impl StunPeerTable {
    fn prune_if_full(map: &mut HashMap<SocketAddr, StunPeerState>, peer: SocketAddr, now: Instant) {
        if map.len() < MAX_STUN_PEERS || map.contains_key(&peer) {
            return;
        }
        map.retain(|_, st| now.saturating_duration_since(st.last_seen) < STUN_PEER_TTL);
        if map.len() >= MAX_STUN_PEERS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, st)| st.last_seen)
                .map(|(addr, _)| *addr)
        {
            map.remove(&oldest);
        }
    }

    fn note_plain(&self, peer: SocketAddr) {
        let now = Instant::now();
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Self::prune_if_full(&mut map, peer, now);
        map.entry(peer)
            .and_modify(|st| {
                st.mode = PeerWireMode::Plain;
                st.last_seen = now;
            })
            .or_insert_with(|| StunPeerState::new(PeerWireMode::Plain, now));
    }

    fn note_bare_request_should_reverse_check(&self, peer: SocketAddr) -> bool {
        let now = Instant::now();
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Self::prune_if_full(&mut map, peer, now);
        let entry = map
            .entry(peer)
            .or_insert_with(|| StunPeerState::new(PeerWireMode::Plain, now));
        entry.last_seen = now;
        let allow = entry
            .last_reverse_check
            .is_none_or(|ts| now.saturating_duration_since(ts) >= STUN_REVERSE_CHECK_COOLDOWN);
        if allow {
            entry.last_reverse_check = Some(now);
        }
        allow
    }

    fn note_stun_cover_rx(&self, peer: SocketAddr, request_txid: Option<[u8; 12]>) {
        let now = Instant::now();
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Self::prune_if_full(&mut map, peer, now);
        let entry = map
            .entry(peer)
            .or_insert_with(|| StunPeerState::new(PeerWireMode::StunCover, now));
        entry.mode = PeerWireMode::StunCover;
        entry.last_seen = now;
        if let Some(txid) = request_txid {
            entry.push_txid(txid);
        }
    }

    fn pop_txid(&self, peer: SocketAddr) -> Option<[u8; 12]> {
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get_mut(&peer)
            .and_then(|st| st.pending_txids.pop_front())
    }

    fn mode_and_pop_txid(&self, peer: SocketAddr) -> (PeerWireMode, Option<[u8; 12]>) {
        let mut map = match self.peers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match map.get_mut(&peer) {
            Some(st) if st.mode == PeerWireMode::StunCover => {
                (PeerWireMode::StunCover, st.pending_txids.pop_front())
            }
            _ => (PeerWireMode::Plain, None),
        }
    }
}

fn random_txid() -> io::Result<[u8; 12]> {
    let mut txid = [0_u8; 12];
    SystemRandom::new()
        .fill(&mut txid)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    Ok(txid)
}

fn unmap_v4_addr(addr: SocketAddr) -> Option<SocketAddr> {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip4| SocketAddr::new(IpAddr::V4(ip4), v6.port())),
        SocketAddr::V4(_) => None,
    }
}

fn to_mapped_addr(addr: SocketAddr) -> MappedAddr {
    match unmap_v4_addr(addr).unwrap_or(addr) {
        SocketAddr::V4(v4) => MappedAddr::V4(v4.ip().octets(), v4.port()),
        SocketAddr::V6(v6) => MappedAddr::V6(v6.ip().octets(), v6.port()),
    }
}

fn send_bare_stun_response(sock: &dyn AsyncUdpSocket, dst: SocketAddr, txid: [u8; 12]) {
    let mut resp = [0_u8; BARE_RESPONSE_V6_BYTES];
    if let Ok(n) = stun::encode_bare_binding_response(txid, to_mapped_addr(dst), &mut resp) {
        let tx = Transmit {
            destination: dst,
            ecn: None,
            contents: &resp[..n],
            segment_size: None,
            src_ip: None,
        };
        let _ = sock.try_send(&tx);
    }
}

fn send_bare_stun_request_best_effort(sock: &dyn AsyncUdpSocket, dst: SocketAddr) {
    let Ok(txid) = random_txid() else {
        return;
    };
    let mut req = [0_u8; BARE_REQUEST_BYTES];
    if let Ok(n) = stun::encode_bare_binding_request(txid, &mut req) {
        let tx = Transmit {
            destination: dst,
            ecn: None,
            contents: &req[..n],
            segment_size: None,
            src_ip: None,
        };
        let _ = sock.try_send(&tx);
    }
}

fn send_stun_wrapped_single(
    sock: &dyn AsyncUdpSocket,
    transmit: &Transmit,
    chunk: &[u8],
    reply_txid: Option<[u8; 12]>,
) -> io::Result<()> {
    let (msg_type, txid, mapped) = match reply_txid {
        Some(tid) => (
            MSG_BINDING_RESPONSE,
            tid,
            Some(to_mapped_addr(transmit.destination)),
        ),
        None => (MSG_BINDING_REQUEST, random_txid()?, None),
    };
    let needed = stun::encoded_len(mapped, Some(chunk.len()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("stun len: {e:?}")))?;
    if needed <= STUN_STACK_BUF_BYTES {
        let mut stack = [0_u8; STUN_STACK_BUF_BYTES];
        let n = stun::encode_message(
            msg_type,
            txid,
            mapped,
            Some((ATTR_PADDING, chunk)),
            &mut stack,
        )
        .map_err(|e| io::Error::other(format!("stun encode: {e:?}")))?;
        let single = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &stack[..n],
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        sock.try_send(&single)
    } else {
        let mut heap = vec![0_u8; needed];
        let n = stun::encode_message(
            msg_type,
            txid,
            mapped,
            Some((ATTR_PADDING, chunk)),
            &mut heap,
        )
        .map_err(|e| io::Error::other(format!("stun encode: {e:?}")))?;
        let single = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &heap[..n],
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        sock.try_send(&single)
    }
}

fn compact_slice_into(
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    src_idx: usize,
    dst_idx: usize,
    start: usize,
    end: usize,
) {
    let plain_len = end - start;
    if dst_idx == src_idx {
        if start != 0 {
            bufs[src_idx].copy_within(start..end, 0);
        }
    } else {
        let tmp = bufs[src_idx][start..end].to_vec();
        bufs[dst_idx][..plain_len].copy_from_slice(&tmp);
        meta[dst_idx] = meta[src_idx];
    }
    meta[dst_idx].len = plain_len;
    meta[dst_idx].stride = plain_len;
}

enum Mode {
    PreludeClient {
        min_bytes: usize,
        max_bytes: usize,
        sent_to: Mutex<HashMap<SocketAddr, Instant>>,
    },
    PreludeServer,
    Obfs(Arc<UdpObfs>),
    StunPreludeClient(Arc<StunPreludeController>),
    StunPreludeServer(StunPeerTable),
    StunCover(StunPeerTable),
    StunAutoServer(StunPeerTable),
}

impl fmt::Debug for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreludeClient {
                min_bytes,
                max_bytes,
                ..
            } => f
                .debug_struct("PreludeClient")
                .field("min_bytes", min_bytes)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::PreludeServer => f.write_str("PreludeServer"),
            Self::Obfs(_) => f.write_str("Obfs"),
            Self::StunPreludeClient(_) => f.write_str("StunPreludeClient"),
            Self::StunPreludeServer(_) => f.write_str("StunPreludeServer"),
            Self::StunCover(_) => f.write_str("StunCover"),
            Self::StunAutoServer(_) => f.write_str("StunAutoServer"),
        }
    }
}

/// Pure-Rust [`AsyncUdpSocket`] wrapper applying [`QuicWireDefense`] beneath Quinn.
#[derive(Debug)]
pub(super) struct DefenseUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mode: Mode,
}

impl DefenseUdpSocket {
    /// Wrap `inner` according to `defense` and endpoint role (`is_server`).
    pub(super) fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
        defense: &QuicWireDefense,
        is_server: bool,
        stun_prelude: Option<Arc<StunPreludeController>>,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        match defense {
            QuicWireDefense::Standard => Ok(inner),
            QuicWireDefense::DummyPrelude {
                min_bytes,
                max_bytes,
            } => {
                if *min_bytes == 0 || *min_bytes > *max_bytes || *max_bytes > MAX_PRELUDE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid QUIC dummy prelude length range",
                    ));
                }
                let mode = if is_server {
                    Mode::PreludeServer
                } else {
                    Mode::PreludeClient {
                        min_bytes: *min_bytes,
                        max_bytes: *max_bytes,
                        sent_to: Mutex::new(HashMap::new()),
                    }
                };
                Ok(Arc::new(Self { inner, mode }))
            }
            QuicWireDefense::KeyedObfs { key } => {
                let obfs =
                    Arc::new(UdpObfs::new(key).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("{e}"))
                    })?);
                Ok(Arc::new(Self {
                    inner,
                    mode: Mode::Obfs(obfs),
                }))
            }
            QuicWireDefense::StunPrelude => {
                let mode = if is_server {
                    Mode::StunPreludeServer(StunPeerTable::default())
                } else {
                    let ctrl = stun_prelude.unwrap_or_default();
                    ctrl.attach_socket(Arc::clone(&inner));
                    Mode::StunPreludeClient(ctrl)
                };
                Ok(Arc::new(Self { inner, mode }))
            }
            QuicWireDefense::StunCover => Ok(Arc::new(Self {
                inner,
                mode: Mode::StunCover(StunPeerTable::default()),
            })),
            QuicWireDefense::StunAuto => {
                let mode = if is_server {
                    Mode::StunAutoServer(StunPeerTable::default())
                } else {
                    let ctrl = stun_prelude.unwrap_or_default();
                    ctrl.attach_socket(Arc::clone(&inner));
                    Mode::StunPreludeClient(ctrl)
                };
                Ok(Arc::new(Self { inner, mode }))
            }
        }
    }

    fn maybe_send_prelude(
        &self,
        destination: SocketAddr,
        min_bytes: usize,
        max_bytes: usize,
        sent_to: &Mutex<HashMap<SocketAddr, Instant>>,
    ) -> io::Result<()> {
        let now = Instant::now();
        let need_prelude = {
            let mut map = match sent_to.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            map.retain(|_, ts| now.saturating_duration_since(*ts) < PRELUDE_TTL);
            let expired = map
                .get(&destination)
                .is_none_or(|ts| now.saturating_duration_since(*ts) >= PRELUDE_TTL);
            if expired {
                if map.len() >= PRELUDE_MAX_DESTS
                    && let Some(oldest) =
                        map.iter().min_by_key(|(_, ts)| **ts).map(|(addr, _)| *addr)
                {
                    map.remove(&oldest);
                }
                map.insert(destination, now);
                true
            } else {
                false
            }
        };
        if !need_prelude {
            return Ok(());
        }
        let rng = SystemRandom::new();
        let mut len_seed = [0u8; 2];
        rng.fill(&mut len_seed)
            .map_err(|_| io::Error::other("system randomness unavailable"))?;
        let span = max_bytes.saturating_sub(min_bytes).saturating_add(1);
        let len = min_bytes.saturating_add(usize::from(u16::from_be_bytes(len_seed)) % span);
        let mut prelude = vec![0u8; len];
        rng.fill(&mut prelude)
            .map_err(|_| io::Error::other("system randomness unavailable"))?;
        // Clear both bit 7 (QUIC Long Header) and bit 6 (QUIC Fixed Bit / Short Header)
        // so the server's demux separates the prelude cleanly from genuine QUIC packets.
        prelude[0] &= 0x3F;
        let prelude_tx = Transmit {
            destination,
            ecn: None,
            contents: &prelude,
            segment_size: None,
            src_ip: None,
        };
        match self.inner.try_send(&prelude_tx) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(mut map) = sent_to.lock() {
                    map.remove(&destination);
                }
                Err(e)
            }
            Err(_) => Ok(()),
        }
    }

    fn send_stun_transmit(&self, transmit: &Transmit, table: &StunPeerTable) -> io::Result<()> {
        if let Some(seg) = transmit.segment_size
            && seg > 0
        {
            for chunk in transmit.contents.chunks(seg) {
                let txid = table.pop_txid(transmit.destination);
                send_stun_wrapped_single(self.inner.as_ref(), transmit, chunk, txid)?;
            }
            return Ok(());
        }
        let txid = table.pop_txid(transmit.destination);
        send_stun_wrapped_single(self.inner.as_ref(), transmit, transmit.contents, txid)
    }
}

impl AsyncUdpSocket for DefenseUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match &self.mode {
            Mode::PreludeClient {
                min_bytes,
                max_bytes,
                sent_to,
            } => {
                self.maybe_send_prelude(transmit.destination, *min_bytes, *max_bytes, sent_to)?;
                self.inner.try_send(transmit)
            }
            Mode::PreludeServer | Mode::StunPreludeServer(_) => self.inner.try_send(transmit),
            Mode::StunPreludeClient(ctrl) => {
                if ctrl.needs_consent_refresh(transmit.destination, Instant::now()) {
                    let _ = ctrl.send_bare_request(self.inner.as_ref(), transmit.destination);
                }
                self.inner.try_send(transmit)
            }
            Mode::StunCover(table) => self.send_stun_transmit(transmit, table),
            Mode::StunAutoServer(table) => {
                let (mode, first_txid) = table.mode_and_pop_txid(transmit.destination);
                match mode {
                    PeerWireMode::Plain => self.inner.try_send(transmit),
                    PeerWireMode::StunCover => {
                        if let Some(seg) = transmit.segment_size
                            && seg > 0
                        {
                            let mut next_txid = first_txid;
                            for chunk in transmit.contents.chunks(seg) {
                                let tid = next_txid
                                    .take()
                                    .or_else(|| table.pop_txid(transmit.destination));
                                send_stun_wrapped_single(
                                    self.inner.as_ref(),
                                    transmit,
                                    chunk,
                                    tid,
                                )?;
                            }
                            Ok(())
                        } else {
                            send_stun_wrapped_single(
                                self.inner.as_ref(),
                                transmit,
                                transmit.contents,
                                first_txid,
                            )
                        }
                    }
                }
            }
            Mode::Obfs(obfs) => {
                if let Some(seg) = transmit.segment_size
                    && seg > 0
                {
                    let rng = SystemRandom::new();
                    for chunk in transmit.contents.chunks(seg) {
                        let mut salt = [0u8; OBFS_SALT_BYTES];
                        rng.fill(&mut salt)
                            .map_err(|_| io::Error::other("system randomness unavailable"))?;
                        let sealed = obfs
                            .seal_vec(salt, chunk)
                            .map_err(|e| io::Error::other(format!("quic obfs seal: {e}")))?;
                        let single = Transmit {
                            destination: transmit.destination,
                            ecn: transmit.ecn,
                            contents: &sealed,
                            segment_size: None,
                            src_ip: transmit.src_ip,
                        };
                        self.inner.try_send(&single)?;
                    }
                    return Ok(());
                }
                let mut salt = [0u8; OBFS_SALT_BYTES];
                SystemRandom::new()
                    .fill(&mut salt)
                    .map_err(|_| io::Error::other("system randomness unavailable"))?;
                let sealed = obfs
                    .seal_vec(salt, transmit.contents)
                    .map_err(|e| io::Error::other(format!("quic obfs seal: {e}")))?;
                let wrapped = Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: &sealed,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&wrapped)
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match &self.mode {
            Mode::PreludeClient { .. } => self.inner.poll_recv(cx, bufs, meta),
            Mode::PreludeServer => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    let is_prelude = len == 0 || (bufs[i][0] & 0xC0) == 0x00;
                    if is_prelude {
                        continue;
                    }
                    if kept != i {
                        compact_slice_into(bufs, meta, i, kept, 0, len);
                    }
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            Mode::StunPreludeClient(ctrl) => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    let src = meta[i].addr;
                    let pkt = &bufs[i][..len];
                    if stun::is_stun_packet(pkt) {
                        if let Ok(decoded) = stun::decode_message(pkt)
                            && decoded.has_fingerprint
                        {
                            if decoded.msg_type == MSG_BINDING_RESPONSE {
                                ctrl.on_binding_response(src, decoded.transaction_id);
                            } else if decoded.msg_type == MSG_BINDING_REQUEST
                                && decoded.payload_range.is_none()
                            {
                                send_bare_stun_response(
                                    self.inner.as_ref(),
                                    src,
                                    decoded.transaction_id,
                                );
                            }
                        }
                        continue;
                    }
                    if len == 0 {
                        continue;
                    }
                    if kept != i {
                        compact_slice_into(bufs, meta, i, kept, 0, len);
                    }
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            Mode::StunPreludeServer(table) => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    let src = meta[i].addr;
                    let pkt = &bufs[i][..len];
                    if stun::is_stun_packet(pkt) {
                        if let Ok(decoded) = stun::decode_message(pkt)
                            && decoded.has_fingerprint
                            && decoded.msg_type == MSG_BINDING_REQUEST
                            && decoded.payload_range.is_none()
                        {
                            send_bare_stun_response(
                                self.inner.as_ref(),
                                src,
                                decoded.transaction_id,
                            );
                            if table.note_bare_request_should_reverse_check(src) {
                                send_bare_stun_request_best_effort(self.inner.as_ref(), src);
                            }
                        }
                        continue;
                    }
                    if len == 0 {
                        continue;
                    }
                    if kept != i {
                        compact_slice_into(bufs, meta, i, kept, 0, len);
                    }
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            Mode::StunCover(table) => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    let src = meta[i].addr;
                    let pkt = &bufs[i][..len];
                    if !stun::is_stun_packet(pkt) {
                        continue;
                    }
                    let Ok(decoded) = stun::decode_message(pkt) else {
                        continue;
                    };
                    if !decoded.has_fingerprint {
                        continue;
                    }
                    let req_txid =
                        (decoded.msg_type == MSG_BINDING_REQUEST).then_some(decoded.transaction_id);
                    if let Some((start, end)) = decoded.payload_range
                        && end > start
                    {
                        table.note_stun_cover_rx(src, req_txid);
                        compact_slice_into(bufs, meta, i, kept, start, end);
                        kept += 1;
                    } else if let Some(txid) = req_txid {
                        send_bare_stun_response(self.inner.as_ref(), src, txid);
                    }
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            Mode::StunAutoServer(table) => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    let src = meta[i].addr;
                    let pkt = &bufs[i][..len];
                    if stun::is_stun_packet(pkt) {
                        if let Ok(decoded) = stun::decode_message(pkt)
                            && decoded.has_fingerprint
                        {
                            let req_txid = (decoded.msg_type == MSG_BINDING_REQUEST)
                                .then_some(decoded.transaction_id);
                            if let Some((start, end)) = decoded.payload_range
                                && end > start
                            {
                                table.note_stun_cover_rx(src, req_txid);
                                compact_slice_into(bufs, meta, i, kept, start, end);
                                kept += 1;
                            } else if let Some(txid) = req_txid {
                                send_bare_stun_response(self.inner.as_ref(), src, txid);
                                if table.note_bare_request_should_reverse_check(src) {
                                    send_bare_stun_request_best_effort(self.inner.as_ref(), src);
                                }
                            }
                        }
                        continue;
                    }
                    if len == 0 {
                        continue;
                    }
                    table.note_plain(src);
                    if kept != i {
                        compact_slice_into(bufs, meta, i, kept, 0, len);
                    }
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            Mode::Obfs(obfs) => loop {
                let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                let mut kept = 0usize;
                for i in 0..count {
                    let len = meta[i].len;
                    if len <= OBFS_SALT_BYTES {
                        continue;
                    }
                    let Ok(plain_slice) = obfs.open_in_place(&mut bufs[i][..len]) else {
                        continue;
                    };
                    let plain_len = plain_slice.len();
                    if kept == i {
                        bufs[i].copy_within(OBFS_SALT_BYTES..len, 0);
                    } else {
                        let tmp = plain_slice.to_vec();
                        bufs[kept][..plain_len].copy_from_slice(&tmp);
                        meta[kept] = meta[i];
                    }
                    meta[kept].len = plain_len;
                    meta[kept].stride = plain_len;
                    kept += 1;
                }
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        match self.mode {
            Mode::Obfs(_) | Mode::StunCover(_) | Mode::StunAutoServer(_) => 1,
            Mode::PreludeClient { .. }
            | Mode::PreludeServer
            | Mode::StunPreludeClient(_)
            | Mode::StunPreludeServer(_) => self.inner.max_transmit_segments(),
        }
    }

    fn max_receive_segments(&self) -> usize {
        match self.mode {
            Mode::Obfs(_)
            | Mode::PreludeServer
            | Mode::StunPreludeClient(_)
            | Mode::StunPreludeServer(_)
            | Mode::StunCover(_)
            | Mode::StunAutoServer(_) => 1,
            Mode::PreludeClient { .. } => self.inner.max_receive_segments(),
        }
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
