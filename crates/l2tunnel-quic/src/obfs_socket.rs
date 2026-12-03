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
//! - [`bind_client_udp_for_remote`]: samples local ephemeral ports with
//!   `sport <= dport` when `dport > 1024`.

use l2tunnel_security::udp_obfs::{OBFS_SALT_BYTES, UdpObfs};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Default minimum random dummy-prelude payload length in bytes.
pub const DEFAULT_PRELUDE_MIN_BYTES: usize = 32;
/// Default maximum random dummy-prelude payload length in bytes.
pub const DEFAULT_PRELUDE_MAX_BYTES: usize = 128;
/// Maximum allowed dummy-prelude payload length in bytes.
pub const MAX_PRELUDE_BYTES: usize = 512;
const PRELUDE_TTL: Duration = Duration::from_secs(60);
const PRELUDE_MAX_DESTS: usize = 256;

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
    /// eliminating all cleartext QUIC headers and TLS SNI on the wire.
    KeyedObfs {
        /// 32-byte non-zero pre-shared obfuscation key.
        key: Zeroizing<[u8; 32]>,
    },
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

    /// Extra outer wire bytes added to every QUIC UDP datagram (`8` for `KeyedObfs`, `0` otherwise).
    pub const fn wire_overhead_bytes(&self) -> usize {
        match self {
            Self::Standard | Self::DummyPrelude { .. } => 0,
            Self::KeyedObfs { .. } => OBFS_SALT_BYTES,
        }
    }

    /// Validate bounds and key non-zeroness.
    pub fn validate(&self) -> Result<(), crate::Error> {
        match self {
            Self::Standard => Ok(()),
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

enum Mode {
    PreludeClient {
        min_bytes: usize,
        max_bytes: usize,
        sent_to: Mutex<HashMap<SocketAddr, Instant>>,
    },
    PreludeServer,
    Obfs(Arc<UdpObfs>),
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
        // so neither stateless QUIC Initial parsers nor the server's Quinn stack mistake
        // the prelude for a QUIC packet.
        prelude[0] &= 0x3F;
        let prelude_tx = Transmit {
            destination,
            ecn: None,
            contents: &prelude,
            segment_size: None,
            src_ip: None,
        };
        // Best-effort non-blocking prelude; if socket temporarily returns WouldBlock,
        // revert the timestamp so the next retry sends the prelude first.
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
            Mode::PreludeServer => self.inner.try_send(transmit),
            Mode::Obfs(obfs) => {
                if let Some(seg) = transmit.segment_size
                    && seg > 0
                {
                    // Split any segmented transmit into individual obfuscated datagrams.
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
                        let mut tmp = vec![0u8; len];
                        tmp.copy_from_slice(&bufs[i][..len]);
                        bufs[kept][..len].copy_from_slice(&tmp);
                        meta[kept] = meta[i];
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
            Mode::Obfs(_) => 1,
            Mode::PreludeClient { .. } | Mode::PreludeServer => self.inner.max_transmit_segments(),
        }
    }

    fn max_receive_segments(&self) -> usize {
        match self.mode {
            Mode::Obfs(_) | Mode::PreludeServer => 1,
            Mode::PreludeClient { .. } => self.inner.max_receive_segments(),
        }
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
