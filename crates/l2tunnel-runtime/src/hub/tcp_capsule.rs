//! Single-connection raw TCP capsule data path for Hub `--carrier tcp`.
//!
//! Runs a genuine kernel TCP 3-way handshake + TLS 1.3 (`--sni`, `--server-pin`,
//! Ed25519 member auth) + Noise IK/IKpsk2 v2 (`M1/M2/C_CONF/S_CONF`), then
//! transitions the exact established IPv4 4-tuple into an unreliable raw TCP
//! capsule (`AF_INET, SOCK_RAW, IPPROTO_TCP`, `IP_HDRINCL`, 5-byte TLS 1.3
//! Application Data cover `0x17 0x03 0x03 <len>`, inner Noise AEAD) driven by
//! `session_runner::run_fake_tcp_packet_session`.
//!
//! Zero external `iptables` rules are needed: each peer attaches a 1-instruction
//! classic BPF drop filter (`SO_ATTACH_FILTER: ret #0`) to the held `ESTABLISHED`
//! kernel `TcpStream`, keeping the 4-tuple owned (preventing kernel `RST`s) while
//! silencing kernel dupACKs (`OutSegs = 0`). To remain 100% loss-proof during the
//! handoff, the client silences immediately after reading `S_CONF`, while the
//! server silences its `TcpStream` on the first valid inbound raw capsule packet.
//!
//! Automatically falls back to standard single-connection kernel TLS 1.3 when
//! either peer lacks `CAP_NET_RAW`, runs on a non-Linux platform, uses IPv6, or
//! connects to a legacy `v0.3.0` peer.

use l2tunnel_auth::AuthenticatedIo;
use std::io;
use std::net::SocketAddr;
use tokio::net::TcpStream;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::raw_carrier::{DEFAULT_HUB_RAW_MARK, HubRawSocket, parse_ipv4_tcp};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::HashMap;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::SocketAddrV4;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::{Arc, Mutex};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::sync::{mpsc, watch};

/// Silence the underlying kernel `TcpStream` so raw TCP capsules can share the 4-tuple
/// with zero kernel dupACKs and zero kernel RSTs (no `iptables` required).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn silence_authenticated_tcp(tls_io: &AuthenticatedIo<TcpStream>) -> io::Result<()> {
    use std::os::fd::AsFd;
    l2tunnel_platform_linux::silence_tcp_socket(tls_io.tcp_ref().as_fd())
}

/// Non-Linux stub (always falls back to kernel TLS 1.3).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn silence_authenticated_tcp(_tls_io: &AuthenticatedIo<TcpStream>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "raw TCP capsule requires Linux or Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct SharedDemuxState {
    /// Active raw capsule peers keyed by client IPv4 `SocketAddrV4`.
    peers: HashMap<SocketAddrV4, mpsc::Sender<Vec<u8>>>,
    /// Last observed `(peer_next_seq, our_next_seq)` during real TCP+TLS handshake.
    handshake_seq: HashMap<SocketAddrV4, (u32, u32)>,
}

/// Server-side shared `SOCK_RAW` demuxer bound alongside a Hub TCP listener port.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone)]
pub struct TcpCapsuleServerDemux {
    raw_sock: Arc<HubRawSocket>,
    state: Arc<Mutex<SharedDemuxState>>,
}

/// Stub on non-Linux targets (always `None`).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[derive(Clone)]
pub struct TcpCapsuleServerDemux;

/// Attached server-side raw TCP capsule peer channels and initial `(seq, ack)`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub type TcpCapsuleAttachedPeer = (
    mpsc::Receiver<Vec<u8>>,
    u32,
    u32,
    Arc<HubRawSocket>,
    TcpCapsulePeerGuard,
);

/// Client-side raw TCP capsule endpoints, initial `(seq, ack)`, socket, and reader task.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub type TcpCapsuleClientParts = (
    SocketAddrV4,
    SocketAddrV4,
    u32,
    u32,
    Arc<HubRawSocket>,
    mpsc::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
);

/// RAII guard removing a client 4-tuple from [`TcpCapsuleServerDemux`] on drop.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct TcpCapsulePeerGuard {
    state: Arc<Mutex<SharedDemuxState>>,
    peer: SocketAddrV4,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for TcpCapsulePeerGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.peers.remove(&self.peer);
            guard.handshake_seq.remove(&self.peer);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl TcpCapsuleServerDemux {
    /// Try opening a shared raw IPv4 TCP socket for `bind_addr`.
    /// Returns `None` cleanly when unprivileged (`EPERM`) or bound on IPv6.
    pub fn try_spawn(
        bind_addr: SocketAddr,
        mut shutdown: watch::Receiver<bool>,
    ) -> Option<(Self, tokio::task::JoinHandle<()>)> {
        let SocketAddr::V4(bind_v4) = bind_addr else {
            return None;
        };
        let raw_sock = Arc::new(HubRawSocket::open_shared(DEFAULT_HUB_RAW_MARK).ok()?);
        let state = Arc::new(Mutex::new(SharedDemuxState {
            peers: HashMap::new(),
            handshake_seq: HashMap::new(),
        }));
        let sock_task = Arc::clone(&raw_sock);
        let state_task = Arc::clone(&state);
        let server_port = bind_v4.port();

        let task = tokio::spawn(async move {
            use tokio::io::unix::AsyncFd;
            let Ok(async_fd) = AsyncFd::with_interest(sock_task, tokio::io::Interest::READABLE)
            else {
                return;
            };
            let mut rx_buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    ready = async_fd.readable() => {
                        let Ok(mut guard) = ready else {
                            break;
                        };
                        for _ in 0..128 {
                            match guard.get_inner().try_recv(&mut rx_buf) {
                                Ok(Some(n)) => {
                                    let pkt = &rx_buf[..n];
                                    let Some(parsed) = parse_ipv4_tcp(pkt) else {
                                        continue;
                                    };
                                    if parsed.dst.port() != server_port {
                                        continue;
                                    }
                                    let client_v4 = parsed.src;
                                    if let Ok(mut st) = state_task.lock() {
                                        if let Some(tx) = st.peers.get(&client_v4) {
                                            if tx.try_send(pkt.to_vec()).is_err() && tx.is_closed() {
                                                st.peers.remove(&client_v4);
                                            }
                                        } else if (parsed.flags & 0x10) != 0 {
                                            let peer_next = parsed.seq.wrapping_add(parsed.payload.len() as u32);
                                            let our_next = parsed.ack;
                                            if st.handshake_seq.len() >= 4096 && !st.handshake_seq.contains_key(&client_v4) {
                                                st.handshake_seq.clear();
                                            }
                                            st.handshake_seq.insert(client_v4, (peer_next, our_next));
                                        }
                                    }
                                }
                                Ok(None) => {
                                    guard.clear_ready();
                                    break;
                                }
                                Err(_) => {
                                    guard.clear_ready();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Some((Self { raw_sock, state }, task))
    }

    /// Register `client` for raw TCP capsule delivery and return `(rx, initial_seq, initial_ack, raw_sock, guard)`.
    pub fn attach_peer(&self, client: SocketAddrV4) -> io::Result<TcpCapsuleAttachedPeer> {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(2048);
        let (peer_next_seq, our_next_seq) = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::other("tcp capsule demux lock poisoned"))?;
            let seqs = st
                .handshake_seq
                .remove(&client)
                .unwrap_or((0x1000_0000, 0x2000_0000));
            st.peers.insert(client, tx);
            seqs
        };
        Ok((
            rx,
            our_next_seq,
            peer_next_seq,
            Arc::clone(&self.raw_sock),
            TcpCapsulePeerGuard {
                state: Arc::clone(&self.state),
                peer: client,
            },
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl TcpCapsuleServerDemux {
    /// Non-Linux stub (always returns `None`).
    pub fn try_spawn(
        _bind_addr: SocketAddr,
        _shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Option<(Self, tokio::task::JoinHandle<()>)> {
        None
    }
}

/// Client-side raw IPv4 TCP socket opened alongside an established Hub `TcpStream`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct TcpCapsuleClientRaw {
    raw_sock: Arc<HubRawSocket>,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    our_next_seq: u32,
    peer_next_seq: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl TcpCapsuleClientRaw {
    /// Try opening a raw IPv4 TCP socket matching `(local, remote)` (with optional protector).
    /// Returns `None` cleanly when unprivileged or non-IPv4.
    pub fn try_open(
        local: SocketAddr,
        remote: SocketAddr,
        protector: &crate::hub::MaybeProtector,
    ) -> Option<Self> {
        let (SocketAddr::V4(local_v4), SocketAddr::V4(remote_v4)) = (local, remote) else {
            return None;
        };
        let raw_sock = HubRawSocket::open_shared(DEFAULT_HUB_RAW_MARK).ok()?;
        if let Some(cb) = protector
            && cb(raw_sock.as_fd()).is_err()
        {
            return None;
        }
        Some(Self {
            raw_sock: Arc::new(raw_sock),
            local: local_v4,
            remote: remote_v4,
            our_next_seq: 0x2000_0000,
            peer_next_seq: 0x1000_0000,
        })
    }

    /// Drain handshake TCP segments seen on the raw socket to capture continuous `(seq, ack)`.
    pub fn observe_handshake_seq(&mut self) {
        let mut buf = [0u8; 4096];
        for _ in 0..256 {
            match self.raw_sock.try_recv(&mut buf) {
                Ok(Some(n)) => {
                    if let Some(parsed) = parse_ipv4_tcp(&buf[..n])
                        && parsed.src == self.remote
                        && parsed.dst == self.local
                        && (parsed.flags & 0x10) != 0
                    {
                        self.peer_next_seq = parsed.seq.wrapping_add(parsed.payload.len() as u32);
                        self.our_next_seq = parsed.ack;
                    }
                }
                _ => break,
            }
        }
    }

    /// Return `(local_v4, remote_v4, initial_seq, initial_ack, raw_sock)` and spawn the raw RX reader task.
    pub fn into_reader(self, mut shutdown: watch::Receiver<bool>) -> TcpCapsuleClientParts {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(2048);
        let sock_r = Arc::clone(&self.raw_sock);
        let local = self.local;
        let remote = self.remote;
        let reader = tokio::spawn(async move {
            use tokio::io::unix::AsyncFd;
            let Ok(async_fd) = AsyncFd::with_interest(sock_r, tokio::io::Interest::READABLE) else {
                return;
            };
            let mut buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    ready = async_fd.readable() => {
                        let Ok(mut guard) = ready else {
                            break;
                        };
                        for _ in 0..128 {
                            match guard.get_inner().try_recv(&mut buf) {
                                Ok(Some(n)) => {
                                    let pkt = &buf[..n];
                                    if let Some(parsed) = parse_ipv4_tcp(pkt)
                                        && parsed.src == remote
                                        && parsed.dst == local
                                        && tx.try_send(pkt.to_vec()).is_err()
                                        && tx.is_closed()
                                    {
                                        return;
                                    }
                                }
                                Ok(None) => {
                                    guard.clear_ready();
                                    break;
                                }
                                Err(_) => {
                                    guard.clear_ready();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
        (
            self.local,
            self.remote,
            self.our_next_seq,
            self.peer_next_seq,
            self.raw_sock,
            rx,
            reader,
        )
    }
}
