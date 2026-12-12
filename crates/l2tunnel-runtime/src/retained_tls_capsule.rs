//! Single-connection raw TCP capsule data path for `retained_tls::Adapter` (P2P Common `--carrier tcp`).
//!
//! Runs the genuine kernel TCP 3-way handshake, TLS 1.3 + Ed25519 member authentication,
//! and Noise `Framing::Bootstrap` exchange over the real `TcpStream`. When `Framing::Final`
//! (already Noise-encrypted/authenticated by `l2tunnel-security`) begins, both peers exchange
//! a 5-byte framing signal (`0x7e` = ready, `0x7d` = decline) on the TLS stream.
//!
//! When both peers have `CAP_NET_RAW` (Linux/Android IPv4):
//! - Client reads server's `0x7e`, attaches a 1-instruction BPF drop filter
//!   (`SO_ATTACH_FILTER: ret #0`) to silence kernel dupACKs/RSTs on its held `TcpStream`,
//!   and switches `Framing::Final` TX/RX to unreliable raw TCP capsules (`0x17 0x03 0x03 <len>`
//!   TLS 1.3 Application Data cover over `AF_INET, SOCK_RAW, IPPROTO_TCP` with `IP_HDRINCL`).
//! - Server reads client's `0x7e` and flushes its own `0x7e`, starts raw capsule TX/RX, and
//!   silences its held `TcpStream` on the first valid inbound raw capsule packet (guaranteeing
//!   reliable kernel TCP delivery of server's `0x7e` even under heavy loss, with zero `iptables`).
//!
//! When either peer is unprivileged, non-Linux, or IPv6, `0x7d` is exchanged and both sides
//! seamlessly remain on the standard single-connection kernel TLS 1.3 stream.

use crate::retained_tls::{FRAMING_BYTES, Framing};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::AsyncWrite;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::hub::raw_carrier::{
    DEFAULT_HUB_RAW_MARK, HubRawSocket, encode_fake_tcp_packet, parse_ipv4_tcp,
    unwrap_fake_tcp_payload,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use ring::rand::{SecureRandom, SystemRandom};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::SocketAddrV4;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::OwnedFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Framing byte signaling raw TCP capsule capability/commit (`[0,0,0,2, 0x7e, 1]`).
pub(crate) const CAPSULE_READY_FRAMING_BYTE: u8 = 0x7e;
/// Framing byte signaling kernel TLS 1.3 fallback (`[0,0,0,2, 0x7d, 0]`).
pub(crate) const CAPSULE_DECLINE_FRAMING_BYTE: u8 = 0x7d;

#[cfg(any(target_os = "linux", target_os = "android"))]
use ring::digest;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAPSULE_TAG_BYTES: usize = 4;
/// Framing marker for padded arming probes (`capsule_tag[4] || 0xff || random_pad[20]`).
/// Ensures every TLS 1.3 Application Data cover (`0x17 0x03 0x03`) carries >= 25 bytes
/// (strictly above TLS 1.3's 17-byte minimum record payload).
#[cfg(any(target_os = "linux", target_os = "android"))]
const ARMING_PROBE_FRAMING_BYTE: u8 = 0xff;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ARMING_PROBE_PAD_BYTES: usize = 20;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn derive_capsule_tag(primary_session_id: [u8; 16]) -> [u8; CAPSULE_TAG_BYTES] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"l2tunnel/retained-tls/raw-capsule-tag/v1\0");
    ctx.update(&primary_session_id);
    let d = ctx.finish();
    let mut tag = [0u8; CAPSULE_TAG_BYTES];
    tag.copy_from_slice(&d.as_ref()[..CAPSULE_TAG_BYTES]);
    tag
}

/// Configuration attached to a full-duplex `retained_tls::Link` to negotiate raw TCP capsule.
pub struct RawCapsuleConfig {
    is_client: bool,
    passive_decline: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    capable: Option<LinuxRawCapsuleHandle>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct LinuxRawCapsuleHandle {
    local: SocketAddrV4,
    peer: SocketAddrV4,
    raw_sock: Arc<HubRawSocket>,
    tcp_fd: OwnedFd,
    observed_ip_mtu: Option<u16>,
}

/// Fixed IPv4 + TCP + TLS Application Data cover + capsule tag + framing byte overhead (`50 B`).
#[cfg(any(test, target_os = "linux", target_os = "android"))]
const RAW_CAPSULE_WIRE_OVERHEAD_BYTES: usize = 40 + 5 + 4 + 1;

/// Returns `true` when `max_record_bytes` plus raw TCP capsule headers fits unfragmented inside
/// `observed_ip_mtu` (or when no kernel `IP_MTU` estimate was available).
#[cfg(any(test, target_os = "linux", target_os = "android"))]
pub(crate) const fn raw_capsule_fits_ip_mtu(
    max_record_bytes: usize,
    observed_ip_mtu: Option<u16>,
) -> bool {
    let Some(mtu) = observed_ip_mtu else {
        return true;
    };
    let Some(wire_bytes) = max_record_bytes.checked_add(RAW_CAPSULE_WIRE_OVERHEAD_BYTES) else {
        return false;
    };
    wire_bytes <= mtu as usize
}

impl RawCapsuleConfig {
    /// Probe `CAP_NET_RAW` on Linux/Android IPv4 and build either a raw-capsule-capable config
    /// or an automatic unprivileged kernel-TLS fallback config.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn probe(
        is_client: bool,
        local: SocketAddr,
        peer: SocketAddr,
        tcp: &tokio::net::TcpStream,
    ) -> Self {
        let capable = match (local, peer) {
            (SocketAddr::V4(local_v4), SocketAddr::V4(peer_v4)) => {
                let raw = HubRawSocket::open_shared(DEFAULT_HUB_RAW_MARK).ok();
                let fd = std::os::fd::AsFd::as_fd(tcp).try_clone_to_owned().ok();
                let observed_ip_mtu =
                    l2tunnel_platform_linux::query_socket_ip_mtu(std::os::fd::AsFd::as_fd(tcp))
                        .ok();
                match (raw, fd) {
                    (Some(raw_sock), Some(tcp_fd)) => Some(LinuxRawCapsuleHandle {
                        local: local_v4,
                        peer: peer_v4,
                        raw_sock: Arc::new(raw_sock),
                        tcp_fd,
                        observed_ip_mtu,
                    }),
                    _ => None,
                }
            }
            _ => None,
        };
        Self {
            is_client,
            passive_decline: false,
            capable,
        }
    }

    /// Non-Linux constructor: always negotiates kernel TLS 1.3 fallback (`0x7d`).
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn probe(
        is_client: bool,
        _local: SocketAddr,
        _peer: SocketAddr,
        _tcp: &tokio::net::TcpStream,
    ) -> Self {
        Self {
            is_client,
            passive_decline: false,
        }
    }

    /// Explicitly decline raw TCP capsule while still participating in the `0x7d` handshake
    /// (used e.g. by clients with `ClientHello` record splitting when `tcp_raw_capsule != off`).
    pub fn decline(is_client: bool) -> Self {
        Self {
            is_client,
            passive_decline: false,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            capable: None,
        }
    }

    /// Server-side passive decline (`tcp_raw_capsule = off`): never blocks TX or initiates
    /// negotiation, but replies `0x7d` if a peer sends `0x7e`/`0x7d` so mismatched settings
    /// fall back cleanly to kernel TLS 1.3.
    pub fn passive_server_decline() -> Self {
        Self {
            is_client: false,
            passive_decline: true,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            capable: None,
        }
    }
}

pub(crate) struct CapsuleInbound {
    pub(crate) framing: Framing,
    pub(crate) bytes: Vec<u8>,
    pub(crate) received_at: Instant,
}

struct PendingSignal {
    bytes: [u8; FRAMING_BYTES + 1],
    offset: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    /// Still in `Framing::Bootstrap` over real TLS 1.3; negotiation has not started yet.
    Idle,
    /// Exchanging `0x7e`/`0x7d` signal frames on the real TLS 1.3 stream.
    Negotiating,
    /// Raw TCP capsule active for all `Framing::Final` TX & RX.
    Active,
    /// Unprivileged/unsupported fallback: standard kernel TLS 1.3 stream.
    Fallback,
}

/// Per-adapter raw TCP capsule controller owned by `retained_tls::Adapter`.
pub(crate) struct RawCapsuleController {
    is_client: bool,
    passive_decline: bool,
    local_capable: bool,
    phase: Phase,
    local_signal_sent: bool,
    peer_signal: Option<bool>,
    pending_signal: Option<PendingSignal>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    max_record_bytes: usize,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    capsule_tag: [u8; CAPSULE_TAG_BYTES],
    #[cfg(any(target_os = "linux", target_os = "android"))]
    handle: Option<LinuxRawCapsuleHandle>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    active_tx: Option<ActiveRawTx>,
    stop_tx: watch::Sender<bool>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    stop_rx: watch::Receiver<bool>,
    reader_task: Option<JoinHandle<()>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    rx_tx: mpsc::Sender<CapsuleInbound>,
    rx_rx: mpsc::Receiver<CapsuleInbound>,
    rx_buf: VecDeque<CapsuleInbound>,
    tx_waker: Arc<Mutex<Option<Waker>>>,
    rx_waker: Arc<Mutex<Option<Waker>>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct ActiveRawTx {
    local: SocketAddrV4,
    peer: SocketAddrV4,
    raw_sock: Arc<HubRawSocket>,
    capsule_tag: [u8; CAPSULE_TAG_BYTES],
    tx_armed: Arc<AtomicBool>,
    seq: u32,
    ack: Arc<AtomicU32>,
    ip_id: u16,
    tagged_buf: Vec<u8>,
    pkt_buf: Vec<u8>,
}

impl RawCapsuleController {
    pub(crate) fn new(
        config: RawCapsuleConfig,
        primary_session_id: [u8; 16],
        max_record_bytes: usize,
    ) -> Self {
        let (stop_tx, _stop_rx) = watch::channel(false);
        let (_rx_tx, rx_rx) = mpsc::channel::<CapsuleInbound>(2048);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = max_record_bytes;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (local_capable, handle, capsule_tag) = {
            let usable = config
                .capable
                .filter(|h| raw_capsule_fits_ip_mtu(max_record_bytes, h.observed_ip_mtu));
            (
                usable.is_some(),
                usable,
                derive_capsule_tag(primary_session_id),
            )
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let local_capable = {
            let _ = primary_session_id;
            false
        };
        Self {
            is_client: config.is_client,
            passive_decline: config.passive_decline,
            local_capable,
            phase: Phase::Idle,
            local_signal_sent: false,
            peer_signal: None,
            pending_signal: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            max_record_bytes,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            capsule_tag,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            handle,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            active_tx: None,
            stop_tx,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            stop_rx: _stop_rx,
            reader_task: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rx_tx: _rx_tx,
            rx_rx,
            rx_buf: VecDeque::with_capacity(64),
            tx_waker: Arc::new(Mutex::new(None)),
            rx_waker: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.phase == Phase::Active
    }

    pub(crate) fn is_negotiating(&self) -> bool {
        self.phase == Phase::Negotiating
    }

    pub(crate) fn is_fallback(&self) -> bool {
        self.phase == Phase::Fallback
    }

    pub(crate) fn has_pending_signal(&self) -> bool {
        self.pending_signal.is_some()
    }

    pub(crate) fn register_wakers(&self, cx: &Context<'_>) {
        if let Ok(mut guard) = self.tx_waker.lock() {
            *guard = Some(cx.waker().clone());
        }
        if let Ok(mut guard) = self.rx_waker.lock() {
            *guard = Some(cx.waker().clone());
        }
    }

    /// Trigger raw-capsule negotiation as soon as `Framing::Final` starts.
    ///
    /// Strictly request -> response (client initiates `0x7e`/`0x7d`; server only
    /// replies after receiving the client's signal) so neither peer ever silences
    /// its kernel `TcpStream` while its own signal could still need TCP retransmission.
    pub(crate) fn begin_final_negotiation(&mut self, can_activate: bool) {
        if self.phase != Phase::Idle {
            return;
        }
        if self.passive_decline {
            if self.peer_signal.is_some() {
                self.phase = Phase::Negotiating;
                self.queue_local_signal();
                self.maybe_complete_transition(can_activate);
            }
            return;
        }
        self.phase = Phase::Negotiating;
        if self.is_client || self.peer_signal.is_some() {
            self.queue_local_signal();
        }
        self.maybe_complete_transition(can_activate);
    }

    /// Peer started sending normal `Framing::Final` records without sending `0x7e`/`0x7d`
    /// (e.g., `tcp_raw_capsule = off` or legacy client). Immediately enter kernel TLS fallback.
    pub(crate) fn on_peer_final_without_signal(&mut self) {
        if self.is_client || self.peer_signal.is_some() {
            return;
        }
        if self.phase == Phase::Idle || self.phase == Phase::Negotiating {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                self.handle = None;
            }
            self.phase = Phase::Fallback;
            wake_slot(&self.tx_waker);
            wake_slot(&self.rx_waker);
        }
    }

    fn queue_local_signal(&mut self) {
        if self.local_signal_sent || self.pending_signal.is_some() {
            return;
        }
        let (byte, flag) = if self.local_capable {
            (CAPSULE_READY_FRAMING_BYTE, 1u8)
        } else {
            (CAPSULE_DECLINE_FRAMING_BYTE, 0u8)
        };
        let mut bytes = [0u8; FRAMING_BYTES + 1];
        bytes[..4].copy_from_slice(&2u32.to_be_bytes());
        bytes[4] = byte;
        bytes[5] = flag;
        self.pending_signal = Some(PendingSignal { bytes, offset: 0 });
    }

    pub(crate) fn poll_write_signal(
        &mut self,
        mut writer: Pin<&mut (dyn AsyncWrite + Send)>,
        can_activate: bool,
        cx: &mut Context<'_>,
    ) -> io::Result<bool> {
        let Some(sig) = self.pending_signal.as_mut() else {
            return Ok(false);
        };
        let mut progressed = false;
        while sig.offset < sig.bytes.len() {
            match writer.as_mut().poll_write(cx, &sig.bytes[sig.offset..]) {
                Poll::Pending => return Ok(progressed),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    sig.offset += n;
                    progressed = true;
                }
            }
        }
        match writer.as_mut().poll_flush(cx) {
            Poll::Pending => Ok(progressed),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(())) => {
                self.pending_signal = None;
                self.local_signal_sent = true;
                self.maybe_complete_transition(can_activate);
                Ok(true)
            }
        }
    }

    pub(crate) fn on_peer_signal(&mut self, ready: bool, can_activate: bool) {
        if self.phase == Phase::Active || self.phase == Phase::Fallback {
            return;
        }
        self.peer_signal = Some(ready);
        if self.phase == Phase::Negotiating || self.passive_decline {
            self.phase = Phase::Negotiating;
            self.queue_local_signal();
        }
        self.maybe_complete_transition(can_activate);
        wake_slot(&self.tx_waker);
    }

    pub(crate) fn maybe_complete_transition(&mut self, can_activate: bool) {
        if self.phase != Phase::Negotiating || !can_activate {
            return;
        }
        if !self.local_signal_sent {
            return;
        }
        let Some(peer_ready) = self.peer_signal else {
            return;
        };
        if !self.local_capable || !peer_ready {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                self.handle = None;
            }
            self.phase = Phase::Fallback;
            wake_slot(&self.tx_waker);
            wake_slot(&self.rx_waker);
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(handle) = self.handle.take() {
            let (our_seq, peer_seq) =
                drain_handshake_seq(&handle.raw_sock, handle.local, handle.peer);
            let tx_armed = Arc::new(AtomicBool::new(self.is_client));
            let pending_silence_fd = if self.is_client {
                // Client has already received server's 0x7e over reliable TLS and has zero
                // pending TLS writes: silence immediately!
                let _ = l2tunnel_platform_linux::silence_tcp_socket(std::os::fd::AsFd::as_fd(
                    &handle.tcp_fd,
                ));
                None
            } else {
                // Server silences and arms raw TX on the first valid inbound raw capsule
                // packet from client so server's 0x7e TCP segment retransmits reliably
                // under heavy loss without colliding with raw capsule packets.
                Some(handle.tcp_fd)
            };
            let shared_ack = Arc::new(AtomicU32::new(peer_seq));
            let reader = spawn_raw_reader(
                Arc::clone(&handle.raw_sock),
                handle.local,
                handle.peer,
                self.capsule_tag,
                Arc::clone(&shared_ack),
                Arc::clone(&tx_armed),
                self.max_record_bytes,
                pending_silence_fd,
                self.rx_tx.clone(),
                Arc::clone(&self.rx_waker),
                Arc::clone(&self.tx_waker),
                self.stop_rx.clone(),
            );
            self.reader_task = Some(reader);
            let mut active_tx = ActiveRawTx {
                local: handle.local,
                peer: handle.peer,
                raw_sock: handle.raw_sock,
                capsule_tag: self.capsule_tag,
                tx_armed,
                seq: our_seq,
                ack: shared_ack,
                ip_id: 1,
                tagged_buf: Vec::with_capacity(self.max_record_bytes + CAPSULE_TAG_BYTES + 1),
                pkt_buf: Vec::with_capacity(2048),
            };
            if self.is_client {
                // Send 3 padded arming probes (never delivered to CommonSession)
                // so the server immediately silences its kernel TcpStream and arms raw TX
                // even under 10% loss and before any user traffic is sent. Each probe is
                // padded with 20 OS-random bytes (`>= 25 B` payload, `>= 30 B` TLS record)
                // to avoid emitting impossible sub-17-byte TLS 1.3 Application Data records.
                let sys_rng = SystemRandom::new();
                for _ in 0..3 {
                    let ack = active_tx.ack.load(Ordering::Relaxed);
                    let mut probe = [0u8; CAPSULE_TAG_BYTES + 1 + ARMING_PROBE_PAD_BYTES];
                    probe[..CAPSULE_TAG_BYTES].copy_from_slice(&active_tx.capsule_tag);
                    probe[CAPSULE_TAG_BYTES] = ARMING_PROBE_FRAMING_BYTE;
                    let _ = sys_rng.fill(&mut probe[CAPSULE_TAG_BYTES + 1..]);
                    if encode_fake_tcp_packet(
                        active_tx.local,
                        active_tx.peer,
                        active_tx.ip_id,
                        active_tx.seq,
                        ack,
                        true,
                        &probe,
                        &mut active_tx.pkt_buf,
                    )
                    .is_ok()
                        && active_tx
                            .raw_sock
                            .send_to(&active_tx.pkt_buf, active_tx.peer)
                            .is_ok()
                    {
                        active_tx.ip_id = active_tx.ip_id.wrapping_add(1).max(1);
                        active_tx.seq = active_tx.seq.wrapping_add((probe.len() + 5) as u32);
                    }
                }
            }
            self.active_tx = Some(active_tx);
            self.phase = Phase::Active;
            wake_slot(&self.tx_waker);
            wake_slot(&self.rx_waker);
        } else {
            self.phase = Phase::Fallback;
            wake_slot(&self.tx_waker);
            wake_slot(&self.rx_waker);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.phase = Phase::Fallback;
            wake_slot(&self.tx_waker);
            wake_slot(&self.rx_waker);
        }
    }

    pub(crate) fn try_send_record(&mut self, framing: Framing, body: &[u8]) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(tx) = self.active_tx.as_mut() {
            if !tx.tx_armed.load(Ordering::Acquire) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let ack = tx.ack.load(Ordering::Relaxed);
            tx.tagged_buf.clear();
            tx.tagged_buf.extend_from_slice(&tx.capsule_tag);
            tx.tagged_buf.push(framing.as_u8());
            tx.tagged_buf.extend_from_slice(body);
            encode_fake_tcp_packet(
                tx.local,
                tx.peer,
                tx.ip_id,
                tx.seq,
                ack,
                true,
                &tx.tagged_buf,
                &mut tx.pkt_buf,
            )?;
            let _ = tx.raw_sock.send_to(&tx.pkt_buf, tx.peer)?;
            tx.ip_id = tx.ip_id.wrapping_add(1).max(1);
            tx.seq = tx.seq.wrapping_add((tx.tagged_buf.len() + 5) as u32);
            return Ok(());
        }
        let _ = (framing, body);
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "raw TCP capsule not active",
        ))
    }

    pub(crate) fn drain_inbound(&mut self) -> bool {
        let mut got = false;
        while self.rx_buf.len() < 256 {
            match self.rx_rx.try_recv() {
                Ok(item) => {
                    self.rx_buf.push_back(item);
                    got = true;
                }
                Err(_) => break,
            }
        }
        got
    }

    pub(crate) fn has_rx_ready(&self) -> bool {
        !self.rx_buf.is_empty()
    }

    pub(crate) fn earliest_rx_at(&self) -> Option<Instant> {
        self.rx_buf.front().map(|item| item.received_at)
    }

    pub(crate) fn pop_inbound(&mut self) -> Option<CapsuleInbound> {
        self.rx_buf.pop_front()
    }
}

impl Drop for RawCapsuleController {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.reader_task.take() {
            handle.abort();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn drain_handshake_seq(
    raw_sock: &HubRawSocket,
    local: SocketAddrV4,
    peer: SocketAddrV4,
) -> (u32, u32) {
    let mut our_next = 0x2000_0000u32;
    let mut peer_next = 0x1000_0000u32;
    let mut buf = [0u8; 4096];
    for _ in 0..4096 {
        match raw_sock.try_recv(&mut buf) {
            Ok(Some(n)) => {
                if let Some(parsed) = parse_ipv4_tcp(&buf[..n])
                    && parsed.src == peer
                    && parsed.dst == local
                    && (parsed.flags & 0x10) != 0
                {
                    peer_next = parsed.seq.wrapping_add(parsed.payload.len() as u32);
                    our_next = parsed.ack;
                }
            }
            _ => break,
        }
    }
    (our_next, peer_next)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
fn spawn_raw_reader(
    raw_sock: Arc<HubRawSocket>,
    local: SocketAddrV4,
    peer: SocketAddrV4,
    capsule_tag: [u8; CAPSULE_TAG_BYTES],
    shared_ack: Arc<AtomicU32>,
    tx_armed: Arc<AtomicBool>,
    max_record_bytes: usize,
    mut pending_silence_fd: Option<OwnedFd>,
    rx_tx: mpsc::Sender<CapsuleInbound>,
    rx_waker: Arc<Mutex<Option<Waker>>>,
    tx_waker: Arc<Mutex<Option<Waker>>>,
    mut stop_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        use tokio::io::unix::AsyncFd;
        let Ok(async_fd) = AsyncFd::with_interest(raw_sock, tokio::io::Interest::READABLE) else {
            return;
        };
        let mut buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                ready = async_fd.readable() => {
                    let Ok(mut guard) = ready else {
                        break;
                    };
                    let mut woke = false;
                    for _ in 0..128 {
                        match guard.get_inner().try_recv(&mut buf) {
                            Ok(Some(n)) => {
                                let pkt = &buf[..n];
                                let Some(parsed) = parse_ipv4_tcp(pkt) else {
                                    continue;
                                };
                                if parsed.src != peer || parsed.dst != local {
                                    continue;
                                }
                                let next_ack = parsed.seq.wrapping_add(parsed.payload.len() as u32);
                                let cur = shared_ack.load(Ordering::Relaxed);
                                if (next_ack.wrapping_sub(cur) as i32) > 0 {
                                    shared_ack.store(next_ack, Ordering::Relaxed);
                                }
                                let Some(tagged) = unwrap_fake_tcp_payload(parsed.payload, true) else {
                                    continue;
                                };
                                if tagged.len() < CAPSULE_TAG_BYTES
                                    || tagged[..CAPSULE_TAG_BYTES] != capsule_tag
                                {
                                    continue;
                                }
                                if let Some(fd) = pending_silence_fd.take() {
                                    let _ = l2tunnel_platform_linux::silence_tcp_socket(
                                        std::os::fd::AsFd::as_fd(&fd),
                                    );
                                    tx_armed.store(true, Ordering::Release);
                                    wake_slot(&tx_waker);
                                }
                                let rest = &tagged[CAPSULE_TAG_BYTES..];
                                if rest.len() <= 1 || rest[0] == ARMING_PROBE_FRAMING_BYTE {
                                    continue;
                                }
                                let framing = match rest[0] {
                                    0 => Framing::Bootstrap,
                                    1 => Framing::Final,
                                    _ => continue,
                                };
                                let body = &rest[1..];
                                if body.len() > max_record_bytes {
                                    continue;
                                }
                                let _ = rx_tx.try_send(CapsuleInbound {
                                    framing,
                                    bytes: body.to_vec(),
                                    received_at: Instant::now(),
                                });
                                woke = true;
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
                    if woke {
                        wake_slot(&rx_waker);
                    }
                }
            }
        }
    })
}

fn wake_slot(slot: &Arc<Mutex<Option<Waker>>>) {
    if let Ok(mut guard) = slot.lock()
        && let Some(waker) = guard.take()
    {
        waker.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flush_signal(ctrl: &mut RawCapsuleController) -> Option<Vec<u8>> {
        if !ctrl.has_pending_signal() {
            return None;
        }
        let mut sink = Vec::new();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let pinned: Pin<&mut Vec<u8>> = Pin::new(&mut sink);
        assert!(
            ctrl.poll_write_signal(pinned, true, &mut cx)
                .is_ok_and(|p| p)
        );
        Some(sink)
    }

    #[test]
    fn client_decline_and_server_ready_fall_back_cleanly() -> io::Result<()> {
        let sid = [7u8; 16];
        let mut client = RawCapsuleController::new(RawCapsuleConfig::decline(true), sid, 1400);
        let mut server = RawCapsuleController::new(RawCapsuleConfig::decline(false), sid, 1400);

        client.begin_final_negotiation(true);
        assert!(client.is_negotiating());
        let cli_sig =
            flush_signal(&mut client).ok_or_else(|| io::Error::other("client emits 0x7d"))?;
        assert_eq!(cli_sig[4], CAPSULE_DECLINE_FRAMING_BYTE);

        server.begin_final_negotiation(true);
        server.on_peer_signal(false, true);
        let srv_sig =
            flush_signal(&mut server).ok_or_else(|| io::Error::other("server replies 0x7d"))?;
        assert_eq!(srv_sig[4], CAPSULE_DECLINE_FRAMING_BYTE);
        assert!(server.is_fallback());

        client.on_peer_signal(false, true);
        assert!(client.is_fallback());
        Ok(())
    }

    #[test]
    fn passive_server_decline_handles_both_capsule_probe_and_plain_final_client() -> io::Result<()>
    {
        let sid = [9u8; 16];
        // Case A: client probes with 0x7e -> passive server replies 0x7d and enters Fallback.
        let mut srv_a =
            RawCapsuleController::new(RawCapsuleConfig::passive_server_decline(), sid, 1400);
        srv_a.begin_final_negotiation(true);
        assert!(!srv_a.is_negotiating());
        assert!(!srv_a.has_pending_signal());
        srv_a.on_peer_signal(true, true);
        let reply =
            flush_signal(&mut srv_a).ok_or_else(|| io::Error::other("server replies 0x7d"))?;
        assert_eq!(reply[4], CAPSULE_DECLINE_FRAMING_BYTE);
        assert!(srv_a.is_fallback());

        // Case B: client sends plain Framing::Final (tcp_raw_capsule=off) -> server enters Fallback immediately.
        let mut srv_b = RawCapsuleController::new(RawCapsuleConfig::decline(false), sid, 1400);
        srv_b.begin_final_negotiation(true);
        assert!(srv_b.is_negotiating());
        srv_b.on_peer_final_without_signal();
        assert!(srv_b.is_fallback());
        assert!(!srv_b.has_pending_signal());
        Ok(())
    }

    #[test]
    fn raw_capsule_declines_when_record_exceeds_observed_ip_mtu() {
        assert!(raw_capsule_fits_ip_mtu(1430, None));
        assert!(raw_capsule_fits_ip_mtu(1430, Some(1500)));
        assert!(raw_capsule_fits_ip_mtu(1430, Some(1492)));
        assert!(raw_capsule_fits_ip_mtu(1430, Some(1480)));
        assert!(!raw_capsule_fits_ip_mtu(1430, Some(1479)));
        // 1200-byte constrained route declines default 1430 B record (1480 > 1200)
        // while permitting a tuned 1130 B record (1180 <= 1200).
        assert!(!raw_capsule_fits_ip_mtu(1430, Some(1200)));
        assert!(raw_capsule_fits_ip_mtu(1130, Some(1200)));
    }
}
