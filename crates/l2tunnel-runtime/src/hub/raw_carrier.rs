//! Multi-client Hub v2 Fake TCP (`raw-packet`) carrier.
//!
//! Performs a genuine userspace 3-way TCP handshake (`SYN` / `SYN-ACK` / `ACK`)
//! via `l2tunnel-raw-tcp::TcpEngine` + real TLS 1.3 (`--sni` decoy + `--server-pin`
//! + Ed25519 member auth) + Noise IK/IKpsk2 v2 handshake on the exact 5-tuple,
//! then transitions the same 5-tuple into ACK-independent Fake TCP packet phase
//! (valid IPv4 + TCP `PSH|ACK` frames with optional 5-byte TLS 1.2 Application Data
//! header `0x17 0x03 0x03 <len:u16>`) driving the full `HubSessionPipeline`
//! (Swift FEC/ARQ, LZ4, jumbo MTU, Compact v3 / ChaCha20Poly1305, live tuning,
//! remote meters, and tunnel ping/speed test).
//!
//! Zero `unsafe` code. On Linux/Android uses `AF_INET, SOCK_RAW, IPPROTO_TCP` with
//! `IP_HDRINCL` and `SO_MARK` (`CAP_NET_RAW` + caller-owned RST drop rule); on
//! unsupported platforms fails closed with `io::ErrorKind::Unsupported`.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Optional 5-byte TLS 1.2 Application Data record cover (`0x17 0x03 0x03 <len:u16>`).
pub const RAW_TLS_COVER_BYTES: usize = 5;
/// Standard IPv4 (20 B) + TCP (20 B) header length with no options.
pub const RAW_IPV4_TCP_HEADER_BYTES: usize = 40;
/// Default non-zero `SO_MARK` for Hub Fake TCP raw sockets on Linux/Android.
pub const DEFAULT_HUB_RAW_MARK: u32 = 0x1200_0000;

/// Decoded inbound IPv4 + TCP packet metadata and payload slice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedIpv4Tcp<'a> {
    /// Source IPv4 endpoint.
    pub src: SocketAddrV4,
    /// Destination IPv4 endpoint.
    pub dst: SocketAddrV4,
    /// TCP sequence number.
    pub seq: u32,
    /// TCP acknowledgement number.
    pub ack: u32,
    /// TCP flags byte (`SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10`).
    pub flags: u8,
    /// TCP payload slice.
    pub payload: &'a [u8],
}

/// Parse an IPv4 + TCP packet cleanly without panicking on truncated/malformed input.
pub fn parse_ipv4_tcp(packet: &[u8]) -> Option<ParsedIpv4Tcp<'_>> {
    if packet.len() < RAW_IPV4_TCP_HEADER_BYTES {
        return None;
    }
    if (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return None;
    }
    if packet[9] != 6 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl + 20 || total_len > packet.len() {
        return None;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let tcp = &packet[ihl..total_len];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < 20 || data_off > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    Some(ParsedIpv4Tcp {
        src: SocketAddrV4::new(src_ip, src_port),
        dst: SocketAddrV4::new(dst_ip, dst_port),
        seq,
        ack,
        flags,
        payload: &tcp[data_off..],
    })
}

fn internet_checksum_sum(mut acc: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for c in &mut chunks {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
        acc = acc.wrapping_add(u32::from(last) << 8);
    }
    acc
}

fn finish_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff).wrapping_add(acc >> 16);
    }
    !(acc as u16)
}

/// Build a valid RFC 791/793 IPv4 + TCP `PSH|ACK` Fake TCP packet into `out`
/// (with optional 5-byte TLS 1.2 Application Data header `0x17 0x03 0x03 <len:u16>`).
#[allow(clippy::too_many_arguments)]
pub fn encode_fake_tcp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    ip_id: u16,
    seq: u32,
    ack: u32,
    tls_like_cover: bool,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<usize> {
    let offset = raw_payload_offset(tls_like_cover);
    if payload.len() > usize::from(u16::MAX) - offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fake tcp packet exceeds IPv4 limit",
        ));
    }
    out.clear();
    out.resize(offset, 0);
    out.extend_from_slice(payload);
    finish_fake_tcp_packet(src, dst, ip_id, seq, ack, tls_like_cover, out)?;
    Ok(out.len())
}

pub(super) fn raw_payload_offset(cover: bool) -> usize {
    RAW_IPV4_TCP_HEADER_BYTES + if cover { RAW_TLS_COVER_BYTES } else { 0 }
}

/// Fill the headers around an already sealed payload in the exact wire slice.
/// The scratch buffer may still contain header bytes from the previous packet.
pub(super) fn finish_fake_tcp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    ip_id: u16,
    seq: u32,
    ack: u32,
    tls_like_cover: bool,
    out: &mut [u8],
) -> io::Result<()> {
    let total_len = out.len();
    let offset = raw_payload_offset(tls_like_cover);
    if !(offset..=usize::from(u16::MAX)).contains(&total_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid fake tcp packet length",
        ));
    }
    out[..RAW_IPV4_TCP_HEADER_BYTES].fill(0);
    // IPv4 header (20 bytes)
    out[0] = 0x45; // v4, IHL=5
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&ip_id.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    out[8] = 64; // TTL
    out[9] = 6; // TCP
    out[12..16].copy_from_slice(&src.ip().octets());
    out[16..20].copy_from_slice(&dst.ip().octets());
    let ip_ck = finish_checksum(internet_checksum_sum(0, &out[0..20]));
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // TCP header (20 bytes)
    out[20..22].copy_from_slice(&src.port().to_be_bytes());
    out[22..24].copy_from_slice(&dst.port().to_be_bytes());
    out[24..28].copy_from_slice(&seq.to_be_bytes());
    out[28..32].copy_from_slice(&ack.to_be_bytes());
    out[32] = 0x50; // data offset = 5 (20 bytes)
    out[33] = 0x18; // PSH | ACK
    out[34..36].copy_from_slice(&65_535u16.to_be_bytes()); // window

    if tls_like_cover {
        let header = &mut out[RAW_IPV4_TCP_HEADER_BYTES..offset];
        header[..3].copy_from_slice(&[0x17, 0x03, 0x03]);
        header[3..].copy_from_slice(&((total_len - offset) as u16).to_be_bytes());
    }

    // TCP checksum over IPv4 pseudo-header + TCP segment.
    let tcp_len = (total_len - 20) as u16;
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.ip().octets());
    pseudo[4..8].copy_from_slice(&dst.ip().octets());
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    let sum = internet_checksum_sum(0, &pseudo);
    let sum = internet_checksum_sum(sum, &out[20..]);
    let tcp_ck = finish_checksum(sum);
    out[36..38].copy_from_slice(&tcp_ck.to_be_bytes());

    Ok(())
}

/// Build a 40-byte RFC 791/793 IPv4 + TCP bare `ACK` (zero payload, no TLS cover)
/// to advance stateful NAT / firewall TCP receive windows during unidirectional bursts.
pub fn encode_fake_tcp_ack(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    ip_id: u16,
    seq: u32,
    ack: u32,
    out: &mut Vec<u8>,
) -> io::Result<usize> {
    out.clear();
    out.resize(RAW_IPV4_TCP_HEADER_BYTES, 0);
    // IPv4 header (20 bytes)
    out[0] = 0x45;
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(RAW_IPV4_TCP_HEADER_BYTES as u16).to_be_bytes());
    out[4..6].copy_from_slice(&ip_id.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(&src.ip().octets());
    out[16..20].copy_from_slice(&dst.ip().octets());
    let ip_ck = finish_checksum(internet_checksum_sum(0, &out[0..20]));
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // TCP header (20 bytes, ACK-only)
    out[20..22].copy_from_slice(&src.port().to_be_bytes());
    out[22..24].copy_from_slice(&dst.port().to_be_bytes());
    out[24..28].copy_from_slice(&seq.to_be_bytes());
    out[28..32].copy_from_slice(&ack.to_be_bytes());
    out[32] = 0x50;
    out[33] = 0x10; // ACK
    out[34..36].copy_from_slice(&65_535u16.to_be_bytes());

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.ip().octets());
    pseudo[4..8].copy_from_slice(&dst.ip().octets());
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    let sum = internet_checksum_sum(0, &pseudo);
    let sum = internet_checksum_sum(sum, &out[20..]);
    let tcp_ck = finish_checksum(sum);
    out[36..38].copy_from_slice(&tcp_ck.to_be_bytes());

    Ok(out.len())
}

/// Strip optional 5-byte `tls-like` Application Data header from a Fake TCP payload.
pub fn unwrap_fake_tcp_payload(payload: &[u8], tls_like_cover: bool) -> Option<&[u8]> {
    if !tls_like_cover {
        return (!payload.is_empty()).then_some(payload);
    }
    if payload.len() <= RAW_TLS_COVER_BYTES
        || payload[0] != 0x17
        || payload[1] != 0x03
        || payload[2] != 0x03
    {
        return None;
    }
    let declared = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if declared == 0 || payload.len() != RAW_TLS_COVER_BYTES + declared {
        return None;
    }
    Some(&payload[RAW_TLS_COVER_BYTES..])
}

/// Multi-client Linux/Android raw IPv4 TCP socket owner (`IP_HDRINCL` + `SO_MARK` + enlarged buffers).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct HubRawSocket {
    socket: socket2::Socket,
    /// Optional bound (NOT listening!) TCP socket reserving a local port when no kernel
    /// TCP socket owns the 4-tuple (used by `raw-packet`; `None` for `--carrier tcp` capsule).
    _port_reservation: Option<socket2::Socket>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl HubRawSocket {
    /// Open a nonblocking `AF_INET, SOCK_RAW, IPPROTO_TCP` socket (`IP_HDRINCL`, `SO_MARK`,
    /// and enlarged buffers) without binding a separate port reservation, for sharing with an
    /// already-bound kernel `TcpListener` or silenced `TcpStream`.
    pub fn open_shared(mark: u32) -> io::Result<Self> {
        use std::os::fd::AsFd;
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::RAW,
            Some(socket2::Protocol::TCP),
        )?;
        sock.set_header_included_v4(true)?;
        sock.set_nonblocking(true)?;
        if mark != 0 {
            sock.set_mark(mark)?;
        }
        crate::hub::session_pipeline::tune_udp_socket_buffers(
            &sock.as_fd(),
            crate::hub::session_pipeline::HUB_SERVER_UDP_RCVBUF,
            crate::hub::session_pipeline::HUB_SERVER_UDP_SNDBUF,
        );
        Ok(Self {
            socket: sock,
            _port_reservation: None,
        })
    }

    /// Open a nonblocking `AF_INET, SOCK_RAW, IPPROTO_TCP` socket with `IP_HDRINCL`,
    /// `SO_MARK`, and enlarged 16 MiB/4 MiB buffers while holding an unmarked, non-listening
    /// local TCP port reservation so the kernel never generates competing SYN-ACKs.
    pub fn bind(local: SocketAddrV4, mark: u32) -> io::Result<(Self, SocketAddrV4)> {
        let reservation = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        reservation.bind(&socket2::SockAddr::from(std::net::SocketAddr::V4(local)))?;
        let actual = reservation.local_addr()?.as_socket_ipv4().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw-packet hub requires IPv4 address",
            )
        })?;
        let mut raw = Self::open_shared(mark)?;
        raw._port_reservation = Some(reservation);
        Ok((raw, actual))
    }

    /// A dedicated client accepts only packets for its selected local IPv4
    /// address. Filter at the socket too, so locally delivered inner TCP
    /// packets on other addresses need not be copied back to the reader.
    /// The userspace endpoint check is still required in either case.
    pub(super) fn bind_client_address(&self, local: Ipv4Addr) -> bool {
        !local.is_unspecified()
            && self
                .socket
                .bind(&socket2::SockAddr::from(SocketAddrV4::new(local, 0)))
                .is_ok()
    }

    /// Nonblocking receive of one raw IPv4 packet into `buf`.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        use std::mem::MaybeUninit;
        // Safe slice view over initialized bytes via socket2::Socket::recv_from requires MaybeUninit;
        // use Read trait via &Socket (100% safe, zero unsafe!).
        let _ = MaybeUninit::<u8>::uninit();
        let mut r = &self.socket;
        match std::io::Read::read(&mut r, buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Nonblocking send of one complete IPv4+TCP packet to `dst`.
    pub fn send_to(&self, packet: &[u8], dst: SocketAddrV4) -> io::Result<usize> {
        let addr = socket2::SockAddr::from(dst);
        let sent = self.socket.send_to(packet, &addr)?;
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short raw IPv4 send",
            ));
        }
        Ok(sent)
    }

    /// Borrow underlying FD for `tokio::io::unix::AsyncFd` or Android `VpnService.protect()`.
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.socket.as_fd()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::os::fd::AsRawFd for HubRawSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_raw_payload_survives_dirty_headers_and_exact_slice_limits() -> io::Result<()> {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 43210);
        let dst = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443);
        let mut scratch = vec![0xa5; usize::from(u16::MAX) + 1];
        for cover in [true, false] {
            let offset = raw_payload_offset(cover);
            for n in [1500, offset + 1, 65535, 1499, offset] {
                scratch.fill(0xa5);
                let data = vec![0x73; n - offset];
                scratch[offset..n].copy_from_slice(&data);
                let packet = &mut scratch[..n];
                finish_fake_tcp_packet(src, dst, 17, u32::MAX, 2, cover, packet)?;
                assert_eq!(&packet[offset..], data);
                assert_eq!(finish_checksum(internet_checksum_sum(0, &packet[..20])), 0);
                let pseudo = internet_checksum_sum(6 + (n - 20) as u32, &packet[12..20]);
                assert_eq!(
                    finish_checksum(internet_checksum_sum(pseudo, &packet[20..])),
                    0
                );
                let mut expected = Vec::new();
                encode_fake_tcp_packet(src, dst, 17, u32::MAX, 2, cover, &data, &mut expected)?;
                assert_eq!(packet, expected);
                assert_eq!(scratch[n], 0xa5);
            }
            for n in [0, offset - 1, 65536] {
                assert!(
                    finish_fake_tcp_packet(src, dst, 0, 0, 0, cover, &mut scratch[..n]).is_err()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn fake_tcp_ipv4_encode_parse_and_tls_like_cover_round_trip() -> io::Result<()> {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 43210);
        let dst = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443);
        let mut pkt = Vec::new();
        let body = b"swift-fec-hub-payload";
        let n = encode_fake_tcp_packet(src, dst, 7, 1000, 2000, true, body, &mut pkt)?;
        assert_eq!(
            n,
            RAW_IPV4_TCP_HEADER_BYTES + RAW_TLS_COVER_BYTES + body.len()
        );

        let parsed = parse_ipv4_tcp(&pkt).ok_or_else(|| io::Error::other("parse failed"))?;
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.seq, 1000);
        assert_eq!(parsed.ack, 2000);
        assert_eq!(parsed.flags, 0x18);
        assert_eq!(
            unwrap_fake_tcp_payload(parsed.payload, true),
            Some(&body[..])
        );

        // Plain (no tls-like cover) round-trip.
        encode_fake_tcp_packet(src, dst, 8, 1021, 2000, false, body, &mut pkt)?;
        let parsed2 = parse_ipv4_tcp(&pkt).ok_or_else(|| io::Error::other("parse2 failed"))?;
        assert_eq!(
            unwrap_fake_tcp_payload(parsed2.payload, false),
            Some(&body[..])
        );

        // Bare ACK packet (40 B, ACK=0x10, zero payload, ignored by unwrap_fake_tcp_payload).
        let ack_len = encode_fake_tcp_ack(src, dst, 9, 1021, 9001, &mut pkt)?;
        assert_eq!(ack_len, RAW_IPV4_TCP_HEADER_BYTES);
        let parsed_ack = parse_ipv4_tcp(&pkt).ok_or_else(|| io::Error::other("ack parse"))?;
        assert_eq!(parsed_ack.src, src);
        assert_eq!(parsed_ack.dst, dst);
        assert_eq!(parsed_ack.seq, 1021);
        assert_eq!(parsed_ack.ack, 9001);
        assert_eq!(parsed_ack.flags, 0x10);
        assert!(parsed_ack.payload.is_empty());
        assert_eq!(unwrap_fake_tcp_payload(parsed_ack.payload, false), None);
        assert_eq!(unwrap_fake_tcp_payload(parsed_ack.payload, true), None);
        assert_eq!(finish_checksum(internet_checksum_sum(0, &pkt[0..20])), 0);
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src.ip().octets());
        pseudo[4..8].copy_from_slice(&dst.ip().octets());
        pseudo[9] = 6;
        pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
        let tcp_sum = internet_checksum_sum(internet_checksum_sum(0, &pseudo), &pkt[20..]);
        assert_eq!(finish_checksum(tcp_sum), 0);
        Ok(())
    }
}
