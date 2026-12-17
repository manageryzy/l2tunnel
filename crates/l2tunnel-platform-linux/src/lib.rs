//! Linux and Android nonblocking TAP/TUN adapter with one isolated ioctl boundary.
//! `TunTap::attach` changes no routes, bridges, sysctls or persistence flags.
//! The service-owned device and route operations (CL-22/CL-23) are separate:
//! `TunTap::create_persistent` and the netlink [`netconf`] module.
#![cfg(any(target_os = "linux", target_os = "android"))]

/// Service-side netlink configuration of links, addresses and routes.
pub mod netconf;

use l2tunnel_device::{PacketDevice, PacketLayer};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

/// Largest packet supported by the protocol record contract.
pub const MAX_PACKET_BYTES: usize = 65_535;
/// Receive storage includes one sentinel byte to reject over-limit packets.
pub const READ_BUFFER_BYTES: usize = MAX_PACKET_BYTES + 1;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid(
            "device name must contain 1..15 ASCII letters, digits, '_' or '-'",
        ));
    }
    Ok(())
}

fn validate_packet(layer: PacketLayer, packet: &[u8]) -> io::Result<()> {
    if packet.len() > MAX_PACKET_BYTES {
        return Err(invalid("packet exceeds protocol limit"));
    }
    let valid = match layer {
        PacketLayer::Ethernet => packet.len() >= 14,
        PacketLayer::Ip => packet.first().is_some_and(|first| {
            (first >> 4 == 4 && packet.len() >= 20) || (first >> 4 == 6 && packet.len() >= 40)
        }),
    };
    if !valid {
        return Err(invalid("packet does not match device layer"));
    }
    Ok(())
}

// SAFETY REVIEW: all unsafe operations are contained in this synchronous ABI call.
// libc supplies the target-specific ifreq layout. Its storage is fully initialized,
// the FD remains owned by the caller, and the kernel does not retain the pointer.
#[allow(unsafe_code)]
fn attach_ioctl(fd: RawFd, name: &str, layer: PacketLayer) -> io::Result<String> {
    // SAFETY: ifreq consists of integer/byte fields and unions with valid zero storage.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = source as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = ((match layer {
        PacketLayer::Ethernet => libc::IFF_TAP,
        PacketLayer::Ip => libc::IFF_TUN,
    }) | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: request is a valid mutable ifreq throughout ioctl; fd is live and open.
    let result = unsafe { libc::ioctl(fd, libc::TUNSETIFF as _, &mut request) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let name: Vec<u8> = request
        .ifr_name
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned non-UTF8 interface name",
        )
    })
}

/// Silence a live Linux/Android TCP socket's kernel receive and ACK path so a userspace
/// raw-TCP capsule can reuse the established 4-tuple without kernel dupACKs, kernel RSTs,
/// or external `iptables` rules.
///
/// Attaches a 1-instruction classic BPF drop filter (`BPF_RET | BPF_K, 0`) via
/// `SO_ATTACH_FILTER` (unprivileged) so incoming packets are dropped before kernel TCP ACK
/// generation while the socket stays `ESTABLISHED` in the kernel hash table (preventing
/// kernel `RST`s). Also sets `TCP_REPAIR = 1` on a best-effort basis so teardown does not
/// emit spurious `FIN`/`RST` frames when `CAP_NET_ADMIN` is present.
#[allow(unsafe_code)]
pub fn silence_tcp_socket(fd: BorrowedFd<'_>) -> io::Result<()> {
    // Classic BPF: `ret #0` (`BPF_RET = 0x06`, `BPF_K = 0x00`).
    let mut filter = [libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0,
    }];
    let prog = libc::sock_fprog {
        len: 1,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `fd` is a valid live borrowed descriptor, `prog` points to the stack-local
    // 1-element `filter` array for the duration of this synchronous `setsockopt` call, and
    // the kernel copies the filter program before `setsockopt` returns.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::from_ref(&prog).cast::<libc::c_void>(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // Best-effort `TCP_REPAIR = 1` (Linux IPPROTO_TCP option 19) so closing the silenced
    // socket on session teardown does not emit a kernel FIN/RST. Ignored if unprivileged.
    const TCP_REPAIR: libc::c_int = 19;
    let repair_on: libc::c_int = 1;
    // SAFETY: `repair_on` is a valid initialized `c_int` for the duration of `setsockopt`.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_REPAIR,
            std::ptr::from_ref(&repair_on).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    Ok(())
}

/// Query the Linux/Android kernel's current path MTU (`IP_MTU` / `IPV6_MTU`) cached for
/// a connected socket descriptor, clamped into `576..=u16::MAX`.
///
/// Requires no privileges and emits no network packets.
#[allow(unsafe_code)]
pub fn query_socket_ip_mtu(fd: BorrowedFd<'_>) -> io::Result<u16> {
    let mut mtu: libc::c_int = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid live borrowed descriptor; `mtu` and `len` are valid initialized
    // stack storage for the duration of this synchronous `getsockopt` call.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU,
            std::ptr::from_mut(&mut mtu).cast::<libc::c_void>(),
            std::ptr::from_mut(&mut len),
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOPROTOOPT) {
            len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: same as above for dual-stack / IPv6 sockets.
            let rc6 = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU,
                    std::ptr::from_mut(&mut mtu).cast::<libc::c_void>(),
                    std::ptr::from_mut(&mut len),
                )
            };
            if rc6 < 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            return Err(err);
        }
    }
    if mtu < 576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel reported IP path MTU below IPv4 minimum (576)",
        ));
    }
    let clamped = mtu.min(i32::from(u16::MAX)) as u16;
    Ok(clamped)
}

/// Query the kernel's route/cached IPv4 path MTU toward `remote` via a local connected
/// UDP socket lookup (`IP_MTU`). Emits zero packets and requires no elevated privileges.
pub fn probe_ipv4_route_mtu(remote: std::net::SocketAddrV4) -> io::Result<u16> {
    let sock = std::net::UdpSocket::bind(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::UNSPECIFIED,
        0,
    ))?;
    sock.connect(remote)?;
    query_socket_ip_mtu(sock.as_fd())
}

fn open_tun_device_node() -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    // Android kernels expose `/dev/tun` directly (sometimes with `/dev/net/tun` symlinked);
    // desktop Linux uses `/dev/net/tun`.
    let candidates: [&str; 2] = if cfg!(target_os = "android") {
        ["/dev/tun", "/dev/net/tun"]
    } else {
        ["/dev/net/tun", "/dev/tun"]
    };
    let mut last_err = None;
    for path in candidates {
        match opts.open(path) {
            Ok(file) => return Ok(file),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "missing /dev/net/tun and /dev/tun device nodes",
        )
    }))
}

/// Owned device descriptor in the current network namespace.
pub struct TunTap {
    file: File,
    name: String,
    layer: PacketLayer,
}
impl TunTap {
    /// Attach/create an explicitly named device; requires kernel permission.
    pub fn attach(name: &str, layer: PacketLayer) -> io::Result<Self> {
        validate_name(name)?;
        let file = open_tun_device_node()?;
        let name = attach_ioctl(file.as_raw_fd(), name, layer)?;
        Ok(Self { file, name, layer })
    }
    /// Effective kernel device name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Create (or adopt) a persistent named device owned by `owner` (a uid),
    /// as `ip tuntap add` does; it survives this process. Returns the
    /// effective name. Requires CAP_NET_ADMIN.
    pub fn create_persistent(
        name: &str,
        layer: PacketLayer,
        owner: Option<u32>,
    ) -> io::Result<String> {
        let device = Self::attach(name, layer)?;
        let fd = device.file.as_raw_fd();
        if let Some(owner) = owner {
            value_ioctl(fd, libc::TUNSETOWNER, libc::c_ulong::from(owner))?;
        }
        value_ioctl(fd, libc::TUNSETPERSIST, 1)?;
        Ok(device.name)
    }
}

// SAFETY REVIEW: TUNSETOWNER and TUNSETPERSIST take their argument by value;
// no pointer crosses the boundary and the FD stays owned by the caller.
#[allow(unsafe_code)]
fn value_ioctl(fd: RawFd, request: libc::Ioctl, value: libc::c_ulong) -> io::Result<()> {
    // SAFETY: fd is a live /dev/net/tun or /dev/tun descriptor attached by TUNSETIFF; both
    // requests read only the integer argument.
    let result = unsafe { libc::ioctl(fd, request, value) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
impl AsRawFd for TunTap {
    /// Borrowed descriptor for readiness registration; the device keeps ownership.
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}
impl AsFd for TunTap {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}
impl PacketDevice for TunTap {
    type Error = io::Error;
    fn layer(&self) -> PacketLayer {
        self.layer
    }
    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        if buffer.len() < READ_BUFFER_BYTES {
            return Err(invalid(
                "receive buffer too small to detect oversized packets",
            ));
        }
        match self.file.read(buffer) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN/TAP descriptor closed",
            )),
            Ok(size) => {
                validate_packet(self.layer, &buffer[..size])?;
                Ok(Some(size))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<()> {
        validate_packet(self.layer, packet)?;
        let written = self.file.write(packet)?;
        if written != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial TUN/TAP packet write",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_reject_implicit_templates_and_invalid_inputs() {
        for name in ["", "tun%d", "../tun", "bad name", "abcdefghijklmnop", "tün"] {
            assert!(validate_name(name).is_err());
        }
        assert!(validate_name("tun0").is_ok());
        assert!(validate_name("l2t-tap_1").is_ok());
    }
    #[test]
    fn native_packet_layer_and_limits_are_checked() {
        assert!(validate_packet(PacketLayer::Ethernet, &[0; 14]).is_ok());
        assert!(validate_packet(PacketLayer::Ethernet, &[0; 13]).is_err());
        assert!(validate_packet(PacketLayer::Ip, &[0x45; 20]).is_ok());
        assert!(validate_packet(PacketLayer::Ip, &[0x60; 40]).is_ok());
        assert!(validate_packet(PacketLayer::Ip, &[0; 40]).is_err());
        assert!(validate_packet(PacketLayer::Ethernet, &vec![0; MAX_PACKET_BYTES + 1]).is_err());
    }
    #[test]
    fn silence_tcp_socket_attaches_drop_filter_on_loopback_socket() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let client = std::net::TcpStream::connect(addr)?;
        let (server, _) = listener.accept()?;
        let result = silence_tcp_socket(std::os::fd::AsFd::as_fd(&client));
        // Some hosted kernels deny even a classic socket filter. Verify that
        // policy independently on the peer and require the original errno.
        if let Err(error) = &result
            && error.kind() == io::ErrorKind::PermissionDenied
            && let Err(probe) = socket2::SockRef::from(&server)
                .attach_filter(&[socket2::SockFilter::new(0x06, 0, 0, 0)])
            && probe.raw_os_error() == error.raw_os_error()
        {
            eprintln!("socket filter denied on both loopback sockets: {error}");
            return Ok(());
        }
        result
    }
    #[test]
    fn query_ip_mtu_reports_valid_loopback_mtu() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let client = std::net::TcpStream::connect(addr)?;
        let (_server, _) = listener.accept()?;
        let tcp_mtu = query_socket_ip_mtu(std::os::fd::AsFd::as_fd(&client))?;
        assert!(tcp_mtu >= 1500, "unexpected loopback TCP IP_MTU {tcp_mtu}");
        let route_mtu = probe_ipv4_route_mtu(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            443,
        ))?;
        assert!(
            route_mtu >= 1500,
            "unexpected loopback route IP_MTU {route_mtu}"
        );
        Ok(())
    }
}
