use super::{Driver, PacketIo, bridge};
use l2tunnel_raw_tcp::{Config, Millis, Role, TcpEngine};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tokio::io::DuplexStream;

/// High-byte `SO_MARK` mask reserved for Android root `raw-packet` ownership.
///
/// Android `netd` places `netId` (bits 0..15), `explicitlySelected` (bit 16),
/// `protectedFromVpn` (bit 17), and permission/billing bits in bits 0..23;
/// keeping raw-packet ownership in bits 24..31 lets `VpnService.protect()` and
/// exact-tuple `iptables -m mark ! --mark ...` RST suppression coexist without
/// clobbering either side.
pub const ANDROID_RAW_MARK_MASK: u32 = 0xFF00_0000;

/// Default non-zero high-byte `SO_MARK` prefix for Android root `raw-packet`.
pub const ANDROID_RAW_MARK_VALUE: u32 = 0x1200_0000;

/// Original nonblocking raw descriptor and its unmarked TCP port reservation.
///
/// This opaque owner implements [`PacketIo`]. Moving it into the from-birth
/// handoff runtime preserves both original descriptors; dropping it releases
/// both. No descriptor cloning, mark mutation or TCP processing is exposed.
pub struct RawSocket {
    raw: Socket,
    peer: SockAddr,
    ports: (u16, u16),
    _reservation: Socket,
}

/// Open only in a non-initial namespace with an existing exact-tuple RST rule.
///
/// Requires CAP_NET_RAW and read access to the namespace's iptables rules. The
/// embedding lab owns the rule for this entire driver's lifetime. This function
/// never installs rules or connects/listens on a kernel TCP socket.
pub fn open(config: Config, role: Role) -> io::Result<(DuplexStream, Driver<RawSocket>)> {
    open_socket(config, role, None)
}

/// Open with an explicit nonzero mark that distinguishes owned TCP from kernel RST.
///
/// Requires an existing finite canonical OUTPUT policy containing only ACCEPT
/// policy plus exact-tuple RST drops for packets whose mark differs. The adapter
/// validates that policy, sets/reads back the raw descriptor mark and never changes
/// firewall state. The kernel port reservation stays unmarked. The embedding
/// namespace owner must preserve this policy for the descriptor's full lifetime.
pub fn open_marked(
    config: Config,
    role: Role,
    mark: u32,
) -> io::Result<(DuplexStream, Driver<RawSocket>)> {
    open_socket(config, role, Some(owned_mark(mark)?))
}

/// Open original marked packet I/O without creating a stream or TCP driver.
///
/// All configured bounds are validated before external inspection or socket
/// creation. Namespace, exact-tuple OUTPUT policy and mark readback requirements
/// match [`open_marked`]. The returned owner retains the same raw descriptor and
/// unmarked bound port reservation, with no packet reads, writes or tasks. Move
/// it directly into the from-birth handoff runtime before driving TCP or TLS.
/// The caller must preserve its owned namespace and policy for the entire owner
/// lifetime. This function does not qualify the native packet-phase profile.
///
/// Errors drop all partially created descriptors and never select a fallback.
pub fn open_packet_marked(config: Config, role: Role, mark: u32) -> io::Result<RawSocket> {
    prepare_socket(config, role, Some(owned_mark(mark)?))
}

/// Resolve the platform `iptables` executable path (`/system/bin/iptables` on
/// Android, `/usr/sbin/iptables` or `/sbin/iptables` on Linux).
pub fn android_iptables_binary() -> &'static str {
    let candidates: &[&str] = if cfg!(target_os = "android") {
        &[
            "/system/bin/iptables",
            "/sbin/iptables",
            "/usr/sbin/iptables",
        ]
    } else {
        &[
            "/usr/sbin/iptables",
            "/sbin/iptables",
            "/system/bin/iptables",
        ]
    };
    candidates
        .iter()
        .copied()
        .find(|path| Path::new(path).is_file())
        .unwrap_or(if cfg!(target_os = "android") {
            "/system/bin/iptables"
        } else {
            "/usr/sbin/iptables"
        })
}

/// Compose an Android-compatible `SO_MARK` that preserves `netd` bits `0..23`
/// (`netId`, `explicitlySelected`, `protectedFromVpn`) while asserting a
/// nonzero ownership tag in bits `24..31`.
pub fn compose_android_mark(base_mark: u32, mark_prefix: u32) -> io::Result<u32> {
    let high = mark_prefix & ANDROID_RAW_MARK_MASK;
    if high == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Android raw mark prefix must be nonzero in bits 24..31 (0xFF000000)",
        ));
    }
    Ok((base_mark & !ANDROID_RAW_MARK_MASK) | high)
}

/// Build the canonical exact-tuple `iptables` OUTPUT rule match arguments for
/// Android root `raw-packet` kernel-RST suppression (without action verb `-I`/`-C`/`-D`).
pub fn android_rst_rule_args(
    local: SocketAddrV4,
    peer: SocketAddrV4,
    mark_prefix: u32,
) -> io::Result<Vec<String>> {
    let high = mark_prefix & ANDROID_RAW_MARK_MASK;
    if high == 0 || local.port() == 0 || peer.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Android RST rule requires nonzero ports and high-byte mark",
        ));
    }
    Ok(vec![
        "-s".into(),
        format!("{}/32", local.ip()),
        "-d".into(),
        format!("{}/32", peer.ip()),
        "-p".into(),
        "tcp".into(),
        "--sport".into(),
        local.port().to_string(),
        "--dport".into(),
        peer.port().to_string(),
        "--tcp-flags".into(),
        "RST".into(),
        "RST".into(),
        "-m".into(),
        "mark".into(),
        "!".into(),
        "--mark".into(),
        format!("{high:#010x}/{ANDROID_RAW_MARK_MASK:#010x}"),
        "-j".into(),
        "DROP".into(),
    ])
}

/// Borrowed callback invoked to protect a newly created raw socket FD via
/// Android `VpnService.protect()` before applying the high-byte raw ownership mark.
pub type AndroidSocketProtector<'a> = &'a dyn Fn(BorrowedFd<'_>) -> io::Result<()>;

/// Open a marked raw IPv4/TCP socket for rooted Android (`su` or Shizuku UID 0).
///
/// Unlike [`open_packet_marked`] (which requires a pristine isolated Linux
/// network namespace), Android's root network namespace already contains
/// `netd`-owned `OUTPUT` chains. This entrypoint still enforces:
/// 1. Full [`TcpEngine`] parameter validation before any external inspection.
/// 2. Presence of the exact-tuple kernel-RST suppression rule matching
///    [`android_rst_rule_args`] (`PermissionDenied` if absent; never installs
///    or modifies firewall rules itself).
/// 3. Optional `VpnService.protect()` handoff BEFORE setting the high-byte
///    ownership mark so `netd` `fwmark` bits `0..23` stay intact.
/// 4. Verified `SO_MARK` readback, `IP_HDRINCL`, nonblocking mode, bounded
///    socket buffers, and an unmarked TCP port reservation.
pub fn open_android_packet_marked(
    config: Config,
    role: Role,
    mark_prefix: u32,
    protect: Option<AndroidSocketProtector<'_>>,
) -> io::Result<RawSocket> {
    let _validated = TcpEngine::new(config, role, Millis(0)).map_err(io::Error::other)?;
    let rule_args = android_rst_rule_args(config.local, config.peer, mark_prefix)?;
    let mut check_args = vec!["-w".into(), "2".into(), "-C".into(), "OUTPUT".into()];
    check_args.extend(rule_args);
    let policy = Command::new(android_iptables_binary())
        .args(&check_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !policy.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing owned exact-tuple Android RST suppression rule",
        ));
    }
    let reservation = reserve_port(config.local)?;
    let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    if let Some(protect_fn) = protect {
        protect_fn(raw.as_fd())?;
    }
    let base_mark = raw.mark().unwrap_or(0);
    let effective_mark = compose_android_mark(base_mark, mark_prefix)?;
    raw.set_mark(effective_mark)?;
    if raw.mark()? != effective_mark {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owned Android raw mark readback differs",
        ));
    }
    raw.set_header_included_v4(true)?;
    raw.set_nonblocking(true)?;
    raw.set_recv_buffer_size((config.mtu * config.packet_slots).min(4_194_304))?;
    raw.set_send_buffer_size((config.mtu * config.packet_slots).min(4_194_304))?;
    raw.bind(&SockAddr::from(SocketAddr::V4(SocketAddrV4::new(
        *config.local.ip(),
        0,
    ))))?;
    let peer = SockAddr::from(SocketAddr::V4(SocketAddrV4::new(*config.peer.ip(), 0)));
    Ok(RawSocket {
        raw,
        peer,
        ports: (config.local.port(), config.peer.port()),
        _reservation: reservation,
    })
}

fn owned_mark(mark: u32) -> io::Result<NonZeroU32> {
    NonZeroU32::new(mark).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "owned raw mark must be nonzero",
        )
    })
}

fn open_socket(
    config: Config,
    role: Role,
    mark: Option<NonZeroU32>,
) -> io::Result<(DuplexStream, Driver<RawSocket>)> {
    bridge(config, role, prepare_socket(config, role, mark)?)
}

fn prepare_socket(config: Config, role: Role, mark: Option<NonZeroU32>) -> io::Result<RawSocket> {
    // Validate all capacities and maintained TCP setup before any socket or
    // external inspection. This temporary owner has no packet I/O and is never
    // polled; the original native descriptor is created only below.
    let _validated = TcpEngine::new(config, role, Millis(0)).map_err(io::Error::other)?;
    let current = std::fs::metadata("/proc/self/ns/net")?.ino();
    let initial = std::fs::metadata("/proc/1/ns/net")?.ino();
    validate_namespace(current, initial)?;
    if let Some(mark) = mark {
        let output = read_marked_policy()?;
        let text = std::str::from_utf8(&output).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 marked OUTPUT policy")
        })?;
        let target = marked_target(config, mark);
        validate_marked_policy(text, &target, mark)?;
    } else {
        let policy = Command::new("/usr/sbin/iptables")
            .args([
                "-w",
                "1",
                "-C",
                "OUTPUT",
                "-p",
                "tcp",
                "-s",
                &config.local.ip().to_string(),
                "--sport",
                &config.local.port().to_string(),
                "-d",
                &config.peer.ip().to_string(),
                "--dport",
                &config.peer.port().to_string(),
                "--tcp-flags",
                "RST",
                "RST",
                "-j",
                "DROP",
            ])
            .output()?;
        if !policy.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "missing owned exact-tuple RST suppression rule",
            ));
        }
    }
    let reservation = reserve_port(config.local)?;
    let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    if let Some(mark) = mark {
        raw.set_mark(mark.get())?;
        if raw.mark()? != mark.get() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owned raw mark readback differs",
            ));
        }
    }
    raw.set_header_included_v4(true)?;
    raw.set_nonblocking(true)?;
    let requested = config.mtu.saturating_mul(config.packet_slots).min(4 << 20);
    raw.set_recv_buffer_size(requested)?;
    #[cfg(target_os = "linux")]
    if config.packet_slots > 1024
        && let Ok(granted) = raw.recv_buffer_size()
        && let Some(size) = receive_buffer_retry(requested, granted)
    {
        // Only an explicit large IPv4 receive window can exceed 1024 slots.
        // Like Hub, retry on this owned socket only. CAP_NET_RAW alone does
        // not allow the retry. In that case retain the ordinary grant.
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size_force(&raw, size);
    }
    raw.set_send_buffer_size(requested)?;
    raw.bind(&SockAddr::from(SocketAddr::V4(SocketAddrV4::new(
        *config.local.ip(),
        0,
    ))))?;
    let peer = SockAddr::from(SocketAddr::V4(SocketAddrV4::new(*config.peer.ip(), 0)));
    Ok(RawSocket {
        raw,
        peer,
        ports: (config.local.port(), config.peer.port()),
        _reservation: reservation,
    })
}

#[cfg(target_os = "linux")]
fn receive_buffer_retry(requested: usize, granted: usize) -> Option<usize> {
    // Linux reports twice the SO_RCVBUF request, including skb accounting.
    (granted / 2 < requested).then_some(requested)
}

fn reserve_port(local: SocketAddrV4) -> io::Result<Socket> {
    let reservation = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    reservation.bind(&SockAddr::from(SocketAddr::V4(local)))?;
    Ok(reservation)
}

fn validate_namespace(current: u64, initial: u64) -> io::Result<()> {
    if current == initial {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "raw profile requires a separate owned network namespace",
        ));
    }
    Ok(())
}

fn marked_target(config: Config, mark: NonZeroU32) -> String {
    format!(
        "-A OUTPUT -s {}/32 -d {}/32 -p tcp -m tcp --sport {} --dport {} --tcp-flags RST RST -m mark ! --mark {:#x} -j DROP",
        config.local.ip(),
        config.peer.ip(),
        config.local.port(),
        config.peer.port(),
        mark.get()
    )
}

fn read_marked_policy() -> io::Result<Vec<u8>> {
    let mut child = Command::new("/usr/sbin/iptables")
        .args(["-w", "1", "-S", "OUTPUT"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing policy inspection pipe"))
        .and_then(|stdout| stdout.take(65_537).read_to_end(&mut output));
    if read.is_err() || output.len() > 65_536 {
        let _ = child.kill();
        let _ = child.wait();
        read?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "marked OUTPUT policy exceeds read bound",
        ));
    }
    if !child.wait()?.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot read owned marked OUTPUT policy",
        ));
    }
    Ok(output)
}

fn validate_marked_policy(text: &str, target: &str, mark: NonZeroU32) -> io::Result<()> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected owned marked OUTPUT policy",
        )
    };
    if text.len() > 65_536 {
        return Err(denied());
    }
    let mut lines = text.lines();
    if lines.next() != Some("-P OUTPUT ACCEPT") {
        return Err(denied());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut found = false;
    let expected_mark = format!("{:#x}", mark.get());
    for line in lines {
        if seen.len() == 64 || !seen.insert(line) {
            return Err(denied());
        }
        let words: Vec<_> = line.split_ascii_whitespace().collect();
        if words.len() != 24 {
            return Err(denied());
        }
        for (index, expected) in [
            (0, "-A"),
            (1, "OUTPUT"),
            (2, "-s"),
            (4, "-d"),
            (6, "-p"),
            (7, "tcp"),
            (8, "-m"),
            (9, "tcp"),
            (10, "--sport"),
            (12, "--dport"),
            (14, "--tcp-flags"),
            (15, "RST"),
            (16, "RST"),
            (17, "-m"),
            (18, "mark"),
            (19, "!"),
            (20, "--mark"),
            (22, "-j"),
            (23, "DROP"),
        ] {
            if words[index] != expected {
                return Err(denied());
            }
        }
        for index in [3, 5] {
            if words[index]
                .strip_suffix("/32")
                .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
                .is_none()
            {
                return Err(denied());
            }
        }
        for index in [11, 13] {
            if words[index]
                .parse::<u16>()
                .ok()
                .is_none_or(|port| port == 0)
            {
                return Err(denied());
            }
        }
        if words[21] != expected_mark {
            return Err(denied());
        }
        found |= line == target;
    }
    if !found {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_readback_includes_double_the_buffer_request() {
        assert_eq!(receive_buffer_retry(4 << 20, 425_984), Some(4 << 20));
        assert_eq!(receive_buffer_retry(4 << 20, 8 << 20), None);
        assert_eq!(receive_buffer_retry(2 << 20, 8 << 20), None);
    }
    const RULE: &str = "-A OUTPUT -s 192.0.2.2/32 -d 192.0.2.6/32 -p tcp -m tcp --sport 24440 --dport 24441 --tcp-flags RST RST -m mark ! --mark 0x12aa0001 -j DROP";
    fn check(text: &str) -> io::Result<()> {
        let mark = NonZeroU32::new(0x12aa0001).ok_or_else(|| io::Error::other("test mark"))?;
        validate_marked_policy(text, RULE, mark)
    }
    #[test]
    fn exact_marked_policy_accepts_bounded_distinct_tuples() -> io::Result<()> {
        let mut text = format!("-P OUTPUT ACCEPT\n{RULE}\n");
        check(&text)?;
        for port in 24442..24505 {
            text.push_str(&RULE.replace("24440", &port.to_string()));
            text.push('\n');
        }
        check(&text)?;
        text.push_str(&RULE.replace("24440", "24506"));
        assert!(check(&text).is_err());
        Ok(())
    }
    #[test]
    fn marked_policy_rejects_bypass_broad_unknown_and_duplicate_rules() {
        let text = format!("-P OUTPUT ACCEPT\n{RULE}\n");
        for changed in [
            text.replace("0x12aa0001", "0x12aa0002"),
            text.replace("0x12aa0001", "0x12aa0001/0xff"),
            text.replace("/32", "/24"),
            text.replace("--sport 24440", "--sport 0"),
            text.replace("--dport 24441", "--dport 65536"),
            text.replace("! --mark", "--mark"),
            text.replace("-j DROP", "-j ACCEPT"),
            text.replace("-j DROP", "-j OTHER"),
            text.replace("--tcp-flags RST RST", "--tcp-flags SYN SYN"),
            text.replace("-P OUTPUT ACCEPT", "-P OUTPUT DROP"),
            format!("{text}{RULE}\n"),
            format!("{text}-A OUTPUT -j ACCEPT\n"),
            format!("-P OUTPUT ACCEPT\n-A OUTPUT -j ACCEPT\n{RULE}\n"),
            "-P OUTPUT ACCEPT\n".to_string(),
            String::new(),
            "x".repeat(65537),
        ] {
            assert!(check(&changed).is_err(), "accepted {changed}");
        }
    }

    #[test]
    fn android_mark_composition_preserves_netd_bits_and_enforces_high_byte() -> io::Result<()> {
        // Typical Android netd fwmark: protectedFromVpn (0x20000) | explicitlySelected (0x10000) | netId (0x64).
        let netd_mark = 0x0003_0064_u32;
        let composed = compose_android_mark(netd_mark, ANDROID_RAW_MARK_VALUE)?;
        assert_eq!(composed & 0x00FF_FFFF, netd_mark);
        assert_eq!(composed & ANDROID_RAW_MARK_MASK, ANDROID_RAW_MARK_VALUE);
        assert_eq!(composed, 0x1203_0064);

        // Standalone root (no VpnService protect): base_mark == 0 still gets high-byte mark.
        assert_eq!(
            compose_android_mark(0, ANDROID_RAW_MARK_VALUE)?,
            ANDROID_RAW_MARK_VALUE
        );
        // Zero high byte is refused.
        assert!(compose_android_mark(netd_mark, 0x0000_0001).is_err());

        let local: SocketAddrV4 = "192.168.1.50:41234"
            .parse()
            .map_err(|_| io::Error::other("local"))?;
        let peer: SocketAddrV4 = "203.0.113.10:443"
            .parse()
            .map_err(|_| io::Error::other("peer"))?;
        let args = android_rst_rule_args(local, peer, ANDROID_RAW_MARK_VALUE)?;
        assert_eq!(
            args.join(" "),
            "-s 192.168.1.50/32 -d 203.0.113.10/32 -p tcp --sport 41234 --dport 443 --tcp-flags RST RST -m mark ! --mark 0x12000000/0xff000000 -j DROP"
        );
        Ok(())
    }
}

// Emit one bounded diagnostic immediately before returning the original error.
// The error itself is never wrapped, so kind/raw_os_error remain authoritative.
fn report_error(
    operation: &str,
    error: &io::Error,
    bytes: usize,
    flags: Option<u8>,
    ports: (u16, u16),
) {
    let errno = error
        .raw_os_error()
        .map_or_else(|| "null".to_owned(), |value| value.to_string());
    let flags = flags.map_or_else(|| "null".to_owned(), |value| value.to_string());
    let _ = writeln!(
        io::stderr(),
        "{{\"kind\":\"raw_socket_error\",\"operation\":\"{operation}\",\"error_kind\":\"{:?}\",\"raw_os_error\":{errno},\"packet_bytes\":{bytes},\"tcp_flags\":{flags},\"local_port\":{},\"peer_port\":{}}}",
        error.kind(),
        ports.0,
        ports.1
    );
}

// Neither EINTR nor ENOBUFS accepted any part of this datagram. Return
// custody to the existing bounded retry path, never loop inside send_to.
// A short successful return gives no such guarantee and must stay terminal.
pub(crate) fn packet_send_result(result: io::Result<usize>, length: usize) -> io::Result<()> {
    match result {
        Ok(size) if size == length => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial raw packet send",
        )),
        Err(e) if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(105) => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(e) => Err(e),
    }
}

impl PacketIo for RawSocket {
    fn receive(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        match self.raw.read(output) {
            Ok(size) => Ok(Some(size)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => {
                report_error("read", &error, 0, None, self.ports);
                Err(error)
            }
        }
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        packet_send_result(self.raw.send_to(packet, &self.peer), packet.len()).inspect_err(
            |error| {
                if error.kind() != io::ErrorKind::WouldBlock {
                    let flags = packet
                        .first()
                        .and_then(|first| packet.get(usize::from(first & 15) * 4 + 13))
                        .copied();
                    report_error("send_to", error, packet.len(), flags, self.ports);
                }
            },
        )
    }
}

#[cfg(test)]
#[path = "linux_native_tests.rs"]
mod native_policy_tests;

#[cfg(test)]
#[path = "linux_packet_tests.rs"]
mod packet_open_tests;
