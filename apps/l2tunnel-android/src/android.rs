use l2tunnel_client_core::carriers::{CoverSession, HubCarrierStatus};
use l2tunnel_client_core::hub_config::{
    HUB_CONFIG_VERSION, HubAttachment, HubClientFileConfig, HubForwardExit, encode_hex,
};
use l2tunnel_client_core::raw_packet::common::PacketOpener;
use l2tunnel_client_core::secure_udp::native_client::AndroidClientProfile;
use l2tunnel_client_core::service::hub_backend::{HubCommands, hub_control_tuning_view};
use l2tunnel_client_core::service::hub_tests::HubTests;
use l2tunnel_client_core::{local, native::Native, service};
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_platform_linux::TunTap;
use l2tunnel_platform_linux::netconf::{Netconf, Prefix, Route};
use l2tunnel_platform_vxlan::{VxlanConfig, VxlanDevice};
use l2tunnel_raw_io::{
    ANDROID_RAW_MARK_VALUE, AndroidSocketProtector, PacketIo, RawSocket, android_iptables_binary,
    android_rst_rule_args, open_android_packet_marked,
};
use l2tunnel_runtime::hub::{HubClientControl, HubSocketProtector};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, SendAncillaryBuffer, SendAncillaryMessage,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    net::{IpAddr, SocketAddrV4},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const IPC_WAIT: Duration = Duration::from_secs(4);
const DEFAULT_TAP_DEVICE: &str = "l2t-tap0";

fn protocol() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Android FD broker response",
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CommandMode {
    Keygen {
        out_dir: PathBuf,
    },
    Run {
        directory: PathBuf,
        api_socket: PathBuf,
        broker_name: String,
        broker_uid: u32,
        privileged: bool,
        no_vpn_broker: bool,
    },
}

fn parse_args<I>(iter: I, default_uid: u32) -> io::Result<CommandMode>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = iter.into_iter();
    let first = args.next().ok_or_else(protocol)?;
    if first == "--keygen" {
        let out_dir = PathBuf::from(args.next().ok_or_else(protocol)?);
        if args.next().is_some() {
            return Err(protocol());
        }
        return Ok(CommandMode::Keygen { out_dir });
    }
    let directory = PathBuf::from(first);
    let api_socket = PathBuf::from(args.next().ok_or_else(protocol)?);
    let broker_name = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or_else(protocol)?;
    let mut broker_uid = default_uid;
    let mut privileged = false;
    let mut no_vpn_broker = false;
    while let Some(flag) = args.next() {
        let flag_str = flag.to_str().ok_or_else(protocol)?;
        match flag_str {
            "--broker-uid" => {
                let raw = args
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .ok_or_else(protocol)?;
                broker_uid = raw.parse::<u32>().map_err(|_| protocol())?;
            }
            "--privileged" => privileged = true,
            "--no-vpn-broker" => no_vpn_broker = true,
            _ => return Err(protocol()),
        }
    }
    Ok(CommandMode::Run {
        directory,
        api_socket,
        broker_name,
        broker_uid,
        privileged,
        no_vpn_broker,
    })
}

fn is_effective_root() -> bool {
    rustix::process::geteuid().is_root()
}

fn ensure_root(feature: &str) -> io::Result<()> {
    if !is_effective_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{feature} requires root (UID 0 via su or Shizuku in root mode); current euid={}",
                rustix::process::geteuid().as_raw()
            ),
        ));
    }
    Ok(())
}

/// When running elevated as UID 0 (`su` or Shizuku root), ensure the Local API v5
/// Unix socket is owned by the Android app UID (`mode 0600`) so the unprivileged
/// UI/service process can connect while foreign apps remain blocked.
fn align_api_socket_owner(path: &Path, app_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if is_effective_root() && app_uid != 0 {
        let uid = rustix::process::Uid::from_raw(app_uid);
        let gid = rustix::process::Gid::from_raw(app_uid);
        rustix::fs::chown(path, Some(uid), Some(gid))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn open_with_uid(name: &str, expected_uid: u32) -> io::Result<UnixStream> {
    let address = net::SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let fd = net::socket_with(
        net::AddressFamily::UNIX,
        net::SocketType::STREAM,
        net::SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &address)?;
    if net::sockopt::socket_peercred(&fd)?.uid.as_raw() != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Android broker UID mismatch",
        ));
    }
    let socket = UnixStream::from(fd);
    socket.set_read_timeout(Some(IPC_WAIT))?;
    socket.set_write_timeout(Some(IPC_WAIT))?;
    Ok(socket)
}

fn protect_with_uid(name: &str, expected_uid: u32, fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut socket = open_with_uid(name, expected_uid)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd];
    if !control.push(SendAncillaryMessage::ScmRights(&fds))
        || net::sendmsg(
            &socket,
            &[IoSlice::new(b"P")],
            &mut control,
            net::SendFlags::NOSIGNAL,
        )? != 1
    {
        return Err(protocol());
    }
    let mut result = [0];
    socket.read_exact(&mut result)?;
    if result != *b"1" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VpnService refused the outer socket",
        ));
    }
    Ok(())
}

fn open_tun_device_with_uid(name: &str, expected_uid: u32) -> io::Result<Tun> {
    let mut socket = open_with_uid(name, expected_uid)?;
    socket.write_all(b"T")?;
    let mut reply = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = net::recvmsg(
        &socket,
        &mut [IoSliceMut::new(&mut reply)],
        &mut control,
        net::RecvFlags::CMSG_CLOEXEC,
    )?;
    if msg.bytes != 1 || msg.flags.contains(net::ReturnFlags::CTRUNC) || reply != *b"1" {
        return Err(protocol());
    }
    let mut descriptor: Option<OwnedFd> = None;
    for value in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = value {
            for fd in fds {
                if descriptor.replace(fd).is_some() {
                    return Err(protocol());
                }
            }
        }
    }
    let file = File::from(descriptor.ok_or_else(protocol)?);
    let flags = rustix::fs::fcntl_getfl(&file)?;
    rustix::fs::fcntl_setfl(&file, flags | rustix::fs::OFlags::NONBLOCK)?;
    Ok(Tun(file))
}

fn open_tun_with_uid(name: &str, expected_uid: u32) -> io::Result<Native> {
    Ok(Native::new(open_tun_device_with_uid(name, expected_uid)?))
}

struct Tun(File);
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
impl PacketDevice for Tun {
    type Error = io::Error;
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }
    fn receive(&mut self, data: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0.read(data) {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn transmit(&mut self, data: &[u8]) -> io::Result<()> {
        if self.0.write(data)? == data.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::WriteZero.into())
        }
    }
}

/// Optional interface address and routes from `android_vpn.json` used when
/// configuring a rooted kernel TAP (`IFF_TAP`) interface via `rtnetlink`.
#[derive(Clone, Debug, Default)]
struct AndroidTapNetConfig {
    address: Option<Prefix>,
    routes: Vec<Prefix>,
}

fn load_android_tap_net_config(directory: &Path) -> AndroidTapNetConfig {
    let vpn_path = directory.join("android_vpn.json");
    let Ok(raw) = std::fs::read_to_string(vpn_path) else {
        return AndroidTapNetConfig::default();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return AndroidTapNetConfig::default();
    };
    let address = val
        .get("tun_address")
        .and_then(|v| v.as_str())
        .zip(val.get("tun_prefix").and_then(|v| v.as_u64()))
        .and_then(|(addr_str, pfx)| {
            let ip: IpAddr = addr_str.trim().parse().ok()?;
            let len = u8::try_from(pfx).ok()?;
            Prefix::new(ip, len).ok()
        });
    let mut routes = Vec::new();
    if let Some(arr) = val.get("routes").and_then(|v| v.as_array()) {
        for entry in arr {
            if let Some(s) = entry.as_str()
                && let Ok(prefix) = Prefix::parse(s.trim())
            {
                routes.push(prefix);
            }
        }
    }
    AndroidTapNetConfig { address, routes }
}

/// Plans routes for a rooted TAP interface, ensuring an explicit host bypass
/// route for `peer_ip` via the pre-existing default route whenever any TAP
/// route would otherwise capture `peer_ip`.
fn plan_tap_routes(
    existing_routes: &[Route],
    tap_index: u32,
    peer_ip: IpAddr,
    requested: &[Prefix],
) -> Vec<Route> {
    let mut planned = Vec::new();
    let captures_peer = requested.iter().any(|p| p.contains(peer_ip));
    if captures_peer
        && let Some(default_route) = existing_routes.iter().find(|r| {
            r.destination.length == 0
                && r.destination.address.is_ipv4() == peer_ip.is_ipv4()
                && r.device != Some(tap_index)
        })
    {
        let host_len = if peer_ip.is_ipv4() { 32 } else { 128 };
        if let Ok(peer_prefix) = Prefix::new(peer_ip, host_len) {
            planned.push(Route {
                destination: peer_prefix,
                gateway: default_route.gateway,
                device: default_route.device,
                metric: Some(10),
            });
        }
    }
    for prefix in requested {
        if prefix.length == 0 {
            // Use two half-default routes (0.0.0.0/1 + 128.0.0.0/1) so existing
            // system default routes are never replaced or destroyed on teardown.
            if prefix.address.is_ipv4() {
                for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                    if let Ok(dest) = Prefix::parse(half) {
                        planned.push(Route {
                            destination: dest,
                            gateway: None,
                            device: Some(tap_index),
                            metric: Some(50),
                        });
                    }
                }
            } else {
                for half in ["::/1", "8000::/1"] {
                    if let Ok(dest) = Prefix::parse(half) {
                        planned.push(Route {
                            destination: dest,
                            gateway: None,
                            device: Some(tap_index),
                            metric: Some(50),
                        });
                    }
                }
            }
        } else {
            planned.push(Route {
                destination: *prefix,
                gateway: None,
                device: Some(tap_index),
                metric: Some(50),
            });
        }
    }
    planned
}

/// One scoped Android policy-routing (`ip rule`) entry installed above Android
/// `netd`'s priority-10000 rules so rooted TAP routes in `table main` are reachable
/// by all apps and incoming reply packets without mutating `netd` rules.
#[derive(Clone, Debug, Eq, PartialEq)]
struct TapPolicyRule {
    ipv6: bool,
    args: Vec<String>,
}

fn android_ip_binary() -> &'static str {
    if Path::new("/system/bin/ip").is_file() {
        "/system/bin/ip"
    } else {
        "ip"
    }
}

/// Plans exact Android `ip rule` entries for a rooted TAP interface:
/// 1. Priority 9000 `goto 10000` bypass for `peer_ip` whenever TAP routes capture it
///    (keeps outer tunnel traffic on Android `netd`'s active Wi-Fi/cellular uplink).
/// 2. Priority 9050 `from <tap_ip> lookup main` so replies to inbound TAP traffic
///    always route back out the TAP interface.
/// 3. Priority 9100 `to <prefix> lookup main` for every requested TAP destination
///    (splitting `/0` into two `/1` halves so existing `netd` defaults stay intact).
fn plan_android_tap_policy_rules(
    peer_ip: IpAddr,
    tap_address: Option<Prefix>,
    requested: &[Prefix],
) -> Vec<TapPolicyRule> {
    let mut rules = Vec::new();
    let captures_peer = requested.iter().any(|p| p.contains(peer_ip));
    if captures_peer {
        let host_len = if peer_ip.is_ipv4() { 32 } else { 128 };
        rules.push(TapPolicyRule {
            ipv6: peer_ip.is_ipv6(),
            args: vec![
                "to".into(),
                format!("{peer_ip}/{host_len}"),
                "pref".into(),
                "9000".into(),
                "goto".into(),
                "10000".into(),
            ],
        });
    }
    if let Some(addr) = tap_address {
        let host_len = if addr.address.is_ipv4() { 32 } else { 128 };
        rules.push(TapPolicyRule {
            ipv6: addr.address.is_ipv6(),
            args: vec![
                "from".into(),
                format!("{}/{host_len}", addr.address),
                "pref".into(),
                "9050".into(),
                "lookup".into(),
                "main".into(),
            ],
        });
    }
    for prefix in requested {
        if prefix.length == 0 {
            let halves = if prefix.address.is_ipv4() {
                ["0.0.0.0/1", "128.0.0.0/1"]
            } else {
                ["::/1", "8000::/1"]
            };
            for half in halves {
                rules.push(TapPolicyRule {
                    ipv6: prefix.address.is_ipv6(),
                    args: vec![
                        "to".into(),
                        half.into(),
                        "pref".into(),
                        "9100".into(),
                        "lookup".into(),
                        "main".into(),
                    ],
                });
            }
        } else {
            rules.push(TapPolicyRule {
                ipv6: prefix.address.is_ipv6(),
                args: vec![
                    "to".into(),
                    format!("{}/{}", prefix.address, prefix.length),
                    "pref".into(),
                    "9100".into(),
                    "lookup".into(),
                    "main".into(),
                ],
            });
        }
    }
    rules
}

fn run_ip_rule_cmd(verb: &str, rule: &TapPolicyRule) -> io::Result<bool> {
    let mut cmd = Command::new(android_ip_binary());
    if rule.ipv6 {
        cmd.arg("-6");
    }
    cmd.args(["rule", verb]);
    cmd.args(&rule.args);
    let status = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    Ok(status.success())
}

struct TapRouteGuard {
    installed_routes: Mutex<Vec<Route>>,
    installed_rules: Mutex<Vec<TapPolicyRule>>,
}

impl TapRouteGuard {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            installed_routes: Mutex::new(Vec::new()),
            installed_rules: Mutex::new(Vec::new()),
        })
    }

    fn record(&self, route: Route) {
        if let Ok(mut list) = self.installed_routes.lock() {
            list.push(route);
        }
    }

    fn record_rule(&self, rule: TapPolicyRule) {
        if let Ok(mut list) = self.installed_rules.lock() {
            list.push(rule);
        }
    }

    fn cleanup_rules_sync(&self) {
        let rules = match self.installed_rules.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(_) => return,
        };
        for rule in rules.into_iter().rev() {
            let _ = run_ip_rule_cmd("del", &rule);
        }
    }

    async fn cleanup(&self) {
        self.cleanup_rules_sync();
        let routes = match self.installed_routes.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(_) => return,
        };
        if routes.is_empty() {
            return;
        }
        if let Ok(netconf) = Netconf::open() {
            for route in routes.into_iter().rev() {
                let _ = netconf.delete_route(&route).await;
            }
        }
    }
}

impl Drop for TapRouteGuard {
    fn drop(&mut self) {
        self.cleanup_rules_sync();
    }
}

/// Ethernet II header length subtracted from Common's maximum TAP frame ceiling
/// when configuring a kernel `IFF_TAP` interface's L3 payload MTU via `rtnetlink`.
const ETHERNET_HEADER_BYTES: u32 = 14;

/// Computes the kernel `IFF_TAP` L3 payload MTU so emitted Ethernet frames
/// (`mtu + 14` bytes) never exceed Common's `max_packet_bytes` frame ceiling.
fn android_tap_kernel_mtu(max_frame_bytes: u32) -> u32 {
    max_frame_bytes
        .saturating_sub(ETHERNET_HEADER_BYTES)
        .max(1280)
}

async fn configure_android_tap(
    tap_name: &str,
    mtu: u32,
    tap_mac: Option<[u8; 6]>,
    peer_ip: IpAddr,
    net_cfg: &AndroidTapNetConfig,
    guard: &TapRouteGuard,
) -> io::Result<()> {
    let netconf = Netconf::open()?;
    let link = netconf.link(tap_name).await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("attached TAP link '{tap_name}' not visible via rtnetlink"),
        )
    })?;
    if let Some(mac) = tap_mac {
        netconf.set_link_mac(link.index, mac).await?;
    }
    netconf.set_link(link.index, Some(mtu), Some(true)).await?;
    if let Some(addr) = net_cfg.address {
        match netconf.add_address(link.index, addr).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    if !net_cfg.routes.is_empty() {
        let existing = netconf.routes().await.unwrap_or_default();
        let planned = plan_tap_routes(&existing, link.index, peer_ip, &net_cfg.routes);
        for route in planned {
            match netconf.add_route(&route).await {
                Ok(()) => guard.record(route),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    // Android `netd` policy routing terminates at priority 32000 (`unreachable`)
    // without consulting `table main`. Install scoped `ip rule` entries above
    // priority 10000 so apps and inbound TAP replies route cleanly via `main`.
    for rule in plan_android_tap_policy_rules(peer_ip, net_cfg.address, &net_cfg.routes) {
        if run_ip_rule_cmd("add", &rule).unwrap_or(false) {
            guard.record_rule(rule);
        }
    }
    Ok(())
}

/// RAII guard owning one exact-tuple kernel-RST suppression rule installed in
/// `OUTPUT` for rooted Android Fake TCP (`raw-packet`). Dropping this guard
/// always removes the exact rule it inserted.
struct ScopedIptablesRstGuard {
    iptables_bin: &'static str,
    rule_args: Vec<String>,
    installed_by_us: bool,
}

impl ScopedIptablesRstGuard {
    fn install(local: SocketAddrV4, peer: SocketAddrV4, mark_prefix: u32) -> io::Result<Self> {
        let iptables_bin = android_iptables_binary();
        let rule_args = android_rst_rule_args(local, peer, mark_prefix)?;
        let mut check_args = vec!["-w".into(), "2".into(), "-C".into(), "OUTPUT".into()];
        check_args.extend(rule_args.iter().cloned());
        let exists = Command::new(iptables_bin)
            .args(&check_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if exists {
            return Ok(Self {
                iptables_bin,
                rule_args,
                installed_by_us: false,
            });
        }
        let mut insert_args = vec![
            "-w".into(),
            "2".into(),
            "-I".into(),
            "OUTPUT".into(),
            "1".into(),
        ];
        insert_args.extend(rule_args.iter().cloned());
        let output = Command::new(iptables_bin).args(&insert_args).output()?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "failed to install Android RST suppression rule via {iptables_bin}: {}",
                    detail.trim()
                ),
            ));
        }
        Ok(Self {
            iptables_bin,
            rule_args,
            installed_by_us: true,
        })
    }
}

impl Drop for ScopedIptablesRstGuard {
    fn drop(&mut self) {
        if !self.installed_by_us {
            return;
        }
        let mut delete_args = vec!["-w".into(), "2".into(), "-D".into(), "OUTPUT".into()];
        delete_args.extend(self.rule_args.iter().cloned());
        let _ = Command::new(self.iptables_bin)
            .args(&delete_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct AndroidManagedRawSocket {
    inner: RawSocket,
    _rst_guard: ScopedIptablesRstGuard,
}

impl PacketIo for AndroidManagedRawSocket {
    fn receive(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        self.inner.receive(output)
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.inner.send(packet)
    }
}

pub(super) fn enter() -> io::Result<()> {
    let default_uid = rustix::process::geteuid().as_raw();
    match parse_args(std::env::args_os().skip(1), default_uid)? {
        CommandMode::Keygen { out_dir } => generate_profile_keys(&out_dir),
        CommandMode::Run {
            directory,
            api_socket,
            broker_name,
            broker_uid,
            privileged,
            no_vpn_broker,
        } => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(run(
                directory,
                api_socket,
                broker_name,
                broker_uid,
                privileged,
                no_vpn_broker,
            )),
    }
}

fn generate_profile_keys(out_dir: &std::path::Path) -> io::Result<()> {
    use l2tunnel_client_core::local::keys::{KeyGeneration, generate};
    std::fs::create_dir_all(out_dir)?;
    let member_pub = generate(&KeyGeneration::Member {
        private: out_dir.join("member.pk8"),
        public: out_dir.join("member.pub"),
    })?
    .ok_or_else(protocol)?;
    let noise_pub = generate(&KeyGeneration::Noise {
        private: out_dir.join("noise-private.key"),
        public: out_dir.join("noise-client.pub"),
    })?
    .ok_or_else(protocol)?;
    generate(&KeyGeneration::Secret {
        output: out_dir.join("admission.key"),
    })?;
    println!(r#"{{"member_pub":"{member_pub}","noise_pub":"{noise_pub}"}}"#);
    Ok(())
}

async fn run(
    directory: PathBuf,
    path: PathBuf,
    name: String,
    broker_uid: u32,
    _privileged: bool,
    no_vpn_broker: bool,
) -> io::Result<()> {
    if directory.join("hub.json").is_file() {
        return run_hub(directory, path, name, broker_uid, no_vpn_broker).await;
    }
    // A dedicated connection ties every native owner to the lifetime of the Java service.
    let mut parent = open_with_uid(&name, broker_uid)?;
    parent.write_all(b"M")?;
    parent.set_nonblocking(true)?;
    let mut parent = tokio::net::UnixStream::from_std(parent)?;

    let profile = AndroidClientProfile::load_for_owner(&directory, broker_uid)?;
    if profile.requires_root() {
        let label = match (profile.layer(), profile.carrier()) {
            (PacketLayer::Ethernet, "raw-packet") => "L2 TAP + Fake TCP (raw-packet)",
            (PacketLayer::Ethernet, _) => "L2 TAP device attachment",
            (_, "raw-packet") => "Fake TCP (raw-packet) carrier",
            _ => "Privileged mode",
        };
        ensure_root(label)?;
    }

    let tap_route_guard = TapRouteGuard::new();
    let uses_vpn_tun = profile.layer() == PacketLayer::Ip && !no_vpn_broker;
    let peer_ip = profile.peer().ip();
    let tun_mtu = u32::try_from(profile.tun_mtu()).unwrap_or(1500);
    let tap_net_cfg = load_android_tap_net_config(&directory);
    let rt_handle = tokio::runtime::Handle::current();

    let attachment = if let Some(vxlan) = profile.vxlan() {
        service::Attachment::readable(PacketLayer::Ethernet, move || {
            let device = VxlanDevice::bind(
                vxlan.bind,
                VxlanConfig {
                    peer: vxlan.peer,
                    vni: vxlan.vni,
                    max_frame_bytes: vxlan.max_frame_bytes,
                    receive_budget: 64,
                },
            )?;
            Ok(Native::new(device))
        })
    } else if profile.layer() == PacketLayer::Ethernet {
        let tap_name = profile
            .tap_device()
            .unwrap_or(DEFAULT_TAP_DEVICE)
            .to_owned();
        let tap_mac = profile.tap_mac();
        let guard = Arc::clone(&tap_route_guard);
        let cfg = tap_net_cfg.clone();
        let handle_for_tap = rt_handle.clone();
        service::Attachment::readable(PacketLayer::Ethernet, move || {
            let tap = TunTap::attach(&tap_name, PacketLayer::Ethernet)?;
            let eff_name = tap.name().to_owned();
            let guard_inner = Arc::clone(&guard);
            let cfg_inner = cfg.clone();
            let handle_inner = handle_for_tap.clone();
            let tap_kernel_mtu = android_tap_kernel_mtu(tun_mtu);
            // Run rtnetlink configuration on a dedicated thread so block_on never
            // re-enters an active Tokio worker thread.
            std::thread::spawn(move || {
                handle_inner.block_on(configure_android_tap(
                    &eff_name,
                    tap_kernel_mtu,
                    tap_mac,
                    peer_ip,
                    &cfg_inner,
                    &guard_inner,
                ))
            })
            .join()
            .map_err(|_| io::Error::other("TAP configuration thread panicked"))??;
            Ok(Native::new(tap))
        })
    } else {
        let tun_name = name.clone();
        service::Attachment::readable(PacketLayer::Ip, move || {
            open_tun_with_uid(&tun_name, broker_uid)
        })
    };

    let is_raw = profile.carrier() == "raw-packet";
    let ready_name = name.clone();
    let plan = if is_raw {
        let protect_name = name.clone();
        let opener = PacketOpener::new(move |config, role| {
            let rst_guard =
                ScopedIptablesRstGuard::install(config.local, config.peer, ANDROID_RAW_MARK_VALUE)?;
            let protect_closure =
                |fd: BorrowedFd<'_>| protect_with_uid(&protect_name, broker_uid, fd);
            let protect_ref: Option<AndroidSocketProtector<'_>> = if uses_vpn_tun {
                Some(&protect_closure)
            } else {
                None
            };
            let raw =
                open_android_packet_marked(config, role, ANDROID_RAW_MARK_VALUE, protect_ref)?;
            Ok(AndroidManagedRawSocket {
                inner: raw,
                _rst_guard: rst_guard,
            })
        });
        profile.prepare_raw(opener, attachment)?
    } else {
        let prepared = profile.prepare_udp(attachment)?;
        if uses_vpn_tun {
            let protect_name = name.clone();
            prepared.with_udp_socket_protector(move |socket| {
                let fd = socket.as_fd().try_clone_to_owned();
                let protect_name = protect_name.clone();
                async move {
                    let fd = fd?;
                    tokio::task::spawn_blocking(move || {
                        protect_with_uid(&protect_name, broker_uid, fd.as_fd())
                    })
                    .await
                    .map_err(io::Error::other)?
                }
            })?
        } else {
            prepared
        }
    };

    let api = local::Server::bind_for_owner(&path, broker_uid)?;
    let (handle, owner) = service::channel();
    // Battery-aware bounded automatic fresh-auth recovery (CL-30 / CL-38):
    // handles lease expiry, counter exhaustion, and transient mobile outages
    // without unbounded background loops. Explicit user commands cancel it.
    handle.set_auto_recovery(service::AutoRecoveryPolicy {
        enabled: true,
        max_attempts: 8,
        initial_backoff: Duration::from_secs(2),
        max_backoff: Duration::from_secs(60),
    });
    let submit_error = |_| io::Error::other("Common service operation rejected");
    let key = handle.next_key().map_err(submit_error)?;
    let operation = handle.connect(plan, key).map_err(submit_error)?.operation;
    let mut byte = [0];
    let ready_signal = async {
        // Wait for initial connection establishment and notify Android service (`R`),
        // then stay idle so Local API v5 (status, reconnect, live tuning, live
        // carrier switch, meters, tunnel tests) and bounded auto-recovery remain
        // active for the lifetime of the monitor connection (`M`).
        if let Ok(service::Completed::Connected { .. }) = handle.wait(operation).await {
            let _ = tokio::task::spawn_blocking(move || -> io::Result<()> {
                let mut observed = open_with_uid(&ready_name, broker_uid)?;
                observed.write_all(b"R")
            })
            .await;
        }
        std::future::pending::<io::Result<()>>().await
    };
    let result = tokio::select! {
        result = ready_signal => result,
        result = parent.read(&mut byte) => result.map(|_| ()),
        result = api.serve_service(handle.clone()) => result,
        _ = owner => Err(io::Error::other("Common owner stopped")),
    };
    tap_route_guard.cleanup().await;
    result
}

struct HubSession {
    connected_at: Instant,
    control: HubClientControl,
    tests: HubTests,
}

struct HubTelemetry {
    started_at: Instant,
    peer: String,
    requested_carrier: String,
    layer: String,
    privileged: bool,
    tx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tun_read: AtomicU64,
    tun_written: AtomicU64,
    session: Mutex<Option<Arc<HubSession>>>,
    events: Mutex<Vec<serde_json::Value>>,
    next_event_seq: AtomicU64,
}

impl HubTelemetry {
    fn record_event(&self, kind: &str, detail: &str) {
        let seq = self.next_event_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(0);
        let mut g = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() >= 128 {
            g.remove(0);
        }
        g.push(serde_json::json!({
            "seq": seq,
            "at_ms": ms,
            "kind": kind,
            "detail": detail,
        }));
    }

    fn carrier_view(&self, status: Option<HubCarrierStatus>) -> local::CarrierSwitchView {
        match status {
            Some(live) => live.view(self.layer.clone(), self.peer.clone()),
            None => CoverSession::Stopped.hub_view(
                self.requested_carrier.clone(),
                self.layer.clone(),
                self.peer.clone(),
                0,
            ),
        }
    }

    fn set_session(&self, control: Option<HubClientControl>) {
        let mut current = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = current.take() {
            previous.tests.close();
        }
        *current = control.map(|control| {
            Arc::new(HubSession {
                connected_at: Instant::now(),
                control,
                tests: HubTests::default(),
            })
        });
    }

    fn session(&self) -> Option<Arc<HubSession>> {
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

fn load_android_hub_config(directory: &Path) -> io::Result<(HubClientFileConfig, Option<[u8; 6]>)> {
    use serde_json::Value;

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }
    fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(invalid("Android Hub profile file exceeds size limit"));
        }
        Ok(bytes)
    }
    let raw = read_file(&directory.join("hub.json"), 2 * 1024 * 1024)?;
    let Value::Object(mut fields) =
        serde_json::from_slice(&raw).map_err(|_| invalid("invalid hub.json"))?
    else {
        return Err(invalid("expected a Hub profile object"));
    };
    // Translate Android aliases and defaults before shared typed deserialization.
    // Reject ambiguous input instead of hiding a malformed value behind a default.
    for (alias, name) in [("tun_mtu", "device_mtu"), ("vxlan_vni", "vni")] {
        if let Some(value) = fields.remove(alias)
            && !value.is_null()
            && fields
                .insert(name.into(), value.clone())
                .is_some_and(|v| !v.is_null() && v != value)
        {
            return Err(invalid("conflicting Android Hub configuration aliases"));
        }
    }
    fields.entry("version").or_insert(HUB_CONFIG_VERSION.into());
    fields.entry("layer").or_insert("tun".into());
    fields.entry("tcp_raw_capsule").or_insert("auto".into());
    fields.insert("auto_reconnect".into(), true.into());
    if let Some(Value::String(layer)) = fields.get_mut("layer") {
        *layer = layer.trim().to_ascii_lowercase();
    }
    for field in [
        "device",
        "server_name",
        "sni",
        "server_pin_sha256",
        "protection",
        "fec",
        "vxlan_bind",
        "vxlan_peer",
        "paired_downlink_carrier",
        "paired_downlink_remote",
        "obfs_key_hex",
        "tap_mac",
    ] {
        if fields
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().is_empty())
        {
            fields.remove(field);
        }
    }
    let tap_mac = match fields.remove("tap_mac") {
        Some(Value::String(mac)) => Some(parse_hub_tap_mac(mac.trim())?),
        None | Some(Value::Null) => None,
        _ => return Err(invalid("invalid tap_mac")),
    };
    // Credentials and the trust root belong to the app's private staging
    // directory. A manifest cannot redirect them to arbitrary file paths.
    for (name, file, limit) in [
        ("client_noise_secret_hex", "noise-private.key", 32),
        ("member_pkcs8_hex", "member.pk8", 4096),
    ] {
        fields.insert(
            name.into(),
            encode_hex(&read_file(&directory.join(file), limit)?).into(),
        );
    }
    if fields
        .get("server_noise_public_hex")
        .is_none_or(|v| v.is_null() || v.as_str() == Some(""))
    {
        fields.insert(
            "server_noise_public_hex".into(),
            encode_hex(&read_file(&directory.join("noise-peer.pub"), 32)?).into(),
        );
    }
    fields.remove("psk_hex");
    let psk = directory.join("noise-psk.key");
    if psk.try_exists()? {
        fields.insert("psk_hex".into(), encode_hex(&read_file(&psk, 32)?).into());
    }
    fields.remove("tls_ca_der");
    if directory.join("server.cert.der").is_file() {
        fields.insert("tls_ca_der".into(), "server.cert.der".into());
    }
    let key_path = directory.join("hub-obfs.key");
    if key_path.try_exists()? {
        let bytes = read_file(&key_path, 32)?;
        if bytes.len() != 32 || fields.get("obfs_key_hex").is_some_and(|v| !v.is_null()) {
            return Err(invalid("invalid or duplicate Android Hub obfuscation key"));
        }
        fields.insert("obfs_key_hex".into(), encode_hex(&bytes).into());
    }
    let cfg: HubClientFileConfig = serde_json::from_value(Value::Object(fields))
        .map_err(|_| invalid("invalid or missing typed field in hub.json"))?;
    if cfg.is_paired() || cfg.socks_bind.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Android Hub requires one protected connection without a SOCKS listener",
        ));
    }
    if tap_mac.is_some() && (cfg.layer != "tap" || cfg.vni.is_some()) {
        return Err(invalid("tap_mac requires a kernel TAP device"));
    }
    cfg.validate()?;
    Ok((cfg, tap_mac))
}

fn parse_hub_tap_mac(text: &str) -> io::Result<[u8; 6]> {
    let sep = if text.contains(':') { ':' } else { '-' };
    let parts: Vec<&str> = text.split(sep).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid tap_mac (expected 6 hex octets like 02:aa:bb:cc:dd:ee)",
        ));
    }
    let mut mac = [0_u8; 6];
    for (dst, part) in mac.iter_mut().zip(parts) {
        *dst = u8::from_str_radix(part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tap_mac hex"))?;
    }
    if mac == [0; 6] || (mac[0] & 0x01) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tap_mac must be a non-zero unicast Ethernet MAC address",
        ));
    }
    Ok(mac)
}

async fn apply_hub_command(
    telemetry: &HubTelemetry,
    session: Option<&Arc<HubSession>>,
    command: local::OperationAction,
) -> Result<local::OperationReply, &'static str> {
    let live = session.ok_or("not_running")?;
    let commands = HubCommands::new(&live.control);
    let mut reply = local::OperationReply::code(true, "ok", None);
    let event = match command {
        local::OperationAction::CarrierSwitch { target } => {
            commands.switch_carrier(&target).await?;
            let status = HubCarrierStatus::observe(&live.control);
            reply.carrier_switch = Some(Box::new(telemetry.carrier_view(Some(status))));
            Some(("carrier_switch", format!("switched UDP cover to {target}")))
        }
        local::OperationAction::TuningSwitch { setting, .. } => {
            commands.apply_tuning(&setting).await?;
            Some(("tuning", "applied Hub tuning".to_owned()))
        }
        local::OperationAction::RateBudgetSet {
            send_rate,
            receive_rate,
        } => {
            commands.set_rate_budget(send_rate, receive_rate).await?;
            None
        }
        _ => return Err("unsupported"),
    };
    // A reconnect can replace the session during a peer round trip. Never
    // publish the old session's event or success against its replacement.
    let current = telemetry
        .session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !current
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, live))
    {
        return Err("session_changed");
    }
    if let Some((kind, detail)) = event {
        telemetry.record_event(kind, &detail);
    }
    Ok(reply)
}

async fn serve_hub_local_api(
    path: PathBuf,
    app_uid: u32,
    telemetry: Arc<HubTelemetry>,
    reconnect_tx: tokio::sync::mpsc::Sender<()>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path)?;
    align_api_socket_owner(&path, app_uid)?;
    let mut shutdown_rx = shutdown_tx.subscribe();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let peer_ok = stream
                    .peer_cred()
                    .map(|c| c.uid() == app_uid || (is_effective_root() && c.uid() == 0))
                    .unwrap_or(false);
                if !peer_ok {
                    continue;
                }
                let t = Arc::clone(&telemetry);
                let reconn_tx = reconnect_tx.clone();
                let stop_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > 8192 {
                        return;
                    }
                    let mut req_buf = vec![0u8; len];
                    if stream.read_exact(&mut req_buf).await.is_err() {
                        return;
                    }
                    let req: serde_json::Value = match serde_json::from_slice(&req_buf) {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    let action = req.get("action").cloned().unwrap_or(serde_json::Value::Null);
                    let action_type = action
                        .get("command")
                        .or_else(|| action.get("type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let elapsed_ms = u64::try_from(t.started_at.elapsed().as_millis()).unwrap_or(0);
                    let session = t.session();
                    let ctrl = session.as_ref().map(|session| session.control.clone());
                    let carrier = ctrl.as_ref().map(HubCarrierStatus::observe);
                    let cur_carrier = carrier.map_or(t.requested_carrier.as_str(), |c| c.id);
                    let connected_ms = session.as_ref().filter(|s| s.control.termination().is_none())
                        .map(|s| u64::try_from(s.connected_at.elapsed().as_millis()).unwrap_or(u64::MAX));

                    let reply = match action_type {
                        "status" => {
                            let (assigned_obs, neg_obs) = if let Some(ref c) = ctrl {
                                let info = c.assigned_debug_info();
                                let neg = c.negotiated_profile();
                                (
                                    serde_json::json!({
                                        "peer_id": info.peer_id.0,
                                        "peer_name": info.peer_name,
                                        "assigned_ipv4": info.assigned_ipv4.map(|ip| ip.to_string()),
                                        "assigned_ipv6": info.assigned_ipv6.map(|ip| ip.to_string()),
                                        "forced_vni": info.forced_vni.map(l2tunnel_vxlan::Vni::get),
                                        "domain_id": info.domain_id.map(|d| d.0),
                                        "vrf_id": info.vrf_id,
                                        "isolated": info.isolated,
                                    }),
                                    neg.map(|n| serde_json::json!({
                                        "mode": format!("{:?}", n.mode),
                                        "protection": format!("{:?}", n.protection),
                                        "compression": format!("{:?}", n.compression),
                                        "fec_numerator": n.fec_numerator,
                                        "fec_denominator": n.fec_denominator,
                                        "device_mtu": n.device_mtu,
                                        "path_mtu": n.path_mtu,
                                        "rate_budget_bps": n.rate_budget_bps,
                                        "receive_rate_budget_bps": n.receive_rate_budget_bps,
                                        "tx_mux_channels": n.tx_mux_channels,
                                        "rx_mux_channels": n.rx_mux_channels,
                                        "use_quic_datagram": n.use_quic_datagram,
                                    })),
                                )
                            } else {
                                (serde_json::Value::Null, None)
                            };
                            serde_json::json!({
                                "version": 5,
                                "ok": true,
                                "code": "ok",
                                "status": {
                                    "phase": if connected_ms.is_some() { "connected" } else { "authenticating" },
                                    "next_request_key": 1,
                                    "event_cursor": t.next_event_seq.load(Ordering::Relaxed),
                                    "connected_ms": connected_ms,
                                    "observation": {
                                        "peer": t.peer,
                                        "carrier": cur_carrier,
                                        "requested_carrier": t.requested_carrier,
                                        "udp_cover": carrier.and_then(|c| c.udp_cover).unwrap_or_default(),
                                        "layer": t.layer,
                                        "privileged": t.privileged,
                                        "assigned": assigned_obs,
                                        "negotiated": neg_obs,
                                    }
                                }
                            })
                        }
                        "metrics" => {
                            let pm = ctrl.as_ref().map(HubClientControl::metrics).unwrap_or_default();
                            serde_json::json!({
                                "version": 5,
                                "ok": true,
                                "code": "ok",
                                "metrics": {
                                    "generation": 1,
                                    "sampled_ms": elapsed_ms,
                                    "carrier": cur_carrier,
                                    "rtt_micros": (pm.rtt_micros > 0).then_some(pm.rtt_micros),
                                    "selected_send_rate": (pm.rate_budget_bps > 0).then_some(pm.rate_budget_bps / 8),
                                    "selected_receive_rate": (pm.receive_rate_budget_bps > 0).then_some(pm.receive_rate_budget_bps / 8),
                                    "wire": {
                                        "sent_bytes": pm.wire_tx_bytes.max(t.tx_bytes.load(Ordering::Relaxed)),
                                        "sent_packets": pm.wire_tx_packets.max(t.tx_packets.load(Ordering::Relaxed)),
                                        "accepted_bytes": pm.wire_rx_bytes,
                                        "accepted_packets": pm.wire_rx_packets.max(t.rx_packets.load(Ordering::Relaxed)),
                                        "received_packets": pm.wire_rx_packets.max(t.rx_packets.load(Ordering::Relaxed)),
                                        "send_drops": pm.tx_drops,
                                        "receive_errors": pm.rx_drops,
                                        "rejected_packets": pm.rx_drops,
                                        "replay_rejections": pm.swift_duplicates,
                                    },
                                    "device": {
                                        "read_packets": t.tun_read.load(Ordering::Relaxed),
                                        "written_packets": t.tun_written.load(Ordering::Relaxed),
                                        "oversize": 0,
                                        "backpressure_drops": pm.tx_drops,
                                        "pending_packets": 0,
                                        "pending_bytes": 0,
                                    },
                                    "swift": {
                                        "sources": pm.swift_sources,
                                        "repairs": pm.swift_repairs,
                                        "retransmits": pm.swift_retransmits,
                                        "recovered": pm.swift_recovered,
                                        "duplicates": pm.swift_duplicates,
                                    }
                                }
                            })
                        }
                        "meters_read" => {
                            let side = action.get("side").and_then(|v| v.as_str()).unwrap_or("local");
                            let prefix = action.get("prefix").and_then(|v| v.as_str()).unwrap_or("");
                            let m_res = if side == "remote" {
                                match ctrl.as_ref() {
                                    Some(c) => c.request_remote_meters(Duration::from_secs(5)).await.ok(),
                                    None => None,
                                }
                            } else {
                                ctrl.as_ref().map(HubClientControl::metrics)
                            };
                            match m_res {
                                Some(pm) => {
                                    let table = l2tunnel_client_core::service::hub_backend::build_hub_meter_table(
                                        &pm,
                                        t.tun_read.load(Ordering::Relaxed),
                                        t.tun_written.load(Ordering::Relaxed),
                                        elapsed_ms.saturating_mul(1000),
                                    );
                                    let entries: Vec<serde_json::Value> = table
                                        .matching(prefix, None)
                                        .take(64)
                                        .map(|(p, v)| serde_json::json!({ "path": p, "value": v }))
                                        .collect();
                                    serde_json::json!({
                                        "version": 5,
                                        "ok": true,
                                        "code": "ok",
                                        "meters": {
                                            "side": side,
                                            "generation": 1,
                                            "sampled_ms": elapsed_ms,
                                            "age_ms": 0,
                                            "entries": entries,
                                            "next": null,
                                        }
                                    })
                                }
                                None => serde_json::json!({
                                    "version": 5,
                                    "ok": false,
                                    "code": "remote_unavailable",
                                }),
                            }
                        }
                        "events" => {
                            let after = action.get("after").and_then(|v| v.as_u64()).unwrap_or(0);
                            let events: Vec<serde_json::Value> = t
                                .events
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .iter()
                                .filter(|e| e.get("seq").and_then(|v| v.as_u64()).unwrap_or(0) > after)
                                .cloned()
                                .collect();
                            serde_json::json!({
                                "version": 5,
                                "ok": true,
                                "code": "ok",
                                "events": {
                                    "next": t.next_event_seq.load(Ordering::Relaxed),
                                    "gap": false,
                                    "events": events,
                                }
                            })
                        }
                        "reconnect" => {
                            t.record_event("reconnect", "reconnect requested via Local API v5");
                            if let Some(ref c) = ctrl {
                                c.request_shutdown();
                            }
                            let _ = reconn_tx.try_send(());
                            serde_json::json!({ "version": 5, "ok": true, "code": "accepted" })
                        }
                        "carrier_switch_get" => {
                            let view = t.carrier_view(carrier);
                            serde_json::json!({
                                "version": 5,
                                "ok": true,
                                "code": "ok",
                                "carrier_switch": view,
                            })
                        }
                        "tuning_get" => {
                            serde_json::json!({"version":5, "ok":true, "code":"ok","tuning":hub_control_tuning_view(ctrl.as_ref())})
                        }
                        "carrier_switch" | "tuning_switch" | "rate_budget_set" | "test_start" | "test_get" | "test_cancel" => {
                            let mut canonical = action.clone();
                            if let Some(obj) = canonical.as_object_mut()
                                && let Some(alias) = obj.remove("type") {
                                obj.entry("command").or_insert(alias);
                            }
                            let result = match serde_json::from_value::<local::OperationAction>(canonical) {
                                Ok(command @ (local::OperationAction::TestStart { .. }
                                    | local::OperationAction::TestGet { .. }
                                    | local::OperationAction::TestCancel { .. })) => {
                                    match session.as_ref() {
                                        Some(live) => live.tests.request(&live.control,command).await,
                                        None => local::OperationReply::code(false,"not_connected",None),
                                    }
                                }
                                Ok(command) => match apply_hub_command(&t,session.as_ref(),command).await {
                                    Ok(reply) => reply,
                                    Err(code) => local::OperationReply::code(false,code,None),
                                },
                                Err(_) => local::OperationReply::code(false,match action_type {
                                    "rate_budget_set" => "invalid_rate",
                                    "carrier_switch" => "invalid_target",
                                    "tuning_switch" => "invalid_setting",
                                    _ => "invalid_test",
                                },None),
                            };
                            serde_json::to_value(result).unwrap_or_else(|_|serde_json::json!({"version":5,"ok":false,"code":"internal_error"}))
                        }
                        "disconnect" => {
                            let _ = stop_tx.send(true);
                            serde_json::json!({ "version": 5, "ok": true, "code": "ok" })
                        }
                        _ => serde_json::json!({
                            "version": 5,
                            "ok": false,
                            "code": "unsupported",
                            "detail": format!("action '{action_type}' not supported in Hub v2 mode")
                        }),
                    };
                    if let Ok(bytes) = serde_json::to_vec(&reply)
                        && let Ok(reply_len) = u32::try_from(bytes.len())
                    {
                        let _ = stream.write_all(&reply_len.to_be_bytes()).await;
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

async fn run_hub(
    directory: PathBuf,
    path: PathBuf,
    name: String,
    broker_uid: u32,
    no_vpn_broker: bool,
) -> io::Result<()> {
    let mut parent = open_with_uid(&name, broker_uid)?;
    parent.write_all(b"M")?;
    parent.set_nonblocking(true)?;
    let mut parent = tokio::net::UnixStream::from_std(parent)?;

    let (file_cfg, tap_mac) = load_android_hub_config(&directory)?;
    let is_vxlan =
        file_cfg.vxlan_bind.is_some() && file_cfg.vxlan_peer.is_some() && file_cfg.vni.is_some();
    let is_tap = file_cfg.layer == "tap" && !is_vxlan;
    let is_raw = file_cfg.carrier == "raw-packet";
    if is_tap {
        ensure_root("Hub v2 L2 TAP device attachment")?;
    }
    if is_raw {
        ensure_root("Hub v2 Fake TCP (raw-packet) carrier")?;
    }
    let telemetry = Arc::new(HubTelemetry {
        started_at: Instant::now(),
        peer: file_cfg.remote.to_string(),
        requested_carrier: file_cfg.carrier.clone(),
        layer: file_cfg.layer.clone(),
        privileged: is_effective_root(),
        tx_bytes: AtomicU64::new(0),
        tx_packets: AtomicU64::new(0),
        rx_packets: AtomicU64::new(0),
        tun_read: AtomicU64::new(0),
        tun_written: AtomicU64::new(0),
        session: Mutex::new(None),
        events: Mutex::new(Vec::new()),
        next_event_seq: AtomicU64::new(0),
    });
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let (reconnect_tx, mut reconnect_rx) = tokio::sync::mpsc::channel::<()>(4);

    let api_task = tokio::spawn(serve_hub_local_api(
        path,
        broker_uid,
        Arc::clone(&telemetry),
        reconnect_tx,
        shutdown_tx.clone(),
    ));

    let protector: Option<HubSocketProtector> = if !is_tap && !is_vxlan && !no_vpn_broker {
        let protect_name = name.clone();
        Some(Arc::new(move |fd: BorrowedFd<'_>| {
            protect_with_uid(&protect_name, broker_uid, fd)
        }))
    } else {
        None
    };

    let tap_route_guard = TapRouteGuard::new();
    let mut attached = if let Some((device, _)) = HubAttachment::vxlan(&file_cfg)? {
        device
    } else if is_tap {
        let tap_name = file_cfg
            .device
            .as_deref()
            .unwrap_or(DEFAULT_TAP_DEVICE)
            .to_owned();
        let tap = TunTap::attach(&tap_name, PacketLayer::Ethernet)?;
        let net_cfg = load_android_tap_net_config(&directory);
        let tap_kernel_mtu = android_tap_kernel_mtu(u32::from(file_cfg.device_mtu));
        configure_android_tap(
            tap.name(),
            tap_kernel_mtu,
            tap_mac,
            file_cfg.remote.ip(),
            &net_cfg,
            &tap_route_guard,
        )
        .await?;
        HubAttachment::native(Native::new(tap))?
    } else {
        let tun_name = name.clone();
        let tun =
            tokio::task::spawn_blocking(move || open_tun_device_with_uid(&tun_name, broker_uid))
                .await
                .map_err(io::Error::other)??;
        HubAttachment::native(Native::new(tun))?
    };

    let mut signaled_ready = false;
    let mut backoff = Duration::from_secs(1);
    let mut parent_byte = [0u8; 1];
    'reconnect: loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let mut client = match file_cfg
            .connection_plan(&directory)?
            .connect_with_socket_protector(protector.clone())
            .await
        {
            Ok(c) => {
                backoff = Duration::from_secs(1);
                c
            }
            Err(e) => {
                telemetry.set_session(None);
                telemetry.record_event("connect_error", &e.to_string());
                if !signaled_ready {
                    let _ = shutdown_tx.send(true);
                    tap_route_guard.cleanup().await;
                    api_task.abort();
                    return Err(e);
                }
                tokio::select! {
                    _ = parent.read(&mut parent_byte) => break 'reconnect,
                    _ = shutdown_rx.changed() => break 'reconnect,
                    _ = reconnect_rx.recv() => { backoff = Duration::from_secs(1); continue 'reconnect; }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
                        continue 'reconnect;
                    }
                }
            }
        };

        telemetry.set_session(Some(client.control()));
        telemetry.record_event("connected", &format!("connected to {}", file_cfg.remote));

        if !signaled_ready {
            signaled_ready = true;
            let ready_name = name.clone();
            let _ = tokio::task::spawn_blocking(move || -> io::Result<()> {
                let mut observed = open_with_uid(&ready_name, broker_uid)?;
                observed.write_all(b"R")
            })
            .await;
        }

        let want_reconnect = tokio::select! {
            _ = parent.read(&mut parent_byte) => false,
            _ = shutdown_rx.wait_for(|stop| *stop) => false,
            Some(()) = reconnect_rx.recv() => true,
            end = attached.forward(&mut client, |counts| {
                if counts.device_read != 0 {
                    telemetry.tun_read.fetch_add(counts.device_read, Ordering::Relaxed);
                    telemetry.tx_packets.fetch_add(counts.admitted, Ordering::Relaxed);
                    telemetry.tx_bytes.fetch_add(counts.admitted_bytes, Ordering::Relaxed);
                }
                if counts.received != 0 {
                    telemetry.rx_packets.fetch_add(counts.received, Ordering::Relaxed);
                    telemetry.tun_written.fetch_add(counts.device_written, Ordering::Relaxed);
                }
            }) => end == HubForwardExit::SessionEnded,
        };

        telemetry.set_session(None);
        client.close().await;
        if !want_reconnect {
            break 'reconnect;
        }
        telemetry.record_event("reconnecting", "re-establishing Hub v2 session");
    }

    let _ = shutdown_tx.send(true);
    tap_route_guard.cleanup().await;
    api_task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    fn unique_abstract_name(tag: &str) -> String {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        format!(
            "l2tunnel-android-test-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn bind_abstract_listener(name: &str) -> io::Result<OwnedFd> {
        let fd = net::socket_with(
            net::AddressFamily::UNIX,
            net::SocketType::STREAM,
            net::SocketFlags::CLOEXEC,
            None,
        )?;
        let addr = net::SocketAddrUnix::new_abstract_name(name.as_bytes())?;
        net::bind(&fd, &addr)?;
        net::listen(&fd, 8)?;
        Ok(fd)
    }

    #[test]
    fn parse_args_accepts_legacy_and_privileged_flags() -> io::Result<()> {
        let legacy = parse_args(
            ["/data/prof", "/data/run/service.sock", "broker-1"]
                .into_iter()
                .map(OsString::from),
            10234,
        )?;
        assert_eq!(
            legacy,
            CommandMode::Run {
                directory: PathBuf::from("/data/prof"),
                api_socket: PathBuf::from("/data/run/service.sock"),
                broker_name: "broker-1".into(),
                broker_uid: 10234,
                privileged: false,
                no_vpn_broker: false,
            }
        );

        let priv_mode = parse_args(
            [
                "/data/prof",
                "/data/run/service.sock",
                "broker-2",
                "--broker-uid",
                "10234",
                "--privileged",
                "--no-vpn-broker",
            ]
            .into_iter()
            .map(OsString::from),
            0,
        )?;
        assert_eq!(
            priv_mode,
            CommandMode::Run {
                directory: PathBuf::from("/data/prof"),
                api_socket: PathBuf::from("/data/run/service.sock"),
                broker_name: "broker-2".into(),
                broker_uid: 10234,
                privileged: true,
                no_vpn_broker: true,
            }
        );

        assert!(
            parse_args(
                ["/data/prof", "/data/s", "b", "--unknown"]
                    .into_iter()
                    .map(OsString::from),
                0
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn tap_route_planning_adds_peer_bypass_before_half_defaults() -> io::Result<()> {
        let existing = vec![Route {
            destination: Prefix::parse("0.0.0.0/0")?,
            gateway: Some("192.168.1.1".parse().map_err(|_| io::Error::other("gw"))?),
            device: Some(2),
            metric: Some(100),
        }];
        let peer_ip: IpAddr = "203.0.113.10"
            .parse()
            .map_err(|_| io::Error::other("peer"))?;
        let planned = plan_tap_routes(&existing, 9, peer_ip, &[Prefix::parse("0.0.0.0/0")?]);
        assert_eq!(planned.len(), 3);
        assert_eq!(planned[0].destination, Prefix::parse("203.0.113.10/32")?);
        assert_eq!(planned[0].device, Some(2));
        assert_eq!(planned[1].destination, Prefix::parse("0.0.0.0/1")?);
        assert_eq!(planned[1].device, Some(9));
        assert_eq!(planned[2].destination, Prefix::parse("128.0.0.0/1")?);
        assert_eq!(planned[2].device, Some(9));
        Ok(())
    }

    #[test]
    fn broker_protect_and_open_tun_round_trip_and_reject_bad_replies() -> io::Result<()> {
        let my_uid = rustix::process::geteuid().as_raw();
        let name = unique_abstract_name("broker");
        let listener = bind_abstract_listener(&name)?;
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<OwnedFd>();
        let server_thread = thread::spawn(move || -> io::Result<()> {
            // 1. Protect accepted: receive 1 FD via ScmRights, verify command 'P', reply '1'.
            let conn = net::accept_with(&listener, net::SocketFlags::CLOEXEC)?;
            let mut cmd = [0_u8; 1];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let msg = net::recvmsg(
                &conn,
                &mut [IoSliceMut::new(&mut cmd)],
                &mut control,
                net::RecvFlags::CMSG_CLOEXEC,
            )?;
            assert_eq!(msg.bytes, 1);
            assert_eq!(cmd, *b"P");
            let mut got_fd = false;
            for item in control.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = item {
                    got_fd = fds.count() == 1;
                }
            }
            assert!(got_fd, "expected 1 protected FD via ScmRights");
            let mut s = UnixStream::from(conn);
            s.write_all(b"1")?;
            drop(s);

            // 2. Protect refused: reply '0'.
            let conn = net::accept_with(&listener, net::SocketFlags::CLOEXEC)?;
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let _ = net::recvmsg(
                &conn,
                &mut [IoSliceMut::new(&mut cmd)],
                &mut control,
                net::RecvFlags::CMSG_CLOEXEC,
            )?;
            let mut s = UnixStream::from(conn);
            s.write_all(b"0")?;
            drop(s);

            // 3. TUN handoff: receive 'T', send '1' + 1 pipe FD via ScmRights.
            let conn = net::accept_with(&listener, net::SocketFlags::CLOEXEC)?;
            let mut s = UnixStream::from(conn);
            s.read_exact(&mut cmd)?;
            assert_eq!(cmd, *b"T");
            let (rx_fd, tx_fd) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [rx_fd.as_fd()];
            assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
            let sent = net::sendmsg(
                &s,
                &[IoSlice::new(b"1")],
                &mut control,
                net::SendFlags::NOSIGNAL,
            )?;
            assert_eq!(sent, 1);
            let _ = hold_tx.send(tx_fd);
            drop(rx_fd);
            Ok(())
        });

        let udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        protect_with_uid(&name, my_uid, udp.as_fd())?;

        let refused = protect_with_uid(&name, my_uid, udp.as_fd());
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );

        let mut tun = open_tun_with_uid(&name, my_uid)?;
        let _keep_pipe_open = hold_rx
            .recv()
            .map_err(|_| io::Error::other("pipe write end channel closed"))?;
        let mut buf = [0_u8; 16];
        assert_eq!(
            tun.receive(&mut buf)?,
            None,
            "received TUN FD must be O_NONBLOCK and yield WouldBlock (None) when empty"
        );
        drop(tun);

        server_thread
            .join()
            .map_err(|_| io::Error::other("broker thread panicked"))??;
        Ok(())
    }

    #[test]
    fn keygen_mode_writes_valid_member_noise_and_admission_files() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "l2t-android-keygen-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        generate_profile_keys(&dir)?;
        for name in [
            "member.pk8",
            "member.pub",
            "noise-private.key",
            "noise-client.pub",
            "admission.key",
        ] {
            assert!(dir.join(name).is_file(), "missing generated file {name}");
        }
        assert_eq!(std::fs::read(dir.join("member.pub"))?.len(), 32);
        assert_eq!(std::fs::read(dir.join("noise-client.pub"))?.len(), 32);
        assert_eq!(std::fs::read(dir.join("noise-private.key"))?.len(), 32);
        assert_eq!(std::fs::read(dir.join("admission.key"))?.len(), 32);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn android_hub_config_accepts_tun_and_tap_and_rejects_invalid_layer() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "l2t-android-hub-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        generate_profile_keys(&dir)?;
        let srv_pub_hex = "11".repeat(32);
        let hub_json = serde_json::json!({
            "version": 1,
            "mode": "hub",
            "layer": "tun",
            "carrier": "quic-like",
            "remote": "127.0.0.1:4433",
            "noise_profile": "ik",
            "server_noise_public_hex": srv_pub_hex,
            "handshake_timeout_secs": 15
        });
        std::fs::write(dir.join("hub.json"), serde_json::to_vec_pretty(&hub_json)?)?;
        let (cfg, mac) = load_android_hub_config(&dir)?;
        assert_eq!(cfg.layer, "tun");
        assert!(mac.is_none());
        let built = cfg.build_client_config(&dir)?;
        assert_eq!(built.layer, PacketLayer::Ip);

        for (key, value) in [
            ("tx_mux_channels", serde_json::json!(256)),
            ("path_mtu", serde_json::json!(70000)),
            ("paired_downlink_carrier", serde_json::json!("tcp")),
            (
                "paired_downlink_remote",
                serde_json::json!("127.0.0.1:4444"),
            ),
            ("socks_bind", serde_json::json!("127.0.0.1:8800")),
            ("version", serde_json::json!(2)),
        ] {
            let mut bad = hub_json.clone();
            bad[key] = value;
            std::fs::write(dir.join("hub.json"), serde_json::to_vec(&bad)?)?;
            assert!(load_android_hub_config(&dir).is_err(), "{key}");
        }
        let mut conflict = hub_json.clone();
        conflict["device_mtu"] = 1500.into();
        conflict["tun_mtu"] = 1600.into();
        std::fs::write(dir.join("hub.json"), serde_json::to_vec(&conflict)?)?;
        assert!(load_android_hub_config(&dir).is_err());

        let mut keyed = hub_json.clone();
        keyed["carrier"] = "udp-obfs".into();
        keyed["tx_mux_channels"] = 4.into();
        keyed["rx_mux_channels"] = 2.into();
        std::fs::write(dir.join("hub.json"), serde_json::to_vec(&keyed)?)?;
        assert!(load_android_hub_config(&dir).is_err());
        std::fs::write(dir.join("hub-obfs.key"), [0x55; 32])?;
        let (masked, _) = load_android_hub_config(&dir)?;
        assert_eq!((masked.tx_mux_channels, masked.rx_mux_channels), (4, 2));
        assert!(masked.build_client_config(&dir).is_ok());
        assert_eq!(masked.tcp_raw_capsule, "auto");
        std::fs::remove_file(dir.join("hub-obfs.key"))?;

        let tap_json = serde_json::json!({
            "version": 1,
            "mode": "hub",
            "layer": "tap",
            "device": "l2t-tap1",
            "tap_mac": "02:aa:bb:cc:dd:ee",
            "carrier": "quic-like",
            "remote": "127.0.0.1:4433",
            "noise_profile": "ik",
            "server_noise_public_hex": srv_pub_hex
        });
        std::fs::write(dir.join("hub.json"), serde_json::to_vec_pretty(&tap_json)?)?;
        let (tap_cfg, tap_mac) = load_android_hub_config(&dir)?;
        assert_eq!(tap_cfg.layer, "tap");
        assert_eq!(tap_cfg.device.as_deref(), Some("l2t-tap1"));
        assert_eq!(tap_mac, Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]));
        let built_tap = tap_cfg.build_client_config(&dir)?;
        assert_eq!(built_tap.layer, PacketLayer::Ethernet);

        let bad_json = serde_json::json!({
            "version": 1,
            "mode": "hub",
            "layer": "l4",
            "carrier": "quic-like",
            "remote": "127.0.0.1:4433",
            "noise_profile": "ik",
            "server_noise_public_hex": srv_pub_hex
        });
        std::fs::write(dir.join("hub.json"), serde_json::to_vec_pretty(&bad_json)?)?;
        assert!(load_android_hub_config(&dir).is_err());

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn android_client_profile_loads_tap_vxlan_and_raw_packet_modes() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "l2t-android-modes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        generate_profile_keys(&dir)?;
        std::fs::write(dir.join("noise-peer.pub"), [0x22_u8; 32])?;
        std::fs::write(
            dir.join("common.json"),
            l2tunnel_client_core::local::share_uri::DEFAULT_COMMON_PLAN_JSON,
        )?;

        // 1) Root L2 TAP over UDP cover
        std::fs::write(
            dir.join("client.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "carrier": "udp",
                "layer": "tap",
                "tap_device": "l2t-tap0",
                "tap_mac": "02:11:22:33:44:55",
                "cover": "quic-like",
                "udp_bind": "0.0.0.0:0",
                "udp_peer": "198.51.100.10:24461",
                "path_mtu": 1500,
                "tun_mtu": 1500,
                "noise_profile": "ik",
                "handshake_seconds": 15
            }))?,
        )?;
        let tap = AndroidClientProfile::load(&dir)?;
        assert_eq!(tap.layer(), PacketLayer::Ethernet);
        assert!(tap.requires_root());
        assert_eq!(tap.tap_device(), Some("l2t-tap0"));
        assert_eq!(tap.tap_mac(), Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));

        // 2) Driverless VXLAN L2 over UDP cover (does NOT require root)
        std::fs::write(
            dir.join("client.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "carrier": "udp",
                "layer": "tap",
                "vxlan_bind": "127.0.0.1:4789",
                "vxlan_peer": "127.0.0.1:4790",
                "vxlan_vni": 100,
                "cover": "quic-like",
                "udp_bind": "0.0.0.0:0",
                "udp_peer": "198.51.100.10:24461",
                "path_mtu": 1500,
                "tun_mtu": 1500,
                "noise_profile": "ik",
                "handshake_seconds": 15
            }))?,
        )?;
        let vxlan = AndroidClientProfile::load(&dir)?;
        assert_eq!(vxlan.layer(), PacketLayer::Ethernet);
        assert!(!vxlan.requires_root());
        assert!(vxlan.vxlan().is_some());

        // 3) Root Fake TCP (raw-packet) + TUN
        std::fs::write(dir.join("server.cert.der"), [0x30_u8; 64])?;
        std::fs::write(
            dir.join("client.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "carrier": "raw-packet",
                "layer": "tun",
                "cover": "tls-like",
                "raw_suite": "aead",
                "sni": "www.google.com",
                "server_name": "l2tunnel.internal",
                "udp_bind": "0.0.0.0:0",
                "udp_peer": "198.51.100.10:443",
                "path_mtu": 1500,
                "tun_mtu": 1500,
                "noise_profile": "ik",
                "handshake_seconds": 15
            }))?,
        )?;
        let raw = AndroidClientProfile::load(&dir)?;
        assert_eq!(raw.layer(), PacketLayer::Ip);
        assert_eq!(raw.carrier(), "raw-packet");
        assert!(raw.requires_root());

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn loopback_hub(
        dir: &Path,
    ) -> io::Result<(
        l2tunnel_runtime::hub::HubServer,
        l2tunnel_runtime::hub::HubClient,
    )> {
        use l2tunnel_client_core::hub_config::{
            HubAddPeerRequest, HubInitRequest, HubPeerL3Config, HubServerFileConfig, add_hub_peer,
            init_hub_bundle,
        };
        let bind = "127.0.0.1:0"
            .parse::<std::net::SocketAddr>()
            .map_err(io::Error::other)?;
        init_hub_bundle(&HubInitRequest {
            output_dir: dir.to_owned(),
            mode: "l3-shared-tun".into(),
            client_to_client: "disabled".into(),
            noise_profile: "ik".into(),
            udp_bind: Some(bind),
            tcp_bind: None,
            quic_bind: None,
            raw_bind: None,
            udp_obfs_bind: None,
            https_bind: None,
            vxlan_bind: None,
            domains: vec![],
            host_tuns: vec![],
        })?;
        let peer = add_hub_peer(&HubAddPeerRequest {
            hub_dir: dir.to_owned(),
            name: "mobile".into(),
            carrier: "quic-like".into(),
            remote: std::net::SocketAddr::new(bind.ip(), 1),
            device: None,
            l2: None,
            l3: Some(HubPeerL3Config {
                allowed_ips: vec!["10.232.9.10/32".into()],
                assigned_ipv4: Some(std::net::Ipv4Addr::new(10, 232, 9, 10)),
                assigned_ipv6: None,
                vrf_id: 0,
                routing_link_local_allow: false,
            }),
            per_peer_device: None,
            sni: None,
        })?;
        let (config, fabric) =
            HubServerFileConfig::load(&peer.server_config)?.build_runtime(dir)?;
        let hub = l2tunnel_runtime::hub::HubServer::start(config, fabric).await?;
        let mut profile = HubClientFileConfig::load(&peer.client_config)?;
        profile.remote = hub
            .udp_addr()
            .ok_or_else(|| io::Error::other("loopback UDP missing"))?;
        let client = profile.connection_plan(dir)?.connect().await?;
        Ok((hub, client))
    }

    #[tokio::test]
    async fn hub_local_api_v5_responds_to_command_status_metrics_and_disconnect() -> io::Result<()>
    {
        let dir = std::env::temp_dir().join(format!(
            "l2t-android-hub-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        let sock_path = dir.join("service.sock");
        let telemetry = Arc::new(HubTelemetry {
            peer: "198.51.100.10:4433".into(),
            requested_carrier: "quic-like".into(),
            layer: "tap".into(),
            privileged: true,
            started_at: std::time::Instant::now(),
            tx_bytes: AtomicU64::new(4096),
            tx_packets: AtomicU64::new(12),
            rx_packets: AtomicU64::new(9),
            tun_read: AtomicU64::new(12),
            tun_written: AtomicU64::new(9),
            session: Mutex::new(None),
            events: Mutex::new(Vec::new()),
            next_event_seq: AtomicU64::new(0),
        });
        let (stop_tx, _stop_rx) = tokio::sync::watch::channel(false);
        let (reconn_tx, _reconn_rx) = tokio::sync::mpsc::channel(4);
        let server = tokio::spawn(serve_hub_local_api(
            sock_path.clone(),
            rustix::process::geteuid().as_raw(),
            Arc::clone(&telemetry),
            reconn_tx,
            stop_tx,
        ));
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        async fn call(sock: &Path, action: serde_json::Value) -> io::Result<serde_json::Value> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::UnixStream::connect(sock).await?;
            let payload = serde_json::to_vec(&serde_json::json!({
                "version": 5,
                "action": action,
            }))
            .map_err(io::Error::other)?;
            let len = u32::try_from(payload.len()).map_err(io::Error::other)?;
            stream.write_all(&len.to_be_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.flush().await?;
            let mut rlen = [0u8; 4];
            stream.read_exact(&mut rlen).await?;
            let mut rbuf = vec![0u8; u32::from_be_bytes(rlen) as usize];
            stream.read_exact(&mut rbuf).await?;
            serde_json::from_slice(&rbuf).map_err(io::Error::other)
        }

        let st = call(&sock_path, serde_json::json!({"command": "status"})).await?;
        assert_eq!(st["ok"], serde_json::json!(true));
        assert_eq!(st["status"]["phase"], "authenticating");
        assert!(st["status"]["connected_ms"].is_null());
        assert_eq!(
            st["status"]["observation"]["peer"],
            serde_json::json!("198.51.100.10:4433")
        );
        assert_eq!(
            st["status"]["observation"]["layer"],
            serde_json::json!("tap")
        );

        let metrics = call(&sock_path, serde_json::json!({"command": "metrics"})).await?;
        assert_eq!(metrics["ok"], serde_json::json!(true));
        assert_eq!(
            metrics["metrics"]["wire"]["sent_bytes"],
            serde_json::json!(4096)
        );
        assert_eq!(
            metrics["metrics"]["wire"]["received_packets"],
            serde_json::json!(9)
        );

        let view = call(&sock_path, serde_json::json!({"command":"tuning_get"})).await?;
        let tuning: local::TuningView = serde_json::from_value(view["tuning"].clone())?;
        assert!(!tuning.live);
        assert!(tuning.entries.is_empty());
        for (action, code) in [
            (
                serde_json::json!({"command":"test_start","test":{"kind":"bogus"}}),
                "invalid_test",
            ),
            (
                serde_json::json!({"command":"test_start","test":{"kind":"ping","count":4}}),
                "invalid_test",
            ),
            (serde_json::json!({"command":"test_cancel"}), "invalid_test"),
            (
                serde_json::json!({"command":"test_get","id":"bad"}),
                "invalid_test",
            ),
            (
                serde_json::json!({"command":"test_start","test":{"kind":"ping","count":4,"interval_ms":100}}),
                "not_connected",
            ),
            (
                serde_json::json!({"command":"test_get","id":9}),
                "not_connected",
            ),
            (
                serde_json::json!({"command":"test_cancel","id":9}),
                "not_connected",
            ),
            (
                serde_json::json!({"command":"rate_budget_set","send_rate":125000}),
                "invalid_rate",
            ),
            (
                serde_json::json!({"command":"rate_budget_set","send_rate":125000,"receive_rate":250000}),
                "not_running",
            ),
            (
                serde_json::json!({"command":"tuning_switch","request_key":1,"setting":{"repair":"off","device_mtu":67036,"path_mtu":1400}}),
                "invalid_setting",
            ),
        ] {
            let response = call(&sock_path, action).await?;
            assert_eq!(response["code"], code);
            assert_eq!(response["ok"], false);
        }

        #[cfg(target_os = "linux")]
        {
            let (hub, client) = Box::pin(loopback_hub(&dir.join("fixture"))).await?;
            telemetry.set_session(Some(client.control()));
            // Another handle can switch the same session without this API initiating it.
            client
                .control()
                .switch_udp_cover(
                    l2tunnel_cover::Appearance::MediaLike,
                    std::time::Duration::from_secs(3),
                )
                .await?;
            let switched = call(
                &sock_path,
                serde_json::json!({"command":"carrier_switch_get"}),
            )
            .await?;
            assert_eq!(switched["carrier_switch"]["current_cover"], "media-like");
            assert_eq!(switched["carrier_switch"]["switches"], 1);
            let status = call(&sock_path, serde_json::json!({"command":"status"})).await?;
            assert_eq!(status["status"]["phase"], "connected");
            assert_eq!(
                status["status"]["observation"]["requested_carrier"],
                "quic-like"
            );
            assert_eq!(status["status"]["observation"]["udp_cover"], "media-like");
            let metrics = call(&sock_path, serde_json::json!({"command":"metrics"})).await?;
            assert_eq!(metrics["metrics"]["carrier"], "media-like");
            let switch = call(
                &sock_path,
                serde_json::json!({"command":"carrier_switch", "target":"tls-like"}),
            )
            .await?;
            let reply: local::OperationReply = serde_json::from_value(switch)?;
            let view = reply
                .carrier_switch
                .ok_or_else(|| io::Error::other("missing switch response"))?;
            assert_eq!(view.current_cover.as_deref(), Some("tls-like"));
            assert_eq!(view.switches, 2);
            let start = serde_json::json!({"command":"test_start","test":{"kind":"ping","count":3,"interval_ms":100}});
            let accepted = call(&sock_path, start.clone()).await?;
            assert_eq!(accepted["code"], "accepted", "{accepted}");
            let id = accepted["test"]["test"]["id"]
                .as_u64()
                .ok_or_else(|| io::Error::other("missing test ID"))?;
            let wrong = call(
                &sock_path,
                serde_json::json!({"command":"test_cancel","id":id+1}),
            )
            .await?;
            assert_eq!(wrong["code"], "unknown_test");
            let done = call(
                &sock_path,
                serde_json::json!({"command":"test_get","id":id,"timeout_ms":5000}),
            )
            .await?;
            let report: local::OperationReply = serde_json::from_value(done)?;
            let ping = report
                .test
                .and_then(|r| r.test)
                .and_then(|r| r.ping)
                .ok_or_else(|| io::Error::other("missing ping report"))?;
            assert_eq!(ping.received, 3);
            assert_eq!(ping.rtts_us.len(), 3);

            let refused = call(&sock_path,serde_json::json!({"command":"test_start","test":{"kind":"speed","direction":"download","streams":4,"duration_ms":4000}})).await?;
            assert_eq!(refused["code"], "unsupported_streams");
            let accepted = call(&sock_path, start).await?;
            let previous = telemetry
                .session()
                .ok_or_else(|| io::Error::other("session missing"))?;
            telemetry.set_session(Some(client.control()));
            let closed = previous
                .tests
                .request(
                    &previous.control,
                    local::OperationAction::TestGet {
                        id: None,
                        timeout_ms: 0,
                    },
                )
                .await;
            assert_eq!(
                closed.test.and_then(|r| r.test).map(|r| r.state),
                Some(local::tunnel_test::TestPhase::Cancelled)
            );
            let unknown = call(
                &sock_path,
                serde_json::json!({"command":"test_get","id":accepted["test"]["test"]["id"]}),
            )
            .await?;
            assert_eq!(unknown["code"], "unknown_test");

            // Suspend a request at its peer round trip, then replace the
            // control generation before the old peer can answer.
            let (next_hub, next_client) = Box::pin(loopback_hub(&dir.join("next"))).await?;
            let old = telemetry
                .session()
                .ok_or_else(|| io::Error::other("missing old session"))?;
            let event_count = telemetry.next_event_seq.load(Ordering::Relaxed);
            let mut pending = Box::pin(apply_hub_command(
                &telemetry,
                Some(&old),
                local::OperationAction::CarrierSwitch {
                    target: "quic-like".into(),
                },
            ));
            std::future::poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            telemetry.set_session(Some(next_client.control()));
            assert_eq!(pending.await.err(), Some("session_changed"));
            assert_eq!(
                telemetry.next_event_seq.load(Ordering::Relaxed),
                event_count
            );
            let fresh = call(
                &sock_path,
                serde_json::json!({"command":"carrier_switch_get"}),
            )
            .await?;
            assert_eq!(fresh["carrier_switch"]["current_cover"], "quic-like");
            assert_eq!(fresh["carrier_switch"]["switches"], 0);
            telemetry.set_session(None);
            let idle = call(&sock_path, serde_json::json!({"command":"status"})).await?;
            assert_eq!(idle["status"]["phase"], "authenticating");
            assert!(idle["status"]["connected_ms"].is_null());
            next_client.close().await;
            next_hub.shutdown().await;
            client.close().await;
            hub.shutdown().await;
        }

        let disc = call(
            &sock_path,
            serde_json::json!({"command": "disconnect", "request_key": 1}),
        )
        .await?;
        assert_eq!(disc["ok"], serde_json::json!(true));

        server.await.map_err(io::Error::other)??;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tap_policy_rules_install_peer_bypass_source_and_dest_above_netd() -> io::Result<()> {
        let peer: IpAddr = "198.51.100.10"
            .parse()
            .map_err(|_| io::Error::other("ip"))?;
        let tap_addr = Prefix::parse("192.168.241.2/30").map_err(io::Error::other)?;
        let requested = vec![Prefix::parse("0.0.0.0/0").map_err(io::Error::other)?];
        let rules = plan_android_tap_policy_rules(peer, Some(tap_addr), &requested);
        assert_eq!(rules.len(), 4);
        assert_eq!(
            rules[0].args,
            vec!["to", "198.51.100.10/32", "pref", "9000", "goto", "10000"]
        );
        assert_eq!(
            rules[1].args,
            vec!["from", "192.168.241.2/32", "pref", "9050", "lookup", "main"]
        );
        assert_eq!(
            rules[2].args,
            vec!["to", "0.0.0.0/1", "pref", "9100", "lookup", "main"]
        );
        assert_eq!(
            rules[3].args,
            vec!["to", "128.0.0.0/1", "pref", "9100", "lookup", "main"]
        );
        assert_eq!(android_tap_kernel_mtu(1500), 1486);
        assert_eq!(android_tap_kernel_mtu(1514), 1500);
        assert_eq!(android_tap_kernel_mtu(1400), 1386);
        assert_eq!(android_tap_kernel_mtu(1280), 1280);
        Ok(())
    }
}
