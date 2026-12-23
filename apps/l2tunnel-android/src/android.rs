use l2tunnel_client_core::carriers::CoverSession;
use l2tunnel_client_core::hub_config::{
    HUB_CONFIG_VERSION, HubAttachment, HubClientFileConfig, encode_hex,
};
use l2tunnel_client_core::raw_packet::common::PacketOpener;
use l2tunnel_client_core::secure_udp::native_client::AndroidClientProfile;
use l2tunnel_client_core::service::hub_backend::{HubClientBackend, hub_control_tuning_view};
use l2tunnel_client_core::{local, native::Native, service};
use l2tunnel_device::{PacketDevice, PacketLayer};
use l2tunnel_platform_linux::TunTap;
use l2tunnel_platform_linux::netconf::{Netconf, Prefix, Route};
use l2tunnel_platform_vxlan::{VxlanConfig, VxlanDevice};
use l2tunnel_raw_io::{
    ANDROID_RAW_MARK_VALUE, AndroidSocketProtector, PacketIo, RawSocket, android_iptables_binary,
    android_rst_rule_args, open_android_packet_marked,
};
use l2tunnel_runtime::hub::HubSocketProtector;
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
use tokio::io::AsyncReadExt;
mod hub_api;
mod hub_owner;
use hub_api::serve_hub_local_api;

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
    handle.set_auto_recovery(mobile_recovery());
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

fn mobile_recovery() -> service::AutoRecoveryPolicy {
    service::AutoRecoveryPolicy {
        enabled: true,
        max_attempts: 8,
        initial_backoff: Duration::from_secs(2),
        max_backoff: Duration::from_secs(60),
    }
}

struct HubTelemetry {
    started_at: Instant,
    peer: String,
    requested_carrier: String,
    layer: String,
    privileged: bool,
    session: Mutex<Option<Arc<HubClientBackend>>>,
    events: Mutex<Vec<serde_json::Value>>,
    next_event_seq: AtomicU64,
}

impl HubTelemetry {
    fn record_event(&self, kind: &str, detail: &str) {
        let ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(0);
        let mut g = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(seq) = self.next_event_seq.load(Ordering::Relaxed).checked_add(1) else {
            return;
        };
        if g.len() >= 128 {
            g.remove(0);
        }
        g.push(serde_json::json!({
            "seq": seq,
            "at_ms": ms,
            "kind": kind,
            "detail": detail,
            "sequence": seq,
            "event":{"type":kind,"detail":detail},
        }));
        self.next_event_seq.store(seq, Ordering::Relaxed);
    }

    fn carrier_view(&self, status: Option<&HubClientBackend>) -> local::CarrierSwitchView {
        match status {
            Some(live) => live.carrier_switch_view(),
            None => CoverSession::Stopped.hub_view(
                self.requested_carrier.clone(),
                self.layer.clone(),
                self.peer.clone(),
                0,
            ),
        }
    }

    fn replace_session(&self, next: Option<Arc<HubClientBackend>>) {
        let mut current = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = current.take() {
            let frame = previous.observe();
            self.record_event(
                "hub_disconnected",
                frame.status.exit_reason.as_deref().unwrap_or("shutdown"),
            );
        }
        if next.is_some() {
            self.record_event("connected", &format!("connected to {}", self.peer));
        }
        *current = next;
    }

    // The app's original socket reads these extra observation fields. Keep
    // them at the serialization boundary, outside the daemon's strict DTO.
    fn status_reply(
        &self,
        live: Option<&HubClientBackend>,
        reply: local::OperationReply,
    ) -> serde_json::Value {
        use l2tunnel_client_core::hub_config::{negotiated_debug_json, peer_assignment_json};
        let frame = live.map(HubClientBackend::observe);
        let hub = frame.as_ref().map(|f| &f.status);
        let mut reply = serde_json::json!(reply);
        let obs = &mut reply["status"]["observation"];
        obs["peer"] = serde_json::json!(hub.map_or(&self.peer, |h| &h.peer));
        obs["layer"] = serde_json::json!(hub.map_or(&self.layer, |h| &h.layer));
        obs["carrier"] = serde_json::json!(hub.map(|h| &h.carrier));
        obs["requested_carrier"] = serde_json::json!(self.requested_carrier);
        obs["udp_cover"] = serde_json::json!(
            hub.and_then(local::HubStatusSnapshot::udp_cover)
                .unwrap_or_default()
        );
        obs["privileged"] = self.privileged.into();
        obs["assigned"] = live
            .map(|s| peer_assignment_json(s.control().assigned_debug_info()))
            .unwrap_or_default();
        obs["negotiated"] = frame
            .and_then(|f| f.negotiated)
            .map(negotiated_debug_json)
            .unwrap_or_default();
        reply
    }

    fn session(&self) -> Option<Arc<HubClientBackend>> {
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct AndroidHubProfile {
    config: HubClientFileConfig,
    tap_mac: Option<[u8; 6]>,
    hostname: Option<String>,
}

// Only ask the UID-checked VPN broker. The broker checks the requested name
// against its immutable active profile and only queries non-VPN networks.
fn lookup_hub(name: &str, uid: u32, host: &str) -> io::Result<std::net::Ipv4Addr> {
    let mut s = open_with_uid(name, uid)?;
    let size = u8::try_from(host.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    s.write_all(&[b'D', size])?;
    s.write_all(host.as_bytes())?;
    let mut reply = [0u8; 5];
    s.read_exact(&mut reply)?;
    match reply {
        [b'1', a, b, c, d] => Ok(std::net::Ipv4Addr::new(a, b, c, d)),
        [b'0', 0, 0, 0, 0] => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "underlying network DNS unavailable",
        )),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn load_android_hub_config(directory: &Path) -> io::Result<AndroidHubProfile> {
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
    let mut hostname = None;
    if let Some(Value::String(remote)) = fields.get_mut("remote")
        && let Some((host, port)) = local::share_uri::hub_dns_endpoint(remote)
    {
        hostname = Some(host.to_owned());
        // Only the in-memory typed plan needs a socket address. The owner
        // replaces this sentinel on every attempt before opening a socket.
        *remote = format!("0.0.0.0:{port}");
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
    if hostname.is_some() && (cfg.carrier != "quic" || cfg.layer != "tun" || cfg.vni.is_some()) {
        return Err(invalid("DNS remotes require a QUIC TUN Hub"));
    }
    Ok(AndroidHubProfile {
        config: cfg,
        tap_mac,
        hostname,
    })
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
    let parent = tokio::net::UnixStream::from_std(parent)?;

    let AndroidHubProfile {
        config: file_cfg,
        tap_mac,
        hostname,
    } = load_android_hub_config(&directory)?;
    if hostname.is_some() && no_vpn_broker {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let peer = hostname.as_ref().map_or_else(
        || file_cfg.remote.to_string(),
        |host| format!("{host}:{}", file_cfg.remote.port()),
    );
    let lookup: Option<service::HubLookup> = hostname.map(|host| {
        let broker = name.clone();
        Arc::new(move || lookup_hub(&broker, broker_uid, &host)) as service::HubLookup
    });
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
        peer,
        requested_carrier: file_cfg.carrier.clone(),
        layer: file_cfg.layer.clone(),
        privileged: is_effective_root(),
        session: Mutex::new(None),
        events: Mutex::new(Vec::new()),
        next_event_seq: AtomicU64::new(0),
    });
    let api = local::Server::bind_for_owner(path, broker_uid)?;
    let protector: Option<HubSocketProtector> = if !is_tap && !is_vxlan && !no_vpn_broker {
        let protect_name = name.clone();
        Some(Arc::new(move |fd: BorrowedFd<'_>| {
            protect_with_uid(&protect_name, broker_uid, fd)
        }))
    } else {
        None
    };

    let tap_route_guard = TapRouteGuard::new();
    let result = async {
        let attachment = if let Some((device, _)) = HubAttachment::vxlan(&file_cfg)? {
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
            let tun = tokio::task::spawn_blocking(move || {
                open_tun_device_with_uid(&tun_name, broker_uid)
            })
            .await
            .map_err(io::Error::other)??;
            HubAttachment::native(Native::new(tun))?
        };

        hub_owner::Owner {
            api,
            parent,
            telemetry,
            attachment,
            profile: file_cfg,
            lookup,
            directory,
            protector,
        }
        .run(move || {
            let mut observed = open_with_uid(&name, broker_uid)?;
            observed.write_all(b"R")
        })
        .await
    }
    .await;
    tap_route_guard.cleanup().await;
    result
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
    fn hub_dns_broker_round_trip_and_refusal() -> io::Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let name = unique_abstract_name("dns");
        let listener = bind_abstract_listener(&name)?;
        let worker = thread::spawn(move || -> io::Result<()> {
            for reply in [[b'1', 192, 0, 2, 7], [b'0', 0, 0, 0, 0], [b'?', 1, 2, 3, 4]] {
                let mut stream =
                    UnixStream::from(net::accept_with(&listener, net::SocketFlags::CLOEXEC)?);
                let mut prefix = [0; 2];
                stream.read_exact(&mut prefix)?;
                assert_eq!(prefix[0], b'D');
                let mut query = vec![0; usize::from(prefix[1])];
                stream.read_exact(&mut query)?;
                assert_eq!(query, b"home.example.test");
                stream.write_all(&reply)?;
            }
            Ok(())
        });
        let ask = || lookup_hub(&name, uid, "home.example.test");
        assert_eq!(ask()?.octets(), [192, 0, 2, 7]);
        assert_eq!(
            ask().err().map(|e| e.kind()),
            Some(io::ErrorKind::AddrNotAvailable)
        );
        assert_eq!(
            ask().err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        worker
            .join()
            .map_err(|_| io::Error::other("DNS broker exited"))??;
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
        let AndroidHubProfile {
            config: cfg,
            tap_mac: mac,
            ..
        } = load_android_hub_config(&dir)?;
        assert_eq!(cfg.layer, "tun");
        assert!(mac.is_none());
        let built = cfg.build_client_config(&dir)?;
        assert_eq!(built.layer, PacketLayer::Ip);

        let mut dns = hub_json.clone();
        dns["remote"] = "home.example.test:1195".into();
        dns["carrier"] = "quic".into();
        dns["server_name"] = "trusted.example".into();
        std::fs::write(dir.join("server.cert.der"), [1_u8])?;
        let bytes = serde_json::to_vec(&dns)?;
        std::fs::write(dir.join("hub.json"), &bytes)?;
        let loaded = load_android_hub_config(&dir)?;
        assert_eq!(loaded.hostname.as_deref(), Some("home.example.test"));
        assert_eq!(loaded.config.remote.port(), 1195);
        assert_eq!(
            loaded.config.server_name.as_deref(),
            Some("trusted.example")
        );
        assert_eq!(std::fs::read(dir.join("hub.json"))?, bytes);
        std::fs::remove_file(dir.join("server.cert.der"))?;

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
        let AndroidHubProfile {
            config: masked,
            tap_mac: _,
            ..
        } = load_android_hub_config(&dir)?;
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
        let AndroidHubProfile {
            config: tap_cfg,
            tap_mac,
            ..
        } = load_android_hub_config(&dir)?;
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
    async fn loopback_profile(
        dir: &Path,
        tls: bool,
    ) -> io::Result<(l2tunnel_runtime::hub::HubServer, HubClientFileConfig)> {
        loopback_kind(dir, tls, false).await
    }

    #[cfg(target_os = "linux")]
    async fn loopback_kind(
        dir: &Path,
        tls: bool,
        quic: bool,
    ) -> io::Result<(l2tunnel_runtime::hub::HubServer, HubClientFileConfig)> {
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
            udp_bind: (!tls && !quic).then_some(bind),
            tcp_bind: tls.then_some(bind),
            quic_bind: quic.then_some(bind),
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
            carrier: if quic {
                "quic"
            } else if tls {
                "tcp"
            } else {
                "quic-like"
            }
            .into(),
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
        profile.remote = if quic {
            hub.quic_addr()
        } else if tls {
            hub.tcp_addr()
        } else {
            hub.udp_addr()
        }
        .ok_or_else(|| io::Error::other("loopback listener missing"))?;
        Ok((hub, profile))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_dns_uses_new_address_on_manual_and_automatic_setup() -> io::Result<()> {
        use l2tunnel_client_core::hub_config::HubServerFileConfig;
        let (dir, telemetry) = hub_api_fixture()?;
        let (hub, profile) = loopback_kind(&dir, false, true).await?;
        let mut server = HubServerFileConfig::load(&dir.join("hub-server.json"))?;
        let mut changed = profile.remote;
        changed.set_ip("127.0.0.2".parse().map_err(io::Error::other)?);
        server.quic_bind = Some(changed);
        let (config, fabric) = server.build_runtime(&dir)?;
        let second = l2tunnel_runtime::hub::HubServer::start(config, fabric).await?;
        let (mut owner, monitor, _device) = make_owner(&dir, &telemetry, profile)?;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        owner.lookup = Some(Arc::new(move || {
            match count.fetch_add(1, Ordering::Relaxed) {
                0 => Err(io::ErrorKind::AddrNotAvailable.into()),
                2 => Ok(std::net::Ipv4Addr::new(127, 0, 0, 2)),
                _ => Ok(std::net::Ipv4Addr::LOCALHOST),
            }
        }));
        let (host, run) = owner.start()?;
        let handle = host.handle.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(host.run(run, move || {
            tx.send(()).map_err(|_| io::Error::other("ready"))
        }));
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await?
            .map_err(io::Error::other)?;
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        // Runtime staging is no longer needed after ready.
        std::fs::remove_file(dir.join("server.cert.der"))?;
        replace_client(&handle).await?;
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        let old = handle.snapshot().generation;
        second.shutdown().await;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let snap = handle.snapshot();
                if snap.generation.is_some()
                    && snap.generation != old
                    && calls.load(Ordering::Relaxed) >= 4
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?;
        drop(monitor);
        task.await.map_err(io::Error::other)??;
        hub.shutdown().await;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn make_owner(
        dir: &Path,
        telemetry: &Arc<HubTelemetry>,
        profile: HubClientFileConfig,
    ) -> io::Result<(hub_owner::Owner, tokio::net::UnixStream, UnixStream)> {
        let (parent, monitor) = tokio::net::UnixStream::pair()?;
        let (device, writer) = UnixStream::pair()?;
        device.set_nonblocking(true)?;
        let attachment =
            HubAttachment::native(Native::new(Tun(File::from(OwnedFd::from(device)))))?;
        let api = local::Server::bind(dir.join("service.sock"))?;
        Ok((
            hub_owner::Owner {
                api,
                parent,
                attachment,
                directory: dir.to_owned(),
                profile,
                lookup: None,
                telemetry: Arc::clone(telemetry),
                protector: None,
            },
            monitor,
            writer,
        ))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_owner_interrupts_setup_on_monitor_loss_or_api_stop() -> io::Result<()> {
        for disconnect in [false, true] {
            let (dir, telemetry) = hub_api_fixture()?;
            let (hub, mut profile) = loopback_profile(&dir.join("silent"), false).await?;
            hub.shutdown().await;
            let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            profile.remote = silent.local_addr()?;
            profile.handshake_timeout_secs = 30;
            let path = dir.join("service.sock");
            let (owner, monitor, _device) = make_owner(&dir, &telemetry, profile)?;
            let task = tokio::spawn(owner.run(|| Err(io::Error::other("unexpected ready"))));
            let mut buf = [0; 2048];
            assert!(
                tokio::time::timeout(Duration::from_secs(2), silent.recv(&mut buf)).await?? > 0
            );
            if disconnect {
                let response = call(
                    &path,
                    serde_json::json!({"command":"disconnect","request_key":1}),
                )
                .await?;
                assert_eq!(response["ok"], true);
            } else {
                drop(monitor);
            }
            tokio::time::timeout(Duration::from_secs(1), task)
                .await?
                .map_err(io::Error::other)??;
            assert!(!path.exists());
            assert!(telemetry.session().is_none());
            assert_eq!(telemetry.next_event_seq.load(Ordering::Relaxed), 0);
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_owner_reaps_on_broker_error_or_device_eof() -> io::Result<()> {
        for failed_ready in [true, false] {
            let (dir, telemetry) = hub_api_fixture()?;
            let (hub, profile) = loopback_profile(&dir.join("hub"), false).await?;
            let (owner, _monitor, device) = make_owner(&dir, &telemetry, profile)?;
            let task = tokio::spawn(owner.run(move || {
                drop(device);
                if failed_ready {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(())
                }
            }));
            let exit = tokio::time::timeout(Duration::from_secs(3), task)
                .await?
                .map_err(io::Error::other)?;
            let (error, reason) = if failed_ready {
                (io::ErrorKind::ConnectionRefused, "shutdown")
            } else {
                (io::ErrorKind::BrokenPipe, "device_closed")
            };
            assert_eq!(exit.err().map(|e| e.kind()), Some(error));
            assert!(!dir.join("service.sock").exists());
            assert!(telemetry.session().is_none());
            let log = telemetry
                .events
                .lock()
                .map_err(|_| io::Error::other("events"))?
                .clone();
            assert_eq!(log.len(), 2);
            assert_eq!(log[1]["kind"], "hub_disconnected");
            assert_eq!(log[1]["detail"], reason);
            hub.shutdown().await;
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_owner_reports_recovery_and_accepts_shutdown_during_backoff() -> io::Result<()> {
        let (dir, telemetry) = hub_api_fixture()?;
        let (hub, profile) = loopback_profile(&dir, true).await?;
        let path = dir.join("service.sock");
        let (owner, _monitor, _device) = make_owner(&dir, &telemetry, profile)?;
        let (ready, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(
            owner.run(move || ready.send(()).map_err(|_| io::Error::other("lost ready"))),
        );
        tokio::time::timeout(Duration::from_secs(3), rx)
            .await?
            .map_err(io::Error::other)?;
        hub.shutdown().await;
        let recovery = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let state = call(&path, serde_json::json!({"command":"status"})).await?;
                if state["status"]["recovery"]["active"] == true {
                    return Ok::<_, io::Error>(state);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        assert_eq!(recovery["status"]["recovery"]["attempt"], 1);
        assert_eq!(recovery["status"]["recovery"]["max_attempts"], 8);
        assert!(recovery["status"]["recovery"]["next_retry_ms"].is_number());
        assert_eq!(recovery["status"]["next_request_key"], 1);
        assert!(recovery["status"]["observation"]["hub"].is_null());
        let done = call(
            &path,
            serde_json::json!({"command":"disconnect","request_key":1}),
        )
        .await?;
        assert_eq!(done["ok"], true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await?
            .map_err(io::Error::other)??;
        assert!(!path.exists());
        std::fs::remove_dir_all(dir)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_owner_keeps_manual_failure_across_recovery_or_exhaustion() -> io::Result<()> {
        use l2tunnel_client_core::hub_config::HubServerFileConfig;
        // Hub protects the initial socket and each retry after 100, 250, 500 and 1000 ms.
        const SOCKETS_PER_REFUSAL: usize = 5;
        for restart in [false, true] {
            let (dir, telemetry) = hub_api_fixture()?;
            let (hub, profile) = loopback_profile(&dir, true).await?;
            let mut server = HubServerFileConfig::load(&dir.join("hub-server.json"))?;
            server.tcp_bind = Some(profile.remote);
            let (config, fabric) = server.build_runtime(&dir)?;
            let (second_config, second_fabric) = server.build_runtime(&dir)?;
            let path = dir.join("service.sock");
            let (mut owner, monitor, _device) = make_owner(&dir, &telemetry, profile)?;
            let calls = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&calls);
            owner.protector = Some(Arc::new(move |_| {
                count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }));
            let (host, run) = owner.start()?;
            let handle = host.handle.clone();
            host.handle.set_auto_recovery(service::AutoRecoveryPolicy {
                enabled: true,
                max_attempts: 2,
                initial_backoff: Duration::from_millis(200),
                max_backoff: Duration::from_millis(400),
            });
            let cert = dir.join("server.cert.der");
            let (tx, rx) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(host.run(run, move || {
                std::fs::remove_file(cert)?;
                tx.send(()).map_err(|_| io::Error::other("lost ready"))
            }));
            tokio::time::timeout(Duration::from_secs(3), rx)
                .await?
                .map_err(io::Error::other)?;
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            hub.shutdown().await;
            let command = serde_json::json!({"command":"reconnect","request_key":1});
            let submitted = call(&path, command.clone()).await?;
            assert_eq!(submitted["code"], "accepted", "{submitted}");
            let done = call(
                &path,
                serde_json::json!({
                    "command":"operation_wait", "operation":1,
                    "service":submitted["service"], "timeout_ms":4000
                }),
            )
            .await?;
            assert_eq!(done["operation"]["result"]["outcome"], "failed", "{done}");
            let during = call(&path, serde_json::json!({"command":"status"})).await?;
            assert_eq!(during["status"]["recovery"]["active"], true, "{during}");
            let mut peer = if restart {
                Some(l2tunnel_runtime::hub::HubServer::start(config, fabric).await?)
            } else {
                None
            };
            // Two refused attachments take at least 2 × 1.85 s plus 0.2 + 0.4 s of service backoff.
            let settled = tokio::time::timeout(Duration::from_secs(8), async {
                loop {
                    let response = call(&path, serde_json::json!({"command":"status"})).await?;
                    let status = &response["status"];
                    if status["recovery"]["active"] == false {
                        return Ok::<_, io::Error>(status.clone());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await??;
            assert_eq!(settled["next_request_key"], 2);
            if restart {
                assert_eq!(settled["phase"], "connected", "{settled}");
                assert_eq!(settled["recovery"]["total_recoveries"], 1);
                assert!(settled["generation"].as_u64().is_some_and(|id| id > 2));
                assert_eq!(calls.load(Ordering::Relaxed), 1 + SOCKETS_PER_REFUSAL + 1);
                let original = handle
                    .snapshot()
                    .generation
                    .ok_or_else(|| io::Error::other("no recovered generation"))?;
                replace_client(&handle).await?;
                assert_eq!(
                    handle.wait_stopped(original).await,
                    Ok(service::Terminal::Aborted)
                );
                peer.take()
                    .ok_or_else(|| io::Error::other("missing peer"))?
                    .shutdown()
                    .await;
                peer = Some(
                    l2tunnel_runtime::hub::HubServer::start(second_config, second_fabric).await?,
                );
                let next = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        let status = call(&path, serde_json::json!({"command":"status"})).await?;
                        if status["status"]["recovery"]["total_recoveries"] == 2 {
                            return Ok::<_, io::Error>(status["status"].clone());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await??;
                assert_ne!(next["generation"], settled["generation"]);
                let current = handle
                    .snapshot()
                    .generation
                    .ok_or_else(|| io::Error::other("no second generation"))?;
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), handle.wait_stopped(current))
                        .await
                        .is_err()
                );
                assert_eq!(next["next_request_key"], 3);
            } else {
                assert_eq!(
                    settled["terminal_reason"], "recovery_exhausted",
                    "{settled}"
                );
                assert_eq!(settled["recovery"]["attempt"], 2);
                assert!(settled["generation"].is_null());
                assert_eq!(calls.load(Ordering::Relaxed), 1 + 3 * SOCKETS_PER_REFUSAL);
            }
            let protected_before_replay = calls.load(Ordering::Relaxed);
            let replay = call(&path, command).await?;
            assert_eq!(replay["operation"]["result"], done["operation"]["result"]);
            assert_eq!(calls.load(Ordering::Relaxed), protected_before_replay);
            drop(monitor);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await?
                .map_err(io::Error::other)??;
            if let Some(peer) = peer {
                peer.shutdown().await;
            }
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_owner_reauthenticates_after_android_scrubs_tls_staging() -> io::Result<()> {
        let (dir, telemetry) = hub_api_fixture()?;
        let (hub, profile) = loopback_profile(&dir, true).await?;
        let path = dir.join("service.sock");
        let (mut owner, _monitor, _device) = make_owner(&dir, &telemetry, profile)?;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        owner.protector = Some(Arc::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        let cert = dir.join("server.cert.der");
        let task = tokio::spawn(owner.run(move || std::fs::remove_file(cert)));
        let wait_generation = |wanted: u64| {
            let path = &path;
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let status = call(path, serde_json::json!({"command":"status"})).await?;
                        if status["status"]["generation"] == wanted {
                            return Ok::<_, io::Error>(status);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await?
            }
        };
        let first = wait_generation(1).await?;
        assert!(!dir.join("server.cert.der").exists());
        assert_eq!(first["status"]["next_request_key"], 1);
        let previous = telemetry
            .session()
            .ok_or_else(|| io::Error::other("missing original"))?;
        let command = serde_json::json!({"command":"reconnect","request_key":1});
        let submitted = call(&path, command.clone()).await?;
        assert_eq!(submitted["code"], "accepted");
        assert_eq!(submitted["operation"]["id"], 1);
        assert_eq!(submitted["operation"]["kind"], "reconnect");
        let service = submitted["service"].clone();
        assert!(!service.is_null());
        let completed = call(&path,serde_json::json!({"command":"operation_wait","operation":1,"service":service,"timeout_ms":3000})).await?;
        assert_eq!(completed["code"], "completed");
        assert_eq!(completed["operation"]["result"]["generation"], 2);
        let second = wait_generation(2).await?;
        assert_eq!(second["status"]["next_request_key"], 2);
        assert_eq!(
            previous.control().termination().map(|t| t.reason.code()),
            Some("shutdown")
        );
        let replay = call(&path, command).await?;
        assert_eq!(replay["code"], "accepted");
        assert_eq!(replay["operation"]["id"], 1);
        assert_eq!(
            replay["operation"]["result"],
            completed["operation"]["result"]
        );
        assert_eq!(
            replay["operation"]["setup"],
            completed["operation"]["setup"]
        );
        let get = call(
            &path,
            serde_json::json!({"command":"operation_get","operation":1,"service":service}),
        )
        .await?;
        assert_eq!(get["operation"]["result"], completed["operation"]["result"]);
        assert_eq!(get["operation"]["setup"], completed["operation"]["setup"]);
        let page = call(
            &path,
            serde_json::json!({"command":"events","after":0,"limit":2}),
        )
        .await?;
        assert_eq!(page["events"]["next"], 2);
        let page = call(
            &path,
            serde_json::json!({"command":"events","after":2,"limit":2}),
        )
        .await?;
        let terminal = &page["events"]["events"][0];
        assert_eq!(terminal["sequence"], 3);
        assert_eq!(terminal["event"]["type"], "hub_disconnected");
        assert_eq!(terminal["detail"], "shutdown");
        let done = call(
            &path,
            serde_json::json!({"command":"disconnect","request_key":2}),
        )
        .await?;
        assert_eq!(done["ok"], true);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await?
            .map_err(io::Error::other)??;
        assert!(!path.exists());
        assert!(telemetry.session().is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        let log = telemetry
            .events
            .lock()
            .map_err(|_| io::Error::other("events"))?
            .clone();
        assert_eq!(
            log.iter()
                .filter(|item| item["kind"] == "hub_disconnected")
                .count(),
            2
        );
        hub.shutdown().await;
        std::fs::remove_dir_all(dir)
    }

    fn hub_api_fixture() -> io::Result<(PathBuf, Arc<HubTelemetry>)> {
        let dir = std::env::temp_dir().join(format!(
            "l2t-android-hub-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let telemetry = Arc::new(HubTelemetry {
            peer: "198.51.100.10:4433".into(),
            requested_carrier: "quic-like".into(),
            layer: "tap".into(),
            privileged: true,
            started_at: std::time::Instant::now(),
            session: Mutex::new(None),
            events: Mutex::new(Vec::new()),
            next_event_seq: AtomicU64::new(0),
        });
        Ok((dir, telemetry))
    }

    #[cfg(target_os = "linux")]
    async fn test_hub_api(
        dir: &Path,
        telemetry: &Arc<HubTelemetry>,
    ) -> io::Result<(
        hub_owner::Host,
        service::Run,
        l2tunnel_runtime::hub::HubServer,
        tokio::net::UnixStream,
        UnixStream,
    )> {
        let (hub, profile) = loopback_profile(&dir.join("fixture"), false).await?;
        let (owner, monitor, writer) = make_owner(dir, telemetry, profile)?;
        let (host, run) = owner.start()?;
        host.ready.send_replace(true);
        Ok((host, run, hub, monitor, writer))
    }

    #[cfg(target_os = "linux")]
    fn start_hub_api(host: hub_owner::Host) -> tokio::task::JoinHandle<io::Result<()>> {
        tokio::spawn(
            async move { serve_hub_local_api(&host.api, &host.telemetry, &host.handle).await },
        )
    }

    #[cfg(target_os = "linux")]
    async fn replace_client(handle: &service::Handle) -> io::Result<()> {
        let key = handle.next_key().map_err(hub_owner::rejected)?;
        let operation = handle
            .reconnect_retained(key)
            .map_err(hub_owner::rejected)?
            .operation;
        assert!(matches!(
            handle.wait(operation).await,
            Ok(service::Completed::Connected { .. })
        ));
        Ok(())
    }

    async fn call(sock: &Path, action: serde_json::Value) -> io::Result<serde_json::Value> {
        call_version(sock, 5, action).await
    }

    async fn call_version(
        sock: &Path,
        version: u16,
        action: serde_json::Value,
    ) -> io::Result<serde_json::Value> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::UnixStream::connect(sock).await?;
        let payload = serde_json::to_vec(&serde_json::json!({
            "version": version,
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_local_api_v5_refuses_an_occupied_path() -> io::Result<()> {
        let (dir, _) = hub_api_fixture()?;
        let path = dir.join("service.sock");
        std::fs::write(&path, b"reserved")?;
        assert!(local::Server::bind_for_owner(&path, rustix::process::geteuid().as_raw()).is_err());
        assert_eq!(std::fs::read(path)?, b"reserved");
        std::fs::remove_dir_all(dir)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_local_api_v5_bounds_reconnect_and_flushes_disconnect() -> io::Result<()> {
        let (dir, telemetry) = hub_api_fixture()?;
        let path = dir.join("service.sock");
        let (host, mut run, hub, _monitor, _writer) = test_hub_api(&dir, &telemetry).await?;
        let handle = host.handle.clone();
        // Leave the owner unpolled after authentication to hold a queued command.
        tokio::select! {
            result=&mut run=>return Err(io::Error::other(format!("unexpected exit {result:?}"))),
            result=handle.wait(host.initial)=>assert!(matches!(result,Ok(service::Completed::Connected{..}))),
        }
        let server = start_hub_api(host);
        let mut stalled = tokio::net::UnixStream::connect(&path).await?;
        let reconnect = |key| serde_json::json!({"command":"reconnect","request_key":key});
        let start = call(&path, reconnect(1)).await?;
        assert_eq!(start["code"], "accepted");
        assert_eq!(call(&path, reconnect(1)).await?["code"], "accepted");
        assert_eq!(call(&path, reconnect(3)).await?["code"], "future_key");
        assert_eq!(
            call(
                &path,
                serde_json::json!({"command":"disconnect","request_key":1})
            )
            .await?["code"],
            "conflict"
        );
        let busy = call(&path, reconnect(2)).await?;
        assert_eq!(busy["code"], "busy");
        assert_eq!(busy["ok"], false);
        assert_eq!(telemetry.next_event_seq.load(Ordering::Relaxed), 2);
        let service = start["service"].clone();
        let wait = |ms| serde_json::json!({"command":"operation_wait","operation":1,"service":service,"timeout_ms":ms});
        assert_eq!(call(&path, wait(0)).await?["code"], "invalid_timeout");
        let wrong = format!("{:016x}", handle.instance() ^ 1);
        let stale = call(
            &path,
            serde_json::json!({"command":"operation_cancel","operation":1,"service":wrong}),
        )
        .await?;
        assert_eq!(stale["code"], "service_restarted", "{stale}");
        for id in [0, u64::MAX] {
            let invalid = call(
                &path,
                serde_json::json!({"command":"operation_cancel","operation":id,"service":service}),
            )
            .await?;
            assert_eq!(invalid["code"], "unknown_operation");
        }
        let pending = call(&path, wait(1)).await?;
        assert_eq!(pending["code"], "running");
        assert_eq!(pending["operation"]["cancel_requested"], false);
        assert_eq!(pending["operation"]["id"], 1);
        let current = call(&path, serde_json::json!({"command":"status"})).await?;
        assert_eq!(current["status"]["operation"], 1);
        assert_eq!(current["status"]["next_request_key"], 2);
        let cancel = call(
            &path,
            serde_json::json!({"command":"operation_cancel","operation":1,"service":service}),
        )
        .await?;
        assert_eq!(cancel["ok"], true, "{cancel}");
        let task = tokio::spawn(run);
        let done = call(&path, wait(1000)).await?;
        assert_eq!(
            done["operation"]["result"]["outcome"], "cancelled",
            "{done}"
        );
        assert!(telemetry.session().is_some());
        let stop = serde_json::json!({"command":"disconnect","request_key":2});
        assert!(call_version(&path, 4, stop.clone()).await.is_err());
        assert!(!server.is_finished());
        assert_eq!(call(&path, stop).await?["ok"], true);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await?
            .map_err(io::Error::other)??;
        assert!(!path.exists());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut [0])).await??,
            0
        );
        task.abort();
        let _ = task.await;
        hub.shutdown().await;
        std::fs::remove_dir_all(dir)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hub_local_api_v5_responds_to_command_status_metrics_and_disconnect() -> io::Result<()>
    {
        let (dir, telemetry) = hub_api_fixture()?;
        let sock_path = dir.join("service.sock");
        let (host, run, hub, _monitor, _writer) = test_hub_api(&dir, &telemetry).await?;
        let handle = host.handle.clone();
        let initial = host.initial;
        let server = start_hub_api(host);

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
        assert_eq!(metrics["code"], "not_running");
        let query =
            serde_json::json!({"command":"meters_catalog","prefix":"hub.rate_budget","limit":1});
        let catalog = call(&sock_path, query).await?;
        assert_eq!(
            catalog["meter_catalog"]["entries"][0]["unit"],
            "bits_per_second"
        );
        let bad = call(
            &sock_path,
            serde_json::json!({"command":"meters_catalog","limit":0}),
        )
        .await?;
        assert_eq!(bad["code"], "invalid_limit");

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
            let task = tokio::spawn(run);
            assert!(matches!(
                handle.wait(initial).await,
                Ok(service::Completed::Connected { .. })
            ));
            let live = telemetry
                .session()
                .ok_or_else(|| io::Error::other("missing session"))?;
            live.measurements()
                .record(l2tunnel_client_core::hub_config::HubPacketCounts {
                    device_read: 12,
                    device_written: 9,
                    ..Default::default()
                });
            // Another handle can switch the same session without this API initiating it.
            live.control()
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
            let observation = &status["status"]["observation"];
            assert_eq!(status["status"]["generation"], 1);
            assert_eq!(observation["epoch"], 1);
            let projected: local::HubStatusSnapshot =
                serde_json::from_value(observation["hub"].clone())?;
            assert_eq!(projected.carrier, "media-like");
            assert_eq!(projected.peer_name.as_deref(), Some("mobile"));
            assert_eq!(projected.assigned_ipv4.as_deref(), Some("10.232.9.10"));
            assert_eq!(projected.outer_connections, Some(1));
            assert_eq!(projected.control_lane_state.as_deref(), Some("active"));
            assert_eq!(observation["assigned"]["peer_name"], "mobile");
            assert!(observation["assigned"].get("assigned_cid").is_none());
            assert_eq!(
                observation["negotiated"]["device_mtu"],
                projected.device_mtu
            );
            let metrics = call(&sock_path, serde_json::json!({"command":"metrics"})).await?;
            assert_eq!(metrics["metrics"]["carrier"], "media-like");
            let reply: local::OperationReply = serde_json::from_value(metrics)?;
            let first = reply
                .metrics
                .ok_or_else(|| io::Error::other("missing metrics"))?;
            assert!(first.device.is_none() && first.wire.is_none());
            let totals = local::TrafficSample::from_metrics(0, &first, reply.meters.as_deref());
            assert_eq!(
                (totals.device_read, totals.device_written),
                (Some(12), Some(9))
            );
            let read =
                serde_json::json!({"command":"meters_read","prefix":"runtime.device","limit":1});
            let one = call(&sock_path, read.clone()).await?;
            assert_eq!(one["meters"]["entries"][0]["value"], 12);
            assert_eq!(one["meters"]["next"], "runtime.device.read_packets");
            let mut next = read.clone();
            next["cursor"] = one["meters"]["next"].clone();
            let two = call(&sock_path, next).await?;
            assert_eq!(two["meters"]["entries"][0]["value"], 9);
            assert!(two["meters"]["next"].is_null());
            let mut remote = read.clone();
            remote["side"] = serde_json::json!("remote");
            let peer = call(&sock_path, remote).await?;
            assert_eq!(peer["meters"]["entries"], serde_json::json!([]));
            let invalid = call(
                &sock_path,
                serde_json::json!({"command":"meters_read","limit":0}),
            )
            .await?;
            assert_eq!(invalid["code"], "invalid_limit");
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
            let wanted = local::TuningSetting {
                repair: "1/4".into(),
                device_mtu: 4096,
                path_mtu: 1400,
            };
            let tune = call(
                &sock_path,
                serde_json::json!({"command":"tuning_switch","request_key":1,"setting":wanted}),
            )
            .await?;
            let tune: local::OperationReply = serde_json::from_value(tune)?;
            assert!(tune.confirms_hub_tuning(&wanted), "{}", tune.code);
            let budget = call(&sock_path, serde_json::json!({"command":"rate_budget_set","send_rate":2500000,"receive_rate":10000000})).await?;
            let budget: local::OperationReply = serde_json::from_value(budget)?;
            let after = budget
                .status
                .as_ref()
                .and_then(local::ServiceStatus::active_hub)
                .ok_or_else(|| {
                    io::Error::other(format!("no live budget status {}", budget.code))
                })?;
            assert_eq!(after.rate_budget_bps, 20_000_000);
            assert_eq!(after.receive_rate_budget_bps, 80_000_000);
            assert_eq!(after.carrier, "tls-like");
            assert_eq!(after.device_mtu, 4096);
            assert_eq!(after.fec.as_deref(), Some("1/4"));
            let again = call(&sock_path, serde_json::json!({"command":"status"})).await?;
            let obs = &again["status"]["observation"];
            assert_eq!(obs["negotiated"]["receive_rate_budget_bps"], 80_000_000);
            assert_eq!(obs["hub"], serde_json::to_value(after)?);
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
            replace_client(&handle).await?;
            let closed = previous
                .tests()
                .request(
                    previous.control(),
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
            let event_count = telemetry.next_event_seq.load(Ordering::Relaxed);
            let mut pending = Box::pin(hub_api::dispatch(
                &telemetry,
                &handle,
                serde_json::json!({"command":"carrier_switch","target":"media-like"}),
            ));
            std::future::poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            replace_client(&handle).await?;
            assert_eq!(
                pending.await.continue_value().map(|v| v["code"].clone()),
                Some(serde_json::json!("session_changed"))
            );
            assert_eq!(
                telemetry.next_event_seq.load(Ordering::Relaxed),
                event_count + 2
            );
            let fresh = call(
                &sock_path,
                serde_json::json!({"command":"carrier_switch_get"}),
            )
            .await?;
            assert_eq!(fresh["carrier_switch"]["current_cover"], "quic-like");
            assert_eq!(fresh["carrier_switch"]["switches"], 0);
            let new_sample = call(&sock_path, read).await?;
            assert_ne!(new_sample["meters"]["generation"], first.generation);
            let current = call(&sock_path, serde_json::json!({"command":"status"})).await?;
            assert_eq!(
                current["status"]["generation"],
                new_sample["meters"]["generation"]
            );
            assert_eq!(
                current["status"]["observation"]["hub"]["carrier"],
                "quic-like"
            );
            assert_eq!(new_sample["meters"]["entries"][0]["value"], 0);
            let key = handle.next_key().map_err(hub_owner::rejected)?;
            let op = handle
                .disconnect(key)
                .map_err(hub_owner::rejected)?
                .operation;
            handle.wait(op).await.map_err(hub_owner::rejected)?;
            let idle = call(&sock_path, serde_json::json!({"command":"status"})).await?;
            assert_eq!(idle["status"]["phase"], "disconnected");
            assert!(idle["status"]["connected_ms"].is_null());
            assert!(idle["status"]["generation"].is_null());
            assert!(idle["status"]["observation"]["hub"].is_null());
            hub.shutdown().await;

            let disc = call(
                &sock_path,
                serde_json::json!({"command": "disconnect", "request_key": 4}),
            )
            .await?;
            assert_eq!(disc["ok"], serde_json::json!(true));

            server.await.map_err(io::Error::other)??;
            task.abort();
            let _ = task.await;
        }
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
