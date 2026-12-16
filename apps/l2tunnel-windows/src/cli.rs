//! Side-effect-free Windows configuration and Wintun validation.
use l2tunnel_platform_windows::Config;
use std::{io, net::SocketAddr, path::PathBuf};

/// Accepted configuration syntax and explicit execution capability limits.
pub const HELP: &str = r"l2tunnel-windows daemon DAEMON_OPTIONS | service install DAEMON_OPTIONS | service install HOST_OPTIONS | service start | service install-start [ENCODED] | service uninstall | service run HOST_OPTIONS | service run-daemon DAEMON_OPTIONS | foreground HOST_OPTIONS | dpapi seal --input FILE --output FILE [--scope machine|user]
DAEMON_OPTIONS (recommended): --state-dir ABSOLUTE_DIR [--wintun-dll ABSOLUTE_DLL --wintun-sha256 HEX64] [--address IPV4/PREFIX] [--pipe \\.\pipe\NAME] [--skip-acl-check]
HOST_OPTIONS (legacy single-profile): --profile ABSOLUTE_DIR --wintun-dll ABSOLUTE_DLL --wintun-sha256 HEX64 --address IPV4/PREFIX [--pipe \\.\pipe\NAME]
`service start` automatically installs the multi-profile LocalSystem daemon service under %ProgramFiles%\l2tunnel if it is not registered yet; `service install-start` reinstalls from the current binary and restarts it. The installed service (LocalSystem, manual start) owns the Wintun L3 adapter, Windows IP routes, multi-profile store, Event Log + rotating service.log diagnostics, sleep/resume + network-change reconnect, and DPAPI secret unsealing, supporting UDP covers (quic-like/media-like/tls-like), openvpn-like, TCP/TLS 1.3 (tcp), and QUIC (quic) over local API v5 (default pipe \\.\pipe\l2tunnel). Use nonprivileged l2tunnelctl or l2tunnel-windows-gui. Other commands: plan, --help, --version.";

/// One parsed command; parsing opens no sockets, credentials or devices.
pub enum Command {
    /// Display usage.
    Help,
    /// Display application version.
    Version,
    /// Display implementation capabilities without side effects.
    Plan,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Parse bounded options and reject unsupported selections before I/O.
pub fn parse(args: &[String]) -> io::Result<Command> {
    match args {
        [command] if command == "--help" || command == "-h" => Ok(Command::Help),
        [command] if command == "--version" => Ok(Command::Version),
        [command] if command == "plan" => Ok(Command::Plan),
        [command, ..] if command == "connect" => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "The old Windows connect command was removed. Use l2tunnel-windows daemon with l2tunnelctl or the desktop GUI.",
        )),
        _ => Err(invalid("unsupported command, use --help")),
    }
}

/// Check device input shapes (absolute DLL, SHA-256 pin, address/prefix)
/// before a profile supplies the MTU and peer for [`device_config`].
pub(crate) fn device_shape(dll: &str, pin: &str, address: &str) -> io::Result<()> {
    let unspecified = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
    device_config(dll, pin, address, 1280, unspecified).map(drop)
}

/// Check only the IPv4/prefix address shape (for unpinned daemon options where
/// `wintun.dll` is discovered from the install directory on connect).
pub(crate) fn address_shape(address: &str) -> io::Result<()> {
    check_peer(
        address,
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    )
}

/// Validate the on-link subnet even before a Wintun DLL is discovered.
pub(crate) fn check_peer(address: &str, remote: SocketAddr) -> io::Result<()> {
    let placeholder_dll = if cfg!(windows) {
        r"C:\Program Files\l2tunnel\wintun.dll"
    } else {
        "/wintun.dll"
    };
    let placeholder_pin = "0".repeat(64);
    device_config(placeholder_dll, &placeholder_pin, address, 1280, remote).map(drop)
}

pub(crate) fn device_config(
    dll: &str,
    pin: &str,
    address: &str,
    mtu: u16,
    remote: SocketAddr,
) -> io::Result<Config> {
    let (address, prefix) = address
        .split_once('/')
        .ok_or_else(|| invalid("address requires IPV4/PREFIX"))?;
    let device = Config::new(
        PathBuf::from(dll),
        sha256(pin)?,
        address
            .parse()
            .map_err(|_| invalid("invalid interface IPv4 address"))?,
        prefix.parse().map_err(|_| invalid("invalid IPv4 prefix"))?,
        mtu,
    )?;
    if let std::net::IpAddr::V4(remote_ip) = remote.ip() {
        let mask = u32::MAX << (32 - device.prefix());
        if u32::from(remote_ip) & mask == u32::from(device.address()) & mask {
            return Err(invalid(
                "outer peer must not lie in the new Wintun on-link subnet",
            ));
        }
    }
    Ok(device)
}

fn sha256(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64 || !value.is_ascii() {
        return Err(invalid("Wintun SHA256 requires 64 hex digits"));
    }
    let mut output = [0; 32];
    for (out, pair) in output.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        let digit = |byte: u8| {
            (byte as char)
                .to_digit(16)
                .map(|v| v as u8)
                .ok_or_else(|| invalid("invalid SHA256 hex digit"))
        };
        *out = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_connect_reports_migration_before_option_or_device_io() -> io::Result<()> {
        for args in [
            vec!["connect".into()],
            vec!["connect".into(), "--identity".into(), "missing".into()],
        ] {
            let error = parse(&args)
                .err()
                .ok_or_else(|| invalid("unexpected connection plan"))?;
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("daemon"));
        }
        assert!(matches!(parse(&["plan".into()]), Ok(Command::Plan)));
        Ok(())
    }

    #[test]
    fn device_validation_uses_effective_peers() {
        let addr = "10.81.0.2/24";
        assert!(check_peer(addr, SocketAddr::from(([10, 81, 0, 5], 443))).is_err());
        assert!(check_peer(addr, SocketAddr::from(([192, 0, 2, 5], 443))).is_ok());
        assert!(address_shape("10.81.0.2/33").is_err());
        assert!(device_shape("/nonexistent", "bad", addr).is_err());
    }
}
