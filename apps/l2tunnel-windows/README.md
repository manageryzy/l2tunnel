# l2tunnel Windows Client & Service (`apps/l2tunnel-windows`)

`l2tunnel-windows` is the Windows service host and CLI binary, paired with the
nonprivileged `l2tunnel-windows-gui` (`egui`, feature `gui`) and `l2tunnelctl`.
The service owns the shared Common runtime, serves Local API v1/v4/v5 on a
named pipe (default `\\.\pipe\l2tunnel`), and starts disconnected — opening
devices only when an authenticated client submits `connect` or `reconnect`.

> **Qualification status:** Cross-compiled cleanly for `x86_64-pc-windows-gnu`
> and `aarch64-pc-windows-gnullvm`, unit-tested on Linux/Wine, and live-tested
> on native Windows x64 with Wintun L3. Formal `Verify-L2TunnelWindows.ps1`,
> Windows TAP-Windows6 L2, driverless VXLAN L2, ACL/sleep-resume, and ARM64
> hardware qualification receipts remain open. The proposed pipe DACL and
> `local_pipe::ffi` unsafe boundary remain documented in
> [docs/modules/windows-local-service.md](../../docs/modules/windows-local-service.md).

## Contents

- [Capabilities](#capabilities)
- [Commands](#commands)
- [Architecture & Safety Boundaries](#architecture--safety-boundaries)
- [Building Release Bundles](#building-release-bundles)
- [Open Qualification Gates](#open-qualification-gates)

---

## Capabilities

| Subsystem | Implemented Scope |
| --- | --- |
| **Service Modes** | Multi-profile `daemon --state-dir DIR` / `service install --state-dir DIR`, one-click UAC auto-install (`service install-start HEX`), foreground elevated console, and legacy single-profile host mode. |
| **L3 & L2 Adapters** | **Wintun L3** (`tun-rs`, SHA-256 pinned `wintun.dll`, live `MtuController` resizing for `Internal MTU > Capsule MTU`), **TAP-Windows6 L2** (`TapConfig`/`TapDevice` via `tap0901`, optional `--tap-mac`), and **driverless VXLAN L2** (`--vxlan-bind`/`--vxlan-peer`/`--vni` via `l2tunnel-platform-vxlan`). |
| **Carriers** | Cross-platform Common carriers: `quic-like`, `media-like`, `tls-like`, `openvpn-like`, maintained `tcp` (TLS 1.3 with `--sni`/`--server-pin`), and genuine Quinn `quic` (`--server-pin`). `raw-packet` is explicitly refused on Windows. |
| **Routing & Recovery** | Windows IP Helper (`iphlpapi.dll`) route ownership (`WindowsHost`) with crash-safe `host-state.json` and mandatory peer anti-loop bypass; debounced sleep/resume (`POWER_EVENT`) and `NotifyIpInterfaceChange` auto-reconnect. |
| **Security & Diagnostics** | DPAPI secret sealing (`L2DP` `dpapi seal` + transparent unsealing), `WLS-08` admin-only directory ACL auditing, Windows Event Log + bounded rotating `service.log` diagnostics. |
| **Desktop GUI** | `l2tunnel-windows-gui` (Glow-first + clean-process WGPU fallback), `l2tunnel://v1/connect` & `l2tunnel://v1/hub-connect` URI import, and one-click UAC service installation. |

---

## Commands

```powershell
# Service lifecycle (elevated Administrator)
l2tunnel-windows service install HOST_OPTIONS
l2tunnel-windows service uninstall
l2tunnel-windows service start                  # waits until running
l2tunnel-windows service install-start HEX      # UAC entry for GUI & `l2tunnelctl service start --install`
l2tunnel-windows service run HOST_OPTIONS       # Service Control Manager only
l2tunnel-windows foreground HOST_OPTIONS        # elevated console, Ctrl+C stops

# Single-profile HOST_OPTIONS (or use --state-dir ABSOLUTE_DIR for multi-profile daemon mode):
#   --profile ABSOLUTE_DIR --wintun-dll ABSOLUTE_DLL
#   --wintun-sha256 HEX64 --address IPV4/PREFIX [--pipe \\.\pipe\NAME]

# Nonprivileged CLI & GUI over the named pipe
l2tunnelctl service status --control-socket \\.\pipe\l2tunnel
l2tunnelctl service connect --control-socket \\.\pipe\l2tunnel --watch 60
l2tunnel-windows-gui [--socket \\.\pipe\l2tunnel]
```

`plan`, `--help`, and `--version` have no side effects. The retained
`connect --carrier tcp-tls --layer tun ...` command only validates the
requested configuration and returns `Unsupported`.

---

## Architecture & Safety Boundaries

- **`cli`** validates argument bounds, peer address, TLS naming, pinned DLL
  inputs, packet size, and outer-peer/on-link-subnet conflicts before any I/O.
- **`l2tunnel-platform-windows`** owns the Wintun/TAP device adapters, IP
  Helper routing, DPAPI sealing, and the narrow, documented named-pipe FFI
  security boundary.
- **`setup::Setup`** owns and joins a blocking setup worker, including results
  that arrive after cancellation (used by deferred Wintun attachment).
- **Single service owner:** the service hosts the shared service handle
  directly over the named pipe (replacing the former private `common-worker`
  child).

See also:
- [docs/modules/windows-local-service.md](../../docs/modules/windows-local-service.md)
- [docs/modules/windows-wintun.md](../../docs/modules/windows-wintun.md)

---

## Building Release Bundles

Cross-compile release zips (bundling SHA-256-verified Wintun 0.14.1 for `amd64`
or `arm64`) from Linux:

```sh
./scripts/build-windows-bundle.sh x86_64
./scripts/build-windows-bundle.sh aarch64
```

---

## Open Qualification Gates

| ID | Deliverable | Current Status |
| --- | --- | --- |
| `WFG-06` | Bounded local status/disconnect/reconnect through the shared service | Implemented via Local API v5 named pipe (`WLS-02`, `WLS-04`, `WLS-06`); formal nonelevated native receipt pending. |
| `WFG-07` | Old-generation release before replacement device & authoritative completion across cancellation races | Owned by the shared service (stop path waits up to 10 s for disconnect completion); formal native receipt pending. |
| `WFG-08` | Full native Windows console/device lifecycle qualification | Live x64 Wintun connect tested; formal `Verify-L2TunnelWindows.ps1`, TAP-Windows6, VXLAN, and ARM64 receipts remain open. |
| `CL-25..27` | Service ACL owner confirmation, complete L2/L3 teardown/routing, vault/event-log/sleep-wake receipts | Implemented; open until full native multi-session validation passes and ACL is signed off (`WLS-03`, `WLS-08`). |

Formal native validation must record the Windows version, Wintun/TAP driver
identity, account/privileges, commands, observed handles, and traffic across:
service install/uninstall/start/stop/shutdown, nonelevated CLI/GUI sessions,
refused principals & remote clients, pipe squatting before start, pinned-DLL &
permission failures, two-way traffic, disconnect/reconnect, failure cleanup,
and route ownership.
