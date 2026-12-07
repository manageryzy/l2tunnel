# l2tunnel

A Rust protocol-library workspace for a configurable L2/L3 (TAP, TUN, VXLAN)
tunnel, grounded in [the Python simulator](simulator/README.md). Platform entry
points own sockets, OS devices, privileges, and process lifecycle; pure public
libraries own session state, records, MUX, recovery, switching, routing, and
codecs.

> **Project status:** Active development — not a finished production VPN.
> Core 1-to-1 Common carriers, multi-client L2/VXLAN & L3 hub, Linux/Windows
> daemon & desktop GUI, and Android `VpnService` client are implemented and
> tested within documented scope; formal Windows hardware/TAP/VXLAN/ARM64 and
> physical Android device qualification, multi-core 1-to-1 TUN scaling,
> state-retaining outage recovery, and full 49-mode parity acceptance remain
> open. See [docs/implementation-status.md](docs/implementation-status.md).

## Contents

- [At a Glance](#at-a-glance)
- [Quick Start](#quick-start)
- [Profile & Hub Share URIs](#profile--hub-share-uris)
- [Graphical Clients](#graphical-clients)
- [Benchmarks & Real-Kernel Highlights](#benchmarks--real-kernel-highlights)
- [CLI Reference (`l2tunnelctl`)](#cli-reference-l2tunnelctl)
- [Build, Test & Isolated Lab Harnesses](#build-test--isolated-lab-harnesses)
- [Repository & Documentation Map](#repository--documentation-map)

---

## At a Glance

| Area | Implemented Scope | Verification & Open Gates |
| --- | --- | --- |
| **1-to-1 Common Runtime** (`l2tunnel`, `l2tunnel-runtime`, `l2tunneld`) | Authenticated UDP (`quic-like`, `media-like`, `tls-like`, `stun-like` RFC 8489 Binding + `FINGERPRINT`, `openvpn-like`, full-packet `udp-obfs`), `raw-packet` TCP (with optional `--udp-cover tls-like` and automatic Linux `IP_MTU` clamping), TCP/TLS 1.3 (`tcp`, `--sni`, `--server-pin`, optional `ClientHello` record splitting, `--tcp-raw-capsule off\|auto\|on` defaulting to `off`), genuine HTTP/2 `https`, and genuine Quinn `quic` (`--server-pin`, optional RFC 9114 HTTP/3 framing, RFC 7983 `stun-prelude` / `stun` / `stun-auto` multiplexing, `keyed-obfs`). Carries TAP, TUN, and RFC 7348 VXLAN/VTEP across Swift (`4 × 512` default baseline, `~18–22 MiB` `RssAnon`), Aligned, Packed, Compact, Rolling, Striped, Research, and TCP-proxy profiles with live FEC/MTU tuning, live speed-budget updates (`1 Mbit/s..=10 Gbit/s`), make-before-break UDP cover switching, RFC 1928/1929 SOCKS5, CSR meters, and in-process `TunnelTestV1`. | Contract-tested, Linux netns qualified (`100/10`–`300/30` impaired TUN; 288-cell isolated packet-inspection & active-probe lab; VXLAN VLAN/interop). Multi-core scaling past the single-core 1-to-1 TUN CPU ceiling, state-retaining outage recovery, and 48/49 `mode-catalog.toml` parity gates remain open. |
| **Multi-Client Hub** (`l2tunnel-hub`, `l2tunnel-switch`, `l2tunnel-router`) | Up to 1,024 authenticated peers (v2 Noise IK/IKpsk2 + Ed25519 binding) sharing one server across simultaneous mixed carriers (`quic-like`, `media-like`, `tls-like`, `stun-like`, `openvpn-like`, `udp-obfs`, `tcp`, `https`, `quic` with backward-compatible `stun-auto` multiplexing, `raw-packet`) with sharded per-peer UDP workers, automatic Linux `IP_MTU` and reactive `EMSGSIZE` clamping, NAT roaming, read-only M2 `AssignedDebugInfo`, server-forced multi-VNI VXLAN, L2 ring/BUM/IGMP protection, strict-RPF L3 routing (`client_to_client=disabled` default), and per-peer TAP/TUN for native Linux STP & FRR/BIRD OSPF/BGP. | Contract-tested & 4-scenario Linux netns verified (`l2-vxlan`, `l2-ring-and-mcast`, `l3-shared-tun`, `l3-per-peer-tun`; **>1.14 Gbit/s** aggregate release throughput). See [docs/modules/multi-client-hub.md](docs/modules/multi-client-hub.md). |
| **CLI & Desktop GUI** (`l2tunnelctl`, `l2tunnel-desktop-ui`) | Shared Local API v5 (Unix socket / Windows named pipe), 21 grouped CLI commands (including `wizard`, `policy`, `plan`, `hub`, `carrier`, `tune`, `socks`, `meters`, `test`), and nonprivileged `egui` desktop GUI (`l2tunnel-linux-gui`, `l2tunnel-windows-gui`). | Contract-tested & Linux GUI verified; elevated installer qualification (`DGUI-13`) remains open. |
| **Windows** (`apps/l2tunnel-windows`) | Multi-profile & single-profile Windows service, Wintun L3, TAP-Windows6 L2, driverless VXLAN L2, IP Helper route ownership, DPAPI secret sealing, UAC auto-install, sleep/wake reconnect, and `l2tunnel-windows-gui`. | Cross-compiled (`x86_64` / `aarch64`), Wine unit-tested, and live x64 Wintun hardware connected; formal `Verify-L2TunnelWindows.ps1`, Windows TAP/VXLAN L2, and ARM64 receipts remain open. See [apps/l2tunnel-windows/README.md](apps/l2tunnel-windows/README.md). |
| **Android** (`clients/android`) | Jetpack Compose + Material You `VpnService` client (strictly L3 TUN) backed by cross-compiled `l2tunnel-android-service` (`arm64-v8a` / `x86_64`), `AndroidKeyStore` AES-256-GCM sealing, GeoIP/ASN redirect rules, per-app split tunneling, live tuning, and `l2tunnel://` URI import/export. | JVM unit-tested & live emulator-verified on Android 12 (API 32) and Android 15 (API 35); physical Android device qualification (`CL-35`, `TEST-14`) remains open. See [clients/android/README.md](clients/android/README.md). |

---

## Quick Start

### 1. One-Step 1-to-1 Setup Wizard

Generate server/client bundles, keys, pinned TLS certificates, `run-server.sh`,
and a ready-to-import `l2tunnel://v1/connect?...` share URI in one command
(`--carrier` accepts `quic-like`, `media-like`, `tls-like`, `stun-like`,
`openvpn-like`, `tcp`, `https`, `quic`, and `raw-packet`, with automatic
per-carrier overhead plan tuning):

```sh
l2tunnelctl wizard init \
  --carrier quic-like \
  --server 203.0.113.10:24461 \
  --output ./my-tunnel \
  --look-like google.com
```

### 2. Multi-Client Hub (L2/VXLAN or L3)

Initialize a hub server, add mixed-carrier peers, export/import Hub Share URIs,
and run `l2tunneld`:

```sh
# Initialize an L2/VXLAN hub listening on UDP, TCP/TLS, QUIC, and VXLAN VTEP
l2tunnelctl hub init \
  --mode l2-vxlan \
  --output ./my-hub \
  --udp-bind 0.0.0.0:4433 \
  --tcp-bind 0.0.0.0:8443 \
  --quic-bind 0.0.0.0:8444 \
  --vxlan-bind 0.0.0.0:4789 \
  --domain 10:10010,20:20020

# Provision a peer and print its hub share URI (omit --include-secrets for public URI)
l2tunnelctl hub add-peer \
  --hub-dir ./my-hub --name alice \
  --carrier quic-like --remote 203.0.113.10:4433 \
  --device tap0 --domain-id 10 --forced-vni 10010 \
  --share-uri --include-secrets

# Start the hub server (with live Unix control socket) and a client
l2tunneld hub-serve --config ./my-hub/hub-server.json --control-socket /run/l2tunnel-hub.sock
l2tunneld hub-connect --config ./my-hub/client-alice.json
```

See [docs/modules/multi-client-hub.md](docs/modules/multi-client-hub.md) for
`l2-switch`, `l2-per-peer-tap`, `l3-shared-tun`, `l3-per-peer-tun` (FRR/BIRD
OSPF/BGP), VLAN-to-VNI trunks, and IGMP/MLD snooping.

### 3. Local Loopback Desktop GUI Demo

`tools/local_real_pair.py` prepares and runs a real loopback `l2tunneld`
server/client pair for Desktop GUI and CLI exploration:

```sh
python3 tools/local_real_pair.py prepare --row swift-arq-udp
python3 tools/local_real_pair.py run --side b --replace
python3 tools/local_real_pair.py run --side a --replace
./target/release/l2tunnel-linux-gui --socket /tmp/l2tunnel-real/control-a.sock
```

---

## Profile & Hub Share URIs

Validated, bounded (`<= 16 KiB`) URI formats exchange profiles across
`l2tunnelctl`, the Desktop GUI, and Android without exposing secrets by default:

| Format | Target | Layers | Public Fields (Default) | Opt-In Secrets (`--include-secrets`) |
| --- | --- | --- | --- | --- |
| `l2tunnel://v1/connect?...` | 1-to-1 Common v1 (`ProfileDocument`) | `tun` (L3) | `name`, `carrier`, `peer`, `cover`, `noise`, `peer_pub`, `sni`, `server_name`, `pin`, `ca`, `bind`, `mtu`, `path_mtu`, `hs`, `tun`, `routes`, `dns`, `tune_*` | `adm`, `key`, `member`, `psk` |
| `l2tunnel://v1/hub-connect?...` | Multi-Client Hub v2 (`HubClientFileConfig`) | `tap` (L2/VXLAN) & `tun` (L3) | `name`, `layer`, `carrier`, `remote`, `noise`, `server_pub`, `device`, `sni`, `server_name`, `pin`, `ca`, `hs`, `tun`, `routes`, `dns` | `key`, `member`, `psk` |

Secrets are never logged; use `--uri -` on the CLI to import from stdin out of
shell history. Importing a public URI generates fresh local client keys and
outputs the client public keys for server registration.

```sh
# 1-to-1 Common: export public onboarding URI & import via stdin
l2tunnelctl --control-socket /private/owned-directory/service.sock profile share my-server \
  --tun 10.236.0.2/30 --routes 0.0.0.0/0
printf '%s\n' 'l2tunnel://v1/connect?...' | \
  l2tunnelctl --control-socket /private/owned-directory/service.sock profile import my-client --uri -

# Multi-client Hub: export / import a hub client config (TAP or TUN)
l2tunnelctl hub share --config ./my-hub/client-alice.json --include-secrets
printf '%s\n' 'l2tunnel://v1/hub-connect?...' | \
  l2tunnelctl hub import --uri - --output ./imported-hub-client
```

---

## Graphical Clients

### Desktop GUI (`egui`)

The nonprivileged desktop frontend (`l2tunnel-linux-gui` /
`l2tunnel-windows-gui`) talks to the daemon over Local API v5; closing the
window never disconnects an active session. Its **Import Share URI** bar
handles both `l2tunnel://v1/connect?...` and `l2tunnel://v1/hub-connect?...`.

![Overview page — live connected session, throughput sparkline, and recent activity](docs/images/gui-overview.png)

<details>
<summary>More Desktop GUI snapshots (Connection live tuning &amp; carrier switch, Statistics &amp; carrier lanes)</summary>

**Connection — live FEC/MTU tuning, speed budget, and make-before-break UDP carrier/cover switching**

![Connection page — live FEC/MTU tuning, speed budget presets, and UDP carrier/cover switching](docs/images/gui-connection.png)

**Statistics — live throughput/packet charts and per-lane drop/error counters**

![Statistics page — live network throughput, packet rates, and carrier lane counters](docs/images/gui-statistics.png)

</details>

### Android Client (`VpnService`, Jetpack Compose + Material You)

The Android client ([clients/android/README.md](clients/android/README.md))
pairs an adaptive Material 3 / Material You UI with the cross-compiled Rust
`l2tunnel-android-service` binary over Local API v5 and a UID-verified
`SCM_RIGHTS` FD broker (`VpnService.protect()` on initial, reconnect, and
standby carrier-switch sockets). Private keys are sealed under
`AndroidKeyStore` AES-256-GCM inside `noBackupFilesDir`.

![Android Overview — Material You landscape dashboard with live peer, RTT, wire rate, and Keystore security status](docs/images/android-overview.png)

<details>
<summary>More Android UI snapshots (Connection live controls, Profiles &amp; Keystore, Stats &amp; Event Log)</summary>

**Connection — make-before-break UDP cover switch, live FEC tuning, speed budget, and in-process `TunnelTestV1`**

![Android Connection — live UDP cover switch, FEC ratio chips, wire speed budget, and TunnelTestV1 ping result](docs/images/android-connection.png)

**Profiles &amp; Keys — multi-profile store, `AndroidKeyStore` AES-GCM sealing, `.zip` / `l2tunnel://` URI import, and per-app split tunneling**

![Android Profiles — Android Keystore AES-GCM sealed profile with split-tunnel and share controls](docs/images/android-profiles.png)

**Stats &amp; Logs — live rolling TX/RTT area charts, transport/TUN counters, and redacted diagnostics export**

![Android Stats — live rolling TX throughput and RTT charts with transport counters and Local API v5 events](docs/images/android-stats.png)

</details>

---

## Benchmarks & Real-Kernel Highlights

### 1-to-1 Impaired High-BDP TUN (`swift-fec-udp`)

Measured on Linux in isolated owned network namespaces over real kernel `tun0`
(`mtu 1500`, 8 TCP streams, `tc netem` 70 ms RTT / 15% loss each way, release
`l2tunneld`, `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` automatic sizing, host sysctls
untouched):

| Path (`70 ms` RTT / `15%` loss) | Goodput (`swift-fec-udp`) | Wire Efficiency | `l2tunneld` CPU (A / B) | Credit Stalls | UDP `RcvbufErrors` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `100 / 10 Mbit/s` | **81.77 Mbit/s** | **81.8%** | 53% / 68% | 812 | **0 / 0** |
| `200 / 20 Mbit/s` | **159.36 Mbit/s** | **79.7%** | 88% / 91% | 10 | **0 / 0** |
| `300 / 30 Mbit/s` | **220.10 Mbit/s** | **73.4%** | 111% / 94% | 28 | **0 / 0** |
| `500 / 50 Mbit/s` | **224.07 Mbit/s** | 44.8% *(single-core CPU ceiling)* | 110% / 83% | **0** | **0 / 0** |
| `1000 / 100 Mbit/s` | **238.30 Mbit/s** | 23.8% *(single-core CPU ceiling)* | 107% / 80% | **0** | **0 / 0** |
| `1000 / 1000 Mbit/s` clean (`0 ms` / `0%`) | **222.89 Mbit/s** *(FEC)* / **284.91 Mbit/s** *(ARQ)* | *(single-core CPU ceiling)* | 123–124% / 112–116% | **0** | **0 / 0** |

### Multi-Client Hub Release Throughput (Linux netns, clean local veth)

Measured across real kernel TAP/TUN devices with sharded per-peer UDP workers
and Linux `AsyncFd` (`work/hub-live-20261128/speed_receipt.json`):

| Workload | Clients & Carriers | Aggregate Throughput | Hub Server CPU |
| --- | --- | ---: | ---: |
| L2 VXLAN 4-stream | `quic-like` -> `tls-like` | **671.5 Mbit/s** | 239% |
| L2 VXLAN mixed QUIC | `quic-like` -> genuine Quinn `quic` | **602.8 Mbit/s** | 244% |
| L2 2-VNI concurrent (4 clients) | 2x UDP pairs across VNI 10010 & 20020 | **1,029.6 Mbit/s** | 430% |
| L2 2-VNI mixed (6 clients) | UDP + TCP/TLS + Quinn QUIC across 2 VNIs | **1,146.5 Mbit/s** | 565% |
| L3 shared TUN 4 concurrent | `quic-like` + `tls-like` + `media-like` + `tcp` -> hub | **1,034.1 Mbit/s** | 311% |

### Additional Verified Receipts

- **All-protocol & jumbo MTU (`Internal MTU > Capsule MTU`):** all 13 runnable
  Common speed regression cells pass (`9000/1400` jumbo at **477.36 Mbit/s**) in
  [work/bench-stun-pmtu-20261207/RESULTS.md](work/bench-stun-pmtu-20261207/RESULTS.md)
  (historical baseline `472.97 Mbit/s`, `tcpdump` max wire IP `1397 B <= 1400 B`
  preserved in [work/protocol-matrix-20261126/RESULTS.md](work/protocol-matrix-20261126/RESULTS.md)).
- **STUN multiplexing, automatic `IP_MTU` clamping & baseline RSS:** 8/8
  isolated Linux netns scenarios pass (concurrent `standard`/`stun-prelude`/`stun`
  on one `stun-auto` listener, auto-clamped `path_mtu: 1200` on Hub `stun-like`,
  `raw-packet`, and `tcp` raw capsule with zero `EMSGSIZE`, Common raw-capsule
  auto-decline at `MTU 1200`, native `wizard init` `stun-like`/`https`/`raw-packet`,
  and `17.86–21.83 MiB` `RssAnon`) in
  [work/bench-stun-pmtu-20261207/stun_pmtu_rss.json](work/bench-stun-pmtu-20261207/stun_pmtu_rss.json).
- **Isolated packet-inspection & active-probe lab:** 288/288 carrier matrix
  cells executed with 0 failures and 5/5 active-probe scenarios passing in
  [work/packet-lab-stun-pmtu-20261207/RESULTS.md](work/packet-lab-stun-pmtu-20261207/RESULTS.md).
- **Android 15 real-UI E2E:** GeoIP/ASN redirect rules, live cover switching,
  and jumbo `4096 B` internal over `1300 B` capsule cap (`max wire IP 1297 B`)
  in [work/android-e2e-20261126/RESULTS.md](work/android-e2e-20261126/RESULTS.md).
- **VXLAN & live cover switch:** 0% packet loss across live make-before-break
  UDP cover switches (`quic-like` <-> `media-like` <-> `tls-like`) and RFC 7348
  VXLAN/VTEP with mixed untagged + 802.1Q VLAN filtering under 15% loss / 25%
  reorder ([work/vxlan-live-20261125/receipt.json](work/vxlan-live-20261125/receipt.json)).

---

## CLI Reference (`l2tunnelctl`)

### Live Local API v5 Control (1-to-1 Daemon / Service)

Start a daemon or endpoint with `--control-socket /private/owned-directory/service.sock`
(parent directory owned by the effective user, mode `0700`):

```sh
l2tunnelctl --control-socket /private/owned-directory/service.sock service status
l2tunnelctl --control-socket /private/owned-directory/service.sock tune show
l2tunnelctl --control-socket /private/owned-directory/service.sock tune set --repair 1/4
l2tunnelctl --control-socket /private/owned-directory/service.sock tune budget --upload 200 --download 100
l2tunnelctl --control-socket /private/owned-directory/service.sock carrier switch --target media-like
l2tunnelctl --control-socket /private/owned-directory/service.sock meters read --remote
l2tunnelctl --control-socket /private/owned-directory/service.sock test speed --streams 4 --seconds 10
l2tunnelctl --control-socket /private/owned-directory/service.sock test ping --count 10
```

Only the authenticated initiator coordinates peer configuration switches. A
local configuration-file edit alone is never an atomic peer switch.

### Offline Tools & Multi-Client Hub Management

```sh
# Offline redirect rules (GeoIP / ASN / CIDR) & custom MTU plan tuning
l2tunnelctl policy presets
l2tunnelctl policy test 8.8.8.8 --preset bypass-cn-and-lan
l2tunnelctl plan tune --input base.json --output jumbo.json --device-mtu 4096 --path-mtu 1300

# Live multi-client hub inspection & control
l2tunnelctl hub status --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub peers --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub fdb --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub kick --control-socket /run/l2tunnel-hub.sock --peer-id 2 --json
l2tunnelctl hub unquarantine --control-socket /run/l2tunnel-hub.sock --domain-id 10 --peer-id 2 --json
```

---

## Build, Test & Isolated Lab Harnesses

Rust `1.92.0` (pinned in [rust-toolchain.toml](rust-toolchain.toml)) and Python
`3.11+` are required. Dependencies are pinned in `Cargo.lock`.

```sh
# Full verification gate (requires simulator venv with dev, quic, plots extras)
python3 tools/check.py

# Release binaries (daemon, CLI, Linux client + desktop GUI)
cargo build --release --locked -p l2tunneld -p l2tunnelctl -p l2tunnel-linux --features l2tunnel-linux/gui

# CLI help
cargo run -p l2tunneld -- --help
cargo run -p l2tunnelctl -- --help
```

Isolated Linux namespace harnesses print plans by default (dry-run) and never
modify host routes, bridges, or qdiscs:

```sh
# Export Common benchmark plans (default 100/10, or custom high-BDP budgets)
cargo run --locked -p l2tunnel-client-core --example common_benchmark_plan -- \
  --output-dir /tmp/l2tunnel-plans --budget-mbps 1000/100

# Dry-run topology plans (changes no host state)
python3 tools/netns_lab.py
python3 tools/hub_netns_lab.py

# Unprivileged Linux TAP self-test (uses user namespaces)
python3 tools/selftest.py
```

Privileged `--apply` namespace runs require root, a fresh `--output` directory,
and a unique `--lab-id`; all link, route, bridge, and qdisc changes remain
inside owned namespaces.

---

## Repository & Documentation Map

### Component READMEs

| Path | Description |
| --- | --- |
| [apps/l2tunnel-windows/README.md](apps/l2tunnel-windows/README.md) | Windows service host, Wintun L3, TAP-Windows6 L2, VXLAN, DPAPI, GUI & bundle builds |
| [clients/android/README.md](clients/android/README.md) | Android Jetpack Compose + Material You `VpnService` client, Keystore, FD broker & build steps |
| [crates/l2tunnel-https/README.md](crates/l2tunnel-https/README.md) | HTTPS HTTP/2 runtime carrier adapter semantics and flow bounds |
| [simulator/README.md](simulator/README.md) | Python Monte Carlo simulator, recovery studies, and historical experiment design |
| [crates/l2tunnel-recovery/tests/data/compact-arq/README.md](crates/l2tunnel-recovery/tests/data/compact-arq/README.md) | Deterministic Python CompactARQ event oracle regeneration & verification |

### Core Documentation

- [Implementation checklist](docs/implementation-checklist.md) — persistent progress ledger (`FC`, `MG`, `VX`, `UDP`, `CL`, `P-*`)
- [Current implementation status](docs/implementation-status.md) — subsystem status and open qualification gates
- [Architecture and protocol decisions](docs/architecture.md)
- [Multi-client hub architecture](docs/modules/multi-client-hub.md)
- [Implementation plan and acceptance gates](docs/implementation-plan.md)
- [Complete Python-to-Rust mode parity](docs/mode-parity.md) & [mode-catalog.toml](config/mode-catalog.toml)
- [TUN active flow control and QoS](docs/flow-control.md)
- [Internal management, VXLAN and UDP covers](docs/overlay-and-carriers.md)
- [Transport carrier hardening](docs/modules/carrier-hardening.md)
- [CLI/GUI client architecture](docs/client-design.md)
- [Bridge and `tc/netem` validation plan](docs/testing.md) & [Common native matrix](tools/common_native_matrix.md)
- [Coding and verification conventions](CONTRIBUTING.md)

Crates are `publish = false` until the owner chooses licensing and release
policy. No package has been published.
