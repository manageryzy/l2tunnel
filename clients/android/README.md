# l2tunnel Android Client (`clients/android`)

Jetpack Compose + Material 3 (Material You) Android `VpnService` client backed
by the shared Rust `l2tunnel-android-service` runtime (`CL-28`..`CL-31`).

> **Layer & privilege contract:**
> - **Unprivileged (`VpnService`):** L3 **TUN** (`layer=tun`) over UDP covers (`quic-like`/`media-like`/`tls-like`) and Hub v2 (`quic-like`/`media-like`/`tls-like`/`tcp`/`quic`), plus driverless **VXLAN L2** (`layer=tap` with `vxlan_bind`/`vxlan_peer`/`vxlan_vni` over UDP covers).
> - **Rooted (`su` or Shizuku in Root UID 0 mode):** Kernel **L2 TAP** (`layer=tap`, `IFF_TAP | IFF_NO_PI` via `/dev/tun` + `rtnetlink` MAC/MTU/IP/anti-loop routes, both 1-to-1 Common and Hub v2) and **Fake TCP (`carrier=raw-packet`)** (real TLS 1.3 bootstrap + `SOCK_RAW` IPv4/TCP with scoped exact-tuple `iptables` RST suppression and high-byte `SO_MARK` `0x12000000/0xff000000` preserving Android `netd` `VpnService.protect()` bits `0..23`). Shizuku in ADB shell mode (UID 2000) is explicitly refused with an actionable error.

## Contents

- [Adaptive UI (4 Tabs)](#adaptive-ui-4-tabs)
- [Share URIs (`ShareUri.kt`)](#share-uris-shareurikt)
- [Native Runtime & Security Architecture](#native-runtime--security-architecture)
- [Build & Test](#build--test)
- [Qualification Boundary](#qualification-boundary)

---

## Adaptive UI (4 Tabs)

Follows system light/dark themes with Android 12+ Material You dynamic colors,
automatically switching between portrait `TopAppBar` + bottom `NavigationBar`
and landscape/wide (`>= 600 dp`) left `NavigationRail` + 2-column dashboards.

| Tab | Capabilities |
| --- | --- |
| **Overview** | Hero Connect/Disconnect/Reconnect card, profile switcher, peer/cover/RTT/TX/RX telemetry tiles, Keystore status indicator, live Root / Shizuku capability card (`Grant Shizuku` / `Refresh Root`), and live TX sparkline. |
| **Connection** | Session-specific [live UDP covers](../../docs/modules/multi-client-hub.md#client-carrier-inventory), [staged FEC and MTU choices](../../docs/modules/live-tuning.md#client-controls), independent upload and download presets, and in-process ping and speed tests. Apply submits the selection. Current settings come from service observations. |
| **Profiles & Keys** | Multi-profile store under `noBackupFilesDir`, safe `.zip` bundle importer, `l2tunnel://v1/connect` & `l2tunnel://v1/hub-connect` (TUN + Root L2 TAP + Fake TCP `raw-packet`) share URI import/export & deep-link handler, one-tap **New Profile** (native `--keygen` + bundled `default_common_plan.json`), typed profile editor supporting Layer (`TUN L3` / `TAP L2 (Root)` / `VXLAN L2`), Carrier (`UDP Cover` / `Fake TCP (Root)`), Privilege Backend (`Auto (Shizuku -> su)` / `Shizuku (Root)` / `su (Root)`), `common.json` `path_mtu` validation, 64-hex key paste & copyable client public keys, **Redirect Rules** dialog (GeoIP country/region, ASN, Continent, CIDR, Private/LAN presets + live IP tester compiled into `VpnService.Builder` routes with mandatory peer anti-loop bypass), per-app split tunneling (`all` / `exclude` / `include` with mandatory self-exclusion), and `AndroidKeyStore` AES-256-GCM sealing. |
| **Stats & Logs** | Rolling 60-sample TX & RTT charts, Common wire or [Hub frame counters](../../docs/modules/meter-csr.md#hub-measurements), attachment counts, local CSR meters, bounded redacted event log, and SAF redacted diagnostics JSON export (`CL-16`). |

---

### Profiles and diagnostics

Overview opens Profiles & Keys when the selected profile is missing or
incomplete. While connected, selecting a different profile applies to the
next connection. Overview and diagnostics identify the running profile.
The editor shows settings for the current profile type. A duplicate keeps
the profile type and certificate and seals the copied secrets for its own ID.

On Stats & Logs, IP endpoint redaction is enabled by default for IPv4 and
IPv6. After the system document picker returns, the screen reports whether
saving succeeded, failed or was canceled. A successful export states whether
redaction was enabled. The report includes VXLAN support and distinguishes
the root requirement for TAP from the current root availability.

---

## Share URIs (`ShareUri.kt`)

`ShareUri.kt` maintains byte-exact parity with
[crates/l2tunnel-client-core/src/local/share_uri.rs](../../crates/l2tunnel-client-core/src/local/share_uri.rs):

- **`ShareProfileUri` (`l2tunnel://v1/connect?...`):** 1-to-1 Common v1 TUN
  profiles, including `carrier`, `sni`, `server_name`, `pin`, `ca`, `bind`,
  `mtu`, `path_mtu`, `tune_repair`, `tune_device_mtu`, `tune_path_mtu`, and
  opt-in secrets (`adm`, `key`, `member`, `psk`). Public URIs omit all private
  keys by default; importing generates fresh local keys sealed in
  `AndroidKeyStore`.
- **`HubShareUri` (`l2tunnel://v1/hub-connect?...`) & `AnyShareUri`:**
  full multi-client Hub v2 TUN (`layer=tun`) and Root L2 TAP (`layer=tap`)
  import, Keystore AES-256-GCM sealing (`hub.json` + sealed keys + optional
  `server.cert.der`), export, and native `HubClient` runtime execution across
  UDP, TCP/TLS, and QUIC carriers (`layer=tun` uses `VpnService.protect()`,
  while `layer=tap` attaches a kernel `IFF_TAP` interface via `su` or Shizuku
  UID 0).

---

## Native Runtime & Security Architecture

- **Native owner (`apps/l2tunnel-android`):** Cross-compiled for `arm64-v8a` and
  `x86_64` as `libl2tunnel_android_service.so` (`useLegacyPackaging = true` so
  it executes from `applicationInfo.nativeLibraryDir` under Android W^X).
- **FD broker (`FdBrokerServer`):** UID-verified (`SO_PEERCRED`) abstract Unix
  socket implementing:
  - `M` monitor stream (closing it cleanly terminates the Rust owner),
  - `P` socket protection via `SCM_RIGHTS` + `VpnService.protect()` for initial
    sockets, reconnect sockets, and make-before-break UDP cover-switch standby
    sockets,
  - `T` L3 TUN descriptor handoff via `VpnService.Builder.establish()`,
  - `R` readiness signal.
- **Control plane (`LocalApiV5Client`):** Length-delimited Local API v5 JSON
  over the app-private Unix socket (`filesDir/run/service.sock`, mode `0700`).
  Stats & Logs follows [reconnect and tuning results](../../docs/modules/local-operations.md#android-change-results).
  Pending, cancelled and unknown outcomes remain distinct from confirmed
  connections and settings. For failed Common setups, Overview and Stats
  show the verified operation, stage, elapsed time and failure category
  when the service can still supply the matching result.
- **Key sealing (`KeystoreSecretStore`):** AES-256-GCM envelope encryption
  under `AndroidKeyStore`; ephemeral runtime staging is zeroed and scrubbed
  immediately upon Rust readiness `R` or tunnel stop.
- **Sleep and network changes** — The VPN watches non-VPN networks,
  Doze and the difference between elapsed time and uptime. After wake, incoming
  packets on the same generation keep a healthy tunnel in place. The existing
  status poll allows 6 seconds for Common and 18 seconds for Hub before asking
  Local API v5 to reconnect a stalled tunnel. It defers to native recovery,
  checks the service and generation again before submission, and limits automatic
  requests to six per five minutes with at least 1.5 seconds between requests.
  This adds no permanent wake lock.
- **Service recreation** — When Android restarts the foreground service with
  a null intent, it can restore the last connected profile even if the editor
  has another profile selected. A one-use profile ID in app-private, no-backup
  storage contains no keys. The service waits up to 30 seconds for a usable
  network before setup. Disconnect and VPN permission revocation disarm restore.
  A force-stop, reboot or device policy that prevents service restart requires
  manual intervention.
- **Privilege engine (`PrivilegeManager` / `RootRunnerUserService`):**
  - Unprivileged L3 TUN and driverless VXLAN L2 launch directly as the app UID.
  - Root-required L2 TAP and Fake TCP (`raw-packet`) profiles launch
    `libl2tunnel_android_service.so` as UID 0 via **Shizuku v13.1.5**
    (`Shizuku.bindUserService` + `IRootRunnerService.aidl`, zero reflection,
    strict UID 0 verification) or **`su`** (Magisk / KernelSU / APatch with
    strict POSIX single-quoted `exec` and control-char rejection).
  - The root owner aligns `service.sock` ownership (`chown` to app UID, mode
    `0600`) and authenticates `FdBrokerServer` via `--broker-uid` + 128-bit
    CSPRNG broker name.

---

## Build & Test

Run from the repository root with Python 3, the Rust Android targets (`aarch64-linux-android`,
`x86_64-linux-android`), Android SDK 35, Android NDK 27+, and JDK 17–21:

```sh
# 1. Cross-compile & strip native Rust binaries into app/src/main/jniLibs/
./scripts/build-android-rust.sh

# 2. Run JVM unit tests and build the debug APK
cd clients/android
ANDROID_HOME="$HOME/Android/Sdk" gradle testDebugUnitTest assembleDebug
```

---

The packaging script reads Cargo's resolved target directory, including
`CARGO_TARGET_DIR`. Set `ANDROID_JNI_DIR` only when staging both libraries
for a separate build. Gradle normally packages `app/src/main/jniLibs/`.
Running Gradle alone can package a previous Rust build.

## Qualification Boundary

Cross-compilation of `arm64-v8a`/`x86_64` native binaries, host Rust broker and
socket-protection tests, JVM unit tests, debug APK assembly, unprivileged
Android 12 (API 32) / Android 15 (API 35) x86_64 emulator verification
([work/android-e2e-20261126/RESULTS.md](../../work/android-e2e-20261126/RESULTS.md)),
and rooted Android 15 (API 35) KernelSU (`su`) emulator verification covering
Common L2 TAP, Hub v2 L2 TAP, unprivileged VXLAN L2, Hybrid Fake TCP (`raw-packet`) +
`VpnService` TUN (`81.75 Mbit/s`), and Combined Fake TCP + L2 TAP
([work/android-mumu-root-l2-raw-20261201/RESULTS.md](../../work/android-mumu-root-l2-raw-20261201/RESULTS.md))
do not substitute for physical ARM64 Android device qualification (`CL-35`,
`TEST-14`) or physical-device Shizuku UID 0 execution.
