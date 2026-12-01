# Multi-Client Hub Architecture (`l2tunnel-hub`, `l2tunnel-switch`, `l2tunnel-router`, `l2tunnel-runtime::hub`)

This module extends `l2tunnel` from single-peer point-to-point sessions to a
multi-client hub server (`1..=1024` authenticated peers on one `l2tunneld`
process) while keeping all existing 1-to-1 `serve`/`connect`/`daemon` commands
and the v1 handshake unchanged.

## Key Capabilities

1. **Multi-client authentication & mixed carriers on one server**
   - `l2tunnel-handshake::hub` implements a domain-separated v2 Noise IK /
     IKpsk2 handshake (`HUB_PROLOGUE_DOMAIN_V2 = b"l2tunnel/noise-hub/v2\0"`)
     where the server decrypts the client's static X25519 key from Message 1,
     verifies its 1:1 `NoiseKey <-> MemberPublicKey` Ed25519 binding in
     `l2tunnel_hub::PeerRegistry`, and echoes read-only server-assigned debug
     metadata (`AssignedDebugInfo`: `forced_vni`, `domain_id`, `vrf_id`,
     `assigned_ipv4/v6`, `isolated`, `peer_name`) encrypted inside Message 2.
   - One `HubServer` simultaneously accepts UDP cover appearances (`quic-like`,
     `media-like`, `tls-like`) on a single shared UDP socket ($O(1)$ demux by
     server-assigned 64-bit `SessionCid` or 32-bit `SessionSsrc`, sharded onto
     dedicated per-peer AEAD/cover Tokio worker tasks for multi-core scaling,
     with a bounded per-source-IP pending handshake cap of 8), TCP/TLS 1.3
     (`--sni` + `--server-pin`), and genuine Quinn `quic` (ALPN + optional
     `--sni` + `--server-pin`, recording the real remote `SocketAddr`) into the
     exact same L2/VXLAN or L3 fabric via bounded drop-tail `VirtualPort`s.
   - **Recoverable UDP handshake & per-stage telemetry:** `connect_hub_udp`
     retries `M1 -> M2` and `C_CONF -> S_CONF` with bounded deadline-driven
     exponential backoff, while the hub caches `M2` and bounded authenticated
     `S_CONF` confirmations so duplicate `M1`/`C_CONF` datagrams replay cleanly
     without installing a second session generation. `l2tunnelctl hub status --json`
     exposes per-stage `udp.*` counters (handshake receipt/rejection/replay/expiry,
     peek/session/cover/AEAD/forwarding errors, and max datagram sizes), and
     `l2tunneld hub-connect` emits structured non-secret `hub_connecting` and
     `hub_error` JSON events to `stderr`.
   - Authenticated UDP NAT roaming updates a peer's remote endpoint only after
     AEAD verification succeeds. Reconnecting an existing peer atomically
     replaces its previous session generation and immediately cancels the old
     carrier task; `kick` similarly cancels active TCP/QUIC/UDP tasks immediately.
   - On Linux, `l2tunneld hub-connect` bridges the local kernel TAP/TUN device
     via event-driven `tokio::io::unix::AsyncFd` (zero `unsafe`, zero idle
     polling).

2. **Dedicated L2 Switch (`l2tunnel-switch`), Multicast/Broadcast, L2 Ring Safety & Server-Forced Multi-VNI VXLAN**
   - `l2tunnel-switch::L2HubSwitch` is decoupled from VXLAN transport (parallel
     to `l2tunnel-router` for L3): plain TAP bridging (`l2-switch`), forced-VNI
     VXLAN tenant switching (`l2-vxlan`), and 802.1Q VLAN-to-VNI trunks share
     one pure, clock-injected switch engine with unified
     `SwitchPort::{Client, HostTap, RemoteVtep}` ports.
   - **Zero-trust server-forced VNI placement:** clients cannot choose or spoof
     a VXLAN VNI. The server assigns every client to `BridgeDomain(DomainId)`,
     `ForcedVni { domain, vni }` (recursive UDP/4789 escape attempts dropped),
     or `VlanTrunkToVni { vlan_map, strip_outer_vlan }` (unmapped VLANs dropped),
     with optional per-peer source MAC allowlists (`--allowed-macs`).
   - `l2tunnel_platform_vxlan::MultiVniVtepHost` serves multiple isolated VNIs
     over a single shared UDP/4789 socket with RFC 7348 split-horizon
     (`RemoteVtep -> RemoteVtep` reflection blocked).
   - **L2 Broadcast & Multicast:** separate broadcast, multicast, and
     unknown-unicast counters, per-port BUM storm policing
     (`per_peer_packets_per_sec`) isolating chatty peers from healthy ARP/NDP,
     uplink priority on replica caps, and optional IGMPv2/v3 & MLDv1/v2
     snooping (`--igmp-snooping`) that prunes routed IPv4/IPv6 multicast to
     subscribed ports + uplinks while always flooding broadcast, IPv4
     `224.0.0.0/24`, and IPv6 Solicited-Node NDP (`33:33:ff:*`).
   - **STP & L2 Ring Protection:** IEEE 802.1D §7.12.6 `BpduGuard` drops
     `01:80:c2:00:00:00..=0f` (STP, PAUSE, LACP, EAPOL, LLDP) and Cisco PVST+
     `01:00:0c:cc:cc:cd` on both clients and uplinks in switch mode; cross-port
     BUM ring-echo deduplication runs before FDB source learning and uses
     deterministic single-port quarantine tie-breaking (preferring clients over
     uplinks, higher port ID quarantined while the lower-ID leg stays active)
     with automatic cooldown recovery and live `unquarantine` control. For
     redundant multi-tunnel rings requiring native RSTP/MSTP/OVS failover, use
     `l2-per-peer-tap` on a Linux kernel bridge (`stp_state 1`).

3. **L3 Multi-Client Routing & Dynamic Routing Protocols (FRR / BIRD)**
   - **Mode `l3-shared-tun` (`l2tunnel-router`):** dual-stack IPv4/IPv6 LPM
     routing per VRF with strict source-IP RPF anti-spoofing against each
     peer's `allowed_ips`. Client-to-client forwarding defaults to
     `ClientToClientMode::Disabled` (strict hub-and-spoke isolation), with
     explicit opt-in `kernel` or `hairpin` modes.
   - **Mode `l3-per-peer-tun`:** attaches one dedicated P2P TUN interface per
     client so FRR or BIRD can run OSPF (`224.0.0.5/6`, `ff02::5/6`), BGP
     (TCP/179, including GTSM TTL=255), Babel (`UDP/6696`), and BFD
     (`UDP/3784, 4784`) natively with TTL=1 / link-local preservation.
   - `l2tunnel_qos::routing::classify_ip_routing_control` classifies routing
     control-plane packets for priority handling and observability.

## CLI Usage

Provision a multi-client hub and mixed-carrier clients with `l2tunnelctl`:

```bash
l2tunnelctl hub init \
  --mode l2-vxlan \
  --output ./my-hub \
  --udp-bind 0.0.0.0:4433 \
  --tcp-bind 0.0.0.0:8443 \
  --quic-bind 0.0.0.0:8444 \
  --vxlan-bind 0.0.0.0:4789 \
  --domain 10:10010,20:20020

l2tunnelctl hub add-peer \
  --hub-dir ./my-hub --name alice \
  --carrier quic-like --remote 198.51.100.10:4433 \
  --device tap0 --domain-id 10 --forced-vni 10010

l2tunnelctl hub add-peer \
  --hub-dir ./my-hub --name bob \
  --carrier tcp --sni google.com --remote 198.51.100.10:8443 \
  --device tap0 --domain-id 10 --forced-vni 10010

l2tunnelctl hub add-peer \
  --hub-dir ./my-hub --name dave \
  --carrier quic --remote 198.51.100.10:8444 \
  --device tap0 --domain-id 10 --forced-vni 10010 \
  --share-uri --include-secrets

l2tunnelctl hub validate --config ./my-hub/hub-server.json
```

### Hub Share URIs (`l2tunnel://v1/hub-connect?...`)

Multi-client hub clients use a dedicated `l2tunnel://v1/hub-connect?...` prefix
(separate from 1-to-1 Common v1 `l2tunnel://v1/connect?...`) that supports both
`layer=tap` (L2/VXLAN) and `layer=tun` (L3), carries the hub server's pinned
`server_pub`, outer TLS `sni`/`server_name`/`pin`/`ca` DER certificate when
using `tcp` or `quic`, and omits private credentials (`key`, `member`, `psk`) by
default unless `--include-secrets` is passed:

```bash
# Export a public hub share URI (no private keys; importing generates fresh local client keys)
l2tunnelctl hub share --config ./my-hub/client-alice.json

# Export a full provisioning hub URI (explicit opt-in; includes client Noise/Ed25519/PSK secrets)
l2tunnelctl hub share --config ./my-hub/client-bob.json --include-secrets

# Import a hub share URI from stdin into ./imported/client-<name>.json (0600) + server.cert.der
printf '%s\n' 'l2tunnel://v1/hub-connect?...' | \
  l2tunnelctl hub import --uri - --output ./imported
```

The Desktop GUI's **Import Share URI** bar accepts both
`l2tunnel://v1/connect?...` (1-to-1 Common profiles) and
`l2tunnel://v1/hub-connect?...` (materialized directly into
`~/.local/share/l2tunnel/hub-clients/<name>/client-<name>.json` with `0600`
permissions). Android's `ShareUri.kt` also includes byte-exact `HubShareUri` /
`AnyShareUri` codecs (explicitly guarding `layer=tap` for `VpnService`) with a
[Rust/Kotlin canonical-vector test](../../clients/android/app/src/test/java/dev/l2tunnel/android/AndroidUiCoreTest.kt).
In v0.2.1, Android profile import and deep links use the Common URI decoder.
Hub TUN profile import and VpnService connection still need qualification.
The four Linux hub runtime scenarios below qualify the hub fabric and carriers.
Share URI provisioning is covered separately by the
[Rust codec and materialization tests](../../crates/l2tunnel-client-core/src/local/share_uri.rs).

Start the server (with optional live Unix control socket) and clients with `l2tunneld`:

```bash
l2tunneld hub-serve --config ./my-hub/hub-server.json --control-socket /run/l2tunnel-hub.sock
l2tunneld hub-connect --config ./my-hub/client-alice.json

# Remove a peer from hub-server.json (and remove client-<name>.json):
l2tunnelctl hub remove-peer --hub-dir ./my-hub --name dave

# Live inspection & peer management:
l2tunnelctl hub status --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub peers --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub fdb --control-socket /run/l2tunnel-hub.sock --json
l2tunnelctl hub kick --control-socket /run/l2tunnel-hub.sock --peer-id 4 --json
l2tunnelctl hub unquarantine --control-socket /run/l2tunnel-hub.sock --domain-id 10 --peer-id 2 --json
```

On connect, `l2tunneld hub-connect` attaches its local TAP/TUN device and prints
the verified read-only server assignment JSON (including `forced_vni`,
`domain_id`, `vrf_id`, `assigned_ipv4/v6`, and `isolated`).

## Verification & Release Throughput

- **Pure protocol & runtime unit/integration tests:**
  - `l2tunnel-handshake` (`hub::*`), `l2tunnel-hub`, `l2tunnel-switch` (7 tests
    including symmetric 2-port L2 ring single-port quarantine tie-breaking),
    `l2tunnel-vxlan`, `l2tunnel-platform-vxlan` (`multi_vni::*`),
    `l2tunnel-router`, `l2tunnel-qos` (`routing::*`), `l2tunnel-runtime`
    (`hub::*`), and `l2tunnel-client-core` (`hub_config::*`).
- **Isolated Linux netns harness (`tools/hub_netns_lab.py`):**
  - Dry-run by default (`python3 tools/hub_netns_lab.py`); unprivileged
    planning & safety tests run in `tools/test_hub_netns_lab.py`.
  - `--apply` passes all 4 real-kernel scenarios (`l2-vxlan`, `l2-ring-and-mcast`,
    `l3-shared-tun`, `l3-per-peer-tun`) across ephemeral `l2t-hub-*` namespaces
    (`work/hub-live-20261128/receipt.json`).
- **Release multi-client Linux netns speed (`work/hub-live-20261128/speed_receipt.json`, 4 s per cell, clean local veth, release `l2tunneld`):**

| Workload | Clients & carriers | Aggregate throughput | Hub server CPU |
| --- | --- | ---: | ---: |
| L2 VXLAN 1-stream | `quic-like` → `tls-like` | **627.8 Mbit/s** | 236% |
| L2 VXLAN 4-stream | `quic-like` → `tls-like` | **671.5 Mbit/s** | 239% |
| L2 VXLAN mixed TCP | `quic-like` → `tcp` (`--sni google.com`) | **386.9 Mbit/s** | 203% |
| L2 VXLAN mixed QUIC | `quic-like` → genuine Quinn `quic` | **602.8 Mbit/s** | 244% |
| L2 2-VNI concurrent (4 clients) | 2× UDP pairs across VNI 10010 & 20020 | **1,029.6 Mbit/s** | 430% |
| L2 2-VNI mixed (6 clients) | UDP + TCP/TLS + Quinn QUIC across 2 VNIs | **1,146.5 Mbit/s** | 565% |
| L3 shared TUN single client | `quic-like` → hub TUN (4 streams) | **735.3 Mbit/s** | 159% |
| L3 shared TUN single TCP | `tcp` (`--sni google.com`) → hub TUN | **516.0 Mbit/s** | 140% |
| L3 shared TUN 4 concurrent | `quic-like` + `tls-like` + `media-like` + `tcp` → hub | **1,034.1 Mbit/s** | 311% |

