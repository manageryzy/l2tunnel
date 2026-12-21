# Multi-Client Hub Architecture (`l2tunnel-hub`, `l2tunnel-switch`, `l2tunnel-router`, `l2tunnel-runtime::hub`)

This module extends `l2tunnel` from single-peer point-to-point sessions to a
multi-client hub server (`1..=1024` authenticated peers on one `l2tunneld`
process) while keeping all existing 1-to-1 `serve`/`connect`/`daemon` commands
and the v1 handshake unchanged.

## Client carrier inventory

The [client-core inventory](../../crates/l2tunnel-client-core/src/carriers.rs)
checks these rows against the profile identifiers, Hub certificate requirements
and live targets. Live means an active client may request that cover on a
compatible UDP control lane. Hub requires a negotiated v2 session with
ordinary UDP on the primary lane. OpenVPN-like and UDP-obfs support socket
roaming, but changing their framing requires a new connection. Common can
retain an existing UDP obfuscation layer across a cover change. Changing the
obfuscation layer itself requires reconnecting. Server roles cannot initiate.

| Profile ID | Hub CA required | Live cover target |
| --- | --- | --- |
| `quic-like` | no | yes |
| `media-like` | no | yes |
| `tls-like` | no | yes |
| `stun-like` | no | yes |
| `udp-obfs` | no | no |
| `openvpn-like` | no | no |
| `tcp` | yes | no |
| `https` | yes | no |
| `quic` | yes | no |
| `raw-packet` | yes | no |

These are configuration and local API contracts. Negotiation determines the
actual channel and record mode. Device permissions and native platform
qualification remain separate.

The primary lane owns the effective UDP cover and the session switch
count. The daemon and Android use the same [live observation](../../crates/l2tunnel-client-core/src/carriers.rs)
even when a different control handle initiated the change. A fresh
session starts with its own carrier and zero switches. On a paired
connection a primary cover change leaves the downlink alone. Hub
applies an acknowledged change on the existing lane. Common uses a
standby UDP socket and a probe. Both expose the enabled targets and
refusal reasons through `carrier_switch_get`.

The [engine list](../../crates/l2tunnel-client-core/src/hub_config/parse.rs)
contains `swift-fec`, `swift-arq`, `direct`, `aligned`, `packed` and
`legacy`. The default Swift FEC setting uses the Direct preset for
TCP/TLS and HTTPS. A zero FEC override on a Swift FEC offer selects Swift ARQ.
Legacy omits the v2 offer and cannot use paired lanes. The service reports
the negotiated engine and active lane states. A stored selection alone
does not establish that the peer accepted it.

Daemon preflight builds both requested lanes before attachment, including
any certificate, key and HTTPS path requirements on the second lane.
Android supports one protected Hub connection. Hub has no local SOCKS
listener. Use the Common proxy profile for that operation.

One client setup deadline covers socket creation, outer authentication
and the full Hub confirmation exchange. For paired sessions both lanes
share the shorter configured timeout from the start of the call.
Cancelling setup after the first lane connects requests its shutdown.

## Key Capabilities

1. **Multi-client authentication & mixed carriers on one server**
   - `l2tunnel-handshake::hub` implements a domain-separated v2 Noise IK /
     IKpsk2 handshake (`HUB_PROLOGUE_DOMAIN_V2 = b"l2tunnel/noise-hub/v2\0"`)
     where the server decrypts the client's static X25519 key from Message 1,
     verifies its 1:1 `NoiseKey <-> MemberPublicKey` Ed25519 binding in
     `l2tunnel_hub::PeerRegistry`, and echoes read-only server-assigned debug
     metadata (`AssignedDebugInfo`: `forced_vni`, `domain_id`, `vrf_id`,
     `assigned_ipv4/v6`, `isolated`, `peer_name`) encrypted inside Message 2.
   - One `HubServer` simultaneously accepts all mixed carriers into the exact same
     L2/VXLAN or L3 fabric via bounded drop-tail `VirtualPort`s:
     UDP cover appearances (`quic-like`, `media-like`, `tls-like`, and RFC 8489
     `stun-like` with 8-byte `SessionCid` in `txid[0..8]`, bare fingerprinted
     `0x0001 -> 0x0101 + XOR-MAPPED-ADDRESS + FINGERPRINT` probe responses, and
     a best-effort 1-RTT client connect probe) and real OpenVPN-like
     (`openvpn-like`: `P_CONTROL_HARD_RESET_CLIENT_V2`/`SERVER_V2`,
     `P_CONTROL_V1`, `P_DATA_V2` with 24-bit peer ID) coexisting on a single
     shared UDP socket ($O(1)$ demux by server-assigned 64-bit `SessionCid`,
     32-bit `SessionSsrc`, or 24-bit OpenVPN `peer_id`, sharded onto dedicated
     per-peer workers with `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` and 64-packet
     batch `try_recv_from`), full-packet ChaCha20-XOR `udp-obfs`, TCP/TLS 1.3
     (`--sni` + `--server-pin`, `TCP_NODELAY`, `TCP_NOTSENT_LOWAT`, 64-frame
     coalesced stream writes, plus optional opt-in Linux/Android IPv4
     single-connection zero-`iptables` raw TCP capsule negotiation via
     capability bit `TCP_RAW_CAPSULE = 1 << 10`, defaulting to `off`, with real
     TCP + TLS 1.3 + Noise v2 handshake, `SO_ATTACH_FILTER` BPF-silenced
     `TcpStream` + shared `SOCK_RAW` TLS 1.3 Application Data `0x17 0x03 0x03 <len>`
     cover, mandatory inner Noise AEAD, automatic Linux `IP_MTU` clamping, and
     automatic kernel TLS 1.3 fallback), genuine HTTP/2 `https`, genuine Quinn
     `quic` (`TunnelBbr` loss-tolerant and policer-aware BBR congestion control,
     UDP GSO disabled via `enable_segmentation_offload(false)`, 4 MiB windows,
     parallel `accept_incoming()`, RFC 9221 `DATAGRAM` data plane decoupled into
     64-datagram batched reader + backpressured `send_raw_wait` writer tasks,
     optional RFC 9114 HTTP/3 framing, `keyed-obfs`, and RFC 7983
     `stun-prelude` / `stun` / backward-compatible server `stun-auto`
     multiplexing where `hub add-peer` defaults `stun-auto` servers to
     `stun-prelude` clients), and Linux/Android Fake TCP `raw-packet` (real
     userspace 3-way TCP + TLS 1.3 + Noise v2 over a non-listening `SO_MARK`
     raw socket transitioning into ACK-independent Fake TCP packet phase with
     optional `tls-like` cover, automatic Linux route-MTU clamping, and reactive
     `EMSGSIZE` `path_mtu` clamping). Both Hub bootstrap roles use the
     measured retry floor once an RTT is available. The initial timeout
     and overall setup deadline are unchanged. The subsequent packet
     phase enables [Swift flight and loss recovery](swift.md#rawpacket-flight-and-recovery)
     for SwiftArq and SwiftFec senders on both ends, including replacement
     record epochs. Direct and conventional TCP/TLS are separate paths.
   - **Hub v2 Transport Negotiation & Unified P2P Data/Control Plane (`l2tunnel-hub::transport_profile`, `l2tunnel-runtime::hub::session_pipeline`):**
     - Backward-compatible M1 `HubClientOffer` (`L2HC`, 36 B v1 / 52 B v2 with
       replay timestamp + salt + directional lane role + logical MUX config)
       and M2 `HubNegotiatedProfile` (`L2HP`, 40 B under `AssignedDebugInfo`
       flag `0x20`) negotiate per-peer data-plane mode (`SwiftFec`, `SwiftArq`,
       `Direct`, `Aligned`, `Packed`, or legacy v0.3.0 passthrough when
       `engine = "legacy"` / `negotiated = None`), opt-in two-connection
       directional pairing (`PAIRED_LANES = 1 << 12`: Lane 0 `PairedUplink`
       for authoritative control + client->hub data, Lane 1 `PairedDownlink`
       for hub->client data), independent live send/receive rate budgets
       (`ASYMMETRIC_RATE_BUDGET = 1 << 13`), per-direction logical MUX
       channels (`LOGICAL_MUX_CATALOG = 1 << 14`, `1..=16` per direction with
       `crc32` or `connection-round-robin` mapping, distinct from outer
       connections), authenticated epoch/digest/drain-barrier live record
       family switches, protection suite (`OuterTransportOnly` single-AEAD on
       TLS/QUIC, `ChaCha20Poly1305`, or Compact v3 `Aes128Ccm4` /
       `ChaCha20Crc32c` / `HmacSha256` with strong `Purpose::Management`
       control/feedback), LZ4 compression, inner MTU fragmentation up to
       `9000 B` jumbo frames, [adaptive Swift FEC](swift.md#repair-limits-and-adaptive-sending),
       per-peer wire rate budget (`PeerQuotas::max_bps`, 10 Gbps default
       with optional explicit cap), keepalive/RTT/dead-peer expiry, live
       in-band [tuning within the negotiated record limits](#hub-v2-transition-limits),
       live UDP cover switching (`quic-like` / `media-like`
       / `tls-like` / `stun-like`), remote CSR meters, in-band tunnel
       ping/speed tests, bare-UDP bounded same-flow transient send-error
       recovery, typed exit reasons (`HubSessionExitReason` / single
       `hub_disconnected` JSON event), and live `add_peer` / `revoke_peer`
       without restarting the hub. [Dedicated devices](#server-attachments)
       are opened at startup.
     - Unified into `l2tunneld daemon` (`ProfileRole::{HubConnect, HubServe}`),
       Local API v5 (`HubStatusSnapshot`, `metrics`, local+remote `meters`,
       `carrier_switch`, `tuning_get/switch`, `rate_budget_set`,
       `test_start/get/cancel`, server `session_list`), Desktop GUI (profile editor,
       1-click `l2tunnel://v1/hub-connect` import, Overview status, live tuning
       and live UDP cover switch), Windows daemon (`l2tunnel-windows`: Wintun
       L3, TAP-Windows6 L2, driverless VXLAN L2, Hub Server), and Android
       (`l2tunnel-android` Local API v5 Hub backend + Kotlin UI/ShareURI
       support for the client carrier inventory above and driverless VXLAN L2).
     - The [v5 server list](local-operations.md) shows authenticated lanes.
       A paired peer has two rows. Peer-wide byte totals cannot be attributed
       to each lane, and the last authenticated packet time cannot establish
       uptime. The daemon rejects point-to-point `session_kick`. Standalone
       `hub-serve` supports `l2tunnelctl hub kick` with its control socket and
       a specific peer ID.
   - The [server admission path](../../crates/l2tunnel-runtime/src/hub/server/admission.rs)
     verifies that membership and Noise identify the same peer. The fabric
     checks the membership generation again when attaching the lane. A
     revoked and re-added peer must start a new handshake even when its
     configured record is unchanged. A kick disconnects active lanes and
     keeps the membership. Revocation removes the membership and its PSK.
   - TCP/TLS, QUIC, HTTPS and raw listeners each admit up to 128 pending
     setups. A single deadline covers acceptance through final confirmation.
     Established sessions release their setup slots. Shutdown interrupts
     pending I/O and joins the handlers. The raw bridge waits separately
     for acknowledgement after writing confirmation.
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

### Server attachments

Use the fabric mode to select where host packets enter and leave the Hub.
The server can also run without a local TAP or TUN.

| Mode | Server-side attachment |
| --- | --- |
| `l2-switch` | Bridge domains via `--domain ID[:VNI[:TAP]]`. Use `ID::TAP` to omit the VNI. |
| `l2-vxlan` | Same domains. External peers via `--ext-vtep DOMAIN:PEER:IP:PORT` require both `--vxlan-bind` and a VNI on the selected domain. |
| `l3-shared-tun` | One `--host-tun VRF:DEVICE` entry per attached VRF. Separate entries with commas. |
| `l2-per-peer-tap`, `l3-per-peer-tun` | Set `--per-peer-device` on `hub add-peer` for the dedicated server TAP or TUN. The separate `--device` selects the client interface. |

Each server device name must be nonempty and unique in the file.
`--igmp-snooping` requires at least one bridge domain. Before upgrading,
remove unused attachments and duplicate VRF mappings from older files.
`hub init` checks the configuration before writing the server bundle.
The external peer address must be specified, use a nonzero port, match the
bind address family and differ from the local endpoint. An external peer
ID may span domains only with the same endpoint. The server checks the
actual bound address again on startup, when device availability is known.

The Unix socket's live `add_peer` command updates membership only.
To attach a new dedicated device, provision it in the server file and
restart the listener. Live additions that supply `per_peer_device` are
rejected before membership changes.

### Standalone Linux Hub control

`l2tunneld hub-serve --control-socket PATH` accepts one JSON command per
connection. It uses newline framing and the server's effective UID. The
shared local transport permits eight concurrent connections and gives each
read and write five seconds. The JSON payload limits are 2 MiB per request
and 32 MiB per reply. An oversized frame closes that connection. The
daemon's versioned local API retains its own framing and limits.

Use a directory owned by the server UID or root. Group or world writable
directories must have the sticky bit. New directories use mode `0700`, and
the socket uses `0600`. Startup refuses an occupied path. If a previous
version or a forced stop left a socket, verify its owner and that the
listener has stopped before removing it, or choose a fresh path.

SIGINT and SIGTERM close pending control connections, remove the socket
if it still belongs to this listener, and shut down the Hub. Both signals
also stop a Hub started without a control socket.

### Standalone Linux Hub client counters

Pass an optional `--control-socket PATH` to `l2tunneld hub-connect` when
collecting receiver measurements. Choose a separate path for each process.
The client uses the [same local socket safeguards](#standalone-linux-hub-control)
as the server. It accepts only the read-only `{"cmd":"status"}` request.
The reply is unsuccessful during setup, before the first counter sample
and during reconnect backoff.
Without a socket argument the client opens no listener.

```sh
l2tunneld hub-connect --config client.json --control-socket ./run/client.sock
```

In another terminal, collect a sample before and after the transfer.

```sh
l2tunnelctl hub status --control-socket ./run/client.sock --json
```

A successful reply identifies `role` as `client`. The `peer_bindings` and
`peer_metrics` objects use the same peer ID keys as the server. Check for
the same active lane IDs and connection IDs (`cid`), increasing
`session_elapsed_us`, a stable record epoch and nondecreasing counters
before computing differences. Client bindings omit the server's generation
and last-authenticated timestamp. Paired counters combine both lanes.
The elapsed time is local to the current connection and does not date
the most recent traffic.

For a download, compare the server's `swift_sources`, `swift_repairs`
and `swift_retransmits` with the client's `swift_recovered` and
`swift_duplicates`. Each side reports its own sender's repair ratio.
Use `wire_tx_packets` at the server and `wire_rx_packets` at the client
as a cross-check on delivery. These observations include control traffic
and can differ due to traffic in flight, local drops and sample timing.
They cannot establish an ISP policy. Use receiver application bytes and
elapsed time for throughput.

### Reading QUIC transport counters

For a genuine QUIC DATAGRAM session, the local Hub `status` and
`peers` responses include an optional
`active_sessions[].quic_transport` object. It appears after the
runner publishes its first sample. Legacy QUIC streams and UDP
appearances such as `quic-like` omit the object. On the client,
`HubClientControl::quic_transport(lane_id)` reads the last local
sample. The remote meter message stays unchanged.

Use the same server process, peer, lane and generation for a pair
of observations. `sampled_us` counts microseconds since the runner
started. The runner samples on existing turns at least 50 ms apart,
so several reads can return the same observation. Discard repeated
timestamps and start over after reconnect, replacement or a counter
decrease. Cumulative counts include setup. A local client handle can
retain its last observation after shutdown.

| Field | Interpretation |
| --- | --- |
| `rtt_us`, `cwnd_bytes` | Quinn’s smoothed path RTT and congestion window. Discard a saturated RTT if `rtt_conversion_overflow` is true. |
| `sent_quic_packets`, `lost_quic_packets`, `lost_quic_bytes` | Sent QUIC packets, plus the packet and byte totals the sender declared lost. Some loss declarations can be spurious. |
| `congestion_events` | Quinn path congestion events. |
| `udp_tx_datagrams`, `udp_rx_datagrams` | UDP datagram counts at the local Quinn endpoint for that connection. |
| `udp_tx_payload_bytes`, `udp_rx_payload_bytes` | UDP payload byte counts observed by Quinn, excluding IP and UDP headers. |

For downloads, observe the server sender. Compare counter changes
with `peer_metrics` Swift sources, repairs and retransmissions. Those
meters can combine multiple lanes. Compare a single lane directly
only for a single-lane peer with an unchanged record epoch. Loss
declarations can lag sends and a UDP datagram can contain multiple
QUIC packets. The observations do not establish wire loss, queue
occupancy, endpoint TCP congestion state or the cause of a stall.

#### Local Swift recovery observations

When a Swift sender is present, the same sample includes
`quic_transport.swift_recovery`. Preserve this nested object when
saving controller observations. The fields describe one local sender
and reset when that engine is replaced. The remote meter message
continues to carry its original fixed fields.

| Field | Interpretation |
| --- | --- |
| `ack_base` | First source sequence outside the cumulative acknowledgement. If this equals the source count in a fresh single lane, no sent source awaits confirmation. |
| `feedback_reports` | Count of accepted feedback blocks, including repeated reports. |
| `head_requests` | Reports explicitly requesting the source at the ACK base. Duplicate offsets count once per report. |
| `head_retry_batches` | Requests that put that source on the retry queue. Already queued sources and retries still within their timeout do not count. Extra copies do not increase this count. |
| `last_requested_head` | Last explicitly requested ACK base, initially null. A value below the current base identifies a retired source. |
| `tail_repairs` | Idle probe symbols included in the existing repair total. |
| `rto_us`, `probe_at_us` | Current retry timeout and scheduled probe time on the lane clock. The latter can be null. Neither indicates a completed carrier send. |

Count changes between samples. An unchanged ACK base with increasing
head requests and no new retry batches means the sender heard the
requests but did not queue another head retry. A rising probe count
without feedback means the sender lacks a new report. The counters
alone cannot tell whether a probe or the reply was lost.

### Hub Share URIs (`l2tunnel://v1/hub-connect?...`)

Multi-client hub clients use a dedicated `l2tunnel://v1/hub-connect?...` prefix
(separate from 1-to-1 Common v1 `l2tunnel://v1/connect?...`) that supports both
`layer=tap` (L2/VXLAN) and `layer=tun` (L3), carries the hub server's pinned
`server_pub`, outer TLS `sni`/`server_name`/`pin`/`ca` DER certificate when
using `tcp`, `https`, `raw-packet` or `quic`. Public exports omit `key`, `member`,
`psk` and `obfs_key`. A profile requiring the obfuscation key needs explicit
private provisioning with `--include-secrets`. Treat the resulting link as a
credential. The CLI validates a requested link before registering a peer.

The v1 exporter refuses settings the importer cannot preserve, including
paired downlinks, nondefault MUX counts or mapping, explicit protection,
rate or liveness overrides, automatic reconnect, raw carrier overrides and
VXLAN or SOCKS attachments. Transfer the complete client configuration and
its credential files privately when these options are needed. Existing v1
links remain readable.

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
Android profile import dispatches both v1 prefixes. JVM tests exercise Hub
import, editing, encrypted storage, staging and re-export. Provisioning keys
are stored separately from the manifest. Android supports a single protected
Hub connection, and refuses paired profiles. Runtime manifests preserve the
old TCP capsule default of `auto`. An omitted capsule setting in a v1 link
means `off`, matching Rust. These tests do not establish native VpnService,
root TAP or hardware-backed Keystore behavior.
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

### Standalone Linux Hub client shutdown

For an authenticated `hub-connect` session, SIGINT and SIGTERM request
a clean stop. The client closes its lanes and writes one newline-delimited
`hub_disconnected` JSON event to stderr. Keep reading stderr through
process exit. A stop while connecting or waiting to reconnect has no
active session to report. Forced process death cannot guarantee a report.

A TAP, TUN or VXLAN client adds an `attachment` object to that event.
An idle attachment reports zeros. A headless client omits the object.
Each authenticated reconnect starts fresh counters even when the device
stays open.

| Field | Unit and boundary |
| --- | --- |
| `device_read` | Packets read from the local attachment |
| `admitted`, `admitted_bytes` | Packets and inner bytes accepted by the Hub virtual port |
| `admission_refused` | Read packets the virtual port declined |
| `received` | Packets the client read from the virtual port |
| `device_written`, `write_failed` | Successful and unsuccessful writes to the attachment, in packets |
| `peak_read_batch` | Largest number of packets read in one forwarding turn |

These counters saturate at the maximum unsigned 64-bit value. They
include inner traffic such as TCP acknowledgments. Admission alone
cannot prove delivery. The kernel can drop packets before the client
reads them. For an isolated Linux TUN, compare `device_read` to the
device TX packet delta and `device_written` to its RX packet delta
over the same lifetime. Collect kernel drops separately. A snapshot
taken after setup can already include traffic.

### Linux Hub client QUIC route MTU

For `quic`, the Linux client checks the IPv4 route MTU before
connecting. With ordinary IPv4 and UDP headers and no extra framing,
a 1,228-byte route leaves the [minimum 1,200 bytes for QUIC](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
Smaller routes produce a local configuration error. Reducing the TUN
MTU or the Hub path MTU cannot make an undersized outer route carry
that packet. Use a suitable route or select a stream carrier such
as TCP/TLS or HTTPS.

On routes from 1,228 through 1,377 bytes the client limits its QUIC
packets and advertises the smaller receive limit to the server.
Extra outer framing consumes part of the UDP payload budget. The
authenticated Hub profile and the configured device MTU stay unchanged.

The lookup uses a separate socket. It skips protected sockets, native
IPv6 and unavailable route information. These cases keep the existing
defaults. The check cannot detect an unknown bottleneck farther along
the path, a smaller reverse path or a later route change. It does
not change the `quic-like` UDP carrier or Common mode.

### Linux Hub client TCP segment limit

Leave `tcp_mss` unset for the normal kernel behavior. If a specific
route accepts small writes but repeatedly stalls on larger TCP
segments, compare the same transfer with and without a limit. These
fields in an existing Linux `client-<name>.json` request 1,100 bytes
on the outer TCP connection.

```json
{
  "carrier": "tcp",
  "tcp_raw_capsule": "off",
  "tcp_mss": 1100
}
```

The standalone `l2tunneld hub-connect --config` command reads the file.
The Linux desktop editor exposes **Outer TCP MSS**. A HubConnect
service profile can supply the `--tcp-mss` option as a string. The
accepted range is 536 through 1460 bytes. Start a new connection
after changing the setting. Remove the option from the file and any
profile override to restore the default.

The client applies [TCP_MAXSEG](https://man7.org/linux/man-pages/man7/tcp.7.html)
before connecting each TCP/TLS or HTTPS
socket, including paired lanes and reconnects. A paired UDP lane is
unaffected. At least one TCP/TLS or HTTPS lane is required. Every
`tcp` lane requires `tcp_raw_capsule` set to `off`. HTTPS already
uses a native stream. Other platforms reject an explicit limit.
The setting leaves the TUN MTU, record geometry and carrier selection
unchanged. Linux can choose smaller segments. Inspect `ss -tin` on
both endpoints to check the effective MSS and retransmissions.

Hub share URI v1 cannot carry this local setting. File export to v1
rejects it to avoid losing the value. Apply the setting locally after
import. For route-specific results, see the
[matched Linux tests](../common-hub-migration-evidence.md#linux-hub-client-segment-limits-2026-12-14).

### Measuring a candidate Linux TCP segment limit

Use [path_size_probe.py](../../tools/path_size_probe.py) on two Linux
hosts you control. It checks an IPv4 UDP path independently of Hub.
It sends 56 authenticated datagrams over about three seconds with
fragmentation disabled. It leaves the profile and routing configuration
unchanged. Normal kernel path MTU caching can affect subsequent sessions.

Generate a fresh secret for each test, for example with
`(umask 077 && openssl rand -hex 32 > "$key_file")` using a new private
file. Transfer it securely to the other host. Keep the key off the
command line and out of logs. Set the variables below to the local
unicast addresses, the peer addresses as seen at each endpoint
(including NAT), the path to each host's key file and an unused UDP
port above 1023.

```sh
# On the peer, wait for "ready" on stderr.
python3 -B tools/path_size_probe.py serve --bind "$server_local" \
  --peer "$client_public" --port "$port" < "$key_file"

# Immediately start this on the client.
python3 -B tools/path_size_probe.py measure --bind "$client_local" \
  --peer "$server_public" --port "$port" < "$key_file"
```

The server exits within 20 seconds after binding. It pins the first
authenticated client port and replies at most once per sequence with
the same number of bytes. Discard both temporary key files afterward.
Each host writes JSON to stdout. An empty measurement exits with
status 1. An OS error that prevents the test exits with status 2.

`ip_bytes` includes IPv4 and UDP headers. `sent` counts accepted
datagrams. `emsgsize` identifies local send rejections.
`receive_emsgsize` counts asynchronous size errors without assigning
them to a sequence. `candidate_tcp_mss` uses the largest tested size
with at least two distinct authenticated round trips, bounded by
the final route MTU, less 40 bytes for IPv4 and TCP. If no size
qualifies it is null. Compare that candidate against the default on a
fresh TCP connection. UDP and TCP may follow different paths and
filtering policies. The probe cannot identify a bottleneck hop or
prove the largest usable TCP segment. See the
[public carrier results](../common-hub-migration-evidence.md#public-carrier-comparison-and-path-sizing-2026-12-14)
for cases where setup and data delivery differed.

### Checking public Hub transfer rates

Use [hub_wan_report.py](../../tools/hub_wan_report.py) on a saved,
sanitized controller receipt. It reads files offline. Supply the
independent deployment manifest and the planned rates, client, peer
and carrier list. For example, with the
[JP2 rate tests](../common-hub-migration-evidence.md#public-hub-rate-steps-2026-12-14)
set `b` to the receipt directory and run the following commands.

```sh
python3 -B tools/hub_wan_report.py "$b/vm-results.json" --ready "$b/ready.json" \
  --peer JP2 --client VM3925 --carriers quic --rates 10 20 40 --seconds 12
python3 -B tools/hub_wan_report.py "$b/hk-results.json" --ready "$b/ready.json" \
  --peer JP2 --client HK --carriers tcp https --rates 80 --seconds 10
python3 -B tools/hub_wan_report.py "$b/matched/vm-results.json" --ready "$b/matched/ready.json" \
  --peer JP2 --client VM3925 --carriers tcp quic https --rates 5 --seconds 12
```

The checker expects both directions by default. For a scheduled
one-way comparison, specify `--directions download` or
`--directions upload`. It rejects extra as well as missing transfers.
For the [JP2 recovery comparison](../common-hub-migration-evidence.md#hub-recovery-cost-on-jp2-and-isolated-links-2026-12-14),
set `b` to the recovery-cost directory and run

```sh
python3 -B tools/hub_wan_report.py "$b/leg-1/vm-results.json" --ready "$b/ready.json" \
  --peer JP2 --client VM3925 --carriers quic --rates 10 --seconds 12 --directions download
```

When a QUIC download includes server `quic_samples`, the report adds
`server_download`. The first and last observations must bracket the
server TCP_INFO samples within a 200 ms margin on the same monotonic
clock. A change of generation, lane or record epoch, a counter decrease
or conflicting values at a repeated sample timestamp invalidates the
comparison. Use a single-lane session. The ratio
`udp_payload_per_application_byte` includes control, retransmission and
repair bytes in that window and excludes UDP and IP headers. It can
include traffic immediately before or after the payload.

For uploads with server observations the report instead adds
`server_receive`. Its counters describe UDP payload bytes and datagrams
at the server, along with the server's Swift recoveries and duplicates.
`received_udp_payload_per_application_byte` excludes traffic lost
before reaching the server. It cannot measure the client's transmission
cost. Server TX and loss counters describe traffic flowing back to the
client. Do not use them to estimate upload loss. For isolated Hub
sessions the report checks the observer's unprivileged UID match,
readiness, sample count, errors and cleanup against the server record.

For a download, `server_download.longest_retry_span` covers the
longest observed interval with a constant source count and at least
one Swift retransmission. With [Swift sender observations](#local-swift-recovery-observations),
`longest_fixed_ack_span` also requires a fixed ACK base and counts
either retries or idle probes. Each field is omitted without a
qualifying interval. The duration is the difference between the lane
sample timestamps. It does not measure how long the application
waited between reads. A flat source count can include time with
no new traffic offered. The checker accepts older receipts without
these counters but rejects partial coverage and inconsistent repeated
samples. Use one peer with one lane per receipt.

Use the flat receipt format with one run per transfer. Each endpoint
records authenticated application bytes, payload SHA-256, elapsed
seconds and one-second byte counts. The checker matches these with
each summary and checks release hashes, the negotiated mode, cleanup
flags and host state digests. Older receipts without the endpoint
digests cannot establish the same checks. This consistency check
relies on the controller for authentic observations.

`full` means the two endpoints confirmed all target bytes.
`receiver_mbps` uses the interval from the first received payload
through EOF, including drain. `slowest_full_second_mbps` is the
minimum over complete seconds starting at the first payload. It
includes the first second and counts omitted trailing idle seconds
as zero. For intervals shorter than one second it is null.
`seconds_below_half_rate` counts how many of the `full_receiver_seconds`
delivered strictly less than half the offered rate, including drain.
Both counts are zero when there is no complete second. Use the counts
to distinguish brief dips from sustained low delivery. They cannot
identify a network policy or measure packet loss.
A verified partial transfer has a measured rate but cannot pass a step.
`met_rate` requires full delivery
at 90% or more of the offered rate. In a single receipt with
multiple rates, each direction on each carrier
advances independently until the first miss or the end of the list.
A successful command means the evidence matches the schedule.
Inspect the individual results to see which targets were met.
An unverified result, inconsistent total or missing scheduled leg
causes the command to fail.

### Checking fresh sessions at higher rates

Use `--rate-steps` for a download series with one receipt per
session and at least two increasing offers. The first carrier moves
one position forward at each step. With `--carriers tcp quic https`
and `--rates 10 20 40`, the orders are TCP/TLS, QUIC, HTTPS at 10,
then QUIC, HTTPS, TCP/TLS at 20, then HTTPS, TCP/TLS, QUIC at 40.
Supply the receipts in execution order. Omit later sessions for a
carrier only after a verified transfer delivered strictly less than
75% of that session's target bytes. A missing observation or failed
setup cannot justify a skip.

The byte cutoff controls `advance_eligible`. A full but slow transfer
can advance even if `met_rate` is false. The report checks both
decisions separately, requires consistent pacing and carrier settings,
and checks QUIC observations across the transfer. The sender clock
establishes session order. On the receiver's own clock,
`first_payload_ms` measures the initial wait after meter authentication.
`meter_mbps` includes that wait through EOF. For delivery after
startup, compare `after_first_below_half_rate` to `after_first_seconds`.
Both exclude the first second and any partial final second.

### Repeating transfers in reverse order

Use `--reverse-pairs` with one offered rate, one direction
(`--directions download` or `--directions upload`) and a receipt for
each fresh session. Run the carriers in the listed
order once, then in reverse order. For example, `--carriers tcp https
quic` requires TCP/TLS, HTTPS, QUIC, QUIC, HTTPS, TCP/TLS. Keep both
middle sessions distinct. The sender clock must show no overlap.
The same pacing profile and host baseline must hold across both
rounds. Each carrier must repeat its negotiated settings and MSS
request. Keep distinct routes and directions in separate reports.
Upload pacing and non-overlap use the client's monotonic clock.
Download pacing and non-overlap use the server's clock.

The report retains the full receiver rate and the meter rate including
the initial wait. It also reports `middle_window` for each transfer.
Starting with the scheduled sender duration in seconds, omit one fifth
of that duration, rounded down, from each end. Count complete seconds
starting at first payload on the receiver. For a 30-second offer,
this selects seconds 7–24 inclusive in both rounds. The window stays
fixed even when delivery takes longer. If EOF arrives before the last
selected second is complete, both window measurements are null.
Omitted idle seconds before EOF count as zero. The window may still
include catch-up bursts and does not measure maximum capacity.

Both `--reverse-pairs` and `--rate-steps` require pacing evidence and,
for QUIC, server transport observations. The observations must cover
the server's sender window on download or its receiver window through
EOF on upload. Only `--reverse-pairs` accepts a series of upload receipts.
The measurements cannot establish that the two endpoint sockets
share a single transport connection through an intermediary.

### Paired Hub server retry timing

The [RawPacket listener](../../crates/l2tunnel-runtime/src/hub/raw_listener.rs)
opts its temporary server TCP socket into a 200 ms minimum retransmission
timeout after an RTT measurement. A paired client opens both lanes within
one setup deadline. The previous one-second floor could consume most of
that deadline on a lossy link. The server uses the same bootstrap for a
single lane. It selects the timing policy before learning the lane role.

The [incremental socket patch](../../third_party/smoltcp-0.14.0-bootstrap-rto.patch)
keeps the initial one-second timer, RTT and variance estimates, exponential
backoff and 60-second maximum. The lower bound applies to newly measured
timeouts until the socket is reset. The server retires this driver at the
packet handoff. The Hub client, proxy TCP and inner application TCP retain
their previous policies. [Common's paired setup](raw-stack-handoff.md#common-paired-bootstrap-timer)
also selects the measured floor on both roles. Swift settings and the
overall setup deadline are unchanged.

The [injected-clock test](../../crates/l2tunnel-raw-tcp/src/tests.rs)
checks initial SYN-ACK timing, the first two data retries and default sockets
at several RTTs. In [private setup trials](../common-hub-migration-evidence.md#rawpacket-server-timing-and-paired-setup-traces-2026-12-17)
with a 15-second deadline, 24 of 36 impaired attempts connected using the
200 ms candidate, 16 using 400 ms and 10 with the original floor. All 72
no-loss cases per setting connected. The 200 ms setting repeated data in
20 of those cases when delay increased. These setup observations do not
establish sustained download performance or public deployment.

Release verification on December 15 used fresh seeds and the unchanged
client. Under loss the rebuilt server connected in 16/32 attempts and the
old server in 11/32. Pooled paired RawPacket download rates differed by
at most 1.2% in the three private models. One legacy L2 QUIC upload timed
out in a broader concurrent matrix. All four focused repeats passed.
Public validation of that server build remains open.

### Paired Hub setup traces

Use [LaneTrace](../../tools/hub_wan_setup.py) on the server of an isolated
paired trial with one authorized peer and a fresh control socket. Start
before launching the client. Check for a successful empty baseline. During
setup, sample the local `peers` response about every 25–50 ms from the
server worker. Pass the existing absolute monotonic deadline on that host.
Each poll has a 50 ms maximum budget. Stop when the worker finishes setup
or reaches its original deadline. Save the summary in the failure path as
well as on success, before session teardown.

```python
from tools.hub_wan_setup import LaneTrace

trace = LaneTrace()
if not trace.poll(control_path, deadline) or trace.summary()["max_active_lanes"] != 0:
    raise RuntimeError("paired trial needs an empty server")
try:
    # In the existing server observation loop, once per sampling interval
    trace.poll(control_path, deadline)
finally:
    server_observation["setup_trace"] = trace.summary()
```

Use separate client events for connecting, connected, daemon error and
worker deadline. Only a connected client with verified settings can start
a transfer. The trace omits addresses, identifiers and raw errors.
A null maximum means no valid sample. Zero means a successful observation
of an empty server with no active lane observed throughout the trace.
Check poll errors, the largest gap including the unsampled tail, and skipped
transitions before interpreting absence. The trace retains the first 31
changes and the latest state under churn. Server times are relative to
trace creation. Avoid subtracting monotonic times across hosts.

In the [private Linux verification](../common-hub-migration-evidence.md#rawpacket-server-timing-and-paired-setup-traces-2026-12-17)
on 2026-12-15, four clients connected. The twelve deadline cases included
eight with zero observed lanes, three with one, and one with both.
[Parser and timing tests](../../tools/test_hub_wan_setup.py) cover incomplete
replies, 32-bit peer IDs, 64-bit session generations, deadline expiry,
lane replacement and bounded output. The earlier
public transfer receipts lack these setup samples. The local counts cannot
assign a cause to those failures.

### Comparing inner TCP progress

Add `--progress-gaps` to `--reverse-pairs` for sessions with complete
Linux TCP_INFO traces and endpoint TUN statistics. The optional `inner_progress` result reports
the sender's first and last fifth of the planned window. Each needs
at least three active write samples. The result includes sample count,
median unsent bytes, median smoothed RTT and median observed gap in
milliseconds. Retransmission totals exclude authentication. The separate
`tun_drops` field checks each endpoint's before and after device counters
against the summary. A transfer can deliver the full application payload
despite device drops and retries. Older receipts can still use the default
paired report.

At each write sample, subtract retransmitted bytes from TCP bytes
sent. Check the resulting position against authentication traffic
plus bytes written minus unsent bytes. Find the last receiver sample
whose kernel byte count is strictly below that position. Kernel counts
include unread data. The terminal counts must reconcile with the
authenticated payload, including one FIN at the receiver.

Within the planned window, `largest_unsent_decrease` identifies the
adjacent write samples with the largest fall in unsent bytes. Ties
use the earlier interval. If the queue never shrinks between write
samples, the field is null. Times are seconds from sender start.
Newly sent TCP bytes equal the application's writes during that
interval plus the fall in unsent bytes. Retransmission counts and
bytes appear separately. The interval bounds a net change. It
cannot establish an instantaneous rate or the time of a TUN drop.

Measure elapsed time at the sender from meter start and at the receiver
from first payload. Subtract sender elapsed time from receiver elapsed
time at that last lagging sample and clamp negative values to zero.
This removes the initial delivery wait and avoids comparing absolute
timestamps across machines. The result records extra delay visible in
the forward stream. A zero can hide a stall between samples. Check
`max_receiver_interval_ms` for the widest interval from authentication
through final receipt. These are sampled values. They cannot locate a
specific queue or measure one-way latency.

### Comparing outer TCP progress

For paired Direct TCP/TLS and HTTPS runs, add `--outer-progress` to
`--reverse-pairs --progress-gaps`. The optional report reads local
receipts only. For example, to replay a mixed carrier upload with the
original recordings available, run

```sh
d=work/common-hub-migration-20261214/wan-owned-quiet
python3 tools/hub_wan_report.py --ready "$d/ready.json" \
  --client ubuntu-dev --peer JP2 --directions upload \
  --carriers tcp https quic --rates 15 --seconds 30 \
  --reverse-pairs --progress-gaps --outer-progress -- "$d"/leg-*/results.json
```

Each eligible transfer gains an `outer_progress` object. QUIC retains
its own transport observations. The calculation assumes a single
corresponding TCP stream on each side and serial socket polls stamped
after completion. Confirm these properties in the worker that
produced the traces. TCP byte counts include connection overhead.
Use this comparison only if the two streams have matching byte
positions within the allowance. Closely matching final totals alone
cannot establish this throughout the run.

1. Check that the sample clocks advance, the counters never decrease,
   each trace brackets the meter and the counter increases cover the
   payload. Require the final ACK and receive counts to agree within
   65,536 bytes. Check each endpoint's wall time against elapsed
   monotonic time at the meter samples within 5 ms.
2. Measure sender time from meter start and receiver time from first
   payload. This discounts the initial delivery wait. Round elapsed
   times to microseconds. For each sender ACK poll in the planned
   window, subtract 65,536 bytes from its acknowledged position and
   add 10 ms to its elapsed time.
3. Treat the previous receiver poll's completion as the earliest
   possible observation time of the current poll. From the first
   eligible observation at or after the adjusted sender time,
   subtract the receiver byte count from the adjusted ACK position.
   Clamp negative results to zero. This is the observed byte lead.
4. For the same ACK, find the last eligible observation with a count
   strictly below the adjusted position. The difference between its
   earliest possible time and the adjusted sender time gives the
   observed gap. Record zero if no such count exists. If there is no
   eligible poll at all, count the ACK as `unbracketed` and omit it
   from both medians.

The five equal windows each require at least three matched ACK polls
and three receiver interval starts. `positive_samples` counts positive
byte leads. Each window reports separate medians of byte lead and
time gap. The two medians need not describe the same sample. The
gap can extend into the drain. Sparse polling can hide a delay.

A positive lead means more bytes had been acknowledged at the sender
than the later receiver observation could account for under these
assumptions. It does not measure a particular queue or identify a
network policy. See the [JP2 paired results](../common-hub-migration-evidence.md#outer-tcp-progress-on-the-jp2-routes-2026-12-14).

### Reading an isolated TUN result

The [Linux build-host experiment](../common-hub-migration-evidence.md#linux-build-host-and-jp2-route-2026-12-14)
used an experimental adapter to separate the inner IP namespace from
the transport sockets. These receipts identify the client as
`ubuntu-dev`. Earlier `VM3925` receipts describe a different machine.

For these sessions the checker compares the preflight and run
baselines on both hosts. It requires distinct unprivileged users,
a verified TUN handoff, a meter inside the owned namespace, matching
descriptor release and cleanup evidence, and matching binary hashes.
It cross-checks the local service user's route device and MTU at
preflight and session time. `client_route` describes this local
lookup. The onward path can include other transport connections.
For example, if endpoints report different TCP segment sizes,
retain both observations separately.

Run the standalone Hub peer observer as the daemon's owner. An
unprivileged server [checks the Unix peer UID](../../crates/l2tunnel-client-core/src/local/transport/unix.rs#L110)
and rejects a root supervisor's direct request. An observation failure
can prevent a measurement even after the Hub handshake completes.
Exclude that session from rate calculations and keep its failure
receipt. Use a separate complete rotation after fixing the observer.

### Pacing the Hub WAN sender

The active sender window bounds write initiation. Keep the byte
target, absolute deadline and one-block pacing allowance fixed. The
[write sizing helper](../../tools/hub_wan_pacing.py) puts any partial
block at the start of the transfer. At 80 Mbps over ten seconds,
100,000,000 bytes require 24,414 full writes and one 256-byte write
when the socket accepts every request. Scheduling the short write
last leaves 25.6 µs before the deadline. Scheduling it first gives
the final full write a nominal 409.6 µs interval.

Use a 4,096-byte buffer. For positive allowance, take
`block[write_slice(target - accepted, allowance)]`. Check the clock
again after polling for writability and before sending. Hash and count
only the prefix actually accepted. Recompute the slice after a short
write and advance the pacing clock by accepted bytes only. A blocked
socket or late wakeup may still leave a verified partial transfer.
Never extend the window to fill the target.

When the sender records `meter.pacing`, the report checks the
`remainder_first` schedule, block size, first requested length,
successful call count, last send start and cumulative allowance at that
instant. `remaining_window_us` measures time from initiation of the
last successful send to the planned deadline. It excludes drain and
does not measure delivery latency. A paced receipt also requires
`meter_verified_on_both_hosts` and a matching `meter_provenance`
record. Compare the helper, meter and worker hashes with independently
retained digests. A report or rotation requires the same digests
throughout or legacy receipts throughout. Older receipts omit this
section and cannot establish the final send time.

### Checking a carrier rotation

For a fixed-rate download comparison, collect one fresh session per
receipt. Give each carrier one turn in every position. Start with
the order supplied to `--carriers` and move the first carrier to the
end after every round. Supply the files in actual measurement order.
For example, two carriers use TCP/TLS, HTTPS, HTTPS, TCP/TLS.

```sh
python3 -B tools/hub_wan_report.py \
  "$b/leg-4/results.json" "$b/leg-5/results.json" \
  "$b/leg-9/results.json" "$b/leg-10/results.json" \
  --rotation --ready "$b/ready.json" --client HK --peer JP2 \
  --carriers tcp https --directions download --rates 80 --seconds 10
```

The checker requires one complete rotation per client, server and
offer. For three carriers that means nine receipts. It checks every
leg with the ordinary WAN rules, requires matching host baselines
across legs and compares the negotiated profile and requested MSS
within each carrier. The sender's monotonic start, send time and drain
must describe sequential transfers on the same clock. Run separate
comparisons across host restarts or changes in the host baseline.

`comparisons` reports minimum, median and maximum receiver Mbps by
carrier, including verified partial transfers. Inspect `full` alongside
those rates. The counts of complete and below-half seconds are summed
across transfers. `transfers` preserves individual results, round,
position and drain. Rotating order reduces position bias. It cannot
hold Internet conditions constant or identify traffic classification.

### Comparing two Direct TUN sizes

For the [JP2–HK comparison](../common-hub-migration-evidence.md#paired-direct-mtu-downloads-2026-12-14),
the faster setting was `device_mtu: 1375` with `path_mtu: 1400`
in the [Hub client offer](../../crates/l2tunnel-client-core/src/hub_config/client.rs#L266).
This applies to the tested Direct IPv4 TUN sessions with standard
TCP/TLS or HTTPS, no compression, outer transport protection and the
initial epoch. Leave the outer TCP MSS unset for this comparison.
Use a new session and verify both temporary devices. Setting the offer
alone does not establish that the devices use the negotiated size.
Avoid applying this result to a physical interface, QUIC or a later
record epoch.

Use fresh sessions and a single paced meter and worker for the whole
comparison. Choose one offered download rate. Run both device MTUs
in increasing order on each carrier, then reverse the entire sequence
including the carrier order. For TCP/TLS and HTTPS at 1375 and 1400
bytes, the middle two legs are separate HTTPS sessions at 1400.
Supply the receipts in acquisition order. In Bash, for example,

```sh
python3 -B tools/hub_wan_report.py "$b"/leg-{1..8}/results.json \
  --mtu-pairs 1375 1400 --ready "$b/ready.json" --client HK --peer JP2 \
  --carriers tcp https --directions download --rates 95 --seconds 10
```

The rotation and MTU checks share the release, baseline, clock and
meter checks. The MTU comparison also checks the requested and
negotiated sizes against the initial and final device observations
on both hosts. It requires unchanged route MTUs across legs and
compares the remaining configured and negotiated fields within each
carrier. Check the resulting profile against the intended settings
and the recorded hashes against the deployment records. Stable route
MTUs cannot establish that the network path stayed the same.

Each pair reports the smaller MTU result minus the larger one.
A positive `delta_mbps` means faster delivery and a negative
`delta_drain_ms` means shorter drain at the smaller size.
Inspect each transfer's `received_bytes`, `target_bytes` and `full`
alongside the differences. The receiver rate includes startup from
first payload and drain through EOF. It can improve while a sender
still falls short of its byte target.

### Inspecting the inner device queues

The Common [four-stream matrix](../../tools/benchmark_protocol_matrix.py),
Hub [speed matrix](../../tools/benchmark_hub_speed.py) and shared
[100/10 Mbps lab](../../tools/benchmark_100_10_single_stream.py) use
the same device reader. Inspect `tcp_tun.observations.devices` for
Common and `upload.observations.devices` or
`download.observations.devices` for single-stream cases. The keys
`client` and `server` identify hosts in both directions. During a
download the server sends the payload. On each host, device TX goes
from the local kernel to the tunnel reader and RX goes back to the
kernel.

Each side records namespace, device name and index, MTU, qdisc,
requested and effective TX queue lengths, and before, after and delta
counts for packets, bytes, drops and errors. Snapshots bracket the
TCP workers including setup and teardown. They cannot time individual
drops. A positive `delta.tx.dropped` can coexist with a successful
TCP byte check. Inspect these counters separately from outer netem
drops and the Hub client's admission counts.

Common requests 1,000 packets per inner device and the shaped 100/10
lab requests 4,000. The Hub speed matrix retains the kernel default
unless given `--tun-queue`. This option sets both TAP or TUN queues
in the owned namespaces. It works on clean and impaired cases. For
example, to compare a 1,000-packet TUN with a 40,000-packet netem
queue, use a fresh output path and run

```sh
sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 \
  --filter l3-quic-v2-70ms-10pct --tun-queue 1000 --queue-limit 40000 \
  --output work/hub-inner-1000-outer-40000.json
```

A changed device configuration, failed readback or counter reset
invalidates the measurement. If the TCP meter already reported a
stream verification failure, its original error and raw observations
remain available even if the final device read fails. See the
[controlled TCP reader experiment](../common-hub-migration-evidence.md#tcp-reader-pause-and-benchmark-device-counters-2026-12-14)
for how a queue can fill despite reliable application delivery.

### Comparing Hub queue limits

Use the same cell and seed for both queue sizes. The following commands
run inside the lab's temporary Linux namespaces. Use fresh output paths.

```sh
for limit in 1000 40000; do
  sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 \
    --filter l3-quic-v2-70ms-10pct --queue-limit "$limit" --output "work/hub-$limit.json"
done
```

The limit applies to both netem queues in impaired cells. Clean cells
remain unshaped. Omitting the option preserves the existing `tc` default.
Inspect `netem_egress` per direction for the observed limit and total
drops. Queue exhaustion and injected loss contribute to the same counter.
These unpaced results do not predict public route throughput.

### Comparing different download and upload loss rates

Use the [single-stream lab](../../tools/benchmark_100_10_single_stream.py)
to compare Hub and Common under the same directional loss profile.
For example, this runs one Linux TUN case per mode with 26% loss
from server to client and 2% from client to server. Use a fresh
output path for each run.

```sh
sudo python3 tools/benchmark_100_10_single_stream.py \
  --filter l3-quic-like --directional-loss-pct 26 2 \
  --netem-seed 31248 --duration 5 --fec 1/2 \
  --output work/directional-26-2-half.json
```

Repeat with `--fec 1/4` for the default repair setting. When Swift FEC is negotiated, the Hub adaptive sender
may add more repairs than this floor. Common uses the configured
ratio. Omit both loss options for the original
symmetric 10% profile or use `--loss-pct` for a different symmetric
value. Seeded runs require whole percentages, at least one nonzero
loss and either 0 or 35 ms of one-way delay.

The receipt records `dl_loss_pct` and `ul_loss_pct`. The original
`loss_pct` is null for unequal rates. Check each direction's transfer
record before using a speed. A dash in the table means that direction
has no completed measurement. The lab fails if a transfer fails or
either rate falls below half its configured link speed. The
[public measurements](../common-hub-migration-evidence.md#directional-loss-on-the-jp2-route-2026-12-14)
illustrate what independent random loss can miss.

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

The next two benchmarks report historical observations. Both scripts now
check matching TCP byte counts at both ends. On lossy cases, pass
`--netem-seed 31248` to reset the kernel loss generator for each direction.
See the [seeded comparisons](../common-hub-migration-evidence.md#seeded-common-and-hub-benchmarks-2026-12-14)
for repeated measurements and their limits.

For each stream with a netem qdisc, the Hub and 100/10 labs now record
daemon CPU and queue counters with or without a seed. In each direction,
`netem_egress` maps namespace names to the configured loss percentage,
observed packet limit, interface and counter changes. The server egress
carries download data and the client egress carries upload data. Both
also carry reverse traffic. Check `before.egress` and `after.egress`
for instantaneous queue lengths and backlogs. Interfaces without netem
are omitted. A missing measurement is different from zero drops.

The kernel's `drops` count combines injected loss and queue drops.
Use a delay-only control to check for queue pressure. Subtracting the
configured loss percentage cannot identify queue overflows on a lossy
link. See the [delay-only comparison](../common-hub-migration-evidence.md#hub-quic-transport-observations-2026-12-14).

- **Hub v2 speed and impairment results (`tools/benchmark_hub_speed.py`, `work/hub_v2_speed_benchmark.json`, 4 s per TCP direction, isolated Linux netns `hub-bm-srv <-> hub-bm-cli`, release `l2tunneld`, 16/16 PASS)**

| Cell | Layer | Carrier | Engine / FEC | Path Impairment | Avg Ping | Upload | Download |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `l3-tcp-v2-clean` | TUN | `tcp` | `direct` / off | 0% loss, LAN | 0.93 ms | **969.85 Mbps** | **1,159.57 Mbps** |
| `l3-quic-v2-clean` | TUN | `quic` | `swift-fec` / 1/8 (DATAGRAM+BBR) | 0% loss, LAN | 1.34 ms | **821.46 Mbps** | **811.70 Mbps** |
| `l3-quic-legacy-clean` | TUN | `quic` | `legacy` stream (BBR+4 MiB) | 0% loss, LAN | 1.50 ms | 733.95 Mbps | 916.48 Mbps |
| `l2-quic-v2-clean` | TAP | `quic` | `swift-fec` / 1/8 (DATAGRAM+BBR) | 0% loss, LAN | 1.47 ms | 231.27 Mbps | **770.06 Mbps** |
| `l3-quic-like-jumbo-9000` | TUN | `quic-like` | `swift-fec` / 1/8 (9000 B / 1400 B) | 0% loss, LAN | 0.94 ms | **616.33 Mbps** | **676.79 Mbps** |
| `l3-quic-like-v2-clean` | TUN | `quic-like` | `swift-fec` / 1/8 | 0% loss, LAN | 1.03 ms | **483.62 Mbps** | **529.95 Mbps** |
| `l3-openvpn-like-v2-clean` | TUN | `openvpn-like` | `swift-fec` / 1/8 | 0% loss, LAN | 0.94 ms | **487.12 Mbps** | **520.05 Mbps** |
| `l3-quic-like-v2-10pct-loss` | TUN | `quic-like` | `swift-fec` / 1/4 | **10% per-dir loss** | **1.53 ms** | **449.38 Mbps** | **440.05 Mbps** |
| `l3-quic-v2-10pct-loss` | TUN | `quic` | `swift-fec` / 1/4 (DATAGRAM+BBR) | **10% per-dir loss** | **2.91 ms** | **189.04 Mbps** | **261.37 Mbps** |
| `l2-quic-v2-10pct-loss` | TAP | `quic` | `swift-fec` / 1/4 (DATAGRAM+BBR) | **10% per-dir loss** | **2.75 ms** | **170.55 Mbps** | **315.14 Mbps** |
| `l3-quic-legacy-70ms-10pct` | TUN | `quic` | `legacy` stream | **70 ms RTT + 10% loss** | 120.08 ms | 5.52 Mbps | 16.23 Mbps |
| `l3-quic-v2-70ms-10pct` | TUN | `quic` | `swift-fec` / 1/4 (DATAGRAM+BBR) | **70 ms RTT + 10% loss** | 134.28 ms | 6.20 Mbps | 19.85 Mbps |
| `l3-quic-like-70ms-10pct` | TUN | `quic-like` | `swift-fec` / 1/4 | **70 ms RTT + 10% loss** | **70.92 ms** | **36.77 Mbps** | **58.31 Mbps** |

- **Asymmetric `100/10 Mbps, 70 ms RTT, 10% loss/dir` single-stream results (`tools/benchmark_100_10_single_stream.py`, `work/bm100_10_optimized.json`, 6 s per TCP direction, 1 TCP stream per direction, release `l2tunneld`)**
  - **Hub v2 (10/10 cells >= 50% link limit — `56.2–74.4 Mbps` DL, `6.35–7.13 Mbps` UL):**
    - L3 TUN: `quic-like` **56.20 / 7.11 Mbps**, `media-like` **69.06 / 6.96 Mbps**, `tls-like` **69.78 / 7.04 Mbps**, `openvpn-like` **70.50 / 7.13 Mbps**, `raw-packet` **74.40 / 6.35 Mbps**, `quic` (`TunnelBbr` + GSO off + DATAGRAM Swift FEC) **68.86 / 6.82 Mbps**, `tcp` (single-connection raw TCP capsule) **70.29 / 7.13 Mbps**.
    - L2 TAP: `quic-like` **72.97 / 6.97 Mbps**, `quic` **65.61 / 6.87 Mbps**, `tcp` **69.10 / 6.55 Mbps**.
  - **P2P Common L3 TUN (same receipt, 100% connection readiness; single-stream 10% loss stochastic variance noted):** `quic-like` **77.47 / 7.18 Mbps**, `media-like` **78.82 / 7.29 Mbps**, `openvpn-like` **63.49 / 7.66 Mbps**, `raw-packet` **76.27 / 7.50 Mbps**, `tcp` (raw TCP capsule) **76.29 / 7.51 Mbps**; `tls-like` (`17.56 / 7.40 Mbps` in this run vs `64.78 / 7.19 Mbps` in the prior 17-cell run) and `quic` (`41.55 / 7.07 Mbps` in this run vs `72.83 / 6.70 Mbps` in the prior run) exhibited single-stream inner-TCP slow-start variance under 10% Bernoulli loss. Post-change regressions passed: full 176-cell OpenGFW matrix (`work/opengfw_after_100_10/RESULTS.md`, 0 failed, `tcp-google` and `hub-tcp-google` 7/7 survived), 13/13 P2P protocol matrix (`work/protocol_matrix_after_100_10.json/RESULTS.md`, `tcp_tls13_sni_arq` `194.83 Mbps`), Hub v2 speed matrix (`work/hub_v2_speed_after_100_10.json`, all Hub v2 cells + re-verified `l2-quic-legacy-10pct-loss` `538.75 / 505.83 Mbps`), workspace Rust `fmt`/`clippy`/`doc`/`test`, and `x86_64-pc-windows-gnu` cross-check.

- **OpenGFW Hub v2 Carrier Classification & Survival (`work/opengfw_hub_v2_matrix/RESULTS.md` + `work/opengfw_hub_raw_verify/RESULTS.md`, all 10 Hub v2 profiles qualified):**
  - `hub-quic-like`, `hub-media-like`, `hub-tls-like`, and `hub-quic-like-drop-sconf`: unclassified UDP, survive `observe-all`, `block-fet`, `block-openvpn`, `block-wireguard`, `block-quic`, `block-sni-blocklist`, and `gfw-composite` (6/7 active rulesets).
  - `hub-openvpn-like`: classified as genuine `openvpn`, survives non-OpenVPN rulesets and blocked by `block-openvpn`.
  - `hub-tcp-google` & `hub-raw-packet-google`: classified as `tls(sni=google.com); fet(yes=False); trojan(yes=False)`, survive **7/7 (100%)** active rulesets including `allow-only-google-sni` and `gfw-composite`.
  - `hub-quic-google`: classified as genuine `quic(sni=google.com)`, survives `allow-only-google-sni` and `gfw-composite` (6/7).
  - `hub-tcp-blocked` & `hub-quic-blocked`: cleanly blocked on SNI blocklist/allowlist/composite rulesets.

## Common-to-Hub Capability Matrix & Scope Decisions

The table below tracks parity between 1-to-1 Common sessions and Multi-Client
Hub v2 sessions, separating implemented capabilities from intentionally
out-of-scope or deferred design decisions:

| Capability | 1-to-1 Common | Multi-Client Hub v2 | Scope / Notes |
| --- | --- | --- | --- |
| **Outer connections per peer** | Single full-duplex or paired half-duplex (2 directional lanes) | Single full-duplex (default, atomic reconnect/replacement) OR opt-in 2-connection directional pairing (`PAIRED_LANES`, `HubClient::connect_pair`, `--paired-downlink-carrier` / `--paired-downlink-remote`) | Arbitrary multi-connection fan-out (`> 2`), same-direction packet striping across outer flows, and automatic multi-path failover are separate future design decisions and remain out of scope here. |
| **Control & data lane bindings** | Explicit control/data lane reporting | Explicit `HubPeerBindingSnapshot` (`control_lane`, `uplink_data_lane`, `downlink_data_lane`, each with `active`/`interrupted`/`unbound`, carrier, transport channel, remote endpoint) in `HubSnapshot`, `HubClient::lane_binding()`, `hub peers --json`, and `HubStatusSnapshot` | Authoritative control shares Lane 0 (`PairedUplink`) and survives Lane 1 (`PairedDownlink`) interruption. |
| **Per-direction logical MUX** | Independent `send_channels`/`receive_channels` distinct from outer connections | Independent `tx_mux_channels` / `rx_mux_channels` (`1..=16` per direction) with `crc32` or `connection-round-robin` flow mapping (`LOGICAL_MUX_CATALOG`) | Always reported separately from outer connections (`outer_connections` / `lanes.len()` vs `tx_mux_channels` / `rx_mux_channels`). |
| **Live cataloged record-profile switches** | Authenticated `L2SC` epoch/digest/drain-barrier hot switches | Authenticated `RecordSwitchPrepare`/`Ready`/`Commit`/`CommitAck` (`HubClient::switch_record_profile`) across `Direct`, `SwiftArq`, `SwiftFec`, `Aligned`, and `Packed` with a monotonic epoch and SHA-256 target digest | Requires `RECORD_EPOCH_FRAMING`. See [transition limits](#hub-v2-transition-limits). |
| **Independent live send/receive rate budgets** | Local API v5 `RateBudgetSet { send_rate, receive_rate }` | Local API v5 `RateBudgetSet` forwards both `send_rate` and `receive_rate` (`ASYMMETRIC_RATE_BUDGET`), applying independent wire pacers on both client and server | Fails closed (`io::ErrorKind::Unsupported`) for unequal values against legacy peers lacking `ASYMMETRIC_RATE_BUDGET`; equal values remain supported. |
| **Bare-UDP transient send-error recovery** | Bounded same-flow retained-datagram retry, authenticated-rx resumption (`common-flow-recovery.md`) | Bounded same-flow retained-datagram retry on `ConnectionRefused`, `HostUnreachable`, `NetworkUnreachable`, `NetworkDown` in `run_udp_client_session_with_sender` | Retains exact immutable sealed+cover datagram and original deadline without repolling/resealing/recharging; pauses admission until a fresh authenticated same-session datagram arrives. |
| **Observable client exit reason** | Structured terminal reason in service API & CLI | Typed `HubSessionExitReason` / `HubSessionTermination` (`shutdown`, `cancelled`, `idle_timeout`, `device_closed`, `peer_closed`, `io_error`) + `since_last_authenticated_rx_micros`, emitted in one `hub_disconnected` JSON event and mapped to daemon `recovery.rs` & non-zero `Err` when `auto_reconnect = false` | Only intentional `Shutdown` returns `Ok(())`; idle expiry, device closure, peer closure, and I/O failures return typed errors. |
| **TCP-proxy record profiles (`new_proxy*`, fixed & measured TCP proxy)** | Supported via explicit `--profile proxy` (owns split TCP receive-window legs + SOCKS5) | **Intentionally out of scope (not planned)** | Multi-Client Hub is a multi-tenant L2 switch / VXLAN / L3 router preserving end-to-end endpoint TCP congestion and window ownership (TAP and transparent-TUN domains). `HubClientFileConfig::validate()` explicitly rejects `proxy` / `tcp-proxy` / `measured-proxy` / `new_proxy` with an explanatory `InvalidInput` error. Use 1-to-1 Common `--profile proxy` when tunnel-owned split-TCP legs are required. |

## Hub v2 transition limits

The [negotiated capability mask](../../crates/l2tunnel-hub/src/transport_profile.rs)
controls live operations independently of the carrier name. Existing peers can
continue using their original profile. Three additions use existing mask space
without changing the offer or assignment length.

* Bit 15 (`DIRECTIONAL_TUNING`) keeps an independent receive budget when
  LiveTune supplies the unchanged send rate. Set unequal rates through
  RateBudget first. A mixed pair refuses tuning on an asymmetric session.
* Bit 16 (`RECORD_EPOCH_FRAMING`) is required alongside the record catalog
  and in-band control for a live record switch. Epoch 1 retains the original
  Direct and Swift bytes. Beginning at epoch 2, Direct frames and Swift data
  and feedback set bit 7 of the existing tag and insert a big-endian 32-bit
  epoch before the body. The sender reserves the four additional bytes.
  Aligned and Packed retain their existing epoch tags. Management framing
  stays independent. Stale, untagged and out-of-family records are discarded.
* Bit 17 (`SWIFT_DEVICE_MTU`) reserves receive space for the entire Swift
  packet range. Both peers must offer the bit and server policy must allow
  9,000 bytes. Sender admission follows the confirmed device MTU with framing
  headroom. This changes the pipeline limit only. Hub does not resize an
  existing OS interface through this command.
* Bit 6 (`L2CR_CREDIT`) remains decodable. Hub omits it from offers and
  negotiated capabilities until a receiver actually produces processing
  credit and the sender enforces the outstanding window. Configured wire
  budgets remain available.

The daemon and Android list live choices only when every configured lane
can apply them. The current assignment stays visible on a read-only session.
Swift FEC can change repair ratio in place. Swift ARQ keeps repair disabled.
Direct, Aligned and Packed retain their assigned MTU and repair settings.
Rate-only updates remain available. Direct frames tag compression individually.
Changing Swift compression or Aligned/Packed repair requires a negotiated
record transition. Changing outer path MTU requires a new connection.
Local path reduction following a socket error is a separate operation.

During a rolling upgrade, update clients first or keep Swift compression
fixed until both ends support record transitions. The client at `d62e9e2`
installs the new prefix before confirmation and ignores a refusal. A receiver
that sees an authenticated in-place prefix change now ends the session.
Reconnect with the desired setting. An older UDP client may report a
timeout and a QUIC client may report a dropped reply. The receiver cannot
retroactively protect records that arrived ahead of the change request.

For paired Swift FEC sessions, upgrade the client first. When the two
negotiated path MTUs differ, the current client rejects a single tuning
request that would overwrite one of them. Reconnect with a common supported
path MTU before tuning both lanes together. In the [UDP and QUIC loopback
checks](../common-hub-migration-evidence.md#hub-client-interoperability-2026-12-13)
the client at `d62e9e2` reported FEC 1/8 on both lanes after a new server
accepted only the primary change. The downlink retained 1/4 and its original
MTU. An older client's success message cannot confirm paired convergence.

The [switch owner](../../crates/l2tunnel-runtime/src/hub/session_pipeline/record_switch.rs)
holds new input on both sides and waits for local queues, reassembly and record
engines to drain. Preparation expires after four seconds. Retries do not reset
the original deadline. An unconfirmed COMMIT requires fresh authentication.
Up to 64 authenticated next-epoch frames may wait for the matching COMMIT_ACK.
Excess frames count as receive drops. This barrier covers the pipeline.
Completion at every physical socket and native device remains unqualified.

### Atomic paired updates

Both directional lanes must negotiate `ATOMIC_PAIR` (bit 18) and
in-band control. This covers rate budgets, FEC and MTU tuning, and record
epochs. A new client refuses a paired mutation before queueing if either
lane lacks support. Older clients still use their existing protocol.
Upgrade both endpoints to obtain the guarantee.

The [client owner](../../crates/l2tunnel-runtime/src/hub/client_operations.rs)
reserves both queues, keeps the previous view visible and retains the
operation lock through both replies, including when a caller leaves.
[Control kind 17](../../crates/l2tunnel-hub/src/control/paired.rs) carries
a nonzero pair serial, epoch, typed change and lane-specific digest.
The digest binds the lane role, transaction and negotiated configuration.
The two lanes can have different carrier geometry.

1. Each pipeline validates and stages the proposal. New input waits in
   the bounded hold queue while existing records drain. READY includes
   the effective grant after server quota limits.
2. The client releases COMMIT only after both lanes confirm the same
   change and epoch. The [server decision](../../crates/l2tunnel-runtime/src/hub/session_pipeline/paired.rs)
   belongs to the two active lane generations for this peer. It requires
   distinct, matching COMMIT votes. The second vote commits the pair.
3. APPLIED on either authenticated lane proves the server's shared
   decision. The client commits both local targets and reports success
   after both workers finish. A duplicate COMMIT replays the cached
   decision. Settings and record epochs never roll back.

Each reservation has a four-second deadline. Retries reuse the same
identity without extending it. A refusal, expired reservation or lane
replacement before a decision withdraws the outstanding votes. Input
resumes with the old settings. If the client already released COMMIT and
cannot establish the result, it closes both lanes for fresh authentication.
It never keeps a potentially divergent uplink active.

Atomicity covers the paired profile decision in a live session. Each
worker installs the chosen state before its next data operation. The
network can delay delivery of that decision to the client. The protocol
has no crash-persistent transaction log and makes no claim of synchronized
wall-clock delivery or physical device completion. See the [local evidence](../common-hub-migration-evidence.md#atomic-paired-updates-and-common-reconciliation-2026-12-16).

## Common-to-Hub Parity Checklist

- [x] [HUB-PAR-01] Support opt-in two-connection directional pairing (`PairedUplink` + `PairedDownlink`) for one logical Hub peer while preserving single-connection atomic reconnect/replacement and fail-closed refusal when disabled. Evidence: [Hub protocol tests](../../crates/l2tunnel-hub/src/lib.rs), [paired two-connection loopback test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_paired_two_connections_directional_data_and_single_reconnect_preservation`).
- [x] [HUB-PAR-02] Expose explicit control, uplink-data, and downlink-data lane bindings (`active`/`interrupted`/`unbound`, carrier, transport channel, remote endpoint) in peer inspection and prove control survival when downlink is interrupted. Evidence: [lane binding & control-survival loopback test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_lane_bindings_inspection_and_control_survives_downlink_interruption`), [Local API v5 daemon test](../../crates/l2tunnel-client-core/src/hub_config.rs) (`daemon_local_api_v5_asymmetric_rate_budget_directional_mux_and_paired_bindings`).
- [x] [HUB-PAR-03] Support per-direction logical MUX channels (`1..=16`, distinct from outer connections in config and status) and live authenticated epoch/digest/drain-barrier record-profile switches across `Direct`, `SwiftArq`, `SwiftFec`, `Aligned`, and `Packed` with payload delivery verified after every transition. Evidence: [pipeline transition unit test](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs) (`asymmetric_rate_budget_and_record_family_transitions_with_directional_mux`), [live record-switch loopback test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_directional_logical_mux_and_live_record_profile_transitions`).
- [x] [HUB-PAR-04] Forward independent `send_rate` and `receive_rate` budgets in Local API v5 `RateBudgetSet` for Hub, enforce independent wire pacers on both peers when `ASYMMETRIC_RATE_BUDGET` is negotiated, and fail closed (`Unsupported`) for unequal budgets against legacy peers. Evidence: [asymmetric budget loopback test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_asymmetric_rate_budget_and_legacy_peer_refusal`), [Local API v5 asymmetric budget test](../../crates/l2tunnel-client-core/src/hub_config.rs) (`daemon_local_api_v5_asymmetric_rate_budget_directional_mux_and_paired_bindings`).
- [x] [HUB-PAR-05] Implement bounded same-flow bare-UDP transient send-error recovery retaining the exact immutable sealed+cover datagram and original deadline without repolling/resealing/recharging, pausing admission until fresh authenticated inbound traffic arrives. Evidence: [transient UDP send-error recovery test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_udp_same_flow_recovery_after_transient_send_error`).
- [x] [HUB-PAR-06] Propagate typed `HubSessionExitReason` / `HubSessionTermination` from all Hub runners into daemon status/recovery and `hub-connect`, emitting one terminal `hub_disconnected` JSON event and returning non-zero errors for non-intentional exits when `auto_reconnect = false`. Evidence: [runtime exit-reason test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_client_observable_exit_reasons_idle_peer_and_shutdown`), [CLI/driver exit-reason test](../../crates/l2tunnel-client-core/src/hub_config.rs) (`drive_hub_client_session_exit_reasons_and_proxy_scope_validation`), [signal handling and device totals](../common-hub-migration-evidence.md#standalone-hub-attachment-counts-2026-12-14).
- [x] [HUB-PAR-07] Document the Common-to-Hub capability matrix, explicitly recording that Common fixed/measured TCP-proxy record profiles (`new_proxy*`) are intentionally out of scope for Multi-Client Hub and rejected explicitly in Hub config validation. Evidence: [Common-to-Hub capability matrix](multi-client-hub.md#common-to-hub-capability-matrix--scope-decisions), [config scope rejection test](../../crates/l2tunnel-client-core/src/hub_config.rs) (`drive_hub_client_session_exit_reasons_and_proxy_scope_validation`).

