# Transport Carrier Hardening (Pure-Rust)

Status: Phases 1–6 and field-fix follow-ups implemented and Linux-lab verified
across both 1-to-1 Common and Multi-Client Hub v2 using 100% pure Rust
(`rustls 0.23.45`, `quinn 0.11.11`, `h2 0.4.19`, `ring 0.17.14`, `chacha20 0.10.2`)
with zero `unsafe` and zero new external crates (`CH-01..CH-14`, `CH-16..CH-30`
closed). External WAN ISP measurements and physical Windows/Android field
qualification remain open (`CH-15`).

## Design goals

The transport-hardening controls strengthen protocol hygiene, replay resistance,
and middlebox compatibility across UDP, TCP/TLS, QUIC, and HTTPS carriers:

- **Uniform-entropy UDP framing:** Avoid static plaintext prefixes (`L2H2`),
  constant handshake sizes, and unauthenticated response oracles on UDP listeners.
- **QUIC wire flexibility & HTTP/3 compatibility:** Support optional non-QUIC
  initial prelude datagrams, client `sport <= dport` source port selection,
  full-packet keyed ChaCha20 XOR masking (`KeyedObfs`), and minimal RFC 9114
  HTTP/3 (`h3` ALPN) framing with bounded HTTP responses for unauthenticated
  clients.
- **Replay resistance & bounded unauthenticated HTTP handling:** Reject
  immediate, cross-IP/cross-port, and long-delayed UDP handshake replays with
  zero response bytes; serve standard bounded HTTP/1.1, HTTP/2, or HTTP/3
  responses (static or upstream HTTP reverse proxy) to unauthenticated requests
  without emitting tunnel challenges.
- **TLS `ClientHello` record splitting:** Optionally split the first outbound
  TLS 1.3 `ClientHello` record across the SNI extension midpoint into valid
  RFC 8446 §5.1 `0x16` handshake records while keeping TLS cryptographic
  verification unchanged.

## External ECH fronting note

Until `rustls` ships server-side Encrypted Client Hello (ECH), operators who
require ECH on TCP/TLS or HTTPS/H2 can terminate ECH on an external fronting
reverse proxy (e.g., Caddy or Go `crypto/tls` with ECH enabled) forwarding
HTTP/2 or TCP traffic to `l2tunneld` (`https_bind` / `tcp_bind`). Native pure-
Rust server-side ECH will be adopted directly once `rustls` adds support.

## Hardening controls implemented

1. **UDP anti-replay & TCP raw-capsule opt-out (`CH-01..CH-03`):**
   - Timestamped `HelloV2` (`frame[2] == 5`) with big-endian UTC `wall_time_secs`
     and bounded `±120 s` default skew window + deduplication ring in
     `l2tunnel-udp-control`, automatically enabled on dynamic-client Common
     `ServerAdmission` and configurable via `--udp-replay-window-secs`.
   - Hub v2 `HUB_CLIENT_OFFER_VERSION_V2` (52 B) carrying UTC timestamp +
     8-byte handshake salt, bounded `SeenM1Cache`, and strict `remote_addr == src_addr`
     enforcement on all 4 Hub UDP replay caches (blocking cross-IP/cross-port replays).
   - Explicit `TcpRawCapsuleMode { Auto, On, Off }` (`--tcp-raw-capsule`) on
     both Common and Hub v2 `tcp`, plus 25 B padded arming probes (30 B TLS
     Application Data record, strictly `>= 22 B` TLS 1.3 minimum) while
     retaining backward compatibility with legacy 4 B probes.
2. **Full-packet obfuscated UDP carrier (`udp-obfs`, `CH-04..CH-05`):**
   - Pure-Rust `UdpObfs` (`l2tunnel-security::udp_obfs`): per-datagram 8-byte
     random salt -> HKDF-SHA256 key+nonce -> ChaCha20 XOR stream over the entire
     UDP payload, rejecting all-zero PSKs.
   - Wired on Hub v2 (`udp_obfs_bind`, `udp_obfs_key`, `HubClientCarrier::UdpObfs`,
     zero cleartext `L2H2`, `0..=64 B` random handshake tail padding) and Common
     (`--carrier udp-obfs --obfs-key|--obfs-key-file` via `UdpBacking`).
   - Common native and TCP-proxy sessions now retain the same UDP wrapper
     after membership. At `c61e580` the proxy discarded it. A mixed-version
     proxy pair may therefore complete setup and then disagree on the first
     record. Until that pairing is qualified, upgrade both proxy endpoints
     together. The [handoff regression](../../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/proxy_guards.rs)
     covers established records on Linux loopback.
   - Common charges the local sender eight extra bytes per wrapped UDP
     datagram, including each fragment and both reserved control packets.
     Setup rejects a catalog if any target burst cannot fund the largest
     group plus control. The negotiated record sizes and receiver credit
     stay unchanged. Allow eight extra bytes per datagram when choosing
     a path MTU. Admission counts reservations even before socket acceptance.
     Socket counters report completed local writes. Neither measures
     delivery at the peer.
3. **Genuine QUIC hardening & RFC 7983 STUN multiplexing (`CH-06..CH-08`, `CH-20..CH-21`):**
   - Pure `#![no_std]`, zero-`unsafe` RFC 8489 STUN Binding codec
     (`l2tunnel-cover::stun`): `0x0001` Binding Request, `0x0101` Binding
     Response, `0x0020` `XOR-MAPPED-ADDRESS` (IPv4/IPv6), `0x0026` `PADDING`,
     `0x8026` comprehension-optional payload attribute, `0x8028` IEEE 802.3
     CRC-32 `FINGERPRINT` (XOR `0x5354554E`), and RFC 7983 `is_stun_packet`.
   - Pure-Rust `DefenseUdpSocket` (`quinn::AsyncUdpSocket`) supporting
     `QuicWireDefense::Standard`, `DummyPrelude` (clearing top 2 header bits
     `0xC0`), `KeyedObfs` (full-packet ChaCha20 XOR, `-8 B` MTU reserve),
     `StunPrelude` (`stun-prelude`: bounded pre-connect `0x0001 -> 0x0101`
     exchange on the same UDP socket before QUIC Initial #1, reverse check
     replies, and 25 s RFC 7675 consent refreshes), `StunCover` (`stun`:
     per-datagram RFC 8489 framing with paired per-peer bounded transaction ID
     queues and `-59 B` max MTU reserve), and backward-compatible server
     `StunAuto` (`stun-auto`: concurrently serves legacy `Standard`,
     `StunPrelude`, and `StunCover` clients on one UDP listener; `hub add-peer`
     defaults clients to `stun-prelude`). Non-standard demux modes set
     `grease_quic_bit(false)` on `EndpointConfig` so RFC 7983 high-bit
     separation has 0% false-positive drops on 1-RTT Short Headers, while
     preserving `TunnelBbr`, `TransportTuning`, raw `DATAGRAM`, and connection
     migration.
   - Client `sport <= dport` socket bind policy (`bind_client_udp_for_remote` /
     `--quic-prefer-low-sport`).
   - Minimal pure-Rust RFC 9114 HTTP/3 framing (`QuicDisguise::Http3Masquerade`,
     `h3` ALPN, RFC 9114 `SETTINGS` with `H3_DATAGRAM = 1`, `ChannelTransport::QuicH3`
     domain-separated Bearer pre-proof, genuine HTTP/3 `404` fallback + `H3_NO_ERROR`
     close on unauthenticated requests, adaptive QUIC Retry under load, standard
     stream limits).
4. **Genuine HTTPS / HTTP/2 carrier & ClientHello record splitting (`CH-09..CH-10`):**
   - `l2tunnel_auth::fragment::FragmentingIo<S>`: splits ONLY the first outbound
     TLS `ClientHello` across the SNI hostname midpoint into 3 valid RFC 8446
     `0x16` records, then zero-copy passthrough. Also coalesced `l2tunnel-auth`
     `write_frame` into a single `write_all`.
   - `l2tunnel-https` extended with `ClientTls::from_der_roots_with_policy`
     (named SNI + SHA-256 leaf pin + optional `ClientHello` record splitting),
     configurable `h2` windows (`65535..=16 MiB`), `DecoyPolicy::{Static, UpstreamHttp}`
     with HTTP/1.1 & HTTP/2 fallback responses, and `H2Stream` (`AsyncRead + AsyncWrite`
     with a dedicated Tokio `h2` connection driver task eliminating `tokio::io::split`
     waker contention).
   - Wired end-to-end as `--carrier https` in Common (`retained_tls::Link::full_https`,
     `maintained::Kind::HttpsH2`, strictly zero raw TCP capsule) and Hub v2
     (`https_bind`, `HubClientCarrier::HttpsH2`).
5. **CLI, Local API v5, Share URIs, Desktop & Android sync (`CH-11..CH-12`):**
   - All new options exposed cleanly across `l2tunneld`, `l2tunnelctl`,
     `HubServerFileConfig`/`HubClientFileConfig` (all `#[serde(default)]` for
     backward compatibility), `l2tunnel://v1/hub-connect` share URIs, Desktop UI,
     Android native/Kotlin codecs, and `carrier_posture_warnings` in Local API v5.
6. **Direct UDP `stun-like` cover, Linux `IP_MTU` clamping, default plan memory & wizard carriers (`CH-22..CH-24`):**
   - `Appearance::StunLike` (`STUN_OVERHEAD = 35`, `32..=35 B` 4-byte-aligned
     overhead, `ActiveCarrier::StunLike`, `CarrierTarget::UdpStunLike`) across
     `l2tunnel-cover`, Hub v2 shared UDP demux (8-byte CID in `txid[0..8]`, bare
     fingerprinted `0x0001 -> 0x0101` probe responses, and best-effort 1-RTT
     client probe on connect), Common UDP/bootstrap accounting, live UDP cover
     switching, Share URIs, Desktop UI, and Android cover/carrier allowlists.
   - Linux `IP_MTU` / `IPV6_MTU` socket querying (`query_socket_ip_mtu`) and
     zero-packet IPv4 route MTU probing (`probe_ipv4_route_mtu`) in
     `l2tunnel-platform-linux` automatically clamp negotiated `path_mtu` on Hub
     `tcp` raw capsule, Hub `raw-packet` (replacing hardcoded `1400` in
     userspace TCP bootstrap), and Hub direct UDP carriers, add reactive
     `EMSGSIZE` clamping in `run_fake_tcp_packet_session`, and automatically
     decline Common `retained_tls_capsule` when unfragmented records exceed
     observed `IP_MTU`.
   - Reduced the bundled default Common Swift plan from `16 × 4,096` sources
     (`retained_bytes` 1.12 GiB) to `4 × 512` sources (`retained_bytes` 64 MiB,
     preserving the 1 Gbps rate ceiling and scaling up automatically for jumbo
     `> 1500` MTU tuning), lowering live `l2tunneld` `RssAnon` to
     `17.86–21.83 MiB`.
   - Extended `l2tunnelctl wizard init` and `ShareProfile` import with native
     `stun-like`, `https`, and `raw-packet` support, IPv4 `path_mtu` floor down
     to `576` (`1280` for IPv6), per-carrier Swift datagram overhead tuning,
     and concrete direct-UDP default `server_bind`.

## Checklist

- [x] [CH-01] Implement timestamped `HelloV2` anti-replay (`±120 s` default) and `SeenM1Cache` + strict `remote_addr == src_addr` replay cache binding across Common UDP and Hub v2 UDP. Evidence: [l2tunnel-udp-control gate](../../crates/l2tunnel-udp-control/src/gate.rs), [Hub replay tests](../../crates/l2tunnel-runtime/src/hub/tests.rs) (12/12 `l2tunnel-udp-control` tests and `hub_udp_blocks_cross_ip_replay_stale_m1_timestamp_and_honors_capsule_off` passing).
- [x] [CH-02] Implement explicit `TcpRawCapsuleMode { Auto, On, Off }` opt-out and pad `retained_tls_capsule` arming probes to 25 B (`>= 22 B` TLS 1.3 minimum) with legacy 4 B backward compatibility. Evidence: [Hub transport profile](../../crates/l2tunnel-hub/src/transport_profile.rs), [retained TLS capsule](../../crates/l2tunnel-runtime/src/retained_tls_capsule.rs).
- [x] [CH-03] Coalesce `l2tunnel-auth` `write_frame` writes and implement pure-Rust `FragmentingIo<S>` splitting the outbound TLS `ClientHello` across the SNI midpoint. Evidence: [fragmentation wrapper](../../crates/l2tunnel-auth/src/fragment.rs), [auth library](../../crates/l2tunnel-auth/src/lib.rs) (21/21 `l2tunnel-auth` tests passing).
- [x] [CH-04] Implement pure-Rust `UdpObfs` (8-byte salt + HKDF-SHA256 + ChaCha20 XOR, rejecting zero PSK) in `l2tunnel-security`. Evidence: [udp_obfs module](../../crates/l2tunnel-security/src/udp_obfs.rs) (unit tests and strict Clippy passing).
- [x] [CH-05] Wire `udp-obfs` end-to-end in Hub v2 (`obfs_carrier.rs`, zero cleartext `L2H2`, random handshake tail pad) and Common (`UdpBacking` in `establish.rs`/`member.rs`/`transport/carrier.rs`/`transport.rs`). Evidence: [Hub obfs carrier](../../crates/l2tunnel-runtime/src/hub/obfs_carrier.rs), [Hub obfs live test](../../crates/l2tunnel-runtime/src/hub/tests.rs) (`hub_udp_obfs_masks_wire_drops_active_probes_and_forwards_packets` passing).
- [x] [CH-06] Implement pure-Rust `DefenseUdpSocket` (`quinn::AsyncUdpSocket`) with `DummyPrelude` (`grease_quic_bit(false)`), `KeyedObfs` (ChaCha20 XOR, `-8 B` MTU reserve), and `bind_client_udp_for_remote` (`sport <= dport`). Evidence: [QUIC obfs socket](../../crates/l2tunnel-quic/src/obfs_socket.rs), [QUIC owned endpoint](../../crates/l2tunnel-quic/src/owned_endpoint.rs), [QUIC tests](../../crates/l2tunnel-quic/src/tests.rs) (29/29 `l2tunnel-quic` tests passing).
- [x] [CH-07] Implement pure-Rust RFC 9114 HTTP/3 framing (`h3` ALPN, `SETTINGS` with `H3_DATAGRAM = 1`, `ChannelTransport::QuicH3` Bearer pre-proof, `404` fallback + `H3_NO_ERROR` close, adaptive QUIC Retry, standard stream limits). Evidence: [H3 masquerade](../../crates/l2tunnel-quic/src/h3_masquerade.rs), [QUIC H3 auth domain](../../crates/l2tunnel-auth/src/https_request.rs) (`quic_http3_masquerade_authenticates_members_and_serves_404_decoy_to_probes` passing).
- [x] [CH-08] Preserve `TunnelBbr`, `TransportTuning`, raw `DATAGRAM`, and `allow_migration` across all QUIC wire-defense and HTTP/3 modes. Evidence: [QUIC config](../../crates/l2tunnel-quic/src/config.rs), [QUIC owned endpoint](../../crates/l2tunnel-quic/src/owned_endpoint.rs).
- [x] [CH-09] Extend `l2tunnel-https` with named SNI + leaf pin + optional ClientHello record splitting, configurable `h2` flow-control windows, `DecoyPolicy::{Static, UpstreamHttp}` (HTTP/1.1 & HTTP/2), and dedicated-driver `H2Stream`. Evidence: [HTTPS carrier](../../crates/l2tunnel-https/src/lib.rs), [HTTPS setup](../../crates/l2tunnel-https/src/setup.rs) (17/17 `l2tunnel-https` tests passing).
- [x] [CH-10] Wire `https` carrier end-to-end in Common (`retained_tls::Link::full_https`, `maintained::Kind::HttpsH2`, zero raw TCP capsule) and Hub v2 (`HubClientCarrier::HttpsH2`, `handle_https_client`). Evidence: [Hub HTTPS test](../../crates/l2tunnel-runtime/src/hub/tests.rs), [maintained HTTPS](../../crates/l2tunnel-runtime/src/retained_tls.rs) (35/35 runtime tests passing).
- [x] [CH-11] Expose all hardened carriers (`udp-obfs`, `https`, hardened `quic`, `tcp` capsule-off & record splitting) and `carrier_posture_warnings` across CLI, Local API v5, Hub configs, Share URIs, Desktop UI, and Android codecs with passing workspace checks. Evidence: [Hub config](../../crates/l2tunnel-client-core/src/hub_config.rs), [Share URI](../../crates/l2tunnel-client-core/src/local/share_uri.rs), [Desktop UI](../../crates/l2tunnel-desktop-ui/src/profile_fields.rs), [Android codec](../../clients/android/app/src/main/java/dev/l2tunnel/android/ShareUri.kt) (`cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings` 0 warnings; `l2tunnel-client-core` & `l2tunnel-desktop-ui` tests passing).
- [x] [CH-12] Pass workspace formatting, strict Clippy `-D warnings`, `--offline --locked` Rust tests, warning-denied rustdoc, checklist validator, golden vectors, external CLI probe, and Python tools unittests. Evidence: [workspace check runner](../../tools/check.py), [checklist validator](../../tools/check_checklists.py): `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline --locked`, `cargo test --workspace --all-features --offline --locked`, `common_cli_process_probe`, `python3 tools/check_checklists.py`, and `646/646` `tools/test_*.py` unittests passed (note: `tools/check_simulator.py --check-dependencies` requires `aioquic` in system Python; `simulator/` was untouched and `1771` non-`aioquic` simulator tests passed).
- [x] [CH-13] Expand the isolated packet-inspection lab harness with `allowed.example` control, blocked-SNI controls, hardened carrier profiles (`udp-obfs`, `quic-h3-prelude`, `quic-obfs`, `https`, `https-fragmented-blocked-sni`, `tcp-no-capsule`), and `--run-active-probes`. Evidence: [lab harness](../../tools/opengfw_lab.py), [lab unit tests](../../tools/test_opengfw_lab.py) (13/13 unprivileged tests passing).
- [x] [CH-14] Rebuild release `l2tunneld`/`l2tunnelctl` and capture isolated Linux packet-inspection + probe regression receipt and speed regression receipt with zero failed cells, zero probe leaks, and zero leaked namespaces. Evidence: release `l2tunneld` SHA-256 `398e3118e9499ee646bf847a61ae2937eecec7580f46c7f87b924ea56821eb78`; [288-cell matrix + 5-probe report](../../work/opengfw-carrier-hardening/RESULTS.md) (`288/288` cells executed, `0` failed, `36/36` `observe-all`, `5/5` probe scenarios `PASS`); [Common 13-cell speed receipt](../../work/bench-carrier-hardening/RESULTS.md) (`13/13` PASS, `440.37 Mbps` jumbo 9000/1400) and [Hub v2 16-cell speed receipt](../../work/bench-carrier-hardening/hub_speed.json) (`16/16` PASS, `1274.07 Mbps` TCP DL, `515.25 Mbps` 10%-loss UDP FEC); `ip netns list` confirmed zero leaked namespaces.
- [ ] [CH-15] Conduct controlled external WAN ISP measurements and physical Windows/Android field qualification across hardened carriers (external field gate; remains open in local Linux lab).
- [x] [CH-16] Fix Common single-path TCP `ClientHello` record splitting with `tcp_raw_capsule=auto|on` and asymmetric capsule peer combinations (`decline`, `passive_server_decline`, `on_peer_final_without_signal`), and switch default `tcp_raw_capsule` to `off` (explicit opt-in `auto|on`) across Hub v2, Common, Share URIs, and lab defaults. Evidence: [retained TLS capsule](../../crates/l2tunnel-runtime/src/retained_tls_capsule.rs), [retained TLS](../../crates/l2tunnel-runtime/src/retained_tls.rs), [maintained owner](../../crates/l2tunnel-client-core/src/service/owner/common/maintained.rs), [Hub transport profile](../../crates/l2tunnel-hub/src/transport_profile.rs) (`retained_tls::capsule::tests` 2/2 passing; `l2tunnel-hub` default-off + opt-in negotiation test passing; 7/7 isolated Linux netns TCP split/capsule/asymmetric 64 KiB echo checks passing).
- [x] [CH-17] Enable port-preserving DNAT and dynamic-client SNAT compatibility across Common `https`, `tcp`, `quic`, `raw-packet`, and `wizard init` (`--server` vs `--server-bind`) by binding IP address family rather than mutable L3/L4 addresses in shared cross-wire digests while retaining full observed-endpoint return-path cookie binding. Evidence: [UDP control lib](../../crates/l2tunnel-udp-control/src/lib.rs), [UDP control gate](../../crates/l2tunnel-udp-control/src/gate.rs), [UDP control engine](../../crates/l2tunnel-udp-control/src/control.rs), [maintained profile](../../crates/l2tunnel-client-core/src/secure_udp/common_transaction_profile_maintained.rs), [wizard](../../crates/l2tunnel-client-core/src/local/wizard.rs) (`dnat_translated_server_address_completes_gate_and_control_exchange` and `wizard_separates_dnat_server_bind_and_public_endpoint_in_maintained_policy` passing; 9/9 isolated 3-namespace DNAT and DNAT+SNAT 64 KiB echo checks passing across `https`, `tcp`, `quic`, and `raw-packet`).
- [x] [CH-18] Tune Hub v2 QUIC congestion control (`TunnelBbr`) and adaptive Swift FEC for rate-policed low-RTT links (500 us BDP RTT floor, isolated baseline random-loss tracking preventing `1/(1-p)` policer runaway, 16 KiB LAN / 64 KiB WAN minimum cwnd, 8 ms Swift `min_rto_micros`, `0/8` default QUIC FEC floor with fast loss-driven ramp and low-RTT startup hysteresis) while preserving wire compatibility and `100/10 Mbps 70 ms 10%` WAN performance. Evidence: [TunnelBbr](../../crates/l2tunnel-quic/src/tunnel_bbr.rs), [Hub session pipeline](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs), [Hub transport profile](../../crates/l2tunnel-hub/src/transport_profile.rs) (31/31 `l2tunnel-quic` tests including policed-LAN and post-ACK WAN recovery unit tests passing; 100 Mbps ingress-policer LAN `swift-fec` improved from `15.2/7.5` to `61.0/77.9 Mbps` TUN and `7.1/8.4` to `65.1/70.4 Mbps` TAP, `swift-arq` `82.2/90.2 Mbps`; `100/10 Mbps 70 ms 10%` single-stream QUIC benchmark 12/12 PASS across 2 consecutive runs: `hub-l3-quic` `69.8/7.2` and `61.5/7.2 Mbps`, `hub-l2-quic` `59.0/6.9` and `68.1/7.3 Mbps`, `p2p-l3-quic` `58.2/6.6` and `57.2/7.2 Mbps`).
- [x] [CH-19] Re-verify release `l2tunneld`/`l2tunnelctl` across workspace checks, isolated speed regression matrices, and the 288-cell packet-inspection + 5-probe matrix with zero leaked namespaces. Evidence: release `l2tunneld` SHA-256 `93ac4031ef9a6608845db6ff7415af4f8c7aeeeff8c7724193b91b1d5d845882`; `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline --locked`, workspace tests, and Python lab tests passing; [Common 13-cell speed receipt](../../work/bench-field-fixes-20261204/RESULTS.md) (`13/13` PASS, `448.53 Mbps` jumbo 9000/1400) and [Hub v2 16-cell speed receipt](../../work/bench-field-fixes-20261204/hub_speed.json) (`16/16` PASS, `1329.04 Mbps` TCP DL, `483.59 Mbps` QUIC clean DL, `58.16 Mbps` QUIC 70 ms 10% DL); [288-cell matrix + 5-probe report](../../work/packet-lab-field-fixes-20261204/RESULTS.md) (`5/5` probes PASS; 2 transient timeout cells re-verified `4/4` clean in [recheck report](../../work/packet-lab-field-fixes-20261204-recheck/RESULTS.md)); `ip netns list` confirmed zero leaked lab namespaces.
- [x] [CH-20] Implement a pure `#![no_std]` zero-`unsafe` RFC 8489 STUN Binding codec (`0x0001`/`0x0101`, `XOR-MAPPED-ADDRESS` IPv4/IPv6, RFC 5780 `PADDING` `0x0026`, comprehension-optional `0x8026`, IEEE CRC-32 `FINGERPRINT` `0x8028`, RFC 7983 `is_stun_packet`) in `l2tunnel-cover::stun`. Evidence: [STUN codec](../../crates/l2tunnel-cover/src/stun.rs) (`cargo test -p l2tunnel-cover`: 28/28 tests passing, including RFC 5769 §2.2/§2.3 IPv4 and IPv6 vectors).
- [x] [CH-21] Add RFC 7983 QUIC/STUN socket multiplexing modes (`stun-prelude`, `stun`, and backward-compatible server `stun-auto` with `grease_quic_bit(false)`, bounded pre-connect `0x0001`/`0x0101` exchange, RFC 7675 consent refresh, paired transaction IDs, and `-59 B` max MTU reserve for `stun`/`stun-auto`) across `l2tunnel-quic`, Hub v2 (`hub add-peer` defaults `stun-auto` server to `stun-prelude` client), Common CLI, and Desktop UI. Evidence: [QUIC obfs socket](../../crates/l2tunnel-quic/src/obfs_socket.rs), [QUIC owned endpoint](../../crates/l2tunnel-quic/src/owned_endpoint.rs), [QUIC tests](../../crates/l2tunnel-quic/src/tests.rs) (3/3 new loopback integration tests passing), and [netns receipt](../../work/bench-stun-pmtu-20261207/stun_pmtu_rss.json) (`hub_quic_stun_auto_mixed` concurrent `standard`, `stun-prelude`, and `stun` clients passing on one UDP listener).
- [x] [CH-22] Add direct UDP `stun-like` cover (`Appearance::StunLike`, `ActiveCarrier::StunLike`, `CarrierTarget::UdpStunLike`) across `l2tunnel-cover`, Hub v2 (including shared UDP demux and best-effort 1-RTT bare RFC 8489 probe on connect), Common UDP/bootstrap accounting, live UDP cover switching, Share URIs, and Desktop UI. Evidence: [cover codec](../../crates/l2tunnel-cover/src/lib.rs), [Hub runtime](../../crates/l2tunnel-runtime/src/hub/mod.rs), [Hub tests](../../crates/l2tunnel-runtime/src/hub/tests.rs) (10/10 passing including live `tls-like -> stun-like` switch), and [netns receipt](../../work/bench-stun-pmtu-20261207/stun_pmtu_rss.json) (`hub_udp_stun_like_mtu1200` and `common_wizard_stun_like_mtu1200` passing).
- [x] [CH-23] Add Linux `IP_MTU` socket/route probing (`query_socket_ip_mtu`, `probe_ipv4_route_mtu`) and automatic path MTU clamping across Hub `tcp` raw capsule, Hub `raw-packet` userspace TCP bootstrap and packet phase, Hub direct UDP carriers, reactive `EMSGSIZE` clamping in `run_fake_tcp_packet_session`, and automatic raw-capsule decline in Common `retained_tls_capsule`. Evidence: [Linux platform adapter](../../crates/l2tunnel-platform-linux/src/lib.rs) (6/6 tests), [retained TLS capsule](../../crates/l2tunnel-runtime/src/retained_tls_capsule.rs), [Hub raw listener](../../crates/l2tunnel-runtime/src/hub/raw_listener.rs), and [netns receipt](../../work/bench-stun-pmtu-20261207/stun_pmtu_rss.json) (`hub_raw_packet_mtu1200`, `hub_tcp_capsule_on_mtu1200`, `common_tcp_capsule_on_mtu1200_fallback` passing with zero `EMSGSIZE`).
- [x] [CH-24] Reduce bundled default Common plan baseline memory from 16 Swift channels × 4,096 sources (`retained_bytes` 1.12 GiB) to 4 × 512 (`retained_bytes` 64 MiB, 1 Gbps rate ceiling preserved), add native `stun-like`, `https`, and `raw-packet` support (plus carrier-specific overhead tuning and concrete default UDP `server_bind`) to `wizard init` and `ShareProfile` import, and verify full regressions. Evidence: [default Common plan](../../crates/l2tunnel-client-core/resources/default_common_plan.json), [wizard](../../crates/l2tunnel-client-core/src/local/wizard.rs), [share URI](../../crates/l2tunnel-client-core/src/local/share_uri.rs); release `l2tunneld` SHA-256 `575c4160207e9280f2b49aa3009ebb1d0ffc2daaceac7dce03f1dd05347ede4c`, `l2tunnelctl` `fc514c854cc883d1e4579ccc517213f5fc6d919c6cf11ee48119915a99f8b234`; [13-cell speed receipt](../../work/bench-stun-pmtu-20261207/RESULTS.md) (`13/13` PASS, `477.36 Mbps` jumbo 9000/1400), [8-case netns & RSS receipt](../../work/bench-stun-pmtu-20261207/stun_pmtu_rss.json) (`8/8` PASS, live `RssAnon` `17.86–21.83 MiB`), [288-cell matrix + 5-probe receipt](../../work/packet-lab-stun-pmtu-20261207/RESULTS.md) (`288/288` executed, `0` failed, `36/36` `observe-all`, `5/5` probes PASS, zero leaked namespaces).
- [x] [CH-25] Fix Hub `raw-packet` stateful NAT compatibility and lossy `S_CONF` handoff: use a temporary `l2tunnel_raw_tcp::Config.receive_bytes` of `4 MiB` on the Linux Hub client and `2 MiB` on Android and the server so `SYN`/`SYN-ACK` negotiate RFC 7323 window scaling (`wscale >= 5`), emit authenticated-RX-gated 40-byte RFC 793 bare TCP `ACK` packets (`encode_fake_tcp_ack`, `>= 16 KiB` or `>= 20 ms` unacked delta, backward-compatible with `v0.3.0–v0.3.3`), track RFC 1982 monotonic wrapping-max `seq`/`ack`/`peer_acked_seq`, keep the server userspace TCP driver alive up to `4 s` until `S_CONF` is transmitted and ACKed, and emit one redundant bare `ACK` on client handoff. Evidence: [Hub raw listener](../../crates/l2tunnel-runtime/src/hub/raw_listener.rs), [Hub raw carrier](../../crates/l2tunnel-runtime/src/hub/raw_carrier.rs), [Hub session runner](../../crates/l2tunnel-runtime/src/hub/session_runner.rs) (`hub_raw_packet_bootstrap_advertises_client_window_scale`, `wrapping_sequence_tracker_ignores_retransmits_across_u32_wrap`, and `fake_tcp_ipv4_encode_parse_and_tls_like_cover_round_trip` passing; historical 3-namespace strict `conntrack` NAT contract check PASS in [lossy matrix report](../../work/bench-lossy-15pct-20261208/RESULTS.md): `syn_wscale=6`, `synack_wscale=6`, `19` bare ACKs, `7,499,150 B` delivered, `0` `ctstate INVALID` drops; `8/8` Hub `raw-packet` PASS at `70 ms / 15%` loss).
- [x] [CH-26] Eliminate lossy bidirectional head-of-line blocking and send-queue bloat on stream `tcp` and `https`: decouple `run_stream_session` writes into a dedicated bounded `write_task` (`mpsc::channel(4)` + pooled buffers, adaptive 64/16-frame coalescing, fabric receive gating), lower `HUB_TCP_NOTSENT_LOWAT` to `32 KiB`, configure `TCP_NOTSENT_LOWAT` on both Common (`16 KiB` min) and Hub (`32 KiB`) `https` sockets, and bound un-flushed `H2Stream` staged bytes (`MAX_H2_UNFLUSHED_BYTES = 64 KiB` using `Witness::register_flush_waker`). Evidence: [Hub session runner](../../crates/l2tunnel-runtime/src/hub/session_runner.rs), [Hub session pipeline](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs), [Hub mod](../../crates/l2tunnel-runtime/src/hub/mod.rs), [HTTPS stream](../../crates/l2tunnel-https/src/lib.rs), [Common maintained owner](../../crates/l2tunnel-client-core/src/service/owner/common/maintained.rs) (`hub_stream_session_delivers_inbound_while_outbound_writer_blocks` passing; `16/16` HTTPS and `32/32` stream TCP cells symmetric bidirectional PASS at `70 ms / 15%` loss with zero reverse collapse; clean `l3-tcp-v2-clean` `779.68 / 1,014.24 Mbps`).
- [x] [CH-27] Align Hub `openvpn-like` initial UDP handshake with standard empty 14-byte `P_CONTROL_HARD_RESET_CLIENT_V2` (`0x38`) -> stateless 26-byte `P_CONTROL_HARD_RESET_SERVER_V2` (`0x40`) -> 22-byte `P_ACK_V1` (`0x28`) + `P_CONTROL_V1` (`0x20`) carrying Noise `M1`, preserving seamless server/client backward compatibility with `v0.3.0–v0.3.3` embedded `0x38(M1)`. Evidence: [Hub OpenVPN carrier](../../crates/l2tunnel-runtime/src/hub/openvpn_carrier.rs), [Hub mod](../../crates/l2tunnel-runtime/src/hub/mod.rs) (`openvpn_empty_hard_reset_and_ack_v1_round_trip` and `hub_openvpn_like_mixed_udp_and_fake_tcp_packet_phase` passing; live `hub_openvpn_like_standard_handshake` contract check PASS verifying `["c2s","0x38",14] -> ["s2c","0x40",26] -> ["c2s","0x28",22] -> ["c2s","0x20",279]`; `2/2` PASS at `70 ms / 15%` loss at `64.7–70.2 / 55.2–60.3 Mbps`).
- [x] [CH-28] Raise `TransportTuning::high_throughput_common()` QUIC `DATAGRAM` buffers to `256 KiB` send / `4 MiB` receive (without changing wire `policy_digest`) and expose effective buffer capacities on `Session` and `common::Carrier::buffer_snapshot()`. Evidence: [QUIC config](../../crates/l2tunnel-quic/src/config.rs), [QUIC lib](../../crates/l2tunnel-quic/src/lib.rs), [QUIC buffers](../../crates/l2tunnel-quic/src/common/buffers.rs), [QUIC tests](../../crates/l2tunnel-quic/src/tests.rs) (`high_throughput_common_reports_actual_datagram_buffer_capacity` passing; `98/98` Common QUIC PASS at `70 ms / 15%` loss with median `48.98 / 49.41 Mbps` TAP and `45.60 / 46.19 Mbps` TUN, up from `~20.5 Mbps` at `10%` loss).
- [x] [CH-29] Fix Common `udp-obfs` overhead accounting (`57 B` IPv4 / `77 B` IPv6) and `quic` overhead alignment (`193 B` IPv4 / `213 B` IPv6 matching wizard `udp_ceiling - 144`), enable direct `Read::read` peek unmasking for `udp-obfs`, raise wizard TLS/HTTPS `record_timeout_micros` from `1 s` to `5 s`, treat transient Linux/Android UDP `EMSGSIZE`/`ENOBUFS` and `/dev/net/tun` `EIO`/`ENETDOWN`/`ENOBUFS`/`Interrupted`/`NetworkDown` errors as non-fatal, and emit the required non-initial-netns `iptables` RST-suppression hint in `wizard init` for `raw-packet`. Evidence: [share URI](../../crates/l2tunnel-client-core/src/local/share_uri.rs), [wizard](../../crates/l2tunnel-client-core/src/local/wizard.rs), [transport carrier](../../crates/l2tunnel-runtime/src/secure_udp/transport/carrier.rs), [establish](../../crates/l2tunnel-runtime/src/secure_udp/establish.rs), [transport](../../crates/l2tunnel-runtime/src/secure_udp/transport.rs) (`linux_transient_device_and_udp_path_errors_are_nonfatal` and `wizard_separates_dnat_server_bind_and_public_endpoint_in_maintained_policy` passing; `common_tap_transient_eio_resilience` contract check PASS; Common `udp-obfs` `71.50 / 68.36 Mbps` TAP and `67.98 / 64.36 Mbps` TUN at `70 ms / 15%` loss).
- [x] [CH-30] Add dry-run-by-default pre-release isolated-netns `70 ms` RTT / `15%` per-direction random-loss all-carrier-combinations regression gate (`tools/benchmark_lossy_matrix.py`, 304 Hub v2 + Common TAP/TUN cells + 3 protocol-contract checks + per-class floors, unit-tested in `tools/test_benchmark_lossy_matrix.py`, wired into `tools/check.py` and `AGENTS.md`) and pass full workspace and isolated regressions. Evidence: [lossy matrix tool](../../tools/benchmark_lossy_matrix.py), [lossy matrix tests](../../tools/test_benchmark_lossy_matrix.py) (`6/6` passing; `652` `tools/test_*.py` passing), release `l2tunneld` SHA-256 `6d1413a6efead243c1b1f1d036b3e0eacfca1d63661bae8e5c6e77ff6c22469a`, `l2tunnelctl` `297a5a215de9410c4fe2293dbbae0af62fa6b5e5da00dcc0fa12073b12c4453b`; [304-cell 70 ms / 15% loss receipt](../../work/bench-lossy-15pct-20261208/RESULTS.md) (`304/304` PASS, `299/304` first-pass, `3/3` contract checks PASS), [Common 13-cell speed receipt](../../work/bench-tokyo-fixes-20261208/RESULTS.md) (`13/13` PASS, `369.35 Mbps` jumbo 9000/1400 under ~125 host load), [Hub v2 16-cell speed receipt](../../work/bench-tokyo-fixes-20261208/hub_speed.json) (`16/16` PASS, `1,014.24 Mbps` TCP DL), and [288-cell matrix + 5-probe receipt](../../work/packet-lab-tokyo-fixes-20261208/RESULTS.md) (`288/288` executed, `0` failed, `36/36` `observe-all`, `5/5` active probes PASS, zero leaked namespaces).
