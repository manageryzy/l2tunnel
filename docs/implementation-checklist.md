# Implementation checklist and evidence ledger

Stable task IDs across this file and `docs/modules/*.md` are validated by
`tools/check_checklists.py`. Checkboxes are ticked only with passing `Evidence:`
links. Current implemented scope is summarized in
[implementation status](implementation-status.md); historical receipts remain
preserved in `work/` and `simulator/`.

## Blocking behavior corrections — execute before new feature work

These are the highest-priority implementation TODOs from the behavior and layering audits.
An audit note, an added capability flag or a passing component test cannot close
them. Each fix requires a regression that rejects the previous behavior and
validation through its actual selected client/runtime path. Existing leaf checks
remain evidence for their stated scope, not a percentage of product completion.

- [ ] [FIX-14] Complete source/configuration-specific Python behavior alignment through the actual selected runtime, following [PBA-01..06](modules/python-behavior-alignment.md). Keep independent per-connection CompactARQ and shared directional Packed candidates distinct; replace wrong selected Rust recovery/feedback/retry behavior. Implement CompactARQ serial/RTT/receiver-delay/guarded fast retry, complete global8192/local128/every16 with physical short copies and ACK coalescing, and prioritize L3 TCP while preserving L2. Common migration and finite component tests do not close this gate; retain authentication, management, all 49 catalog modes and every existing full requirement.

The preceding [batch9 scoped checkpoint](../work/parallel-features-20261115/parallel-batch9-scoped-validation.json) added protocol-tested CompactARQ with actual Python event traces, explicit Reliable R0, protected Rolling source copies, shared proxy CLI lifecycle and native-IP TCP codec construction. Complete selected Compact configuration/runtime, named recovery topologies, full Packed composition and native performance remain open. The legacy Packed QUIC pressure failure is preserved; these finite leaves do not close FIX-14.
- [ ] [FIX-13] Replace the target Swift-specific TCP/TLS-bootstrap plus independent UDP path with the shared point-to-point secure session over the explicitly selected carrier. Preserve Swift's AEAD data behavior while moving authentication/key exchange, protection, replay, rekey and stable control behind reusable boundaries. Implement the owner-selected WireGuard-like direction through the [SEC-* gates](modules/secure-session.md), keeping original connection/socket/five-tuple continuity, HTTPS-like TLS-to-packet requirements, bounded default recovery and all record-profile functionality. No library, wire format, key migration or timeout value is selected by this documentation change; historical slices remain evidence for their original scope.
- [ ] [FIX-09] Minimize packet-path copies through explicit bounded buffer ownership. Eliminate whole-history and whole-equation-bank transaction snapshots; reuse immutable payloads and transfer owned buffers across codec, recovery, carrier and native handoffs. Count allocations and copied bytes separately from necessary GF output and cryptographic writes. Preserve bounds, original deadlines, cancellation and exact bytes under loss/pressure; do not claim end-to-end zero copy without measurement. The [sparse rolling transaction](modules/local-global-rlnc.md) now copies only modified equation rows, with bounded preallocated versions and atomic commit/abort; rank-zero originals bypass empty algebra and window scans. Its focused before/after work and correctness checks do not qualify native throughput or remaining packet-path copies. The [Swift bulk-prefix correction](modules/swift-bulk-copy.md) preserves copied bytes with measured CPU savings; impaired 80 Mbit/s and clean native capture qualification remain open.
- [ ] [FIX-01] Separate local storage from authenticated byte/record flight budgets in every packet runtime, including base UDP, its QUIC owner and raw; size delivery credit from bandwidth and causal feedback RTT. Rolling, aligned/packed and now base UDP/QUIC/raw have focused implementations; [shared packet delivery](modules/packet-delivery.md) and [raw integration](modules/raw-runtime.md) prove native flight larger than the local queue. The [source28 aggregate](../work/implementation-wave28/validation.json) passed; new native profile qualification remains open. Keep recovery retained-source byte/record limits a third independently configured and observed domain: the base ARQ default/cap of64 can remain an RTT bottleneck after native credit grows. Validate small local queues with larger real outstanding debt, exact mixed-size bytes, receiver pressure, original deadlines and full/half operation. Carry actual first-send and authenticated delivery timestamps through bounded queues; enqueue is not physical-send completion.
- [ ] [FIX-10] Separate carrier delivery semantics from user-data recovery. OpenVPN-like bootstrap may retain reliable TLS control, but `DataState` must not force every user packet through `SelectiveRepeat`. Expose authenticated datagrams and compose the selected recovery above them. Require the same selected recovery contract over supported UDP, QUIC and OpenVPN-like owners and the planned appearance profiles, explicit unsupported-combination rejection, original deadlines and shared wire accounting; capability flags alone do not complete this fix. Swift remains a data algorithm within this composition, not an independent carrier or an implicit default.
- [ ] [FIX-11] Freeze a session control envelope independently of data MUX/FEC/codec. Extract the legacy parser from the UDP owner without changing existing wire identities, then implement a negotiated stable envelope with separately typed recovery feedback. The [additive pure envelope](modules/management.md) has borrowed parsing, explicit active/draining scopes and recovery tags; its admission tests do not implement negotiation or runtime dispatch. Keep authentication, epoch/digest checks, bounded service and retry/drain barriers alive while switching data modes. Migrate Swift's private policy-control messages into this shared service without treating SW-13 as SW-11. Moving functions alone does not complete this gate; test delayed old-mode feedback, lost replies and control progress during a real switch on the selected carrier.
- [ ] [FIX-12] Move connection lifecycle and local command execution out of private CLI dispatch into a shared service API. CLI and GUI frontends must use the same typed profile, connect/disconnect/reconnect/apply operations, ownership and terminal results. Preserve original handshake deadlines and distinguish accepted operations from completed peer changes. All Common profiles, TCP-proxy, Desktop GUI (`l2tunnel-desktop-ui`), Android Compose client (`clients/android`), and `l2tunnelctl` now run through the shared service API and Local API v5 (`l2tunnel-client-core::local`). Clean peer-confirmed drain and formal native Windows/physical Android hardware qualification remain open.
- [ ] [FIX-02] Make the Python high-performance composition reachable as one authenticated client profile: the explicitly named shared Packed reference with common connection-RR MUX16, actual local/global RLNC, correct retained-source bounds, compact records and the selected short-frame/ACK policy. Trace every selected option to the running data plane; do not substitute TCP/TLS frame forwarding or isolated library tests. Remove fixed-width systematic-source tail padding with explicit authenticated wire versioning, then compose compact records with the actual rolling owner; current FrameCodec/LX composition turns a 1500-byte TUN packet into two full 1500-byte outer IPv4 datagrams for the audited MTU1500 geometry. Preserve old wire bytes, arbitrary real zero tails, exact emitted-byte charging and native completion only after every physical fragment sends. The [source-pinned accounting](../work/rolling-fast30/next-step.md) is static evidence, not a native bandwidth result.
- [ ] [FIX-03] Qualify the reference local support128/global support8192/every16 geometry, retained unconfirmed sources and bounded row/history storage as distinct limits. Current `window` is global support, so adding8192 retained debt behind support128 would strand old loss. Measure and remove the decoder's full-bank copy bottleneck, then prove old-source recovery, memory/work bounds and delayed feedback before replacing the runtime global-support128 ceiling. Before widening the guard, decouple wire-ingress queue storage from recovery support; the current queue grows with `window * physical_lanes`. Qualify actual full8192 support, old losses outside local128, ring reuse, receiver Busy/Capacity, original deadlines and authenticated full/half pressure with local2. Measure global-repair GF work and feedback-induced Busy loss; clean originals and rank-one witnesses with three sources are insufficient. Design evidence: [ownership audit](../work/rolling-bdp27/fix03-retention-design.md) and [remaining geometry gates](../work/rolling-fast30/next-step.md).
- [ ] [FIX-04] Run a matched native performance workload on that composition: record the exact reference profile, sixteen forward bulk flows and its ACK-return policy, 100/10 Mbit/s,70ms RTT and15% loss; compare clean/delay controls, exact payload/confirmation, same-window wire cost and latency. Keep simultaneous reverse-bulk stress as a distinct workload. Actual forward80Mbit/s remains required. The explicit [swift profile](modules/swift.md) ran the matched workload on TAP in unprivileged namespaces at 79.7–80.5 Mbit/s, 98.8–99.7% of the simulator at equal per-datagram overhead, using the simulator's documented selective-repeat candidate rather than the FIX-02 composition; real-device qualification is open, so this item stays unchecked.
- [ ] [FIX-05] Reproduce and correct any valid management retry/buffered-arrival sequence that trips the base runtime's256-record local-arrival limit. Keep original transaction deadlines and bounded authenticated control service; use actual delayed control delivery, not a success-only local state fixture.
- [x] [FIX-06] Make the complete simulator check reject unavailable/broken required adapters and unexpected skipped tests. Preserve optional dependency behavior for ordinary simulator users; reproduce the old false pass and replace it with a failing full-gate result. Evidence: [guard regressions](../tools/test_check_simulator.py) distinguish real import/skip failures from ordinary optional use; [complete source27e check](../work/implementation-wave27e/validation.json),1658 simulator cases with no skips.
- [ ] [FIX-07] Finish the requirement-to-runtime/test audit, repair each confirmed behavior discrepancy, and remove superseded designs, duplicated progress prose and tests that do not distinguish correct behavior. Retain meaningful parser/security/deadline regressions and all historical experiment receipts.
- [x] [FIX-08] Reject packed MUX channel256 at composition setup, before any flow is created; preserve packed255/unpacked256 delivery and correct the documented Python integer repair-credit behavior. Evidence must include the formerly accepted invalid composition and valid boundary transfers. Evidence: [composition regressions](../simulator/tests/test_mux_tcp.py) reject packed256 before flow construction and confirm packed255/unpacked256 both-direction delivery; [corrected repair-credit description](modules/local-global-rlnc.md), [complete source27e check](../work/implementation-wave27e/validation.json).

## Common P2P and Hub v2 migration (FIX-07)

The [review and migration sequence](common-hub-migration-review.md) records the
starting behavior. Changes below have narrower evidence than the parent gates.

* Phase 0, configured repair limits. Common Swift records retain the negotiated
  1/1 ceiling independently of sender-local adaptive repair capacity. The
  [envelope regression](../crates/l2tunnel-runtime/src/secure_udp/transport_envelope_tests.rs)
  checks both Common directions, both digests and Hub offer/profile/switch limits.
  All nine envelope tests passed locally on Linux. The local baseline under
  `work/common-hub-migration-20261212/baseline/` preserves the starting patch,
  source hashes, installed targets, plan, share fixtures, pipeline observations
  and existing release binaries. Binary provenance was not inferred from HEAD.
* Phase 1, HUB-PAR-03 switch deadlines. The
  [record switch owner](../crates/l2tunnel-runtime/src/hub/session_pipeline/record_switch.rs)
  expires both preparations, gates both endpoints on local record drain, defers
  initiator installation until COMMIT acknowledgement, and requires fresh
  authentication after an uncertain commit. All nine Hub runner loops check
  deadlines even under output backpressure. The
  [loss and drain regressions](../crates/l2tunnel-runtime/src/hub/session_pipeline/record_switch_tests.rs)
  and Hub loopback suite passed (33 tests on Linux). This does not yet prove
  native delivery fences, late Swift isolation or paired atomicity.

* Phase 1, HUB-PAR-03 target policy. [Negotiation](../crates/l2tunnel-hub/src/transport_profile.rs)
  masks Swift on stream-only carriers. Catalog projection and both switch roles
  enforce negotiated record and compression capabilities before staging.
  [Negative cases](../crates/l2tunnel-runtime/src/hub/session_pipeline/record_switch_tests.rs)
  failed before the fix. Linux passed six Hub protocol and 35 Hub runtime tests,
  including the corrected UDP recovery fixture (also three isolated runs).

* Phase 1, HUB-PAR-04 directional tuning and FIX-05 request ownership. The
  [tuning state](../crates/l2tunnel-runtime/src/hub/session_pipeline/tuning.rs)
  stages one mutation per lane and accepts only a matching reply. Capability
  bit 15 preserves the independent receive rate when tuning at the current
  send rate. Older peers retain symmetric operation and refuse ambiguous tunes.
  [Runner tests](../crates/l2tunnel-runtime/src/hub/session_runner.rs) check
  cancellation, request bounds, negative replies and crossed IDs. Linux passed
  six Hub protocol and 39 runtime cases, including a [UDP FEC change at
  20/80 Mbit/s](../crates/l2tunnel-runtime/src/hub/tests.rs). These are
  negotiated values. Paired outcomes and full platform qualification remain open.

* Phase 1, HUB-PAR-01/04 paired operation outcomes. The
  [client operations](../crates/l2tunnel-runtime/src/hub/client_operations.rs)
  share a queue and reply deadline across both lanes and serialize mutations.
  The API reports a downlink refusal after primary confirmation as
  `PartialLaneUpdate` and interrupts that downlink. An already interrupted pair
  can use `live_tune_primary` explicitly. The [Linux tests](../crates/l2tunnel-runtime/src/hub/tests.rs)
  cover paired rates, a downlink refusal, surviving primary control and a full
  command queue. The combined control and Hub runtime filter passed 102 cases.
  A common deadline and failure report do not establish a two-lane atomic commit.

* Phase 1, HUB-PAR-02 admission under pressure. The [Hub pipeline](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
  uses the same bounded logical MUX for one or many channels. A busy record
  owner retains the exact queued head for retry. Direct reserves space for a
  complete fragment set. The [admission regressions](../crates/l2tunnel-runtime/src/hub/session_pipeline/admission_tests.rs)
  delivered all 256 distinct packets in order with zero drops for Aligned and
  Packed, and exercised the Direct frame ceiling. Linux passed all 104 filtered
  Hub and Common control cases. This measures pipeline custody and delivery.

* Phase 1, FIX-05/11 Common outage classification. Tracing the intermittent
  service recovery failure identified an expired outgoing Ping/Pong observed
  by the read-only transaction preview before the challenge deadline. The
  [message owner](../crates/l2tunnel-management/src/messages.rs) identifies
  the original submission. Both [control checks](../crates/l2tunnel-runtime/src/secure_udp/control.rs)
  report a peer timeout only for those liveness tickets. A meter on that stream
  retains the protocol failure. The management suite passed 146 cases and
  the Linux loopback lease/outage test passed five consecutive runs including
  both expiration paths. No recovery or setup deadline was extended.

* Phase 1, TT and HUB-PAR-02 test traffic. [Hub test frames](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
  now use ordinary MUX admission and pacing while retaining authenticated
  control encoding. The [generator](../crates/l2tunnel-runtime/src/hub/session_runner.rs)
  charges admitted chunks, bounds unfinished uploads and uses receiver totals.
  Linux passed 46 Hub runtime cases. The original review trace, adapted to
  propose Swift explicitly after catalog filtering, retained 223,000 bytes at
  pressure and delivered 256/256 after draining. The initial review lost 223.
  Lost READY allowed a fresh request and lost COMMIT required reconnect.

* Phase 1, HUB-PAR-03 epoch isolation. Capability bit 16 is required for
  hot switching. [Mixed-version and reorder tests](../crates/l2tunnel-runtime/src/hub/session_pipeline/record_switch_tests.rs)
  cover the original Direct bytes, refusal without that capability, traffic
  overtaking COMMIT_ACK and stale Swift data and feedback. The unsupported
  Hub receiver-credit bit is now omitted. Six Hub protocol tests and 49 Hub
  runtime tests passed on Linux. See [limits and frame layout](modules/multi-client-hub.md#hub-v2-transition-limits).

* Phase 1, FIX-05 Hub cover changes. The [runner](../crates/l2tunnel-runtime/src/hub/session_runner.rs)
  derives its provisional decoder only from the admitted operation. Duplicate
  and reordered requests cannot roll a cover back. Losing the caller after
  admission or failing to apply a positive acknowledgement fences the lane.
  All 51 Hub runtime tests passed on Linux, including the conflicting target,
  wraparound and cancelled caller cases. The preceding four-thread workspace
  run had two Common failures (OpenVPN switch outcome, half-duplex raw IP
  liveness). The unchanged binaries passed 5/5 and 1/1 isolated replays
  respectively. No deadline or assertion was relaxed.

* Phase 2, Hub v1 sharing. [Export](../crates/l2tunnel-client-core/src/local/share_uri.rs)
  now refuses unrepresentable settings and never emits an obfuscation key
  in a public link. Requested link generation precedes peer registration.
  Linux `cargo test --offline --locked -p l2tunnel-client-core --lib share`
  passed all 16 matching cases with loopback enabled, including canonical
  vectors, explicit private key round trips, public refusal without file
  mutation and nine unsupported config variants. No URI version change.

* Phase 2, DGUI-14. The [typed carrier choices](../crates/l2tunnel-client-core/src/carriers.rs)
  feed Common and Hub switch status, the desktop selector, Hub validation
  and Android Hub operations. The [table](modules/multi-client-hub.md#client-carrier-inventory)
  describes configuration and switch scope. Linux passed 18 focused cases
  covering all ten Hub constructors, both Common UDP variants, control-lane
  eligibility and Kotlin identifiers. Android `testDebugUnitTest` passed
  36 JVM tests offline. No device or platform qualification is implied.

* Phase 1 Linux validation at `8d4c7ea` with the shared working tree.
  `cargo build --offline --locked --release -p l2tunneld -p l2tunnelctl`
  succeeded. `sudo -n python3 tools/opengfw_lab.py --run-matrix` and
  `python3 tools/benchmark_protocol_matrix.py --output ...` both exited
  before any cells because this environment prevents sudo elevation.
  `ip netns list` was empty before and after. No throughput conclusion.

* Phase 2, CL-38 and FIX-12. Android and Rust now use the same
  [Hub client schema](../crates/l2tunnel-client-core/src/hub_config.rs).
  The [Android adapter](../apps/l2tunnel-android/src/android.rs) keeps staged
  keys, aliases and platform defaults. Unsupported paired lanes and SOCKS
  listeners fail before connect. The Kotlin [transport options](../clients/android/app/src/main/java/dev/l2tunnel/android/HubTransportOptions.kt)
  preserve v1 engine, MTU, transport and FEC options through editing and
  export. Keystore staging uses a distinct optional key file. The offline
  Android JVM suite passed, as did the Linux-hosted Rust Android loader
  fixture and Android Clippy. Native Android execution remains unqualified.

* Phase 3, FIX-12 and CL-38. The daemon and Android share [Hub commands](../crates/l2tunnel-client-core/src/service/hub_backend.rs)
  for carrier changes, tuning and directional budgets, and the same v5 tuning
  view. Android rejects incomplete or out-of-range requests and reads both
  budget directions. The 37 offline JVM tests, Linux-hosted Android socket
  test, daemon Hub control fixture and workspace Clippy passed. The serial
  Linux check also exposed a separate OpenVPN impaired-close timeout after
  exact delivery. Five unchanged isolated replays passed. The first failure
  is preserved in `work/common-hub-migration-20261212/check-inventory.log`.
  Native Android lifecycle qualification remains open.

* Phase 0 follow-up, FIX-07. The [single and paired OpenVPN recovery fixtures](modules/standalone-openvpn-runtime.md#snapshot15-close-investigation)
  now share the same drain witness. Both test paths stop injecting new
  faults after exact transfer, while the separate final-ACK loss tests
  retain the original close bounds. Linux passed strict package Clippy and
  65 OpenVPN library tests. This does not qualify clean close under arbitrary
  ongoing loss.

* Phase 3, FIX-12. The [Hub configuration facade](../crates/l2tunnel-client-core/src/hub_config.rs)
  preserves public imports while separate modules own schema, parsing,
  files, client and server construction, diagnostics, provisioning, profile
  preparation and live runners. Linux passed strict client-core Clippy
  with all targets and features, plus all five Hub configuration fixtures
  including paired control, provisioning and typed disconnects.

* Phase 3, FIX-07. Startup and Linux live `add_peer` use one
  [peer policy](../crates/l2tunnel-client-core/src/hub_config/server.rs)
  captured from the running configuration. All six Hub configuration
  fixtures passed on Linux. The policy test compares the constructed
  record, PSK and quota and seven refusals for invalid domain, VNI,
  trunk, layer or key settings. It also verifies that a later file edit
  cannot change live admission. The test calls the policy directly.

* Phase 3, FIX-12 and CL-38. The [Hub attachment](../crates/l2tunnel-client-core/src/hub_config/attachment.rs)
  owns readiness, polling and bounded packet transfer for standalone,
  daemon and Android sessions. The three owners retain their own shutdown
  and reconnect signals. The transfer tests cover 256-read turns, admission
  refusal, partial write failures, idle readiness, EOF and invalid lengths.
  Eight Hub library tests and eight Linux-hosted Android service tests
  passed. Neither Windows nor Android driver execution was exercised.

* Phase 3, FIX-12. Dropping a running Hub server retained its UDP socket
  on the Linux baseline. [Server startup](../crates/l2tunnel-runtime/src/hub/server.rs)
  now arms a shutdown guard before spawning the first task. The 55 Hub
  runtime tests passed, including a second listener failing to bind, direct
  owner drop, cancelling paired setup and retaining a client control handle.
  Both client cases passed before the fix. Only the server needed a guard.
  These tests check local socket reuse and task completion, not remote
  expiration or native device teardown.

* Phase 3, FIX-12 and CL-38. A [single or paired connection plan](../crates/l2tunnel-client-core/src/hub_config/client.rs)
  now feeds the daemon, standalone client and Android socket protector.
  The daemon keeps its original deadline. The [shared exit handler](../crates/l2tunnel-client-core/src/hub_config/runner.rs)
  joins both lanes and retains the downlink reason when its receive
  channel ends first. Eight Hub and eight hosted Android tests passed
  on Linux. A loopback test lost its controller and interrupted a paired
  downlink, checking final events, outcome and lane termination. Android
  still rejects paired profiles before attachment.

* Phase 4, FIX-07. The [Common service owner](../crates/l2tunnel-client-core/src/service/owner/common.rs)
  now shares member context, effective contract validation, setup errors,
  attachment checks, controls and snapshot publication. Windows attachment
  remains before authentication. The UDP socket protector and proxy-specific
  binding checks remain explicit. Workspace Clippy and 326 client-core
  library tests passed on Linux, including the original carrier and
  maintained Common suites. The privileged device test stayed ignored.

* Phase 4, FIX-07. The Hub [facade](../crates/l2tunnel-runtime/src/hub/mod.rs)
  retains the existing public paths. [Server supervision](../crates/l2tunnel-runtime/src/hub/server.rs),
  [peer registration and cleanup](../crates/l2tunnel-runtime/src/hub/peer_registry.rs)
  and [client setup](../crates/l2tunnel-runtime/src/hub/client.rs) have separate
  modules with carrier-specific implementations. The move accounted for
  each original line once before visibility and import adjustments. The 55
  existing Hub runtime cases passed locally, including lane cleanup, failed
  setup, late handshakes, roaming, pairing and forwarding.

* Phase 4, FIX-07. Nine Hub runners now share [turn scheduling](../crates/l2tunnel-runtime/src/hub/session_runner/turn.rs)
  for liveness, generation, wait bounds, telemetry and event dispatch.
  Optional command and watch channels stop polling on closure, while a true
  stop signal terminates the session. UDP retains roam and pending sends.
  Carrier-specific batching, readiness, ACK and recovery rules remain local.
  All 55 existing Hub tests and three new turn tests passed on Linux,
  including closed channels, UDP-only roaming and telemetry boundaries.

* Phase 5, FIX-07. The [offline owner comparison](../crates/l2tunnel-runtime/src/hub/session_pipeline/owner_parity.rs)
  uses the negotiated Hub UDP geometry, one TAP channel, simulated carrier
  completion and independent state. Clean and first-source-loss traces match
  Aligned and Packed admission, per-turn record and feedback bytes, delivery
  and final drain. Packed retried the same queued head once in each trace.
  All 61 Hub tests passed locally on Linux. This covers the record boundary
  before Hub wrapping and sealing. It does not model delayed native writes.
  For Swift ARQ and FEC, a Common literal carries an additional header byte
  which an uncompressed Hub receiver delivers as Ethernet data. Both matched
  controls delivered the original frame. Keep the existing Swift wire path.
  No production owner was replaced. Reservation, native completion, expiry,
  multi-peer isolation, resource cost and live mixed-version gates remain open.

* Phase 6, FIX-07. Removed eight direct Cargo dependencies after checking
  each removal independently with offline Cargo metadata on Linux x86-64,
  Windows x86-64 GNU and Android arm64, with all features and with default
  features disabled. Only the selected edge changed in each resolution.
  Runtime no longer imports Active, UDP or Datagram directly. Client Core
  dropped UDP and Datagram. Device, MUX and Recovery dropped Core.
  Removed three stale dead-code exemptions from the [Common engine bank](../crates/l2tunnel-runtime/src/secure_udp/transport/common_engines.rs).
  The [transaction owner](../crates/l2tunnel-runtime/src/secure_udp/transport/transactions.rs)
  still uses the methods. No public library, URI reader or profile was retired.

* Phase 6, FIX-07 documentation. [Implementation status](implementation-status.md#common-p2p-and-hub-v2-migration)
  summarizes current scope. [Architecture](architecture.md#common-and-hub-ownership)
  identifies the owners and the [plan](implementation-plan.md) links to those
  sources. The [original review](common-hub-migration-review.md) preserves the
  baseline line numbers and observations. Historical benchmark values remain
  distinct from this revision's test evidence.

* Phase 2 follow-up, FIX-07. The shared [native manifest](../crates/l2tunnel-client-core/src/secure_udp/native_client.rs)
  checks attachment and carrier options before reading the plan and keys.
  A negative fixture exposed nine ignored settings in the TUN-only UDP
  loader and five in Android's TUN/UDP selection. Both reject a nonblank
  raw-only option on UDP or an incompatible TAP or VXLAN attachment.
  The fixture passed all 18 loader and option combinations. All eight
  Linux-hosted Android tests passed, including the positive TAP, VXLAN and
  raw selections. The separate Hub service speed assertion failed once
  during concurrent checks and passed three unchanged isolated replays.

* Phase 0 follow-up, FIX-07. The [paced probe fixture](../crates/l2tunnel-runtime/src/hub/session_pipeline/admission_tests.rs)
  assumed the working tree's smaller burst. A clean source archive showed
  that 32 probes fit the committed 64 KiB burst. The test now charges the
  initial burst down to one byte and checks exactly one send before blocking.
  Both trees passed. The [admission wire fixture](../crates/l2tunnel-runtime/src/secure_udp/diagnostics_tests.rs)
  captured two otherwise identical admissions at consecutive Unix seconds
  1797093298 and 1797093299. A test-only task-local timestamp keeps their
  authenticated input identical. Twelve consecutive Linux loopback runs
  passed the full byte comparison. Production time and deadlines are unchanged.

* Phase 6, FIX-07 platform checks. Scoped the mutable packet reporter
  to the [Unix readiness loop](../crates/l2tunnel-client-core/src/hub_config/attachment.rs),
  the raw capsule MTU helper to supported systems and tests, and the
  [Hub TLS offer adjustment](../crates/l2tunnel-runtime/src/hub/client/tls.rs)
  to the active option. A clean source copy with these changes and the
  manifest checks passed offline Cargo checks for Linux x86-64, Windows
  x86-64 GNU and Android arm64. The five Windows warnings are resolved.
  Android still reports 31 unused CLI and status definitions in client-core.
  These paths have desktop consumers. No Android driver or Windows device
  qualification is implied. Linux workspace Clippy passed with warnings denied.

### Migration verification and open work, 2026-12-12

At `977f5b3`, Linux checks and release builds included the seven existing
working-tree edits. The Hub pacing adjustment remains unstaged at the shared
charge point. The separate clean-source checks above exclude those edits.
The local evidence directory is `work/common-hub-migration-20261212/`.

| Check | Result and limits |
| --- | --- |
| `python3 tools/check.py`, serial with optimized Rust tests | Passed on the unchanged second run, including strict Clippy, 3,160 passing Rust test executions across both configurations, six ignored executions, docs, the external CLI, Python harnesses and 1,895 simulator tests plus two subtests. See `check-optimized-repeat.log`. |
| Default debug tests | Intermittent failures. Separate full runs hit a measured TLS handoff deadline or one of two raw proxy shutdown timeouts. Each raw case passed three isolated repeats. Across clean and shared trees, one-worker and two-worker TLS fixtures each passed 23 of 24 alternating trials. The original scheduling and deadlines remain in place. |
| Membership diagnostics | The first optimized run returned `TimedOut` instead of `InvalidData` in `observed_pending_bootstrap_failure_during_membership_keeps_typed_cause`. Two of ten isolated repeats reproduced it. The cause remains open. See `membership-opt.log`. |
| Release binaries | `cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl` succeeded. Both hashes verified against `release-verified.sha256`. Nothing was published. |
| Isolated OpenGFW and speed regressions | Both commands exited 1 before the first cell. The host prevented sudo elevation with the no-new-privileges flag. Namespace lists were empty before and after. See `labs-current.log`. No throughput or classification result. |

The passing command used a temporary Python environment with the simulator
source and dependencies available to subprocesses that clear `PYTHONPATH`.

```sh
CARGO_PROFILE_TEST_OPT_LEVEL=1 CARGO_PROFILE_TEST_DEBUG=0 \
CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true \
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
RUST_TEST_THREADS=1 CARGO_BUILD_JOBS=8 CARGO_NET_OFFLINE=true python3 tools/check.py
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm12v2 \
  --output-dir work/common-hub-migration-20261212/ogfw-current
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261212/speed-current
```

The following gates were open at `977f5b3`. Follow-up evidence appears below.

1. Resolve the intermittent handoff, shutdown and membership failures.
   The passing run establishes finite coverage only.
2. Complete the platform and operation matrix beyond the carrier inventory,
   including native lifecycle and mixed-version tests.
3. Measure Aligned and Packed under delayed writes, expiry, slow peers and
   concurrent peers. Record CPU, allocations, per-peer RSS and throughput
   before replacing an owner. Swift requires a compatible framing adapter.
4. Run both privileged regressions on a host with owned namespace support.
   The full lossy matrix remains a separate pre-release gate.

### 2026-12-12 Common and Hub follow-up

* Phase 0, FIX-07. Tracing 40 handshakes reproduced seven original-deadline
  outcomes when the responder's queued final ACK cleared outstanding debt.
  Require outstanding bytes and inject receive loss after establishment in
  the retry-exhaustion fixture. Production timers and receive logic are unchanged.
  Seven focused optimized workspace tests passed including the adjacent
  joining-deadline control. The revised fixture passed 20/20 repetitions
  across both appearances (40 loopback handshakes).

* Phases 4 and 5, FIX-07. Common now executes shared Aligned and Packed
  operations directly on the configured endpoint. The typed Packed constructor,
  native identity, admission checks, compact selection and public wrapper remain.
  Removed 24 identical match arms and the polling shim. A new move test checks
  exact output, an outstanding physical send, pending native bytes and sticky
  expiry. Linux `cargo test --locked --offline -p l2tunnel-aligned -p l2tunnel --lib`
  passed 301 tests with loopback access (one ignored). The initial sandbox
  refused the real UDP socket. Both crates passed all-target all-feature Clippy
  with warnings denied.

* Phases 4 and 5, FIX-07. Moved Hub record configuration and execution
  into [record_owner.rs](../crates/l2tunnel-runtime/src/hub/session_pipeline/record_owner.rs).
  One endpoint per epoch now handles both modes. Directional channels, roles,
  ordinary versus Packed construction, send budgets and Hub framing are unchanged.
  All 61 existing Linux Hub tests passed, including cross-fed record traces
  with and without loss. Two new retry experiments initially counted control
  frames and are tracked separately. This extraction retains Hub delivery custody.

* Phase 1, HUB-PAR-03 / FIX-07. A silent peer previously left Aligned and
  Packed stalled after ten record sends each, with no reconnect. Both failing
  cases now check the exact ARQ retry-exhaustion cause. Hub consults sticky
  endpoint failure directly, stops further admission and polling, and uses
  the existing fresh-authentication path. Ordinary queue pressure still
  recovers in order. Linux `cargo test --offline --locked -p l2tunnel-runtime
  --lib hub::` passed 63/63 with loopback access.

* Phase 5, FIX-07. Extended both offline record traces to retain a physical
  write after the sender receives all feedback. Hub has already delivered
  to its queue at this boundary. Common remains undrained. A second prepare
  preserves bytes, token and deadline. Another epoch rejects the foreign token,
  commits its own write exactly once and remains healthy across the first
  epoch's exact expiry. All three Linux owner parity tests passed. These
  independent in-memory owners do not establish device or scheduler isolation.

#### Record owner costs

Phase 5, FIX-07. Keep the live Hub adapter. The [workload](../crates/l2tunnel-runtime/src/hub/session_pipeline/owner_parity/workload.rs)
checks a 1,000-byte Ethernet frame, its return ACK and eventual drain on
one channel. The repeated workload uses one or 16 independent pairs in
round-robin order on one CPU. Each process handles 32,768 frames. Aligned
produced 1,234 record bytes per frame including feedback and Packed produced
1,178 in both adapters. These are CPU measurements with injected protocol
time. No network, encryption, device or Hub MUX classification is included.
Common includes pipeline admission and explicit native completion. The
difference between adapters cannot be attributed to the codec alone.

Linux x86-64 medians from five processes in each case on 2026-12-12. Each
pair of numbers reports one pair then 16 pairs. Payload rate uses elapsed
loop time. Process CPU time includes setup and cleanup. RSS is the sampled
peak from `smaps_rollup` at 20 ms intervals, including code and harness.

| Adapter and format | Payload Mbit/s | CPU µs/frame | Process RSS KiB | Allocation calls/frame | Requested bytes/frame |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hub Aligned | 1,961 / 1,796 | 4.37 / 4.80 | 8,144 / 8,900 | 7 | 6,599 |
| Common Aligned | 999 / 939 | 8.34 / 8.88 | 9,396 / 11,044 | 7 | 7,815 |
| Hub Packed | 900 / 856 | 9.17 / 9.68 | 8,332 / 9,288 | 21 | 25,465 |
| Common Packed | 592 / 567 | 13.79 / 14.55 | 9,364 / 11,232 | 21 | 26,681 |

Subtracting the one-pair median RSS from the 16-pair median and dividing
by 15 gives approximately 50, 110, 64 and 125 KiB per additional pair,
respectively. This estimates incremental whole-process residency. Each
pair includes both ends. Separate glibc `memusage --no-timer` runs at 1,024
and 9,216 total frames measured the increase in malloc, calloc and realloc
calls and heap bytes per additional frame. Both pair counts gave the same
rounded results. Raw logs and timings are local under
`work/common-hub-migration-20261212/metrics-02/`.

To repeat, use the optimized test settings above and the runtime test binary
printed by Cargo. Replace `hub_aligned` with `common_aligned`, `hub_packed`
or `common_packed`. Use 32,768 rounds for one pair and 2,048 for 16.

```sh
cargo test --offline --locked --workspace --all-features --lib --bins -- hub::session_pipeline::owner_parity::
L2TUNNEL_PROFILE_PAIRS=16 L2TUNNEL_PROFILE_ROUNDS=2048 \
  taskset -c 0 "$runtime_test_binary" --nocapture --exact \
  hub::session_pipeline::owner_parity::workload::hub_aligned
```

All seven comparison tests passed locally in debug and optimized builds.
Simultaneous device writes, real blocked peers, mixed-version sessions and
carrier throughput remain open. A direct owner substitution would change
native completion semantics and adds CPU work in this workload.

#### Verification at `c58e787`

* `python3 tools/check.py` passed with the optimized serial settings above.
  The Linux workspace recorded 3,167 passing Rust test executions, six
  ignored and no failures. The simulator recorded 1,895 tests and two
  subtests passing. This run and the release build include the seven
  existing working-tree edits. The previously intermittent debug TLS and
  shutdown cases remain separate from the repaired membership fixture.
* A clean `git archive c58e787` passed 80 focused runtime tests and all
  301 active Common and Aligned library tests (one ignored), including
  loopback coverage. Offline `cargo check` passed for `l2tunnel-windows`
  on `x86_64-pc-windows-gnu` and `l2tunnel-android` on `aarch64-linux-android`.
  Android still emitted the same 31 client-core warnings. These were
  cross-checks without device execution.
* `cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
  passed. Both hashes matched `release-owner2.sha256` in the local evidence
  directory. The two commands below exited 1 before any cells started.
  The host's no-new-privileges setting prevented sudo elevation in both
  cases. Both namespace lists were empty. No throughput or classification
  conclusion follows from these attempts.

```sh
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm12v3 \
  --output-dir work/common-hub-migration-20261212/ogfw-owners2
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261212/speed-owners2
```

#### Profile preparation follow-up

* Phase 2, FIX-07. The same valid files reproduced seven silent acceptances.
  Shared Common and Hub Boolean parsing rejects misspelled values on four
  Hub overrides and retains the underlying defaults when absent. A Hub
  server profile's optional `--mode` must agree with the configured fabric.
  A requested Hub SOCKS listener now returns Unsupported in file and profile
  validation. Common proxy support is unchanged. Both Linux client-core
  `hub_config::tests::profile_` regressions passed including valid controls.

* Phases 2 and 3, FIX-07 / FIX-12. A paired profile could pass daemon
  preparation with an absent or zero downlink key, bad HTTPS path or
  unreadable trust root. Three also passed file validation. The client
  now resolves both carrier and address selections once, without cloning
  the full file or its secrets for the downlink. Both service preflight
  and connection setup build the complete plan. All 14 Linux client-core
  `hub_config::` and `carriers::` tests passed with loopback access,
  including 100 ordered pairs of carrier constructors, 4/2 logical channels,
  and an inherited-carrier control. This is constructor coverage. It does
  not qualify 100 live connections.

* Phase 2, DGUI-14 / CL-38. The typed Hub engine list and protocol labels
  feed configuration, offers and service status. All 60 carrier and engine
  cases checked the exact offer or legacy absence. HTTPS retains its v1
  Direct preset for the default Swift FEC setting. Rust accepted all 13
  [invalid link cases](../clients/android/app/src/test/resources/hub-invalid-options.txt)
  before correction. Kotlin accepted seven and also defaulted three
  malformed switches or ignored a SOCKS listener in manifests. Both now
  reject the bad inputs. Linux passed 24 client-core profile, carrier and
  share tests. All 38 Android JVM tests passed with the offline Gradle
  runner. The original canonical URI vectors still pass.

* Phase 2, DGUI-10 / DGUI-14. A new Hub editor draft inherited five hidden
  Common defaults, including a primary carrier override. Separate drafts now
  preserve Common, Hub client and Hub server edits. Unlabelled Hub settings
  appear in Other options. The editor and service share file-independent
  role validation. The desktop uses both typed menus and the Hub MTU bounds,
  with separate paired-lane and logical-channel fields. Linux passed all
  25 selected client-core and three editor tests. The regression checks
  serialized documents and restoration, without native UI automation.

* Phase 6, FIX-07. The portable Common plan, resource and maintained
  policy parsers now live under `secure_udp` on every platform. Unix
  help and option names remain available independently of Linux CLI
  execution. The Android cross-check's 31 unused-code warnings are gone.
  The first Windows check exposed one Unix-only raw builder. Scoping it
  to both Unix consumers cleared that warning. Repeat offline Cargo checks
  passed without warnings for Android arm64 and Windows x86-64 GNU. Linux
  passed 52 selected CLI, parser and native profile tests and all-target,
  all-feature workspace Clippy with warnings denied.

* Phases 1, 2 and 4, HUB-PAR-03 / HUB-PAR-04. Before the fix, a stopped
  client offered 36 tuning choices, a fixed owner accepted a profile-only
  change and Swift rejected a 9,000-byte packet directly after confirming
  jumbo admission. All three regression tests now pass.
  [Profile policy](../crates/l2tunnel-hub/src/transport_profile.rs) gates
  proposals and incoming requests. [Bit 17](modules/multi-client-hub.md#hub-v2-transition-limits)
  reserves bounded Swift capacity when both peers and the server MTU cap
  permit it. Path MTU stays fixed and Swift compression requires a record
  transition. The service intersects both lanes and the runner publishes
  telemetry before waking the caller, including the QUIC batch path.
  Linux serial tests passed 69 runtime and 13 client cases, including the
  mixed TCP/UDP refusal, exact jumbo delivery after acknowledgement and the
  daemon's immediate response. Six Hub library tests and workspace all-target
  Clippy passed. This covers protocol admission, without OS MTU resizing.

* Phase 2, FIX-07 / FIX-12. The new [offer boundary test](../crates/l2tunnel-client-core/src/hub_config/tests.rs)
  reproduced ten invalid acceptances across file validation, direct offer
  construction, connection planning and server defaults. Each selected
  lane now carries its protocol-validated offer through setup. Server
  defaults use the protocol rate limit and shared file MTU ranges. All 14
  focused client tests passed, including exact upper bounds and the paired
  constructor matrix. Offline Windows GNU x64 and Android arm64 checks
  passed without warnings in a separate working-tree target directory.

* Phases 1 and 5, HUB-PAR-03. Mixed-version loopback reproduced a Swift
  compression mismatch with a `d62e9e2` client and `ca6ee59` server.
  The baseline client installed LZ4 before confirmation and ignored a
  refusal. The [pipeline test](../crates/l2tunnel-runtime/src/hub/session_pipeline/tuning.rs)
  reproduced incorrect delivery. An authenticated in-place change of the
  Swift stream prefix now requires fresh authentication. An unauthenticated
  request cannot stop the session. All 32 pipeline tests passed locally.
  [Rolling upgrade limits](modules/multi-client-hub.md#hub-v2-transition-limits)
  apply to delayed or lost requests.
* Two independent Linux test executables used temporary copies of the Hub
  parity fixture in `git archive` trees. Only test setup shared temporary
  identities and the listener address. Before and after the prefix fix,
  72/72 cases passed on loopback against `d62e9e2` across old/old, old/new,
  new/old and new/new client/server pairings. UDP QuicLike, TCP/TLS and QUIC
  each exercised legacy no-offer, Direct, Swift ARQ/FEC, Aligned and Packed
  requests. TCP/TLS resolved both Swift requests to Direct. Each case
  checked 40- and 1,420-byte packets in both directions with a mock TUN.
  Negotiated cases also checked asymmetric budgets and remote meters.
  Swift FEC exercised repair changes after returning to equal rates.
  Four extra baseline-to-current UDP/QUIC tests checked interruption,
  reauthentication and subsequent delivery for both Swift profiles. Local
  sources and receipts are under `work/common-hub-migration-20261212/mixed3/`.
  No native device, loss, carrier throughput or external client qualification
  follows from these runs.

#### Verification and cutover boundary at `67b2dad`

* `python3 tools/check.py` passed in the optimized serial Linux environment
  described above, with assertions and overflow checks enabled. The local
  log `check-mixed3.log` records 3,178 passing Rust test executions, six
  ignored and zero failures, plus 1,895 simulator tests and two subtests.
  This run includes the existing seven file edits. Previous debug timing
  failures remain separate from this result.
* A clean archive of `ca6ee59` passed 109 focused Linux protocol, runtime
  and client tests and 52 desktop library tests. The final mixed-version
  experiment used `d62e9e2` and `67b2dad` production files. All crate and
  app files except the instrumented Hub test module were checked against
  the Git blobs. The final archived runtime also passed all 30 selected
  pipeline cases. Local replay instructions and hashes are in
  `work/common-hub-migration-20261212/mixed3/README.md` and `final.sha256`.
* Offline `cargo check` for `l2tunnel-windows` on `x86_64-pc-windows-gnu`
  and `l2tunnel-android` on `aarch64-linux-android` passed without warnings
  on the archived and working sources. Separate target directories avoided
  stale Swift artifacts. No Windows or Android device run was performed.
* `cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
  passed on the working tree. Both hashes verified against
  `release-mixed3.sha256`. Nothing was published. The two commands below
  exited 1 before starting a single cell because the host prevented sudo
  elevation with the no-new-privileges flag. Both namespace lists were
  empty. Classification and throughput remain unmeasured.

```sh
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm12v5 \
  --output-dir work/common-hub-migration-20261212/ogfw-mixed3
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261212/speed-mixed3
```

Keep separate live delivery adapters pending the native completion,
slow-peer isolation and performance checks. Keep the Swift framing boundary
and public compatibility readers. The next cutover gate requires a Linux
host able to run the isolated matrices. Recheck native lifecycle and
mixed-version behavior before removing platform paths. The full lossy
matrix remains a separate pre-release requirement.

#### Hub fabric and port isolation, 2026-12-13

* Phases 4 and 5, FIX-07 / HUB-PAR-02. Two saturated host TUNs previously
  split a 512-read turn 512/0. With one read per turn a stalled per-peer
  port starved its neighbor. [Fabric polling](../crates/l2tunnel-runtime/src/hub/fabric.rs)
  keeps one slot per attachment, shares the turn, rotates the next start
  and reuses spare reads on busy inputs. Timer and ingress paths now use
  one polling loop. [Three tests](../crates/l2tunnel-runtime/src/hub/fabric/tests.rs)
  verified a 256/256 split after replacing a TUN, 32 ordered deliveries
  alongside 16 neighbor drops in both per-peer modes, and all 513 reads
  reaching a lone busy source. All 73 selected Linux Hub tests passed,
  including loopback VXLAN. The pressure tests use injected devices.

* FIX-07 / HUB-PAR-02. All seven server setup paths use the same
  [virtual port](../crates/l2tunnel-runtime/src/hub/virtual_port.rs) limits.
  The peer packet ceiling is capped at 4,096 without raising small quotas
  to 2,048. Each direction also bounds queued decoded payload bytes.
  The ingress quota follows the packet into the shared command inbox.
  These bounds exclude wire buffers and in-flight protocol state.
  Device transmit reports pressure and disconnects. Paired counters
  follow the active halves. Four failures reproduced before the change.
  [Six focused tests](../crates/l2tunnel-runtime/src/hub/virtual_port/pressure.rs)
  passed including refunds on cancellation, rejection and batch reads.
  All 79 selected Linux Hub tests passed with serial execution.

* FIX-07 / HUB-PAR-02. Built-in sessions now use accepted port payloads
  for RX totals and include queue pressure in the existing drop fields
  in both meter paths. External pipeline callbacks retain their existing
  metrics. A [two-peer UDP test](../crates/l2tunnel-runtime/src/hub/tests/pressure.rs)
  reproduced a remote reading of zero after 60 queue drops. With Aligned
  and Packed, a 64-packet burst delivered four ordered 1,000-byte packets
  to a peer with a 4,096-byte budget. Both meter paths reported 60 drops.
  The second peer received all eight interleaved packets in order, replied
  and reported zero drops. A separate ingress test checks accepted bytes
  and repeated reads. All 81 selected serial Linux Hub tests passed.
  This uses loopback and an injected TUN with a deterministic burst.

* Phases 3 and 4, FIX-07 / FIX-12 / HUB-PAR-02. A mixed TCP/TLS and
  UDP test reproduced handshake success after a switch refused an L3-only
  peer. All seven setup paths now await [one registration result](../crates/l2tunnel-runtime/src/hub/peer_registry.rs)
  before publishing UDP dispatch entries or sending confirmation. The
  fabric task owns activation, cancellation, per-lane telemetry, kick
  and removal. Snapshot membership and meters are collected together.
  Commands carrying packets and all three cached UDP confirmations check
  the lane generation. Each lane reserves one of the 8,192 inbox slots
  for cleanup before activation. A full inbox can refuse setup.
  [Regression tests](../crates/l2tunnel-runtime/src/hub/tests/registration.rs)
  cover rejection without ghost sessions, saturated teardown, stale
  generation removal, cancelled setup and dropped replies. All 83 selected
  serial Linux Hub tests and runtime all-target all-feature Clippy passed.
  Replacement still retires displaced sessions. A failed attachment does
  not restore a displaced connection.

#### Verification at `c558f5d`, 2026-12-13

* `python3 tools/check.py` passed on the working tree using the serial
  optimized test profile with debug assertions and overflow checks.
  The logs in `work/common-hub-migration-20261213/` record 3,191 passing
  Rust test executions, six ignored and zero failures, plus 1,895 simulator
  tests and two subtests. The seven prior edits remained unstaged.
  The unmodified Git archive passed all 80 selected Hub tests with
  `cargo test --offline --locked -j 6 -p l2tunnel-runtime --lib -- hub::`.
  The three additional working-tree tests cover pacing, adaptive FEC
  and paired FEC metrics.
* The loopback comparison between archived `d62e9e2` and `c558f5d`
  passed 72/72 combinations of client and server revision, UDP, TCP/TLS
  and QUIC, and legacy, Direct, Swift ARQ/FEC, Aligned and Packed.
  Four separate interrupted Swift reconnect cases passed. The local
  `mixed4/README.md` documents the injected fixture and receipt hashes.
  Offline Windows GNU x86-64 and Android arm64 Rust cross-checks passed.
  Device behavior remains unqualified.
* The working-tree release build of `l2tunneld` and `l2tunnelctl`
  passed with `cargo build --offline --locked --release -j 6` targeting
  those two packages. Both hashes verified in `release-ports4.sha256`.
  The commands below each exited 1 before the first cell. The host
  enforced no-new-privileges on sudo. Both `ip netns list` outputs
  were empty. Classification, native slow-peer performance and
  throughput regression remain unverified. Retain the live adapters
  pending the native gates. No release was cut.

```sh
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a2 \
  --output-dir work/common-hub-migration-20261213/ogfw-ports4
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-ports4
```

#### Hub control and datagram routing, 2026-12-13

* Phases 1 and 4, FIX-07 / FIX-11 / HUB-PAR-02. The portable
  [control codec](../crates/l2tunnel-hub/src/control.rs) owns the 16
  message layouts, the two meter formats and the size limit for a tagged
  test frame. Runtime re-exports preserve the original paths. One buffer
  now holds the tag, header and payload. A 512-byte budget previously
  produced a 514-byte probe. The runtime now admits 485 payload bytes
  and rejects 486 before MUX classification. The untagged compatibility
  encoder retains its original 1,200-byte cap.
  [Five wire-vector tests](../crates/l2tunnel-hub/src/control/tests.rs)
  passed against the extracted `c558f5d` codec before the move.
  The moved codec passed the same vectors and tagged boundary checks.
  All 12 Hub library tests and 84 selected Linux Hub runtime tests passed.

* Phase 4, FIX-07 / HUB-PAR-02. Consolidated the listener indexes into
  [typed datagram routes](../crates/l2tunnel-runtime/src/hub/server/datagrams.rs).
  A plain UDP replacement previously removed an unrelated OpenVPN route
  if the two 32-bit SSRCs shared their low 24 bits. A temporary archive of
  `fc9a7e7` with SSRCs `0x11123456` and `0x22123456` timed out. Changing
  the latter to `0x22123457` passed. The original collision passed with
  the new dispatch code, including control and user traffic after reconnect.
  Each route follows the registered worker's cancellation signal. Worker
  queue admission precedes payload copying. OpenVPN ID selection checks
  active and pending projections and stops after eight draws. All 86
  selected Linux Hub tests passed, including the collision and exhaustion
  unit cases. The forced-ID loopback test used a mock TUN.

* Phases 1 and 4, FIX-05 / FIX-07. The three UDP formats now use one
  [handshake cache implementation](../crates/l2tunnel-runtime/src/hub/server/handshakes.rs)
  with independent tables. Each allows eight pending requests per source
  IP and 128 total, plus 128 cached confirmations with one entry per
  peer lane. OpenVPN-like setup previously omitted the per-IP bound.
  OpenVPN-like and obfuscated UDP confirmations previously relied on time
  alone to limit retention. Idle sweeps and request-time checks now expire
  both stages. Matching duplicates replay original bytes without refreshing
  the deadline. The [tests](../crates/l2tunnel-runtime/src/hub/server/handshakes/tests.rs)
  check actual UDP replay bytes, source and digest mismatches, replaced
  generations, capacity eviction and exact expiry. All 89 selected serial
  Linux Hub tests passed.

* Phase 4, FIX-07 / FIX-12. The three UDP formats now share the
  [confirmation and worker transition](../crates/l2tunnel-runtime/src/hub/server/workers.rs).
  It verifies the client confirmation, builds the negotiated pipeline,
  prepares the exact carrier reply and awaits successful registration
  before publishing a worker. Encoding failure therefore cannot leave a
  newly registered lane. The transport-specific packet runners remain
  separate. Runtime all-target all-feature Clippy and 89 serial Linux Hub
  tests passed. The forced SSRC collision test passed again after this move.

#### Hub datagram verification at `ddb12b4`, 2026-12-13

* FIX-05 / FIX-07 / FIX-11 / FIX-12. On Linux, `python3 tools/check.py`
  passed with offline dependencies, serial Rust tests, test optimization
  level 1, debug assertions and overflow checks enabled. Formatting and
  Clippy passed. There were 3,203 passing Rust test executions, six
  ignored, 1,895 passing simulator tests and two passing subtests. The
  working tree included seven pre-existing edits. Separately, all 86
  selected Hub runtime tests passed on a clean archive of `ddb12b4`.
  Windows GNU x86-64 and Android arm64 Rust target checks passed.
  Device operation remains unverified.
* Archived `d62e9e2` and `ddb12b4` passed all 384 single-lane Hub
  loopback cases across all four client/server version pairs. Each
  mock layer (TAP and TUN) exercised six profile requests on QuicLike,
  OpenVpnLike, UdpObfs, MediaLike, TlsLike, StunLike, TCP/TLS and QUIC.
  Checks covered byte-exact bidirectional delivery, asymmetric rates and
  remote meters for negotiated sessions, plus live tuning for Swift FEC.
  Each layer had 184 exact selections and eight expected Direct fallbacks
  from Swift on TCP/TLS without a [raw capsule](../crates/l2tunnel-hub/src/transport_profile.rs).
  Four additional old-client/new-server Swift interruption and reconnect
  cases passed on mock TUN over UDP and QUIC. The [local replay notes](../work/common-hub-migration-20261213/mixed5/README.md)
  cover inputs and hashes. This matrix excludes paired lanes, HTTPS/H2,
  raw packets and native devices.
* Rebuilt both Linux release binaries and verified their hashes against
  `work/common-hub-migration-20261213/release-udp5.sha256`. Both lab
  commands below exited 1 before any cells ran. The host's
  `no_new_privs` flag prevented sudo elevation. Namespace lists were
  empty before and after. Classification and throughput remain unverified.
  Keep the separate live adapters pending native qualification.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a3 \
  --output-dir work/common-hub-migration-20261213/ogfw-udp5
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-udp5
```

#### Hub listener ownership and admission, 2026-12-13

* Phases 3 and 4, FIX-07 / FIX-12. Two [Linux loopback tests](../crates/l2tunnel-runtime/src/hub/tests/registration.rs)
  completed TCP/TLS member authentication and sent only the first byte
  of the initiation length. At `f4f1665` the socket remained open after
  both the setup deadline and explicit server shutdown. TCP/TLS, HTTPS,
  QUIC and raw listeners now [own and join their handlers](../crates/l2tunnel-runtime/src/hub/server/accepted.rs).
  Each listener admits at most 128 pending setups. The deadline starts
  at accept and covers outer authentication, Noise, registration and the
  final confirmation write. Raw acknowledgement remains a separate,
  interruptible post-confirmation wait. Raw bridge helpers are scoped to
  their handler. Both reproductions, invalid timeout and paused-clock
  capacity tests passed among 93 selected Linux Hub tests. Raw socket
  operation still needs a privileged lab.

* Phase 4, FIX-07 / FIX-12. Seven server-side Noise handshakes now
  use one [admission path](../crates/l2tunnel-runtime/src/hub/server/admission.rs).
  The authenticated peer record travels with the challenge through
  fabric registration. Stream member authentication and signed UDP
  payloads retain different proof requirements. Binding tags, HTTPS
  legacy protection, TCP capsule policy, QUIC limits, UDP replay filters
  and OpenVPN ID selection stay carrier-specific. The [member and PSK
  tests](../crates/l2tunnel-runtime/src/hub/tests/registration.rs)
  passed before and after consolidation, including wrong-key rejection,
  mismatched identities and successful legacy and negotiated sessions.
  All 95 selected Linux Hub tests passed.

* Phases 1 and 4, FIX-07 / FIX-12. A queued lane at `dd4c62e` could
  attach after revocation and re-addition of an identical record.
  [Live membership](../crates/l2tunnel-runtime/src/hub/membership.rs)
  now publishes registry, allowlist and PSK changes under one lock.
  The admission challenge and lane request carry a per-peer generation
  and quota. The fabric checks that generation before attachment and
  handles revocation and cleanup together. Failed additions preserve
  the previous list. A staged key survives initial addition and is
  removed on revocation. All 96 selected Linux Hub tests passed,
  including the [queued registration regression](../crates/l2tunnel-runtime/src/hub/tests/registration.rs),
  an unaffected peer, rejection of an outdated key and live QUIC revocation.

* Phase 6, FIX-07. Scoped the raw listener's channel import to the
  Linux and Android implementations after removing it from the portable
  signature. Offline locked Cargo checks for `l2tunnel-windows` on
  `x86_64-pc-windows-gnu` and `l2tunnel-android` on
  `aarch64-linux-android` passed without warnings. These are compile checks.

* Phase 4, FIX-07 / FIX-12. A clean archive of `977ece3` passed all 93
  selected Hub runtime tests. The [archived compatibility run](../work/common-hub-migration-20261213/mixed6/README.md)
  against `d62e9e2` passed **796/796** loopback cases. For each of
  mock TAP and TUN, 216 single-lane and 180 paired cases cover all four
  revision pairs and nine carriers, adding HTTPS/H2 to the earlier eight.
  Paired cases use the same carrier on each lane and an explicit profile.
  Checks include lane count and binding, negotiated mode on both lanes,
  bidirectional bytes, asymmetric budgets, meters and Swift FEC tuning.
  Sixty-four Swift requests selected Direct on HTTPS or TCP/TLS without
  a raw capsule. Four additional TUN cases passed interrupted Swift
  reauthentication. The 52 smoke cases overlap the main run. Native
  devices, raw sockets, mixed-carrier pairing and throughput are outside
  this matrix.

#### Common and Hub service recovery, 2026-12-13

* Phase 3, CL-38 / FIX-12. The first full workspace run after the
  admission changes timed out waiting for Common outage exhaustion.
  The same binary passed the test three times in isolation. The cause
  of the six-second timeout is unresolved. Separately, two paused-clock
  tests reproduced missing or inactive status during fresh authentication,
  contrary to the [local API](../crates/l2tunnel-client-core/src/local/operations.rs).
  [Recovery tracking](../crates/l2tunnel-client-core/src/service/recovery.rs)
  now distinguishes backoff, authentication, exhaustion and idle.
  The [service owner](../crates/l2tunnel-client-core/src/service/owner.rs)
  publishes recovery and the new generation together, keeps automatic
  attempts out of the user request ledger and accounts for late setup
  results. Closing the owner clears unfinished retries. Four clock tests
  and the original outage case with the same timeout and an additional
  status assertion passed. All-target all-feature client-core Clippy and
  Windows GNU and Android arm64 Rust target checks passed.

#### Verification at `1ac17a4`, 2026-12-13

* `python3 tools/check.py` passed on Linux with the seven pre-existing
  edits present. The offline test build used optimization level 1, debug
  assertions, overflow checks and one Rust test thread. Formatting, Clippy,
  documentation and CLI checks passed. The [final local log](../work/common-hub-migration-20261213/check-isolated6.log)
  records 3,214 passing Rust test executions, six ignored, 1,895 simulator
  tests and two subtests. The Common outage case passed in both final
  workspace runs. The penultimate run timed out reaping the silent helper
  in `tools.test_proxy_measured_native_smoke`. Five direct reruns and the
  full standalone run passed without changing either timeout. The earlier
  failures coincided with release builds. Their cause is unconfirmed.
* Both Linux release binaries were rebuilt from the working tree and
  matched `work/common-hub-migration-20261213/release-recovery6.sha256`.
  The lab commands below each exited 1 before running a cell because
  `no_new_privs` prevented sudo elevation. Both network namespace
  inventories were empty. Classification and throughput remain unverified.
  No release was cut and neither live delivery adapter was removed.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a5 \
  --output-dir work/common-hub-migration-20261213/ogfw-recovery6
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-recovery6
```

At `1ac17a4` the [Hub client](../crates/l2tunnel-runtime/src/hub/client.rs)
had eight initiator paths, including fragmented TCP/TLS and the raw
bridge. The following phase 4 changes cover their setup and lifetime.

#### Hub client setup lifetime, 2026-12-13

* Phase 4, FIX-07 / FIX-12 / HUB-PAR-02. Two authenticated loopback
  listeners that withheld M2 reproduced indefinite waits past the
  configured deadline in single and paired setup. A zero timeout also
  returned the wrong error. TCP uplink cleanup on caller cancellation
  already passed. The [client deadline](../crates/l2tunnel-runtime/src/hub/client/deadline.rs)
  now bounds the entire call, including the injectable UDP path. Paired
  callers use the shorter configured timeout for both lanes together.
  File-based clients set both to the same value. Pending lanes signal
  shutdown if setup is interrupted. A scoped task set owns the raw
  reader and bridge driver across cancellation and handoff.
  All four [setup tests](../crates/l2tunnel-runtime/src/hub/tests/registration/setup.rs)
  passed with `cargo test --offline --locked -p l2tunnel-runtime --lib hub::tests::registration::setup`.
  All-target all-feature runtime Clippy passed with warnings denied.
  The tests use TCP loopback and invalid UDP configurations. They do
  not exercise raw sockets.

* Phase 4, FIX-07 / FIX-12 / HUB-PAR-02. All eight client paths now
  use one [Noise exchange](../crates/l2tunnel-runtime/src/hub/client/handshake.rs).
  The protocol clock includes time spent in socket setup, authentication
  and any previous lane. Client and server share the deployed
  [transcript tags and legacy protection](../crates/l2tunnel-runtime/src/hub/transcript.rs).
  Streams keep their legacy offer encoding. UDP retains its signed proof,
  optional timestamp and salt, bare identifiers, carrier framing and
  retransmission rules. The [socket helper](../crates/l2tunnel-runtime/src/hub/client/socket.rs)
  applies the same protector on initial UDP bind and roaming. QUIC retains
  its port selection. Tests cover a rejected TCP socket before connect,
  protected UDP plus fragmented TLS pairing and rebinding, a paused
  protocol clock and truncated or unrelated datagram replies.
  `cargo test --offline --locked -p l2tunnel-runtime --lib hub::` passed
  104 tests. Runtime Clippy passed with all targets and features and
  warnings denied. Locked offline Cargo checks passed without warnings
  for Windows GNU x86-64 and Android arm64 after scoping the Unix field.
  These are compile checks only.

* Phases 2 and 4, DGUI-14 / FIX-07 / FIX-12. One
  [lane launcher](../crates/l2tunnel-runtime/src/hub/client/launch.rs)
  now binds ports, telemetry, command queues and shutdown to the
  authenticated carrier and assignment. Seven sites previously supplied
  their own lane metadata and a separate UDP flag. Paired setup and
  updates now share one cancellation guard. A Linux [client-core test](../crates/l2tunnel-client-core/src/hub_config/tests.rs)
  reproduced four incorrectly enabled cover choices on each of
  OpenVPN-like and UDP-obfs. The [operation](../crates/l2tunnel-runtime/src/hub/client_operations.rs)
  and [API projection](../crates/l2tunnel-client-core/src/carriers.rs)
  now require ordinary UDP on the negotiated primary lane. Socket
  roaming remains available for all three UDP framings. All 11
  Hub configuration tests including that regression,
  three carrier inventory tests and 104 Hub runtime tests passed on
  Linux. Both crates passed all-target all-feature Clippy with warnings
  denied. Windows GNU x86-64 and Android arm64 compile checks passed.

#### Hub client interoperability, 2026-12-13

* Phases 1 and 4, FIX-07 / HUB-PAR-02 / HUB-PAR-04. A clean archive
  of `5c04efa` passed 101 Hub runtime tests. The [loopback replay](../work/common-hub-migration-20261213/mixed7/README.md)
  paired it with `d62e9e2` in all four revision combinations. Only the
  archived test fixture changed. The remaining crate and app sources
  matched their hashes. The first smoke run passed 88/92 cases.
  Four UDP/QUIC tests required successful tuning across different
  negotiated path MTUs. This conflicted with the existing fixed path
  MTU rule. Original logs remain in `mixed7/initial`.
* The revised harness tested successful tuning at matching path MTUs
  and refusal at unequal defaults separately, with unchanged production
  code. **1,020/1,020** cases met their expectations. Mock TAP and TUN
  each passed 240 single and 264 paired cases, including fragmented TLS.
  The 128 mixed pairs included UDP with QUIC and UDP with fragmented
  TCP/TLS in both directions. In 96 cases a Swift request selected
  Direct on TCP/TLS or HTTPS. Eight additional current-client tests
  verified local refusal, both profiles unchanged and subsequent
  delivery with path MTUs 1,350 and 1,400. Four TUN reconnect cases
  checked Swift reauthentication. The 100 smoke tests overlap the matrix.
  The replay excludes raw sockets, native devices and performance.
* **Rolling upgrade limitation.** Eight separate old-client diagnostics
  and a follow-up probe read each lane's remote meters. The four old/old
  controls applied FEC 1/8 and the primary path MTU to both lanes. In
  **4/4 old-client/current-server cases** the old client reported
  success on both lanes, yet the server applied 1/8 only to the primary.
  The secondary retained 1/4 and its own path MTU. This disagreement
  falls outside the positive matrix. The [upgrade guidance](modules/multi-client-hub.md#hub-v2-transition-limits)
  recommends clients first. Paired commits are still sequential.

#### Verification at `5c04efa`, 2026-12-13

* [Local Linux check](../work/common-hub-migration-20261213/check-client7.log)
  passed with all seven pre-existing edits present. The serial offline
  run of `python3 tools/check.py` used test optimization level 1 with
  debug assertions and overflow checks. Formatting, workspace Clippy,
  3,223 Rust test executions, documentation, CLI checks, Python harnesses,
  1,895 simulator tests and two subtests passed. Six Rust executions
  were ignored.
* Rebuilt the Linux release binaries and verified both hashes against
  `work/common-hub-migration-20261213/release-client7.sha256`. Both
  [isolated regression attempts](../work/common-hub-migration-20261213/labs-client7.log)
  exited 1 before any cells ran. The host's `no_new_privs` flag prevented
  sudo elevation. The namespace inventories were empty before and after.
  Classification, throughput and native device behavior remain unverified.
  No release was cut.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a6 \
  --output-dir work/common-hub-migration-20261213/ogfw-client7
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-client7
```

#### Common transaction ownership, 2026-12-13

Phase 6, FIX-07 / CTS-02 / CTS-03 / MBS-05. The private family, backend
and reservation traits had one implementation each. [CommonState](../crates/l2tunnel-runtime/src/secure_udp/transport/transactions.rs)
now owns the concrete Bank and typed Peer directly. The public leased Peer,
complete catalog and envelope checks, stage ordering and Hub adapter remain
unchanged. Runtime tests for `common_engines::` and `transactions::` passed
10/10 before and after specialization, including three new cases covering
stale and mismatched leases, matching retirement, interruption and expiry.
Runtime Clippy passed with all targets, all features and warnings denied.
The parent lifecycle and native gates remain open.

#### Common storage admission, 2026-12-13

Phase 6, FIX-07 / MBS-05 / CTS-02. [EngineSettings and BankPlan](../crates/l2tunnel-runtime/src/secure_udp/transport/common_engines.rs)
replace the private constructor chains. Catalog sizing requests the original
non-diagnostic baseline. Admission freezes the selected settings and actual
inventory once. Construction consumes that inventory and preparations reuse
those settings with the new epoch and selected fragment policy. Activation
uses the admitted feedback overhead. Both initialization timing boundaries
remain observable.

The focused Linux run passed 21/21 with serial test threads, including the
independent compact capacity check with diagnostics off and on, one-byte
budget refusal, actual UDP switches, fragment groups and retained native
writes. Runtime all-target all-feature Clippy passed with warnings denied.
These checks cover the bank charge and its original external subtotal.
Complete external resource qualification remains open.

#### Common driver ownership, 2026-12-13

Phase 6, FIX-07 / CTS-02. The [driver](../crates/l2tunnel-runtime/src/secure_udp/transport.rs)
now holds the reserved transaction state and typed native queue directly.
The StateCell allocation remains fallible and accounted. Only the single-case
enums and infallible accessors disappeared. The generation lookup, queue
lease, original write deadline and transaction deadlines remain checked.
Seven fixtures share the same active-engine drain predicate. Tests that
check a specific epoch or outstanding feedback still make those checks.

Linux passed the full `secure_udp::transport::` filter (167/167) and runtime
all-target all-feature Clippy. Windows GNU x86-64 and Android arm64 Rust
checks passed. Device qualification remains open. Inspection of the existing
write path exposed an independent transient-error handling issue.

#### Common native write failure, 2026-12-13

Phase 6 follow-up, FIX-07 / CTS-02 / MBS-05. At `e41fbb0` the new
[device fault case](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/native_batch.rs)
failed on the first Interrupted write. The transport converted the error
to success, which let the driver commit a pending Bank token. Four control
cases passed. The fixed driver retains the original bytes, age, deadline,
identity and token on Interrupted, NetworkDown and the existing Linux
transient error set. A 1 ms write-only retry delay prevents a busy loop
without clearing cached writable readiness. Actual WouldBlock still clears
readiness. The original stall, operation and session caps still apply.

All five cases passed after the fix, including Linux EIO and ENOBUFS,
no early retry, no false delivery or WouldBlock count, exactly one received
packet after recovery and NativeStall at the original cap for a second
packet. Runtime Clippy passed with all targets and features. This used
an injected Unix device with a real datagram peer. Physical device and
throughput qualification remain open.

#### Common device module, 2026-12-13

Phases 4 and 6, FIX-07 / MBS-05. [Native admission and completion](../crates/l2tunnel-runtime/src/secure_udp/transport/common_native.rs)
now own the original queue, readiness handling, scan and write grants
together. Removed three forwarding methods and the redundant queue space
accessor. Direct and ACK-coalesced reads share device accounting while
retaining their separate post-read clock, generation and admission order.
The loop still owns selection, direction priority and the remaining grant.

The serial Linux runtime filter `secure_udp::transport::` passed 168/168
with the new device fault case. Runtime all-target all-feature Clippy
passed with warnings denied. Offline locked checks for `l2tunnel-windows`
on `x86_64-pc-windows-gnu` and `l2tunnel-android` on `aarch64-linux-android`
passed. Neither cross-target check exercises a physical device.

#### Verification at `a27035d`, 2026-12-13

The five checkpoints from `60e0bcc` through `a27035d` cover the private
transaction implementation, admitted settings, driver ownership, failed
device writes and native module layout. The working tree included the seven
pre-existing tracked edits. Their added and removed lines still match the
saved patch. The following results apply to that combined tree on Linux.

* `python3 tools/check.py` passed with the temporary offline Python
  environment and the serial Rust test settings below. Rust reported
  3,228 passes, six ignored and zero failures across invocations.
  Python unittest groups ran 152 (five skipped), 73, 132 and 295 cases.
  The simulator reported 1,895 passes plus two subtests. The checklist
  validator reported 1,916 unique IDs, 1,274 checked and 49 parity gates.
* The release build succeeded. Both SHA-256 checks passed against
  `work/common-hub-migration-20261213/release-common8.sha256`. No publication
  or release was performed.
* Both isolated commands exited 1 before the first cell. The host set
  `no_new_privs`, preventing sudo elevation. Both namespace inventories
  were empty. No classification, speed or throughput regression conclusion
  follows. The logs are in `work/common-hub-migration-20261213/` under
  `check-common8.log`, `release-common8.log` and `labs-common8.log`.

```sh
CARGO_PROFILE_TEST_OPT_LEVEL=1 CARGO_PROFILE_TEST_DEBUG=0 \
CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true \
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
RUST_TEST_THREADS=1 CARGO_BUILD_JOBS=8 CARGO_NET_OFFLINE=true python3 tools/check.py
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a7 \
  --output-dir work/common-hub-migration-20261213/ogfw-common8
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-common8
```

The remaining [driver](../crates/l2tunnel-runtime/src/secure_udp/transport.rs)
branches around `has_transactions`, input allocation and wake selection
need a separate call-path check. The transaction state is permanent, but
progress and connection reuse temporarily take the runtime. Preserve that
borrow boundary and test reentry and missing-input errors before retiring
fallbacks. Common and Hub still require independent native completion and
mixed-version qualification before a live adapter change.

#### Common driver fallbacks, 2026-12-13

Phase 6, FIX-07 / CTS-02. At `50e2071` three new
[reentry cases](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected.rs)
failed with the runtime deliberately borrowed. A second input transfer could
allocate fresh buffers, control service could skip transaction progress and
UDP could count a send attempt using a different clock. These are forced
internal states. No normal-session reproduction is claimed.

The [driver](../crates/l2tunnel-runtime/src/secure_udp/transport.rs) consumes
only the originally reserved inputs. It uses the permanent transaction state,
the injected send clock and the leased control dispatcher. Progress and I/O
reject reentry. Connection reuse borrows its fields in place. Only synchronous
transaction progress takes and restores the runtime. The old all-stream hint
remains test-only for the independent control contract. All 42 controls and
the three new cases passed with serial Linux test threads after the change.
Runtime Clippy passed with all targets and features and warnings denied.

#### Common command setup cancellation, 2026-12-13

Phase 3, FIX-12 / CL-38. Before driver startup the command receiver already
exists but its meter, rate and carrier ports do not. At `1e58b59` both new
[handle tests](../crates/l2tunnel-runtime/src/secure_udp/transport/common/command_tests.rs)
failed. Dropping the receiver could strand queued calls and leave the
producer accepting new calls. Its destructor now closes all three services
even if setup never reaches port installation. The installed port close
paths remain idempotent. The two deterministic first-poll and cancellation
cases passed after the change, including a full wake channel. Runtime
all-target all-feature Clippy passed with warnings denied.

#### One bounded request per Common service, 2026-12-13

Phases 3 and 4, FIX-12 / FIX-07. Meter reads, rate updates and carrier
switches use separate instances of the same [command slot](../crates/l2tunnel-runtime/src/secure_udp/transport/command_slot.rs).
Each keeps a single queued or in-flight reply, its own nonzero wrapping
sequence, typed Busy and Closed results and an idempotent close. Waiter
cancellation cannot release work already admitted. Validation, wire
correlation and deadlines remain with each service. Replies wake callers
after the slot lock is released.

Five Linux cases passed covering queued and in-flight closure, early and
duplicate completion, a dropped waiter, ID wrap, independent service IDs,
typed failures, invalid rates and a full wake channel. Runtime all-target
all-feature Clippy passed with warnings denied.

#### Common control receiver and dispatch, 2026-12-13

Phases 3 and 6, FIX-12 / CL-38. The loop now selects the optional
[Common command receiver](../crates/l2tunnel-runtime/src/secure_udp/transport/common.rs)
directly. Removed two single-case enums. The sender and receiver share
named service handles. Device MTU and UDP protection hooks remain specific
to the receiver. One wake causes the loop to check all services. A full
channel already schedules that turn. Channel capacity, shutdown priority
and alternating socket and device selection are unchanged.

Twelve focused Linux cases passed, including first closure of the last
sender, continued I/O with the request branch disabled, work wakes,
cancellation and maintained carrier termination. Runtime Clippy and
Windows GNU x86-64 and Android arm64 Rust checks passed.

#### Common meter and rate reply custody, 2026-12-13

Phases 1 and 4, FIX-05 / FIX-07 / MCSR-09 / LT-06. At `198b3c7` all
seven new [reply cases](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/control_replies.rs)
failed and five controls passed. Direct profile dispatch in a local Common
fixture reproduced replies completing before Control admission, expiry
losing to a reply at the original cap, bad status codes changing the
budget, and applying another change without space for its ACK.

[Shared profile exchange](../crates/l2tunnel-runtime/src/secure_udp/transport/profile_exchange.rs)
retains each service's encoded request, expected fields, original deadline,
submission flag and bounded FIFO. Both paths check expiry before dispatch.
Only an admitted, matching request can complete. Rate responses must echo
both directional values and the expected status code. The responder
reserves ACK space before applying. All 12 cases and runtime Clippy passed.
These tests exercise profile dispatch and real Control backpressure with
locally supplied decoded messages. The existing wire protocol still
does not guarantee paired atomic application if the ACK is lost.

#### Common UDP switch evidence, 2026-12-13

Phases 1 and 4, DGUI-14 / FIX-05 / FIX-07. On the pre-fix driver at
`78a04f0`, all six new [socket and dispatch cases](../crates/l2tunnel-runtime/src/secure_udp/transport/carrier_switch/state_tests.rs)
failed and both existing controls passed. The first debug run exhausted
the test stack. An 8 MiB rerun isolated the assertions and boxing the
nested test setup restored the default stack.

Only a responder accepts a proposal. Ready and Refuse must match a
submitted, live operation and its phase. Commit binds the standby port,
token, target and deadline. After Commit admission, either a matching
confirmation or a fresh full-tag record on the standby can promote it.
The fallback removes configured UDP masking and uses the same single
Records open, replay window and delivery path as normal input. Short-tag
and CRC data wait for path confirmation and cannot advance the replay
window there. All eight filtered tests and runtime Clippy passed on Linux.
The tests inject decoded control and use connected loopback sockets.
Timeout after submission cannot establish the remote outcome. No change
to wire bytes or claim of two-sided recovery after lost confirmations.

#### Common standby socket lifetime, 2026-12-13

Phases 3 and 4, CL-29 / DGUI-14 / FIX-12. At `859514b` a never-ready
platform callback held the driver inside a service turn until the test
watchdog expired. The other eight switch tests passed. Both roles now
own one bind and protection future inside the pending phase. Polling
returns immediately on Pending, uses the existing 25 ms standby timer,
and expires at the original cap. Both roles publish connected addresses,
credit, effective cover and switch count through the same promotion path.
The regression checks one invocation, continued turns, timer bounds,
expiry and the unchanged active snapshot on each side.

All 190 Common transport tests and runtime Clippy passed locally.
Windows GNU x86-64 and Android arm64 Rust cross-checks passed. These
checks use cooperative futures and do not qualify platform callbacks
that block synchronously inside poll or actual device route protection.

#### Verification at `3e216cc`, 2026-12-13

The seven Common checkpoints from `1e58b59` through `3e216cc` remove the
remaining driver fallbacks, share command and reply handling, and bound
standby setup. The Linux working tree included seven pre-existing tracked
edits. Their added and removed lines matched the saved patch.

* `python3 tools/check.py` passed with the same offline Python environment
  and serial optimized Rust settings as at `a27035d`. Across invocations
  Rust reported 3,250 passes, six ignored and zero failures. The four
  unittest groups ran 152 (five skipped), 73, 132 and 295 cases.
  The simulator passed 1,895 cases and two subtests. Both service-level
  migration tests and the platform callback success and refusal case passed.
* The release build and both SHA-256 comparisons passed. Local evidence
  under `work/common-hub-migration-20261213/` includes `suite9.log`,
  `targets9.log`, `check-driver9.log`, `release-driver9.sha256` and
  `labs-driver9.log`. Nothing was published.
* Both lab commands exited 1 before the first cell because the host set
  `no_new_privs`. Both namespace inventories were empty. Classification
  and throughput remain unmeasured. Keep the separate live adapters pending
  native completion, slow-peer isolation and mixed-version qualification.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a8 \
  --output-dir work/common-hub-migration-20261213/ogfw-driver9
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-driver9
```

#### Hub test ownership, 2026-12-13

Phases 1 and 3, FIX-05 / FIX-12 / TT-03. At `df93c8a` cancelling the
wrong ID returned `unknown_test` and aborted the actual task. The
[daemon loopback fixture](../crates/l2tunnel-client-core/src/hub_config/tests.rs)
still saw Running after five seconds. The new [Hub test owner](../crates/l2tunnel-client-core/src/service/hub_tests.rs)
keeps the abort handle and report together, checks IDs before cancellation
and retains the right report for each waiter across replacement. Every
ping sample now comes from one measured echo. Unsupported speed stream
counts and durations get explicit refusals. Common installs the address
check when the session is created, including on a passive responder.

Six focused client-core tests and strict Clippy passed. The expanded
debug fixture initially exhausted the stack. It now polls API requests
in a separate joined task and boxes large replies on the default stack.
The [test contract](modules/tunnel-tests.md#hub-v2-service-tests) records
the timing, measurement and cancellation limits.

#### Android Hub test dispatch, 2026-12-13

Phase 3, CL-38 / FIX-12 / TT-03 / TT-04. The Android service replaced
its independent JSON test tasks with the typed Hub test owner. Session
replacement closes the previous owner. Android selects a single flow on
Hub, keeps four TCP streams on Common and reports refused actions as
errors. The Linux Android bridge fixture connects a Hub peer, sends
framed local API requests and verifies replies, stale IDs, refusal and
cancellation on replacement. Eight Rust tests and Clippy passed. The
offline Gradle `:app:testDebugUnitTest` run with the Android JDK passed
39 JVM tests. Windows GNU x86-64 and Android arm64 Rust checks passed.
No native Android deployment or VPN measurement was performed.

#### Desktop Hub test controls, 2026-12-13

Phase 2, TT-04 / DGUI-14. The [desktop panel](../crates/l2tunnel-desktop-ui/src/test_panel.rs)
uses the observed Hub session to show single-flow tests and the service
duration limit. Common keeps its separate stream and duration preferences.
Two panel tests and desktop Clippy passed locally.

#### Live command and sample ownership, 2026-12-13

Phases 1 and 3, FIX-12. Common captures the runtime frame and arrival
time together. Metrics read counters and meter detail from that frame.
Service discovery distinguishes a readable local proxy table from full
metrics, and requires a sample for Common. Both new discovery assertions
failed at `3d67dbd` before the change. Profile CRUD and live actions now
have separate dispatch modules. Rate and cover completions reject a
replaced backend with `session_changed`. Tuning checks its target again
at admission. No v5 schema or traffic changes.

Linux `cargo test -p l2tunnel-client-core` with focused filters passed 30
cases including a stale completion, a real proxy pair and remote CSR
paging. Strict package Clippy passed. The split also resolved the debug
test stack overflow seen during this change on the remote CSR path,
with the default thread stack and unchanged remote test.

#### Desktop local meter access, 2026-12-13

Phase 3, DGUI-14 / FIX-12. The headless Statistics test at `349e0d8`
reproduced the page rejecting a service offering meters alone. A local
table is now readable before or without a topology sample. Manual and
automatic reads fall back to local when a Common session or Hub client
with metrics is no longer observed. A retained remote selection cannot
make a proxy or Hub server issue a peer request.

Linux `cargo test -p l2tunnel-desktop-ui --lib -- test_panel meters statistics`
passed five tests, including an AccessKit click after a capability change.
Strict package Clippy passed. No display or device qualification.

#### Service verification at `55b279b`, 2026-12-13

The changes from `b4b81ce` through `55b279b` cover Hub test ownership,
Android and desktop controls, live service replies and meter access.
The status and module guides distinguish the two test protocols and
the available tables. The local working tree included the seven prior
runtime and Swift edits.

* `python3 tools/check.py` passed under the offline Python environment
  and serial Rust settings used at `a27035d` (test optimization level 1,
  assertions and overflow checks enabled). Rust reported 3,254 passes
  across invocations, six ignored and no failures. The Python groups
  ran 152 (five skipped), 73, 132 and 295 tests. The simulator passed
  1,895 tests and two subtests.
* Final `cargo check` runs for Windows GNU x86-64 and Android arm64
  passed. These checks and the JVM tests do not qualify native devices.
* Both release binaries built and their SHA-256 checks passed. Both
  labs exited 1 before running any cell because the host set
  `no_new_privs`. Both namespace inventories were empty. There is no
  new classification or throughput evidence. No release was cut.
* Local logs under `work/common-hub-migration-20261213/` include
  `bridge-live10.log`, `android-jvmjdk10.log`, `live-final10.log`,
  `meters-final10.log`, `targets-final10.log`, `check-service10.log`,
  `release-service10.sha256` and `labs-service10.log`.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13a9 \
  --output-dir work/common-hub-migration-20261213/ogfw-service10
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-service10
```

#### Common transport source layout, 2026-12-13

Phase 4, FIX-07. The [transport module](../crates/l2tunnel-runtime/src/secure_udp/transport.rs)
now uses the Rust module tree for 92 files. The separate envelope fixture
retains its path and existing edits. The TCP golden is resolved from the
runtime manifest. The dated review still names the original source paths.

Against `87489c0`, removing path attributes and normalizing the single
fixture lookup and its indentation gave byte-identical bodies. The two
lookups resolved to the same file. All 76 checked transport links in the
edited guides resolved. The Linux all-feature runtime inventory matched
all 544 names before and after. The 190 `secure_udp::transport` tests
passed under `cargo test --offline --locked -p l2tunnel-runtime --all-features --lib`
with the optimized serial settings above. Local receipts are
`paths11.tsv`, `comparison11.log` and `test-layout11.log` under
`work/common-hub-migration-20261213/`.

#### Common driver modules, 2026-12-13

Phase 4, FIX-07. The public `secure_udp::transport` types and private
Driver remain at the same paths. The [event loop](../crates/l2tunnel-runtime/src/secure_udp/transport/driver.rs),
[validation and digests](../crates/l2tunnel-runtime/src/secure_udp/transport/config.rs),
[expiry and control](../crates/l2tunnel-runtime/src/secure_udp/transport/session_control.rs),
[receive dispatch](../crates/l2tunnel-runtime/src/secure_udp/transport/receive.rs)
and [UDP send path](../crates/l2tunnel-runtime/src/secure_udp/transport/send.rs)
are separate modules on that same owner. The root fell from 2,783 to 586
lines. Against `04f640b` all 64 function bodies matched after accounting
for visibility and signature formatting. All 544 runtime test names
matched and the same 190 Common tests passed. Strict runtime Clippy passed
with all targets and features. See `driver-bodies11.log` and `test-driver11.log`.

#### Common UDP write accounting, 2026-12-13

Phases 1 and 4, FIX-07 / CH-29. At `64f5bb9` a wrapped 11-byte record
produced a 19-byte UDP payload but its receipt reported 11. A real Common
driver reported 276 accepted IPv4 bytes against 292 from received datagrams
plus headers. Plain UDP passed both controls. The [carrier](../crates/l2tunnel-runtime/src/secure_udp/transport/carrier.rs)
now owns one writer for physical receipts and direct UDP batches. It
checks whole writes, preserves the record length, and separately counts
the datagram and IP bytes for socket acceptance, wire observations and
serialization timing. The negotiated record geometry and pre-send bucket
charge are unchanged. The two counters can therefore differ even on
successful writes. This is socket accounting, not a capture of link traffic.

Both regressions failed before the change and passed afterward. Linux
runtime Clippy with warnings denied and all 192 Common transport tests
passed. Local evidence is in `udp-red11.log` and `udp-green11.log`.

#### Common member handoff, 2026-12-13

Phases 1 and 4, FIX-07 / CH-05. At `c61e580` the [proxy handoff test](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/proxy_guards.rs)
installed the wrapper on authenticated UDP Parts and verified a proxy
record directly on the receiving peer. The opaque port had discarded
the selected wrapper. It now takes the same [UDP owners](../crates/l2tunnel-runtime/src/secure_udp/transport/common.rs)
as the native port. A record must verify after unwrapping and cannot
verify before. This case isolates handoff after authentication. It does
not test wrapper selection in the initial handshake.

Four native and three proxy paths now share original-deadline checks
before and after construction. Native layer and proxy binding checks
remain distinct. The proxy paths share bridge installation. Runtime
Clippy passed with warnings denied. All 193 Linux Common tests passed.
See `proxy-red11.log` and `proxy-green11.log`.

#### Common record I/O and proxy completion, 2026-12-13

Phase 4, FIX-07. The [record I/O owner](../crates/l2tunnel-runtime/src/secure_udp/transport/common_io.rs)
separates scheduling and sealing, UDP writes, retained-carrier writes,
receive admission, early feedback, rolling recovery work and wake
selection. Both write paths use one final decision for proxy units and
feedback. A prior failure is latched before the physical unit is recorded.
Direct UDP keeps its one observed tick. A retained carrier keeps separate
acceptance and observation times. Neither receipt renews the deadline.

Strict package Clippy and two debug test runs passed. The first included
the three new UDP cases and a late acceptance check. The second passed
17 cases including all ten proxy bridge tests, late and deferred physical
completions and driver reentry. Windows GNU x86-64 and Android arm64
Rust checks passed. See `io-split11.log`, `io-debug11.log` and
`io-cross11.log`. Native platform qualification remains open.

#### Verification at `cca94db`, 2026-12-13

From `04f640b` through `cca94db`, the seven pre-existing tracked edits
matched the saved binary patch byte for byte. Linux `python3 tools/check.py`
passed with the same offline, optimized serial settings used at `55b279b`.
All 544 previous runtime tests ran alongside three new regressions.
Across invocations Rust reported 3,257 passes, six ignored and no
failures. Python groups ran 152 (five skipped), 73, 132 and 295 cases.
The simulator passed 1,895 cases and two subtests.

The release build and both SHA-256 checks passed. Both isolated commands
exited 1 before the first cell because the host set `no_new_privs`. Both
namespace inventories were empty. No new classification, speed or
mixed-version evidence is claimed. See the [proxy compatibility and
accounting limits](modules/carrier-hardening.md#hardening-controls-implemented).
No release was cut. Local evidence under `work/common-hub-migration-20261213/`
includes `inventory11.log`, `check-transport11.log`, `release-transport11.sha256`
and `labs-transport11.log`.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b1 \
  --output-dir work/common-hub-migration-20261213/ogfw-transport11
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-transport11
```

#### Common UDP sender budget, 2026-12-13

Phases 1 and 4, FIX-07 / CH-29 / MOD-RCREDIT-06. At `aa0f5cd` the
[driver test](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/compact_feedback_input.rs)
observed four wrapped datagrams totaling 782 IPv4 bytes. The bucket
debited 750. Plain UDP matched. The [UDP budget](../crates/l2tunnel-runtime/src/secure_udp/transport/udp_budget.rs)
now includes every wrapper in admission, control reserve, wake costs
and sender counters. Each complete fragment group pays once before its
first send. Feedback uses its own record overhead. The negotiated MTU,
sealing and peer credit units stay unchanged. Tight switch targets can
now fail catalog validation at wrapped UDP setup.

Linux debug tests passed for socket totals, all 1–4000 byte bodies at
two fragment overheads, held retries, an undersized inactive target and
one byte short of the Credit threshold. Runtime Clippy passed with
warnings denied before adding the Credit test. See `red-debit12.log`,
`green12b.log`, `clippy12.log` and the five passing cases in
`red-recv12.log`. The separate receive quota case failed there.

#### Common UDP receive quota, 2026-12-13

Phases 1 and 4, FIX-07 / CH-05. At `13ca0d7` a single receive slot
consumed two short wrapped datagrams and returned the third. Both
readiness paths had unbounded discard loops. The [UDP adapter](../crates/l2tunnel-runtime/src/secure_udp/transport/carrier/udp.rs)
now reads one datagram per successful call. The driver counts empty
and malformed UDP inputs as rejected before decoding and applies the
normal per-packet work and deadline checks. A kernel peek can still
precede Tokio readiness. Read and write share checked scratch sizing.

The [loopback case](../crates/l2tunnel-runtime/src/secure_udp/transport/carrier/tests.rs)
failed before the change and passed on both paths afterward. Eleven
focused debug tests passed, along with strict Linux runtime Clippy and
offline Rust checks for Windows GNU x86-64 and Android arm64. See
`red-recv12.log`, `green-recv12.log`, `clippy-recv12.log` and
`targets-final12.log`. These builds do not exercise native devices.

## Handoff status

| Workstream | Verified scope | Remaining work |
| --- | --- | --- |
| [Live tuning](modules/live-tuning.md#tasks) and [in-tunnel tests](modules/tunnel-tests.md#tasks) | LT-01 through LT-06 and TT-01 through TT-05 are closed. The real-TUN pair exercised live FEC and MTU changes and internal ping/upload/download. [Linux receipt](../work/quick-close-20261125/receipt.json). | Platform and installer qualification is tracked separately in the client ledger. |
| [Research recovery](modules/research-recursive.md#tasks) | RRP-04 through RRP-06 and RRP-09 passed local contract tests. The selected Common configuration also passed finite UDP and raw shared-service tests. | Research status coverage, duplicate receipt semantics, Common qualification and 15% native UDP forwarding remain open under RRP-03, RRP-07, RRP-08 and RRP-10. |
| [Meter CSR](modules/meter-csr.md#tasks) | Recovery and MUX meters are published. Common remote paging passed through an authenticated session, and local and remote CLI reads passed on real Linux TUN. | Full collector coverage/identity, the negotiated stream, TCP-proxy remote reads, GUI coverage of the remaining meter families, and comparative overhead. |
| [Hub and Share URIs](modules/multi-client-hub.md#hub-share-uris-l2tunnelv1hub-connect) | Linux Hub runtime, Rust CLI/Desktop provisioning, Android JVM import, editing, encrypted staging and export. | Android VpnService and root attachment qualification on a device. |

The isolated v0.2.1 source passed the 2026-11-29 local Linux workspace check.
The run used the release snapshot while other source edits were underway.
[Source-hashed validation receipt](../work/todo-handoff-20261129/validation.json).

## Item-by-item checklist audit

The 2026-11-29 audit reviewed all 667 open task IDs. It closed 23 with
scope-matched evidence and recorded the acceptance gap for each of the 644
remaining tasks. The reports include historical evidence that could not be
recovered locally. The release source passed the isolated Linux workspace
check. The final checkbox states passed the repository checklist validator.
[Per-task report](../work/todo-audit-20261129/task-audit.txt),
[structured results](../work/todo-audit-20261129/task-audit.json),
[source-hashed check receipt](../work/todo-audit-check-20261129/validation.json).

## Reading order and detailed task lists

The explicit fixed and measured Common proxy slices retain complete follow-up in
[PCOM-01..PCOM-09](modules/common-tcp-proxy.md), including the finite
[measured retained composition](modules/common-tcp-proxy-measured.md). Parent proxy,
switching and platform gates retain their definitions.

Session receiver credit (owner decisions 2026-11-23) is tracked in
[MOD-RCREDIT-01..12](modules/receiver-credit.md): all 12 items are `[x]` closed,
delivering an unreliable authenticated `L2CR` processed-window + drain-rate
message across every Common profile, burst-loss sender range bounds,
`SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` sizing (`0/0` `RcvbufErrors` through 1 Gbit/s),
bounded high-BDP rate-scaled `allowance` (`work/high-bdp-20261125/RESULTS.md`:
`100/10` 81.8%, `200/20` 79.7%, `300/30` 73.4%), and authenticated live
speed-budget tuning (`ProfileTag::RateBudgetV1`). Multi-core scaling above the
1-to-1 single-core CPU ceiling and per-flow transparent TUN active credit
(`FC-*`) remain open.

Rolling TUN native release order and the return-traffic guard are tracked in
[DP-01..DP-08](modules/delivery-policy.md). DP-01..DP-07 are contract-tested;
the owner's native qualification DP-08 is open, so FIX-04 is unchanged.

The current behavior-alignment work is tracked in
[named Python compositions](modules/python-behavior-alignment.md), alongside
[TCP carrier naming](modules/tcp-carrier-naming.md) and
[fixed/measured proxy service](modules/tcp-proxy-service.md). These child ledgers
retain their complete parent gates and distinguish authored code from validation.

The common-session implementation wave is tracked in
[packet security](modules/packet-security.md),
[Noise handshake](modules/noise-handshake.md),
[carrier appearance](modules/carrier-appearance.md),
[protected record composition](modules/secure-records.md) and
[fixed reliable control delivery](modules/control-delivery.md), with
[finite CPU measurement recording](modules/secure-record-performance.md).
The subsequent same-carrier integration is tracked in
[existing-member identity](modules/session-identity.md),
[reusable Swift records](modules/swift-record-engine.md),
[real UDP establishment](modules/secure-udp-establishment.md),
[member admission and tail custody](modules/shared-udp-session.md),
[shared client factory](modules/client-secure-udp.md) and its
[real-factory composition tests](modules/common-session-client-tests.md).
The actual runtime/service integration additionally tracks
[directional scopes and typed control](modules/directional-control.md),
[one reusable Swift policy coordinator](modules/swift-policy-coordinator.md) and
[shared secure-UDP service integration](modules/secure-udp-service.md).
[Generic selected-UDP transactions](modules/generic-secure-udp.md) track generic
engine preparation, switching, and runtime integration across Common profiles.

| Workstream | Detailed checkbox IDs | Specification | Depends on |
| --- | --- | --- | --- |
| Connection/authentication | CONN-* and UDP-* | [Architecture](architecture.md), [carriers](overlay-and-carriers.md) | BASE schema/security decisions |
| Shared point-to-point security | SEC-01..SEC-12 | [Secure session](modules/secure-session.md) | maintained implementation/API review, opaque records, injected time, preserved data protection |
| Common original-carrier native CLI | CCN-01..CCN-03 | [Finite native qualification](modules/common-carrier-cli-native.md) | genuine outer/inner authentication, complete catalog, shared APIv4, owned TAP/TUN and unchanged full acceptance gates |
| Complete configuration wire bounds | TCE-01..TCE-05 | [Explicit encoding](modules/transaction-configuration-encoding.md) | actual typed limits/Peer/lease; selected runtime/resource/API integration remains open |
| Complete directional record policies | RCF-01..RCF-06 | [Canonical record configuration](modules/record-configuration.md) | complete field-preserving values/catalogs; representation does not install a runtime capability |
| Common record engine composition | CRE-01..CRE-08 | [Actual-owner adapter](modules/common-record-engine.md) | reserved `Engine`/`Bank`/driver live in Common; complete resource/fault/parity acceptance remains open |
| Actual transactional queue admission | RAH-01..RAH-06 | [MUX/DRR/Pipeline handoff](modules/record-admission-handoff.md) | actual queues pass 49 local protocol tests and real-profile functional consumers pass; complete resources and runtime/native integration remain open |
| Actual FEC/Reliable reserved backing | RRS-01..RRS-06 | [Record recovery storage](modules/record-recovery-storage.md) | real reusable encoder/decoder/duplex Reliable tested; complete nested allocator/drop qualification remains open |
| Actual Aligned/Packed reserved backing | ARS-01..ARS-08 | [Aligned record storage](modules/aligned-record-storage.md) | actual codecs/duplex endpoints tested; full inventory/matrix and reserved Engine/Bank/runtime integration remain open |
| Actual FlowTable/MUX storage | CQS-01..CQS-06 | [Common queue backing](modules/common-queue-storage.md) | actual fixed backing and borrowed handoff tested; complete Bank/runtime resources remain open |
| Actual reserved Scheduler | QSR-01..QSR-08 | [Scheduler backing](modules/qos-storage.md) | one actual DRR over reserved slots tested; combined resource/stage gates remain open |
| Actual reserved Pipeline | PQS-01..PQS-08 | [Pipeline backing](modules/pipeline-storage.md) | real nested queues/metadata and borrowed common Engine consumers tested; full nested failure/Bank/runtime remain open |
| Actual reserved common Engine | CSE-01..CSE-08 | [Complete Engine backing](modules/common-engine-storage.md) | one actual selected Swift/Aligned/Packed owner and complete queues tested; mixed Bank/runtime and full resources remain open |
| Authenticated fresh-DH lifecycle | SREF-01..SREF-08 | [Session refresh](modules/session-refresh.md) | real selected initial/refresh authority, continuing counters/replay; runtime and retained recovery remain separate |
| TUN active flow control and QoS | FC-01..FC-25 | [Flow control](flow-control.md) | bounded records, authenticated feedback; TCP proxy needs owned TCP legs |
| Internal L2 management/reload | MG-01..MG-08 | [Management protocol](overlay-and-carriers.md) | authenticated session; stable control framing before hot data modes |
| Whole-message control custody | SCM-01..SCM-08 | [Control messages](modules/control-messages.md) | existing ARQ/fragmentation, explicit completion custody and original deadlines |
| Independent common control streams | SCS-01..SCS-08 | [Control streams](modules/control-streams.md) | explicit negotiated binding, independent liveness and shared wire allowance |
| Streamed Swift runtime control | SUC-01..SUC-08 | [Selected runtime custody](modules/streamed-swift-control.md) | authenticated explicit backend, original caps and semantic custody; generic switching remains open |
| Swift byte-transfer correction | SBC-01..SBC-06 | [Bounded bulk transfer](modules/swift-bulk-copy.md) | source-bound perf evidence, exact ownership/bytes and immutable pre/post measurements |
| Swift fallible engine storage | SRS-01..SRS-07 | [Owned engine storage](modules/swift-storage.md) | complete capacity/failure/pool reuse before actual generic driver preparation; GSU-05 and full SW-11 remain open |
| Read-only leased preparation | MPR-01..MPR-05 | [Preparation preflight](modules/transaction-preparation.md) | `MPR-01..05` closed; consumed by Common transaction state/runtime |
| Native completion storage | NQP-01..NQP-05 | [Owned native pool](modules/runtime-native-storage.md) | fallible physical-output custody in the existing driver; full combined memory/API/native gates remain open |
| Generic duplex generations | EGB-01..EGB-03 | [Two-generation bank](modules/runtime-engine-bank.md) | actual prepared/current/draining engines; physical control/native proofs remain external |
| Generic transaction custody | TCS-01..TCS-03 | [Actual State consumer](modules/runtime-transaction-state.md) | one leased Peer, real prepared allocation and whole-message proofs; selected driver integration remains open |
| Native capture tail | NCD-01..NCD-06 | [Bounded capture witness](modules/native-capture-drain.md) | exact final probe fingerprints before capture stop; original final audits and performance gates retained |
| Host-runtime comparison | HRT-01..HRT-07 | [Explicit process host](modules/host-runtime.md) | `HRT-01..07` closed (16-case ABBA evidence verified); eight impaired 80 Mbit/s targets and parent gates remain open |
| Secure UDP diagnostics | SGD-01..SGD-14 | [Capture and setup evidence](modules/secure-udp-diagnostics.md) | implemented bounded IPv4/options/setup/quote/counter observations; all 16 fresh captures verified and checkpoint saved; finite native/kernel evidence retains eight failed 80 targets |
| VXLAN | VX-01..VX-09 | [Overlay design](overlay-and-carriers.md) | `VX-01..08` closed on Linux; Windows/Android `VX-09` open |
| Multi-client hub | Hub (L2/VXLAN/L3), HUB-PAR-01..07 | [Multi-client hub](modules/multi-client-hub.md) | `l2tunnel-hub`, `l2tunnel-switch`, `l2tunnel-router`, `l2tunnel-runtime::hub`, 4-scenario Linux netns + Common-to-Hub parity (`HUB-PAR-01..07`) loopback verified |
| Carrier hardening | CH-01..CH-19 | [Carrier hardening](modules/carrier-hardening.md) | Pure-Rust `udp-obfs`, `https` H2 + fallback handler, QUIC `DummyPrelude`/`KeyedObfs`/`h3`/`sport<=dport` + policed-LAN BBR/adaptive FEC, ClientHello record splitting, `HelloV2`/`M1` anti-replay, `tcp-raw-capsule=off` default, Common DNAT/SNAT compatibility |
| UDP covers | UDP-01..UDP-16 | [Carrier design](overlay-and-carriers.md) | selected authenticated bootstrap; UDP-only is its own gate |
| CLI/GUI/native clients | CL-01..CL-39 | [Client plan](client-design.md) | shared client-core/local API v5; Linux GUI & Android emulator verified, formal Windows/physical Android hardware runs open |
| Python parity | P-* below | [Parity matrix](mode-parity.md) | actual byte codecs/recovery and test traces (49 catalog entries) |
| Kernel/native verification | TEST-* and RELEASE-* | [Test plan](testing.md) | implemented runtime, no mock-only acceptance |
| Swift algorithm and current profile | SW-01..SW-16 | [Swift module](modules/swift.md) | runs over Common Noise/compact secure session (`100/10`–`300/30` Linux TUN passed); full SW-11 & multi-core scaling open |

Current composition work is tracked in the narrower module ledgers:
[packed sender](modules/packed-sender.md),
[context-aware batch validation](modules/packed-validation.md),
[packed recovery](modules/packed-recovery.md),
[packed runtime design](modules/packed-runtime.md),
[proxy client](modules/proxy-client.md),
[native proxy qualification](modules/proxy-native.md),
[standalone UDP native qualification](modules/openvpn-native.md) and
[native UDP drain](modules/openvpn-native-drain.md),
[raw packet-phase design](modules/raw-packet-phase.md) and
[raw owner handoff](modules/raw-owner-handoff.md). Their finite checkpoints
do not automatically complete the broader parent or P-* gates below. New active composition ledgers are
[rolling local/global recovery](modules/local-global-rlnc.md),
[measured proxy client](modules/proxy-measured-client.md) and
[raw TLS transition](modules/raw-tls-transition.md). Completed follow-on bundles
are tracked in [raw packet runtime](modules/raw-runtime.md),
[QUIC owner cleanup](modules/quic-owner-cleanup.md), and
[measured proxy native checks](modules/proxy-measured-native.md). The next raw
composition uses [original native packet opening](modules/raw-native-packet.md)
and the [shared raw client](modules/raw-packet-client.md), with the
[owned raw packet native harness](modules/raw-packet-native.md) tracking its
separate execution gates. The [rolling-frame runtime](modules/rolling-runtime.md)
tracks common MUX, authenticated UDP/QUIC composition and exact shared budgets;
its finite tests do not close the complete Python-family gates.
The [rolling client](modules/rolling-client.md) records explicit API/CLI activation,
and the [rolling native harness](modules/rolling-native.md) tracks owned device,
loss and cross-capture acceptance separately.
The [pressure capture allocation](modules/proxy-pressure-capture.md) records the
bounded native evidence collection required for the corrected proxy pressure run.
The [independent review follow-ups](review-followups.md) track control pacing,
aligned flow retirement and the original base handshake deadline. The
[HTTPS carrier](modules/https-carrier.md) has a separate integration ledger.
The [native window investigation](modules/native-window-qualification.md) separates
actual TCP receive-window control from relay targets and requires sustained
TAP/TUN measurements. The [base deadline](modules/base-handshake-deadline.md) and
[aligned/packed retirement](modules/aligned-flow-retirement.md) passed the
[source22 combined check](../work/implementation-wave22/validation.json).
[Proxy control pacing](modules/proxy-control-pacing.md) and
[rolling/raw retirement](modules/rolling-raw-flow-retirement.md) passed the
[source23b combined check](../work/implementation-wave23b/validation.json).
The [native throughput harness](modules/native-throughput.md) records matched
TAP/TUN delay/loss, actual directional goodput and sampled TCP windows; its
privileged measurement gates are separate from loopback accounting tests.
The [managed profiling and performance gate](modules/managed-profiling.md) tracks
the observed slow native baseline and the required 80 Mbit/s forward target.
The [delivery-window contract](modules/delivery-window.md) separates bandwidth/RTT
outstanding credit from local queue capacity. Its pure tests do not imply runtime
integration or performance acceptance.

## Tested native vertical slice

- [x] [SLICE-01] Retain verified TLS 1.3 through member authentication and application data, with replay/configuration rejection tests. Evidence: [auth tests](../crates/l2tunnel-auth/src/tests.rs).
- [ ] [SLICE-02] Complete native Linux TAP/TUN half/full duplex at 70 ms RTT / 15% loss, including exact-byte IPv4 and IPv6 TCP and owned cleanup. The [historical six-case receipt](../work/native-wave4/receipt.json) covers clean full/half and impaired half only; IPv6 coverage is ICMP, not TCP. Add the missing full-duplex impaired and IPv6 TCP cases before checking this deliverable.
- [x] [SLICE-03] Compose bounded scheduling, MUX, wire and VXLAN without granting management authority to user Ethernet bytes. Evidence: [facade integration](../crates/l2tunnel/tests/pipeline.rs).
- [x] [SLICE-05] Qualify point-to-point Linux kernel VXLAN with explicit offload completion, VNI admission and native IPv4/IPv6/TCP traffic. Evidence: [VXLAN receipt](../work/vxlan-qualified/receipt.json).
- [x] [SLICE-06] Qualify coordinated Off/LZ4/Off compression epochs through the private local API during native TAP/TUN/VXLAN TCP transfer, including impaired half-duplex links. Evidence: [nine-case native receipt](../work/native-managed-logical/receipt.json).
- [x] [SLICE-07] Qualify TLS-bootstrapped UDP forwarding for both custom covers and both suites through native TAP/TUN/VXLAN, with captured MTU bounds, retained control and UDP failure/restoration. Evidence: [36-case independent audit](../work/native-udp-matrix-audit.json).
- [x] [SLICE-08] Integrate systematic Cauchy repair plus ARQ fallback in the authenticated UDP native runtime and qualify both covers/suites, native layers and actual repair transmission. Evidence: [cutover record](modules/compact-wire-cleanup.md), [36-case native Cauchy audit](../work/native-fec-matrix-audit.json).
- [x] [SLICE-09] Integrate fixed-bootstrap transparent-TUN flow credits, weighted DRR and CRC MUX into retained TLS and qualify both duplex modes with None/LZ4 and impaired links. Evidence: [cutover record](modules/compact-wire-cleanup.md), [plain receipt](../work/native-active-plain/receipt.json), [LZ4 receipt](../work/native-active-lz4/receipt.json).
- [x] [SLICE-10] Integrate authenticated measured demand/RTT/native delivery feedback and exact idle retirement; qualify more flows than slots with None/LZ4. Evidence: [None audit](../work/native-active-measured-audit.json), [LZ4 audit](../work/native-active-measured-lz4-audit.json), six native TUN cases, finite measured-growth/retirement scope.
- [x] [SLICE-11] Qualify genuine standalone QUIC authentication and packet forwarding on TAP/TUN/VXLAN with outer TCP blocked, full/paired-half and impaired links. Evidence: [36-case QUIC audit](../work/native-quic-matrix-audit.json), None/LZ4, ARQ/Cauchy, maintained QUIC AEAD, exact probes/TCP payloads, UDP path failure/restoration, actual MTU 1228 with offloads disabled and owned cleanup.
- [x] [SLICE-12] Qualify explicit fixed-credit native TUN TCP proxy in clean full and paired-half modes, with independent IPv4/IPv6 TCP legs, transparent bypass, exact bytes/FIN/native fences and original TLS lane closure. Evidence: [two-case independent audit](../work/native-proxy-clean-audit.json), [stable binary build](../work/native-proxy-full-build/receipt.json); adaptive window growth, impairment and broad platform support remain separate.
- [x] [SLICE-13] Qualify packed records over authenticated custom UDP in six clean Linux TAP/TUN/VXLAN full/half cases with exact payloads, bidirectional complete-packet aggregation, MTU/capture checks and owned cleanup. Evidence: [parallel six-case result](../work/packed-clean-matrix14b/receipt.json), [independent audits](modules/packed-native.md#clean-parallel-native-qualification); other carriers, impairment and complete Python packed parity remain separate.
- [x] [SLICE-14] Qualify explicitly selected measured-proxy TUN connectivity in clean full/half modes with exact IPv4/IPv6 bytes, transparent bypass, actual measurement traffic, native fences and owned cleanup. Evidence: [full audit](../work/native-proxy-measured-full15-audit3.json), [half audit](../work/native-proxy-measured-half15-audit3.json), [scope and failed pressure gates](modules/proxy-measured-native.md). The exact observation build has separately recorded aggregate failures; these clean cases do not qualify adaptive windows or fairness.
- [ ] [SLICE-04] Integrate active credit/QoS, distributed reload, recovery and VXLAN with authenticated native forwarding.

## Existing foundation versus outstanding M0 work

- [x] [BASE-01] Initialize 14 Rust packages with runtime-independent public library boundaries. Evidence: [workspace](../Cargo.toml), [scaffold receipt](../work/implementation-scaffold/validation.json).
- [x] [BASE-02] Define formatting, lint, documentation and local checks plus CI jobs. Follow release CI outcomes under TEST-13. Evidence: [checks](../tools/check.py), [workflow](../.github/workflows/checks.yml).
- [x] [BASE-03] Contract-test bounded inner framing and FIFO/round-robin MUX admission, including malformed sizes and queue limits. Evidence: [wire tests](../crates/l2tunnel-wire/src/lib.rs), [MUX tests](../crates/l2tunnel-mux/src/lib.rs).
- [x] [BASE-04] Contract-test local epoch/attempt guard, conflict rejection and no rollback after possible commit. Evidence: [guard tests](../crates/l2tunnel-session/src/lib.rs).
- [x] [BASE-05] Inventory every Python mode family and separate source evidence from analytical/oracle diagnostics. Evidence: [catalog](../config/mode-catalog.toml), [parity audit](mode-parity.md).
- [x] [BASE-06] Prepare dry-run-only-by-default bridge/TAP/netem topology and unprivileged ownership tests. Evidence: [lab](../tools/netns_lab.py), [tests](../tools/test_netns_lab.py).
- [x] [BASE-07] Contract-test TUN/TAP TCP ownership, system/custom QoS boundary, explicit carrier selection and required UDP cover without claiming runtime implementations. Evidence: [traffic-policy tests](../crates/l2tunnel-core/src/traffic.rs), [carrier tests](../crates/l2tunnel-transport/src/lib.rs).
- [ ] [BASE-08] Freeze a strict runtime configuration schema, canonical encoding, digest and version/migration rules; the mode catalog is not a daemon config.
- [ ] [BASE-09] Specify common resource limits, typed errors, cancellation and observable capabilities before engine integration.
- [x] [BASE-10] Create runtime, flow-control, QoS, TCP-proxy, management and VXLAN crates when their first real behavior is implemented; avoid empty success stubs. Evidence: [workspace](../Cargo.toml), [runtime](../crates/l2tunnel-runtime/Cargo.toml), [flow-control](../crates/l2tunnel-flow-control/Cargo.toml), [qos](../crates/l2tunnel-qos/Cargo.toml), [tcp-proxy](../crates/l2tunnel-tcp-proxy/Cargo.toml), [management](../crates/l2tunnel-management/Cargo.toml), [vxlan](../crates/l2tunnel-vxlan/Cargo.toml).
- [ ] [BASE-11] Introduce pinned audited crypto/runtime dependencies and isolate native unsafe/FFI exceptions from protocol crates.

## M1 connection and authentication

- [ ] [CONN-01] Implement retained TCP/TLS socket ownership through handshake, member auth and user traffic for that compatibility profile; capture the absence of an auth-boundary reconnect. Separately qualify the selected carrier's original connection/socket/five-tuple through common authentication and data, including the requested HTTPS-like TLS-to-packet transition; a separate TCP bootstrap plus UDP data flow cannot satisfy it.
- [x] [CONN-02] Implement server pin/CA verification, no-SNI profile and independently configured cover name without accept-all certificate checks. Evidence: [TLS trust and SNI tests](../crates/l2tunnel-auth/src/sni_tests.rs), [QUIC pin tests](../crates/l2tunnel-quic/src/lib.rs) and [source-stable workspace check](../work/todo-handoff-20261129/validation.json). The [TCP naming and physical-send contract](modules/tcp-carrier-naming.md) tracks the additive implementation; `--sni` (`ClientSni::Named`) and `--server-pin HEX64` SHA-256 leaf cert pinning are now implemented and contract-tested across TCP/TLS, OpenVPN-like, raw-packet, and Quinn QUIC (and exercised in the 80-cell OpenGFW lab).
- [ ] [CONN-03] Implement transcript/exporter-bound member authentication, capability selection, role separation and 0-RTT rejection in retained TLS profiles; integrate shared WireGuard-like session authentication with equally explicit peer/carrier/configuration binding under SEC-01..SEC-04. Preserve existing credential requirements until a reviewed binding/migration is specified.
- [ ] [CONN-04] Implement session creation, single-use lane join tokens, expiry, replay rejection and per-lane identity.
- [ ] [CONN-05] Implement bounded framing, byte/count budgets, timeouts and pre-auth work/connection limits.
- [ ] [CONN-06] Implement AEAD/MAC protection, direction/lane/key domains, unique packet numbers, replay windows and rekey/exhaustion handling.
- [ ] [CONN-07] Implement default paired half-duplex carriers and full-duplex carriers with independent direction budgets and reverse feedback.
- [ ] [CONN-08] Implement explicit raw/TCP/UDP selection and visible, configured fallback; permission absence cannot silently change selected semantics.
- [ ] [CONN-09] Implement and qualify the requested HTTPS-like real TCP/TLS handshake followed by ACK-independent custom TCP-shaped packets on the original ports and sequence space, with configurable SNI and independent own-server trust. Preserve the separate real HTTPS framing/ALPN compatibility work and its MOD-HTTPS-* gates; it is not a substitute for the raw path. Separately implement and qualify the requested L2TP cover.
- [ ] [CONN-10] Complete UDP-* gates for OpenVPN-like, QUIC-header appearance and the new minimal media appearance, including standalone same-socket authentication; TCP-bootstrapped UDP alone is incomplete. Preserve the original OpenVPN wire-handshake gate and genuine QUIC compatibility evidence as distinct contracts.
- [ ] [CONN-11] Qualify raw TCP packet ownership, sequence/ACK/options/RST/PMTU/NAT behavior in isolated target-path tests. The original-carrier Common composition has separate [RCC-01..04](modules/raw-common-carrier.md) implementation and acceptance gates.
  [Standalone ACK handling and Linux closeout evidence](modules/raw-common-carrier.md#standalone-acks-after-packet-handoff) cover the original bootstrap and the established raw packet phase on owned endpoints.
- [ ] [CONN-12] Publish effective carrier/cover/security/duplex capabilities and reasons for unsupported combinations.
- [ ] [CONN-13] Complete SEC-01..SEC-12 for the shared point-to-point secure session, common AEAD/protection and fixed management service; require selected-carrier continuity, bounded automatic recovery and exact failure/restart/key-generation semantics before enabling a new client path.

## M2 record pipeline and interoperability

- [ ] [FRAME-01] Implement native TAP Ethernet and TUN IPv4/IPv6 records with explicit layer tags and full-byte fallback.
- [ ] [FRAME-02] Implement VLAN/ARP/IPv4/IPv6/TCP/UDP/fragment classification, checksums and bounded unsupported-header handling.
- [ ] [FRAME-03] Implement CRC32/connection-RR affinity with simultaneous-open arbitration, idle eviction and collision tests.
- [ ] [FRAME-04] Separate inner flows, MUX channels, physical lanes and QoS classes in configuration, scheduling and counters.
- [ ] [FRAME-05] Preserve the common user channel budget for bulk, TCP control packets and measurement probes.
- [ ] [FRAME-06] Implement fragmentation, bounded reassembly, context recovery, valid-length/padding semantics and actual PMTU budgeting.
- [ ] [FRAME-07] Freeze golden byte vectors and protocol versioning, including management/user-origin separation and arbitrary payload bytes.
- [ ] [FRAME-08] Implement full-frame, delta/timestamp, shared/aligned/packed codecs with no source-ledger access during recovery.
- [ ] [FRAME-09] Complete MG-* stable internal L2 control and VX-* pass-through/VTEP gates before claiming hot reload or VXLAN support.

## M3/M4 active data plane and switching

- [ ] [DATA-01] Implement real-payload ARQ/FEC, bounded decoder work and every applicable P-* recovery requirement.
- [ ] [DATA-02] Complete FC-* active credit/QoS and actual TCP proxy gates; transparent TUN credit alone is not actual TCP-window acceleration.
- [ ] [DATA-03] Keep TAP endpoint TCP/ACK/window behavior unchanged; system QoS bindings are independently tested.
- [ ] [DATA-04] Implement optional compression and exact ACK/packing optimizations only in their permitted profiles; preserve a transparent baseline.
- [ ] [DATA-05] Implement PREPARE/READY/BARRIER/COMMIT/ACK/RETIRE through internal management with retries, staged readers and attempt freshness.
- [ ] [DATA-06] Fault-test every hot-switch boundary, simultaneous requests, peer restart and uncertain commit without unilateral rollback.
- [ ] [DATA-07] Keep control decoding/service fixed while data codecs/FEC/MUX change; account control budget and TCP HOL limitations.
- [ ] [DATA-08] Drain old credits/contexts before shrink; retain old packet tombstones; do not reset packet/key counters.
- [ ] [DATA-09] Define reconnect-required changes: device layer, existing TCP ownership, trust/peer identity and incompatible carrier/control wire changes.

## M5 clients and validation

- [ ] [APP-01] Complete CL-01..CL-16 shared client core, versioned local API and full CLI operations before adding GUI-specific protocol logic.
- [ ] [APP-02] Complete CL-17..CL-21 desktop GUI with a documented toolkit choice and shared service/API behavior.
- [ ] [APP-03] Complete CL-22..CL-31 Linux/Windows/Android service/device/credential lifecycle and Android GUI integration.
- [ ] [APP-04] Complete CL-32..CL-36 native receipts, CLI/GUI parity and packaging/update policy.
- [x] [TEST-01] Extend isolated lab with daemon launch, TUN routing, TAP bridge and external Linux VXLAN VTEPs; retain ownership-safe cleanup. Evidence: [netns_lab.py](../tools/netns_lab.py), [test_netns_lab.py](../tools/test_netns_lab.py), [quick-close-20261125 receipt](../work/quick-close-20261125/receipt.json), [vxlan-live-20261125 receipt](../work/vxlan-live-20261125/receipt.json), [hub-live-20261128 receipt](../work/hub-live-20261128/receipt.json). Ownership-safe lab plan/cleanup and separately executed daemon, kernel TUN, Linux bridge/TAP and external multi-VNI VXLAN.
- [ ] [TEST-02] Calibrate rate/delay/loss/offloads/MTU before protocol comparison; record actual kernel/qdisc settings and captures.
- [ ] [TEST-03] Run fixed 100/10 Mbps, 70 ms RTT, 15% IID loss plus clean, burst, reorder, duplication and PMTU profiles.
- [ ] [TEST-04] Sweep payloads 64/256/512/1024/1228/1448 and 1/2/4/16/64 demand-bearing flows, including many idle connections.
- [ ] [TEST-05] Exercise both duplex policies, all selected carriers, both original UDP covers and the new minimal media cover; measure full wire overhead and terminal confirmation. Preserve separate genuine QUIC, retained TLS/HTTPS and requested HTTPS-like packet-phase evidence.
- [ ] [TEST-06] Measure few-flow ramp, queue delay, active backpressure, receiver stalls, QoS shares/starvation and external TCP fairness.
- [ ] [TEST-07] Verify TAP byte/TCP transparency and contrast transparent TUN with explicit TCP proxy lifecycle/failure semantics.
- [x] [TEST-08] Test spoofed management-looking user frames, cross-VNI injection, FDB/BUM limits and bridge loop prevention. Evidence: [overlay-and-carriers.md](overlay-and-carriers.md#vxlan-support), [pipeline.rs](../crates/l2tunnel/tests/pipeline.rs), [vtep.rs](../crates/l2tunnel-vxlan/src/vtep.rs), [lib.rs](../crates/l2tunnel-switch/src/lib.rs), [hub-live-20261128 receipt](../work/hub-live-20261128/receipt.json). Separate tested controls cover user-frame management isolation, forged/cross-domain VNI ingress, FDB limits, per-domain BUM, split horizon and loop quarantine.
- [ ] [TEST-09] Inject lost/late/duplicate management and credit messages under saturated traffic and each supported hot switch.
- [ ] [TEST-10] Run real OS TCP, QUIC and pinned KCP baselines with matching channel/probe policies and labeled congestion settings.
- [ ] [TEST-11] Fuzz parsers, reassembly, management, VXLAN and flow/context boundaries; enforce memory/CPU/time limits.
- [ ] [TEST-12] Save source/config hashes, same-window goodput/byte cost/latency, CPU/RSS, queues, drops, confirmation and unsupported outcomes.
- [x] [PBL-01] Measure independent and strict native handoff at 6/5, then strict and TCP-data ordering with the scheduled 12/8 Linux lab endpoint. Record same-window single-flow goodput, inner TCP retransmissions, application P99 and final group custody. Evidence: [Five Linux rows and scope](modules/frame-channel-experiment.md#native-delivery-order-and-sender-pacing-in-the-linux-path-bundle).
- [x] [PBL-02] Validate the explicit earned-credit capacity, including a one-frame start, actual socket charging and unchanged custody on blocked sends. Measure the two-frame selection with the same 12/8 workload and report first-payment delay, application P99 and goodput. Evidence: [Linux control](../work/fec-native-order-20261121/burst2-12-8-v1/result.json) and [focused example](../work/fec-native-order-20261121/rank-burst-v1/example-attempt2.log).
- [x] [PBL-03] Validate optional positive physical-rank suppression across multiple paths, mixed-group datagrams, frozen sends, lost logical receipts and old gaps. Measure paid repair bytes, logical drain and same-window single-flow performance on Linux. Evidence: [Paid costs in three Linux arms](../work/fec-native-order-20261121/burst2-three-arms-service-cost-v1.json) and [focused custody checks](../work/fec-native-order-20261121/rank-burst-v1). The throughput and broader integrated gates remain open.
- [x] [PBL-04] Validate opt-in preference for the oldest overdue unpaid canonical group across paths. Retain bounded ordinary DATA service, control and old-hole recovery, and compare actual original payment span, goodput, application P99 and inner TCP retransmissions at 12/8 and 6/5. Evidence: [Matched Linux comparison](../work/fec-native-order-20261121/frontier-pair-vs-rank-original-paid-open-v1.json), [same-record TCP prefix timings](../work/fec-native-order-20261121/frontier-four-arms-application-header-native-prefix-v1.json) and [focused scheduling checks](../work/fec-native-order-20261121/frontiers-v1/example-attempt2.log). Throughput qualification remains open.
- [x] [PBL-05] Service one due egress opportunity after a successful input on the paced Linux path-bundle adapter. Preserve the shared byte budget, immutable reservations, bounded fair selection and socket-writability handling. Measure sender payments, application P99, goodput and inner retransmissions against both frontier controls. Evidence: [12/8 Linux result](../work/fec-native-order-20261121/checkpoint-12-8-v1/result.json), [6/5 Linux result](../work/fec-native-order-20261121/checkpoint-6-5-v1/result.json) and [focused checks](../work/fec-native-order-20261121/checkpoint-v1/commands.jsonl). The single-flow throughput target remains open.
- [x] [PBL-06] Avoid redundant logical member scans and identical timeout deadline updates for repeated ACKs in the isolated Linux adapter. Preserve new logical retirement, physical RTT/selective-gap processing, old-hole recovery, late frozen payment and clock validation. Compare the same 12/8 and 6/5 native arms with the input-checkpoint controls. Evidence: [focused checks](../work/fec-native-order-20261121/ack-cost-v1/commands.jsonl), [native traces, costs and counters](../work/fec-native-order-20261121/ack-cost-paid-ack-stage-pair-v2.json) and [full Linux workspace gate 04](../work/c48-parity-20261119/native/tun-ring-fix-20261119/inner-retrans-analysis/kcp-fec-scheduler-gate-20261121-04/result.json). 12/8 improved and 6/5 regressed in this single-seed pair. Throughput qualification remains open.
- [x] [PBL-OBS-01] Capture optional pre-adapter IPv4 ARP observations at both ends of both owned underlay veth pairs. Verify process identity, timestamps, loss counters, cold and final neighbor-table snapshots and namespace cleanup without adding UDP traffic. Evidence: [matched 6/5 observer arm](../work/fec-native-order-20261121/arp-observer-6-5-v1/result.json) and [independent audit](../work/fec-native-order-20261121/arp-observer-6-5-audit-v1.json).
- [x] [PBL-07] Gate the isolated established-key UDP experiment's native handoff on authenticated per-path challenge replies and start the TCP probe only after both peers report readiness. Preserve shared pacing, late peer replies and bounded cleanup. Account every paid setup byte separately and compare startup with the ungated control. Evidence: [focused endpoint and harness checks](../work/fec-native-order-20261121/authenticated-ready-v1/commands.jsonl), [6/5 readiness and payment](../work/fec-native-order-20261121/authenticated-ready-6-5-v1/result.json) and [12/8 readiness and payment](../work/fec-native-order-20261121/authenticated-ready-12-8-v1/result.json). The [full local gate 05](../work/c48-parity-20261119/native/tun-ring-fix-20261119/inner-retrans-analysis/kcp-fec-scheduler-gate-20261121-05/result.json) passed. Throughput qualification remains open.
- [x] [PBL-08] Evaluate one optional repeat round for the first 128 groups per direction after all original shards have been paid. Preserve shared pacing, priority of ordinary traffic and old-hole recovery. Verify actual payment, rank cancellation, the 35 ms eligibility deadline and both matched native throughput and latency controls. Evidence: [six-arm actual payment and recovery comparison](../work/fec-native-order-20261121/initial-128-actual-low-load-six-arm-v1.json), [full local gate 07](../work/c48-parity-20261119/native/tun-ring-fix-20261119/inner-retrans-analysis/kcp-fec-scheduler-gate-20261121-07/result.json) and [policy boundaries](modules/frame-channel-experiment.md#one-additional-round-during-idle-startup-capacity-pbl-08). The fair 6/5 case reached 46.803 Mbit/s with zero steady inner retries; 12/8 latency regressed. The option remains off and throughput qualification remains open.
- [x] [PBL-OBS-02] Add optional bounded router UDP packet taps and queue/process scheduling observations to the owned shaper-before-loss lab. Validate namespace identity, incomplete-sample refusal, packet drops and cleanup. Evidence: [four-surface native audit](../work/fec-native-order-20261121/underlay-observed-12-8-four-surface-audit-v1.json) and [observer checks](../work/kcp-native-reference-trace-build-20261121-v1/observer-focused.log). This run does not establish the cause of the earlier host-wide sampling gap.
- [x] [PBL-09] Evaluate explicitly selected transfer of stale unfrozen physical repair members to a different path's actually paid named repair. Preserve new-path loss recovery, independent replicas, frozen sends, original shards and old-gap custody. Verify mixed-member retirement and measure same-parameter throughput, application P99 and actual repair bytes before any default decision. Evidence: [focused checks](../work/fec-native-order-20261121/named-transfer-v1/focused-rust.log), [native comparison](../work/fec-native-order-20261121/named-transfer-pair-v1.json) and [aggregate gate 08](../work/c48-parity-20261119/native/tun-ring-fix-20261119/inner-retrans-analysis/kcp-fec-scheduler-gate-20261121-08/result.json). Wire cost decreased, but the longest old-gap wait increased. This finite evaluation keeps the option off and does not close the single-flow throughput target.
- [ ] [TEST-13] Run remote Linux/Windows CI and Android compile gates; keep native device execution as a separate gate. Progress (release commit `8981426`): Windows stopped when `check_checklists.py` read UTF-8 Markdown as CP1252. Android stopped when `ring` could not find `aarch64-linux-android-clang`. Linux was cancelled in both runs. Passing results for all three jobs remain outstanding. [First push run](https://github.com/manageryzy/l2tunnel/actions/runs/46222587620), [second push run](https://github.com/manageryzy/l2tunnel/actions/runs/46222594464).
- [ ] [TEST-14] Run native Windows TAP/Wintun and Android VpnService/protect/lifecycle tests, not only cross-compilation. Progress: Windows x64 Wintun live connect and Android 12/15 emulator connect, protection, forwarding and clean teardown are recorded in the [client ledger](client-design.md#android-application-and-vpnservice). Windows TAP/VXLAN, the formal Windows service and driver suite, and physical Android lifecycle receipts remain open.

TEST-12 now has a [causal frame-channel experiment and PackedWire service study](modules/frame-channel-experiment.md)
with independently ordered frames, bounded admission, lossy gap requests,
actual XOR reconstruction, serialized decoding and per-direction IP accounting.
The [PackedWire targeted-recovery comparison](modules/frame-channel-experiment.md#targeted-recovery-in-the-original-packedwire-workload)
exercises these gap requests with the named C48 workload, calibrated receiver
service, independent channel delivery and retained-source recovery.
The [C48 original-frame latency study](modules/frame-channel-experiment.md#original-frame-latency-in-the-calibrated-c48-run)
measures MUX admission, source recovery, decoder queueing and ordered release
on the same slowest TCP originals, and tests sharing regular FEC bytes with
explicit retries while preserving old-source custody.
The same study includes the ranked baseline originals and a sender policy
that adjusts the byte budget using local MUX queue age in each direction.
Matched kernel validation and the existing named runtime acceptance gates remain open.

TEST-12 and PBA-03/06 also track the
[Rust Packed/Rolling C48 candidate](modules/frame-channel-experiment.md#rust-implementation-of-the-c48-candidate).
The authenticated selected Common engine implements named retries, bounded
old-gap custody, independent channel release and MUX-age-based repair accounting.
Protocol tests and a two-peer UDP failure-injection test cover these mechanisms.
The exact-source control remains selectable for matched native measurements.
The [C48 native measurements](modules/frame-channel-experiment.md#matched-linux-tunudp-observation)
also exercise the bounded Rolling decoder, receiver admission and runnable
work scheduling. The isolated protocol checkpoint recorded a 3.395 s input
residence and failed native load. The scoped hot-path checkpoint completed
the UDP candidate at 26.53 Mbit/s, with terminal unconfirmed counts of 0/0
and maximum forward input residence of 93.545 ms. The exact control expired
and application P99 was 1.319 s for the candidate. RWI-03 and full native
parity remain open.

TEST-12 and PBA-03/06 additionally track
[fresh-source service during C48 recovery](modules/frame-channel-experiment.md#scheduling-fresh-sources-during-c48-recovery).
The targeted sender retains old gaps while admitting a bounded queue of fresh
sources. The two-peer regression loses the same original twice, delivers an
unaffected channel during the retry backlog, then checks ordered recovery and
cumulative confirmation. The physical-send batch experiment and its liveness
failure are recorded separately in the same study.

TEST-12 and PBA-03/06 also track the
[receiver TCP half-close investigation](modules/frame-channel-experiment.md#receiver-tcp-half-close-and-the-483-record-tail).
Four historical stream reconstructions and a separate Linux kernel trace
identify why a FIN-covering ACK arriving early stalled native TCP delivery.
The targeted Packed/Rolling owner now preserves channel order for that ACK,
and the one-way measurement peer waits for incoming EOF before half-closing.
The study distinguishes the two changes, application latency, cumulative ACK
latency and bilateral recovery drain. Broader carrier and performance gates
remain open.

TEST-12 and PBA-03/06 track the
[matched C48 measurements and sender MUX residence](modules/frame-channel-experiment.md#sender-mux-residence-and-the-c48-throughput-gap).
The four-flow Linux trace joins original TCP byte ranges to native reads, MUX
admission, recovery and application completion. Performance parity remains open.
The same study records the local/global decoder work reduction, the
per-device-write ACK service regression and end-to-end 50.44 Mbit/s repeat.
Another draw exceeded the original ACK deadline. A later receiver preview
cache reduced full source parses from 79.0 to 8.9 per ordered handoff on the
receiving endpoint. Two four-capture native runs delivered 50.95 and 52.26
Mbit/s and drained both endpoints. The same-turn sender can also reuse a
remaining work grant after physical acceptance. TEST-12 remains open against
the original 75.78–75.94 Mbit/s Python reference. Interleaving source sends
with a full global equation passed scalar byte comparison on 69 repairs and
two clean UDP runs at 52.14 and 53.03 Mbit/s. Charging projected native
authentication and UDP sizes in the Python model yielded 75.73 and 76.06
Mbit/s. The [global repair and short TCP segment study](modules/frame-channel-experiment.md#global-repair-scheduling-and-small-tcp-segments)
also records the 54.71/51.56 Mbit/s sender experiment and its grouped local
supports. The receiver traces match small out-of-order TCP ranges to specific
SACKs using the native captures from both ends. The
[repair-selection and socket admission measurements](modules/frame-channel-experiment.md#repair-selection-and-tcp-socket-admission)
verify all 1,673 source-earned repair equations against an independent oracle.
The original R19 native pair delivered 42.49/43.00 Mbit/s. Enforcing the
Python per-stream payload budget in a separate native workload control yielded
64.09/66.96 Mbit/s and scheduled-to-read P99 of 3.48/2.86 s. Both pairs drained
every source. TEST-12 remains open for the original throughput and latency targets.

The [sender global-repair replay and four native trials](modules/frame-channel-experiment.md#sending-originals-during-a-mature-global-repair)
preserved the original equations and old-hole recovery. The original-socket
pair delivered 42.85/47.96 Mbit/s and the strict payload-credit pair delivered
63.86/65.44 Mbit/s. All four drained. These trials leave TEST-12 open.

TEST-12 also records a [four-direction TUN trace and same-event Python
replay](modules/frame-channel-experiment.md#single-flow-tcp-recovery-on-the-same-packet-history).
The single-flow selector-6 Linux run delivered 33.145 Mbit/s with a
1329.651 ms application P99 and 441 steady inner retransmissions. It drained
both directions. The replay checks receiver ACK timing and the optional
sender timestamp predicate. Throughput and latency parity remain open.

## Per-mode parity implementation gates

Each P-* gate means the named algorithm/codec/workload adapter is implemented and
has its matrix-specific focused tests. Integration coverage is additionally gated
by TEST-* and release checks. Workload-only ACK/TCP knobs and research diagnostics
must keep their documented scope; never enable them by mutating TAP endpoint TCP.
A checkbox must agree with `config/mode-catalog.toml` status. Each entry below
records its own completion scope. New mode IDs require new checklist entries automatically.

- [ ] [P-legacy-arq] Implement and validate `legacy-arq` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-legacy-block-fec] Implement and validate `legacy-block-fec` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-striped-cauchy] Integrate and validate the `striped-cauchy` physical packet profile (M3), including both wire directions, actual authenticated carrier admission, bounded shortened groups, immediate systematics, residual retries, and the single-flow throughput and latency comparison. [Component and model evidence](modules/frame-channel-experiment.md#mixed-packets-and-local-erasure-recovery).
  The UDP single-flow implementation distinguishes new-gap naming from paid
  repeats and reports how many groups split for lack of inputs, MTU, or a
  remaining singleton after a partial seal. [Captured packet and dependency evidence](modules/frame-channel-experiment.md#mixed-packets-and-local-erasure-recovery).
  The 12/10 UDP/TUN run reached 4.018 Mbit/s and the raw-header control
  ended before data admission. The single-flow target remains open.
  [Window evolution and individual retransmissions](modules/frame-channel-experiment.md#single-flow-congestion-window-and-header-dependency).
  The Rust sender exposes each actual sealing decision. The Python short-group
  study can protect three sources across six mixed members on the same
  deadline. Linux wire integration of this format and the target throughput
  remain open. [Short-group erasure replay and paired results](modules/frame-channel-experiment.md#erasure-protection-at-the-short-group-deadline).
- [ ] [P-legacy-sliding-fec] Implement and validate `legacy-sliding-fec` (M3); preserve its [parity contract](mode-parity.md). Additive real-byte protocol component: [legacy scheduling, wire and integration limits](modules/legacy-sliding.md); complete Common/runtime/platform/performance gates remain open.
- [ ] [P-legacy-hybrid-fec] Implement and validate `legacy-hybrid-fec` (M3); preserve its [parity contract](mode-parity.md). Additive real-byte protocol component: [legacy scheduling, wire and integration limits](modules/legacy-sliding.md); complete Common/runtime/platform/performance gates remain open.
- [ ] [P-compact-rlnc] Implement and validate `compact-rlnc` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-compact-arq] Implement and validate `compact-arq` (M3); preserve its [parity contract](mode-parity.md).
- [x] [P-kcp-like-l2] Implement and validate explicitly selected KCP-like raw/compressed L2 over Common, including negotiated parameters, paid-attempt retry timing, bounded old-hole custody, independent stateless delivery, real shared-service lifecycle and comparison evidence. Evidence: [design and validation](modules/kcp-like-l2.md#completed-local-verification), including the full local gate and Linux UDP/TAP execution. Native performance fails the target; this does not close `P-kcp-baseline`, `TEST-12` or other carrier/platform execution gates.
- [ ] [P-first-flight-arq] Implement and validate `first-flight-arq` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-bounded-gap-arq] Implement and validate `bounded-gap-arq` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-compact-block-fec] Implement and validate `compact-block-fec` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-local-global-rlnc] Implement and validate `local-global-rlnc` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-path-scheduling] Implement and validate `path-scheduling` (M3); preserve its [parity contract](mode-parity.md).
  - The independent physical-path bundle implements configurable N/K, a separate
    batch capacity and deadline per path, cumulative/selective batched receipts,
    ACK piggyback and named repair. Six connected UDP sockets exercise the
    Rust components. The 6/5 controlled Linux TUN comparison drained both
    directions at 0.956 Mbit/s with 55 steady inner TCP retransmissions.
    The optional physical selective-repeat sender reached 28.633 Mbit/s
    with 83 steady inner retransmissions and drained all physical and native
    debt. An offline geometry study evaluates configurable loss/retry goals.
    An optional shared-member/fair scheduler is implemented for comparison;
    transmitter custody and overdue-batching regressions pass. Performance
    acceptance remains open: its fixed 6/5 Linux arm reached 40.064 Mbit/s
    but had 1,339 steady inner retransmissions and a 2.028 s application P99.
    The two Python seeds also diverge substantially. All measured native and
    physical debt drains; these outcomes do not close the performance gate.
    The explicit paced experiment implements a shared directional byte budget,
    bounded physical ACK repetition, logical page rescanning and RTT-based
    deadlines. Its shaper-then-loss harness preserves erased-byte charging;
    the same-binary control and candidate both drain all accepted debt, but
    candidate goodput falls from 27.074 to 3.979 Mbit/s and application P99
    rises from 1.618 to 10.118 s. Source-side queueing is resolved in this draw;
    the early TCP window collapse and performance acceptance remain open.
    Keep production session joining, service configuration,
    and the impaired single-flow performance gate open.
    [Component and closed-loop evidence](modules/frame-channel-experiment.md#independent-physical-paths-for-one-inner-flow).
- [ ] [P-legacy-fragment-packing] Implement and validate `legacy-fragment-packing` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-compact-cross-frame] Implement and validate `compact-cross-frame` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-full-l2] Implement and validate `full-l2` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-tcp-header-codecs] Implement and validate `tcp-header-codecs` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-independent-record-arq] Implement and validate `independent-record-arq` (M2 + M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-shared-context-mux] Implement and validate `shared-context-mux` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-shared-records] Implement and validate `shared-records` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-aligned-records] Implement and validate `aligned-records` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-independent-short-records] Implement and validate `independent-short-records` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-compact-wire] Implement and validate `compact-wire` (M2 + M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-packed-wire] Implement and validate `packed-wire` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-unified-duplex-mux] Implement and validate `unified-duplex-mux` (M2); preserve its [parity contract](mode-parity.md).
- [ ] [P-payload-compression] Implement and validate `payload-compression` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-inner-ack-controls] Implement and validate `inner-ack-controls` (M4 + M5); preserve its [parity contract](mode-parity.md).
- [ ] [P-ack-coalescing] Implement and validate `ack-coalescing` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-ack-copies] Implement and validate `ack-copies` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-aggregate-acks] Implement and validate `aggregate-acks` (M4); preserve its [parity contract](mode-parity.md).
- [ ] [P-reverse-fec] Implement and validate `reverse-fec` (M3); preserve its [parity contract](mode-parity.md).
- [ ] [P-direct-tcp-baseline] Implement and validate `direct-tcp-baseline` (M5); preserve its [parity contract](mode-parity.md).
- [ ] [P-quic-baseline] Implement and validate `quic-baseline` (M5); preserve its [parity contract](mode-parity.md).
- [ ] [P-kcp-baseline] Implement and validate `kcp-baseline` (M5); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-age-support] Implement and validate `research-age-support` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-age-coefficients] Implement and validate `research-age-coefficients` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-mixed-degree] Implement and validate `research-mixed-degree` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-recursive-parity] Implement and validate `research-recursive-parity` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-recursive-fallback] Implement and validate `research-recursive-fallback` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-rolling-accumulator] Implement and validate `research-rolling-accumulator` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-spatial-coupling] Implement and validate `research-spatial-coupling` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-checkpoint-repair] Implement and validate `research-checkpoint-repair` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-feedback-gate] Implement and validate `research-feedback-gate` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-selective-fallback] Implement and validate `research-selective-fallback` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-bitmap-fallback] Implement and validate `research-bitmap-fallback` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-subpacket-convolutional] Implement and validate `research-subpacket-convolutional` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-lrsc-staircase] Implement and validate `research-lrsc-staircase` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-partial-repair] Implement and validate `research-partial-repair` (M6); preserve its [parity contract](mode-parity.md).
- [ ] [P-research-source-bridge] Implement and validate `research-source-bridge` (M6); preserve its [parity contract](mode-parity.md).

## Completion and public release gates

- [ ] [RELEASE-01] Verify every selected release capability is implemented and integration-tested; expose remaining planned/research capabilities as unavailable.
- [ ] [RELEASE-02] Complete all P-* research ports for a full-parity claim; a narrower release must list exclusions explicitly.
- [ ] [RELEASE-03] Choose project license, stable API/wire/config support policy, security contact, dependency audit and changelog.
- [ ] [RELEASE-04] Publish reproducible native build/test receipts and reviewed artifacts only after separate release authorization. [v0.2.1](https://github.com/manageryzy/l2tunnel/releases/tag/v0.2.1) has Linux, Windows and Android packages and a SHA-256 manifest. Reproducible native receipts and release qualification remain open under TEST-13, TEST-14 and RELEASE-01.
