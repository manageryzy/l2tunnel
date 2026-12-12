# Common P2P and Hub v2 migration review

2026-12-12 · Design proposal for [FIX-07](implementation-checklist.md) · Linux working tree based on `d62e9e292029ee27c3f285c37a989bf37c282dd5` (workspace version 0.3.4)

This review preserves the original findings and line numbers. For subsequent
fixes, module moves and remaining evidence, see the [migration ledger](implementation-checklist.md#common-p2p-and-hub-v2-migration-fix-07)
and [current scope](implementation-status.md).

**Keep two deployment modes. Share the machinery for one authenticated peer.** Keep the current Common and Hub wire protocols, configuration formats and defaults during the migration. Consolidate operation handling, resource accounting and record execution behind them. Keep Hub responsible for peer admission and forwarding between ports. Keep the explicit TCP proxy in Common.

Start with failures that a refactor could otherwise preserve. The most urgent one is a Hub switch that can leave two healthy pipelines on different epochs after a temporary outage. The next useful deletion is three copies of Common setup logic. Renaming the entire `secure_udp` tree, replacing every carrier loop at once, or making P2P a one-peer Hub would mix compatibility, correctness and performance changes in one rollout.

## What ran at the baseline

Paths below are relative to the repository. **C** means `crates/l2tunnel-client-core/src`, **R** means `crates/l2tunnel-runtime/src`, **P** means `crates/l2tunnel/src`. Line numbers refer to the reviewed files. The working tree had concurrent changes in Hub and Swift. No product code was changed for this review.

| Boundary | Common P2P | Hub v2 |
| --- | --- | --- |
| Entry and lifetime | `C/cli.rs:203–220`, `C/secure_udp/cli.rs:98–133` select records or proxy. The daemon uses `C/service/owner.rs:162–201`. | The daemon uses the same owner at lines 203–211. Standalone `hub-serve` and `hub-connect` dispatch separately to `C/hub_config.rs`. Android also has a dedicated Hub loop. |
| Setup | Four record paths and three proxy paths converge on `run_prepared_common` in `R/secure_udp/transport_common.rs:708`. The name `secure_udp` also covers retained TLS, HTTPS, QUIC and raw. | Hub owns peer identity, offer/policy negotiation, session replacement, lane binding, demultiplexing and independent peer workers. See `R/hub/mod.rs:193–320,1655–1742` and `crates/l2tunnel-hub/src/transport_profile.rs:755–962`. |
| Records | `P/record_configuration.rs:203–274` has ten profile variants. `record_engine.rs:350` and `record_bank.rs:63–307` implement bounded generation ownership. Proxy is an explicit composition in `C/secure_udp/common_transaction_profile.rs:110–222`. | Direct, Swift ARQ/FEC, Aligned and Packed. Hub already imports the same MUX, flow table, Swift and Aligned/Packed libraries. It builds its own scheduler, endpoints and epochs in `R/hub/session_pipeline.rs:1326–1590,3766–3830`. Direct and the legacy no-offer path have their own framing. |
| Control and delivery | Common uses management transactions, native fences, engine drain and sent/delivered identities. The active checks are in `R/secure_udp/transport_common_actions.rs:702–769`. | `HubControlMsg`, `PendingRecordSwitch` and `ControlRpcState` implement a second protocol and operation lifecycle in `R/hub/session_pipeline.rs` and `session_runner.rs`. Similar names conceal different guarantees. |
| Attachment | One local device, VXLAN attachment or selected proxy, with platform-specific setup and MTU ownership. | A client device or a bounded virtual port into the server fabric. `R/hub/virtual_port.rs` and `fabric.rs` preserve isolation, L2 switching, VNI assignment, L3 routing and per-peer devices. |

The source inventory spans 51 Cargo packages and roughly 500,000 tracked Rust lines under `apps/*/src` and `crates/*/src`, including tests and comments. Runtime accounts for about 113,000 and client-core 79,000. The review traced the dispatch, selection, control, data and platform paths above and sampled their tests. These counts are an inventory, not an estimate of deletable code.

## Blocking findings

### 1. Hub switching lacks a safe terminal state under loss

**Reproduced at the public pipeline boundary.** Two `HubSessionPipeline::new_with_role` instances used the same negotiated QuicLike profile. Start a switch to Aligned, poll each direction every 100 ms for six seconds, then restore both directions and issue a fresh request ID. The timeout is four seconds. The probe moved plaintext pipeline frames as already authenticated, without sockets, encryption or device I/O.

| First request | Epochs after six seconds, client/server | Second request with delivery restored |
| --- | --- | --- |
| Clean | 2 / 2 | Accepted, reached 3 / 3 |
| Withhold all server-to-client frames including READY | 1 / 1 | Rejected, stayed 1 / 1 |
| Deliver PREPARE and READY, then withhold client-to-server frames including COMMIT | 2 / 1 | Rejected, stayed 2 / 1 |

In `R/hub/session_pipeline.rs:3273–3295,3346–3362,3448–3523`, a prepared responder has no expiry action. The initiator installs the target on READY, replays held packets and eventually clears the pending commit on timeout. A negative commit acknowledgement also clears the request without restoring convergence. The responder can retain the previous prepared request. The existing test at lines 4100–4243 pumps both directions, then injects data after the transition. That covers a useful success path.

**There is also a drain gap.** Only the preparing initiator holds new traffic (2001–2012). Installation replaces the Swift sender and scheduler and retains one old receive state (2752–2778). Aligned/Packed carry an epoch, while Swift uses a seed and selects the active receiver first (2245–2271,2454–2479). A timed old reader alone cannot prove old sends completed. Loss of accepted data and misrouting of late Swift data are risks to test separately.

**Required behavior.** Before commit, expire or cancel both reservations and retain the old epoch. After a possibly delivered commit, reconcile the peer's decision by operation ID, epoch and digest, or stop data and terminate explicitly for fresh authentication. Never roll back unilaterally after an uncertain commit. A late duplicate must get the same bounded answer. Require both directions to account for pending admission, sender debt, feedback, outstanding carrier sends and native delivery before retirement. If v2 cannot prove a safe transition, refuse it or require reconnect. Negotiate any richer barrier explicitly. Keep authenticated control service available throughout.

### 2. Initial and live Hub policy disagree

**Reproduced.** With `HubServerTransportPolicy.allow_swift = false`, initial negotiation selected Direct and cleared `SWIFT_ENGINE`. A subsequent default-catalog SwiftFec switch installed SwiftFec on both pipelines. Initial policy is enforced in `crates/l2tunnel-hub/src/transport_profile.rs:759–857`. The live path checks the catalog bit and scalar limits, then constructs the target in `R/hub/session_pipeline.rs:408–423,2635–2669,3273–3282,3766–3807`. The default catalog is a list of candidates.

Use one pure eligibility function in `l2tunnel-hub` for offer selection, catalog projection, local proposal and incoming PREPARE. Include negotiated carrier semantics, allowed engines, compression, lane role, budgets and resource limits. Retain the initial protocol's documented preference rules. Refuse a disallowed explicit live request before staging. Test both proposal directions, including disabled Swift, LZ4, disabled catalog, stream-only lanes and legacy peers. Assert unchanged epoch, owner, counters and budget on refusal.

### 3. Independent budgets collapse during unrelated tuning

**Reproduced.** The client installed 20/60 Mbit/s and the server observed 60/20. Calling `apply_live_tune` with FEC 1/8, current MTUs, compression and the current send rate changed both peers to 20/20. This is the argument pattern in `C/service/hub_backend.rs:569–577`. The live-tune path writes one rate into both fields locally, on request and on acknowledgement (`R/hub/session_pipeline.rs:2819–2864,3037–3096`). These are status values, not measured throughput.

Keep rate changes separate from FEC/MTU changes. With a legacy one-rate message, refuse a tune that cannot preserve an asymmetric budget until a compatible operation is available. Test both operation orders, concurrent updates, quota clamping and paired lanes. Preserve client/server direction reversal and bytes/s at the local API versus bits/s on the Hub control interface.

### 4. Hub MUX admission can report success for dropped packets

**Reproduced.** After switching to Aligned, 256 synthetic 1,000-byte inputs at one timestamp without outbound draining returned 256 successes. Counters showed 256 MUX admissions, 33 `tx_packets` and 223 `tx_drops`. This tests pressure accounting only. It does not measure link loss. `R/hub/session_pipeline.rs:2013–2034,2054–2068` dequeues before owner acceptance, discards the result and returns true. Runner call sites such as `R/hub/session_runner.rs:1206,2052,2427` also discard the boolean.

Separate queued, transferred to owner, backpressured, intentionally dropped and physically sent. Retain a bounded head on retryable pressure or report a deliberate per-peer drop, with a reason and original deadline. A slow peer must never stall the fabric. Test single-channel Direct/Swift as well as multi-channel and Aligned/Packed. `build_epoch_state` currently skips the scheduler for a single channel without a record owner. Prove equivalent admission and channel accounting in that path.

### 5. The working tree has a Common/Swift contract disagreement

**Reproduced independently of the Hub probe.** The in-progress change in `crates/l2tunnel-swift/src/lib.rs:96–100` permits repair ratios up to 2/1. Common's test uses denominator 4 and marks numerator 5 invalid (`R/secure_udp/transport_tests.rs:63–69`, `transport_envelope_tests.rs:388–390,457–466`). Replaying the invalid table with labels showed only 5/4 produced both digests. Hub's adaptive tiers include 5/4 and 3/2 while configured Hub profiles still cap the ratio at 1/1. This finding is specific to the reviewed edits.

Decide the bounds separately for algorithm capacity, configured wire profile and adaptive local policy. Preserve existing public limits by default. If only adaptation needs a wider range, enforce the prior limit before Common hashing and validate adaptive updates separately. Test 1/1, 5/4, 3/2, 2/1, above 2/1 and zero denominator at each boundary. Include the label in the failing digest diagnostic. Changing the negative fixture alone would hide the contract change.

## Other divergences to address

These are source findings. They need selected-path tests before claiming runtime impact or parity.

| Area | Evidence and consequence | Migration decision |
| --- | --- | --- |
| Test traffic and management | Hub generates 1 KiB speed payloads through `queue_control` and increments generated bytes before admission (`R/hub/session_runner.rs:601–657,745`). The 128-entry queue silently returns when full and bypasses data pacing (`session_pipeline.rs:1974–1988,2174–2185`). Common routes synthetic packets through native admission (`R/secure_udp/transport_tunnel_tests.rs:1–9,677–707`). | Move test payloads and latency probes to the same MUX and budget as user traffic. Reserve bounded authenticated control capacity for negotiation, teardown and essential feedback. Measure receiver-confirmed bytes. Keep old Hub test results explicitly scoped to that path. |
| Receiver credit | Hub offers `L2CR_CREDIT` by default (`transport_profile.rs:62,83–89,444,682`). I found an encoder, decoder and drain-rate handler, but no runtime producer of `CreditUpdate`. The handler ignores the window field (`R/hub/session_pipeline.rs:472–477,3024–3036`). Common has gate, sent, processed, receive and emission logic (`R/secure_udp/transport_common_credit.rs:370–530`). | Classify Hub as partial. Separate configured rate, observed drain and outstanding credit. Require a real slow-receiver and recovery test with bounded debt before advertising full support. Preserve compatibility decoding. |
| Operation identity and deadlines | `R/hub/session_runner.rs:370–376,427–476,700–816` stores pending replies in maps. Tuning completes the oldest tune and possibly an unrelated budget request. `LiveTuneAck` drops the ID in `session_pipeline.rs:3076–3096`. Caller timeouts are outside those maps. | Bound each request class. Match ID, kind, peer generation and lane, expire or cancel entries on the original deadline, and terminate every caller exactly once. Test late, duplicated, crossed, refused and absent replies. |
| Paired updates | `HubClientControl` applies primary changes, then ignores the secondary result for tuning, budgets and record switches (`R/hub/mod.rs:3768–3900`). | Distinguish primary success, partial/degraded and peer-wide success. For changes requiring both lanes, fence data until both agree or terminate. Preserve lane 0 control on lane 1 loss. |
| Service coverage | The daemon uses `C/service/owner/hub.rs:25–157` and `service/hub_backend.rs:585–610`. Standalone uses `C/hub_config.rs:2539–2878` with its own reconnect loop. Android parses pairing fields, calls single-lane connect and reads only `send_rate` for a budget change (`apps/l2tunnel-android/src/android.rs:1244–1279,1628–1640,1906–1909`). | Share validated commands and session outcomes. Preserve distinct retry policies explicitly. Android should support both values and both protected sockets or reject the unsupported request before connecting. Keep platform brokers, permissions and routes local. |
| Persistence and UI | Rust Hub URI materialization defaults to 1/1, CRC32 and no pair (`C/local/share_uri.rs:1414–1496,1647–1651`). The Hub runtime exposes `switch_record_profile`, but I found no application or client-core invoker. `C/service/owner.rs:461–471` dispatches Common configuration to its own backend. | Treat v1 share links as a subset. Warn or refuse lossy export and version any extension with Rust/Kotlin golden round trips. Distinguish runtime API, local API, CLI and GUI support. Expose Hub switching only after the safety gates. |
| Status and docs | `C/hub_config.rs:731–745` parses ten carrier names. The status overview describes seven. Android import exists in `clients/android/app/src/main/java/dev/l2tunnel/android/ProfileStore.kt:346,400,464–467` despite the open import wording in [status](implementation-status.md) and [handoff](implementation-checklist.md). `C/service/hub_backend.rs:113–114,359–360` reports literal zeros for pending device work. | Generate a current capability table from executable cases, with unavailable counters marked unknown. Count accepted names, selectable paths, tested combinations and hardware receipts separately. Preserve historical scope and dates. |

## Target ownership

```text
CLI / desktop / service / Android
    -> client-core typed requests, profile validation, operations and status
        -> Common P2P owner                 -> Hub client or server owner
           fixed peer, optional proxy           registry, admission, fabric, lane replacement
                   |                                         |
                   +----- per-peer session responsibilities --+
                          bounded commands, deadlines, generation, counters
                          admission, record execution, credit, send completion
                          Common wire adapter | Hub v2 wire adapter
                          existing carrier I/O and platform device adapters
```

* **Share decisions and state transitions.** Put pure validation and transaction rules in existing protocol libraries. Inject time and I/O. Keep one owner of each queue, replay window, packet number, send ticket and timer. A Hub peer owns its own state and has a server-wide resource reservation. Do not charge every idle Hub peer for a full Common plan.
* **Keep protocol identity explicit.** Hub peer provisioning, replacement, QUIC/UDP demux, tenant quotas, routing and bridging stay in Hub. Common retains its catalog, proxy and advanced recovery families. Reuse Common's drain and accounting invariants. Preserve each protocol's authenticated transcript, key domains, replay scope, framing, digest and negotiated limits. A matching family name does not establish wire compatibility.
* **Keep I/O completion explicit.** `R/secure_udp/mod.rs:28–40` already distinguishes socket acceptance, TLS flush and Quinn DATAGRAM acceptance. Preserve original buffers and deadlines on retry, charge once, and count admission, carrier acceptance, peer processing and delivery separately. Keep control independent of user frame contents. TAP keeps host TCP, transparent TUN credit limits tunnel work, and only the selected proxy owns split TCP windows.
* **Reuse before adding abstractions.** Start with private modules and concrete helpers. Use the shared record path only where two real consumers pass differential tests. No new generic transport framework or public crate is required to begin.

## Reviewable migration sequence

Each row is a proposed change set, not a completed ledger item. Split the correctness fixes into independently revertible changes. Keep the existing task IDs and attach evidence to their actual deliverables.

| Order | Work and deletion boundary | Exit test |
| --- | --- | --- |
| 0. Freeze the baseline | Record exact source hashes, dirty patches, resolved profiles, old binaries, share vectors and feature/target combinations. Resolve the Swift ratio boundary and Clippy failure separately from the migration. Add the failing cases above to the owning suites first. | Reproduce each failure against the recorded revision, pass the corrected case and retain a clean control. Separate existing failures from refactor regressions. |
| 1. Correct Hub semantics | Fix switch timeout, drain and policy, then request correlation, asymmetric tuning and paired outcomes. Make admission and synthetic traffic accounting explicit. Track follow-ups against HUB-PAR-02/03/04, FIX-01/05/11 and TT. | Drop each switch message independently, duplicate/reorder each reply, saturate queues, interrupt lane 1 and switch with outstanding Swift and Aligned/Packed work. Require convergence or an explicit terminal result, no false success, bounded resources and control progress. |
| 2. Establish one capability inventory | Enumerate topology, role, platform, attachment, carrier/cover, logical channels, lane count, record profile and requested operation. Distinguish configured, offered, negotiated, running and qualified. Feed service status, UI choices, docs and test selection from the same typed cases. | Every exposed selection builds its exact plan or yields a specific refusal. Compare Rust, Kotlin, daemon and CLI fixtures. Keep old API/URI readers and negative tests. |
| 3. Unify service ownership | Move parsing/provisioning out of `C/hub_config.rs` into configuration, files, diagnostics and runner modules. Adapt standalone and Android to the same typed session commands as the daemon. Keep JSON output, exit codes, reconnect limits, original setup deadline and socket protection intact. Delete the redundant dispatch and pumps only after parity. | Replay connect, partial setup, cancel, replace, reconnect, budget, tune, disconnect and shutdown on each frontend. Require one final event with the same reason and no orphan tasks, sockets or devices. Tie to FIX-12 and CL-38. |
| 4. Remove mechanical duplication | Extract Common member context, contract validation and publication helpers. Split Hub listener/demux, peer registry lifetime and client connection code by responsibility. Extract the shared per-turn timer, command, telemetry and shutdown logic from the Hub runners. | No wire or API change. Keep carrier-specific backpressure, batching and readiness checks. Compare exact frames, cancellation, setup errors and retained sends before deleting each copy. |
| 5. Share per-peer execution incrementally | Pilot Aligned on one Hub UDP pair because both modes already instantiate the same endpoint. Compare the legacy adapter and proposed shared owner on the same deterministic trace offline. Then repeat for Packed, Swift ARQ and Swift FEC. Leave Direct and legacy passthrough in Hub. Factor credit and transaction state only as their contracts match. | For each family compare old versus new **within the same wire protocol**. Check output bytes, feedback, expiry, loss, CPU, allocations, per-peer RSS and throughput. Qualify one and many peers, slow-peer isolation and old/new endpoint pairs. Delete one old owner only after its gate passes. |
| 6. Retire leftovers | Remove confirmed unused dependency edges, stale private shims and duplicated current-status text. Deprecate public compatibility surfaces separately. Preserve experimental contracts and dated receipts. | Zero migrated duplicate implementations, zero silently discarded options, no unexplained status claims. Full checks and relevant platform and isolated regression gates pass. |

**Parallel work after baseline.** The capability inventory and Common helper extraction can proceed independently of the Hub protocol fixes. Service migration depends on the typed operations. Shared record execution depends on correct switch, admission and delivery behavior. Keep performance tuning in separate changes so regressions can be attributed.

**Rollback.** Select one implementation when preparing a fresh session. Compare traces offline, never run two live writers or seal twice against the same key and packet number. Revert one family or adapter by selecting its previous implementation for new sessions. Drain or close existing sessions explicitly. Preserve stored profiles and old wire readers. A negotiated wire extension requires mixed-version refusal tests and a separate compatibility decision.

## Deletion and consolidation inventory

### First mechanical changes

* **Common setup.** Comparing whitespace-trimmed, nonblank, non-comment lines found a 44-line exact run starting at `C/service/owner/common/carrier.rs:176`, `maintained.rs:146` and `raw.rs:173`, plus 30 matching lines starting at 233, 203 and 230 respectively. Extract the shared member context and effective-plan checks. Keep the outer proof, transport-specific accept/connect, cancellation and original deadline with the owner. The base UDP path shares some checks but has different initialization.
* **Hub loops.** The same comparison found a 65-line run at `R/hub/session_runner.rs:2376,2971` in two client loops, plus repeated server work around 1637, 2202 and 2796. The demultiplexers in `R/hub/mod.rs:2108,6131` share 54 lines. Extract timer selection, command handling, telemetry and registration cleanup first. Do not propagate ignored send results or extend bare-UDP retry semantics to every transport by copying one loop.
* **Module layout.** Move Hub profile validation and control state out of the 4,400-line pipeline. Split the 7,180-line Hub module into listener, client, registry/lane and telemetry modules, keeping existing public re-exports. Move pure code out of the runtime only after removing I/O types. For Common, first group `transport_common_*` into record, control, native and carrier submodules with stable imports. Rename the misleading namespace last, with a compatibility re-export if needed.
* **Stale annotations.** `R/secure_udp/transport_common_engines.rs:302–316` anticipates future consumers of `engine`, `entry` and `usage`. They are called from `transport_transaction.rs:1223–1233`. Remove the obsolete annotations/comments after target checks. Retain the methods.
* **Manifest candidates.** Eight direct workspace dependency edges had no exact crate identifier in the dependent package's Rust sources, including tests and examples. Check those edges one at a time with Cargo metadata, platform builds, examples, feature combinations and lockfile review. Absence of a textual reference cannot rule out build or feature effects.

| Dependent package | Candidate direct dependency edges |
| --- | --- |
| `l2tunnel-runtime` | `l2tunnel-active`, `l2tunnel-udp`, `l2tunnel-datagram` |
| `l2tunnel-client-core` | `l2tunnel-udp`, `l2tunnel-datagram` |
| `l2tunnel-device`, `l2tunnel-mux`, `l2tunnel-recovery` | `l2tunnel-core` in each |

### Require a replacement or compatibility decision

| Candidate | Disposition |
| --- | --- |
| `crates/l2tunnel-transport/src/lib.rs:6–66` | Three backends and two covers, with an Auto selector. I found its facade re-export in `P/lib.rs:27` and internal tests, but no selected app path using this selector. Carry its explicit refusal rules into the capability tests, audit downstream consumers, then deprecate or repurpose it. |
| `C/lib.rs:157–308` base TLS connect/accept and delivery helpers | Inspect downstream library consumers separately from CLI reachability. Keep deadline and delivery negative tests. Preserve the live `R/lib.rs` Link/pair primitives used by `R/retained_tls.rs:145–299` and proxy. |
| `R/secure_udp/transport_transaction_family.rs:54–73` | CommonFamily is the only production family implementation found. Decide whether Hub can actually meet the reservation, cancellation and retirement contracts after the pilot. Specialize private indirection if a second implementation adds no value. |
| `R/secure_udp/control_v2.rs:73–163`, refresh code, active credit, research and parity work | Preserve separately tested contracts. Label them selected, contract-tested or planned at the actual boundary. Four-stream provisioning does not establish live fresh-DH refresh. Common session credit does not close per-flow FC. Preserve research failures and all 49 P-* gates. |
| `l2tunnel-session`, `l2tunnel-udp`, legacy layouts and profile readers | Keep `ReloadGuard` used by `crates/l2tunnel-management/src/transaction/mod.rs:21,291,393`. Keep profile types re-exported by `crates/l2tunnel-openvpn/src/lib.rs:36`. Check scalar layout gates before touching `l2tunnel-reliable/src/legacy_layout.rs`. Preserve supported older peers, stored plans, v1/v4/v5 local API operations and explicit retired-command diagnostics. |
| Documentation and tests | Make [implementation status](implementation-status.md) the concise current view, [checklist](implementation-checklist.md) the stable evidence ledger and [mode parity](mode-parity.md) the simulator contract. Link from architecture and plans instead of copying status paragraphs. Keep distinct failure, parser, deadline and byte-exact tests, simulator sources and historical experiments. |

**Definition of safe deletion.** Name every selected caller and compatibility consumer, show its replacement or record an explicit retirement decision, and make the old behavior fail a focused regression before removing the last copy. Verify no dangling imports, fixtures, CLI flags, tools, task evidence links or stale API promises. Do not count deleted lines, planned catalog entries or closed component checks as product coverage.

## Verification and cutover

On this Linux working tree the catalog contains 48 planned entries and one implemented entry (`kcp-like-l2`). These are Python/reference acceptance gates. The separate [Hub parity ledger](modules/multi-client-hub.md#common-to-hub-parity-checklist) records finite tests. Neither count answers which combinations a specific installed client can run.

| Actual review check | Result |
| --- | --- |
| `cargo metadata --locked --offline --no-deps --format-version 1` and `python3 tools/check_checklists.py` | 51 packages. 1,916 unique tasks, 1,274 checked, 49 parity gates. No ledger changes. |
| `cargo test --offline --locked -p l2tunnel-runtime -p l2tunnel-client-core -p l2tunnel-hub -p l2tunnel --lib` | 999 passed, 1 failed, 1 ignored. Runtime 439/440, client-core 319 passed and one privileged namespace test ignored, Hub protocol 6/6, facade 235/235. All 29 runtime `hub::` cases passed with loopback access. The Common envelope failure also reproduced alone. |
| `python3 tools/check.py` with temporary offline Python dependencies | Catalog, tooling, checklist, golden checks and formatting reached Clippy. Stopped at `R/hub/session_pipeline.rs:4321` on `manual_is_multiple_of` in concurrent test edits. Subsequent workspace checks did not run. |
| Standalone pipeline observations | Reproduced the first four findings twice with identical output. The local, ignored review directory is `work/common-hub-review-20261212/`. Run `python3 work/common-hub-review-20261212/replay.py` from the root with the Rust dependencies cached. It builds the runtime and prints observations, without opening sockets. The document includes the test recipe and results so it stands alone. |

**Gates for future changes.** Run focused and full workspace checks on a pinned source. Compare old/old, old/new, new/old and new/new client/server pairs for each supported protocol, on TAP and TUN, single and paired where supported. Include two competing tenants, peer replacement, slow peers, shutdown during setup, late old traffic, allocation ceilings, mixed MTU, loss, reordering and retry exhaustion. Compare measured control latency, throughput, CPU, peak memory per peer and aggregate memory to an equivalent baseline. Require no unexplained regression and no leaked resources. Report Windows, Android emulator and hardware results individually.

After protocol, transport or runtime changes, rebuild release `l2tunneld` and `l2tunnelctl`. Run the isolated OpenGFW and speed regressions per [repository rules](../AGENTS.md), with zero failed cells, no unexpected throughput regression and zero leaked namespaces. Before release, require the isolated 100 Mbps, 70 ms RTT, 15% independent loss per direction matrix, 304/304 combinations and 3/3 contracts, with class floors and cleanup verified. This review made no runtime change and ran no privileged labs, release builds, remote CI or device qualification.
