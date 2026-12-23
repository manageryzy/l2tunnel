# Swift algorithm and Common composition

The pure `l2tunnel-swift` engine preserves exact packet boundaries and bounded
ownership, including the [bounded bulk-prefix correction](swift-bulk-copy.md)
and high-BDP optimizations (SIMD GF(2^8) repair arithmetic, base-first rotating
`request_cursor`, `1.125× RTT + 5 ms` retry spacing, and bounded head-of-line
`extra_copies`).

On an opted-in full-duplex Common TLS bundle the engine can retain one
prepared data or repair witness while a different sender or feedback
prepares another. The [parallel submission contract](../common-hub-migration-evidence.md#parallel-common-writes-and-hub-stream-frames)
and [packing tests](../../crates/l2tunnel/src/record_engine/storage_tests.rs)
cover eligibility and bounded packet storage across sender handoff.
Normal single-output callers keep their original behavior.

Status: the pure Swift packing/recovery engine is implemented and protocol-tested,
and now runs as a Common profile (`Profile::Swift`) over the shared Noise/compact
secure session and selected carriers ([service lifecycle tests](../../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_swift_lifecycle.rs)).
The earlier standalone `--record-profile swift --carrier udp` (TCP/TLS bootstrap
plus separate UDP socket, `--swift-restart`, and private `set-swift` TLS policy
change) was retired in the Common wire consolidation ([compact-wire-cleanup.md](compact-wire-cleanup.md)).
Historical integration receipts from that standalone Linux TAP slice remain
preserved under `work/` as historical observations. Real devices, privileged host
namespaces, IPv6 underlay runs, full Swift TUN qualification, Windows/Android,
remote CI and long-duration soak remain open.

- [x] [SW-01] Pure bounded engine: pack native packets across fixed-capacity source symbols, send each once, recover by receiver-requested retransmission with optional sliding-window GF(256) repairs, and deliver one exact ordered stream. Evidence: [engine](../../crates/l2tunnel-swift/src/lib.rs) with [loss, reordering, tail, flush, back-pressure and malformed-input tests](../../crates/l2tunnel-swift/src/tests.rs). The [sender regression](../../crates/l2tunnel-swift/src/sender_storage_tests.rs) and [Common and Hub parity test](../../crates/l2tunnel-runtime/src/hub/session_pipeline/owner_parity/swift.rs) cover a final acknowledgment and a new send in the same clock tick. Acknowledging the last outstanding source clears the prior feedback timestamp so the next source gets its own tail probe even when its entire flight is lost. On x86-64 without SSSE3, the [scalar repair path](../../crates/l2tunnel-swift/src/gf.rs) groups eight table products per update. Tests compare every coefficient and tail length against the scalar field product.
- [x] [SW-02] Stateless connection classification into ordering channels for Ethernet (one VLAN tag) and raw IPv4/IPv6, with fragments kept together and unknown input on channel zero. Evidence: [classifier and tests](../../crates/l2tunnel-swift/src/flow.rs).
- [x] [SW-03] Exact TCP/IPv4 header records on an ordered channel: delta fields, reconstructed length and checksums, compressor self-verification and literal fallback. Evidence: [codec and exactness, mutation and rejection tests](../../crates/l2tunnel-swift/src/header.rs).
- [x] [SW-04] Runtime: ChaCha20-Poly1305 datagrams keyed from the TLS exporter, packet-number replay window, IP-byte token-bucket pacing, readiness-driven device and socket I/O, aggregated feedback and bounded delivery batches. Evidence: originally implemented in the standalone Swift runtime (retired in [compact-wire-cleanup.md](compact-wire-cleanup.md)); superseded by Common secure-session runtime composition in [Common Swift lifecycle tests](../../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_swift_lifecycle.rs).
- [x] [SW-05] Shared client module and CLI selection with the complete policy bound into the authenticated session digest and rejected before credentials or sockets when invalid. Evidence: originally implemented in the standalone Swift CLI (retired in [compact-wire-cleanup.md](compact-wire-cleanup.md)); superseded by Common profile selection and [live tuning](live-tuning.md).
- [x] [SW-06] Unprivileged Linux TAP self-test under HTB and netem with verified payload, clean close, same-window wire accounting and layer-2 checks in both directions (ARP, full-MTU unfragmented ping, UDP from 1 to 1472 bytes). Evidence: [tool](../../tools/selftest.py), [helper tests](../../tools/test_selftest.py), [clean](../../work/swift-selftest41/clean.json), [delay](../../work/swift-selftest41/delay.json) and [1% loss](../../work/swift-selftest41/loss1.json) receipts.
- [x] [SW-07] Match the simulator at equal byte overhead within 2.5% on every self-test path. Evidence: [three reference runs](../../work/swift-selftest41/impaired-1.json), [kernel-default RTO run](../../work/swift-selftest41/impaired-kernel-rto.json), [simulator on the reference path](../../work/swift-simulator-reference38/output.log) and [on the control paths](../../work/swift-simulator-reference40/output.log).
- [x] [SW-12] Read-only `status` over the private local control socket, reporting phase and counters of the live session. Evidence: standalone CLI retired in [compact-wire-cleanup.md](compact-wire-cleanup.md); superseded by Common local API v5 (`status`, [local operations](local-operations.md)); every [self-test receipt](../../work/swift-selftest41/impaired-1.json) queried both endpoints with the real `status` command.
- [x] [SW-08] Route swift through the shared service API with disconnect and reconnect: the service owns the authenticated session, sockets and device as one backend; the CLI only parses and prints. Evidence: [service backend](../../crates/l2tunnel-client-core/src/service/owner.rs), [Common Swift lifecycle test](../../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_swift_lifecycle.rs) (replacing the standalone Swift service test retired in [compact-wire-cleanup.md](compact-wire-cleanup.md)), and the `lifecycle` block of the historical [self-test receipts](../../work/swift-selftest43/impaired.json).
- [ ] [SW-09] Qualify on real devices and privileged host namespaces, IPv6 underlay, TUN, long soak, CPU and memory.
- [x] [SW-10] Rekeying and sequence rollover without reconnecting: each direction's datagram key changes every 2^28 datagrams through an HKDF-SHA256 chain with no message, and source sequences are 64-bit inside the engine with their low 32 bits on the wire. Evidence: standalone key-chain test retired in [compact-wire-cleanup.md](compact-wire-cleanup.md) (superseded by compact record key rotation in [packet security](packet-security.md)); [boundary-crossing engine test](../../crates/l2tunnel-swift/src/tests.rs) under 15% loss with and without repairs. A production-cadence rekey (2^28 datagrams, hours at the reference rate) has not been observed in a live run.
- [ ] [SW-11] Negotiated epoch switching between swift and the other record profiles, retaining authenticated management, matching digests, drain barriers, bounded retries and old-epoch rejection. Cross-profile selection is currently startup-only. SW-13 does not narrow or complete this gate.
- [ ] [SW-13] Negotiated in-place change of the swift policy (budgets, channels, repair window and proportion, path MTU) on a live session: proposal and digest agreement on the retained authenticated stream, then a per-direction drain barrier, with datagram numbers and keys never reset. Historical standalone implementation ([control messages](../../crates/l2tunnel-swift/src/control.rs); standalone runtime/service files retired in [compact-wire-cleanup.md](compact-wire-cleanup.md)) is superseded by Common catalog switching, [live tuning](live-tuning.md), and authenticated live speed-budget updates (`ProfileTag::RateBudgetV1`). See the [checkpoint validation result and source identity](../../work/swift-policy-deadline-20261113/validation.json) and [policy-change receipts](#policy-change-receipts). Its Swift-specific policy change is not a substitute for SW-11.
- [ ] [SW-14] Compose the pure Swift algorithm over the explicitly selected carrier and common secure session, without an independent Swift connection/default or mandatory separate TCP/TLS bootstrap. Preserve packing, exact header records, channels, retransmission and optional repairs; prove handshake/data/control socket and five-tuple continuity, exact bytes, replay rejection, carrier overhead and unsupported-combination reporting. Implementation depends on the [common secure-session gates](secure-session.md).
- [ ] [SW-15] Move Swift policy changes and full SW-11 switching onto the common authenticated session-control service, independent of data profile and carrier. Retain digest agreement, per-direction drain, idempotent retries, original deadlines, delayed old feedback rejection and bounded control progress under saturated traffic. Preserve all other record profiles and Python parity requirements.
- [ ] [SW-16] Qualify fixed-peer bounded automatic recovery through the shared client/service API, enabled by default in the target design. Retain eligible logical-session delivery and mode-transaction state through temporary path loss and security-key refresh; distinguish peer state loss or explicit replacement sessions requiring authenticated reconciliation or reported loss. Bound liveness, proposal, barrier and retry waits and expose requested/effective recovery state and terminal failure. Test short loss, silent blackholes, restored paths, explicit disconnect and failed reauthentication without changing the host's network state.

## Layering (current Common path vs retired standalone path)

In the current codebase, `l2tunnel-swift` is a pure data algorithm (no
cryptography, sockets, or real clocks) composed inside the Common secure-session
runtime (`Profile::Swift`) using Noise IK/IKpsk2 + Ed25519 + compact AEAD records
([packet security](packet-security.md), [secure session](secure-session.md)),
Common catalog hot-switching, [live tuning](live-tuning.md), and live speed-budget
updates (`ProfileTag::RateBudgetV1`). The sections below (`Current wire format`,
`Lifecycle`, `Negotiated policy change`, and `Historical measured results`)
retain the record of the retired standalone TCP/TLS+UDP Swift composition and its
saved `work/` receipts for historical traceability; the wire format of the pure
`l2tunnel-swift` source/repair/feedback bodies remains active inside Common
records.

## Repair limits and adaptive sending

Common record policies and Hub offers, profiles and live tuning accept
at most one repair per source. The shared [sender](../../crates/l2tunnel-swift/src/sender.rs)
can generate up to two repairs per source locally. This does not change
the coding window, the wire format or the authenticated configuration.

Both modes protect the oldest missing source with extra retry copies
when the active ratio reaches 1/2. Idle probes then include a repair
margin bounded by the coding window. A feedback block reports gaps
inside the newest window. Its count must fit both the window and the
reported sequence range. Explicit retry requests can cover older gaps.

### Live repair adaptation

SW-01 and FIX-07, implemented for sender-local repair scheduling. Hub
SwiftFec uses the negotiated `ADAPTIVE_FEC` capability as before. With
Common P2P, set `runtime.swift_adaptive_fec` to `true` in a Common
transaction plan to enable adaptation for outgoing Swift channels with a
positive configured repair proportion. Omission and `false` preserve fixed
sending. Each endpoint can opt in separately. ARQ-only Common channels
and other profiles remain unchanged. This is a startup selection. It does
not turn a local file edit into an authenticated change of peer settings.

The [controller](../../crates/l2tunnel-swift/src/sender/adaptive.rs)
treats the configured proportion as a floor and uses local tiers up to
3/2. These are repair symbols per source, not percentages of total bytes.
The receiver keeps its settings. Window size, packet format, channel count,
wire rate budget, receiver credit and endpoint congestion control are
unchanged. Each Common sending channel gets a separately
[reserved controller](../../crates/l2tunnel-swift/src/storage.rs) on
construction, including replacement epochs. Only accepted feedback for
that channel drives sampling. Hub maintains one controller per sending
lane. An unrelated Hub MTU or rate change preserves the learned tier.
A new floor or record epoch restarts observation.

For positive ratios the controller checks at most every 250 ms. It uses
256 new sources per ordinary sample, or 24 when at least six retries have
already occurred. A retry fraction of at least 12% raises protection by
two tiers. The ordinary policy counts sender retries, including copies.
RawPacket uses the distinct-source rule below. Neither measure estimates
physical packet loss directly.

The runtime keeps ordinary cooldown. A threshold of eight clean samples
reduces protection one tier. An increase after a reduction can extend
this threshold to 64. Missing ACK progress cannot count as clean
recovery. A complete outage still requires successful delivery after
the outage.

**Experimental recovery probes.** The offline example accepts
`--experimental-probes`. Neither runtime enables the experiment.
A faster
single-tier reduction requires ten seconds of consecutive clean evidence,
at least three qualifying samples since the last reduction, a positive
floor and no extended oscillation cooldown. Each sample spans at most
one second, advances the cumulative ACK by at least 64 sources, contains
at least four reports and has no missing counts or retries. The first
following eligible sample with retries or significant gaps restores the
previous tier or escalates for severe loss. A rollback doubles the normal
cooldown. In the 70 ms RTT codec replay, a new 26% loss episode after
12 clean seconds increased the median longest delivery pause measured
from second 13 onward from 34 to 75 ms across 32 seeds and two floors. The shorter recovery time after isolated
loss did not justify enabling probes on live links. Reproduce the
extended comparison with the following commands.

```sh
cargo run --release -p l2tunnel-swift --example adaptive_recovery -- --all --long-gap
cargo run --release -p l2tunnel-swift --example adaptive_recovery -- --all --long-gap --experimental-probes
```

Check the [decision and rollback tests](../../crates/l2tunnel-swift/src/sender/adaptive.rs),
[Common channel isolation](../../crates/l2tunnel-swift/src/storage/tests.rs),
[Common runtime selection](../../crates/l2tunnel-runtime/src/secure_udp/transport/common_engines/tests.rs)
and [Hub floor and epoch tests](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs).
SW-13 remains open for negotiated policy changes. The FEC controller
does not select a different carrier or change the wire budget.

**Private Linux integration, December 16, 2026.** Two isolated Common
TUN transfers used a 60 Mbps budget, four channels and a 1/4 floor.
Only the server set `runtime.swift_adaptive_fec`. With roughly five
seconds of 30% forward netem loss, the busy channel reached 2/3 and
returned to 1/4 about 6.6 seconds after loss stopped. A second run
applied 30% and then 35% loss with about six clean seconds between
episodes. The sender reached 1/1 and returned to 1/4 about 14.2 seconds
after the second episode. The three idle channels stayed at 1/4 and
the reverse sender remained fixed. Ratios were sampled at roughly
0.36-second intervals. These check live response and delivery, not
Internet throughput. Local [single event](../../work/live-swift-20261216/stable/transition.txt),
[recurrence](../../work/live-swift-20261216/stable/repeat.txt) and
[replay comparison](../../work/live-swift-20261216/stable/verified.txt)
receipts are retained separately.

### RawPacket flight and recovery

SW-01 and FIX-07, implemented for Common RawPacket and the Hub RawPacket
Swift sender. A new record epoch starts fresh. Full and Half Common use
the authenticated plan. Hub uses its lane settings. The outer data path
here is the packet protocol, separate from kernel TCP/TLS.

The [flight controller](../../crates/l2tunnel-swift/src/sender/flight.rs)
limits how many unconfirmed sources the sender can hold before admitting
another new symbol. It does not set the inner TCP congestion window. It
cannot enlarge the negotiated source storage, override Common receiver
credit or bypass wire pacing. Reductions leave retained symbols, requested
retransmissions and control service intact.

- Start at half the configured source capacity, clamped to 512–1024 and
  capped by capacity. Use fresh authenticated reports about sources sent
  once and accepted by the carrier. An old or repeated report cannot grow
  the flight. Refresh the RTT minimum every ten seconds.
- Over rounds based on the minimum RTT, double a half-full flight up to
  capacity when delay is low. Three loaded rounds whose minimum delay
  exceeds the baseline by both 50% and 10 ms reduce flight by one eighth,
  down to 128 or the smaller allocation. Four rounds below one quarter
  utilization halve a large flight down to 512. A sparse reverse ACK
  stream cannot force a lower limit through that rule.
- A requested head, a group of newly eligible holes or an ARQ-only gap
  can cost one or two extra copies. Each copy uses the existing scheduler
  and budget. Duplicate requests share one queue entry. After recent
  loss, an ARQ-only sender can send one earlier tail equation per RTT.
  This also covers the last lost symbol when no following packet reveals
  the gap. Ordinary timeout backoff still applies during silence.
- Count only the first carrier-accepted retry of each source for RawPacket
  repair pressure. At a ratio of 1/3 or higher, a progressing sender
  requires two consecutive moderate-pressure samples to increase
  protection. Qualifying samples include a newly eligible request older
  than the receiver's coding window or at least 2.5 unsolved symbols per
  report across four or more reports. A quiet interval can otherwise
  turn short ACK traffic into early requests for symbols still covered by
  repairs in flight. Keep servicing those retries.
- For light RawPacket traffic, the next repair may take longer to form
  than a loss request takes to return. Allow two consecutive samples
  with at least 1.5% first retries to raise 1/3 protection to 1/2 even
  for recent requests. The exception requires fewer than 256 sources
  per measured RTT, RTT of at least 15 ms, four or more reports and a
  sample no longer than one second. It uses local counters and never
  inspects the inner packet type. Severe pressure (at least 12%) can
  still raise protection immediately. Fixed-repair profiles remain fixed.

- Repeated reversals can extend a reduction from 8 to 64 qualifying
  windows. A RawPacket sender with a positive repair floor can retire
  that penalty after 16 strong samples at the floor or at ratios of at
  least 1/2. Each sample spans at most one second, sends at least 256
  sources and gets at least four reports. ACK advance must cover at
  least half as many sources. Old holes and more than one missing symbol
  per report on average disqualify the sample.
- A strong sample needs fewer than 5 first retries and fewer than 15
  total retries per thousand new sources. Mild noise subtracts two
  samples. At 15 first retries or 30 total retries per thousand, or
  without the required progress, this extra evidence resets. Idle time
  cannot supply credit. Reductions remain one tier at a time and a new
  burst can immediately raise the ratio. The ordinary cooldown still
  handles sparse traffic. Fixed profiles retain their configured ratio.

See [sender and storage tests](../../crates/l2tunnel-swift/src/sender_storage_tests.rs),
the [Common horizon and tuning rules](raw-common-carrier.md#large-window-rawpacket-plans)
and [isolated Linux evidence](../common-hub-migration-evidence.md#rawpacket-adaptive-flight-and-recovery-2026-12-21).

### Reading the decision

Use `l2tunnelctl meters read swift.sender` or inspect the same prefix
in the GUI meter browser. `swift.sender.chN` indexes Common ordering
channels or Hub local client lanes (0 primary, 1 secondary). Read
`adaptive` and the effective `fec_num` and `fec_den`. Adaptive senders
also report `sample_us` (interval duration), `sample_sources`,
`acknowledged`, `reports`, `missing` and `retry_permille` for the last
eligible sample. These gauges can remain unchanged during idle time.
The local Hub listener JSON reports `swift_fec` separately for each
peer, lane and generation. RawPacket senders expose the local
`flight_limit` in source symbols and `source_retry_permille` for the
distinct-source pressure sample. `retry_permille` still includes copies.
The Hub listener groups these extra fields under `swift_fec.raw_recovery`.
The listener's local `swift_fec.adaptation` object adds `windows`,
`clean_windows`, `settled_windows`, `downstep_threshold`, `past_window`
and `gaps`. Compare `windows` within one sender generation to distinguish
fresh decisions from repeated polls. `Hold` at 3/2 can mean that the
sender has already reached the ceiling. Retries for earlier flights can
arrive during a window with few new sources, so either retry gauge can
exceed 1,000. Neither gauge is a measured link loss percentage.
The existing peer meter wire payload is unchanged.

| Decision gauge | Meaning |
| ---: | --- |
| 0 | Waiting for an eligible sample |
| 1 | Hold the current tier |
| 2 | Increase protection |
| 3 | Hold while the peer reports gaps |
| 4 | Reduce after ordinary cooldown |
| 5 | Try one lower tier after sustained recovery |
| 6 | Restore protection after a probe |
| 7 | Hold without ACK progress |

### Adaptive wire pacing

SW-01 and FIX-07, implemented and locally integration-tested for Swift
senders. Set `L2TUNNEL_SWIFT_ADAPTIVE_PACING=1` in the environment of the
daemon on each sending endpoint that should adapt. The runtime reads it
when constructing a session. Other values and omission leave pacing fixed.
A process running a Hub listener applies this choice to its Swift lanes.
For downloads this is the server. For uploads it is the client.

Set a **finite** directional budget first, for example 60 Mbps. A Hub
rate of zero means unlimited. A normal Hub session stays unpaced in
that direction until a finite budget applies. The feature works independently of the Swift
adaptive FEC switch. It requires neither a new peer capability nor a
change to the wire format. Other record families have no Swift samples.

The [controller](../../crates/l2tunnel-swift/src/pacing.rs) sets the refill
rate of the existing [Common bucket](../../crates/l2tunnel-runtime/src/secure_udp/transport/rate_budget.rs)
or [Hub lane pacer](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs).
Common uses one wire budget across all sending channels, counts sources and
retries across them and selects the freshest valid RTT. Each Hub lane has
its own state. Tests can inject a receiver drain limit into the lane pacer.
Hub omits [L2CR_CREDIT](multi-client-hub.md#hub-v2-transition-limits) from
negotiation. The decoder and injected-limit tests cover the contract only.
Live receiver credit still needs a producer and enforcement of the outstanding
window. Common credit, control traffic, admission, accounting and endpoint
TCP keep their existing behavior. A replacement record epoch clears pacing
history. A live budget reduction takes effect immediately.

- Check at most every 250 ms. Require eight new sources and fresh RTT
  evidence from feedback on a source sent once. Stale or sparse windows
  break consecutive evidence and hold the current rate.
- Compare smoothed RTT with the recent minimum. Refresh the baseline after
  30 seconds. A delay increase of at least 15 ms or one third of the
  baseline, whichever is larger, normally needs to persist for two samples.
- Reduce by 1/8, or by 1/4 if excess delay reaches twice that threshold
  or retries reach 5% of new sources. Retries alone never trigger a cut.
  The reduction stops at the larger of 1 Mbps and 1/16 of the ceiling,
  always respecting lower caps.
- After two samples at or below half the delay threshold, normally add
  1/16 of the ceiling. Keep the first three steps small. A larger step
  requires continuous low delay, at least 32 new sources per sample, zero
  retries and RTT no higher than 250 ms. After eight qualifying samples
  the step grows to 1/8 of the ceiling and after ten it grows to 1/4.
  Each increase is capped at the current budget. A lapse in evidence
  cancels acceleration.
- For two seconds after the last larger step, the first fresh high-delay
  sample rolls the rate back to its value before the accelerated steps.
  This protects against a second burst. It counts as backoff in the
  meters. A budget change or epoch replacement cancels the rollback.
  Ordinary decreases still require two high-delay samples.

RTT can also increase after a route change, congestion on the reverse path
or delayed feedback. A brief delay spike during the rollback window can
undo a larger increase. The [controller tests](../../crates/l2tunnel-swift/src/pacing.rs)
exercise recovery, expired or sparse evidence, recurrence and live limits.

Read `l2tunnelctl meters read swift.sender` locally. The Hub server also
exposes these observations under `active_sessions[].swift_fec.pacing` in
its local status JSON. The Common channel gauges repeat the same path rate.

| Gauge under `swift.sender.chN` | Meaning |
| --- | --- |
| `pacing_ceiling_bps` | Local directional ceiling after any Hub drain cap |
| `pacing_bps` | Effective refill rate in bits/s, zero for unlimited |
| `pacing_base_us` | Recent minimum of the sampled RTT |
| `pacing_excess_us` | Last eligible RTT above that baseline, zero while waiting |
| `pacing_decision` | 0 waiting, 1 hold, 2 backoff, 3 recovery |

**Initial Linux tests, December 16, 2026, before accelerated recovery.**
Four rounds used real TUN
transfers, a 60 Mbps budget, 40 ms injected base RTT and a seven-second
24 Mbps forward bottleneck during a 23-second download. Each round also
tested 15% independent forward loss without the bottleneck. All eight
loss-only transfers held the configured rate. All eight adaptive bottleneck
transfers backed off and returned to 60 Mbps. The table reports medians
from [24 local transfers](../../work/live-pacing-20261216/transitions.txt).
Queue figures are sampled netem backlog including the configured delay.
Goodput covers each whole transfer, including the recovery period.

| Mode | Mean backlog, fixed → adaptive | Queue drops, fixed → adaptive | Goodput, fixed → adaptive |
| --- | ---: | ---: | ---: |
| Common | 189 → 129 kB | 0 → 0 | 37.07 → 33.31 Mbps |
| Hub | 510 → 210 kB | 13,379 → 1,766 | 26.21 → 24.98 Mbps |

Lower queues cost throughput in this workload. Pacing remains opt-in.
These measurements do not qualify any Internet route or establish the
cause of loss on a real network.

**Guarded recovery, December 16, 2026.** Four more rounds compared the
previous controller with the revised one on the same 40 ms setup. Recovery
is the time from removing the bottleneck to first observing the 60 Mbps
pacing target. Goodput includes the entire 23-second download. Values are
medians from the [local runs](../../work/pacing-recovery-20261216/guarded/transitions.txt).

| Mode | Recovery, previous → revised | Goodput, previous → revised | Fixed-rate goodput |
| --- | ---: | ---: | ---: |
| Common | 5.48 → 3.09 s | 33.22 → 33.47 Mbps | 36.98 Mbps |
| Hub | 5.47 → 3.24 s | 26.88 → 25.69 Mbps | 25.98 Mbps |

In four additional rounds the same bottleneck returned after three
seconds of relief. Median Hub drops during that second bottleneck were
1,307 with the previous controller and 940 with guarded recovery. Common
had zero drops with either controller.

An [eight-pair Hub follow-up](../../work/pacing-recovery-20261216/guarded/hub-repeats/paired.txt)
on the single bottleneck gave a different goodput result. Across all 12
Hub pairs, the target recovered faster in 12 and goodput improved in nine
(median paired change +2.7%). At 70 ms with the returning bottleneck,
[the six pairs per mode](../../work/pacing-recovery-20261216/guarded/combined.txt)
showed faster median recovery in both modes, but median Common drops during
the second bottleneck rose from 0 to 89 and Hub goodput changed by −0.9%
on a paired basis. Neither mode cut its target under 15% independent
forward loss alone at either RTT. Keep pacing opt-in.

With pacing disabled, the Common session skips the sampler and the packet
bucket only holds the effective refill rate and accounting state. The
earlier 5.6% OpenVPN-like ARQ download slowdown did not repeat in
[12 fresh pairs of the original builds](../../work/pacing-recovery-20261216/replicate.txt).
The revised build measured +0.9% against the previous controller across
[12 pairs](../../work/pacing-recovery-20261216/guarded/versus-control.txt).
Identical binaries varied by −19% to +11% in that batch. These results
cannot resolve small changes in throughput.

Two other Common cases slowed in both placements of the disabled speed
matrix. In matched-CPU repeats, [4096 over 1400](../../work/pacing-recovery-20261216/guarded/jumbo.txt)
measured −4.4% across 12 download pairs. [TLS-like ARQ](../../work/pacing-recovery-20261216/guarded/tls_summary.txt)
measured −9.3% across the two complete batches (16 of 24 pairs slower).
Including six intact pairs from a batch interrupted by missing reports
on both builds gives −7.1%. This remains an unresolved performance risk.
The measurements do not isolate its cause.

## Why this design

`simulator/README.md` documents the 80/20 candidate as compact selective-repeat
ARQ with the reversible `tcp_delta` header profile over independent per-flow
ordering, not as a coded stream. At 15% independent loss every scheme needs at
least 17.6% extra datagrams; retransmitting exactly what was lost reaches that
bound, while proportional repairs sized for 15% cost about 20.5% and still leave
a residue. The engine therefore defaults to retransmission only and keeps
sliding-window repairs as an explicit option for latency-sensitive use.

Three measurements shaped the rest:

- One ordered stream for all connections let every loss delay every
  connection. Sixteen channels restored independent ordering.
- A partial symbol sent immediately costs a full datagram header for a few
  bytes. Partial symbols wait up to 1 ms for more native bytes.
- In-order delivery releases long runs at once. Recovered packets are written
  to the device in batches of 32 between socket reads, and the socket requests
  an 8 MiB receive buffer, which the kernel clamps to its configured maximum
  (416 KiB effective in the recorded runs). Before this the receiver itself
  dropped about 1.4% of datagrams.

## Current wire format

Every UDP payload is `[packet number u64][ciphertext][tag 16]`. The packet
number is the AEAD nonce, the replay identity and the repair coefficient seed.
Protection is always ChaCha20-Poly1305 AEAD; Swift has no MAC-only or unprotected
payload setting. Its authenticated packet-number replay window is 4096 packets.
The `KeyPurpose::Data` exporter secret of each direction on lane 0 starts a
chain: generation `g` protects packet numbers `g * 2^28` to `(g + 1) * 2^28 - 1`
with `HKDF-Expand(secret_g, "l2tunnel swift v2 datagram key")`, and
`secret_(g+1) = HKDF-Expand(secret_g, "l2tunnel swift v2 next secret")`, both
HKDF-SHA256. Because the generation is a function of the packet number, both
peers change keys at the same datagram without negotiating. A receiver derives
the next generation when a datagram first names it, adopts it only once a
datagram authenticates under it, keeps the previous generation while the
replay window still reaches into it, and holds no older secret. The interval
is part of the authenticated policy. The 64-bit packet number does not wrap.

Sequences are 64-bit in the engines; the wire carries their low 32 bits, which
each side expands relative to its own confirmed position. Every sequence a
peer may name lies within one flow window of that position, so the
expansion is unambiguous and a session continues across the 32-bit boundary.

The plaintext body starts with one byte holding the kind in bits 0–1 and the channel
in bits 2–7.

| Kind | Body after the leading byte |
| --- | --- |
| 0 source | low 32 bits of the sequence, 1 to `symbol_bytes` packed bytes |
| 1 repair | low 32 bits of the end sequence, covered count `u8`, GF(256) combination of `[length u16][payload]` vectors |
| 2 feedback | low 32 bits of base and of end, missing in newest window `u16`, request count `u8`, request offsets `u16` each; one block per channel, concatenated |

Packed bytes are records `[length u16][record]`. A record is tag `0` literal,
`1` literal that also sets a connection context, or `2` delta: a flag byte and
only the changed fields (identification, sequence, acknowledgement, control
word, timestamp value and echo) as modular varints. With a 1500-byte path MTU
the datagram body is 1448 bytes and a source symbol carries 1440.

## Lifecycle

The shared lifecycle service owns a swift session exactly as it owns the
managed TCP and base UDP backends: one accepted operation at a time, typed
completion, and release of the TLS stream, UDP socket and device before any
replacement work. A swift plan needs an attachment whose devices expose a
readiness descriptor. An acceptor's setup operation keeps its listener open
for up to 24 hours; each accepted TCP connection keeps the original handshake
timeout.

The private local control socket serves these commands through that service:

- `status` reports the lifecycle phase (`forwarding`, `disconnected`,
  `connecting`, `failed`), the committed policy `epoch`, the separate session
  `generation`, and the latest counters and effective policy.
- `disconnect` aborts the live session and leaves the daemon idle. It is a
  local abort, not a peer-confirmed drain; the peer sees its liveness stream
  close.
- `reconnect` replaces the live session, or connects again when idle, using
  the plan the daemon started with. The reply is sent once the new session is
  actually forwarding, or reports `failed`.
- `set-swift` requests a negotiated Swift policy change from the initiating
  endpoint; it does not select another record profile or carrier.

Every session derives fresh keys from its own TLS handshake and starts with
empty ordering state; packets in flight when that session ends are lost.
A temporary UDP outage does not by itself clear this state: recoverable socket
errors are treated as loss while the session and bounded retained sources stay
alive. Recovery can resume on path restoration. A fatal runtime error or closure
of the retained TLS stream ends the session. Current `--swift-restart` defaults
to `off`; `on` starts a new setup attempt after one second. This is a fresh
authenticated session, not continuation of the old packet-number or recovery
state. Without it a daemon exits when its session fails or its peer leaves,
and after a failed `reconnect`. Target default bounded automatic recovery is
tracked in SW-16 and the common secure-session ledger.

## Negotiated policy change

`set-swift` on the connecting endpoint's control socket changes any of the
forward and reverse budgets, channel count, repair window, repair proportion
and path MTU without a new handshake. Control messages are framed
`[length u16][kind u8][fields]` on the retained TLS stream, which is reliable
and ordered:

1. `Propose{epoch, policy}` from the coordinator (the connecting endpoint).
   The peer derives the complete configuration exactly as a fresh session with
   that policy would and answers `Accept{epoch, digest}`, or `Reject` when the
   policy is invalid, another change is in progress or the epoch is not the
   next one. The coordinator ends the session if the digest differs from its
   own derivation.
2. After agreement each endpoint stops admitting native packets, keeps
   sending until every source it sent is confirmed and its packing queue is
   empty, and sends `Barrier{epoch, first_number}` with its next datagram
   number.
3. The peer delivers everything it holds, replaces its receiving engines and
   header contexts, and answers `BarrierAck{epoch, feedback_from}` with its
   own next datagram number. Only then does the sender replace its sending
   engines, pacing and header contexts and resume. Sources and repairs
   numbered below `first_number`, and feedback numbered below
   `feedback_from`, belong to the drained epoch and are ignored.

The two directions cross their barriers independently; the local epoch is committed
when both have and the terminal control frames have finished writing. This does
not prove the peer observed the last acknowledgement. Focused tests exercise exact ordered delivery across this change;
that does not prove loss-free switching under every device or outage condition.
One original ten-second deadline covers the proposal, drain, receive flushing and
barrier phases, including pending terminal control writes. It begins when the
runtime proposes or first accepts the change; identical repeated proposals keep
their idempotent reply without extending the deadline. A message that does not fit the current state
ends the session. Only the coordinator proposes; the peer accepts any policy that
is valid for the session, so the connecting side controls both budgets. A new
session (reconnect or restart) starts again from the configured policy.

This control protocol assumes a retained reliable TLS stream. Each control write
is bounded by the earlier of its five-second write limit and the original
transaction deadline. A timeout ends the runtime with `TimedOut` and emits a
terminal snapshot; the pending requester receives `Closed`, exposed by the shared
service as `OutcomeUnknown`, never successful application or rollback. A direction
may already have changed behind its barrier, so the session ends rather than
unilaterally restoring the old state. These current-profile bounds do not select
the future common session's timer values. There is still no general Swift
heartbeat/dead-peer deadline outside a policy change. General common-control
retry, reconciliation and cross-profile switching remain required by SW-11,
SW-15 and SW-16; a successful local `set-swift` is not evidence for those gates.

## Bounds and failure behavior

Each channel limits unconfirmed sources to its negotiated `flow_sources`
and pending equations to `2 * window`. The codec accepts a flow bound
from `window` through 65,535. [Hub](../../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
uses 4,096. Each header codec keeps eight contexts. The ordered byte stream has room for
`flow_sources * symbol_bytes + max_packet + FRAME_PREFIX` bytes. A sender
refuses a packet that cannot fit its packing queue before compression so
the two header contexts cannot diverge.

When a contiguous run would overflow the ordered byte stream, the
[receiver](../../crates/l2tunnel-swift/src/receiver.rs) keeps that entire
run in its existing source slots. The cumulative acknowledgement stays
at the first held source. The receiver can still fill gaps within the
advertised window. Sources beyond the window remain a protocol error.

Once delivery leaves at most `max_packet + FRAME_PREFIX` bytes in the
stream, even a full source window fits. The receiver resumes unpacking
on that local read and schedules fresh feedback. An older feedback block
already pending transmission retains its original bytes. Confirming it
cannot clear the new acknowledgement. This is per-channel Swift flow
control and does not change endpoint TCP windows or the wire format.

For each due channel the receiver selects the missing offsets and the
next scan position together. The record engine checks the complete block
against the remaining allowance before appending it to the existing body.
A deferred channel keeps its position and feedback debt. A smaller block
from another channel can still fit. Once admitted, the block and its scan
position stay fixed through retries until local carrier acceptance.
Direct output uses the same confirmation path. A separate scheduling
query still computes the current length afresh.

This removes one temporary vector per engine and its 140-byte payload
reservation (a 12-byte header and up to 64 two-byte offsets). See the
[bounded feedback tests](../../crates/l2tunnel-swift/src/records/bounded_feedback_tests.rs)
for the one-byte-short case and a gap filled during a retry.

Unauthenticated, replayed or mis-sized datagrams are counted and ignored.
Authenticated data that is structurally inconsistent ends the session with an
error. Socket errors that describe the path (full buffer, unbound peer,
firewall or connection-tracking drop, missing route) are treated as loss; the
loopback test first exposed this as a transient `EPERM`.

## Historical measured results

The following saved runs used unprivileged namespaces, `tools/selftest.py`, sixteen CUBIC flows, release
build, TAP devices bridged to the traffic hosts, shaper counting IP bytes,
tunnel budget 99% of the shaped rate:

| Path | Inner minimum RTO | Forward goodput | Simulator at equal overhead | Ratio |
| --- | --- | --- | --- | --- |
| 100/10 Mbit/s, 70 ms, 15% loss | 1000 ms | 79.74, 80.50, 79.91 Mbit/s | 80.72 Mbit/s | 98.8–99.7% |
| same | kernel default 200 ms | 79.23 Mbit/s | 79.04 Mbit/s | 100.2% |
| 100/10 Mbit/s, 70 ms, 1% loss | 1000 ms | 93.41 Mbit/s | 94.55 Mbit/s | 98.8% |
| 100/10 Mbit/s, 70 ms, no loss | 1000 ms | 93.69 Mbit/s | 94.61 Mbit/s | 99.0% |
| 100/10 Mbit/s, 2 ms, no loss | 1000 ms | 92.80 Mbit/s | 94.58 Mbit/s | 98.1% |

Each run measured 30 s after a 10 s warm-up; payload was verified, all sixteen
flows closed cleanly, the layer-2 checks passed in both directions and both
endpoints answered `status`. The simulator numbers are the mean of three
replications. An earlier set of the same runs is kept in
`work/swift-selftest39/`. The tunnel paces at 99% of the shaped rate while the
simulator uses all of it, which accounts for most of the remaining difference.

After the session moved into the shared lifecycle service, the reference path
measured 79.20 Mbit/s (98.1%) and the clean path 93.80 Mbit/s (99.2%), each
followed by a successful disconnect and reconnect of the live tunnel
(`work/swift-selftest43/`). Two runs taken while the test machine was heavily
loaded by unrelated work measured about 49 Mbit/s (`work/swift-selftest42/`);
the previous build measured 62–69 Mbit/s under the same load and both builds
reached 80.0 Mbit/s when it eased, so those runs show the harness's
sensitivity to scheduling, not a difference between builds.

With the key chain and 64-bit sequences the reference path measured 79.35
Mbit/s (98.3%), again with a successful disconnect and reconnect
(`work/swift-selftest44/`).

Retransmissions were 17.5–17.7% of sources on the 15% path. The simulator's
published candidate uses a 36-byte outer header and no authentication bytes and
reaches 82.3 Mbit/s; this tunnel's datagram carries 57 bytes of IPv4, UDP,
packet number, AEAD tag and source header, so the comparison above reruns the
same study function with `authentication_bytes=21`. Before this profile the
existing rolling profile measured 18.1 Mbit/s on the clean path in the same
harness.

Simultaneous reverse bulk traffic on the 15% path gave 58.2 and 8.1 Mbit/s: the
10 Mbit/s reverse budget is then shared between reverse data and forward
acknowledgements. That is a distinct workload, not the reference.

### Policy-change receipts

The later [under-load policy-change receipt](../../work/swift-selftest45/impaired-switch-under-load.json)
records a committed change, successful lifecycle checks, verified payload and
sixteen clean flow closes. It measured 63.188 Mbit/s against the 80.72 Mbit/s
reference, so `meets_reference` is false even though `integrity_passed` and
`passed` are true: the harness only requires the performance gate when
`--require-reference` is selected. Preserve the negative receipts as well:
[the initial run](../../work/swift-selftest45/impaired.json) failed lifecycle
checks; [the second](../../work/swift-selftest45/impaired-2.json) reached 79.614
Mbit/s but failed a full-MTU functional check; [the third](../../work/swift-selftest45/impaired-3.json)
failed a full-MTU check and measured 78.590 Mbit/s below the reference threshold.
All three report `integrity_passed: false` and `passed: false`. These finite
receipts do not identify their failures' cause, qualify SW-13 as complete, or
establish the current source or a different selected carrier's behavior.

The [saved aggregate check](../../work/udp-framing-wording-20261113-final/validation.json)
failed Clippy in `l2tunnel-runtime::swift` (`manual_is_multiple_of` in a test).
The [separate focused receipt](../../work/udp-framing-wording-20261113-final/focused-validation.json)
records 467 passing Rust test executions including doctests and passing rustdoc,
with the required aggregate check still failed. Neither is a fresh check of
the policy-deadline correction, a native lab run, remote CI or platform qualification.
The [policy-deadline checkpoint](../../work/swift-policy-deadline-20261113/validation.json)
records its local validation result and source identity; the historical receipts
above remain unchanged.
