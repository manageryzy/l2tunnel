# Original raw TCP carrier with Common records

Status: implemented in the actual original-owner runtime and shared client/service
API/strict CLI. Finite caller-owned PacketIo/Unix-device checks exercise real outer
TLS/member and inner initial Noise/member authentication, four record families,
liveness, requested/effective state and original owner release. This is not
general kernel, production native CLI, platform or throughput qualification. The
later owned Linux native experiments below qualify only their recorded cases.
Exact failed
attempts and their affected continuations are retained in the
[Batch12 receipt](../../work/parallel-features-20261115/parallel-batch12-scoped-validation.json).

## Reused original owners

`RawOuter::from_packet` consumes the maintained `PacketCarrier` produced by the
real TCP/TLS/member transition. Copied `AuthenticatedRaw` observations cannot
construct that capability. Initial cookie/Noise and member admission reuse the
existing setup and Joining state machines through a narrow generic I/O backing.
Their original factory deadline and actual clock origin survive every transfer.
`RawInitialParts` retains the actual adapter, private root and original tail owners.

`run_common_on_raw` consumes those parts into the existing fallible retained Driver
cell and the same Common loop. It creates no second TCP connection, socket owner,
record recovery algorithm or periodic key exchange. Swift, Aligned, Packed and
Rolling remain record algorithms inside the explicitly selected carrier.

The request binding is acyclic. Before TLS,
`raw_requested_configuration_compact` commits the base policy/envelope, complete
catalog, both role resources, complementary
covers and transaction settings into the original PairConfig digest. After the
real original transition, `new_on_raw_paired_compact` validates the accepted
packet policy and derives the Common envelope/setup binding from that request and genuine outer
proof. Catalog geometry is explicit; constructors do not silently shrink records
or alter the requested policy.

## Actual wire and physical completion

The source-stable release5
[native remeasurement](../../work/aligned-extents-20261117/matrix-raw-repair5-attempt1/swift-arq-raw/result.json)
observes local and peer horizons of1,048,576 bytes, with1,036,896 Data bytes
after the unchanged reserve. It nevertheless fails whole-message control expiry
at10.511245/10.787993 seconds, before liveness expiry; no qualified forward rate
or subsequent reverse/simultaneous result is available. Bootstrap capacity is
therefore verified at the native owner, while loaded control progress and
throughput remain unresolved. Earlier low-window passes are preserved separately.

The raw adapter retains one actual PacketCarrier, a User witness, a separate
bounded Control buffer and one bounded copied input with its original arrival.
Maintained raw RecordGeometry supplies exact IPv4/TCP and protection costs. The
current final path uses the sole Common Records protector, with authenticated
raw metadata supplied as AAD. Bootstrap protection remains confined to its
original setup scope; there is no nested exporter-protected final-data fallback.
TCP-shaped packet traffic is not ordinary ACK-driven
TCP/TLS data.
Raw physical observations do not increment UDP-byte counters.

Setup writes drive the original packet owner and collect physical completion
without promoting concurrent inbound bootstrap tails into the adapter's upper
input slot. Otherwise a final Joining write can succeed while that slot remains
occupied, and the immediate final-record handoff correctly refuses the retained
upper custody. The lower bounded queue keeps these tails for the existing
bootstrap-format handoff checks and subsequent receive processing; no input is
discarded and no handoff guard is relaxed.

A deterministic real PacketLink fixture reproduced that refusal with the prior
prefetch behavior. With prefetch removed, it validates preceding authenticated
bootstrap tails and observes two injected FIFO markers exactly once after the
handoff. The actual shared-service explicit reconnect case also passes. This is
finite Linux-hosted runtime evidence, not a new kernel or platform qualification.
[Prior failure](../../work/fec-native-order-20261121/fair-low-load-v2/raw-prefetch-before.log),
[corrected fixture and reconnect](../../work/fec-native-order-20261121/fair-low-load-v2/followup-commands.json).
The [full local workspace gate 07](../../work/c48-parity-20261119/native/tun-ring-fix-20261119/inner-retrans-analysis/kcp-fec-scheduler-gate-20261121-07/result.json) passed with this correction.

Only the maintained sent-record token and acceptance timestamp confirm physical
completion. Encoding, bounded admission and a pending send do not confirm it.
Both occupied lanes are observed before a terminal cause propagates. Original
arrival is separate from later observation for Compact feedback and queued Rolling
input. A held ciphertext keeps its original bytes, identity, charge and deadline.
The adapter counts its actual inline owner and two buffer capacities; nested
raw/TLS/backend heap qualification remains open and the full-preallocation flag
stays false.

## Standalone ACKs after packet handoff

Select `--carrier raw-packet` for the original TCP-shaped datagram carrier.
The maintained bootstrap consumes ordinary TCP acknowledgments until the
authenticated handoff installs the packet fence. Thereafter the packet gate
consumes validated empty segments without updating the send horizon, replay
state, recovery, or native delivery. A duplicate carrying previously consumed
bootstrap bytes may receive the existing bounded prefix response. Common still
processes authenticated feedback and the transported inner TCP headers.
`--carrier tcp` selects the separately measured ordered TCP/TLS carrier.

The [gate regression](../../crates/l2tunnel-raw-io/src/handoff/pairing/packet/gate_tests.rs)
exercises the same receive entry before and after the fence. The
[Linux closeout](../../work/raw-closeout-20261122/reports/README.md) records
the raw protocol sockets on both endpoints, per-flow measurements, and the
scope of namespace-local reset suppression.

## Selected compact final handoff

`Profile::new_raw` selects the current full-tag format; `new_raw_compact` and the
unbound `with_compact_wire` conversion select an explicit data suite. These APIs
bind the selected data suite and complete paired Common contract before original
TLS/member establishment. `new_on_raw_paired_compact` then validates the genuine
proof, preserves the complete bootstrap policy/capacity and preflights every
catalog entry at final physical cost 40. Pure preflight derives this geometry from
the validated selected contract; absence of a genuine proof never substitutes
UDP accounting or creates opposite-role authority.

After actual inner Noise/member acceptance, the retained owner installs final
Records directly in the TCP payload. The legacy phase48/datagram64 envelope is
absent on this selected path. Canonical raw metadata is 49 bytes of AAD, not a
second on-wire header. Including IPv4/TCP40, data costs 61 bytes with default
ChaCha20-Poly1305, 77 with HMAC-SHA256, or 49 with an explicit four-byte check.
Strong feedback/control costs 61 bytes. Algorithm, control-body and fragment
fields remain additional; these costs are not total per-native-packet overhead.
Strong route 1 CarrierControl and management share the original monotonic control
packet-number domain. Short-check data never authorizes raw window retirement.
Whole-send tokens, original deadlines, pending ciphertext, independent control,
sequence/horizon state and Full/Half lane ownership retain their existing owners.
Pre-seal output waits for actual raw metadata in the existing wire slab and
participates in drain/reuse/proxy barriers without inventing send completion.

The shared raw service now carries explicit compact selection and actual
activation observations. `raw_carrier` retains the original bootstrap proof
geometry, marks that scope when compact is selected, and reports `final_framing`
only from the installed runtime owner. Offline CLI exposes the requested suite's
data/control framing with no effective session. Existing unsupported measured
and Half proxy combinations remain explicit refusals.

Both-suite paired Half service checks exercise genuine outer/inner admission,
bidirectional native bytes, Swift/Aligned/Packed/Rolling switching, liveness,
unchanged originals and release. Both-suite Full fixed-proxy checks exercise
actual native TCP, retained retirement and original release. The
[client receipt](../../work/compact-carrier-migration-20261116/client-results.json)
preserves failed fixture/typing attempts and their narrow corrections; the
[batch receipt](../../work/compact-carrier-migration-20261116/batch-summary.json)
records the remaining protocol/runtime and required-check scope. These checks use
caller-owned PacketIo/Unix devices and retain default thread stacks. They do not
qualify privileged kernel/raw/native CLI, Windows/Android, ISP classification or
throughput. RCC and CWC complete acceptance definitions remain unchanged.

## Shared service installation

`Profile::new_raw` selects complete explicit raw geometry and preflights both
bootstrap directions and every catalog entry before opening I/O. `bind_raw`
accepts only observations from a genuine original owner and derives the effective
E1/configuration; it cannot import a public digest as authentication authority.
`Prepared::secure_udp_common_raw_client` and `secure_udp_common_raw_server` reuse
the existing service actor, attachment, readiness, control and cleanup lifecycle.
The strict `raw-common-carrier-v1` policy contains only carrier settings; independent
recovery/delivery remains in the complete Common catalog. The original accepted
setup deadline can only tighten the raw factory deadline before inner admission.

Portable status adds optional `raw_carrier` observations with the requested and
effective configurations, complete packet policies, actual Full/Half occupied
lanes and exact physical geometry. Original OpenVPN observations remain distinct.
Each occupied `raw_carrier.lanes[].limits` also reports the original owner's
actual local/peer byte horizons, fixed Data reserve and resulting send/receive
Data capacities. Local and peer refer to the endpoint reporting the status;
these are immutable capacities, not occupancy, native delivery credit or TCP
cwnd. The requested and accepted policy horizon remains an upper bound. The
values come from the genuine post-transition raw owner and are retained in
`AuthenticatedRaw`; no window, buffer, reserve, packet bytes, binding or timers
change to produce them. A source/capture audit found the native factory's
32 KiB ring and 16-slot device yielding a 23,360-byte advertised window and
11,680-byte Data capacity despite its 1 MiB policy cap
([audit and hashed receipts](../../work/aligned-extents-20261117/raw-window-audit1/audit.md)).
The projection passes the affected Full/Half lower-owner case and both paired
shared-service cases in the
[status receipt](../../work/aligned-extents-20261117/raw-status-and-rustdoc-focused1.json).
These observations describe the actual original owners; the earlier 1 MiB policy
did not establish a 1 MiB effective horizon.

The subsequent native input planner is implemented and passes its affected
validation. For requested horizon `H`, it retains a 32,768-byte send ring, derives
receive storage as `max(32768, H)`, and derives packet slots as
`max(16, ceil(receive_bytes / (MTU - 80)))`. Existing raw-IP bounds still apply.
Before opening either lane, the client invokes
`PacketPhaseConfig::preflight::<PacketOwner>` with both complete role-local raw
configurations. The actual factory reuses the same configuration, payload and
concrete-type metadata checks. This preflight creates no I/O owner or timer and
reads no clock; a successful result is not authentication or an effective-window
observation. Actual SYN scaling and the retained owner still determine the
observed horizon. All three client capacity/refusal tests and all three typed
raw-io preflight tests pass in the
[required-check continuation](../../work/aligned-extents-20261117/required-repair-checks2-continuation1.json).
The paired compact raw service also passes with a 1 MiB requested horizon for
both data suites. Its genuine local and peer horizons exceed 65,535 bytes and
remain within the accepted policy cap; it does not assert an exact 1 MiB effective
window. This exercises real bootstrap scaling through caller-owned PacketIo,
not the Linux raw socket backend. Fresh native qualification of this planner
remains required; earlier captures do not qualify the changed allocations.
The genuine paired Half shared-service case, fresh lower reconnect and accepted
setup-cap-before-I/O cases pass in
[Cases30](../../work/parallel-features-20261115/parallel-tcp-cases-attempt-30/validation.json).
Strict raw profile parsing and requested-only CLI observations pass in
[Cases28](../../work/parallel-features-20261115/parallel-tcp-cases-attempt-28/validation.json).
Those receipts remain failed aggregates because of other rows; production native
CLI/privileged setup and the complete RCC-03 matrix remain separate requirements.

The retained Bank is constructed directly into the existing fallible StateCell
through a callback, and raw authentication/setup has a separate boxed future from
runtime construction. These remove large simultaneous constructor/async stack
intermediates without adding threads or changing limits. Genuine service,
reconnect and existing OpenVPN checks pass on their default stacks.

Each original lane returns only genuine authenticated upper-record retirement.
Let `M = MTU - 40` be its maintained maximum protected TCP payload, `H` its actual
negotiated/scaled local horizon and `U = H - 8M` the peer DATA allowance after the
existing eight-cell reserve. The checked standalone-report threshold is
`T = max(1, (U - M) / 2)`. Existing validation proves `H >= 9M`; integer unreported
retirement `D < T` therefore leaves `D + M <= U`. Another maximum record fits
before reporting becomes eligible, including the minimum horizon where any real
upper record triggers a report. Ordinary successful output piggybacks the actual
retirement snapshot; a standalone Window uses the same bounded lane slot, quota
and horizon only when the derived threshold is reached. Physical whole-send
success alone advances the reported snapshot. WouldBlock retains the same bytes
and nonce, and Window/Ping/Pong create no reciprocal report debt.

A Window is attempted before the lane's existing physical poll, leaving newly
freed output available to upper Control. On Full, an already retained User also
gets its actual same-lane retry before a new Control can repeatedly claim that
slot; it waits for any older Control's real receipt without replacing bytes or
renewing its original cap. Half keeps its independent data/Control lane priority.
No new timer, packet loop, queue, key budget, horizon or lease is introduced.
Carrier retirement remains separate from recovery acknowledgment and native
write completion.

## Large-window RawPacket plans

FIX-07, SW-01 and MOD-RAWPHASE-06..09. The RawPacket horizon, session
credit and Swift source capacity have different units and independent
limits. A larger value in just one place may leave the other two binding.
The traffic endpoints continue to own inner TCP congestion control.

- `packet.horizon_bytes` is the requested raw byte horizon on both
  sides. At MTU 1500, a 5 MiB request uses a 5,242,880-byte receive ring
  and 3,693 slots. The IPv4 large-window bootstrap accepts at most 4,096
  slots for MTUs 1280 through 1500. The [range bitmap](../../crates/l2tunnel-raw-io/src/handoff/pairing/packet/ranges.rs)
  uses one bit per byte. At 5 MiB that costs 655,360 bytes per lane.
  Two such bitmaps alone exceed the existing 1 MiB metadata limit for a
  pair. Use the role-local preflight and inspect both effective windows.
  The 5 MiB lab uses one full-duplex lane.
- On Linux, the Common IPv4 backend requests a socket receive buffer
  of at most 4 MiB. When an explicit large window needs more than 1,024
  packet slots, it checks the actual grant and can retry the same request
  with `SO_RCVBUFFORCE` on that socket. Linux includes accounting space
  in the readback, so a 4 MiB request can read back as 8 MiB.
  Without `CAP_NET_ADMIN`, the ordinary socket grant remains in effect.
  This does not modify host limits, the authenticated receive window,
  or the peer's byte credit. No additional privilege is required to
  retain the previous behavior.
- `l2tunnelctl plan tune --swift-flow-sources N` sets the bounded
  source capacity per channel in both Swift directions of the selected
  descriptor. The CLI accepts 1 through 4,096 subject to codec validation
  and the storage limit. Omission preserves the plan. Tuning and RawPacket
  selection reject a Swift heap alone exceeding `transaction.retained_bytes`.
  The full runtime still charges native queues, control, security and
  concurrent protocol storage before activation. A setup that fits one
  epoch may have insufficient room to stage a second one.
- For the lab's MTU 1500 four-channel plan, 2,048 sources per channel
  require 56,463,559 bytes of Swift heap on Linux x86-64 before the optional adaptive FEC
  controller and external charges. The same configuration with 4,096
  sources requires 109,613,255 bytes, exceeding its 64 MiB plan.
- `runtime.credit` governs [receiver credit](receiver-credit.md). The
  high-throughput test requests a 2 MiB byte floor, a 2,048-datagram
  floor and a 2 ms period. These are explicit test settings. Small
  existing plans retain their requested floors and ceilings.

Swift [adaptive flight and recovery](swift.md#rawpacket-flight-and-recovery)
runs inside those limits. A failed turn-quota request yields to a new turn,
without granting an extra operation or treating exhaustion as network loss.
Open a fresh matching pair to change raw geometry. Editing one running
peer's file does not change the authenticated contract.

### Reproduce the Linux large-window test

Build `l2tunneld` and `l2tunnelctl` from the same source tree. The
ordinary release build needs no profile or changes to the host kernel.
Use a new output name for every run. The following commands run on a
Linux machine with at least eight available logical CPUs, TUN, iproute2,
netem, taskset and noninteractive sudo for the separate-link lab.
Each daemon, including all worker threads, gets one logical CPU. The lab
reserves the other CPUs for load generation, measurement, and the
emulated link. `--shared-core` puts both endpoints on the same CPU.
In both cases, the lab checks every live thread before and after each
transfer and samples affinity every half second during the transfer.
It also records per-socket Linux drops separately from netem loss.

```sh
cargo build --release --locked -p l2tunneld -p l2tunnelctl
python3 tools/benchmark_raw_windows.py --run --mode common --link bridge \
  --loss 15 --seconds 20 --fec 1/3 --adaptive-fec --horizon-mib 5 \
  --sources 2048 --credit-kib 2048 --period-us 2000 --output work/common-loss.json
python3 tools/benchmark_raw_windows.py --run --mode hub --link bridge \
  --loss 15 --seconds 20 --fec 1/3 --output work/hub-loss.json
```

Use `--direction download --step --seconds 30` to change both directions
from clean to 15% loss and back on the original connections. The unmodified
pair topology uses `--link pair`. Omitting `--run` only shows the request.
The result field `end_to_end_mbps` includes the time to drain the sender.
The final `inner_tcp_final` observations refer to the application sockets.
The `daemon_cpus` and `daemon_samples` fields describe the enforced
CPU placement and observed threads. The sender and receiver costs in
`cpu_seconds_per_gb` include system time charged to each daemon.
They exclude standalone traffic generators and kernel work on other CPUs.

To check a rolling upgrade, pass `--server-daemon /path/to/other/l2tunneld`.
The lab still uses the CLI and client daemon from `--folder`. It records
both daemon digests, checks the running executables against the respective
files, and verifies the same socket inodes after each transfer. Reverse
the builds for the other upgrade order. Use a plan and horizon admitted
by both versions. The high-throughput plan above needs compatible peers.

For an optional profile-guided build, use the
[Linux x86-64 builder](../../scripts/build-linux-raw-pgo.sh) with a fresh
directory visible inside the lab. For example, from the repository root
with a compatible LLVM tool installed, run
`LLVM_PROFDATA=llvm-profdata-20 scripts/build-linux-raw-pgo.sh --run work/raw-pgo`.
Repeat the measurements above with `--folder work/raw-pgo/bin` and new
output names. The training example invokes the same CLI with a separate
exit marker so LLVM can write counters when the Common service remains
available after disconnect. The builder requires both endpoint profiles
from every session. Its final binaries use the regular entry points.
Keep training runs separate from measurements. Profile-guided optimization
is specific to the compiler, target and traffic mix.

## Selected raw liveness retry correction

The 2026-11-17 source audit found that an outstanding selected Ping suppressed
all subsequent Ping output. A lost Ping or Pong could therefore exhaust the
unchanged 15-second lower-carrier liveness deadline. The native matrix contains
raw `Expired` failures; this defect is a source-verified contributor candidate,
not proof that it explains every failed native row.

The selected owner now repeats an outstanding logical challenge at the existing
250-millisecond transition retry interval, already committed in the packet
policy. New challenges retain their five-second cadence. Each attempt uses a new
raw sequence extent and the sole
Records owner's fresh protection; it never replays an old ciphertext. A freshly
authenticated repeated Ping recreates the bounded Pong obligation after a lost
reply. Exact packet replays remain rejected, and only a matching authenticated
Pong advances `last_alive`. Neither sending nor receiving a Ping extends the
original liveness deadline. The tuple, control grammar, resource bounds and
existing timer owner are unchanged.

Cancellation before commit consumes neither retry cadence nor sequence space.
Committed WouldBlock output retains its exact bytes and physical receipt token;
it excludes another attempt until that custody is settled. Retry spacing starts
at its actual physical acceptance without changing `last_alive`. Every accepted retry
is accounted as an actual new packet, even when the test link subsequently drops
it. Original expiry still releases the carrier and preserves any completed,
unobserved physical receipt exactly once.

Twelve affected lower-owner checks pass in the
[focused raw receipt](../../work/aligned-extents-20261117/raw-repair-focused3.log).
`compact_liveness_tests.rs` checks two consecutive dropped Pings or Pongs on Full
and Half, cancellation/WouldBlock custody, exact accepted bytes and dead-peer
expiry at the original cap. These lower-owner tests use the existing external
verification seam with maintained HMAC over the complete control and raw AAD;
they do not substitute for full Records crypto/replay or kernel qualification.
The subsequent owned Linux raw experiment passes forward 0.874592 and reverse
0.8873344 Mbit/s; its simultaneous phase reaches the original 120-second session
lease. A fresh independent simultaneous session passes 0.6904064/0.6938816 Mbit/s.
The [source-bound report](../../work/aligned-extents-20261117/matrix-report-repairs4-complete1/report.md)
retains those sessions, captures and failed baselines. This is finite native
evidence for the retry change at unchanged bounds, not a continuous three-phase
pass or a performance target. It predates the planner change above. RCC-04 and
the failed native receipts remain open.

The exact original Full and Half runtime fixtures, direct one-way/WouldBlock and
Full upper-feedback piggyback cases, and genuine shared-service/reconnect/setup-cap
continuations pass in
[Cases36](../../work/parallel-features-20261115/parallel-tcp-cases-attempt-36/validation.json).
The Full fixture drives real outer TCP/TLS/member and inner initial Noise/member
admission, bidirectional exact native bytes through Swift, Aligned, Packed,
Rolling and return to Swift, authenticated switches and Pong observation, unchanged
original tuples/SYN counts, and one drop of every original owner. This is finite
caller-owned PacketIo/Unix-device evidence. Earlier failed Full attempts in
Cases31/32/33/34/35 remain preserved; they are not relabelled as passes. Kernel,
production native CLI, the full blocked/late/failing Half matrix and throughput
qualification remain open.

## Preserved full requirements

- [x] [RCC-01] Pass genuine original Full TCP/TLS/member transition, initial Noise/member admission, bidirectional native bytes, authenticated four-family switches and liveness through the same Common loop, with original tuples, no new SYN and exact owner release. Caller-owned PacketIo/Unix-device evidence is distinct from kernel qualification. Evidence: [Cases36 exact Full runtime row](../../work/parallel-features-20261115/parallel-tcp-cases-attempt-36/validation.json); finite caller-owned transport only.
- [ ] [RCC-02] Install and validate genuine original Half pair ownership, correct directional data/Control routing, original deadlines and blocked/late/failing physical receipts across both occupied lanes. A Full-only constructor is not completion.
- [x] [RCC-03] Install the actual raw Common selection through the shared client/service API and CLI, including requested/effective carrier/configuration/capabilities, original setup/reconnect/drop behavior and preserved naming/trust policy. A runtime constructor alone is insufficient. Evidence: [raw-common-carrier.md](raw-common-carrier.md), [common_cli.rs](../../crates/l2tunnel-client-core/src/secure_udp/common_cli.rs), [secure_udp_common_raw_reconnect.rs](../../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_raw_reconnect.rs), [source-stable workspace receipt](../../work/todo-handoff-20261129/validation.json). The explicit raw-packet CLI factory reaches the shared Common service. Real raw shared-service fixtures verify original carrier binding, requested/effective status, release and fresh authenticated reconnect. Kernel qualification remains RCC-04.
- [ ] [RCC-04] Complete the original raw kernel ACK/RST/firewall, privilege, sequence/PMTU/NAT, native TAP/TUN, platform/resource and matched performance gates. Preserve CONN-09/11, complete SW-11, all47 modes and the existing raw-native requirements.

Existing raw protocol/native receipts remain historical and do not qualify the
new Common composition. The caller-owned packet fixture does not prove real ISP
classification, interoperability or resistance to identification. Full/half,
service, native and performance evidence must remain separately identified.
