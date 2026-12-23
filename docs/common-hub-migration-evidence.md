# Common P2P and Hub v2 migration evidence

See the [current decisions and open gates](implementation-checklist.md#common-p2p-and-hub-v2-migration-fix-07)
before using a dated result. Counts, paths and limitations describe the
revision under test. Logs under `work/` stay local to the checkout that
ran the tests.

For public measurements, `VM3925` identifies the historical SSH
client. The [Linux build host](#linux-build-host-and-jp2-route-2026-12-14)
is a separate machine. Keep results for those two clients and HK
separate.

## Replaceable TCP/TLS connections

**Implemented as a lab option. Qualification remains open.** This tracks
CONN-04 and CL-38. The [HUB-PAR-02 test](../crates/l2tunnel-runtime/src/hub/tests.rs)
checks that uplink and control survive interruption of the paired downlink.
It does not establish that a transfer already using that downlink continues.
The [PBL experiments](modules/frame-channel-experiment.md#independent-physical-paths-for-one-inner-flow)
cover coded UDP paths. This TCP/TLS profile uses selective repair of stream
chunks and does not implement configurable N/K coding.

### Isolated configuration

Use [paired file profiles](#explicit-common-and-hub-tls-bundle-profiles) for
new experiments. The older process-wide lab option uses separate processes
with matching `LAB_BUNDLE_LANES=2` or `LAB_BUNDLE_LANES=4` on both ends.
To use the single-connection wire format, omit both the file setting and
the environment option. The record-aware lab preface is version 4 and requires both
peers to upgrade together. Version 3 used a single Common user chain.
Version 2 was the ordered-stream experiment.
The environment option applies to the process, including the Hub TCP
listener. Neither selection can be hot-switched.
Both modes require full-duplex TCP/TLS, `tcp_raw_capsule=off` and an
unfragmented ClientHello. Use one explicit dynamic client endpoint
(`0.0.0.0:0` or `[::]:0`) for [Common](../crates/l2tunnel-client-core/src/service/owner/common/maintained_bundle.rs).
The [Hub listener](../crates/l2tunnel-runtime/src/hub/server.rs) disables
paired roles for this profile. Physical width and logical MUX counts are
independent. Mismatched peers must fail setup without a silent fallback.

Optional Linux `LAB_BUNDLE_BBR=1` requests BBR on each local outer socket
and checks the result. The inner endpoints retain their own TCP algorithms.
Record each endpoint's congestion control separately in comparisons.
`LAB_BOND_METRICS=1` enables local diagnostic lines. `BOND_MAP` associates a
slot and generation with local and peer ports. `BOND_UP`, `BOND_SUSPECT` and
`BOND_DOWN` describe worker events. `BOND_STAT` reports slot, generation,
transmit and receive payload bytes, peak outstanding chunk count and bytes,
and repair count. Peaks belong to the sender window across slots. Bytes and
repair counts belong to one slot generation and exclude wire overhead.
An up event alone proves neither delivery nor continued progress.

### Ownership and limits

* [Authenticated joining](../crates/l2tunnel-runtime/src/bundle/join.rs)
  starts with a member-authenticated TLS session. Each additional socket,
  including a replacement for slot zero, performs fresh TLS and member
  authentication. Directional proofs bind both exporters, both session IDs,
  parent configuration digest, profile geometry, slot, increasing generation
  and a fresh challenge. Join attempts have a five-second limit. Rejoining
  reuses the live parent without creating another Hub peer or device.
  Losing the parent requires fresh authentication. Never transfer unconfirmed
  bytes to a new parent.
* The [scheduler](../crates/l2tunnel-runtime/src/bundle/scheduler.rs) sends
  one initial copy, skips full writers and can reissue missing chunks on
  another connection. Each [writer](../crates/l2tunnel-runtime/src/bundle/wire.rs)
  has a bounded queue. A per-socket echo detects one-way failure. Additional
  sockets and replacements must echo a probe before taking user traffic. The
  scheduler checks local write progress separately from its 240 ms remote
  suspicion interval and 1.5 s worker timeout. A 4 ms maintenance tick
  looks for outstanding payload with no local flush for at least 16 ms
  up to 4 KiB or 80 ms above that. New submissions and peer echoes do
  not advance that clock. Reissue sends the original sequence and
  dependency. These thresholds cannot bound application outage duration.
  A 30 s limit covers the oldest outstanding chunk and sustained absence of
  confirmed lane progress. Setup and upper-layer deadlines may end a session
  earlier. The limit gives no guarantee of survival for a 30 s outage.
* Each direction has a 4,096-record and 8 MiB payload limit, with a
  32 KiB chunk maximum. The [admission ledger](../crates/l2tunnel-runtime/src/bundle/records.rs)
  charges the source channel, staged record and transmitted history together.
  Data and fences leave eight entries and 256 KiB for eligible control.
  The receive window retains out-of-order records until the earlier gaps
  close. These are payload limits, excluding staging at higher layers,
  wire encoding, per-socket batches, TLS and kernel or device buffers.
  Aggregate memory and charging every repair and pulse to a configurable
  directional budget still need qualification.
* The [delivery ledger](../crates/l2tunnel-runtime/src/bundle/delivery.rs)
  distinguishes selective receipt, publication and consumption. A reader
  signals consumption after it takes the last byte of a record. Only a
  contiguous prefix of those signals can advance cumulative credit, and
  the sender still requires physical flush. Out-of-order successors can
  reach the reader before a missing unrelated record. A global ordering
  barrier waits for all preceding records and blocks all its successors.
  This does not attest to native device writes, forwarded packets or the
  remote application consuming the data.
* [Direct Hub over outer-only TLS](../crates/l2tunnel-runtime/src/hub/session_pipeline/bundle_order.rs)
  assigns ordering after ordinary MUX admission. Multiple logical channels
  use their original channel index. Single-channel IP uses 64 flow buckets.
  Collisions share ordering. TAP retains its channel FIFO. Eligible
  keepalive, meter and credit records have an independent control chain.
  The [Hub writer](../crates/l2tunnel-runtime/src/hub/session_runner/stream_writer.rs)
  can pass stalled whole data records with these controls. It holds at
  most five batches including one reserved for management. Switches,
  oversized records and replay-sensitive profiles retain strict barriers.
* [Common retained TLS](../crates/l2tunnel-runtime/src/retained_tls.rs)
  separates user and control writes and their physical flush notifications
  when the maximum framed record fits in one chunk. Bootstrap stays
  ordered. Larger profiles use one ordered stream. The
  [Swift output witness](../crates/l2tunnel/src/record_engine/carrier.rs)
  identifies whole source and repair records for one MUX channel. A
  separate FIFO handles compact Swift feedback, which can span reverse
  channels. Feedback retains User credit, its sealed Recovery number,
  expiry and physical flush requirements. It has no management authority.
  [Common admission](../crates/l2tunnel-runtime/src/secure_udp/transport/common_io/carrier_output.rs)
  requires a stable scope at sealing, at least 4,096 packets per key
  and a forward and replay range covering the entire window. A fragment,
  unidentified output, transition or insufficient range forces a User
  barrier. It waits for all earlier User contexts but allows independent
  control to progress. These dependencies order publication at the
  remote record reader. The sender can retain one outstanding physical
  User flush beside an active User and an independent Control. Flows
  on the same MUX channel share its order.
* The [worker driver](../crates/l2tunnel-runtime/src/bundle/drive.rs)
  can poll the scheduler or short-record writer during a nonblocking
  channel send. It suppresses only the synchronous wake to the task it
  will poll. Other threads, other tasks and self-wakes during polling
  still notify the original task. An assisted worker panic is rethrown
  on its owner when the build supports unwinding. A scheduler failure
  still ends the session.
* The optional combination `LAB_BOND_METRICS=1` and
  `LAB_BOND_RECORD_TRACE=1` emits local numeric issue, repair, receive and
  consumption events. Use the [trace harness](../tools/tls_bundle_lab/README.md)
  in isolated fault trials only. It identifies the first received copy by
  sequence, slot and generation, and flags ambiguous observations. Avoid
  per-record tracing in throughput comparisons. BOND_COMMON_CHANNELS
  records adapter capability only. Read BOND_ISSUE for actual ordering
  contexts. Values 0 through 1023 are data, 1024 is control, 1025 a global
  fence, 1026 a User barrier and 1027 Swift feedback. The channel label
  never authorizes the enclosed record.

### Acceptance for both modes

The [scheduler tests](../crates/l2tunnel-runtime/src/bundle/scheduler_tests.rs)
exercise receipt holes, duplicates, stale callbacks, queue pressure, quiet
tails and expiry. Apply the following additional checks in isolated networks.
Missing measurements remain unverified.

1. For each width and direction prove the intended slot and a healthy sibling
   have carried identified traffic before injection. Keep the same established
   TCP connections, numbered UDP probes and authenticated control active.
   Include the original socket, a silent final record with no later data,
   blocked writes, EOF, reset, task failure, repeated and alternating faults.
   Block a slot and **all its replacement generations** for 0.5, 3 and 15 s
   separately. Test a single old tuple and a total outage separately.
   Check replay, expiry, revocation, cancellation and owner restart.
2. Use one monotonic clock. At 60 ms RTT with 50 ms probes and enough surviving
   capacity, allow at most 500 ms from fault installation to exclusion for a
   sustained single-slot failure. Measure the gap spanning installation and
   the worst successive delivery gap through drain for each stream and
   control. Require gaps below the greater of 500 ms and the pre-change clean
   P99 plus 250 ms. For total loss within retention, record the full gap and
   require useful delivery within 3 s of restoration. Time authenticated
   rejoin separately. Require matching bytes and successful delivery of the
   final marker. Fail on duplicate delivery, unexplained resets, deadline
   failures or resource leaks.
3. Compare defaults and opt-in independently against the pre-change build,
   alternating order with at least three samples per arm. Match compiler,
   CPU, RTT, loss, total bottleneck budget, workload and drain accounting.
   Separate routed MTU 1500 from locally generated MTU 8192. Require median
   application goodput through drain at least equal to baseline in every
   direction and workload. Retain failed trials and report scatter, P95/P99,
   CPU, outer bytes, repair share, queue peaks and final delivery debt.
   No aggregate result can offset a slower cell.

### Parallel Common writes and Hub stream frames

The lab preface stays at version 4. Independent progress is bounded.
The Common owner may park a fully submitted whole Swift source or repair
while the TLS writer still owes its receipt. The original epoch, packet
number, emission token, expiry, cost and metrics sample stay attached.
The active writer can then accept a different eligible channel or Swift
feedback. Each writer settles only its own physical result, in either
order, including a saved success when another ticket fails. A second
simultaneous stall can still exhaust both User slots. Control keeps its
own writer. An inline progress attempt borrows the current task waker and
never creates an extra send batch or a synthetic receipt. The retained TLS
adapter checks its immutable deadline before committing the Swift move.
Expiry returns a timeout. A rejected move leaves the ticket active.

The [Swift packing guard](../crates/l2tunnel-swift/src/records.rs) keeps
a maximal frame credit available across bursts and changes of parked
channel. When only the parked channel owns packed bytes, another channel
can spend the last credit. The blocked channel keeps its original queued
packets. TAP round-robin and TUN deficit round-robin select eligible heads
without spending service on a refused head. A single-credit codec, a full
upstream queue or a common ordering fence can still limit progress.

On a Direct Hub bundle using outer-only TLS, setting
`LAB_STREAM_DIRECT=1` permits whole frames through 1,500 bytes.
Adding `LAB_STREAM_DIRECT_JUMBO=1` permits larger frames up to the
negotiated device MTU and the 9,000-byte implementation limit. The
[Hub data path](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
retains the original fragment-slot charges. Stream framing limits,
pacing burst capacity, ordering and the negotiated profile still apply.
An ineligible packet follows the original fragmentation rules.
Both flags are local experiments. Neither changes the signed offer.

The [isolated worker harness](../tools/tls_bundle_lab/README.md#disposable-worker-fault-build)
distinguishes local flush, acknowledgement by the scheduler, application
delivery and replacement. Local reports in `work/physical-bundle/PARALLEL.md`
distinguish the instrumented fault builds from speed and standard builds.
The original performance gate remains open. Keep the profile opt-in.

The corrected local build (daemon prefix `823f88f31037`, lab build options)
and four standard release smoke tests retained the original parent session
and verified both TCP payloads in all 236 network trials. All 72 shaped
single-slot holds at 0.5, 3 and 15 seconds passed the measured bounds.
Three extra unshaped Hub trials and two staggered Hub control trials
exceeded the 500 ms application gap threshold. The five repeats passed.
All 12 total outages recovered within 1.247 s of restoration, including
eight bidirectional outages. The separate worker build passed 108 measured
trials. Seven network trials and one worker trial missed scheduled UDP
sampling intervals. Attribution of each socket to a specific physical
slot and completion at the device or Hub fabric remain unverified.

The 336-trial throughput comparison alternated three samples per arm
at 100 Mbps and 60 ms RTT. Against the pre-change single-socket snapshot,
two and four lanes respectively met 6/8 and 8/8 clean endpoint medians,
8/8 each with 1% loss and 6/8 each on a clean routed 1,500-byte LAN.
Hub bundle arms used the whole-frame options. The archived two-socket
WAN143 pair reproduced locally with BBR was faster for lossy four-flow
Hub downloads and uploads. On the corrected four-lane arm these ran at
77.84 and 76.57 Mbps versus 85.57 and 84.71 Mbps. Separate repeated
unshaped fault trials also missed the gap bound. These experiments
do not qualify deployment, other carriers or public network speeds.

### Explicit Common and Hub TLS bundle profiles

**Implemented for the Rust CLI and integration-tested on isolated Linux.**
Select two or four physical TLS connections on both endpoints. These
connections carry one full-duplex session. The width is independent of
the number of logical MUX channels. An ordinary profile still defaults
to one TCP connection. File schema version 2 uses the existing experimental
version 4 bundle protocol. The two numbers describe different formats.

Use fresh output directories. The examples use documentation addresses.

```bash
l2tunnelctl wizard init --offline --carrier tcp --server 192.0.2.15:443 \
  --layer tun --output /tmp/common-example --bundle-lanes 2
l2tunnelctl hub init --mode l3-per-peer-tun --output /tmp/hub-example \
  --tcp-bind 192.0.2.15:11962 --bundle-lanes 4
l2tunnelctl hub add-peer --hub-dir /tmp/hub-example --name lab --carrier tcp \
  --remote 192.0.2.15:11962 --device tun0 --per-peer-device tun1 \
  --allowed-ips 192.0.2.42/32 --assigned-ipv4 192.0.2.42
```

* Common generates a version 2 maintained policy with transport kind
  `tls_bundle`, `lanes` and `record_timeout_micros`. The client binds a
  dynamic port. The generated pair uses 25-second pong, liveness-message
  and record deadlines. Manual plans retain their own deadlines. Only new
  bundle templates reserve 151 bytes for IPv4 or 171 for IPv6 when sizing
  Swift datagrams. This accounts for TCP timestamps, retained and bundle
  framing, compact protection and TLS overhead. Both MTUs and the default
  one-quarter Swift repair setting are preserved. Actual MSS can differ.
  Rust links use `tcp-bundle-2` or `tcp-bundle-4` and reproduce the template.
  Custom plans cannot be exported as equivalent presets. Older clients
  and Android do not support these links.
* Hub server and TCP client files require version 2 together with
  `tcp_bundle_lanes`. Peer generation inherits the listener width.
  Explicit bundle files require negotiated Hub v2 full duplex. The client
  rejects legacy settings before dialing and checks the assignment before
  confirming. The TCP listener checks the authenticated offer before
  registration. Other listeners retain their existing admission policy.
  Hub v1 share links cannot represent this setting. Use the generated
  files. Rust callers constructing a Hub server or TLS client literal must
  supply the new `tcp_bundle` field, using `None` for the old behavior.
* Use full-duplex TCP/TLS with the raw capsule and ClientHello fragmentation
  disabled. A conflicting lab width is an error. Do not combine this setting
  with paired directional carriers. Use matching versions at both endpoints.

The [isolated lab](../tools/tls_bundle_lab/README.md#generated-bundle-profiles)
compares application bytes through drain. The first file-profile sweep
passed 72 single-slot holds including replacement attempts, 24 reset cases
and 24 complete outages. The longest observed single-slot application gap
was 433.57 ms. The longest wait for fresh data after full restoration was
1.603 s rounded up. An additional 72 quiet-tail trials delivered every
marker, but only 12 proved a victim-to-sibling transfer, all on Hub.
The final admission and Swift sizing revision passed the same 120 fault
cases. Its worst single-slot gap was 427.90 ms and worst fresh delivery
after full restoration took 1.571 s rounded up. The separate final 72 quiet
tails had 14 proven Hub transfers and no proven Common transfers. All 336
speed attempts completed. Against the original single-connection snapshot
four slots met 24/24 workload medians and two met 23/24. Both widths missed
all four lossy BBR comparisons against the archived dual connection.
Speed, original-slot attribution and native custody remain separate gates.
See the [local evidence and limits](../work/physical-bundle/PROFILES.md).

In a [separate Hub BBR diagnostic](../work/physical-bundle/pressure32/RESULTS.md)
four-flow download medians under 1% loss were 84.66 Mbps for the archived
dual connection, 82.41 Mbps for two replaceable connections and 79.76
Mbps for four. There were no observed virtual-port, pipeline or TUN drops
in the 24 bundle trials. Both lower sender volume per elapsed second
and higher wire bytes per delivered byte contributed to the measured
difference. [Private scheduling by echo progress](../work/physical-bundle/pressure32/ECHO.md)
cut median repair volume but failed to improve four-flow goodput.
The experimental scheduling change remains outside the main implementation.

The [wizard and import verification](../work/physical-bundle/WITNESS.md#verification-record)
includes the full workspace check and four standard release primary-slot
fault cases. A concurrent OpenGFW run had nine command timeouts. All
288 verdicts matched on the separate repeat. Both default speed matrix
runs completed 13/13 cases. Eight cells fell below the previous values
on the separate repeat. In a [matched default-path comparison](../work/physical-bundle/matched32.md)
with four trials per build and condition, only three of 13 current
medians met or exceeded the preceding snapshot. This comparison used
non-LTO builds and separate CPU sets. It does not establish the cause
of the difference or qualify the experimental TLS profiles.

### Common profile ownership

**Implemented in Rust and tested locally.** The [Common desktop wizard](../crates/l2tunnel-desktop-ui/src/wizard_panel.rs)
offers one, two or four TCP/TLS connections. One remains the default and
keeps the fixed client bind. Two and four use a dynamically chosen port.
Changing carrier or leaving the wizard clears the selection. The generated
link includes the width and requires a compatible Rust client. Android
Common has no multi-connection TCP adapter.

The [wizard writer](../crates/l2tunnel-client-core/src/local/wizard/output.rs)
creates files exclusively. A collision with existing output aborts generation.
Cleanup removes files created in that invocation and only removes empty
directories it created. Unrelated files may share the parent directory.
The [Common importer](../crates/l2tunnel-client-core/src/local/share_uri/common_import.rs)
gives each incoming set of files its own directory. Canceling a same-name
import cannot rewrite a saved profile's width, policy or credentials.
An outstanding save owns a reference to the files. An uncertain write
outcome conservatively keeps them because the service may have saved the
profile. This can leave an unused generation after a lost reply.
See [focused tests](../work/physical-bundle/wizard32.log).

### Physical slot visibility in service API v5

For an authenticated TLS bundle, the service reports live sockets separately
from configured width, logical MUX channels and inner flows. Common endpoints
and the Hub client expose the current local and remote socket addresses in
lane metrics. Slot numbers are stable and can have gaps. A suspect connection
remains visible until retirement. A retained parent with no sockets has an
empty physical list. Replacement can change an address without changing the
parent. Generation and suspicion are internal. Per-slot wire counters remain
unavailable, including when only one socket survives.

The Hub listener reports the total physical connection count in
`status.observation.hub.outer_connections`. A registered peer can have zero,
two or four live connections, or an intermediate count. The logical session
list and peer count keep their existing meaning. Listener sampling runs at
startup and every 500 ms, so it can miss short changes. The listener exposes
no new peer addresses. The [monitor](../crates/l2tunnel-runtime/src/bundle/monitor.rs)
publishes changes on scheduler transitions without keeping transport resources
alive. The [isolated snapshot check](../tools/tls_bundle_lab/README.md#physical-connection-snapshots)
compares API samples against authenticated assignments and kernel sockets.
An observed connection count alone cannot establish traffic delivery or the
outcome of an outstanding request.

### Common Swift tail evidence

**Isolated Linux instrumentation only.** A [disposable build](../tools/tls_bundle_lab/README.md#common-swift-tail-witness)
joins one synthetic UDP marker to its packed source, initial authenticated
packet, physical issue and receipt, reader consumption and native device
commit. It checks actual application delivery separately. A source learned
through FEC or a new Swift transmission cannot establish physical repair.
With two and four connections, each slot in both directions had at least
one proven transfer to a healthy sibling and one healthy-path control.
Of 240 attempts, 87 proved recovery, 150 first used a healthy connection
and three failed the trace ordering check. All 240 returned the marker.
The first strict series failed. A repeat flagged two commits logged after
application receipt and 12 additional failures during a concurrent lab
pause. The final private build also traced the attempt before each device
write. Both the original commit timing and the independent attempt and
commit checks passed the final 240 trials. They agreed on 70 confirmed
repairs and 170 healthy controls. The worst application gap was 353.56 ms.
All 12,465 UDP replies arrived once and in order. Earlier uninstrumented
observations stand.
This evidence does not qualify Hub onward forwarding, strong control
migration or throughput. See [methods and limitations](../work/physical-bundle/WITNESS.md).

### Complete outages and recovery pacing

**Integration-tested in isolated Linux namespaces with explicit test settings.**
When all slots in a previously live bundle stop advancing, the
[scheduler](../crates/l2tunnel-runtime/src/bundle/scheduler.rs) arms
[bounded user publication](../crates/l2tunnel-runtime/src/bundle/delivery.rs)
after 1.5 seconds without a recently responsive slot. For the first
500 ms of recovery, at most eight user records enter the reader per
4 ms maintenance tick. Unused credit expires. Eligible control can
still pass, subject to its order dependencies. Credit for consumption
still requires the reader to consume the complete record. A reader
receipt alone cannot prove native delivery.

In a 15-second Hub outage comparison, 344 missing UDP echoes matched
native socket drop counts. Seven of eight original trials lost probes.
Eight paced trials returned all probes with the same socket buffers.
The final implementation passed 24/24 complete bidirectional cuts
across both modes, both directions, two and four slots, and holds of
0.5, 3 and 15 seconds. All 9,325 emitted echoes returned in order.
The worst time to fresh data after rule removal was 1.580 s rounded up.
The [lab guide](../tools/tls_bundle_lab/README.md#complete-outages)
describes the required paired 25-second Common test deadlines.
The original Common profile expires during a 15-second outage.

The initial single-slot hold sweep passed 68/72. Concurrent Common
faults also exposed healthy-slot turnover and long CPU scheduling
delays. The local CUBIC endpoint medians matched or exceeded the
single-connection baseline in all 16 cells for both widths. Each
width missed one of eight routed cells and all four lossy Hub BBR
comparisons against the archived dual connection. These results leave
CONN-04 open. No deployment or change to the default carrier.

### Stalled authentication on every replacement

The five-second join deadline includes the client dial and both challenge
directions. Every 1.2 seconds, a pending client attempt checks whether
all slots are missing or suspect. At most one pending attempt per parent
can retry early in this interval. A slot that retries early cannot claim
another early retry for 6.2 seconds. This leaves time for its next slow
handshake. Other joins keep reading the same stream with their original
deadline. Fresh attempts still require a higher generation, the normal
retry schedule and all authentication checks.

The Common listener admits at most four pending handshakes. Three regular
permits protect slow handshakes. A fourth attempt can expire after 1.5 s
only if the regular permits are still in use and no healthy socket is
visible. A released permit can be reused even before its task result has
been collected. A complete initial parent handshake still has its own
deadline. Nothing extends the parent lifetime or transfers an outstanding
write to a different parent.

The [loopback regression](../crates/l2tunnel-runtime/src/bundle/rejoin_tests.rs)
holds all first challenges after TLS authentication. The [private network
test](../tools/tls_bundle_lab/README.md#first-replacement-attempts-stay-silent)
instead holds the first TCP connections inside TLS setup, leaving their
tuples blocked while allowing fresh ones. It times newly offered traffic
from the start of the rule change. The three-second target concerns useful
delivery and allows slower recovery of the full socket count.

[Isolated release evidence](../work/physical-bundle/MONITOR.md) covers
the listener, scheduler and service projections. Across the eight control
cases the slowest of the fresh TCP, sparse TCP and UDP markers took a
median 5.655 s. With the client retry alone, four-socket Common still
exceeded 5 s in both directions. With bounded server admission and the
shared retry clock, 24/24 cases passed, with a median of 1.944 s and
maximum of 2.280 s. Full socket count returned after a median 5.123 s.
The final 120 hold and reset cases passed. Earlier observer stalls,
receiver drops and a failed performance transfer remain recorded.
The new path remains opt-in. Only 21/39 complete [speed comparisons](../work/physical-bundle/bundle-speed37.md)
met the preceding binary's per-case median, and one comparison was
incomplete. A [separate local WAN143 comparison](../work/physical-bundle/WAN37.md)
showed four-connection Hub at 80.60 Mbps vs 85.55 Mbps for the archived
pair under 1% loss on four-flow downloads. This leaves performance
qualification open. No production or platform change followed.

### Hub forwarding across two TLS bundles

**Implemented and integration-tested in isolated Linux namespaces.** This
extends CONN-04 and CL-38. Both clients retain one Hub parent while either
the origin-to-Hub or Hub-to-destination TLS connection is blocked. The
Hub uses `L3SharedTun` with explicit userspace hairpin forwarding. Kernel
IPv4 forwarding is disabled in the Hub namespace. Each client owns a
different identity, TUN and set of two or four outer sockets.

Two delivery issues are separate from transport repair.

* The [fabric](../crates/l2tunnel-runtime/src/hub/fabric.rs) now reports
  `hairpin_handoff_stats()` for the fabric lifetime. Each L3 `ToPeer`
  decision contributes to exactly one saturating counter for admission,
  quota or queue refusal, or an unavailable target. Existing router
  counters still describe decisions. The [port](../crates/l2tunnel-runtime/src/hub/virtual_port.rs)
  retains nonblocking, bounded admission and checks byte quota before
  enqueueing. A missing or closed destination cannot accept custody.
* The [Hub client attachment](../crates/l2tunnel-client-core/src/hub_config/attachment.rs)
  previously discarded a refused native write and could write its successors.
  For Unix native IP devices on a TLS bundle it now retains the refused
  head and suffix of the current batch. A single budget covers the entire
  batch of at most 64 packets. There are at most four additional write turns,
  spaced by at least 1 ms, with a 12 ms deadline from first refusal. A later
  blocked head cannot refresh the budget. At expiry the refused head is
  discarded and untouched successors receive one ordinary pass. The timer
  limits retry eligibility, not OS scheduling delay. Reverse reads and
  cancellation stay live. Cancellation accounts pending packets once,
  without device-write credit or transfer into another session. The
  one-pass policy remains on TAP, VXLAN, Windows and ordinary single TLS.

The [forwarding lab](../tools/tls_bundle_lab/README.md#client-to-client-forwarding-through-the-hub)
compares two independent protected hops with one inner UDP marker and
checks the actual queue result, TUN write and receiving application.
[Evidence and commands](../work/physical-bundle/trial39/RESULTS.md) include
a negative control. A single simulated `WouldBlock` immediately before
the native write lost the quiet datagram in all twelve original cases.
All twelve initial candidate cases delivered once. One used a healthy
original assignment, so a separate run supplied that missing repair case.

The strict replay covered every slot and both legs for 0.5, 3 and 15 s,
plus the three-second refusal matrix. The maximum observed quiet delivery
time among verified repairs was 269 ms rounded up. The post-restoration
probes include a deliberate 1.8 s silence. Both hops must show the correct
peer and record generation. The bundle transport still acknowledges
reader consumption independently of these local observations. There is no
durable end-to-end ACK. Full queues, sustained device refusal, permanent
I/O errors, cancellation and expired sessions can still lose data.
No speed, platform or public deployment gate closes from this test.

The [release controls](../work/physical-bundle/trial39/RESULTS.md#continuous-traffic-across-two-hub-sessions)
verified all TCP hashes and 7,579 UDP probes across 36 candidate runs.
One four-socket trial had a 2.94 s gap. All eight matched single-job
repeats passed. Concurrent stalls occurred in both builds and the cause
remains unresolved. In [320 speed trials](../work/physical-bundle/final-speed39.md),
26/40 medians reached the previous build. The four largest random-loss
deficits did not recur under periodic drops. The loss models differ.
The per-workload gate stays open. The [workspace checks](../work/physical-bundle/trial39/post.log),
[serial protocol matrix](../work/physical-bundle/matrix39.md) and
[288 OpenGFW policy checks](../work/physical-bundle/audit-matrix39.log)
passed. The [final inventory](../work/physical-bundle/trial39/inventory.log)
found no retained test namespaces.

### Shared TLS transmit budget

**Implemented and integration-tested in private Linux namespaces.**
CONN-04 and CL-38 share the [same budget](../crates/l2tunnel-runtime/src/bundle/budget.rs)
for two and four TLS connections in Common and Hub. An opt-in local
`LAB_BUNDLE_TX_BPS` applies once per transmitting parent. Every slot
generation draws from that bucket. The existing logical pacers, MUX
and endpoint TCP settings stay in place. Low logical rates are still
valid because the separately selected physical cap accommodates pulses.
No wire format, default width or negotiated profile changed.

The scheduler holds credit for the largest possible header before
dispatch. A writer settles exact encoded bytes at successful flush.
A queued cancellation returns the hold. An interrupted write charges
the accepted prefix as uncertain and grants no corresponding receipt.
A waiting bulk repair gets first claim on subsequent data credit.
Independently ordered controls and pulses retain headroom. A control
can pass blocked data within the original source window, stopping at
a global fence. The [lab instructions](../tools/tls_bundle_lab/README.md#shared-transmit-budget)
describe the accounting boundary and audit.

The [private runs](../work/physical-bundle/trial40/validate/) cover
both directions at both widths. Eight low-rate setup checks and
32 measured runs passed the sampled cap and integrity checks. The
largest observed single-slot gap was 349.23 ms. A separate random-loss
trial reached 1,023.51 ms. The [focused tests](../work/physical-bundle/trial40/focus2.log)
exercise cancellation, reserved control service and repair starvation.
These observations do not establish per-socket IP cost, native device
delivery, production readiness or speed parity.

#### Repair priority on a saturated survivor

**Integration-tested on Linux with the local cap enabled.** A full
writer queue could lose its next vacancy to new data or a standalone
ACK before an oldest eligible repair. Both deterministic tests
[failed before the correction](../work/physical-bundle/trial41/before.log).
The scheduler now distinguishes eligible sockets from available queue
space. When every eligible alternative is full, fresh data yields and
the retry can carry the current ACK bitmap. The single-lock admission
path and priority change passed [91 focused tests](../work/physical-bundle/trial41/opt.log).
The uncapped scheduling policy is unchanged.

[Private and ordinary builds](../work/physical-bundle/trial41/RESULTS.md)
passed 80 budget checks, including 32 single-slot holds. Worst observed
detection and delivery gaps during the holds were 205 and 360 ms rounded
up. In 24 additional complete outages of 0.5, 3 and 15 s, fresh traffic
resumed within 1.665 s of restoration. These tests preserve the same
authenticated parent, with explicit Common lab deadlines. Their
aggregate counters do not prove original victim assignment per flow.
[Separate congestion control trials](../work/physical-bundle/trial41/controls.md)
favored BBR under 1% random forward loss, with lower clean Common
goodput in all four directions and widths. Existing defaults remain.

The [workspace checks](../work/physical-bundle/trial41/post.log),
[13 protocol cases](../work/physical-bundle/matrix41.md) and
[288 policy checks](../work/physical-bundle/audit-matrix41.log) passed.
The [paired bundle comparison](../work/physical-bundle/final-speed41.md)
completed all 320 transfers but met the speed gate in 17 of 40 cells.
A [second loss series](../work/physical-bundle/trial41/sensitivity.md)
changed the sign of seven of 16 comparisons. The [separate protocol
comparison](../work/physical-bundle/paired-cost41.md) met six of 13
median gates. Three budget trials missed a telemetry interval. All
24 additional attempts passed, with the original failures retained.
The [final inventory](../work/physical-bundle/trial41/inventory.log)
found no surviving test namespaces. General speed parity remains open.

#### Per-socket repair reservations

**Implemented and integration-tested locally on Linux.** The previous
scheduler [lost a vacancy without a cap](../work/physical-bundle/trial42/before.log).
With the cap, a full alternative could also [suppress unrelated repairs](../work/physical-bundle/trial42/alternative-before.log)
on an otherwise usable original socket. The shared scheduler now holds
the last queue place on the affected generation for a retry. It can
still use spare capacity, route other work through healthy sockets and
attach the current acknowledgement to the repair. A local credit
shortage affects one socket. A shared budget shortage can still defer
bulk across the parent. The next maintenance pass recomputes the claim.
A replacement generation starts without a queue reservation.

The input limit covers queued, staged and deferred submissions until
a physical queue accepts the original. Only an independent control can
overtake a blocked user head, with one initial priority turn and no
crossing of a global fence. See the bounded refill rule below. The existing Hub allowlist and Common class selection
still determine eligibility. The writer requires physical flush evidence.
No protocol, logical channel, authentication or retention setting changed.

[Focused tests](../work/physical-bundle/trial42/focus2.log) exercise
the single remaining place on each possible survivor. Additional tests
run the actual Common and Hub writers across both widths, either budget
setting and both fence states. They simulate acknowledgements before
physical flush and check the separate Common and aggregate Hub frontiers.
[Isolated transfers](../work/physical-bundle/trial42/uncapped.md)
used 72 individual slot holds and eight full outages in both directions.
All retained the original parent and checked TCP bytes. No UDP duplicates
were observed. These transfers do not establish assignment or native
completion for each logical channel. See the [trial report](../work/physical-bundle/trial42/TRIAL42-RESULTS-20261221.md)
for the separate budget checks, timing and speed gates.

#### Control service during bulk refill

**Implemented and tested in the local scheduler.** Enforcing exactly
one initial control turn [delayed the next independent control](../work/physical-bundle/trial43/before.log)
at the 1 Mbps minimum. The displaced user record keeps first choice
of an available queue. If the attempted issue fails under a transmit
limit, at most one additional small control can pass per 55 ms since
the prior successful promotion. Its maximum encoded reservation is
2,048 bytes including the largest header. It must fit the normal
ledger and queue and cannot skip an earlier control or a fence.
Refusal restores the original order and timestamp before waiting
for another event. This is a service opportunity, not a wire deadline.

[Paused-clock tests](../work/physical-bundle/trial43/final.log) pay,
flush and retire two full records. A third full record competes with
two small controls. Both controls must issue by 64 ms, with data still
pending, and the data must issue in the 264–320 ms window in this
fixture. Additional tests cover the exact size and elapsed-time
boundaries and a failed follow-up competing with a repair. These
guards retain the original authenticated record classifications,
physical flush and peer acknowledgement requirements. The
[qualification report](../work/physical-bundle/trial43/TRIAL43-RESULTS-20261221.md)
distinguishes private and release measurements, the unresolved
synchronized interruption, and the remaining speed gates.

### Writer flushes and partial Hub packets

**Implemented with isolated regression tests.** The opt-in Common and Hub
TLS bundles end a physical write after a management fence, independent
control, Common user barrier, empty heartbeat or selective repair. No
receipt is paid until the write and flush both succeed. The writer stops
adding frames after reaching 32 KiB of staged bytes or 16 records. One
last frame can carry it over the byte threshold. An earlier write can
still block the slot. Ordinary encrypted Hub data remains fully ordered
but may share a write with already queued frames. The hint stays local.
Strongly protected test packets keep their original user-channel budget.

A Hub Direct fragment that the reader consumed can no longer be recovered
by physical retransmission. With either bundle protection mode the
reassembler waits for another distinct part for 30 s of retention plus
5 s of margin. It also allows the negotiated peer time to pace two path
MTUs, covering the previous charge and one intervening probe. No extra
time is added for unlimited rates. Duplicate indices cannot extend the
deadline. Up to 64 messages with 32 parts and 9,248 stored bytes each
are allowed. This includes the pre-decompression margin. The final packet
limit remains 9,216 bytes. Other transports retain their five-second
deadline from the first part. Neither the transport retention period nor
the record-switch timeout changed.

The [local tests and measurements](../work/physical-bundle/trial38/RESULTS.md)
include negative controls, exact physical flush boundaries, both TLS
protection modes, a 15 s interruption and a 256 bps paced sender. These
check transport and pipeline behavior. Native device completion and onward
Hub forwarding require independent evidence. The performance gate stays
open.

The [private Hub witness runs](../work/physical-bundle/trial38/proof.md)
covered each failed slot and direction with two and four TLS connections.
The [keepalive probe](../tools/tls_bundle_lab/keepalive_probe.py) tied 27
repaired Pings to the matching authenticated Pong, with measured RTT
225.3–336.2 ms. The [device probe](../tools/tls_bundle_lab/device_probe.py)
verified 21 repaired quiet-tail datagrams through a successful TUN write
and application receipt. Trials without a qualifying assignment and failed
trials received no credit. The observers run only on fresh lab snapshots.
This covers whole Hub Direct IPv4 packets in the two-endpoint TUN lab.
It leaves Common device receipts and multi-client forwarding open.

The ordinary release builds passed all 24 interrupted-join cases and 24
reset and rotation cases. Twelve simultaneous Common single-slot 15 s
holds missed the 500 ms limit. The first smaller repeat still missed three
deadlines. A separate matched two-slot series passed eight cases on each
build. Original failures remain open. Keep the profiles opt-in.

### Slot recovery after interrupted joins

**Implemented and tested in isolated Linux namespaces, with open gates.**
The Common and Hub version 4 lab profile uses the same per-slot
[retry schedule](../crates/l2tunnel-runtime/src/bundle/join.rs). A failed
dial counts toward the interval between starts. A connection that dies
before showing sustained bidirectional progress gets a cooling interval
after exit. For the first 30 seconds the interval doubles from 100 ms to
a slot-specific ceiling of 600, 660, 720 or 780 ms. A persistently bad
slot then backs off toward two seconds. Only advancing
[echo acknowledgements](../crates/l2tunnel-runtime/src/bundle/wire.rs)
spanning at least one second reset the retry schedule. Each join retains
its five-second deadline and requires the existing proof. The retry
interval does not bound the duration of a stalled dial.

The [local rejoin report](../work/physical-bundle/REJOIN.md) covers two
and four physical TLS connections in both directions. The control here
is the previous experimental retry loop. In 23 complete pairs with
8.15–14.90 s holds the longest time from release to observed mapping
fell from 2,338 to 1,053 ms. The median rose from 810 to 825 ms.
All 24 private challenge-interruption cases passed. A separate 24-case
run tracked the first new non-control record on each rejoined direction
to reader consumption within 1,141 ms of release. This measurement ends
before native device delivery or onward Hub forwarding.

All 72 shaped single-slot cases passed the fixed 500 ms gap gate. Six
unshaped Common cases and two private no-dial cases failed on first
attempt. Repeats passed. Concurrent healthy-slot timeouts remain
unexplained. In the [336 speed trials](../work/physical-bundle/SPEED26.md)
one snapshot baseline failed to drain and several complete medians
missed parity. Against the archived dual BBR pair under 1% loss, four
download flows achieved 86.88 Mbps in the control, 83.58 on two lanes
and 82.44 on four. The profile stays opt-in. The stricter continuity,
flow attribution and speed gates remain open.

### Selective Hub bulk repair and short TLS writes

The experimental bundle now distinguishes original Hub data from
Common data and feedback at submission. The local tag adds no wire
field. When a lane stops echoing for 240 ms the scheduler excludes
it. A physically flushed Hub data record of at least 1,200 bytes that
lies beyond the peer's 64-bit receipt mask can wait for two more 55 ms
heartbeat periods before speculative repair. A nearer receipt window,
retirement or physical debt removes this deferral. An echo can end the
silence condition. The original debt clock continues throughout.

A writer in an active Hub burst may collect eligible 1,200–2,048 byte
records for up to 800 microseconds, with a fixed deadline and a 12 KiB
threshold for waiting. Its existing bounded batch may still drain
immediately available entries. Control, repair, short records, barriers
and Common writes never request the extra wait. Physical completion
requires both write and flush. The [lab](../tools/tls_bundle_lab/README.md#repair-traffic)
separates repair dispatch, peer receipt, consumption and application checks.
The disposable EOF test requires a clean shutdown, peer EOF on the same
generation and consumption of the missing sequence through a sibling.

Linux qualification remains open. All 96 worker injections passed the
measured checks, including 24 shutdowns with matching peer EOF and
sibling consumption within 96 ms. All 36 additional six-flow Common
worker trials passed. The separate 204-attempt continuity matrix had
five setup errors, two drain timeouts and six excess gaps. The thirteen
flagged cases passed on repeat. In the worst first attempt other lanes
also expired while new connections were blocked, and the bulk gap
reached 15.69 s. The standard release passed 70/72 slot holds on its
first pass. One setup timed out and one gap exceeded 500 ms.
Both repeats met the observed limits at maximum gaps of 314 and
237 ms. One scheduled UDP sample was missing from the repeats.

Across the initial and reversed rotations, two and four lanes met
8/8 and 7/8 clean endpoint medians against the pre-change snapshot,
respectively. Both met 7/8 routed comparisons and all eight initial
endpoint comparisons at 1% outer loss. Incomplete cells remain open.
With archived WAN143 and client BBR binaries reproduced locally,
four-flow medians at that loss were 85.02/85.64 Mbps down/up for the
reference, 82.50/82.09 for two lanes and 80.88/80.04 for four.
Both directions still miss the performance gate. The disabled path
also missed six clean endpoint medians against the snapshot.
The local report, arm hashes, attempt counts and evidence boundaries
are in `work/physical-bundle/RECOVERY.md`.

### Record-aware lab evidence for version 4

The [lab](../tools/tls_bundle_lab/README.md) used private network and PID
namespaces with real Linux TUN and TLS endpoints. No public path was
tested. The 24 traced Common trials covered both directions, all physical
slots and two or four MUX channels. Across 375,906 matched records, no
same-chain consumption inversion was observed. Of 1,281 eligible repaired
data records, healthy data in a different channel passed 838, control
passed 678 and feedback passed 685. The categories can overlap. These
counts compare scheduler events at the receiver. They cannot prove
the time of a native write or identify each flow inside a Swift record.

Three application tuples did not keep all four logical channels active.
A separate set of 12 trials used six established TCP sockets and UDP.
All four channels had verified traffic on a victim and sibling before
injection, on a sibling during the fault and on a new generation after it.
This does not imply each channel required a repair in every trial.

The 272 primary fault trials had 16 failures. A separate diagnostic
build injected reader and writer panics and indefinitely pending writes
in 48 trials with eight failures. All 24 affected cases passed on repeat
with the same bounds. A separate loopback process recorded a 7.06 s
scheduling gap during one cluster. Several networks stalled together.
The cause of each original failure remains unresolved. Preserve the
originals and repeats. All eight three-second simultaneous outages
resumed delivery within 1.31 s after restoration.

The matched speed gate **failed**. With CUBIC and 1% independent random
loss in the data direction, the two- and four-socket candidates exceeded
the snapshot in all eight staggered endpoint workloads. On clean links
they met the complete-cell gate in zero and one respectively. Neither
met it in any of the eight routed MTU 1500 workloads. The archived BBR
comparison also failed parity. The local report and per-attempt ledger
are in `work/physical-bundle/V4.md` and `work/physical-bundle/speed9.csv`.
Neither a release nor field deployment is qualified.

### Record-aware lab evidence for version 3

The 2026-12-20 Linux follow-up used the same local link and gates. The
[lab commands](../tools/tls_bundle_lab/README.md) and local report
`work/physical-bundle/RECORDS.md` distinguish builds, test arms and limits.
**Speed parity failed. Keep the bundle opt-in.**

* The 240 isolated fault trials included all 72 sustained slot blocks.
  TCP lengths and SHA-256 matched and all 44,725 emitted UDP probes came
  back. No parent was replaced. Two jobs missed a probe scheduling interval
  each. Their repeats and originals are included. The largest successive
  gaps for bulk TCP, sparse TCP and echo were 427/434/456 ms in Common and
  373/436/393 ms in Hub. Across eight bidirectional three-second outages
  the slowest first delivery after restoration took 1,288 ms.
* In 12 traced Direct Hub trials, both TCP buckets and UDP used the selected
  slot and a sibling before injection, a sibling during it and the new
  generation after it. The 12 Common trials showed the same progression for
  the user and control classes. Of 24 quiet-tail attempts, seven identified
  the final UDP record on the target slot. All seven were delivered on a
  sibling. In 20 additional staggered Hub faults, two captured an original
  control record on the failed slot reaching the reader through the sibling.
  The other trials observed continued controls without proving such a repair.
  The trace records adapter consumption. It cannot prove native commit.
* With one shared 100 Mbps cap and 60 ms RTT, 192 CUBIC trials compared
  the pre-change build, default, two and four sockets. Both bundle widths
  improved the eight median goodputs with 1% directional TCP loss.
  Two met zero of eight clean baselines and four met two of eight.
  Across 72 further clean comparisons with an actual routed MTU 1500 LAN,
  neither width met any of the eight baseline medians. A separate 72-job
  outer BBR comparison with archived dual WAN143 measured four-flow
  download at 84.90/77.53/80.95 Mbps under 1% loss. No public host
  participated. Each median includes drain and three independent trials.
* The workspace check, release daemon and CLI build, 13 default protocol
  cases and 288 default OpenGFW cells completed. The final namespace audit
  found no remaining observed test IDs or new named namespaces. This is
  local integration evidence. The all-carrier release gate remains separate.

### Ordered-stream lab evidence for version 2

The 2026-12-20 campaign used the [isolated harness](../tools/tls_bundle_lab/README.md)
with the version 2 lab preface. The receipts are local to
`work/physical-bundle/RESULTS.md`. The clean-link speed gate failed.
Keep CONN-04 and CL-38 open and leave the profile disabled by default.

* All 174 final fault attempts passed the measured timing, TCP integrity,
  UDP probe and parent-continuity checks. These included 72 sustained blocks
  across both roles, widths, directions and slots. The largest gaps for
  bulk TCP, sparse TCP and UDP echo were 425/442/450 ms in Common and
  228/299/380 ms in Hub. Six runs had skipped offer intervals on the test
  machine. Those runs and their six repeats are included. Earlier builds
  exceeded 500 ms in four runs. No original result was replaced.
* Eight 3-second all-socket outages dropped packets in both directions.
  Useful delivery resumed within 1.34 s after restoring the path. Slot
  counters confirm aggregate use. Per-flow slot attribution, strong-control
  timing, native handoff, forwarding and full budget accounting remain
  unverified. A local writer failure test does not qualify the whole service.
* In the 192 matched CUBIC attempts, both widths improved median TCP
  goodput in all eight loss workloads. Only one of eight clean workloads
  met the pre-change median with two connections and two of eight with
  four. Each arm used three 8-second samples per workload, a shared
  100 Mbps cap, 60 ms RTT and either clean delivery or 1% independent
  data-packet loss in the measured direction. Seven speed-test UDP
  replies were missing across all four arms, including controls.
* A separate 72-attempt comparison with archived WAN143 dual TLS and
  BBR on all outer sockets measured one-flow downloads under 1% loss at
  53.02/69.82/57.38 Mbps for archived/two/four. Four-flow downloads were
  84.64/80.32/78.05 Mbps. These endpoint measurements used TUN MTU 8192.
  Routed traffic and public WAN performance remain unqualified.

The campaign ran `python3 tools/check.py` with a 16 MiB Rust test stack
after a default-stack overflow in client-core. It also verified the standard
release binaries with the isolated OpenGFW and protocol speed matrices.
There were 288 unique classification cells with zero harness errors
and 13 successful protocol cases. The cleanup audit found no surviving
recorded network namespaces.

## Baseline and first changes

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

#### Public compatibility and evidence index, 2026-12-13

Phase 6, FIX-07 / BASE-07. The [source project map](implementation-plan.md#embedding-compatibility)
separates the client inventory from the three-backend library selector
and the base TLS entry points. The workspace has a public transport
re-export and delivery tests. This audit cannot establish the absence
of external consumers. No symbol was removed or deprecated. The two
selector cases, three client carrier cases and five TLS delivery cases
passed in the Linux workspace run.

At `f0b9dd1` the first 1,473 lines of dated migration entries moved
unchanged from the main checklist. All 147 local links in the new log
and checklist section resolved in this checkout. The task rows matched
the preceding revision. The index retains the old cost and mixed-version
anchors. Logs under `work/` are local and may be absent in a fresh clone.

#### Verification at `2753937`, 2026-12-13

The Linux working tree included the seven pre-existing edits, byte-for-byte
identical to the baseline patch. `python3 tools/check.py` passed with
offline Cargo, serial Rust tests, test optimization level 1, debug
assertions and overflow checks enabled. Rust reported 3,262 passes across
invocations, six ignored and no failures. The runtime passed 552 tests.
Python groups ran 152 (five skipped), 73, 132 and 295 tests. The simulator
passed 1,895 cases and two subtests. The [embedding compatibility notes](implementation-plan.md#embedding-compatibility)
were edited during the run. The final link and task checks passed separately.

Both Linux release binaries built and their SHA-256 checks passed. The
host set `no_new_privs`. Both isolated commands exited 1 before their
first cell. Namespace inventories were empty before and after. Throughput,
classification and native performance remain unverified for this change.
No release was cut. Local files under `work/common-hub-migration-20261213/`
include `check-budget12.log`, `release-budget12.sha256` and `labs-budget12.log`.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b2 \
  --output-dir work/common-hub-migration-20261213/ogfw-budget12
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-budget12
```

#### Hub cover ownership, 2026-12-13

Phases 1 and 2, FIX-05 / DGUI-14. At `3208857` the Android Local API
returned `quic-like` after another control handle had successfully
switched to `media-like`. Both client lane bindings and the server
session table retained the original carrier. The [session runner](../crates/l2tunnel-runtime/src/hub/session_runner/turn.rs)
now publishes each successful cover application and its count before
completing the request. Every client handle observes that same pair.
The [server table](../crates/l2tunnel-hub/src/lib.rs) checks the lane,
generation and ordinary UDP transport before updating its binding.
Traffic keys, CID, SSRC, channel and remote address remain unchanged.

Linux tests covered stale generations, an independent paired downlink,
incompatible transports, duplicates, reordered operations, refusal and
the timeout fence. All three cases passed. See `red-hub13.log` and
`scope13.log` under `work/common-hub-migration-20261213/`.

#### Hub service carrier views, 2026-12-13

Phases 2 and 3, FIX-05 / FIX-12 / DGUI-14. The daemon and Android now
use [one carrier observation](../crates/l2tunnel-client-core/src/carriers.rs)
instead of maintaining their own mutable carrier and switch count.
The [Android bridge](../apps/l2tunnel-android/src/android.rs) reports
the configured carrier separately, derives connected time from the
current session and checks the session again after a peer operation.
A replaced session cannot publish a stale successful reply or event.

The Linux-hosted Android socket case passed after the change, including
a command suspended across session replacement. After a test import
correction, all five focused client-core cases passed. A real loopback
pair switched through each ordinary UDP cover and compared client and
server session bindings, daemon views and counts. OpenVPN-like and
wrapped Hub UDP stayed ineligible. See `clients13.log`, `core13b.log`,
`clippy13.log` and `targets13.log`. Strict package Clippy and Windows
GNU x86-64 and Android arm64 Rust checks passed. Native execution remains
open.

#### Android live cover controls, 2026-12-13

Phase 2, DGUI-14 / FIX-05. Two [JVM cases](../clients/android/app/src/test/java/dev/l2tunnel/android/LocalApiV5CodecTest.kt)
failed on the original parser. It missed nested Hub carrier and peer
fields and enabled switching on a TCP session without any available
cover. The app now intersects the service choices with the supported
UDP cover IDs. A legacy explicit permission remains readable. Switch
success requires an affirmative reply and the matching effective cover.
Older successful replies without a view trigger one readback.

The first full JVM run exposed a [Compose fixture](../clients/android/app/src/test/java/dev/l2tunnel/android/ComposeUiFlowsTest.kt)
that only set the connected flag. Its click test now supplies two
allowed IDs and checks the active and excluded buttons separately.
A second connected Hub fixture checks a refusal reason and all four
disabled buttons. All 44 tests passed with the Android JDK 21 and
offline Gradle 8.14.3 `:app:testDebugUnitTest`. See `red-jvm13.log`,
`jvm13.log` and `jvm-final13.log`. This is host JVM coverage.

#### Verification at `0f0ac07`, 2026-12-13

The Linux working tree retained all seven original patch contents. Only
the Git blob IDs in the `hub/mod.rs` patch header changed when the
independent binding hunk landed. The original FEC change remains
unstaged. The workspace passed `python3 tools/check.py` with offline
Cargo, serial Rust tests at optimization level 1, debug assertions and
overflow checks. Rust reported 3,263 passes across invocations, six
ignored and zero failures. The runtime passed 552 cases. Python groups
ran 152 (five skipped), 73, 132 and 295 cases. The simulator passed
1,895 cases and two subtests.

Both release binaries built and passed SHA-256 verification. Both
isolated commands exited 1 because `no_new_privs` prevented sudo.
Zero cells ran. Both namespace inventories were empty. Classification
and throughput remain unmeasured. No release was cut. Local evidence
under `work/common-hub-migration-20261213/` includes `check-cover13.log`,
`release-cover13.sha256` and `labs-cover13.log`.

```sh
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b3 \
  --output-dir work/common-hub-migration-20261213/ogfw-cover13
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-cover13
```

#### Live settings across clients, 2026-12-13

Phases 2 and 3, FIX-12, LT-05 and DGUI-05. The v5 schema and wire
protocols are unchanged. The failures reproduced at `ce2ca51` with
only the relevant regression added to each client.

* [CLI and service](../crates/l2tunnel-client-core/src/hub_config/tests.rs).
  The loopback Hub client completed a switch but the CLI exited 5 because
  it expected an operation ID. The CLI now exits 0 after confirming
  repair 1/8 and the unchanged 4096/1400 MTUs through a private v5 socket.
  The shared [reply check](../crates/l2tunnel-client-core/src/local/tuning.rs)
  rejects mismatched or incomplete confirmation. Common still returns a
  keyed operation. Its FEC switch, wait and refusal tests passed.
* [Desktop](../crates/l2tunnel-desktop-ui/src/gui_tests.rs). Editing upload
  previously submitted 7,500,000 B/s for a 7,543,210 B/s download. Both
  Common and Hub fixtures now preserve the exact value. The desktop
  queries Hub client tuning, discards superseded reads and allows a
  single alternative outside the current setting. The Hub server has
  no single peer to edit.
* [Android](../clients/android/app/src/test/java/dev/l2tunnel/android/ComposeUiFlowsTest.kt).
  Selecting internal MTU 4096 previously sent a path MTU change to 1400
  immediately. Both layouts now share the same cards, stage choices and
  require Apply. Unavailable settings, missing rates and refused replies
  have separate checks. The [device harness](../tools/verify_android_real_ui_e2e.py)
  now waits for observed MTUs before recording measurements. Its Python
  tests use mocked UI responses.

The focused Linux runs passed four client-core tests and all 56 headless
desktop tests. Windows GNU x86-64 with the GUI enabled and Android
ARM64 passed offline Rust cross-checks. Neither target was executed.
Local logs in `work/common-hub-migration-20261213/` include `clired14.log`,
`deskred14.log`, `focused14run.log` and `cross14run.log`.

Offline Gradle `:app:testDebugUnitTest` with JDK 21 passed
48 JVM tests. `python3 -m unittest tools.test_verify_android_real_ui_e2e`
passed four tests. Those four tests are now in `tools/check.py`.
See `red14.log` and `jvm14b.log` in the same directory. This check did
not run an emulator, physical Android device or native speed test.

The full Linux `python3 tools/check.py` passed for `8d20d35` and
`c7205a5` with the seven existing patches retained. Rust reported
3,265 passes across invocations, six ignored and zero failures. The
external Common CLI probe passed. Python groups ran 152 (five skipped),
73, 132 and 299 tests. The simulator passed 1,895 cases and two subtests.
`check-tuning14.log` and `tuning14.sources.sha256` record this run and
the checked source hashes. No protocol, runtime or transport code changed
in this checkpoint. Privileged regressions and native platform execution
remain open.

```sh
cargo check --offline --locked --target x86_64-pc-windows-gnu -p l2tunnel-windows --features gui
cargo check --offline --locked --target aarch64-linux-android -p l2tunnel-android
CARGO_PROFILE_TEST_OPT_LEVEL=1 CARGO_PROFILE_TEST_DEBUG=0 \
  CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true \
  RUST_TEST_THREADS=1 CARGO_BUILD_JOBS=8 CARGO_NET_OFFLINE=true python3 tools/check.py
```

#### Common catalog choices, 2026-12-13

Phases 2 and 4, FIX-07 / FIX-12 / LT-05. At `e860c63` both new
[manual catalog tests](../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_tuning.rs)
reported `off, 1/2, 3/3`. The service refused `off` as ambiguous in each case,
and the original block had three repairs for two sources. The [shared
resolver](../crates/l2tunnel-client-core/src/service/tuning_local.rs) replaces the
private numeric family table and separate Aligned and Packed projections.
Both tests now receive `1/2, 3/2` and select the intended complete descriptor.

The focused Linux run passed six tests. Two authenticated UDP pairs with
Unix packet devices exercised v5 through private sockets. Each tested
ambiguous, absent and malformed requests without consuming the key, same-family
preference, the explicit single-member fallback, operation replay, both peers'
epochs and byte-exact bidirectional delivery after each switch. The [Swift
test](../crates/l2tunnel-client-core/src/service/tests/secure_udp_transaction.rs)
covers duplicate settings with different channel counts and refusal of
`0/3` as an alias for `off`. Existing mixed switches, device MTU changes and
Hub confirmation also passed. Focused logs are `red15.log` and `green15b.log`
under `work/common-hub-migration-20261213/`. No protocol or wire changes.

The first `python3 tools/check.py` run returned `OutcomeUnknown` instead of
epoch 6 in the separate compact-wire lifecycle test (`check-catalog15.log`).
That case passed in isolation and again in the unchanged full suite
(`check-catalog15b.log`, source manifest `catalog15.sources.sha256`). The
cause remains unresolved. No timers or assertions were relaxed. With
`RUST_TEST_THREADS=1`, test opt-level 1, debug assertions and overflow checks,
the rerun passed 3,267 Rust tests (six ignored), Python groups of 152 (five
skipped), 73, 132 and 299, and 1,895 simulator tests plus two subtests.
Offline locked Windows GNU x86-64 GUI and Android ARM64 cross-checks passed.
These are compile checks. No native device, CI or privileged lab run.

#### Server session ownership, 2026-12-13

Phases 2 and 3, FIX-12 / DGUI-11. At `788a642`, a paired Hub listener
returned `accepted` for v5 `session_kick`. The point-to-point command has
no peer selector and queued a reconnect of the retained server plan.
[Service admission](../crates/l2tunnel-client-core/src/service/sessions_local.rs)
now checks replay first and rejects a fresh Hub kick with `unsupported`.
The server list takes role, generation and backend together. Common reads
the peer and wire totals from one frame. Hub skips the listener aggregate
and lists each authenticated lane. Only a full-duplex row owns the peer's
byte totals. The runtime supplies no sample instant on the lane activation
clock, so the list omits Hub uptime. The standalone peer-specific control
socket and v5 schema remain unchanged.

- The [loopback fixtures](../crates/l2tunnel-client-core/src/hub_config/tests.rs)
  verified unchanged paired rows and request key after refusal, and wire
  totals on a full-duplex row. The Common service test retained relisten,
  replay, conflict, busy and cancel coverage. All three passed.
- Two [headless desktop tests](../crates/l2tunnel-desktop-ui/src/gui_tests.rs)
  passed, including a mode change while a kick was armed. A single Hub row
  with the same generation and profile cannot authorize either action.
- Three [CLI tests](../tools/test_fake_local_service.py) used the real binary
  and simulated service. They covered a single Hub profile, multiple rows,
  stale generation before save, a change after save and the successful
  Common path. The first positive run exposed the fake service resetting
  generation and uptime on profile save. Only a successful connection now
  resets them. A replacement refused after a successful save still leaves
  the saved revision in place.

Focused logs in `work/common-hub-migration-20261213/` include
`kickred15.log`, `kickgreen15.log`, `kickdesk15b.log` and `kickcli15c.log`.

The locked offline Windows GNU x86-64 GUI and Android ARM64 compile checks
passed. The Linux `python3 tools/check.py` run (`check-sessions15.log`,
`sessions15.sources.sha256`) used serial Rust tests at opt-level 1 with
debug assertions and overflow checks. It passed 3,268 Rust tests (six
ignored), Python groups of 152 (five skipped), 73, 132 and 301, plus
1,895 simulator tests and two subtests. This includes another pass of
the compact-wire case above. `python3 tools/check_checklists.py` retained
1,916 tasks and 49 parity gates. No runtime, protocol or transport changes,
native device tests, privileged regressions or release in this checkpoint.

#### Measurement scope, 2026-12-13

Phases 2, 3 and 4, FIX-07 / FIX-12 / DGUI-09 / MCSR-11. Three
regressions failed at `7959047` (`metersred16.log`). The Common server
row reported 8,760 outgoing socket-accepted bytes as received. A paired
Hub client assigned the entire peer total to lane zero. A remote Hub
page included local time and device counts inferred from the peer's
inner traffic. The [Common publisher](../crates/l2tunnel-runtime/src/secure_udp/transport/meters.rs)
only supplies incoming packet counts. The session row now omits the
unknown bytes and both frontends display each available direction.

The [Hub projection](../crates/l2tunnel-client-core/src/service/hub_metrics.rs)
keeps pipeline, attachment and Swift measurements separate. For example,
Swift duplicates cannot establish replay rejections. The daemon and
Android share a session counter owner, meter filtering, limits and
peer reply projection. Hub v5 uses the existing optional `meters` page
alongside `metrics`. See the [register meanings and compatibility
limits](modules/meter-csr.md#hub-measurements). CLI and desktop use
[one sample reader](../crates/l2tunnel-client-core/src/local/metrics.rs).
Android starts a new series on each install and ignores mismatched
pages. The former Android-only `metrics.swift` values are available in
`meters.entries` under `swift.fec`.

Focused Linux tests passed seven client-core cases and 58 headless
desktop tests (`metersgreen16b.log`). The Android service binary test
on Linux passed private-socket reads, limits, cursor paging, remote
device omission and a reconnect with fresh counts (`andbin16run.log`).
The Android JVM fixture initially decoded 1,234 Hub bytes as zero.
Offline Gradle `:app:testDebugUnitTest` with JDK 21 passed all 49 tests
after the client change (`jvmred16.log`, `jvmgreen16.log`).

The final Linux `python3 tools/check.py` run included grouped CLI
`stats show` through the private v5 socket. The service reported two
outgoing Hub frames (34 B) and two incoming frames. The run passed
3,270 Rust tests (six ignored), Python groups of 152 (five skipped),
73, 132 and 301, and 1,895 simulator tests plus two subtests.
Locked offline Windows GNU x86-64 GUI and Android ARM64 compile checks
passed. Local logs and hashes are in `work/common-hub-migration-20261213/`
(`check-meters16.log`, `meters16.sources.sha256`). Rust tests ran serially
at opt-level 1 with debug assertions and overflow checks. No runtime,
transport or wire change. No privileged, physical device or CI run.

#### Meter catalog and rates, 2026-12-13

Phases 2 and 4, FIX-07 / MCSR-01 / MCSR-10 / MCSR-11 / MCSR-12.
At `3d3c937` the catalog returned no descriptor for
`runtime.wire.hub.sent_packets` (`catred16.log`). All 22 meter-library
unit tests passed after appending the Hub roots (`catunits16.log`).
The [catalog](../crates/l2tunnel-meters/src/catalog.rs) keeps its v1
schema and previous indices. A new `Unit::BitsPerSecond` distinguishes
the negotiated Hub budgets from byte rates. Downstream Rust code with
exhaustive matches on `Unit` needs to handle this variant.

The daemon and Android bridge share the [catalog pager](../crates/l2tunnel-client-core/src/local/meters.rs).
The CLI and desktop use the rate calculation in the same module.
The pager examines each candidate directly. Previously it scanned
the prefix list from the beginning for every candidate. The desktop
keeps each register's observation time when a later page arrives.
CLI watches also use measured elapsed time, independently of the
requested sleep interval. Gauges, absent descriptors and decreasing
counters produce no rate. No Hub transport or meter wire format changed.

Linux `python3 tools/check.py` passed with 3,273 Rust tests (six
ignored), Python groups of 152 (five skipped), 73, 132 and 301, and
1,895 simulator tests plus two subtests. This includes the CLI watch,
desktop pagination, service scopes and Android private socket tests.
Rust tests ran serially at opt-level 1 with debug assertions and
overflow checks. Locked offline `cargo check` passed for the Windows
GNU x86-64 GUI and Android ARM64. Local receipts include
`work/common-hub-migration-20261213/check-metertypes16.log` and
`catalog-meters16.sources.sha256`. No privileged, native device or CI run.

#### Listener and client status, 2026-12-13

Phases 2, 3 and 4, FIX-07 / DGUI-11. At `985fea1`, a bound QUIC
socket with no clients reported an active DATAGRAM channel, a paired
server reported MTUs of 9000/1500 and the desktop displayed a listener
FEC setting. The [service runner](../crates/l2tunnel-client-core/src/service/owner/hub.rs)
now owns the server. The backend retains a read-only sample. Reading a
cached status after shutdown works without owning the server sockets.
Metrics and meter availability require a sample. See the [field
semantics](modules/local-operations.md#hub-status).

The CLI printed `backend       -` for a Hub service. The desktop did
not display the active carrier in its status rows. Both use the same
descriptions and omit active connection details on terminal samples.
Linux `cargo test --offline --locked --all-features -p l2tunnel-client-core
-p l2tunnel-desktop-ui --lib --no-fail-fast -- hub_listener_status
daemon_local_api_v5_asymmetric_rate_budget_directional_mux_and_paired_bindings
hub_service_status hub_tuning_discards hub_sessions_are_read_only` passed
six tests, including headless views, QUIC stream and DATAGRAM loopback,
and paired UDP. Local logs in `work/common-hub-migration-20261213/`
include `statusred17.log`, `statusgreen17.log`, `displayred17.log`
and `displaygreen17.log`. No wire or v5 schema change.

#### Android and daemon client ownership, 2026-12-13

Phases 2–4 and 6, FIX-07 / FIX-12 / LT-05. At `c5b2aa5`, the Android
socket returned no generation for a connected session
(`mobile-red17.log`). The app now installs the same
[client backend](../crates/l2tunnel-client-core/src/service/hub_backend.rs)
as the daemon, including its measurement clock, per-generation tests,
lane bindings, terminal observation and confirmed change replies.
[Daemon dispatch](../crates/l2tunnel-client-core/src/service/operations_local/live.rs)
selects the backend once. Each host checks identity across the peer
round trip. Common retains its own keyed tuning path. The Android
[status compatibility fields](modules/local-operations.md#hub-status)
use the original assignment and the latest negotiated values. Connection
IDs and media identifiers stay out of the Android assignment object.

The [Android manifest](../apps/l2tunnel-android/Cargo.toml) no longer
depends directly on Hub or VXLAN. Offline Cargo metadata compared
one removal at a time for Linux x86-64, Windows GNU x86-64 and Android
ARM64 with all features and with defaults disabled. Only the two
expected edges changed on targets where they applied. The resulting
manifest and lockfile matched the working tree (`edges17.log`).

The focused Linux run (`changegreen17b.log`) passed 18 tests across
client-core, desktop and the Android executable. These include the
private control socket, a cover switch from a second handle, a live
MTU and FEC change, independent 20/80 Mbit/s negotiated budgets, a
replaced session, legacy passthrough and both QUIC channels. The rates
are settings. The test does not measure throughput. An offline JDK 21
Gradle `:app:testDebugUnitTest --rerun` passed all 49 JVM tests including
13 codec tests (`jvmrerun17.log`).

Final checks for the listener and Android changes ran on Linux.
`python3 tools/check.py` passed formatting, Clippy, 3,276 Rust tests
(six ignored), Python groups of 152 (five skipped), 73, 132 and 301,
and 1,895 simulator tests with two subtests. Rust ran serially at
opt-level 1 with debug assertions and overflow checks. Both cross-target
checks passed. No native Windows, Android device or remote CI run.

```sh
cargo check --offline --locked --target x86_64-pc-windows-gnu -p l2tunnel-windows --features gui
cargo check --offline --locked --target aarch64-linux-android -p l2tunnel-android
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b7 \
  --output-dir work/common-hub-migration-20261213/ogfw-status17
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-status17
```

Both release binary checksums verified. Both isolated commands exited
1 before any cells ran because `no_new_privs` prevented sudo. The
namespace lists were empty before and after. Classification, native
throughput and regression floors remain unverified. No release was cut.
Local receipts under `work/common-hub-migration-20261213/` include
`check-status17.log`, `status17.sources.sha256`, `mobile17.sources.sha256`,
`release-status17.sha256`, `ogfw-status17.log` and `speed-status17.log`.

#### Hub generation release, 2026-12-13

Phases 3 and 4, FIX-07 and CL-38. At `084e1a5` the daemon could report
a stopped generation while the listener still owned its UDP address.
Immediate replacement returned `AddrInUse` and single and paired clients
had no typed shutdown observation (`ownerred18.log`).

The [service owner](../crates/l2tunnel-client-core/src/service/owner.rs)
shares the release path across disconnect, replacement, process stop
and failed proxy readiness. It retains the proxy-specific deadline and
cleanup semantics. The [Hub owner](../crates/l2tunnel-client-core/src/service/owner/hub.rs)
signals the client lanes and closes the test slot, or wakes the listener
to call `HubServer::shutdown`. It awaits the runner before recording the
terminal observation. Unpublished ready sessions rejected at the manual
or automatic commit point also release their tasks outside the shared lock.
A forcibly dropped owner can signal shutdown but cannot await completion.

The abrupt cancellation test retained a control handle to both lanes.
A repeat exposed a race between virtual port EOF and a pending shutdown
(`standred18.log`). All nine [runner branches](../crates/l2tunnel-runtime/src/hub/session_runner.rs)
check for a true shutdown signal on port closure. A closed false watch
still reports device closure. The same run reproduced a separate Linux
[standalone](../crates/l2tunnel-client-core/src/hub_config/connect.rs)
shutdown timeout after the first UDP handshake datagram. That client
now observes stop during setup as well as during forwarding and backoff.
No session event is emitted for an interrupted unauthenticated attempt.

The focused Linux run passed 85 tests (`lifecycle18.log`). Four tests
each passed 50 consecutive runs with the same client-core binary
(`repeat18.log`). These cover listener replacement and process stop on
the same UDP port, expired manual and automatic publication, dropping
the paired owner while retaining control, and stopping a Linux client
in a 30-second handshake within one second of the shutdown request.

`python3 tools/check.py` passed formatting, Clippy, 3,281 Rust tests
(six ignored), Python groups of 152 (five skipped), 73, 132 and 301,
and 1,895 simulator tests with two subtests. Rust tests ran serially at
opt-level 1 with debug assertions and overflow checks. The following
offline compiler checks and release build passed on Linux.

```sh
cargo check --offline --locked --target x86_64-pc-windows-gnu -p l2tunnel-windows --features gui
cargo check --offline --locked --target aarch64-linux-android -p l2tunnel-android
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
```

Both binary checksums verified. Both lab commands exited 1 because
`no_new_privs` prevented sudo. Zero cells ran and the namespace lists
were empty before and after. Classification, throughput and regression
floors remain unverified. No remote CI, native Windows or Android device
test, or release was performed.

```sh
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b8 \
  --output-dir work/common-hub-migration-20261213/ogfw-owner18
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-owner18
```

Local receipts under `work/common-hub-migration-20261213/` include
`owner18.sources.sha256`, `check-owner18.log`, `release-owner18.sha256`,
`ogfw-owner18.log`, `speed-owner18.log` and `labs-owner18.log`.

#### Android Hub lifecycle, 2026-12-13

Phases 3 and 4, FIX-12, CL-38 and FIX-07. At `b84ec70` the Android
Hub API removed a regular file at the requested socket path. A second
reconnect returned `accepted` while the only pending slot was occupied
(`androidred19.log`, two failed, one passed). The [Android API](../apps/l2tunnel-android/src/android/hub_api.rs)
now uses the [shared local transport](../crates/l2tunnel-client-core/src/local/transport.rs)
for private binding, UID checks, bounded framing, concurrent requests,
read and write deadlines, and owned socket cleanup. Android still uses
its [v5 extension fields](modules/local-operations.md#android-hub-lifecycle)
and maps legacy command spellings to typed operations. A stalled reader
no longer outlives the owner. The same three tests passed on Linux after
the transport change (`androidgreen19.log`).

The [session owner](../apps/l2tunnel-android/src/android/hub_owner.rs)
drives the monitor, API and tunnel together. Disconnect completes its
bounded reply attempt before ending the API. Explicit reconnect signals
only the owner. It uses one pending slot and sequential keys so replay
does not stop the replacement. A retained [connection plan](../crates/l2tunnel-client-core/src/hub_config/client.rs)
keeps trust material available after the app clears its staging directory.
Each generation authenticates from scratch and runs the original socket
protector. Controlled exits use the same [termination handling](../crates/l2tunnel-client-core/src/hub_config/runner.rs)
as standalone and daemon sessions. Returning from attachment, readiness
or session work runs TAP route cleanup, including error returns. An
abruptly dropped future can only signal the session and close tests.

The UI checks reconnect results before reporting acceptance. Ordinary,
su and Shizuku process owners share the stop sequence after the app
closes the broker. The launcher waits up to one second, then allows
250 ms after termination and 250 ms after forced termination. Offline
JDK 21 Gradle `:app:testDebugUnitTest --rerun` passed 51 JVM tests with
zero skips or failures (`jvmstop19.log` and XML). These include event
decoding and simulated child exits at each wait. No rooted Android,
real VpnService, device route or Shizuku run was performed.

The Linux Android-service test binary passed all 13 tests. Six Hub
tests each passed 50 consecutive runs (`repeat19.log`). They cover the
private API, rejected keys, queue pressure, an unrelated stalled client,
a silent first handshake interrupted by monitor loss or disconnect,
readiness failure, device EOF and reconnect over real loopback TCP/TLS
after deleting the test certificate. The socket protector ran once per
generation in the TLS test. The device and broker were test doubles.
The Android Hub retry loop still has no attempt count cap. Automatic
recovery policy, full operation history and native qualification remain
open. The daemon's strict operation schema remains separate from the
private Android compatibility response.

`python3 tools/check.py` passed formatting, Clippy, 3,286 Rust tests
(six ignored), Python groups of 152 (five skipped), 73, 132 and 301, and
1,895 simulator tests with two subtests. Rust tests ran serially at
opt-level 1 with debug assertions and overflow checks. Both compiler
checks and the Linux release build succeeded.

```sh
cargo check --offline --locked --target x86_64-pc-windows-gnu -p l2tunnel-windows --features gui
cargo check --offline --locked --target aarch64-linux-android -p l2tunnel-android
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13b9 \
  --output-dir work/common-hub-migration-20261213/ogfw-android19
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-android19
```

Both rebuilt binary checksums verified. The approved process still
reported `NoNewPrivs: 1` and `sudo -n id -u` failed. Both lab commands
exited 1 before any cells ran. The namespace lists were empty before
and after. No throughput or classification result, native Windows run,
remote CI run or release. Local receipts under `work/common-hub-migration-20261213/`
include `android19.sources.sha256`, `check-android19.log`,
`release-android19.sha256`, `ogfw-android19.log`, `speed-android19.log`
and `labs-android19.log`.

#### Android Hub operations and recovery, 2026-12-13

Phases 3 and 6, FIX-07, FIX-12 and CL-38, following `f37b4bb`.
The Android [owner](../apps/l2tunnel-android/src/android/hub_owner.rs)
now supplies a monitor, the retained packet device, validated connection
plan, socket protector and broker readiness signal. The [service](../crates/l2tunnel-client-core/src/service/owner/hub.rs)
takes an exclusive device lease, authenticates and waits for readiness
before forwarding. Shutdown can interrupt that wait. The app can delete
the TLS staging files when ready. The Android loop no longer establishes
replacement sessions, computes backoff or keeps a private command queue.

The [v5 adapter](../apps/l2tunnel-android/src/android/hub_api.rs) keeps
the Android event and status fields, maps around the private startup
key and sends reconnect, lookup, wait, cancel and live commands to the
same service as the daemon. A completed operation retains its setup
evidence and result. Its remaining deadline can decrease on replay.
The Android UI still reports submission and polls status. The private
API supports direct operation lookup by callers.

The [shared retry policy](modules/local-operations.md#android-hub-lifecycle)
limits Android Hub to eight retries per outage, retaining the old one
to 30 second backoff range. Hub peer closure now enters recovery for
clients with automatic recovery enabled. A transient hosted replacement
error after an established generation leaves the original operation
failed while the service retries separately. Initial setup failure and
device EOF exit. This is fresh authentication. No unacknowledged data
or session secrets are carried into a replacement.

A second outage after an intervening manual reconnect exposed a shared
generation collision. The old allocator reused `1000001` and an earlier
terminal record could satisfy a wait for the live session. Automatic
generations now occupy a separate [exact integer range](modules/local-operations.md)
indexed by successful recoveries over the service lifetime. Manual
ordinals remain sequential and the 32-entry terminal history tracks
eviction in both ranges. Boundary and mixed-history tests cover expiry,
capacity and exhaustion.

Linux loopback evidence under `work/common-hub-migration-20261213/`

- `recoveryred20.log` recorded missing reconnect operation data and
  missing recovery status on peer closure. `recoverygreen20.log`
  exposed device EOF racing a failed readiness callback and a test
  reading the wrong result field. `gate20tests.log` passed after both
  corrections.
- `autoidred20.log` reproduced the duplicate generation. `greenid20.log`
  passed 15 Android service tests including two peer restarts, manual
  replacement, retained failure, retry exhaustion, monitor loss and
  device release. Eight focused tests passed 20 consecutive serial
  runs (`repeat20.log`). The tests use real loopback UDP and TCP/TLS
  with stand-ins for Android devices, socket protection and the broker.
- Offline JDK 21 Gradle `:app:testDebugUnitTest --rerun` passed 51 tests
  in six suites with no failures or skips (`jvm20.log` and XML).

`python3 tools/check.py` passed formatting, Clippy, 3,290 Rust tests
(six ignored), 653 Python tests (five skipped) and 1,895 simulator tests
with two subtests. Rust tests ran serially at opt-level 1 with debug
assertions and overflow checks. Both compiler checks succeeded. The
Linux build and checksum verification passed.

```sh
cargo check --offline --locked --target x86_64-pc-windows-gnu -p l2tunnel-windows --features gui
cargo check --offline --locked --target aarch64-linux-android -p l2tunnel-android
cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl
sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm13c0 \
  --output-dir work/common-hub-migration-20261213/ogfw-recovery20
python3 tools/benchmark_protocol_matrix.py \
  --output work/common-hub-migration-20261213/speed-recovery20
```

The approved lab process reported `NoNewPrivs: 1`. Both commands
exited 1 before any cells ran because sudo could not elevate. No
namespaces were listed before or after. Native performance and
classification, physical Android, Windows execution and remote CI
remain unverified here. No release was cut. Local receipts include
`check-recovery20.log`, `recovery20.sources.sha256`,
`release-recovery20.sha256` and `labs-recovery20.log`.

#### Android operation results, 2026-12-13

Phases 2, 3 and 6, FIX-07, FIX-12 and CL-04, following `e86b8dc`.
[Android](../clients/android/app/src/main/java/dev/l2tunnel/android/LocalChanges.kt)
now follows the actual retained result of a Common or Hub reconnect
and a Common live-tuning change. The [UI](../clients/android/app/src/main/java/dev/l2tunnel/android/L2TunnelVpnService.kt)
reports the operation and its outcome in Stats & Logs. Android
separately polls the current effective settings. Event updates preserve
messages that arrive while a status poll is publishing its snapshot.
Legacy Hub submissions without operation metadata remain unconfirmed.

The observer pins the instance, key and kind. If an acknowledged wait
loses its reply, it reads the same ID once before resuming bounded waits.
A lost submission or unverifiable reply leaves the outcome unknown.
The UI never resends a mutation in response to a lost reply. Hub tuning
checks the exact repair and MTUs on the same active client generation.
Rate budgets use inline acknowledgements and the displayed rates still
come from status. See the [limits](modules/local-operations.md#android-change-results).

The Rust v5 server limits replies to 32,768 bytes. Android previously
accepted twice that limit and coerced invalid advisory keys. Two tests
failed before correction (`clientred21.log`) and passed afterward
(`clientgreen21.log`). The reader now accepts integer request keys from
1 through `2^52 - 1`.

The [shared v5 examples](../clients/android/app/src/test/resources/local-changes-v5.json)
come from the Linux loopback Aligned catalog, Hub TLS reconnect and
Hub UDP tuning tests. Temporary capture statements were removed after
`trace21rust.log`. The examples normalize the service IDs, Hub peer
port and wait duration. The fixture includes a complete Common configuration.
The [Rust test](../crates/l2tunnel-client-core/src/local/operations.rs)
round-trips the commands and replies through the actual v5 types and
checks the result variants and Hub confirmation. The [JVM tests](../clients/android/app/src/test/java/dev/l2tunnel/android/LocalChangesTest.kt)
exercise the app request path with scripted socket replies. They also
cover timeout/completion races, restart, expiry, setup cancellation,
late results, refusal and lost reads. These are host tests.

The first `python3 tools/check.py` run failed one runtime timing assertion
in `hostile_oversized_input_is_quiet_bounded_and_original_deadline_wins`
(`check-client21.log`). The expected deadline error was observed, then
the elapsed-time check exceeded its 200 ms allowance after the joined
receive and sender tasks. The same test binary passed ten consecutive
runs at 2.01 to 2.03 seconds (`deadline21.log`). The cause of the delay
is unconfirmed. The timing assertion and runtime remain unchanged.

The unchanged rerun passed `python3 tools/check.py` with formatting,
Clippy, 3,291 Rust tests (six ignored), 653 Python tests (five skipped)
and 1,895 simulator tests plus two subtests. Rust tests ran serially at
opt-level 1 with debug assertions and overflow checks. Windows GUI and
Android ARM64 compiler checks passed. The only retained Rust changes
in this checkpoint are test code. The prior privileged lab limitations
still apply.

The [Android packaging script](../scripts/build-android-rust.sh) previously
read from the root `target` even when Cargo built elsewhere. Both checked
out ABI caches predated the operation API. The script now uses Cargo
metadata and accepts an isolated `ANDROID_JNI_DIR`. With the following
settings it built both ABIs from this working tree, including its seven
pre-existing patches, without replacing the old local binaries.

```sh
out="$PWD/work/common-hub-migration-20261213/apk21"
CARGO_TARGET_DIR="$out/cargo" ANDROID_JNI_DIR="$out/project/app/src/main/jniLibs" \
  CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8 bash scripts/build-android-rust.sh
```

A separate copy of the current app sources used those staged libraries.
Gradle 8.14.3 and JDK 21 ran
`gradle --offline --no-daemon --max-workers=4 :app:testDebugUnitTest --rerun :app:assembleDebug`
in that copy. All 65 JVM tests passed across seven suites with zero
skips. Gradle reported deprecations for Gradle 9. Android Build Tools
35.0.0 `apksigner verify --verbose` verified the v2 debug signature.
Both packaged ELF architectures and byte contents matched fresh NDK
stripping of the respective Cargo outputs and differed from the older
cache. No emulator, physical Android, native Windows or remote CI run
was performed. No release was cut.

Local receipts under `work/common-hub-migration-20261213/` include
`rustfixture21.log`, `check-client21b.log`, `native21.log`,
`apkbuild21.log`, `apkverify21log.log`, `apk21/app-debug.sha256`,
`apk21/prebuilt.sha256`, `apk21/staged.sha256` and `client21.sources.sha256`.

#### Swift record compatibility, 2026-12-13

Phase 5, FIX-07. Keep the Swift packet codecs separate. Both paths
already use the same Swift sender and receiver. The [offline comparison](../crates/l2tunnel-runtime/src/hub/session_pipeline/owner_parity/swift.rs)
uses independent Hub session pipelines and Common Swift record engines.
It checks one Ethernet channel, Hub UDP geometry and the initial record
epoch before covering and sealing. Each matched sender and receiver
delivered its own original frame in all three controls.

| Input to the two encoders | Effect of placing the Common body inside the Hub envelope |
| --- | --- |
| 512-byte literal, Hub compression disabled | Hub delivered the extra zero tag as the first byte of the destination MAC. |
| Same compressible frame, Hub LZ4 enabled | Hub emitted a different body. Its receiver accepted the Common zero-tagged literal and delivered the original frame. |
| First 60-byte IPv4/TCP frame, Hub LZ4 enabled | Common tag 1 establishes a header context. Hub tried LZ4 decoding, delivered nothing and counted one drop. |

The formats do agree on the tested 60-byte non-IP literals under Hub
LZ4. In each of four traces, 100 such frames crossed the record boundary.
ARQ and FEC each ran once clean and once with source one lost and source
two held until the third datagram arrived. The first feedback poll was
at 5 ms. The test compares readiness at the sampled times, data seeds,
body and feedback bytes, delivery order and Swift counters. It requires
an ARQ retransmission or a source recovered by FEC on the lossy runs,
and checks final Common drain. This subset cannot justify sharing the
whole packet codec. Keep Hub framing outside any future shared scheduling
work. No production code, wire contract or live owner changed.

All eight focused owner tests passed on Linux with
`cargo test --workspace --all-features --locked --offline --lib -- hub::session_pipeline::owner_parity`.
They also passed in the separate source archive without local patches.
The retained logs are `swift22b.log` and `isolated22b.log` under
`work/common-hub-migration-20261213/`.

#### Common UDP status and setup, 2026-12-13

Phase 4, FIX-07. A Linux debug build from `git archive a33fe88` with
only the Swift comparison files overlaid aborted in
`current_thread_secure_udp_service_preserves_full_lifecycle` on its default
test stack. GDB showed a lifecycle reply requesting Common status.
Reading the setup identity reconstructed the full compact contract,
including catalog validation and storage planning. A second contract
construction for the role's establishment configuration was on the
same status path.

The [original UDP profile](../crates/l2tunnel-client-core/src/secure_udp/common_transaction_profile.rs)
now retains the setup digest after independently checking both role
contracts and requiring their digests to agree. The proxy, connection
reuse and compact selection constructors use that same check. A live
catalog invalidates the retained result so its resources are still
checked. Outer profiles retain their own binding rules. Runtime ownership,
authentication comparisons and wire bytes are unchanged. The role tests
compare the retained value with fresh contracts and establishment settings,
including a live catalog and authenticated outer rebinding.

The first optimized workspace run also timed out in the maintained QUIC
half-duplex exchange after both sides observed the switch. The unchanged
binary passed ten consecutive focused repeats. The [exchange fixture](../crates/l2tunnel-client-core/src/service/tests/secure_udp_common.rs)
now samples writes and last pong from one publication per side. Failures
identify the stage, epoch, side and whether delivery or status and liveness
was pending. Deadlines are unchanged. The original timeout remains
unexplained. Both subsequent suites passed that test.

The same archive with the four client changes added passed
`cargo test --offline --locked -p l2tunnel-swift -p l2tunnel-hub -p l2tunnel-runtime -p l2tunnel-client-core -p l2tunnel --lib --no-fail-fast`
in an unoptimized build with serial tests, 1,295 passed and one ignored.
All six overlaid source files matched the working tree by SHA-256.
The archive excluded the seven pre-existing patches.

On the working tree, `python3 tools/check.py` passed with formatting,
Clippy, 3,292 Rust tests (six ignored), 653 Python tests (five skipped)
and 1,895 simulator tests plus two subtests. Rust tests ran serially at
opt-level 1 with debug assertions and overflow checks. The Windows GNU GUI
and Android ARM64 compiler checks passed. No Windows or Android device
run, remote CI or release took place.

`cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
passed and both binaries verified against the new hashes. The isolated
OpenGFW matrix (`lm13c2`) and speed regression each exited 1 before any
cell ran. The host reported `NoNewPrivs: 1` and sudo refused elevation.
Namespace lists were empty before and after. No classification or speed
result is available. Local logs under `work/common-hub-migration-20261213/`
include `isolated22a.log`, `stack22.log`, `quic22.log`, `debug22.log`,
`isolated22b.log`, `check-swift22.log`, `check-swift22b.log`,
`release-swift22.log` and `labs-swift22.log`.

#### Hub host device accounting, 2026-12-14

Phases 1, 4 and 5, FIX-07 and MCSR-11. The [Hub fabric](../crates/l2tunnel-runtime/src/hub/fabric.rs)
previously ignored four native write results. Shared and per-peer TAP/TUN
paths now count device acceptance separately from routing, virtual-port
admission and session drops. Each delivery still has one nonblocking attempt.
Idle reads are distinct from failed reads. VXLAN sockets remain separate.
[Standalone status](../crates/l2tunnel-client-core/src/hub_config/diagnostics.rs)
and [local listener meters](modules/meter-csr.md#hub-measurements) expose the
outcomes. The peer protocol and the v5 response schema are unchanged.

The [two-peer UDP test](../crates/l2tunnel-runtime/src/hub/tests/pressure.rs)
used a mock shared TUN. In each of Aligned, Packed, Swift ARQ and Swift FEC,
72 host reads yielded four packets for the saturated client, 60 port drops
and eight packets for its neighbor. In the other direction the router
selected two packets for the host. The TUN returned WouldBlock on one and
accepted the other. Both peers answered meter queries. Twenty consecutive
runs passed. Dedicated TAP/TUN tests distinguish full, closed and missing
devices. This covers bounded software behavior. Native slow-peer performance
and physical delivery remain open.

Linux checks under `work/common-hub-migration-20261214/` include
`pressure1.log`, `repeat-device.log` and `check-device.log`. Offline Windows
GNU GUI and Android ARM64 compiler checks passed. `python3 tools/check.py`
passed formatting, Clippy, 3,294 Rust tests (six ignored), 653 Python
tests (five skipped) and 1,895 simulator tests plus two subtests. The
Rust suite ran serially at opt-level 1 with debug assertions and overflow
checks, including the seven existing local patches.

`cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
passed and both hashes verified. The isolated OpenGFW matrix (lm14d1) and
speed regression both exited 1 before any cells ran. The execution process
had NoNewPrivs set and sudo refused elevation. Namespace inventories were
empty before and after. See `release-device.log` and `labs-device.log`.
No classification or throughput result was obtained.

#### Hub server attachments, 2026-12-14

Phases 1, 2 and 4, FIX-07. The [server attachment table](modules/multi-client-hub.md#server-attachments)
lists the supported combinations. File validation and startup share the
fabric predicates, parsed VNI, STP policy and decoded server key. Invalid
attachments fail before bundle writes. A live addition cannot open a
dedicated device, so a request for one now fails before the registry changes.
The [VXLAN adapter](../crates/l2tunnel-platform-vxlan/src/multi_vni.rs)
checks the remote endpoint before switch attachment. It commits the peer
mapping only when the port was accepted. The [pressure tests](../crates/l2tunnel-runtime/src/hub/tests/pressure.rs)
exercise failures on each side of this boundary.

The release CLI at `3fa91e6` wrote configuration and TLS files for seven
invalid cases. The rebuilt CLI rejected all seven without creating files.
The valid VXLAN case produced all three files in both runs. A separate
regression checks existing credentials after a rejected reinitialization.
On Linux loopback the old server accepted a live request for `tun7` without
opening it and occupied ID 7. The rebuilt server rejected that request and
accepted a membership-only retry for ID 7. No host device was opened.

Logs in `work/common-hub-migration-20261214/` include `attachment-tests.log`
(eight focused passes), `attachment-before.log`, `attachment-after.log`,
`standalone-before.log`, `standalone-attachment.log` and `check-attachment.log`.
Offline Windows GNU GUI and Android ARM64 compiler checks passed.
`python3 tools/check.py` passed formatting, Clippy, 3,299 Rust tests (six
ignored), 653 Python tests (five skipped) and 1,895 simulator tests plus two
subtests. Rust ran serially at opt-level 1 with debug assertions, overflow
checks and the seven pre-existing workspace patches.

`cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
and both hash checks passed. OpenGFW (lm14a1) and the speed regression
exited 1 before any cells ran. Sudo reported NoNewPrivs. Both namespace
inventories were empty. See `release-attachment.log` and `labs-attachment.log`.
Endpoint address checks still ran only when attaching the actual VXLAN
port in this revision.

#### VXLAN endpoint validation, 2026-12-14

Phase 2, FIX-07. The [shared validator](../crates/l2tunnel-platform-vxlan/src/multi_vni.rs)
runs against both the configured bind address and the eventual socket.
At `67bc654`, port zero, an unspecified IP, the bind endpoint itself and
conflicting endpoints for one ID across domains all produced TLS bundles.
The combined release build rejected those four cases without writing files.
It accepted the same ID with a consistent address across two VNIs.
The [configuration test](../crates/l2tunnel-client-core/src/hub_config/server.rs)
also covers a family mismatch and independent peer IDs. Binding with port
zero remains valid for the local socket.

See `vtep-before.log`, `vtep-after.log`, `attachment-final.log` and
`standalone-vtep.log` under `work/common-hub-migration-20261214/`.
The full check, release and isolated lab attempts covered these changes
together with the standalone Hub control changes.

#### Standalone Hub control, 2026-12-14

Phases 3 and 4, FIX-07. The [Linux standalone runner](../crates/l2tunnel-client-core/src/hub_config/serve.rs)
now uses the [local transport](../crates/l2tunnel-client-core/src/local/transport.rs)
for UID checks, connection limits, deadlines and socket ownership. The
legacy single-line JSON commands keep distinct framing. One dispatch path
handles snapshots, peer IDs and command errors. SIGINT, SIGTERM, output
failure and listener errors all reach the server shutdown path. See the
[upgrade and socket rules](modules/multi-client-hub.md#standalone-linux-hub-control).

Before the change, SIGINT and SIGTERM left socket files. With the release
build each returned exit code zero with a partial reader connected. The
socket disappeared and the same UDP port could be rebound. The
[process test](../tools/test_profile_daemon.py) also passed without a
control socket. On loopback a second listener failed without displacing the
first. Startup with an occupied UDP port left no socket. Eight partial
clients filled the listener, the ninth connection closed immediately and
all slots became usable after five seconds. Tests cover occupied files,
replacement sockets, malformed JSON, EOF and both sides of the request
size limit. The local v5 parent-directory policy remains unchanged.

Local logs under `work/common-hub-migration-20261214/` include
`standalone-before.log`, `standalone-after.log`, `quota-release.log`,
`standalone-release-test.log` and `check-standalone.log`. A temporary
build read different revisions of the new VXLAN helper and its caller
during editing. The rebuilt pair passed (`standalone-process2.log`).

Offline Windows GNU GUI and Android ARM64 compiler checks passed.
`python3 tools/check.py` passed formatting, Clippy, documentation,
the external Common CLI probe, 3,301 Rust tests (six ignored), 654 Python
tests (five skipped) and 1,895 simulator tests plus two subtests. Rust ran
serially at opt-level 1 with debug assertions and overflow checks. These
checks included the seven existing workspace patches.

`cargo build --offline --locked --release -j 6 -p l2tunneld -p l2tunnelctl`
and both hash checks passed. The isolated OpenGFW matrix (lm14s1) and
speed regression each exited 1. Sudo refused elevation with NoNewPrivs
set. Zero cells ran and both namespace inventories were empty. See
`release-standalone.log` and `labs-standalone.log`. Classifier behavior,
throughput and native device qualification remain open.

#### Linux migration regressions, 2026-12-14

FIX-07, phases 1–6. SSH made sudo available for the previously blocked
checks. These measurements apply to `85e92d9` with the seven existing
workspace changes. The source hashes and original patch still match.
The current daemon SHA-256 starts with `fe6b987e1819` and the CLI with
`17ca9a3dc1ae`. The archived daemon and CLI hashes start with
`a0194a4edec2` and `3751552c405a`. They match the preserved December 12
OpenGFW receipt. The two builds used the same benchmark scripts and
Common plan. The local receipts below are relative to
`work/common-hub-migration-20261214/` unless otherwise indicated.

- `python3 tools/check.py` passed again. Rust had 3,301 passes and six
  ignored. Python had 654 passes and five skips. The simulator passed
  1,895 tests plus two subtests. See `check-ssh.log`.
- `sudo -n python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm14s2 --output-dir work/lm14s2`
  matched all 288 carrier and ruleset verdicts in
  `work/opengfw-jp2fix-20261212/receipt.json`. The classifier hash and
  input definitions matched. There were 229 successful transfers, 59
  policy blocks, zero failed cells and zero cell errors. All 36
  observation-only cases transferred data. See `work/lm14s2/receipt.json`.
- `tools/hub_netns_lab.py --apply --scenario all --lab-id lm14h` with
  the release binaries passed L2 VXLAN, ring and multicast, shared TUN
  and per-peer TUN. See `hub-netns-ssh.json`. Hub tests ran under
  `sudo -n unshare --net --mount --fork --propagation private` with a
  private tmpfs at `/run`. Namespace inventories were empty before and
  after the tests. OpenGFW left only its lock files, no active journals.

**Throughput comparisons.** Both builds completed all 13 Common and 16
Hub cases in each of two runs. Run 1 used default scheduling, current
build first. Run 2 used `taskset -c 72-83`, archived build first. The
table shows the median across case-by-case percentage changes from
archived to current. Affinity did not reserve the CPUs. The two runs
differ in order, load and scheduling.

| Metric | Run 1 | Run 2 |
| --- | ---: | ---: |
| Common real TUN TCP | −3.4% | +4.4% |
| Common in-process download | +0.2% | +4.7% |
| Hub upload | −2.6% | −3.0% |
| Hub download | −3.6% | −2.2% |

`python3 tools/benchmark_protocol_matrix.py --output <fresh-directory>`
used the default 3.5 seconds. All five oversized inner MTU cases passed
large DF pings without loss and respected the outer size limit in every
run. See `ssh-common-{baseline,current}-{1,2}/receipt.json`.
`tools/benchmark_hub_speed.py --duration 4` covered clean links, 10%
loss, 70 ms RTT with 10% loss, and jumbo MTU. See
`ssh-hub-{baseline,current}-{1,2}.json`. The Hub matrix includes legacy
controls. Its aggregate mixes different traffic conditions.

**Loss follow-up.** L3 QUIC-like Swift FEC download at 10% loss was
16.6% lower in run 1 and 14.2% lower in run 2. We repeated that case
with each pair on CPUs 72–83, alternating which binary ran first.
Each figure below is the median of current divided by baseline minus
one across matched pairs. The netem loss draws were independent.

| Time per direction | Pairs | Upload | Download | Pairs with lower download |
| --- | ---: | ---: | ---: | ---: |
| 6 seconds | 4 | −6.1% | +0.7% | 2 |
| 10 seconds | 6 | +3.6% | −5.9% | 4 |

All repeats completed. See `ssh-hub-repeat/` for the six-second pairs
and their clean controls and `ssh-hub-long/` for the ten-second pairs.
The ten-second download changes ranged from −14.7% to +38.6%. Small
samples, independent loss and changing host load leave the throughput
gate open. The next performance comparison should replay matching loss
patterns on both builds, record CPU and queue pressure, and separate the
seven workspace edits from the committed tree. Keep the live delivery
adapters separate. These Linux tests do not qualify native Windows or
Android, sustained multi-peer saturation, or the pre-release 15% matrix.

#### Single-stream benchmark ownership, 2026-12-14

FIX-07, phases 1 and 4. The [Hub speed matrix](../tools/benchmark_hub_speed.py)
and [asymmetric Common and Hub matrix](../tools/benchmark_100_10_single_stream.py)
now share [one TCP meter and namespace owner](../tools/benchmark_stream.py).
Previously both generated Python workers and accepted a positive receiver
sample without checking the download sender. After a loopback reset at
32 KiB, the old sender exited zero and the new sender exited one. Each
direction now requires clean exits, matching positive byte counts and a
positive receiver interval. Its receipt retains bytes and elapsed nanoseconds.
The worker timeout path reaps both children.

The lab creates both veth ends directly in the new namespaces and removes
only names it created whose namespace identity still matches. An occupied
client name in a private mount namespace survived the failed setup with
the same inode. The new server namespace was removed. Temporary Hub
credentials are scoped to each new run. Older receipts remain unchanged.

The production binaries were unchanged. Inside private network and mount
namespaces on CPUs 72–83, the four-second Hub matrix passed all 16 cases.
All 17 six-second asymmetric cases completed both directions. Only 14 met
both the 50 Mbit/s down and 5 Mbit/s up thresholds. Hub QUIC-like, Hub
OpenVPN-like and Common OpenVPN-like downloaded 31.74, 32.25 and 46.58
Mbit/s respectively with 10% independent random loss. The command exited
one. Namespace lists remained empty. These results do not establish a
regression against a prior build.

See `meter-hub.json`, `meter-both.json`, `meter-reset.log`,
`meter-collision.log` and `meter-tests.log` in
`work/common-hub-migration-20261214/`. All nine focused tests passed.
The first `python3 tools/check.py` run stopped after a timeout in the
OpenVPN paired UDP transfer test. The same binary passed five isolated
reruns without changing its timeout (`check-meter.log`, `meter-openvpn.log`).

#### Seeded Common and Hub benchmarks, 2026-12-14

FIX-07, phases 1, 4 and 5. The [stream meter](../tools/benchmark_stream.py)
and native Common campaigns share [directional netem seed validation](../tools/common_native_netem_seed.py).
For each lossy stream, `--netem-seed N` uses N on the client and
N XOR `0x9e3779b97f4a7c15` on the server. Both must be nonzero unsigned
64-bit values. The stream helper checks the private namespace inode,
veth, qdisc, integer loss, queue limit and one-way delay (0 or 35 ms).
It verifies kernel readback before startup and resets the seeds for
each transfer. The opt-in setup uses permanent outer neighbors and
suppresses outer IPv6 address generation. Unseeded trials retain normal
neighbor discovery.

A probe sent the same 250 numbered datagrams three times. Seed 7318
delivered the same 220 indices twice. Seed 7319 delivered a different
set of 224. See `seed-draft/probe3.log`. Equal seeds reproduce the
random sequence. Different packetization, feedback and scheduling can
still change which application bytes are lost.

**Asymmetric link.** Inside private network and mount namespaces on
CPUs 72–83, `python3 tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248 --output <receipt>`
passed 17/17 on the local build at 100/10 Mbit/s, 70 ms RTT and 10%
loss per direction. All 34 transfers had matching endpoint counts, both
daemon identities and the expected kernel seeds. The earlier unseeded
14/17 result still stands. For the three misses we compared the same
harness against the archived build at seeds 31248, 48761, 91507 and
153863. Local passed 12/12 and archived passed 11/12. Archived Hub
OpenVPN-like achieved 40.66 Mbit/s down at seed 91507, below the
unchanged 50 Mbit/s target.

| Median paired change from archived to local | Upload | Download |
| --- | ---: | ---: |
| Hub L3 QUIC-like | +0.92% | −4.66% |
| Hub L3 OpenVPN-like | +0.96% | +14.57% |
| Common L3 OpenVPN-like | −0.92% | −3.39% |

**Unshaped Hub.** We used `python3 tools/benchmark_hub_speed.py --filter l3-quic-like-v2-10pct-loss --duration 6 --netem-seed N --output <receipt>`
on the same CPUs, adding 41577 and 96621. There was no injected delay
or rate limit. The initial six alternating pairs completed with median
upload and download changes of −3.24% and −9.71%. Individual download
changes ranged from −34.7% to +39.8%.

The next 18 runs used each of the six possible build orders once, one
order per seed. The archived daemon was `a0194a4edec2`. The clean build
used `git archive d891655` and a separate release directory
(`be105f467739`). Local was `fe6b987e1819`, including the seven
pre-existing Rust edits. All builds used the same benchmark scripts.
All 36 transfers completed. Combined egress drops per transfer ranged
from 9.94% to 10.10% of packets sent plus dropped.

| Median paired change | Upload | Download | CPU seconds/GB up | CPU seconds/GB down |
| --- | ---: | ---: | ---: | ---: |
| Archived to clean | −3.48% | −3.52% | +4.15% | +2.52% |
| Clean to local | −0.67% | +2.42% | +0.37% | −2.03% |
| Archived to local | −3.93% | +0.67% | +3.61% | −1.08% |

Each entry is the median of the six per-seed percentage changes. CPU
cost sums both daemons' user and kernel time across connection, transfer
and drain, divided by delivered decimal GB. Queue snapshots capture
boundaries only and cannot establish peak backlog. Clean used more CPU
per uploaded GB than archived for all six seeds (+0.3% to +6.4%) and
uploaded more slowly in five. The large download deficit did not
consistently recur. CPU affinity did not reserve the cores. Keep the
adapters separate and profile the upload cost before attributing it to
a specific change or clearing the throughput gate.

**Sustained two-peer pressure.** A separate 30-second probe used real
Linux TUN devices, one Hub UDP listener and two QUIC-like Swift FEC
clients (1/4). It offered 120,000 numbered 1,000-byte UDP payloads
to a peer capped at 3 Mbit/s and 3,000 to its uncapped neighbor.
The capped peer's transmit drops increased every second. The final
snapshot after a short drain reported 106,098 drops on clean and
106,872 on local. The corresponding server wire rates over the offered
interval were 3.007 and 2.792 Mbit/s. These are sampled rates, with
startup and burst effects. Drops are aggregate peer counters. A
packet still queued at the end is not a counted drop.

On both builds the neighbor received all 3,000 payloads without
duplicates and all 150 ping replies. It recorded zero transmit drops.
Host TUN read and write errors and backpressure drops were zero. All
local status requests completed in under 9 ms. This tests isolation for
one capped peer and one healthy peer on a clean link. It does not cover
larger populations, other engines, device outages or sustained loss.

**Verification.** Under `work/common-hub-migration-20261214/` see
`meter-both-31248.json`, `matched/{limit,both,hub}-report.txt`,
`three-builds/{input.sha256,order,report.txt}`, the local probe
`pressure.py` and `pressure-{clean,current}-full.log`. The outer
runner used `sudo -n unshare --net --mount --fork --propagation private`
with a private tmpfs on `/run`. No namespaces remained. The focused
suite passed 54 tests (`seed-focused2.log`). The full rerun of
`python3 tools/check.py` passed (`check-seed.log`), including the
previously timed-out paired UDP test. These are local checks. No
protocol, daemon or runtime source changed in this benchmark work.

#### Upload CPU and process observations, 2026-12-14

FIX-07, phases 1, 4 and 5. The [shared process reader](../tools/native_process.py)
now validates the PID, task state, CPU counters and start time before
Common, Hub, secure UDP, path-bundle and perf observers use them. A
finished probe may disappear during a sample. A missing live daemon
or a mismatched task identifier invalidates the observation. The
secure UDP and Common source inventories include the helper. The
[seeded TCP meter](../tools/benchmark_stream.py) also rejects changes
to the clock rate, process identity or direction of counter progress.
It records `cpu_seconds_per_gb` keyed by endpoint, split into user and
kernel seconds per decimal GB delivered. The raw snapshots remain
available.

**Attribution.** Recomputed the [six clean vs archived pairs](#seeded-common-and-hub-benchmarks-2026-12-14)
for the unshaped L3 QUIC-like Swift FEC upload with 10% loss. Then
ran six new alternating pairs at eight seconds per direction with
the same seeds, binaries and CPU affinity. During upload only, the
diagnostic wrapper attached `perf record -e cpu-clock -F 797` to
the two launched daemons after checking their executable and network
namespace. It retained per-symbol sums of sample periods. The table
uses process counters over the upload interval for both columns.
Each entry is the median of the per-seed percentage changes.

| CPU seconds per delivered GB | Six seconds without perf | Eight seconds with perf |
| --- | ---: | ---: |
| Client sending | +3.02% | +4.03% |
| Client user time | +7.17% | +7.43% |
| Client kernel time | +0.09% | +2.56% |
| Hub receiving | +7.13% | +7.75% |
| Hub user time | +7.80% | +11.23% |
| Hub kernel time | +4.86% | +3.11% |
| Both daemons | +4.15% | +5.39% |

The clean client's user cost rose in all six pairs in both runs.
Client egress packets per delivered GB changed by −0.01% in each
run. During profiling, time attributed to libc allocation and free
functions on the client rose by a median 0.171 CPU seconds/GB.
Symbols containing the Hub module and configuration paths on the
receiver rose by 0.407 CPU seconds/GB. Both rose in all six samples.
These are sampled instruction locations. Inlining, moved functions,
kernel activity and profiler overhead prevent assigning those changes
to specific source lines.

The two-case receipt from
`python3 tools/benchmark_100_10_single_stream.py --filter l3-quic-like --duration 6 --netem-seed 31248 --output <receipt>`
on the local release recorded 73.41/6.60 Mbit/s down/up for Hub and
71.39/7.21 for Common. Independent recomputation matched all 16
reported user and kernel costs. Both exceeded the 50/5 Mbit/s floors.
The workspace check ran concurrently on a different CPU set.

**Empty MUX experiment.** The archived source skipped the single-channel
Swift MUX. The committed Hub now copies a locally tagged frame into the
MUX even when it can be consumed immediately. We tested a separate
variant in a disposable copy of `d891655` with
[`Mux::offer_selected`](../crates/l2tunnel-mux/src/lib.rs) on an
empty queue. A refused handoff retained the normal tagged copy and
retry deadline. Busy queues and test traffic kept the existing path.

A preliminary offline probe compared the two policies on 16,000 inputs
per trace, at 1, 3 and 16 channels and 64, 1,500 and 9,216 bytes.
Admission decisions, tagged head tokens (channel, type, length and
last byte), queue byte totals and drops matched across nine traces
including refusals. In eight alternating million-packet trials on CPU
73, the 1,500-byte empty-queue case saved a median 111 ns per packet.
The synthetic consumer did no network I/O. This does not establish
wire equivalence, application throughput or exact delivery semantics.

The release variant passed all 107 tests selected by
`cargo test --offline --locked --release --lib -p l2tunnel-runtime -- hub::`.
We compared it with the clean release on the same Hub case used
above, at six seconds per direction without perf. All 24 trials
completed. The first series alternated order across all six seeds.
The second reversed each pair. Hashes of binaries and scripts were
identical between series. Values below are the median per-pair
changes from clean to variant.

| Metric | First six | Reversed six | All twelve |
| --- | ---: | ---: | ---: |
| Upload throughput | +3.45% | −3.19% | +1.19% |
| Client user CPU/GB uploading | −10.67% | −0.17% | −2.65% |
| Combined CPU/GB uploading | −2.19% | +0.71% | −0.35% |
| Download throughput | +2.00% | +3.05% | +2.00% |
| Server user CPU/GB downloading | −7.74% | −4.61% | −5.25% |
| Combined CPU/GB downloading | −1.89% | +0.19% | −1.73% |

All outliers are retained. At seed 41577 the first clean upload was
95.47 Mbit/s and the reverse-order clean upload was 628.38 Mbit/s.
The variant's download at that seed fell from 561.28 to 322.77 Mbit/s.
It lowered server user cost during download in 11 pairs but combined
upload cost in only six. Keep the current runtime. Further work should
separate per-packet admission costs from scheduling and receiver costs
at a fixed offered load before adding a second path. The measurement
changes in this commit leave the deployed queue and wire logic intact.

**Evidence.** Under `work/common-hub-migration-20261214/upload-profile/`
see `split.txt`, `sampler.py`, `categories.txt`, `hub-*.json`,
`live.json`, `verify.log`, `mux.rs`, `mux.log`, `candidate.diff`,
`candidate-tests.log`, `variant/`, `reverse/` and `combined.txt`.
All native trials used private mount and network namespaces with
a private `/run`. No namespace remained. Secure UDP, generic CLI and
Common carrier CLI loaded all 8, 9 and 11 pinned files respectively
in separate isolated Python interpreters. The focused suite passed
251 tests with five skips. The full `python3 tools/check.py` run
passed 3,301 Rust tests (six
ignored), 673 Python unit tests (five skipped) and 1,895 simulator
tests plus two subtests. See `focused.log` and `check.log`.

#### UDP listener accounting, 2026-12-14

**FIX-07 phases 1 and 4, MCSR-11.** A full worker queue used to discard
a datagram without a count. The [dispatcher](../crates/l2tunnel-runtime/src/hub/server/datagrams.rs)
now counts a full queue before copying any bytes. A missing or closed route
increments `rx_unknown_session`. Neither event identifies an authenticated
sender. Both stay separate from peer pipeline and host device drops.
A one-slot test fills one route, checks exactly one full-queue drop, serves
a neighbor and checks three stale or closed dispatches.

A [single list](../crates/l2tunnel-runtime/src/hub/udp_stats.rs) defines the
atomics, public snapshot, relaxed reads and names for standalone `status.udp`
and the [local listener registers](modules/meter-csr.md#hub-measurements).
Tests compare the register names with the catalog and check units, real
zeros and absence on clients, remote reads and servers without UDP.
The Rust snapshot has an additional public field. External exhaustive
literals need `rx_worker_queue_full` or a default tail. Peer messages and
admission policy are unchanged.

**Fixed load before this change.** We repeated the previous cost comparison
with a fixed `d891655` client and alternated archived and clean servers
(daemon SHA-256 prefixes `a0194a4edec2` and `be105f467739`). Linux TUN,
QUIC-like Swift FEC 1/4, 10% independent loss each way, no added delay,
CPUs 72–83. The six seeds were 31248, 48761, 91507, 153863, 41577 and
96621. Ten numbered 1,250-byte UDP payloads per millisecond offered
100 Mbit/s for six seconds per direction. The CPU interval included the
1.5-second receive grace period. All 24 completed directions delivered
60,000 payloads once and in order. One readiness ping and one sender
timed out in separate attempts. Repeats with the same limits succeeded.

The median paired change in server CPU seconds per delivered GB during
upload was +4.29% (−20.38% to +13.92%, higher in three pairs). The fixed
client changed by +2.12% and sent 0.02% more packets per GB. On download,
server cost increased by a median 6.71% and client cost by 1.00%.
This load does not establish a consistent receiver regression or settle
the earlier saturation results. Keep the current MUX path.

**Four-peer Linux trial after this change.** The updated daemon served
four QUIC-like Swift TUN clients for 30 seconds. We sent 120,000 numbered
1,000-byte packets to a peer capped at 3 Mbit/s. It received 10,668
before the observation ended and reported 106,888 transmit drops.
Pending data may remain at the cutoff. Each other peer received all
3,000 unique packets, returned every payload and reported zero drops.
All 150 concurrent pings returned. All 32 status samples took under
11 ms. The listener reported zero worker queue drops. The host device
reported zero backpressure drops and read or write errors. This
exercise covered outbound pressure. The deterministic dispatch test
covers inbound saturation.

**Linux regressions.** Both release builds included the same seven local
edits. The tracked Rust sources and Cargo inputs match from `85e92d9`
through `16a4abc`. The reference daemon and CLI hashes start with
`fe6b987e1819` and `17ca9a3dc1ae`. The working tree rebuild with
`cargo build --locked --offline --release -j 6 -p l2tunneld -p l2tunnelctl`
produced `e9f453494cf8` and `9845153c6fbe`. We ran privileged labs under
private network and mount namespaces with a private `/run`. The host
namespace inventories were empty before and after the runs.

- `tools/hub_netns_lab.py --apply --scenario all --lab-id lm14u` passed
  all four L2 and L3 scenarios.
- `sudo -n unshare --net --mount --fork --propagation private` wrapped
  `python3 tools/opengfw_lab.py --run-matrix --lab-prefix lm14uN --output-dir work/lm14uN --carriers <group>`.
  Six disjoint groups of six carriers each ran all eight rulesets.
  The classifier, definitions and all 288 verdicts matched `work/lm14s2`.
  There were 229 transfers, 59 policy blocks, zero cell errors and no
  remaining journals. All 120 Hub snapshots retained the prior 19 fields
  plus the new counter.
- `python3 tools/benchmark_protocol_matrix.py --output <directory>`
  passed 13/13 cases on each build after both initial attempts hit a
  TCP receiver timeout at 1500/1280. All five large DF probes had zero
  loss and all outer captures respected their limits on both repeats.
  `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output <receipt>`
  passed 16/16 cases on each build.

**Throughput.** The complete runs compared previous then updated on
CPUs 64–71 for Common and 72–83 for Hub. Other loads varied. We then
paired each case on the same CPU set in both orders. Common used a local
case selector retaining the original port and `run_cell`. Hub used
`--filter` and seeds 31248 and 48761 for lossy cases. All 52 Common
and 64 Hub individual trials completed. Values are median percentage
changes from the previous build.

| Measurement | Complete runs | Paired repeats |
| --- | ---: | ---: |
| Common TUN TCP | −18.20% | −2.97% |
| Common in-process download | −10.10% | −11.30% |
| Hub upload | −10.23% | +5.33% |
| Hub download | −7.11% | −1.79% |

The two Hub downloads down more than 10% in both orders ran again
at eight seconds per direction with the six seeds above. Legacy L2
QUIC at 10% loss changed by +3.02% (−18.71% to +25.99%). L3 QUIC-like
Swift at 10% loss changed by −1.84% (−14.87% to +18.60%).

Common TUN TCP changed by −13.75% when updated ran first and +2.74%
when it ran second. Three cases with repeated shortfalls ran on
three CPU sets each, two orders per set. The media-like receiver
timed out once per build in separate attempts. We excluded the
incomplete pair and its retry. Across the 17 completed pairs the
updated TUN TCP rate was lower 16 times, with a median change of
−6.07%. The in-process download median changed by −0.84%.

With three concurrent cases instead of nine and six seconds per TCP
transfer instead of 3.5, the median TUN TCP change was −1.53% across
11 completed pairs. One reference media-like receiver timed out.
The table shows the median paired changes in this last series. The
in-process test still used three seconds.

| Common carrier | Pairs | TUN TCP | In-process download |
| --- | ---: | ---: | ---: |
| Media-like | 3 | −5.98% | −3.31% |
| OpenVPN-like | 4 | +3.25% | +5.71% |
| TCP/TLS | 4 | −5.61% | −11.57% |

**Open.** Keep the performance comparison open for Common media-like
and TCP/TLS. These measurements do not isolate a cause. The Common
[four-stream meter](../tools/benchmark_protocol_matrix.py) can wait
separately for each receiver while the parent uses one ten-second
timeout. It also accepts a positive byte count without checking the
sender total. Share the [stream meter](../tools/benchmark_stream.py)
readiness, worker cleanup and byte checks while preserving concurrent
streams. Record partial transfers and compare matched releases again
before retiring an adapter.

**Checks and receipts.** `python3 tools/check.py` passed in the working
tree with serial Rust tests. There were 3,301 Rust passes and six
ignored, 673 Python unit passes and five skips, and 1,895 simulator
passes plus two subtests. An independent archive of `16a4abc` with
only this change's Rust files passed all four tests selected by
`cargo test --workspace --all-features --locked --offline --lib -- hub::server::datagrams:: service::hub_metrics:: catalog::tests::hub_meter_units_and_lane_boundaries`.
This is local Linux evidence. There was no native Windows, Android device
or GUI run.

See `work/common-hub-migration-20261214/fixed-load/` for `report.txt`,
`load.py`, `pressure-four.py`, `pressure-summary.txt`, `hub-attachments.json`,
`gfw-summary.txt`, `speed-summary.txt`, `paired-summary.txt`,
`focus-summary.txt`, `common-paired-summary.txt`,
`common-focus-complete.txt`, `common-light-summary.txt`, the individual
attempt logs, hashes, `check.log` and `clean-tests.log`.

#### Swift receive pressure and four-stream measurements, 2026-12-14

**FIX-07 phases 1 and 4.** The earlier TCP receiver timeouts included
real session failures. Two of six seven-second media-like trials on the
previous Linux release ended with both processes alive and both services
reporting `invalid_data`. The server stopped about 4.6 seconds before the
client. The existing `L2TUNNEL_TRACE_FAILURE=1` diagnostic identified
`Swift(Codec(Malformed))` on the server, followed by control retry
exhaustion on the client. Eight ten-second trials passed and one of
twelve fifteen-second trials failed with this sequence.

A disposable archive of `dd56fd7` with the seven local edits added only
file and line information to Swift's internal malformed errors. In two
of twelve fifteen-second trials the server identified the same
stream bound check at
`dd56fd7:crates/l2tunnel-swift/src/receiver.rs:763`. The newly contiguous
run would have exceeded the ordered stream bound. This build used
16 codegen units without LTO. The timing is diagnostic only.

**Correction.** A valid sender could spend credit already granted while
the local application stopped reading. The receiver now holds the
entire run in existing source slots. It leaves the stream, history floor
and ACK base unchanged. Local delivery restarts unpacking once there is
room for a full source window. A frozen feedback block can complete
without clearing the fresh ACK. The [bounds](modules/swift.md#bounds-and-failure-behavior)
and wire format are unchanged. This applies to the Swift engine shared
by Common and Hub. It does not implement new TCP or session credit.

Two [reserved receiver tests](../crates/l2tunnel-swift/src/receiver_storage_tests.rs)
that previously expected terminal rejection now require exact recovery.
Both failed with `Malformed` before the fix. The tests still require
atomic admission and identical allocation pools. They also check delayed
feedback completion, a duplicate, a gap filled out of order and delivery
without further network input. A third test covers a partial packet,
an entire held source window on both receiver types and rejection of
one source beyond that window.

**Measurement.** The [Common matrix](../tools/benchmark_protocol_matrix.py)
now uses [the same TCP workers and namespace owner](../tools/benchmark_stream.py)
as the Hub and asymmetric labs. The single-stream default remains.
The matrix opens four TCP connections before starting the senders.
Each endpoint has one drain deadline across its streams. Successful
results require positive matching counts per client TCP port. Throughput
uses the first received bytes through the final EOF. Previously the
denominator came from the sender, so compare both binaries with the new
meter. The tool preserves partial counts and errors, continues after a
transfer failure and returns failure for an incomplete case. Readiness,
ping, the in-process download and the five applicable DF and capture
checks also matter. `--case` retains the original case's port.

The first full run of the new meter sampled failures after stopping
the client. A TLS server reported EOF during cleanup. The corrected
meter samples terminal errors before teardown. Both behaviors are
covered by a regression test. The controls below use the corrected
meter and original plan. Diagnostic attempts and earlier results stay
separate.

**Local Linux comparisons.** Both builds included the same seven existing
edits. The daemon and CLI SHA-256 prefixes on `dd56fd7` were
`e9f453494cf8` and `9845153c6fbe`. Rebuilding with
`cargo build --offline --locked --release -j 8 -p l2tunneld -p l2tunnelctl`
produced `d6d9fa3f54a7` and `d3a8a8278991`. Each lab ran under
`sudo -n unshare --net --mount --fork --propagation private` with private
`/run`. Commands below omit that wrapper where the tool requires one.

- `python3 tools/benchmark_protocol_matrix.py --output <fresh-directory>`
  passed 11/13 before and 13/13 after. Both earlier failures reported
  Swift malformed data, on UDP QUIC-like and media-like. All five
  oversized cases on the rebuild passed DF and outer-IP size checks.
- With `--duration 15 --case <case>`, twelve media-like, six QUIC-like
  and six 1500-over-1280 runs passed 21/24 before and 24/24 after. The
  controls lost two media-like sessions to Swift malformed data and one
  QUIC-like trial to TCP listener readiness. In the sequential batches,
  median TUN and in-process changes were −20.20% and −16.55% across
  eleven matched standard cases, and −25.17% and −36.20% across 21
  matched pressure runs. Other builds and labs were active.
- Six orders of three releases at `--duration 6` on each of media-like,
  TCP/TLS and OpenVPN-like gave 16/18 on the earlier `fe6b987e1819`,
  16/18 on `dd56fd7` and 18/18 after. The earliest build lost two
  TCP/TLS sessions. The immediate control lost one media-like session
  to control retry exhaustion and one OpenVPN-like session to a lifetime
  cap. Only matched successes contribute to the medians below.
- For longer alternating runs the first attempt stopped two series
  on a 30-second veth creation timeout and a ten-second capture read
  timeout. The 17 completed receipts include three Swift malformed
  failures and one liveness failure on the control. Retain these
  separately. A fresh series repeated all three profiles with six
  before/after pairs per profile, reversing order on alternate pairs.
  The control passed 14/18 with four Swift malformed failures. The
  rebuild passed 18/18. Across the four complete series that gives
  62/73 before (eight Swift malformed failures) and 73/73 after.
  These are repeated local trials. The interrupted series is excluded.

Median percentage changes from `dd56fd7` using the same meter, CPU
assignments within a pair and unchanged deadlines follow.

| Common profile | Seconds | Matched pairs | TUN TCP | In-process download |
| --- | ---: | ---: | ---: | ---: |
| TCP/TLS | 6 | 6 | +3.33% | −2.13% |
| UDP media-like | 6 | 5 | −0.95% | −10.46% |
| UDP OpenVPN-like | 6 | 5 | +9.15% | −2.19% |
| UDP media-like | 15 | 6 | +4.21% | +4.07% |
| UDP QUIC-like | 15 | 4 | +13.37% | +13.98% |
| 1500 over 1280 | 15 | 4 | +2.92% | −13.91% |

The in-process download slowed in all four matched 1500-over-1280
runs, by 8.86% to 18.84%. The short TCP/TLS TUN comparisons range from −75.55% to
+11.86%.
The data support recovery from a specific valid receiver stall. They
leave throughput, other timeout causes and the effects of host load
open. Repeat the affected pairs with a quiet host before attributing
changes to either the receiver or the listener.

**Hub and classification.**

- `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output <receipt>`
  passed 16/16 before. On the rebuild, 15 passed and the legacy L3
  QUIC 70 ms case timed out during kernel seed setup before measurement.
  The full repeat passed 16/16. Recomputed rates gave median upload
  and download changes of +0.68% and +4.24%. Individual results varied,
  including −50.91% download on L3 QUIC-like at 70 ms and 10% loss.
- `python3 tools/hub_netns_lab.py --apply --scenario all --lab-id lm14w`
  passed all four Linux attachments. In a separate 30-second four-peer
  TUN trial the saturated peer logged 106,890 TX drops. All three
  others delivered and echoed 3,000 packets each without duplicates
  or peer drops. All 150 pings returned. Across 32 observations the
  UDP worker queue reported zero full drops.
- `python3 tools/opengfw_lab.py --run-matrix --carriers <group> --lab-prefix <id> --output-dir work/<id>`
  ran six groups of 48 cells in `work/lm14w0` through `work/lm14w5`.
  All commands exited zero, yet seven cells had ping timeouts and
  one of those reported FAILED. We repeated all eight rulesets for
  each of the six affected carriers in `work/lm14x0` through
  `work/lm14x2`. The 240 unaffected cells plus 48 repeats matched
  all prior verdicts, with 229 SURVIVED, 59 expected BLOCKED, zero
  FAILED and zero cell errors. All 36 observation cases passed.
  All 120 Hub snapshots were complete. The host namespace inventory
  was empty before and after the labs.

**Checks.** `python3 tools/check.py` passed with serial Rust tests,
3,302 Rust passes and six ignored, 678 Python unit passes and five
skips, and 1,895 simulator passes plus two subtests. After adding two
more meter tests, `python3 -m unittest tools.test_benchmark_stream tools.test_path_bundle_netns_observe -v`
passed 25/25. A clean archive of `dd56fd7` with only the receiver and
its tests changed passed 142/142 in
`cargo test --offline --locked -p l2tunnel-swift --lib`. No native
device qualification or release matrix was performed.

Local receipts under `work/common-hub-migration-20261214/four-stream/`
include `red.log`, `probe1/`, `summary.txt`, `paired-summary.txt`,
`alt-repeat-summary.txt`, `hub-repeat-summary.txt`, `hub-attachments.json`,
`pressure-summary.txt`, `gfw-initial.txt`, `gfw-selected.txt`,
`check.log`, `focused.log`, `swift-clean.log`, hashes and attempt logs.

#### Shared speed lab setup and timeout receipts, 2026-12-14

**FIX-07 phases 1 and 4.** Two focused tests reproduced the missing
receipt on network setup timeout in Common and Hub. Each speed tool
now records operational errors against the selected case, including
setup and cleanup. A Common credential failure marks every selected
case failed without starting the network. A capture failure preserves
completed TCP measurements and diagnostics. It cannot pass the case.
A listener startup timeout is distinct from an early worker exit.
Normal lab and measurement deadlines remain unchanged. A process killed
before the final report or an unwritable output path can still prevent
receipt creation.

[Shared setup](../tools/benchmark_setup.py) now owns credential
generation, Common plan tuning, carrier arguments, Hub provisioning
and failure recording. The [Common matrix](../tools/benchmark_protocol_matrix.py),
[Hub suite](../tools/benchmark_hub_speed.py) and
[asymmetric suite](../tools/benchmark_100_10_single_stream.py) retain
their port assignments, traffic profiles, policies and success criteria.
The asymmetric suite covers seven TUN carriers each for Hub and Common,
and three Hub TAP carriers. Only that suite requests raw TCP capsules
and the more tolerant OpenVPN-like settings.

A local comparison with `005f27b` matched all 13, 16 and 17 case setups.
It used the real Common plan tuner, mock Hub input files, launch
arguments compared by option, and recorded namespace commands. It
did not start the daemons. The separate Linux runs below used the
unchanged `d6d9fa3f54a7` daemon and `d3a8a8278991` CLI, private network
and mount namespaces and a private `/run`.

**Capture and fault checks.** The [existing pcap reader](../tools/common_native_outer_tcp.py)
checks the record bound before reading its payload. The Common matrix
reads one IPv4 header at a time, checks its length against the wire
extent and keeps the count and maximum. The TCP analyzer keeps its
40-byte minimum. With 32,000 valid little-endian microsecond records
and 32,000 big-endian nanosecond records the new reader matched the
old text parser on count and maximum. The old regular expression
skipped lines annotated by tcpdump for a bad IP checksum. The new
measurement checks size and framing only.

A separate three-case test injected a veth creation timeout after
creating both namespaces and a capture timeout after a live transfer.
It exited one, retained both errors and the second case's 46,826,896
received bytes, then passed the third case. The private namespace
list was empty on exit.

**Serial performance comparison.** Before testing the new setup,
we froze the original `005f27b` meter on both releases. Six alternating
pairs per profile ran serially on CPUs 132–143, with no other project
labs or builds started by this comparison. The shared host remained
busy. One-minute load averages ranged from 77.33 to 82.34. Median
paired changes are relative to the `dd56fd7` daemon. Only complete
pairs contribute.

| Common profile | Seconds | Before | After | Pairs | TUN TCP | In-process download |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1500 over 1280 | 15 | 5/6 | 6/6 | 5 | −26.62% | −14.94% |
| UDP media-like | 6 | 4/6 | 5/6 | 3 | +5.95% | −6.78% |
| TCP/TLS | 6 | 6/6 | 6/6 | 6 | −0.33% | +7.81% |

All three earlier failures reported Swift malformed data. The newer
build lost one media-like trial at TCP listener readiness. The frozen
meter cannot distinguish timeout from early exit. The 1500-over-1280
in-process decline recurred in the median, with three declines and two
increases. Keep the performance comparison open. A useful next check
is to count receiver stalls and time spent holding acknowledgements
in a diagnostic build alongside an unchanged control.

**Linux regressions after consolidation.**

- `python3 tools/benchmark_protocol_matrix.py --output <directory>`
  passed 13/13. Independent recomputation checked the four overlapping
  streams, counts, timing and all five oversized DF and capture checks.
- `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output <receipt>`
  passed 16/16. All 32 direction rates recomputed from the receipts.
- `python3 tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248 --output <receipt>`
  completed 34 transfers. All 17 uploads met 5 Mbit/s. Only 15 downloads
  met 50 Mbit/s. Hub L3 QUIC-like measured 40.07 and Hub L2 QUIC
  measured 29.06 Mbit/s. The suite exited one. All 50 seeded transfers
  across the two suites had the expected directional seeds, advancing
  sample times and unchanged daemon identities.

We repeated the two misses with the original and current scripts,
the same binaries, six seconds per direction and seed 31248.
`--filter hub-l3-quic-like` selected one case and
`--filter hub-l2-quic` selected both QUIC and QUIC-like. The two
groups ran on separate CPU sets (184–195 and 96–107) with order
reversed for the second pair. The first control receipts were retained
when an output filter interrupted the wrapper. All twelve case results
passed. L3 QUIC-like downloaded at 67.86 and 74.01 Mbit/s before,
70.26 and 74.57 after. L2 QUIC measured 67.31 and 66.83 before,
53.98 and 56.46 after.

A second L2 comparison ran on the original CPUs 72–83 with the other
network labs idle. All eight cases passed. L2 QUIC measured 64.04
and 56.83 Mbit/s before, 66.07 and 59.78 after. The change reversed
direction. The trials do not establish a causal effect of the harness.
Keep the full 15/17 run and the repeats separate. The host namespace
inventory was empty before and after the labs.

**Local checks.** `python3 tools/check.py` passed with serial Rust
execution. It reported 3,302 Rust passes and six ignored, 688 Python
unit passes and five skips, and 1,895 simulator passes plus two
subtests. In an archive of `005f27b` with only the tooling patch,
`python3 -m unittest tools.test_benchmark_stream tools.test_common_native_outer_tcp tools.test_path_bundle_netns_observe -v`
passed 37/37 and all three scripts loaded with `--help`. The change
removed 272 net lines from the tools excluding tests. It changed no
Rust runtime or wire code. No new device, OpenGFW or release
qualification was run for this tooling change.

Local evidence under `work/common-hub-migration-20261214/matrix-receipts/`
includes `red.log`, `parity.py`, `parity.log`, `capture-valid.txt`,
`fault/`, `serial-report.txt`, `verify.txt`, `repeat-verify.txt`,
`isolated-verify.txt`, `check.log`, `clean-tests.log`, hashes and
individual run logs and receipts.

#### Swift feedback assembly and receiver stalls, 2026-12-14

**Receiver traces.** Six orders of the saved release and a diagnostic
build of `56ee676` with logging on and off ran
`--case mtu_1500_over_1280 --duration 15` on CPUs 132–143. Diagnostics
used no LTO and 16 codegen units. After a reader saw a partial log line,
we retained the attempt and repeated that order with parsing after shutdown.

Both observed holds occurred in the fastest traced TUN upload
(366.01 Mbit/s). The server waited 52.91 and 46.52 ms for local reads,
advanced 379 and 295 sources in 0.27 and 0.17 ms, then took 3.04 and
1.95 ms to confirm local carrier acceptance. The probe did not time
peer receipt. No hold occurred during the six traced downloads.
Median download was 391.23 Mbit/s with logging, 397.74 without and
402.33 on the saved release. Leave the receive limits unchanged.

**Feedback assembly.** The [receiver](../crates/l2tunnel-swift/src/receiver.rs)
selects offsets and the next cursor together. The [engine](../crates/l2tunnel-swift/src/records.rs)
appends an admitted block directly to the body. Direct and buffered
output share confirmation. The [boundary test](../crates/l2tunnel-swift/src/records/bounded_feedback_tests.rs)
covers a 139-byte allowance for a 140-byte block, another channel
that fits, gap arrival during retry, exact bytes and stable allocation.

A local release driver compared 700 turns each of bounded and legacy
output with 1, 4 and 16 channels. All 4,200 lines of opportunities and
emissions matched (`cmp`, 2,721,072 bytes). Engine size on x86-64 fell
from 1,720 to 1,696 bytes and reserved heap capacity fell by 140 bytes per engine.
Eight alternating pairs on CPU 201 timed 30,000 duplicate-source and
direct-feedback iterations with a 4,096-source window. Median iteration
time fell from 435 to 322 ns with only the newest source present and
from 11,134 to 5,567 ns with all except the oldest present. These are
synthetic loop timings. End-to-end rates varied across runs.

**Measurement correction.** The [Common meter](../tools/benchmark_protocol_matrix.py)
accepted all nine [invalid fixtures](../tools/test_benchmark_stream.py),
including a failed download with positive progress. It now checks tuning
and test command success, retains the test result and requires a completed
three-second, four-stream download. The [service](../crates/l2tunnel-tunnel-test/src/lib.rs)
computes the rate in whole microseconds. The CLI reports elapsed
milliseconds. Independent enumeration of possible microsecond values
agreed with the rate check in 10,062 trials. Older receipts lack the
fields to verify this retrospectively.

**Linux runs.** Both builds included the seven prior edits.
`cargo build --release --offline --locked -j 16 -p l2tunneld -p l2tunnelctl`
produced SHA-256 prefixes `57228582313f` and `390f168fd20a`, following
`d6d9fa3f54a7` and `d3a8a8278991`. The following tools ran under
`python3` with fresh outputs in isolated network and mount namespaces.

| Tool | Result |
| --- | --- |
| `tools/benchmark_protocol_matrix.py` | 13/13. All per-port byte counts and download rates verified. All five oversized cases passed DF and outer-size checks. |
| `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248` | 16/16 transferred in both directions. |
| `tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248` | 16/17 at 100/10 Mbit/s, 70 ms RTT and 10% loss each way. Common QUIC downloaded at 41.80 against a 50 Mbit/s floor. Upload passed at 7.26 Mbit/s. |
| `tools/opengfw_lab.py --run-matrix --carriers <subset>` | Six groups of 48 matched all prior verdicts. 229 survived, 59 blocked by policy, zero failures or cell errors, 36 observation passes and 120 complete Hub snapshots. |

**Common comparisons.** Four baseline controls passed. Four balanced
orders of all daemon pairings on CPUs 216–227 passed 15/16 on the
15-second 1500-over-1280 case, including 8/8 mixed-version trials.
Four alternating pairs each for QUIC, raw packet, TCP/TLS and UDP
TLS-like at 3.5 seconds passed 31/32. QUIC upload medians were 63.01
and 60.22 Mbit/s before and after, much closer than the initial
102.88 and 64.57.

Both failures used two new endpoints. A 1500-over-1280 server exhausted
control retries for source 76. The CLI exited 1 with partial progress
of 92,985,763 bit/s after eight seconds. The meter rejected it.
A raw-packet client on separate CPUs lost its liveness challenge.
The two download attempts started 230 ms apart. Their overlap does
not establish a common cause.

All eight serial repeats passed with other namespace labs idle.
For the two 1500-over-1280 pairs on CPUs 216–227 the new build had
lower download rates in both runs (median paired change −13.81%).
Four more pairs on the original CPUs 132–143 all passed. Download
medians moved from 338.75 to 373.43 Mbit/s, with paired changes
ranging from −15.16% to +22.95%. Neither the failure nor the slowdown
reproduced consistently.

**Asymmetric repeats.** All eight Common QUIC repeats passed. The same
filter selected QUIC-like, which passed 7/8 with one old-build ping
setup timeout. The two Hub filters `hub-l2-quic` and `hub-l3-quic-like`
selected three cases including L2 QUIC-like. All 24 trials passed,
including six mixed-version cases. Across three trials per same-version
pair, median L2 QUIC downloads moved from 60.64 to 55.12 Mbit/s and
L3 QUIC-like from 73.29 to 74.41. Repeats do not replace the full run.

**Hub WAN comparison.** The first wrapper stopped after two successful
cases because it looked for a summary line absent from the Hub tool.
The complete repeat used the per-case results. At 70 ms RTT and 10%
loss per direction on CPUs 180–191, four matched Hub v2 QUIC pairs
showed lower download rates on the new build in every pair. Median
download changed from 62.47 to 36.88 Mbit/s. Four legacy pairs ran
alongside on other CPUs and varied widely. With the starting order
reversed and no concurrent legacy runs, eight more v2 pairs had
medians of 42.91 and 41.91 Mbit/s. Median paired change moved from
−34.29% to +8.64%, with the latter pairs spanning −65.58% to +52.63%.
The shared host and short trials do not establish a stable direction.
Keep the performance investigation open.

**Checks and scope.** An archive of `56ee676` plus only this source
and test patch passed 143 Swift library tests and all 38 tests from
`python3 -m unittest tools.test_benchmark_stream tools.test_common_native_outer_tcp tools.test_path_bundle_netns_observe -v`.
The working tree passed 145 Swift tests. The first full check started
before the meter edit. Two later workspace runs failed the elapsed-time
upper bound in the OpenVPN final-ACK-loss test. The same test binary
passed three standalone repeats. No deadline or assertion was changed.
The final `python3 tools/check.py` run passed with serial Rust tests
(3,303 passed, six ignored), 689 Python unit tests passed and five
skipped, and 1,895 simulator tests plus two subtests passed. A separate
50 ms wake-up monitor observed intervals as long as 2,877 ms during
that passing run. This does not establish what happened on the failed
runs. Private namespace checks and the final host inventory were empty.

The local directory `work/common-hub-migration-20261214/swift-stalls/`
holds the source, tool and binary hashes, `inject.py`, `trace-summary.txt`,
`golden/`, `micro.txt`, `partial-red.log`, `rates.py`, `verify.txt`,
`gfw-summary.txt`, `post.txt`, individual receipts and check logs.
OpenGFW receipts are under `work/lm14y0` through `work/lm14y5`.
No device or release qualification was attempted.

#### OpenVPN close deadlines and loss observation, 2026-12-14

**FIX-07, MOD-OVPNRT-09 and MOD-OVPNRT-09A.** The [test wire](../crates/l2tunnel-openvpn/src/test_wire.rs)
tracked dropped close ACKs in both the path and a second global map
keyed by socket address. Two successive plans at the same address left
their observers reporting 0 and 0 despite dropping one and two ACKs.
The regression now reads 1 and 2. A single installation function returns
the existing path observer to the single-lane and paired tests. The
bounded pending-plan registry remains. The separate drop registry and
redundant per-path counter are gone.

The [persistent loss regression](../crates/l2tunnel-openvpn/src/tests.rs)
keeps real UDP and TLS setup. After setup, the test runtime advances
Tokio time while idle and records each endpoint's completion separately.
Both endpoints must return `IncompleteClose` at the original deadline
or within the following 2 ms driver poll interval. The fixture still
requires multiple server ACK drops. One and three losses still require
clean close in real time.

Temporary archives of `0b5601b` ran the following probes with the
original and updated tests. These injections stayed outside the worktree.

| Probe | Original | Updated |
| --- | --- | --- |
| Block the executor for 1.2 s after 80 ms of close | Failed the wall-time limit at 1.284 s | Passed at 160 ms and 5.001 s of Tokio time |
| Halve just the client owner's timeout | Failed on the peer's error | Rejected the early client at 81 ms |
| Delay returning close by 20 ms | Passed both profiles | Rejected late completion |

The stall reproduces the earlier assertion failure. The historical runs
lack the scheduling trace needed to establish their cause. This test
checks timer behavior and cannot guarantee host scheduling latency.

**Verification.** On Linux the two focused regressions passed together
in 100/100 runs with two test threads. An archive of `0b5601b` with
only the three test files changed passed 66/66 under
`cargo test --offline --locked -p l2tunnel-openvpn --lib`. With the seven
existing workspace edits retained, `python3 tools/check.py` passed
3,304 Rust tests (six ignored), 689 Python unit tests (five skipped)
and 1,895 simulator tests plus two subtests. No production source,
wire behavior or timeout setting changed.

**Separate Common timing experiment.** To investigate the two
[overlapping failures](#swift-feedback-assembly-and-receiver-stalls-2026-12-14),
the local Linux harness reused the previous release binaries and meter
without modification. It ran `mtu_1500_over_1280` and `raw_packet_arq`
serially on CPUs 144–155 with 3.5 seconds of TUN traffic, then the
three-second download. At about 1.9 seconds into the download command
the harness paused verified child processes inside the private lab.
Each case passed two controls and joint pauses of 1,200, 2,877 (twice)
and 4,500 ms. In the longest pauses the tests reported 6,618 and
6,780 ms elapsed, respectively. Both downloads completed.

A 2,877 ms pause on one endpoint passed all four combinations of
carrier and side. At 4,500 ms, raw packet exhausted whole-message
retries for source 28 on the opposite endpoint in both trials.
Both 1500-over-1280 downloads finished. One case failed its separate
three-second capture shutdown limit.

Keeping the original CPU sets and TUN durations (15 seconds on CPUs
216–227 and 3.5 seconds on CPUs 60–71), all four one-sided 4,500 ms
pauses exhausted control retries. Pausing the 1500-over-1280 client
reproduced the server's source 76 error and the failed eight-second
download. The raw-packet client pause produced a server source 28
failure and a [Ping/Pong ticket expiry](../crates/l2tunnel-runtime/src/secure_udp/control.rs).
That differs from the earlier [session challenge expiry](../crates/l2tunnel-runtime/src/secure_udp/transport/session_control.rs).

The [benchmark plan](../clients/android/app/src/main/res/raw/default_common_plan.json)
uses a one-second ping interval and a five-second Pong deadline.
In four final raw-packet trials, the server paused for 6.6 seconds
about 250 ms into the download command. Suspending both endpoints
together twice led to two failed eight-second downloads without a
recorded terminal daemon error. Pausing the client 1.4 seconds later
left it running long enough to issue a challenge, then suspended it
for about 5.21 seconds. Both staggered trials reproduced the exact
client error `authenticated liveness challenge expired`.

These deliberate interruptions reproduce both original failure signatures.
The historical receipts cannot establish that either daemon was
descheduled then. Keep the protocol deadlines intact. Capture per-endpoint
scheduling gaps and outstanding deadlines on any unforced recurrence.
All namespace inventories were empty after the runs.

Local evidence under `work/common-hub-migration-20261214/openvpn-close/`
includes `red.log`, `repeat.log`, `clean.log`, the old and new probe logs,
`check.log`, hashes, the four lab scripts, receipts and verified reports
for `stalls`, `single`, `matched` and `offset`. No platform or release
qualification is implied.

#### TCP stream timing and rate thresholds, 2026-12-14

**FIX-07, phases 1 and 4.** The Common and Hub speed tools now use
[one daemon startup sequence](../tools/benchmark_stream.py) with the
existing per-lab delays, namespaces and tracing options. Hub and the
100/10 matrix share [per-direction recording](../tools/benchmark_setup.py).
Single-stream receipts now retain endpoint ports, counts and clock
readings like the four-stream Common runs. A failed worker transfer
with endpoint results keeps those observations under `failed_transfer`
without publishing a rate for the failed direction.

Worker timestamps use the same Linux monotonic clock. Each sender must
run for the requested duration. Requested send windows must overlap
even if a blocked write or shutdown returns late. First receive cannot
precede the sender and EOF cannot precede the scheduled end. EOF can
precede the return from shutdown. Goodput still uses the interval from
the first received byte through the last EOF across all flows.

The [asymmetric matrix](../tools/benchmark_100_10_single_stream.py)
compares the ratio of delivered bytes to elapsed nanoseconds against
the exact 50% floor before rounding. At one second, 6,249,999 and
624,999 bytes display as 50.00 and 5.00 Mbit/s. Both were incorrectly
accepted. The [tests](../tools/test_benchmark_stream.py) reject both and
accept the exact boundaries. Recomputing 68 transfers from the prior
two full asymmetric runs changed no historical decisions.

**Local Linux measurements.** The daemon and CLI were unchanged
(`57228582313f` and `390f168fd20a`). Private namespace runs used
fresh outputs. We independently checked per-port totals, send windows,
receiver intervals, CLI download reports, seeded process identities
and CPU counter arithmetic.

- `python3 tools/benchmark_protocol_matrix.py --output <directory>`
  passed 13/13 including all five oversized cases and outer captures.
- `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output <file>`
  passed 16/16. That suite checks positive delivery in both directions.
- `python3 tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248 --output <file>`
  completed all 34 transfers and passed 10/17. The misses were Hub
  L3 TLS-like, OpenVPN-like, QUIC and TCP, and Common QUIC-like,
  OpenVPN-like and QUIC. Hub OpenVPN-like downloaded at 27.39 Mbit/s
  with 6.37 seconds between sender shutdown and receiver EOF. The
  same bytes over the sender interval give 54.74 Mbit/s. Common QUIC
  measured 46.21 at the receiver and 48.94 over the sender interval,
  so removing the drain alone would still leave it below 50.

Repeating the seven misses twice at the same settings passed 11/14.
Hub TCP upload, Common OpenVPN-like download and Common QUIC
download each missed once. The filters also selected two Hub QUIC-like
controls, which passed. We separately alternated the old, updated,
updated and old tools on CPUs 132–143. Both updated runs of Hub
TLS-like and Common QUIC-like passed. The older tools showed one
ping setup timeout and a 6.01 Mbit/s Common QUIC-like download.
These short repeats do not isolate a tool effect or replace the full
matrix result. All private and host namespace checks were empty.

**Duration comparison.** The same daemons ran short and 12-second
trials at seeds 31248, 48761, 91507 and 153863 with the starting order
alternated. The scheduled delay was 35 ms each way with 10% loss.
The Common filter `p2p-l3-quic` also selects QUIC-like. QUIC passed
2/8, QUIC-like 6/8. One short QUIC run timed out at ping setup.
Another timed out during upload after sending 3,638,856 and receiving
2,465,944 bytes. Both rows were retained without an upload rate.
Across available QUIC downloads the short and long medians were 40.09
and 38.36 Mbit/s. At seed 31248 the long transfer measured 42.66 at
the receiver and 43.76 over the sender interval. Longer runs do not
consistently recover the floor. The separate uncapped Hub QUIC v2 WAN
case passed 8/8, with four- and twelve-second download medians of
44.34 and 45.29 Mbit/s.

**Hub queue sensitivity.** The unshaped Hub lab uses a 1,000-packet
netem queue. In a temporary copy we changed only its limit and the
corresponding readback requirement to 8,192. The first temporary copy
lacked the CPU helper and was discarded from comparison. The second
used identical verified binaries, four-second runs on CPUs 156–167,
`--filter l3-quic-v2-70ms-10pct`, the four seeds above plus 41577
and 7318, alternating which size ran first.

Five of six pairs completed both setups. In those five, median download
rose from 33.81 to 194.21 Mbit/s. Median server qdisc drop share fell
from 29.57% to 9.97% and median time from sender shutdown to receiver
EOF fell from 605 to 114 ms. Drop share is the change in drops divided
by the combined change in packets and drops, from the seeded snapshots.
This includes all traffic on the interface. The counts do not distinguish
random loss from a full queue. The sixth standard run timed out at
ping setup. Repeating that pair alone reversed the throughput result
(60.53 versus 36.14 Mbit/s), while the drop share still fell from
38.01% to 10.08%. Upload changes also varied. Keep lab defaults
unchanged and report queue size when comparing results. The separate
rate-limited 100/10 lab already uses a 40,000-packet queue.

**Scope.** Other checks and labs ran on this shared Linux host.
`python3 tools/check.py` passed 3,304 Rust tests (six ignored), 693
Python unit tests (five skipped) and 1,895 simulator tests plus two
subtests. A clean archive of `739a42d` plus only the tooling patch
passed 42 focused tests and 12 repeats of the one- and four-stream
loopback tests in both directions. No runtime, release or device
qualification changed. Local evidence in
`work/common-hub-migration-20261214/stream-intervals/` includes
`red.log`, `check.log`, `historic.txt`, `verify.py`, `additional.py`,
`queue-pairs/edits.diff`, input hashes and the individual receipts.

#### Common authentication and admission, 2026-12-14

**FIX-07, phase 4.** Plain UDP and the three outer-bound Common paths
now use the same [client offer and server judgment](../crates/l2tunnel-client-core/src/secure_udp/live_tuning.rs).
Only initiators derive a proposal. An outer-bound client moves the catalog
after Noise instead of cloning it. A responder starts empty and records
only a peer proposal that passes decoding, limits, runtime and memory
checks. CLI parsing already excludes client choices on a server. This
also prevents a locally supplied client policy from seeding an outer-bound
responder's catalog when its peer sends no offer.

The [Common owner](../crates/l2tunnel-client-core/src/service/owner/common.rs)
shares one typed result with the device and proxy paths. After the owner
locks its admission slot, the helper checks the original deadline and
installs a fresh quarantine only if construction succeeds. The guard
lives through acceptance. The individual carriers retain socket setup,
proof binding, connect/accept calls, cancellation and device ordering.
This removes three local result definitions and the redundant client
catalog copies.
A comparison of nonblank, trimmed code lines excluding line comments
still finds a 33-line matching run across acceptance and member setup
(previously 31). Keep the transport-specific calls visible. Common proxy
frame initialization and observation remain separate cleanup candidates.

**Checks.** From `4df7b48`, the original focused client-core selection
passed 80 tests. The final patch alone in a clean archive passed 82
(`cargo test --locked --offline --all-features -p l2tunnel-client-core --lib -- live_tuning secure_udp::transaction service::owner::common`).
Coverage includes paused-time lock expiry, failed and successful
replacement, guard lifetime, proposal bytes and root, absent policy and
exact refusal reasons. Windows x64 GNU and Android ARM64 passed
`cargo check --all-features -p l2tunnel-client-core` for the same
production sources. No device runs.
`python3 tools/check.py` passed 3,306 Rust tests
(six ignored), 693 Python unit tests (five skipped) and 1,895 simulator
tests plus two subtests.

**Linux labs.** The local release build included the seven pre-existing
runtime and Swift edits, preserved separately. The post-build source hash
check flagged two test-only assertion edits for Clippy. The production
bytes matched before the labs. `cargo build --release --offline --locked
-p l2tunneld -p l2tunnelctl` produced daemon `387a91370225` and CLI
`abd8bc8bab3e`. The isolated OpenGFW matrix (`tools/opengfw_lab.py
--run-matrix`, six groups, `work/lm14z0` through `work/lm14z5`) matched
all 288 previous outcomes. 229 survived and 59 were blocked, with no
cell errors. All 36 observation-only cases survived.

* `tools/benchmark_protocol_matrix.py` passed 13/13. Both the four-stream
  TCP and tunnel-test rates exceeded the prior `stream-intervals` sample
  in all cases. Shared-host measurements cannot establish a speedup.
* `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
  passed 16/16. The three 70 ms, 10% loss downloads were lower than
  the previous sample. Two alternating runs per binary
  (new, old, old, new) showed overlapping download ranges in all three
  cases. Legacy QUIC uploads were lower in both new runs (5.81 and
  5.14 Mbit/s versus 7.05 and 7.20).
* `tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248`
  passed 16/17. Hub TAP QUIC upload reached 4.91 Mbit/s against the
  5 Mbit/s floor. In two matched repeats (old, new, new, old) both
  new uploads passed at 5.77 and 6.61 Mbit/s. One new download missed
  at 43.93 Mbit/s and the other reached 64.83. Both previous-binary
  repeats passed in both directions. The QUIC-like TAP controls passed
  all four times. This small sample cannot establish the cause.

No leaked namespaces. The first archived comparisons lacked process
observation imports. The matched trials used verified copies of both
helpers. Preserve the initial misses and keep performance qualification
open. Receipts, patches, checksums and independent validation scripts are
under `work/common-hub-migration-20261214/common-auth/`. No release cut.

#### Common proxy setup and observation, 2026-12-14

**Phase 4, FIX-07.** The [proxy session](../crates/l2tunnel-client-core/src/service/owner/proxy/session.rs)
now builds the initial status, forwards driver observations and publishes
completion once for UDP, maintained TLS/QUIC and raw carriers. Across the
three owners, each operation went from three implementations to one.
UDP and maintained paths share fixed/measured policy validation and
channel creation. The selected configuration is cloned only when moving
it into the driver. UDP still validates before authentication, maintained
after binding its outer proof, and raw still refuses measured operation.
The five typed runtime entry points, attachment order, deadlines and
single driver ownership remain. No wire or API schema change.

**Tests.** `cargo test --all-features --locked --offline --lib -p l2tunnel-client-core -- proxy_common`
passed 20/20 before and after, including the [expanded assertions](../crates/l2tunnel-client-core/src/service/tests/proxy_common_maintained.rs)
for configuration, policy, cover, carrier and both addresses. A clean
`d2ed33b` archive with only this patch passed 20/20 and compiled
client-core with all features for Android ARM64 and Windows x64 GNU.
These were cross-checks only. The final `python3 tools/check.py` passed 3,306 Rust tests
(six ignored), 693 Python unit tests (five skipped) and 1,895 simulator
tests plus two subtests.

Two earlier checker runs timed out, first in measured UDP proxy retirement
and then in the local API v4 carrier socket test. The first timeout
message includes the complete [retirement barrier](../crates/l2tunnel-runtime/src/proxy/common_bridge.rs),
so the specific outstanding condition is unknown. Twelve direct repeats
of the measured test passed. With identical workspace features, the
same seven pre-existing edits and the original deadlines, ten alternating
trials per build reproduced that retirement timeout once on each binary
(round eight). The socket case passed all 20 trials. Both issues remain
open. No timeout or assertion was relaxed.

**Proxy migration probe.** Both historical native harnesses still issue
`--record-profile frame`. All eight dry-run role, policy and duplex
combinations hit the retired entry on both binaries. The default Swift
plan also failed explicit Common proxy preflight. Using the project's
typed descriptor encoder on the Aligned ARQ TLS template, the offline
inspector accepted both roles for fixed and measured, full and paired
half. All four pairs had equal requested digests and absent effective
configuration. The [lab guide](modules/proxy-native.md#common-migration)
describes the record requirements. Local `offline/` includes only
non-secret plans, policies and inspection summaries. Keys were temporary.

**Live Linux smoke, incomplete.** A private loopback network per pair
held two TUN interfaces, temporary credentials and the two CLI processes.
Early probes polled an absent status too soon, stopped before the production
120 s cap or raced link setup. Final `links-*.log` trials provisioned both
links first, checked both API 1 runtimes for Forwarding, requested one
drain, and waited through retirement and the observation grace interval.
No native TCP flows were injected. All seven pairs accepted drain.
None closed cleanly. Both processes exited 1 around the original cap
with Other or UnexpectedEof. This included the new fixed and measured
TLS sessions in full and paired-half duplex, the prior fixed full build,
a QUIC-like inner cover control on TLS and a debug pair. The debug
peer-close observation saw confirmed source retirement, drained control
and custody, peer EOF and actor join, with the local cap still about
734 ms away. This sample does not identify the first failing owner.
Keep native retirement open independently of the UDP pressure timeout.

The [status adapter](../crates/l2tunnel-client-core/src/service/proxy_backend.rs)
drops the whole Common projection for TLS-like and STUN-like covers.
[Measured status](../crates/l2tunnel-client-core/src/proxy_measured/status.rs)
reports those selections as not applicable. The TLS-like case reproduced
on both binaries. The QUIC-like control published Common readiness.
STUN-like is a source finding only. Preserve existing API encodings when
extending the cover cases.

**Linux regressions.** `cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`
produced `1e397f099d3b` and `0b0a833a5ab0` with the pre-existing
workspace changes. The previous binaries were `387a91370225` and
`abd8bc8bab3e`. All lab runs used private namespaces with no leaks.

* `tools/opengfw_lab.py --run-matrix` in six groups had five command
  timeouts on the first run, four masked by blocked verdicts, and six
  ping timeouts on the second. The third complete run matched all 288
  previous outcomes with 229 surviving, 59 blocked, no errors, 36/36
  observation cases and all 120 Hub snapshots. See the separate
  `work/lmp14[0-5]`, `work/lmq14[0-5]` and `work/lmr14[0-5]` receipts.
* `tools/benchmark_protocol_matrix.py` passed 13/13 and
  `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
  passed 16/16. The largest download drops were Common 4096 over 1300
  with FEC and Hub jumbo 9000. Two alternating repeats per build
  produced overlapping rate ranges on each case.
* `tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248`
  passed 14/17. Hub TAP QUIC upload reached 3.02 Mbit/s. Common TLS-like
  and OpenVPN-like downloads reached 40.74 and 48.39 Mbit/s. In paired
  repeats TLS-like passed twice on both builds. Hub TAP QUIC passed
  once on the new build and twice on the old one. Common OpenVPN-like
  downloads stayed below 50 Mbit/s on the new build (48.24, 47.80)
  and above on the old one (64.88, 57.19). These are non-proxy paths.
  The samples warrant further comparison and do not establish causality.

Local inputs, diffs, binaries, trial logs, checksums and validation
scripts are under `work/common-hub-migration-20261214/common-proxy/`.
Performance qualification remains open. No release was cut.

#### Common proxy cover status, 2026-12-14

**FIX-07, phase 4.** The [API 1 conversion](../crates/l2tunnel-client-core/src/local/schema/proxy_common.rs)
now covers every inner appearance. The [service](../crates/l2tunnel-client-core/src/service/proxy_backend.rs)
preserves the whole Common observation even if the two cover selections
differ. The [measured projection](../crates/l2tunnel-client-core/src/proxy_measured/status.rs)
and [CLI](../crates/l2tunnel-client-core/src/secure_udp/common_proxy_cli.rs)
share one conversion. Existing strings retain their spelling. TLS-like and
STUN-like extend the strict status enums. Older readers can reject these
values. The service still requires a runtime observation before reporting
an effective cover. Session negotiation, packet formats and deadlines
are unchanged.

**Regression tests.** Both [new tests](../crates/l2tunnel-client-core/src/secure_udp/common_proxy_cli_tests.rs)
failed before the change. They check pending selections, all 16 requested
and effective pairs, strict decoding, round trips and the measured sample
requirement. The client-core filter `proxy_common proxy_measured::status`
passed 24/24 locally and on an archive of `ec7e1f2` plus only this source
change. All-feature client-core checks passed there for Windows GNU x64
and Android arm64. These were compile checks.

**Isolated Linux proxy trials.** Each pair used its own loopback namespace,
two pre-provisioned TUN links, temporary credentials and retained TLS.
The eight combinations covered fixed and measured TLS-like in both
duplexes, both STUN-like profiles in full duplex, fixed QUIC-like and
measured media-like in full duplex. On both test leases all 32 new peer
processes published the expected requested and effective selections
through API 1 and CLI readiness and terminal events. Two prior-build
TLS-like pairs still omitted Common status. Each pair accepted one
drain. There were no user TCP flows.

The [original fixture](#common-proxy-setup-and-observation-2026-12-14)
gave the entire session 120 seconds. [Retirement](modules/proxy-native.md#common-migration)
takes its own 120 seconds beginning at drain. With the original lease,
8/8 new pairs reported failure and exited 1. Changing only
`runtime.lifetime.lease_micros` to `300000000` let all eight pairs
and both prior-build controls report closed and exit 0. This accounts
for the earlier idle failure. The transfer
runs below used the longer lease.

**Linux TCP transfers.** A separate smoke test connected the two
endpoints through a private veth pair with independent network namespaces,
TLS-like inner covers and a 300-second lease. The first attempt reused
the loopback policy and stopped at tuple validation. Binding the policy
to the veth endpoints enabled fixed and measured, full and paired-half
duplex. Each combination ran four times. The first two runs used a
1,600-byte TUN MTU. Native frames in the second run exceeded the historical
1,500-byte capture limit. The third run used MTU 1500. Both fixed
cases passed the capture audit. IPv6 multicast listener reports on
veth startup prevented complete parsing in the two measured cases.
The fourth run configured the private underlay as IPv4-only before
link startup and retained dual-stack TUN operation.

All sixteen pairs completed the [native probes](../tools/proxy_native_smoke.py)
for IPv4 and IPv6 on the proxy-owned port, a port outside the policy and
a reverse connection. Each client sent 65,537 bytes and received 32,771.
Both endpoints checked SHA-256 and EOF. Both daemons in each pair
reported closed with two clean split flows, zero stopped flows, no queued
bytes or records and matching cross-peer counts. The Common proxy report
counted zero legacy TLS lanes. Outer carrier installation was checked
separately. The three captured series also passed twelve ICMP exchanges
per pair before TCP.

In the final four pairs the same capture parser checked 16 TUN and
veth captures with zero kernel drops. A local copy of the audit
required the exact configured Common address and port tuples in place
of the old frame lab's fixed port. It found independent split handshakes,
byte-identical bypass SYNs, FIN in both directions, no resets, one or
two expected outer lanes and no direct native addresses on the veth
links. Maximum IP sizes were 1,500 bytes inside and 1,314 outside.
These were local Linux trials with a direct veth pair. The repository's
frame-only harnesses, router and journal integration, independent
audit and sustained pressure qualification still need migration.

**Checks and labs.** The first `python3 tools/check.py` stopped after the
workspace Rust suite. Measured UDP pressure timed out with "Common final
ARQ debt at original cap". Ten alternating trials per revision passed
with the original deadlines. The failure condition encompasses several
retirement checks. Its cause remains open. A second run
passed Rust and failed the two-flow Python loopback test because both
probes rejected the shared measurement clock. Ten independent reruns
of the one/two/four-flow test passed. The full third run passed 3,308
Rust tests (six ignored), 693 Python unit tests (five skipped) and 1,895
simulator tests plus two subtests. The UDP echo self-test emitted
unclosed socket resource warnings.

`cargo build --release --offline --locked -p l2tunneld -p l2tunnelctl`
produced `bbca11bf584f` and `bc110baf78f8`. These local builds include
the seven pre-existing runtime and Swift edits, verified unchanged.
The isolated Linux labs left no namespaces behind.

* `tools/opengfw_lab.py --run-matrix` covered 288 distinct cells across
  `work/lmc14[0-5]`. All verdicts matched both prior matrices, with 229
  survived, 59 blocked and no cell errors. All 120 Hub samples included
  queue telemetry and recorded zero full-queue drops.
* `tools/benchmark_protocol_matrix.py` passed 13/13 and
  `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248` passed
  16/16. The median per-case changes were −3.7% for Common four-stream
  and −8.3% for Common TCP, −5.9% for Hub download and −6.7% for Hub
  upload. Two alternating repeats per build had overlapping rate ranges
  on Common QUIC-like ARQ, OpenVPN-like ARQ and MTU 1500 over 1280,
  Hub QUIC-like at 70 ms and 10% loss, and Hub legacy TAP QUIC at 10% loss.
* `tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248`
  passed 16/17. Common OpenVPN-like download missed the 50 Mbit/s target
  at 40.75 Mbit/s. The first alternating repeats reached 62.49 and 66.46
  on this build and 70.50 and 71.54 on the prior build. Reversing the
  order gave 65.24 and 65.89 here versus 67.14 and 60.42 previously.
  All repeats passed. This non-proxy profile still has variable results
  and the first failure remains in the record.

Local scripts, non-secret fixtures, logs, comparison receipts, hashes
and patches are under `work/common-hub-migration-20261214/proxy-cover/`.
No production timeout was relaxed. No release was cut.

#### Common native proxy harnesses, 2026-12-14

**FIX-07 phase 4, MOD-PROXYNATIVE and MOD-PROXY-MEASURED-NATIVE.**
The [fixed runner](../tools/proxy_native_smoke.py) owns one dry-run and
copied-worker lifecycle for both profiles. It handles the source-stable
build receipt, namespace journal, setup, probes, captures, drain and
cleanup. The [measured module](../tools/proxy_measured_native_smoke.py)
adds pressure allocation, concurrent probes, controller observations
and TCP window checks. Other frozen labs can import their old subset
of helpers without the new Common dependencies.

The [Common adapter](../tools/proxy_common_lab.py) selects a single
[Aligned descriptor](../tools/proxy_common_plan.json). Both descriptors
decoded and re-encoded identically with the workspace Rust codec.
Both labs and the speed tools use the same [temporary credentials](../tools/common_lab_credentials.py).
The worker inspects both roles with the actual copied CLI before any
namespace setup. It checks the authenticated carrier, original TLS lane
tuples, session IDs, proxy digest and configurations on both peers.
The offline base digest and authenticated effective digest are distinct.
The Common owner releases the lanes. The old frame actor's TLS counter
stays zero. Earlier frame receipts remain unchanged.

Startup can return an empty API state before the runtime is published.
A debug trial included it in the measured feedback history and failed
validation. The runner now samples after both peers reach Forwarding.
It validates drain replies until the original observation deadline,
recording phase changes and terminal reports within the receipt budget.
It retains both 120-second shutdown and 127-second observation limits.

**Clean routed Linux trials.** Each case ran with `--apply` and
`--only-case` in private network and mount namespaces. The worker
created and cleaned its own journaled topology. Rechecking the
`v3` receipts reproduced all four clean results (fixed and measured,
full and paired half). Each case had 12 ICMP exchanges, 12 verified
TCP endpoint observations across six IPv4/IPv6 flows, four captures,
independent split handshakes, unchanged bypass SYNs, both FINs
and matching peer reports.

After isolating helper imports for the other frozen labs, `v4` passed
measured half. Fixed full, fixed half and measured full exhausted
the two-second status RPC bound during drain. With separate CPU sets,
`v5` passed both fixed modes and measured half. Measured full
timed out again. Standalone measured full with diagnostics enabled
(`v6`) and disabled (`v7`) timed out reading the four-byte reply
length after about 104 and 21 seconds of total trial time respectively.
This can precede the retained deadline. The daemon's [status path](../crates/l2tunnel-client-core/src/service.rs)
reads a snapshot. The traces do not explain why the reply stalled.
Measured full is **not qualified on the final helper set**. Preserve
the earlier passes separately. All these trials reported successful
cleanup, with zero leftover namespaces.

**Pressure remains open.** Several initial runs on retained TLS ended
during the owned transfer. Both full and half release traces in `v2`
reported Aligned recovery `Arq(UnsentAcknowledgement)`. A debug full
case reproduced it. The traces do not distinguish an invalid range,
an unattempted source or a physical completion ordering problem.
Do not weaken the ACK validation.

In `v4`, both pressure cases finished the application transfers. The
overlapping reader pauses lasted 1.84 seconds. Both peers reported
two demanding flows and fresh pressure during the overlap. Replaying
the captured window checks found zero-window, reopening and subsequent
ACK evidence on four native legs in each case. Neither peer's applied
target exceeded the initial 32,768 bytes. Both cases correctly failed
the growth gate before drain. These partial captures cannot qualify
pressure, and the earlier recovery failure remains unresolved.

**Local verification.** `python3 tools/check.py` passed 3,308 Rust
tests (six ignored), 698 Python unit tests (five skipped) and 1,895
simulator tests plus two subtests. The UDP echo self-test emitted its
existing unclosed socket warnings. One early focused assertion still
expected capture setup to precede inspection. It now checks both stages
in order. New tests cover early rejection, empty startup replies, exact
Common lane continuity, profile selection and the separate copied
helper set used by other labs.

`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`
preserved both binary hashes from `4a28ade`'s local verification
(`bbca11bf584f` and `bc110baf78f8`). The same seven pre-existing Rust
edits were present and remain unchanged. This checkpoint changes lab
tools and documentation. `tools/benchmark_protocol_matrix.py` passed
13/13 and `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
passed 16/16 with the shared setup. The earlier OpenGFW evidence belongs
to the same binaries. There was no new OpenGFW run, platform build or
release. Durable local inputs, logs and receipts are in
`work/common-hub-migration-20261214/proxy-labs/`.

#### Adaptive Swift sender integration, 2026-12-14

**FIX-07 phases 0 and 4.** Integrated the seven previously local Rust
edits after reviewing their effects on Common and Hub. The pre-review
patch SHA-256 was `d91984a02ff2c62424f27da045684f5719d8561e956beaf789f5a7ed1fec2003`.
The [sender](../crates/l2tunnel-swift/src/sender.rs) now protects the
oldest missing source at ratios of 1/2 or higher, bounds tail repair
bursts by the coding window and records accepted gap samples. The
[controller](../crates/l2tunnel-swift/src/sender/adaptive.rs) takes time
from its caller and owns the observation windows, tier selection and
cooldown. [Hub](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
enables it only with SwiftFec and negotiated adaptive repair. Common uses
the shared sender with its configured ratio. The authenticated profile
limit stays 1/1, adaptive tiers stop at 3/2 and the codec supports 2/1.
The Hub pacer uses a 2 ms burst allowance clamped to 8 KiB through 2 MiB
and charges an estimate of outer overhead capped at 128 bytes. Paired
meters select a single ratio from the lane with more Swift sources in
the current counters. Primary wins ties.

**Review findings.** Both added reproductions failed against the local
patch in `red.log`. Updating just the device MTU reduced an active 3/2
ratio to 1/4. Hub now reads the effective ratio from the sender, keeps
the controller across unrelated updates and starts sampling afresh on
a new floor or epoch. An impossible gap report previously succeeded.
Swift now rejects counts beyond the reported range or the newest window
before changing state. One existing storage test counted 64 retry
requests as 64 recent gaps in a four-source window. Its helper now
counts only distinct requested gaps inside that window and retains the
original long and duplicate request lists.

**Verification.** Nine focused tests passed locally and in a fresh
`git archive 362c358` with only the merged Rust diff applied. They cover
the two regressions, disabled adaptation, tier transitions under 40%
deterministic loss and recovery to the floor, pacing, lane choice,
configuration limits, queue bounds, retry copies and byte-exact delivery
at 5/4, 3/2 and 2/1 against a 1/4 receiver with simulated 45% forward
loss. Offline all-feature client-core checks for Windows GNU x64 and
Android ARM64 passed in that archive. No native device tests or release
publication were performed.

`python3 tools/check.py` passed 3,310 Rust tests (six ignored),
698 Python unit tests (five skipped), and 1,895 simulator tests plus
two subtests. The vendored KCP build emitted unused parameter warnings
and the existing UDP echo test emitted socket warnings. The check
included formatting, Clippy, generated fixtures and local CLI probes.

**Linux comparisons.** Compared three daemon builds from `362c358`
using the same benchmark scripts. The clean archive produced
`561375055ab5`, the preserved original edits produced `bbca11bf584f`
and the reviewed release build produced `6042ca611db8`. The reviewed
CLI was `cf55be8e7d30`. Rebuilt both apps with
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
Each comparison rotates the three builds on the same CPU set. The
lossy cases reset the two directional kernel seeds before each stream.
The first set uses 31248, 48761 and 91507. Clean Common trials use
these numbers as run labels only. Longer trials use 153863, 41577
and 96621. Other isolated tests could run on separate CPUs.

Median Mbit/s for three runs of each build. Hub columns show download
then upload. Common columns show the three-second tunnel-test download then
the TCP upload. Both use four streams. Durations in Common rows
apply to the upload only.

| Linux case | Clean | Original edits | Reviewed |
| --- | ---: | ---: | ---: |
| Hub TUN QUIC-like, 70 ms, 40% loss each way, 8 s | 2.18 / 2.07 | 29.77 / 25.70 | 32.74 / 27.11 |
| Hub TUN QUIC, 10% loss each way, 4 s | 434.80 / 419.59 | 416.19 / 438.67 | 407.92 / 434.69 |
| Hub TUN QUIC, 70 ms, 10% loss each way, 4 s | 58.07 / 57.96 | 64.87 / 42.30 | 48.25 / 43.70 |
| Hub TUN QUIC, 70 ms, 10% loss each way, 8 s | 52.79 / 66.01 | 53.04 / 42.87 | 49.79 / 44.95 |
| Hub TAP QUIC, 100/10 Mbps, 70 ms, 10% loss each way, 6 s | 44.01 / 6.64 | 65.05 / 6.55 | 62.19 / 5.50 |
| Common 4096 over 1400, 3.5 s | 430.29 / 398.21 | 451.75 / 379.94 | 460.69 / 402.83 |
| Common 4096 over 1300 with FEC, 3.5 s | 387.67 / 342.32 | 406.13 / 340.84 | 436.37 / 308.43 |
| Common 4096 over 1300 with FEC, 6 s | 390.26 / 345.04 | 418.02 / 341.71 | 350.96 / 378.55 |

The largest repeatable benefit in these runs was on the 40% loss
QUIC-like path. Byte counts matched on all 18 directional transfers.
The first Common matrix showed a 37.7% lower individual TCP rate
on the FEC case than the saved local run. In matched trials the
three-run median was lower with 3.5-second uploads and higher with
six-second uploads. The 40 Common measurements across the matrix
and repeats had matching per-port byte counts. The 10% QUIC results
vary across seeds and transfer lengths. At 70 ms RTT, the reviewed
QUIC upload median exceeded the original edits at both lengths and
fell below the clean archive at both lengths. Track this as an open
performance risk. These small samples do not
establish a general throughput improvement or rule out regressions.

**Regression matrices.** The privileged OpenGFW matrix ran in six
disjoint groups of six carriers with eight rulesets each. All 288
verdicts matched the earlier release binaries (229 survived, 59 blocked,
zero cell errors, all 36 observation cases passed). All 120 Hub UDP
snapshots were complete with no receive-worker queue overflow.
`python3 tools/benchmark_protocol_matrix.py` passed 13/13 cases.
`tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248` passed
16/16. Compared with the preserved local binaries, the median per-case
change was −7.4% in the Common four-stream test, +3.4% in Common TCP,
+8.2% in Hub download and +4.0% in Hub upload.

`tools/benchmark_100_10_single_stream.py --duration 6 --netem-seed 31248`
initially passed 16/17. Hub TAP QUIC downloaded at 26.92 Mbps against
the unchanged 50 Mbps target. A substring filter also selected QUIC-like
during the first control repeat. Retained that receipt separately and
called the exact original case for the comparison. All three reviewed
and original-edit trials met both floors. Two clean-build downloads
missed them. The second complete run also passed 16/17.
Hub TAP QUIC recovered to 60.96 Mbps. Common TUN QUIC fell from 63.20
to 48.87 Mbps. Three matched single-stream repeats per build passed
for Common TUN QUIC, with median downloads of 63.81, 66.22 and 66.29
Mbps for clean, original and reviewed respectively. These repeats
used three separate CPU sets, one for each seed, with all builds
sharing the same CPUs within each seed. Neither full asymmetric
matrix passed all targets.

All matrix and comparison runs used owned Linux namespaces. Final
namespace lists were empty. No release qualification or 304-case
release matrix is claimed. Local patches, hash lists, complete logs,
comparison scripts and raw receipts are in
`work/common-hub-migration-20261214/swift-merge/` and the six
OpenGFW groups are in `work/lmm140` through `work/lmm145`.

**Separate Common proxy diagnostic.** A disposable copy of the reviewed
source added branch traces to Aligned ARQ, outside the merge. In the
paired-half TLS pressure trial, [wide ACK validation](../crates/l2tunnel-recovery/src/arq.rs)
rejected source 141 with one attempt, physical confirmation enabled,
no armed retry timer and prefix equal to the next source (142).
The peer ACK covered an attempted source before local acceptance was
recorded. This specific trace excludes a future range and a never-attempted
source. The repeat instead ended in a handoff timeout. Both full-duplex
debug cases exhausted the status sample budget. The four diagnostic
runs cleaned up successfully. These remain failures. Keep validation
intact while investigating how to retain feedback until the matching
carrier completion. See `work/common-hub-migration-20261214/proxy-ack/`.

#### Common direct ACK custody, 2026-12-14

**FIX-07 phase 4.** The new [real UDP test](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/compact_feedback_input.rs)
lets the peer return authenticated feedback before the local sender
observes its completed write. Before this change Aligned retired with
`UnsentAcknowledgement`. Ordinary and wide Aligned now pass the same
retention test as CompactARQ. The existing single feedback slot keeps
the bytes, original arrival and deadline. Management can still proceed.

[Selected feedback](../crates/l2tunnel-reliable/src/selected_wire.rs)
supplies the direct source transmission only if it was prepared by
arrival. [ARQ validation](../crates/l2tunnel-recovery/src/arq.rs)
checks the entire covered range before deferring a pending first attempt.
A matching receipt must arrive before the ACK can release that source or
publish diagnostics. Unattempted data, mismatched tokens and invalid bits
still fail. This leaves wire encoding, retry policy and queue bounds intact.
The isolated patch on `cd2108a` passed seven focused tests. Both real UDP
tests passed 25 more times each. Offline all-feature client-core checks
passed for Windows GNU x64 and Android ARM64. Both were cross-compiles.

**Native Linux TUN and retained TLS.** Ran the fixed and measured
runners with `--apply --only-case` in separate private namespaces.
All four clean cases passed, including full duplex and paired half.
Independent replay verified each copied build, 12 ICMP results, 12 TCP
endpoint results, six captured flows and authenticated peer closure.
The previous intermittent status RPC timeout did not occur in this set.
Its cause remains open.

All ten measured pressure cases failed across five rounds
per duplex, including two rounds with tracing off. All 120 endpoint
results passed length, hash and EOF checks. All 40 native legs passed
the separate first-reopen audit. Paused readers overlapped for
1.787–1.871 seconds. Every case showed two demanding flows and fresh
pressure inside that overlap on both peers. No daemon log showed
`UnsentAcknowledgement`.

Only peer A in the fifth paired-half run had a qualified sample above
32 KiB (64 KiB). No run met the growth requirement on both peers.
[The controller](../crates/l2tunnel-flow-control/src/target.rs)
reduces credit under pressure. Most steady samples with fresh measurements
showed unused credit. Investigate how demand and utilization are sampled
after pressure clears. These polls cannot establish every controller
decision. The failed gate precedes drain and final capture audit, so
no pressure case qualifies for MOD-PROXY-MEASURED-NATIVE-05. Neither
the workload nor any timeout or acceptance criterion changed.

All 40 pressure capture counters were below their packet limits with
zero kernel drops. Only five sets passed the complete offline capture
audit. In both second-round cases, the third paired-half case and
both fourth-round cases, at least one FIN was absent. The third
paired-half capture also lacked one handshake. The early stops limit
what these captures establish about closure.

**Regression checks.** `python3 tools/check.py` passed 3,313 Rust tests
(six ignored), 698 Python unit tests (five skipped) and 1,895 simulator
tests plus two subtests. The existing UDP echo test emitted unclosed
socket warnings. The locked offline release build produced
`l2tunneld` (`ea4a53ce9911`) and `l2tunnelctl` (`882922517243`).

* `tools/opengfw_lab.py --run-matrix` matched the previous verdicts
  across all 288 cases (229 survived, 59 blocked, zero cell errors,
  all 36 observation cases passed). None of 120 Hub samples showed
  a full receive queue.
* `python3 tools/benchmark_protocol_matrix.py` passed 13/13.
  `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
  passed 16/16. Median per-case changes against the preceding run
  were −0.8% for Common four-stream, −4.3% for Common TCP,
  −3.1% for Hub download and −7.0% for Hub upload.
* Repeated three Common and four Hub cases four times per binary,
  alternating order on matched CPUs. The clean Hub comparison initially
  rejected a loss-only seed flag before execution. Repeated it without
  that flag. All 56 measurements passed with overlapping rate ranges.
  Hub QUIC-like at 70 ms and 10% loss initially uploaded at 26.61
  versus 49.76 Mbps. Its repeat medians were 45.60 versus 40.34 Mbps.
  Its median download was still 12.4% lower and Hub QUIC v2 upload
  at that impairment was 11.6% lower. Variability remains unresolved.

Each privileged test used isolated Linux namespaces. Cleanup checks
found no leftover namespaces. No release or 304-case qualification
is claimed. Logs, build hashes, replay scripts, patches and comparison
receipts are under `work/common-hub-migration-20261214/aligned-ack/`.
The six OpenGFW groups are in `work/lmw140` through `work/lmw145`.

#### Measured proxy delivery between plans, 2026-12-14

**FIX-07 phase 4 and MOD-PROXY-OBS-04.** A sender can consume and
regain relay credit between two decisions. At the next decision there
may be no grant stall or outstanding bytes left to observe. In the
[new TCP regression](../crates/l2tunnel-tcp-proxy/src/measurement/controller/tests/growth.rs)
the previous controller stayed at 512 bytes after two backlogged
intervals. With a fresh authenticated echo and actual native delivery,
the candidate now grows once to 1,024 bytes. Replanning cannot reuse
those bytes after the increase.

The [measured controller](../crates/l2tunnel-tcp-proxy/src/measurement/controller.rs)
reuses the existing ACK-rate intervals. [Each flow](../crates/l2tunnel-tcp-proxy/src/measurement/controller/model.rs)
retains its starting ACK prefixes for at most 16 bins. Count only new
bytes covered by both an authenticated producer report and a completed
fresh native ACK interval while that flow has sustained backlog. The
[measurement contract](modules/proxy-observation.md#delivery-between-decisions)
defines the exact bounds. This adds a way to demonstrate use of one
full byte target. It leaves instantaneous flight, current-grant
exhaustion, service latency and native advertised windows separate.
The [shared policy](../crates/l2tunnel-flow-control/src/target.rs)
keeps the existing timing, pressure and cap checks. Other callers
supply zero additional delivery evidence.

The live and scratch banks include the new fixed metadata in their
checked size accounting. No additional payload or unbounded history
is retained. Tests cover stale and discarded proposals, consumption
on successful apply, receiver pressure and recovery, expired and empty
reports, duplicate serials, single-bin wrap and excluding an unrelated
flow's ACKs. One test initially sent an empty report that moved counters
backwards. The existing owner rejected it. The fixture now preserves
both cumulative prefixes.

**Diagnostic sequence.** In a disposable source archive both unoptimized
trials exceeded the receipt bound. Both optimized traces failed the
unchanged growth gate. Between-plan flight peaks were often below the
target even with positive demand. A first candidate restarted delivery
accounting when its first report aged out, independently of completed
ACK bins. Both modes failed. Only one peer in each reached 64 KiB.
On full-duplex peer A, 67 of 73 steady or probing samples at 32 KiB
already had at least that much actual ACK progress in fresh bins.
Aligning the per-flow prefixes with those intervals gave both peers
64 KiB in both modes. Both uninstrumented optimized development cases
passed the complete harness. A separate raw PCAP decoder confirmed
first reopen and ACK progress on all eight maintained legs. All earlier
failures remain recorded. The release build below includes the final
test and shared bin limit constant.

**Build verification.** The two affected crate suites passed 141
tests. An isolated archive of `c6ea1f0` plus the patch passed 40
focused tests across flow control, the proxy and the runtime. Offline
all-feature checks of `l2tunnel-client-core` passed on Windows GNU x64
and Android ARM64 cross targets. No native result for either is claimed.

`python3 tools/check.py` passed 3,317 Rust tests (six ignored),
698 Python unit tests (five skipped) and 1,895 simulator tests plus two
subtests. The existing UDP echo test emitted unclosed socket warnings.
The release build used
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`. All 1,434 recorded inputs matched across
the build. Only the five Rust files in this patch differed from the
previous receipt. The daemon and CLI hashes start with `1b7b85a3ac4c`
and `388f30b58223` respectively.

**Routed Linux TUN over retained Common TLS.** Ran
`tools/proxy_native_smoke.py` and `tools/proxy_measured_native_smoke.py`
with `--apply --only-case` in private network and mount namespaces.
The flows, policy, lanes and capture limits matched the previous
release-build trials. No lab helper, timeout or workload changed.

| Local run | Verified result |
| --- | --- |
| t1 | All six reached drain and exhausted the status RPC bound. |
| t2 | Fixed and measured, full and paired half all passed clean. |
| t3 through t6 | Eight pressure cases reached drain and exhausted the status RPC bound. |
| t7 | Both pressure cases passed the complete harness and independent audits. |

All 12 pressure cases completed the transfers and demonstrated growth
on both peers. Only two passed shutdown. In t7 both peers reached
65,536 bytes. Full duplex recorded 72 and 74 qualified growth samples,
paired half 69 and 70. Both peers showed two demanding flows and fresh
receiver pressure inside the actual overlapping reader pauses.
Each case had 12 ICMP results, 12 TCP endpoint results and six captured
flows, including IPv4 and IPv6 split connections, denied-port bypass
and reverse-originator bypass. The two split flows each transferred
786,433 bytes per direction.

The independent decoder checked the raw TUN PCAPs, SYN scaling,
reader clock brackets, zero windows, the first subsequent positive
window and new original-byte ACK progress before FIN. Across eight
native legs the first reopen followed the conservative release bound
by 9.789–24.734 ms. Payload hashes, EOF, cross-peer user and native
completion counts, two clean flows per peer and release of the original
Common carrier all matched. The separate harness replay verified build
and helper hashes, capture counters, all four capture paths and both
authenticated terminal reports. This closes the finite
MOD-PROXY-MEASURED-NATIVE-05 test. A trace of every issued relay grant,
many-flow fairness, impairment qualification and native cwnd remain
outside that result.

**Status reliability remains open.** The six t1 receipts finished
within 0.33 seconds of each other. Two clients exhausted the two-second
RPC budget before connecting. The eight t3–t6 failures clustered
within 0.47 seconds after different trial durations (63–104 seconds).
A separate timer sleeping for 10 ms on CPU 54 recorded a 3.676-second
gap overlapping this second cluster. A timer on CPU 231 showed no
corresponding gap. A private Unix socket loop on CPU 226 completed
16,720 iterations without a 100 ms pause. Both t7 cases used CPUs
224–245. This association does not identify the cause of all timeouts.
All trials reported successful cleanup, including failures.

**Carrier and speed regressions.** The six
`tools/opengfw_lab.py --run-matrix` groups matched all 288 prior verdicts (229 survived,
59 blocked, zero cell errors, all 36 observation cases passed).
All 120 Hub UDP samples were complete with no full-queue drops.
`tools/benchmark_protocol_matrix.py` passed 13/13 and
`tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248` passed
16/16. Median per-case changes were −5.2% for Common four-stream,
+8.0% for Common TCP, +9.7% for Hub download and +7.6% for Hub upload.

All 40 additional matched trials passed. The two largest Common FEC
drops and the Hub QUIC v2 download drop did not recur in the repeat
medians. Legacy Hub QUIC at 70 ms and 10% loss had lower median
downloads in both orders (4.03 versus 5.74 Mbps and 3.74 versus
4.55 Mbps). The ranges overlap. This non-proxy result remains open
for performance investigation. No release or 304-case qualification
is claimed. No namespaces remained.

Local evidence is in `work/common-hub-migration-20261214/credit-growth/`
including `raw-summary.txt`, `independent-final.py`, `t7-independent.log`,
`validate.py`, the replay logs, original receipts and
`medians-final.txt`. OpenGFW outputs are in `work/lmg140` through
`work/lmg145`.

#### Local proxy RPC deadlines, 2026-12-14

**FIX-07 phase 4.** Three deterministic tests failed against `92356f2`.
The [shared runner](../tools/proxy_native_smoke.py) sent a drain after a
connection consumed the entire remaining stage budget, reused the connect
timeout for sending, and accepted a complete late reply. Both profiles now
charge socket setup, connect, send, partial reads, decode and close to the
[original deadline](modules/proxy-native.md#deadlines-budgets-and-evidence).
The [tests](../tools/test_proxy_native_smoke.py) cover those cases, expiry
during decode, partial reply progress and exclusion of payloads and paths
from the timeout details. The two-second cap, 8,192-byte reply limit,
127-second observation window, 120-second runtime drain, five-second grace
and poll counts are unchanged. No drain submission retry was added.

**Linux observations.** Each case used its own private network and mount
namespaces. The original runner passed three of four baseline cases.
Half-duplex pressure reached the post-closure child wait and exhausted
the time left for the server to exit. This is a separate failure.

| New runner | CPU placement | Passed | Failed observations |
| --- | --- | --- | --- |
| t1 | Six groups of ten | 0/6 | Two socket creations and four length reads timed out |
| t2 | Two cases on each of three individual CPUs | 5/6 | Both peers in half-duplex pressure stayed at 32,768 bytes despite two-flow demand |
| t3 | Six groups of seven or eight | 0/6 | One socket creation and five length reads timed out |
| t4 | Six groups of three | 1/6 | One socket creation and four length reads timed out |

Each t1–t4 trial included fixed, measured clean and measured pressure with both
full and half duplex over Common TCP/TLS. All timed-out status requests
overlapped delays longer than two seconds in independent unprivileged
probes. Those probes slept for 20 ms, created an unconnected Unix socket
and closed it. In t1 the entire two-second allowance for each failed
request fell within the delays of at least four probes. In t4 a probe
on CPU 250 spent 6.319 seconds creating a socket. Four requests across
the trials expired before the client could connect. The 13 length-read
timeouts cannot establish how much time the daemon took. CPU placement
alone did not eliminate the stalls. Retain the original failures and
repeat on an independently monitored host before qualifying the runner.

In half-duplex pressure, compare snapshots with positive demand, zero
unknown flows, a fresh service echo, positive ACK bytes and neither
receiver nor carrier pressure. In t2 just 1 of 116 such samples on A
and 0 of 122 on B recorded at least 32 KiB in the ACK bins. In t1, t3
and t4 there were 64–71 such samples per peer and both candidates
reached 64 KiB before drain. These snapshots do not expose every
[decision](../crates/l2tunnel-flow-control/src/target.rs) or the exact
backlogged bytes retained across decisions. They cannot establish a
controller error. See `pressure.py` and `pressure.txt` in the local
evidence directory.

Replayed the passing receipts against the build, copied helpers, session
identity, exact transfer bytes, terminal reports, packet captures and
measurement criteria. Independently decoded the passing pressure captures
to verify window reopening after the reader pause and fresh ACK progress
in both directions. All cases reported cleanup and no namespaces remained.

**Checks.** The two proxy harness modules passed 54 tests. Rebuilt
`l2tunneld` and `l2tunnelctl` with Cargo release, locked and offline.
Both SHA-256 hashes matched the preceding checkpoint (`1b7b85a3ac4c`
and `388f30b58223`). This change is confined to the Python lab, tests
and documentation. The [preceding Linux carrier and speed results](#measured-proxy-delivery-between-plans-2026-12-14)
apply to those same binaries. No new carrier or release qualification
is claimed.

The first `python3 tools/check.py` run passed the Rust suite and
stopped in the independent UDP loopback burst test. The second receiver
exceeded the original child wait. Three standalone repetitions passed.
The measured Common UDP pressure and retained-close test separately
passed all 24 repetitions on two CPU groups with its original limits.
This does not explain the earlier retirement failure.

A complete rerun on CPUs 192–225 with three Rust test threads passed
3,317 Rust tests (six ignored), 703 Python unit tests (five skipped)
and 1,895 simulator tests plus two subtests. The UDP echo self-test
still emitted two unclosed-socket warnings. The first run used CPUs
0–33 and a single Rust test thread. Both used the offline toolchain
with test optimization level one, debug assertions and overflow checks.

Local evidence is in `work/common-hub-migration-20261214/status-rpc/`
including `red.log`, `focused.log`, `summary.txt`, `overlap.txt`, original
receipts, helper copies, independent capture audits and replay logs.
The UDP repetitions are in the sibling `udp-retirement/` directory.

#### Native TCP retirement before Common drain, 2026-12-14

**FIX-07 phase 4 and PCOM-09.** The [fixed and measured service tests](../crates/l2tunnel-client-core/src/service/tests/proxy_common.rs)
had separate native peer constructors and packet pumps. Both could
return at application EOF with an active proxy flow. In the reproduced
measured UDP failure, the initiating proxy was in TCP TIME-WAIT while
the other proxy had retired its flow. Both finished their user writes.
The first proxy could not send its final fence or bind a Common EOF
source. The generic final ARQ timeout did not prove a lost ACK.

The [maintained TCP endpoint](../crates/l2tunnel-raw-tcp/src/lib.rs)
can report application EOF while its TIME-WAIT timer is still running.
In this build that takes ten seconds. [Clean retirement](../crates/l2tunnel-tcp-proxy/src/session.rs)
also requires terminal TCP state, both FINs and empty queues. Starting
the fixture's two-second session drain immediately at EOF could exhaust
the deadline before the proxy could retire the flow.

Shared the configured peer pair, bounded packet pump and retirement
check. Keep servicing both native peers during the original 15-second
transfer until both local closes, both EOFs and one clean retirement on
each actor. Fail on a stopped flow or premature release. Only then start
the original drain. The 35-second outer timeout, authenticated two-second
shutdown policy, terminal checks, exact bytes, pressure and growth
requirements are unchanged. The [destination-first test](../crates/l2tunnel-client-core/src/service/tests/proxy_common_measured.rs)
keeps the source application open until peer FIN. It failed with the
old exit condition in 2.43 seconds before the fixture change.

**Linux repetitions.** The initial 240 runs produced three drain timeouts
and two independent address collisions. Subsequent workers used separate
network namespaces with only loopback enabled and dropped privileges
before starting the tests. A first diagnostic build showed one active
flow and one retired flow in each of three failures in 320 trials.
A second temporary build captured the TCP state on failure. All 11
failures in the two diagnostic rows below had the same TIME-WAIT state,
no pending native or record bytes and no terminal TCP close reason on
the active proxy. Ten of the eleven failing trials logged final ARQ
debt. All 17 associated driver failure traces had `source=false`,
`confirmed=false` and `physical=false` on the EOF bridge. No temporary
instrumentation remains.

| Measured UDP service test | Ordinary close | Destination closes first |
| --- | --- | --- |
| Earlier completion rule with TCP state diagnostics | 381/384 passed | 0/8 passed |
| Shared native completion rule | 384/384 passed | 8/8 passed |

Two ordinary passing runs after the change took over ten seconds.
The eight destination-first runs took 12.43–12.48 seconds. These
observations resolve the reproduced fixture failure. A live drain
requested with active TCP legs can still expire. This does not qualify
kernel endpoints or all PCOM-09 cases, or explain the separate local
RPC stalls or constrained half-duplex growth result.

All 23 tests selected by
`cargo test --workspace --all-features --lib --locked --offline -- proxy_common`
passed. The offline `python3 tools/check.py` run with three Rust test
threads, test optimization level one, debug assertions and overflow
checks passed 3,318 Rust tests (six ignored), 703 Python unit tests
(five skipped), 1,895 simulator tests and two subtests. The UDP echo
self-test emitted two unclosed-socket warnings. No network namespaces
remained. Only client-core test code and documentation changed. The
release daemon and CLI hashes match the preceding checkpoint. No new
carrier or release qualification is claimed.
Local evidence is in `work/common-hub-migration-20261214/retirement-barrier/`
including `red.log`, `debug2.patch`, `green-build.log`, the per-trial
logs, `verify.py` and `verified.log`.

#### Common proxy retirement errors, 2026-12-14

**FIX-07 phase 4 and PCOM-09.** Four regressions failed on `b236f79`.
The measured UDP test found a generic startup/drain error when the
native TCP owner was still active. Three bridge tests received the
same final ARQ error before EOF admission, with an acknowledged but
physically retained retry, and with outstanding control work after
the data barrier. The [previous traces](#native-tcp-retirement-before-common-drain-2026-12-14)
show why the original message could wrongly suggest packet loss.

The [actor](../crates/l2tunnel-runtime/src/proxy/actor.rs) shares its
deadline check across fixed and measured drains. It can distinguish
unsettled native flows, local fence creation, peer fence exchange
and actor close. The [bridge](../crates/l2tunnel-runtime/src/proxy/common_bridge.rs)
now uses one data check for driver retirement and for the read-only
maintained peer close decision. It checks admission and source binding,
physical completion, source retirement, a pre-deadline observation,
peer EOF, child joins and record custody. Control work must still finish.
The driver still rejects mismatched sources. A maintained peer close
still requires no pending bridge output and remains subject to its
carrier, lease and control checks. No timer, wire format, protocol
selection or local API field changed.

[Paused-clock tests](../crates/l2tunnel-runtime/src/proxy/common_retirement_tests.rs)
cover each missing fact, the original cap, a held retry, successful
recovery, waiter notification and preservation of the first failure.
The [actual measured UDP service](../crates/l2tunnel-client-core/src/service/tests/proxy_common_measured.rs)
also requests drain while a TCP leg remains in TIME-WAIT. In 48/48
isolated repetitions the initiating actor reported a pending native flow
and the peer was waiting for the fence exchange. Of 96 driver reports,
85 also recorded that the bridge had not admitted a final EOF.
All portable terminal results remained `TimedOut`. Both attachments
and original socket addresses were released. With the same FIN order,
waiting for clean native retirement passed 24/24 on the same test binary.
The two-second drain policy was identical. This finite coverage leaves
end-to-end final-record and feedback loss qualification open.

Local evidence under `work/common-hub-migration-20261214/retirement-errors/`:

- 32 focused tests passed. Offline `python3 tools/check.py` passed with
  three Rust test threads, test optimization 1, assertions and overflow
  checks enabled. Rust passed 3,320 with six ignored. Python unittest
  ran 708 with five skipped. Simulator pytest passed 1,895 and two
  subtests. Two unclosed UDP socket warnings appeared in the echo test.
- Rebuilt both release executables with locked offline Cargo.
  SHA-256 prefixes for daemon and CLI were `1b311e270a99` and
  `15400810001c`. Compared against the preserved credit-growth build
  (`1b7b85a3ac4c`, `388f30b58223`).
- `tools/benchmark_protocol_matrix.py --output` passed 12/13 first.
  Stopping tcpdump on the jumbo case exceeded three seconds.
  The complete repeat passed 13/13 including a 1,397-byte maximum
  against 1,400. `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
  passed 16/16. Independently checked all 32 Hub directions.
- Alternating the builds on four Common and five Hub cases gave 51
  complete pairs out of 52. One new Common media-like run exhausted
  management delivery retries at source 20 during the download test.
  It passed 7/8 versus 8/8 on the reference. Completed pairs had
  median four-stream rates of 509.64 versus 434.66 Mbps. Keep this
  control failure open separately from proxy EOF retirement.
- All 32 Hub pairs completed. With 10% loss, L2 legacy QUIC downloads
  fell in 8/8 pairs (median 578.06 to 548.67 Mbps) and L3 QUIC-like v2
  fell in 7/8 (542.14 to 509.58). Each used two CPU sets and four
  seeds. Ranges overlapped. The size and cause of any regression
  remain open. See `allpairs.txt` and original receipts.
- The first isolated `tools/opengfw_lab.py --run-matrix` run
  (`work/lmk140` through `work/lmk145`) returned zero throughout
  despite six FAILED verdicts. Five had ping command timeouts, one
  received three replies, and a separate BLOCKED cell had a ping
  timeout too. Kept all receipts. The full repeat (`work/lml140`
  through `work/lml145`) matched all 288 reference verdicts but had
  two BLOCKED cells with timeout errors. Repeating those two alone
  (`work/lmn142`, `work/lmn144`) confirmed both blocks without errors.
  The combined set has 229 survivors, 59 blocks, 36/36 observation
  successes, 120 complete Hub snapshots and zero failed cells.
  No namespaces remained. These are local Linux checks only.

#### OpenGFW matrix exit status, 2026-12-14

**FIX-07.** The [proxy regression](#common-proxy-retirement-errors-2026-12-14)
exposed an independent lab problem. The matrix command always returned
zero after writing reports. A recorded block could also hide an
exception in that cell. A failing probe affected the exit status
only when run separately.

The [CLI](../tools/opengfw_lab.py) now returns 1 for a short matrix,
a failed or unknown verdict, or a recorded cell error. Exceptions take
priority over blocks, including exceptions without a message. A clean
block remains a valid observation. A requested probe suite must be
nonempty and pass in either invocation. The report retains both the
error and the underlying observation. No carrier behavior or lab
timeouts changed. See the [command contract](modules/opengfw-lab.md#command-exit-status).

Seven failing assertions reproduced before the fix. All 17 focused
[unit tests](../tools/test_opengfw_lab.py) then passed, including the
empty-message case. Replayed 20 saved receipts through the CLI
with the matrix runner mocked. All six first-run groups and the two
repeat groups containing hidden errors returned 1. All 12 clean
receipts returned 0. The replay left original receipts unchanged.
The probe exit checks used synthetic results.

A fresh isolated Linux `tools/opengfw_lab.py --run-matrix` with
the corrected command and the same two release binaries completed
all six groups (`work/lmo140` through `work/lmo145`) with status 0.
Every verdict matched the reference. Across 288 distinct cells there
were 229 survivors, 59 blocks, zero failures and no cell errors.
All 36 observation checks succeeded and all 120 Hub snapshots were
complete. No namespaces leaked. Local logs, source hashes and replay
are under `work/common-hub-migration-20261214/lab-status/`.

Offline `python3 tools/check.py` passed with the same build and test
settings as the preceding proxy checks. Rust passed 3,320 with six
ignored. Python unittest ran 712 with five skipped. Simulator pytest
passed 1,895 and two subtests. The UDP echo test again emitted two
unclosed socket warnings.

#### Hub download follow-up, 2026-12-14

The [four-second measurements](#common-proxy-retirement-errors-2026-12-14)
showed higher combined daemon CPU seconds per received GB on 15/16
pairs for the two slower Hub cases. Repeated with
`tools/benchmark_hub_speed.py --duration 12`, four fresh loss seeds
per case, alternating old and new builds on the same CPUs. All 16
trials completed. Verified byte counts, times, seeds, process identities
and CPU counters from the receipts.

| Hub download at 10% loss | Median Mbps, old to new | Median CPU seconds per GB, old to new |
| --- | --- | --- |
| L2 QUIC legacy | 598.20 to 582.46 | 49.77 to 50.83 |
| L3 QUIC-like v2 | 583.49 to 577.75 | 38.28 to 39.25 |

Rates fell in three of four pairs for each case. The median differences
narrowed to 2.6% and 1.0%. Median server egress drop fractions stayed
within 0.02 percentage points of 10%. No namespaces remained. See
`retirement-errors/detail.txt` and `retirement-errors/long-hub/detail.txt`
under the same dated work directory.

The two release manifests each tracked 1,434 inputs. The seven changed
paths match `92356f2` and `c8cecf4`. They cover the Common actor and
bridge, three Rust test files and two native proxy lab files. No Hub
source or speed runner changed. This does not establish why CPU cost
differed. Keep the performance question open.

#### Measured proxy replay and status waits, 2026-12-14

**FIX-07 phase 4.** The [shared runner](../tools/proxy_native_smoke.py)
computes feedback before requesting drain. It later appends single-peer
status transitions to the same receipt. On a passing half-duplex pressure
case (`x1`), peer A entered Quiescing with newer counters. The old
[measured validator](../tools/proxy_measured_native_smoke.py) recomputed
the per-kind maxima as `[1413, 384, 267]` instead of the recorded
`[1202, 343, 267]`. The old calculation could even use a shutdown-only
counter to satisfy a missing transfer requirement.

Live and replay now use one pass over the same paired forwarding polls.
Both peers must have a valid measured snapshot. Timing must be ordered.
A subsequent drain transition must show acceptance and cannot carry
paired timestamps. The [tests](../tools/test_proxy_measured_native_smoke.py)
also reject growth supplied only by a draining peer, a mixed sequence
and a malformed late reply. The same validated rows supply overall and
in-pause counts. Pressure failures name the peer and missing observations.
No deadline, cadence, byte cap, policy, runtime or API changed.

**Linux evidence.** Retained receipts and monitoring under
`work/common-hub-migration-20261214/observed-stalls/`. Each group used
private network and mount namespaces. Cases were fixed clean, measured
clean and measured pressure, each in full and half duplex on Common TLS.
Replayed original binary and helper identities, policies, exact transfer
bytes, closure and capture evidence. Independently decoded pressure
captures for native window reopening and fresh ACK progress on both legs
of successful cases. The original x1 and x2 builds used the prior
helpers. The updated validator reproduced their recorded measurements.

| Group | Placement per case | Passed | Other observations |
| --- | --- | --- | --- |
| x1 | Eight CPUs | 6/6 | Independent socket creation took up to 1.46 s |
| x2 | Three CPUs | 6/6 | No observed RPC failure |
| x3 | Eight CPUs | 4/6 | Two measured clean status timeouts during drain |
| x4 | Two cases sharing one CPU per pair | 4/6 | Full pressure failed during TCP transfer. Half pressure completed transfers without growth |
| x5 | Three CPUs with syscall timing | 6/6 | No observed RPC failure |
| x6 | Eight CPUs with syscall timing | 6/6 | No observed RPC failure |

In x3 the full-duplex client spent 2.008 s of wall time and 2.008 s
of thread CPU time in the socket phase before connecting. The other
client timed out in the length read with 0.3 ms of thread CPU. During
a 2.54 s interval spanning that request, the corresponding daemon main
thread accumulated 2.52 s of CPU time. Kernel samples near the end
showed socket allocation for the first client and `accept4` for the
other daemon. Sampling gaps prevent assigning the entire interval to
those functions. Independent probes also showed delayed socket creation
and delayed wakeups. Keep the [earlier failures](#local-proxy-rpc-deadlines-2026-12-14).

The x4 full pressure case recorded Other on B and ConnectionReset on A
before transfer completion. On half pressure both peers reached two-flow
demand and recorded pressure. Both stayed at or below 32,768 bytes.
Among 131 fresh, demanding snapshots per peer with positive ACK bytes,
no unknown flows and neither pressure flag, the largest ACK bin totals
were 31,860 and 28,800 bytes. These snapshots do not expose the exact
backlogged delivery consumed by every controller decision. Constrained
growth, the separate transfer failure and independent-host qualification
remain open.

Groups x5 and x6 traced kernel entry and exit times on the lab process
trees using `perf record --clockid mono` and the socket and accept4
syscall tracepoints. The longest of 30,412 runner socket calls took
0.513 ms. The longest of 60,818 daemon accept4 calls took 0.283 ms.
These groups did not reproduce the stall. They establish a comparison
for a future recurrence. All 36 cases reported cleanup and the private
and host namespace lists ended empty.

**Checks.** The two proxy test modules passed 56 tests. Locked offline
release builds of both executables matched the preceding binary hashes
with 1,434 stable inputs. Offline `python3 tools/check.py` passed with
three Rust test threads, optimization level 1 and debug assertions and
overflow checks enabled. Rust passed 3,320 with six ignored. Python
unittest ran 714 with five skipped. Simulator pytest passed 1,895
and two subtests. Two UDP echo socket resource warnings remain.

#### Measured handoff timeouts and credit decisions, 2026-12-14

**FIX-07 phase 4 and MOD-PROXY-OBS-04.** The previous
[constrained case](#measured-proxy-replay-and-status-waits-2026-12-14)
had sparse status samples. A separate archive of `5f10448` matched
all 1,434 recorded inputs before instrumentation. Added diagnostic output
only in the archive, at the observation, target decision, committed
allocation and driver failure sites. Used an optimized development daemon
with assertions and overflow checks. These traces can change scheduling.
They diagnose these trials and cannot identify the original failure.

Each case ran the unchanged Common measured pressure harness in its own
private network and mount namespaces. In `d1` both eight-CPU cases grew
above 32 KiB on both peers. Both subsequently exhausted a local status
read during drain. Each of three other groups ran full and half duplex
together on one CPU. Three of those six cases completed the exact transfer
checks without qualifying growth. Three terminated on handoff expiry.

| Completed constrained transfers | Decisions at 32 KiB eligible except for utilization, A / B | Largest eligible backlogged delivery in bytes, A / B |
| --- | --- | --- |
| g1 half | 243 / 249 | 27,340 / 25,620 |
| g2 full | 70 / 133 | 27,200 / 28,800 |
| g3 half | 122 / 152 | 22,400 / 27,200 |

Matched observation, proposed target and successful apply by controller
time. The 969 decisions above had fresh rate and service latency, known
demand, no active or recent pressure, an elapsed service RTT and caps
of at least 64 KiB and 64 records. None had enough qualifying delivery,
instantaneous flight or an exhausted current grant to increase the
target. The applied targets agreed with the policy. Keep the 32 KiB
growth criterion. In a second diagnostic batch (`d2`) all six shared-CPU
cases exceeded the 4 MiB receipt limit. These remain failed evidence.

The separate handoff failures passed `Record(HandoffExpired)` through
a generic I/O conversion. The initiating service reported `Other`
in all three cases. The [actor](../crates/l2tunnel-runtime/src/proxy/actor.rs)
and [state](../crates/l2tunnel-runtime/src/proxy/measured/state.rs)
now use a [single conversion](../crates/l2tunnel-runtime/src/proxy/measured.rs).
The local error retains its typed cause and exposes `TimedOut`.
The public error kind alone cannot distinguish this expiry from
other deadlines. No timer, controller decision, ownership rule,
message or status field changed. Two paused-clock regressions failed
before the fix. All 26 focused tests passed afterward, including
late physical completion, repeated failure, service and drain order,
unrelated errors and retained callback proof.

**Verification.** `python3 tools/check.py` passed locally with cached
offline dependencies, optimized tests with debug assertions and overflow
checks, and three Rust test threads. Rust reported 3,322 passed and six
ignored. The Python suites ran 714 tests including five skips. The simulator
passed 1,895 tests plus two subtests. The run emitted unused-parameter
warnings in vendored KCP and two unclosed UDP socket warnings in the echo
test. `cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`
passed with all 1,434 inputs stable. Daemon and CLI SHA-256 prefixes
were `57a1cfa61879` and `c8ccaa0ee608`.

On the release build, the first six measured pressure cases in `v1`
all failed to qualify. Both eight-CPU cases exhausted the status
decode deadline with over five seconds of thread CPU each. Both
single-CPU `g1` cases transferred all 12 endpoints but neither peer
grew. In `g2` full duplex exceeded the receipt limit with only four
endpoints recorded. Half duplex reported a peer timeout at `tcp_owned`.

When repeated without other network labs, both eight-CPU cases (`v2`)
passed transfer checks with 12 endpoints each. Both peers in each case
reached 65,536 bytes. Both cases then failed during drain. Status
requests to peer A began 120.217 s and 120.195 s after the recorded
drain start at polls 1,158 and 1,159. Each received zero bytes in
two seconds, with under 1.2 ms of runner thread CPU. The paired-half B
daemon recorded a closed terminal. Neither A log contained a terminal
report. The [frontend](../crates/l2tunnel-client-core/src/proxy/cli_service.rs)
keeps a five-second local observation period after terminal publication
in this configuration. The logs cannot establish whether A entered it.
Preserve the failures and trace timing during an actual recurrence.

Ran `tools/benchmark_protocol_matrix.py --output …` and
`tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`.
Common passed all 13 cases. Against the preceding local binaries the
median per-case change was +2.1% for the four-stream download and
−0.3% for TCP over TUN. Hub passed 15 of 16 on the first attempt.
The clean L3 QUIC v2 ping timed out.
The separate Hub repeat passed all 16 with 32 independently checked
directions. Median per-case differences were −0.5% download and +5.5%
upload. One legacy L3 QUIC download at 70 ms and 10% loss fell from
7.31 to 3.50 Mbps.

For the six slower cases, alternated preserved and new binaries in
four pairs per case, reversing order on alternate pairs. All 48 trials
passed. The two Common cases had four-stream median changes of −8.6%
and −0.3%, and TCP changes of +3.3% and +2.6%. Both clean Hub cases
were within 6% in each direction. Under 70 ms RTT and 10% loss, Hub
L3 QUIC-like and QUIC v2 upload medians fell by 21.5% and 17.1%
respectively. The initial trials shared the host with other labs.

Repeated both lossy uploads separately with the same four seeds and
the opposite build order per seed. All 16 trials passed. QUIC-like
upload changed by +5.1% and QUIC v2 by −8.5%. The respective download
changes were −7.1% and −7.5%. Across all eight QUIC v2 pairs the new
upload was slower in seven, with pooled medians of 50.14 and 43.82
Mbps (−12.6%). The separate round's median sender rate fell from
54.24 to 48.44 Mbps even as median time from sender completion to
receiver completion fell from 556 to 396 ms. Client egress drops as
a share of packets plus drops moved from 13.7% to 14.5%. These
counters combine queue and configured loss. The rate difference is
unresolved. Hub does not run the measured Common proxy code changed here.

Four further isolated pairs on legacy QUIC at the same RTT and loss
passed all eight trials. Median download fell from 7.74 to 5.18 Mbps
and upload from 7.80 to 5.14 Mbps, lower in three of four pairs in
each direction. Individual downloads spanned 3.76–14.76 Mbps before
and 3.03–11.93 Mbps after. This small variable sample also needs
follow-up. A functional pass does not resolve either performance concern.

Ran `tools/opengfw_lab.py --run-matrix` in six disjoint carrier groups
of 48 cells each. The first attempt failed six cells (four ping
command timeouts, a TCP probe failure and one partial ping). All six
matched baseline on the full repeat. The repeat had a different
ping timeout for fragmented HTTPS with blocked SNI under
`block-sni-blocklist`. Both attempts returned failure as required.
The remaining 48-cell group cleared that case on its next run, but
a QUIC prelude case timed out on ping under the same ruleset.
Retested those six carriers separately across all eight rulesets.
The QUIC prelude case matched baseline. One raw-packet ping timed
out under the composite ruleset. Retained each of these failures.
The last carrier passed all eight rulesets alone. Together the five
passing groups from the second matrix, five passing individual
carriers and the final carrier rerun cover all 288 unique cells.
Verified identical binaries and rulesets, 229 survived and 59 blocked,
36/36 observation passes, all 120 Hub counter sets and zero UDP worker
queue drops. Every verdict matched the earlier reference and preceding
local build. Neither full attempt passed in one run.

All labs used private network and mount namespaces. Owned namespace
lists and the host namespace list ended empty. Local receipts are under
`work/common-hub-migration-20261214/decision-trace`, with OpenGFW
outputs under `work/zm[d-h]14*`. No remote CI, device qualification
or 304-cell release run is claimed.

#### Native proxy receipt limits, 2026-12-14

**FIX-07 phase 4.** The [shared runner](../tools/proxy_native_smoke.py)
reported a full case receipt as `failed` under both fixed and measured
profiles. With a synthetic stage exactly 4 MiB long, the old writer
could publish neither the failure nor cleanup. Its on-disk status
remained `running` with cleanup `pending`.

The writer reserves 24 KiB for two escaped errors, RPC timing and
cleanup. The total cap stays at 4 MiB. The maximum stage publication
is now 4,169,728 bytes. Receipt, stage-count and capture bounds share
one failure classification. An oversized stage leaves the previous
events and samples intact. The case reports `bound_exhausted` with
the attempted and allowed sizes for a receipt overflow. The enclosing
run fails. A cleanup failure takes precedence and retains both errors.

[Tests](../tools/test_proxy_native_smoke.py) cover both profiles before
topology setup, exact fit, one-byte overflow and worst-case Unicode
expansion. Independently replayed seven saved partial receipts from
`d2` and `v1` into temporary files. All seven saved stages fit. Each
synthetic oversized update preserved the prior file and left space for
the failure and cleanup fields. Original hashes were unchanged. These
offline checks do not recover missing evidence.

**Linux pressure repeat.** Rebuilt `l2tunneld` and `l2tunnelctl` with
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
All 1,434 input hashes were stable. The two executables matched the
[earlier release build](#measured-handoff-timeouts-and-credit-decisions-2026-12-14)
byte for byte. The copied helpers matched the updated build manifest.

Ran `tools/proxy_measured_native_smoke.py --apply --profile pressure`
for full and paired-half in separate private network and mount
namespaces, with eight CPUs each. The socket and accept4 entry and
exit tracepoints ran under `perf record --clockid mono` on the two lab
process trees. Both passed. The longest of 5,532 runner socket calls
took 0.221 ms. The longest of 11,063 daemon accept4 calls took 0.354 ms.
No calls were left unmatched. No drain stall was observed under tracing.

Independent replay verified all 12 TCP endpoints and six flow captures
per case, payload digests, EOF, closure reports and carrier release.
All four peers reached 65,536 bytes. The eight split endpoints first
reopened 16.197–25.283 ms after release, each with subsequent ACK
progress. Full and paired-half observed 1,160 and 1,161 drain polls.

Both cases passed again without tracing on the same CPU sets. Each
had 12 verified TCP endpoints, six flow captures, 1,162 drain polls
and valid peer terminal reports. Both peers in each case reached
65,536 bytes. All eight split endpoints reopened after release and
advanced ACKs. All four cases passed cleanup. Private namespace and
host namespace lists ended empty. These runs do not explain the prior
status waits or qualify shared-CPU pressure.

**Checks.** The fixed and measured proxy modules passed all 58 tests.
Offline `python3 tools/check.py` passed with the same optimized test
settings as the preceding checkpoint. Rust passed 3,322 with six
ignored. Python unittest ran 716 including five skips. Simulator
pytest passed 1,895 plus two subtests. Two UDP echo test socket
warnings remain. Local logs and captures are under
`work/common-hub-migration-20261214/receipt-bound`. This change is
confined to the Python harness, tests and documentation.

#### Common initial membership across carriers, 2026-12-14

**FIX-07 phase 4.** Starting at `c269333`, the service had three
identical 83-line sequences after substituting the concrete carrier
module, endpoint variants and admission type. The [shared implementation](../crates/l2tunnel-client-core/src/service/owner/common/initial.rs)
generates a private typed function for each of
[OpenVPN](../crates/l2tunnel-client-core/src/service/owner/common/carrier.rs),
[maintained streams](../crates/l2tunnel-client-core/src/service/owner/common/maintained.rs)
and [raw packets](../crates/l2tunnel-client-core/src/service/owner/common/raw.rs).
The original outer proof is still bound by each caller. No transport
conversion, replacement socket or fallback was added.

The client presents its original membership key. The responder uses
the effective plan's member allowlist. Each path retains the same Noise
configuration, entropy, observation, role, tuning proposal or judgment
and original deadline. A responder holds its proof-specific admission
guard through Noise acceptance and releases it before member proof.
The authenticated session's identity and live catalog must pass the
existing contract check before returning its concrete I/O parts. The
UDP-only establishment, Hub, wire formats, carrier setup, driver
construction and platform-specific device ordering are unchanged.
Production code shrank by 112 lines.

**Cancellation and release.** All 51 original tests selected by
`service::owner::common::` and
`service::tests::secure_udp::transaction::common_service::` passed
before and after. The [additional cancellation test](../crates/l2tunnel-client-core/src/service/tests/secure_udp_common_carrier.rs)
holds the server's admission slot while the actual outer handshake
completes, cancels both pending operations, checks both results and
setup observations, and verifies that neither device opened. The
first test version tried to bind both ports immediately. It lost that
race in 12 of 20 trials. The [carrier drop](../crates/l2tunnel-openvpn/src/wire_carrier/common.rs)
requests asynchronous task cancellation. Three existing tests already
polled for release. All four now share the one-second limit and retry
only `AddrInUse`. The new test requires both ports to be free while
the service actors are still live. The final 52 tests passed, including
20 further standalone repetitions of the cancellation case.

**Local regressions.** Rebuilt `l2tunneld` and `l2tunnelctl` with
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
All 1,435 inputs were stable. The test-only follow-up produced the same
executable hashes (`357fd7ce5ac4` and `caad51225148`). Ran
`tools/opengfw_lab.py --run-matrix` in nine disjoint groups. All
288 verdicts matched the reference on the first attempt, 229 survived
and 59 blocked, including 36 observation passes. All 120 Hub counter
sets were complete with zero UDP worker queue drops.

`tools/benchmark_protocol_matrix.py --output …` passed 13/13 Common
cases. Four-stream download and TCP over TUN medians were 458.40
and 395.22 Mbps, respectively. Against the preceding build, median
per-case changes were +1.7% and +5.0%. The QUIC case fell from 102.94
to 84.40 Mbps on four streams and 89.45 to 81.30 Mbps over TUN.
Alternating preserved and new executables for four QUIC pairs yielded
8/8 functional passes. The four-stream medians were 104.60 and 92.38
Mbps (−11.7%). The corresponding TCP medians were 83.11 and 81.79
Mbps (−1.6%). The samples overlap. Keep the lower four-stream rate
open. These measurements alone cannot assign a cause to setup.

For the shaped single-stream comparison, ran
`tools/benchmark_100_10_single_stream.py` with a 100/10 Mbps link,
70 ms RTT, six seconds per direction, 0%, 1% and 10% independent
loss per direction and seed 31248 for lossy trials. Verified all 102
directional byte counts and timing intervals. The 50/5 Mbps floor
passed in 17/17, 17/17 and 15/17 cells. At 10% loss, Common TUN
raw-packet and QUIC downloads measured 49.17 and 46.23 Mbps.

Repeated both below-target cases on four seeds with alternating builds.
QUIC passed 2/4 before and 3/4 after. Raw passed 4/4 before and 1/4
after. One new-build raw ping command timed out before any stream ran.
Two new-build raw downloads missed the floor. In a further raw-only
round with order reversed on each seed, both builds passed 3/4.
Median download was 67.88 Mbps before and 67.38 after. An old-build
upload and a new-build download missed the floor. Keep these misses
and the initial timeout open.

The three loss profiles ran concurrently in separate network and
mount namespaces. They characterize local Linux under injected
conditions. Private and host namespace lists ended empty. This is
independent of measurements on a public route. No remote CI, native
device qualification or 304-cell release run is claimed.

After the test adjustment, offline `python3 tools/check.py` passed
with three Rust test threads, optimization level 1, debug assertions
and overflow checks. Rust passed 3,323 with six ignored. Python
unittest ran 716 including five skips. Simulator pytest passed 1,895
plus two subtests. The two UDP echo test socket warnings remain.
Local evidence is under `work/common-hub-migration-20261214/common-member`
and `work/zna14*`.

#### Public route throughput, 2026-12-14

**FIX-07 phase 4, external measurement of `6a1c40d`.** The deployment
controller verified the same daemon and CLI hashes as the
[Common membership checkpoint](#common-initial-membership-across-carriers-2026-12-14).
One client and one remote peer completed all three modes across a
public route. Packet header samples on both hosts matched the route
and translated source. SSH was used for management. Data traveled via
direct TCP or Linux TUN (MTU 1400) over the native TCP/TLS carrier
with raw capsule off. Hub had one member.

Each mode used one stream per direction sequentially with a ten-second
sender target, a 100 Mbps sender cap and no injected loss. Rates below
use application bytes from first received payload through EOF. The
final controller report distinguishes sender and receiver durations.
An interim display had used sender time for uploads. Rechecked all six
sender and receiver totals against the receiver bins, the reported
elapsed time and the rounding precision.

| Mode | Client download Mbps | Client upload Mbps | Download / direct | Upload / direct |
| --- | ---: | ---: | ---: | ---: |
| Direct TCP | 97.013 | 97.881 | 100% | 100% |
| Common P2P | 81.746 | 62.679 | 84.3% | 64.0% |
| Hub | 39.149 | 89.946 | 40.4% | 91.9% |

Hub download delivered 54,181,888 bytes over 11.0719 receiver
seconds. Even over just the 10.0062 sender seconds the same bytes
correspond to 43.32 Mbps. The receive tail alone cannot account for
the gap to direct TCP. One sample per mode and direction cannot
establish peak throughput, a stable ranking or the cause of the gap.

Two other client paths failed to produce usable rates. On one,
direct and tunneled uploads stalled and the QUIC handshakes timed
out. The other did not complete TCP setup. No missing measurement
counts as zero throughput. The controller reported all four hosts
free of temporary listeners, TUN devices and test directories, with
unchanged main IPv4 route digests. The sanitized measurement and
validation records are in
`work/common-hub-migration-20261214/common-member/peer-results.json`
and `internet/verified.txt` beneath that same directory.

#### Linux Hub TCP buffers and public paths, 2026-12-14

**FIX-07 phase 4, CH-26 follow-up.** A controlled repeat of the
[public test](#public-route-throughput-2026-12-14) identified a send
buffer limit on JP2. Linux Hub had requested 4 MiB each for
`SO_SNDBUF` and `SO_RCVBUF` on both accepted and connected TCP
sockets. These requests
[disable TCP autotuning](https://docs.kernel.org/networking/ip-sysctl.html)
and are subject to the host's
[socket buffer ceilings](https://man7.org/linux/man-pages/man7/socket.7.html).
[Hub TCP tuning](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs)
now leaves both sizes to Linux. TCP_NODELAY, the unsent byte threshold,
bounded stream queues, UDP buffers, Common and other platforms are
unchanged. No host settings or installed services were changed.

**JP2 and Hong Kong.** The deployment controller checked both builds on
both hosts. One TCP stream at a time, ten seconds sending at up to
100 Mbps, one new inner connection per direction, one outer connection
per tunnel pair, TUN MTU 1400, native TCP/TLS with raw capsule off.
Hub used one shared-TUN peer, one MUX channel per direction
and a 100 Mbps budget. The Swift FEC profile negotiated Direct.
No injected loss. Both builds used the same Hub profile. Downloads run from JP2 to Hong Kong. Rates count application
bytes from first payload to EOF on the receiver.

| Run in time order | First direction | Download Mbps | Upload Mbps |
| --- | --- | ---: | ---: |
| Direct | Upload | 97.68 | 97.80 |
| Hub before | Upload | 43.73 | 90.02 |
| Hub after | Upload | 83.39 | 11.23 |
| Common | Upload | 79.10 | 66.07 |
| Hub after | Download | 87.45 | 90.03 |
| Hub before | Download | 43.14 | 90.05 |

During the two reference downloads JP2 reported 425,984 bytes of send
buffer and spent 9.224 and 9.004 seconds limited by it. The new sockets
grew to 16,312,320 and 14,598,144 bytes with no observed send-buffer
limitation. Hong Kong had granted the old requests 8,388,608 bytes in
each direction. This host difference helps explain the earlier asymmetry.

**Upload stability remains open.** The slow new upload had 36 outer TCP
retransmissions and a median congestion window of 89 segments. The
other new upload had zero and 1,511 respectively. Neither showed a
send-buffer stall or TUN drops. The old uploads both reached 90 Mbps.
Two samples per build cannot distinguish route variation from a
regression. Common recorded 211 Hong Kong TUN transmit drops across the
pair and 211 inner upload retransmissions before drain.

Recomputed all 12 rates, verified sender totals, receiver bins and
1,152,188,416 application bytes. The controller confirmed removal of
test instances, directories, listeners and TUN devices, unchanged main
IPv4 route digests and unchanged JP2 production process and activation.

**JP2 and VM3925.** In the first seven trials each direction used a
fresh connection. None completed the sender and receiver protocol.
On the direct download JP2 handed 180,224 application bytes to TCP
but its socket samples showed at most 64 bytes acknowledged, a 1,440
byte MSS, four retransmissions and a final 4.704 second retransmission
timeout. The VM received no application payload. Both Hub versions
completed tunnel setup but the download meter timed out.

At a 100 Mbps sender target the receiver saw 1.03 Mbps direct, 0.57
on the old Hub and 0.90 on the new one before the failed transfer
protocols ended. The 2 Mbps new Hub retry yielded 0.81 Mbps.
These four partial receiver rates are excluded from completed speeds.
Verified all 6,209,536 bytes accepted by senders across the seven
trials, including bytes still queued when downloads failed.
Cleanup checks passed on both hosts. See `verified-local.txt`.

**Linux isolation.** Replayed a ten-second paced sender, native TCP/TLS
and MTU 1400 in private network namespaces, with delay only and both
direction orders. At 70 ms RTT the Hub direct engine averaged 33.07
down and 30.35 up before, and 100.01 and 100.00 Mbps after. Swift FEC
moved from 30.87 and 31.57 to 100.01 and 100.00. Receiver timing can
slightly exceed the sender cap. The host's manual buffer ceilings were
212,992 bytes, yielding 425,984 on readback. Requesting only the send
buffer on plain TCP also reduced 100 Mbps to about 36 Mbps. With one
old Hub endpoint, rates were 34–42 Mbps. With both endpoints updated
the same test reached the cap. Host policies differ, so the mixed-build
result applies to this lab.

A separate **Common diagnostic** varied the negotiated Swift source
limit in both directions in temporary plans. The local test used four
channels, a 1,000-packet TUN queue, 1/4 repair and device/path plan
MTUs 1400/1480. At 70 ms RTT, 256, 512 and 1,024 outstanding sources
per channel yielded 38.13, 74.29 and 100.00 Mbps download, and
38.23, 75.22 and 100.00 Mbps upload. At 35 ms the 512-source plan
already reached the cap. Enlarging just the TUN queue removed drops
without raising the ceiling. Turning repair off alone also left rates
near 75 Mbps. Qualify memory, loss recovery and public behavior before
changing any default. The Hong Kong Common plan reported 1500/1500,
so these measurements cannot establish its negotiated source limit.

**Verification.** The Linux socket test failed against the original
implementation and passed after the change. Ran `cargo fmt -p l2tunnel-runtime`,
`python3 tools/check.py` (3,324 Rust tests passed, six ignored, 716
Python tests including five skips, 1,895 simulator tests and two
subtests passed, two UDP echo socket warnings), and
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`
with 1,435 stable inputs. Daemon and CLI hash prefixes changed from
`357fd7ce5ac4` and `caad51225148` to `82f29c2aacaf` and `bbcbc1d64250`.

- `sudo python3 tools/opengfw_lab.py --run-matrix` in nine isolated
  groups produced 229 survived and 59 blocked, matching all 288
  previous decisions with no cell errors.
- `python3 tools/benchmark_protocol_matrix.py --output …` passed 13/13.
  Four-stream and inner TCP medians were 440.58 and 383.47 Mbps
  versus 458.40 and 395.22. Individual Common cells varied, including
  a 14.3% lower OpenVPN-like four-stream rate. No Common path changed.
- `sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`
  passed 16/16. An initial clean TCP upload was 10.8% lower than the
  older speed suite. Alternating four trials per build on the same CPUs
  gave median 1,247.70 before and 1,242.92 Mbps after, with downloads
  1,447.91 and 1,462.83. Lossy QUIC rates still varied.
- `sudo python3 tools/benchmark_lossy_matrix.py --run --runtime hub`
  with separate `--carrier tcp` and `--carrier https` filters passed
  32/32 and three contracts on each build without retries. At 15%
  independent loss and 70 ms RTT the native stream TCP medians were
  only 0.246 and 0.311 Mbps after the change. Passing the stream floor
  does not qualify high-loss speed. This was a targeted regression.
  No release was cut.

The private labs left no namespaces. Local receipts and scripts are
in `work/common-hub-migration-20261214/native-tcp/`, including
`verified-hk.txt`, `summary.txt`, `flight.py`, `match.jsonl`,
`loss-compare.txt`, `gfw-report.txt`, `common-compare.txt` and
`hub-compare.txt`. Public reports contain sanitized socket samples.

#### VM3925 TCP segment size diagnostic, 2026-12-14

**FIX-07 follow-up to [the Linux Hub socket change](#linux-hub-tcp-buffers-and-public-paths-2026-12-14).**
Tested the public JP2 to VM3925 path again after the earlier direct
and Hub timeouts. Each diagnostic used a fresh connection, a five
second sender target of 1 Mbps (625,000 bytes) and a bounded drain.
The smaller variant requested `TCP_MAXSEG=1100` on the VM3925 TCP
socket before connect. JP2 reported a 1,088 byte send MSS with this
option and 1,440 bytes with its default. The inner Hub TUN MTU stayed
at 1400. No host TCP parameters were changed.

For direct TCP the smaller download delivered all 625,000 bytes at
0.943 Mbps including drain. The sender retransmitted 282,248 TCP
bytes. The default control handed 163,840 bytes to the socket but
delivered no application data before timeout. The smaller upload
verified 376,832 bytes at 0.504 Mbps, short of the target. All three
results were checked against the endpoint counters and timing.
These observations support sensitivity to segment size. They do not
establish the path MTU, identify a failing hop, or demonstrate that a
lower MSS resolves the high retransmission rate.

For Hub the reduced-MSS client came from a temporary source archive
of `1bbb34f`. The only code change called
`socket2::SockRef::from(&socket).set_tcp_mss(1100)?` before connecting.
Built the diagnostic with `cargo build --offline --locked -p l2tunneld`
in a separate directory. Its unoptimized binary (`ce3bf85171ce`)
is for reachability tests only. The normal release server and CLI
were unchanged. In a private Linux namespace pair the client negotiated
1,088 bytes in both directions and completed both transfers.

The public Hub diagnostic delivered 372,736 bytes in each direction.
Both authenticated receipts matched, but neither transfer reached
625,000 bytes. Download measured 0.297 Mbps over 10.032 receiver
seconds and upload 0.493 over 6.045 seconds. JP2 retransmitted
205,076 outer TCP bytes during the smaller download. The release
control with default MSS timed out after delivering no payload.
All three Hub tests reported zero TUN drops. The client build profile
also differed between the Hub cases, so use the direct controls to
assess segment size. No MSS override shipped.

The controller verified both hosts were clean with unchanged main
IPv4 routes and production service. Rechecked control and diagnostic
hashes, six transfers and 2,074,984 bytes accepted by the senders
across direct and Hub tests. See `mss-results.json`,
`hub-mss-results.json`, `verified-mss.txt`, `verified-hub-mss.txt`
and `mss-diagnostic.patch` in
`work/common-hub-migration-20261214/native-tcp/`.
Repeat at matching build settings and measure delivery and
retransmissions across segment sizes before choosing a per-peer
option. Keep upload stability and sustained speed open.

#### Linux Hub client segment limits, 2026-12-14

**FIX-07 and CH-26, implemented and Linux integration-tested.** The
[previous segment experiment](#vm3925-tcp-segment-size-diagnostic-2026-12-14)
used a diagnostic binary. This comparison used the same release
daemon and CLI across all Hub cases. Linux Hub clients can now set an
[outer TCP segment limit](modules/multi-client-hub.md#linux-hub-client-tcp-segment-limit).
The shared socket setup applies it before connect on both TCP/TLS and
HTTPS. The client file and service profile validate it against the
selected lanes. The desktop editor accepts the same override. Old
files omit the setting, and v1 link export rejects an explicit value
it cannot preserve. Code constructing `HubClientFileConfig` or
`HubClientCarrier::{TcpTls,HttpsH2}` directly must now supply
`tcp_mss` (use `None` for the existing behavior).

**VM3925 and JP2.** All eight direct TCP controls and the eight Hub
runs used fresh connections over the public route. Each sender had
five seconds, followed by a bounded drain. A full transfer required
all target bytes and a verified receipt. A partial result means the
receiver verified a smaller byte count. Rates measure application
bytes over the interval from first payload to EOF. A failed download
has no usable rate. Downloads originate on JP2.

Direct TCP tests requested 536, 800 and 1,100 bytes before connect on
VM3925. All four downloads at a 1 Mbps target completed. The 1,100
byte setting yielded 0.961 and 1.001 Mbps on the two downloads and
0.671 and 0.721 Mbps on the two partial uploads. The smaller requests
gave 0.909 and 0.818 Mbps down and 0.530 and 0.426 Mbps up respectively.
These results motivated a 1,100 byte request for Hub.

| Hub transfer | Offered Mbps | Requested MSS | Received / target bytes | Receiver Mbps | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| Download | 1 | 1100 | 625000 / 625000 | 0.800 | Full |
| Download | 1 | Default | 0 / 625000 | — | Timeout |
| Upload | 1 | 1100 | 487424 / 625000 | 0.652 | Partial |
| Download | 0.5 | 1100 | 312500 / 312500 | 0.505 | Full |
| Upload | 0.5 | 1100 | 312500 / 312500 | 0.500 | Full |
| Download | 0.5 | 1100 | 312500 / 312500 | 0.396 | Full |
| Upload | 0.5 | 1100 | 303104 / 312500 | 0.405 | Partial |
| Upload | 1 | Default | 625000 / 625000 | 0.870 | Full |

Both endpoints reported 1,088 bytes with the explicit setting. JP2
reported 1,440 on the controls. No TUN drops were recorded. Even the
full 1 Mbps download saw 192 outer retransmissions. The default upload
was faster in this sample. Keep the override opt-in and continue to
investigate path loss and upload variability. The tests do not
identify a failing hop or establish sustained capacity.

**Hong Kong and JP2.** With no MSS override and a 100 Mbps sender cap,
the same release produced 85.86 down / 86.88 up Mbps with upload first,
then 87.70 down / 87.25 up with download first. Direct TCP uploads
before and after measured 99.996 and 99.995 Mbps. Each direction had
a five-second send window. All six authenticated byte counts matched
(356,653,376 bytes total). Neither Hub session showed a send-buffer
stall or TUN drops. These two trials did not reproduce the earlier
11.23 Mbps upload. There was no direct download in this repeat.

Both paths used one Hub member, TUN MTU 1400 and native TCP/TLS with
raw capsule off. The deployment controller confirmed cleanup, unchanged
main route digests and unchanged JP2 service process and activation.

**Local checks.** Ran `cargo fmt`, focused `cargo test` with filter
`hub_tcp_mss`, `python3 tools/check.py`, and
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
3,326 Rust tests passed, six ignored. The Python suite ran 716 tests
including five skips, with two UDP echo socket warnings. The simulator
passed 1,895 tests and two subtests. All 1,435 release inputs were
stable. Daemon and CLI SHA-256 prefixes were `6fd1ece2d329` and
`7e09c952dd15`. The isolated 70 ms Linux test verified all 24 TCP/TLS
and HTTPS transfers, both orders, default and reduced segment sizes.

- `sudo python3 tools/opengfw_lab.py --run-matrix` in nine private
  groups encountered six ping subprocess timeouts. The other 282
  outcomes matched the preceding run. A complete repeat with staggered
  starts and unchanged timeouts matched all 288 results with 229
  survived and 59 blocked, no cell errors and 120 Hub snapshots.
- `sudo python3 tools/benchmark_lossy_matrix.py --run --runtime hub`
  filtered to TCP and HTTPS passed 32/32 cases and 3/3 contracts at
  70 ms RTT and 15% independent loss without retries. Native stream
  TCP medians remained low at 0.295 and 0.370 Mbps.
- `python3 tools/benchmark_protocol_matrix.py --output …` passed 13/13.
  Common four-stream and inner TCP medians fell from 440.58 and 383.47
  to 370.58 and 321.85 Mbps. `sudo python3 tools/benchmark_hub_speed.py
  --duration 4 --netem-seed 31248` passed 16/16. Hub download and upload
  medians fell from 560.63 and 569.61 to 515.45 and 506.11 Mbps.
- For a contemporaneous comparison, repeated the cases on matching
  CPU groups with preserved pre-autotuning daemon `357fd7ce5ac4` and
  the current release. Both passed all Common cells. The median of
  individual changes was −0.83% four-stream and +2.32% inner TCP.
  Across the 15 Hub cells with two valid observations per build, the
  median change of the cell means was +3.61% down and −5.03% up.
  Clean Hub TCP changed −4.23% down and +5.32% up. One older QUIC-like
  transfer timed out. Lossy QUIC varied widely, including a 13.26%
  lower mean upload for v2 at 70 ms. These trials do not establish
  an isolated cause for the changes or close performance qualification.

The namespace inventories were empty after testing. This was a targeted
regression with no release publication. Receipts are in
`work/common-hub-migration-20261214/hub-segments/`. See
`verified-direct.txt`, `verified-hub.txt`, `verified-hk.txt`,
`lanes.txt`, `gfw-second-report.txt`, `loss-compare.txt`,
`matched.txt` and `matched-common.txt`.

#### Directional loss on the JP2 route, 2026-12-14

**FIX-07, public measurements of `888ad53`.** The deployment
controller verified the release pair from the
[Linux segment limit test](#linux-hub-client-segment-limits-2026-12-14).
VM3925 was the client. Download means JP2 to VM3925. Both hosts
used the public route. No artificial loss was added.

**Direct controls.** The previous 1,100-byte MSS tests showed
a strong directional difference. Summing the last sender samples
for each connection, retransmitted bytes accounted for 29.57% of
direct TCP bytes sent on downloads and 3.32% on uploads. The Hub
outer TCP shares were 25.79% and 3.16%. Those counters include
retries and control traffic. They do not directly measure loss.

The new UDP test counted unique authenticated datagrams. Each
endpoint attempted two rounds of 100 randomized blocks containing
one datagram per size on a single flow. Each direction sent about
100 packets per second with IPv4 fragmentation prohibited. Checked
every received identifier against its sender. No size group had
duplicates or reordering within the group.

| UDP payload bytes | Download received / accepted | Upload received / accepted |
| ---: | ---: | ---: |
| 256 | 166 / 200 | 197 / 200 |
| 1024 | 143 / 200 | 194 / 200 |
| 1200 | 149 / 200 | 194 / 200 |
| 1320 | 141 / 200 | 197 / 200 |
| 1400 | 142 / 200 | 199 / 200 |
| 1452 | 0 / 137 | 0 / 18 |

Through 1,400 bytes, 259 of 1,000 downloads and 19 of 1,000 uploads
were missing. Download delivery was 385/500 and 356/500 across the
two rounds. Upload delivery was 491/500 and 490/500. At 1,452 bytes
another 63 sends on JP2 and 182 on VM3925 failed locally with
`EMSGSIZE`. These are excluded from accepted totals. Both route
lookups afterward showed an IPv4 path MTU of 1,476, leaving 1,448
bytes for UDP without IPv4 options. The largest payload observed
arriving was 1,400. This does not establish the exact limit for
successful delivery.

**UDP Hub.** Both fresh sessions negotiated Swift FEC at 1/4,
one channel each way, no compression and 1,400-byte device and
path MTUs. The UDP-only listener and client used the ordinary
`quic-like` profile, distinct from the QUIC transport. The client
reported the negotiated engine. Its active carrier field was empty.
In both attempts the inner TCP connection timed out before the
authenticated transfer started. No rate is available.

On the two attempts VM3925 recorded 105 and 89 outgoing UDP packets.
JP2 recorded only five incoming packets each time, with payloads
307, 156, 103, 106 and 115 bytes, while its TUN received one
60-byte packet. JP2 recorded 35 outbound packets each time and the
client recorded 32 and 27 incoming. Neither capture reported kernel
drops. Neither TUN reported drops. These observations identify a
delivery gap without establishing its cause or the location of a
drop. The earlier direct upload sample cannot predict this behavior.

**TCP/TLS and HTTPS Hub.** Tested fresh TCP/TLS and HTTPS HTTP/2
connections with native sockets, raw capsule off, a single channel
each way and 1,400-byte device and path MTUs. The Swift FEC setting
negotiated Direct on both stream carriers. Each sender
targeted 625,000 bytes in five seconds, equivalent to 1 Mbps.
Receiver time ran from first payload to EOF, including drain.
Authenticated receipts and endpoint byte counts agreed for every
full or partial transfer. A timeout has no usable speed.

| Trial in order | Client MSS request | JP2 send MSS | Application bytes received | Receiver Mbps |
| --- | ---: | ---: | ---: | ---: |
| TCP download | Default | 1424 | 625000 | 1.009 |
| TCP download | 1400 | 1388 | 512000 | 0.492 partial |
| HTTPS download | 1400 | 1388 | 625000 | 0.976 |
| HTTPS upload | 1400 | 1388 | 625000 | 0.998 |
| TCP upload | 1400 | 1388 | 625000 | 0.988 |
| TCP upload | Default | 1440 | 625000 | 0.998 |
| TCP download | Default | 1440 | 0 | Timeout |
| HTTPS upload | 1400 | 1388 | 625000 | 0.992 |
| HTTPS download | 1400 | 1388 | 625000 | 0.567 |
| TCP download | Default | 1440 | 0 | Timeout |

Both hosts still had a 1,476-byte route MTU cached at the first
three connections. The fourth straddled expiration. For the
remaining six, the route lookups had no explicit MTU and both
sockets reported PMTU 1500. No cache was flushed. The final four
trials were a separate comparison after natural expiry. The default
TCP downloads bracketing the HTTPS tests both accepted 163,840 bytes
at the sender and timed out before delivering any application bytes.
With the earlier cached MTU the default download completed, despite
309 JP2 outer retransmissions. The later HTTPS download also saw 309.

The results are consistent with a size limit as well as substantial
loss below it. HTTPS with the Linux client MSS request set to 1400
completed four of four transfers. This is a candidate for the VM3925
route, subject to longer tests. These measurements do not isolate
the effect of HTTP/2 from socket size, test order or changes in the
route. Leave other routes and clients at their existing defaults.

**Longer Hong Kong comparison.** In one new JP2–Hong Kong Hub
session, upload then download ran over native TCP/TLS with the
default MSS, raw capsule off and MTU 1400. Each sender had 12 seconds
at a 100 Mbps cap. Hong Kong sent 136,511,488 bytes and JP2 received
them in 12.1075 seconds (90.20 Mbps). JP2 sent 139,624,448 bytes and
Hong Kong received them in 12.7470 seconds (87.63 Mbps). Both
authenticated receipts matched. Independently checked all per-second
receiver totals and the socket counter changes. The upload sender
recorded zero outer retransmissions, the download sender 176.
Neither sender was limited by the send buffer. Both sockets reported
an effective MSS of 1148. No TUN drops were recorded.

These are short single-stream observations with no direct control
in the longer run. They do not establish sustained capacity or rule
out the earlier low upload. The controller verified removal of
temporary processes, listeners, TUN devices and files, unchanged
main IPv4 route digests and unchanged JP2 production service process
and activation for all public comparisons.

**Repeatable Linux comparison.** The [single-stream benchmark](modules/multi-client-hub.md#comparing-different-download-and-upload-loss-rates)
now accepts separate download and upload loss percentages, verifies
the seed and impairment readback for each egress and exposes the
Swift repair ratio. Missing transfers display as dashes. Existing
symmetric options and default data-plane settings are unchanged.

The initial Hub sensitivity test used 1% loss for setup, then
26% server and 2% client egress loss for five-second downloads.
The percentages approximate the smaller direct datagram results.
Each cell ran in private Linux namespaces with 100/10 Mbps rate
limits, 35 ms each way, TUN MTU 1400 and four seeds (31248–31251).
All 16 transfers had matching endpoint counts. Median rates across
the four seeds follow.

| Path MTU | 1/4 repair floor, Mbps | 1/2 repair floor, Mbps |
| ---: | ---: | ---: |
| 1200 | 53.96 | 71.53 |
| 1400 | 46.17 | 73.04 |

Ran `sudo python3 tools/benchmark_100_10_single_stream.py` in
private mount and network namespaces with `--filter l3-quic-like`,
`--directional-loss-pct 26 2 --duration 5`, seeds 31248 and 31249
and both repair settings in opposite order. These cases used the
benchmark's standard MTUs and impairment from setup onward. The
second group used CPUs 64–95. The table shows download / upload
Mbps. The target was at least 50 / 5 Mbps.

| Seed | Hub 1/4 | Hub 1/2 | Common 1/4 | Common 1/2 |
| --- | ---: | ---: | ---: | ---: |
| 31248 | 62.54 / 6.47 | 72.64 / 5.23 | Download timed out | 67.47 / 4.67 |
| 31249 | 54.35 / 6.47 | 69.25 / 5.20 | 10.52 / 4.96 | 66.46 / 5.48 |

On the timeout Common sent 786,432 bytes, the receiver saw 233,128
and upload did not run. Higher repair improved Hub download on both
seeds and reduced Hub upload. Common missed the target on three
of four directional-loss cases. Both one-sided Hub controls passed
(0/2 and 2/0). All four 10/10 symmetric controls passed. The two
batches used the same shaping logic. The second included the CLI
display fix. Verified matching byte counts and receiver durations
for every completed transfer, directional seed, delay and loss
readback and threshold decisions. Private namespaces were removed.
This model does not reproduce the abrupt interruption of the public
UDP flow. Keep the production repair settings unchanged.

**Verification and receipts.** Ran `python3 -B -m unittest tools.test_benchmark_stream`
(38 tests passed), `python3 tools/check_checklists.py` and
`python3 tools/check.py` offline. Rust passed 3,326 tests with six
ignored. Python ran 720 tests with five skips. Two UDP echo socket
resource warnings remain. The simulator passed 1,895 tests and two
subtests. The changes are confined to benchmark tools, tests and
documentation. No runtime or production setting changed.

Local receipts are under
`work/common-hub-migration-20261214/wan-controls/`. See
`udp-results.json`, `stream-results.json`, `expiry-results.json`,
`longer-results.json`, the matching verification scripts,
`tcp.txt`, `lab.txt`, `cells.txt`, `repeat.txt`, `evidence.sha256`
and `check.log`.

#### Public carrier comparison and path sizing, 2026-12-14

**FIX-07, one-peer Linux Hub.** Used the same verified release as the
[previous public measurements](#directional-loss-on-the-jp2-route-2026-12-14).
The deployment controller ran temporary connections over the public
Internet with JP2 as server. The client is either VM3925 or the Hong
Kong host. Each transfer used one TCP application stream and a bounded
drain. The rate counts bytes from the first received payload to EOF.
A verified partial means the receiver confirmed every application byte
the sender wrote but the sender wrote fewer than the offered target.
A setup or meter failure without a receipt has no usable rate.

**VM3925 at higher rates.** Each sender had 12 seconds. The client
requested MSS 1400 on both direct and tunneled sockets. All six
transfers used separate connections. Both ends reported MSS 1388
on the public TCP sockets. Hub used native HTTP/2 with 1400-byte
device and path MTUs. The configured Swift FEC setting selected the
Direct stream preset. No TUN drops were reported.

| Connection | Direction | Offered Mbps | Received / target bytes | Receiver seconds | Mbps |
| --- | --- | ---: | ---: | ---: | ---: |
| Direct TCP | Upload | 5 | 4009984 / 7500000 | 13.049 | 2.458 |
| Direct TCP | Download | 5 | 1708032 / 7500000 | 13.994 | 0.976 |
| HTTPS Hub | Download | 5 | 2289664 / 7500000 | 24.977 | 0.733 |
| HTTPS Hub | Upload | 5 | 4579328 / 7500000 | 18.875 | 1.941 |
| HTTPS Hub | Upload | 2 | 3000000 / 3000000 | 12.935 | 1.855 |
| HTTPS Hub | Download | 2 | 2162688 / 3000000 | 13.952 | 1.240 |

Only the 2 Mbps HTTPS upload reached its target byte count. In the
5 Mbps HTTPS download, the sender handed 2,289,664 bytes to TCP
but the receiver took almost 25 seconds to finish. JP2 recorded
1,001 outer retransmissions. Receiver timing matters on this path.
Verified 17,749,696 application bytes against both endpoints and
per-second receiver totals. These short trials cannot establish
long-term capacity.

**Matched carrier trials.** On each route, used the same server port
and tested native TCP/TLS, HTTPS HTTP/2 and standard Quinn QUIC
sequentially. Each new Hub session carried one upload then one
download over separate inner TCP connections. Each send window
lasted five seconds. There was no raw capsule, carrier fallback or
extra UDP appearance. The two stream carriers requested MSS 1400
on VM3925 and used the kernel default on HK. Deployment settings
requested Swift FEC 1/4 with 1,400-byte device and path MTUs.
[Stream presets](../crates/l2tunnel-client-core/src/hub_config/client.rs)
negotiated Direct for TCP/TLS and HTTPS. QUIC on VM3925 negotiated
Swift FEC 1/4. These compare deployed combinations. A change in
speed cannot be assigned entirely to the transport.

| Client | Carrier | Offered Mbps | Download Mbps | Upload Mbps | Full target directions |
| --- | --- | ---: | ---: | ---: | --- |
| VM3925 | TCP/TLS | 2 | 1.047 | 1.980 | Upload |
| VM3925 | HTTPS | 2 | 1.893 | 1.394 | Download |
| VM3925 | QUIC | 2 | 1.997 | 2.001 | Both |
| Hong Kong | TCP/TLS | 100 | 82.18 | 86.44 | Neither |
| Hong Kong | HTTPS | 100 | 81.23 | 84.79 | Neither |
| Hong Kong | QUIC | 100 | — | — | Setup timed out |

All ten rates have authenticated receipts. The Hong Kong stream
results were below the offered 62,500,000 bytes per direction.
Verified 225,161,216 application bytes on Hong Kong and 6,994,752
on VM3925 against raw endpoint records, receiver bins and clocks.
A generic log search returned the word `timeout` even for successful
connections. A follow-up recorded the actual fields
`handshake_timeout_secs` and `idle_timeout_secs` in setup events.
Only the Hong Kong QUIC attempt reported a Hub deadline in the
comparison and never negotiated a session. It has no rate.

**Higher-rate QUIC on VM3925.** Repeated the 12-second, 5 Mbps
workload with standard QUIC. The client uploaded 7,500,000 bytes in
11.989 receiver seconds (5.004 Mbps). Download delivered 7,479,296
of 7,500,000 bytes in 13.658 receiver seconds (4.381 Mbps). Both
digests matched. No TUN drops or kernel UDP socket drops were
observed. The slight excess over 5 Mbps reflects receiver timing.
QUIC performed best on VM3925 in these samples. The sessions took
place at different times. These trials establish neither peak
capacity nor stable carrier rankings.

**Path size and QUIC setup.** The [operator check](modules/multi-client-hub.md#measuring-a-candidate-linux-tcp-segment-limit)
uses a fresh secret, a pinned peer and a fixed sequence of 56
authenticated UDP round trips. The first VM3925 run exited with
an OS error. The original errno was unavailable. A three-namespace
lab reproduced a receive-side `EMSGSIZE` when the kernel discovered
a 1,476-byte bottleneck after starting at 1,500. The corrected
client counted the asynchronous error separately, verified all 40
echoes through 1,476 bytes and suggested MSS 1436. Five additional
private link pairs checked symmetric and asymmetric MTUs, local
rejections and the no-candidate case.

On the corrected public run VM3925 reported route MTU 1492. Its
socket accepted 48 requests and rejected eight locally. JP2
recorded no authenticated requests, so there was no candidate and
the controller skipped the dependent TCP experiment. The successful
QUIC transfers on the same hosts show the limitation of generalizing
from one UDP flow. On both HK runs the interface MTU was 1200,
eight 1,200-byte IP packets completed round trips and all 48 larger
ones were rejected locally. The candidate MSS was 1160. Existing
TCP connections already used an effective 1148 with no override.

[QUIC requires a 1,200-byte UDP payload](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
On IPv4 with ordinary headers this requires at least 1,228 IP bytes.
HK's 1,200-byte outer interface permits only 1,172 UDP payload bytes
without fragmentation. This is a concrete constraint independent of
any traffic policy. The public logs do not identify every cause of
the timeout.

In private Linux namespaces without filtering, added loss or rate
limits, setup failed with client interface MTUs 1200 and 1227.
It succeeded at 1228, 1280 and 1500 with server MTU 1500. With both
Hub MTUs 1400, only the 1500 link completed the two-second download.
An initial path MTU request of 1100 was outside the client file range
and failed setup. Reducing the Hub path MTU to the supported minimum
1200 while keeping TUN MTU 1400 restored delivery on the 1280 link.
The 1228 link still timed out during transfer. A working handshake
does not guarantee delivery of larger records. Keep automatic sizing
and full delivery at the lower boundary open.

**Isolated rate controls.** Ran the three carriers in private Linux
network and mount namespaces at 70 ms RTT with no injected random
loss. Both directions had the same nominal 20 Mbps limit. One profile
queued traffic at that rate on egress. The other used a 1 Gbps outer
link and a 20 Mbps ingress policer with a 125,000-byte burst allowance
that dropped excess packets. This comparison includes differences in
queue placement, burst allowance and rate enforcement. It does not
model a specific provider.

The release used one Hub member, a 100 Mbps peer budget, 1400-byte
TUN and path MTUs and a single TCP stream per direction. Native
TCP/TLS and HTTPS requested client MSS 1400 with raw capsule off.
Each cell ran twice, reversing both cell order and direction order
in the second batch. Each send window lasted five seconds.

| Carrier | Queued down / up Mbps | Policed down / up Mbps |
| --- | --- | --- |
| TCP/TLS | 16.44 / 17.32 and 17.17 / 16.66 | 12.53 / 12.04 and 11.46 / 13.36 |
| HTTPS | 17.17 / 17.16 and 17.16 / 17.12 | 13.91 / 12.53 and 8.02 / 16.23 |
| QUIC | 12.81 / 12.82 and 12.83 / 12.82 | 12.25 / 12.76 and 12.12 / 11.66 |

All 24 receiver durations and byte counts matched the recorded rates.
Read back both queue configurations and verified zero TUN drops.
The ingress policers reported drops in each policed leg. Kernel
packet counters may include aggregation, so comparisons of drop
counts across transports would be misleading. The different rates
at the same nominal limit show why a public speed table alone cannot
identify a provider's policy. There was no public-path evidence
identifying a particular filtering system. The OpenGFW lab is an
independent controlled test.

**Verification and cleanup.** Ran `python3 tools/check.py` offline.
Rust passed 3,326 tests with six ignored. Python ran 729 tests with
five skips and two existing UDP echo socket warnings. The nine
[diagnostic tests](../tools/test_path_size_probe.py) include the
delayed error and wrong-source cases. The simulator passed 1,895
tests and two subtests. Also ran the diagnostic directly on loopback
and in the private labs above. The initial probe was corrected
during workspace validation, before the diagnostic unit suite ran.
Repeated the focused suite against the final bytes.

The controller confirmed removal of the temporary deployments,
unchanged route digests and unchanged JP2 production process and
activation. The test hosts retained their original settings. No
workspace runtime, default profile or wire behavior changed.
The private namespace inventories ended empty. No remote CI or
release qualification is claimed.

Local receipts are in
`work/common-hub-migration-20261214/wan-sustained/`. See
`rate-results.json`, `quic-rate-results.json`, `compare-results.json`,
`size-results.json`, `size2-results.json`, both skipped candidate
receipts, `verify_*.py`, `pmlab3.log`, `router2.log`,
`quicmtu*.jsonl`, `qos.jsonl`, `repeat-qos.jsonl` and `check.log`.

#### Linux Hub QUIC route limits, 2026-12-14

**FIX-07, Linux IPv4 client.** The [previous trials](#public-carrier-comparison-and-path-sizing-2026-12-14)
found a QUIC handshake followed by a stalled download at a client IP
MTU of 1228. Reproduced that timeout with the saved daemon
`6fd1ece2d329` and CLI `7e09c952dd15`. The same binaries transferred
data in both directions at 1377 and 1378. These samples do not locate
an exact cutoff for every workload.

The [Hub client](../crates/l2tunnel-runtime/src/hub/client/quic.rs)
now reads the Linux IPv4 route MTU at startup using the existing route
lookup. It deducts 28 bytes for IP and UDP. The
[endpoint configuration](../crates/l2tunnel-quic/src/config.rs)
accounts for outer framing, lowers the local Quinn packet size and
[advertises the receive limit](../crates/l2tunnel-quic/src/owned_endpoint.rs)
to the server. Hub admission can then use the smaller datagram capacity.
The negotiated profile digest stays compatible. The local check
rejects a route below the [QUIC minimum](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
See [operator limits](modules/multi-client-hub.md#linux-hub-client-quic-route-mtu)
for the lookup scope. Common and `quic-like` do not use this path.

**Delivery at small MTUs.** Rebuilt `l2tunneld` (`be6be776bb0c`)
and `l2tunnelctl` (`633d674eb7d4`) with
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
All 1,435 hashed build inputs were stable. Used temporary Linux network
and mount namespaces, server link MTU 1500, no added loss or filtering,
35 ms per direction, TUN and Hub path MTUs 1400, Swift FEC 1/4 and one
TCP stream per direction for two seconds. The previous server was
also tested with the new client. Rates below use receiver elapsed time
and matched application bytes. An empty cell means no trial.

| Client IP MTU | Both new, down / up Mbps | Previous server, down / up Mbps |
| ---: | ---: | ---: |
| 1200 | Rejected locally in 26 ms | |
| 1227 | Rejected locally in 27 ms | |
| 1228 | 82.24 / 80.66 | 81.76 / 57.29 |
| 1280 | 77.52 / 76.45 | 59.88 / 76.39 |
| 1350 | 38.28 / 61.64 | |
| 1377 | 74.69 / 62.91 | 70.32 / 60.95 |
| 1378 | 62.03 / 12.17 | |
| 1500 | 86.59 / 65.01 | |

The two rejections used a 25 ms polling interval. Both outer client
interfaces transmitted zero packets. All six eligible links completed
both directions. At 1378 the low upload did not reproduce in three
alternating pairs. Old and new median uploads were 67.45 and 69.12
Mbps. At 1350 three repeat downloads ranged from 65.76 to 96.52 Mbps.
Another run at 1228 delivered 57.54 / 63.72 Mbps. These short samples
establish delivery in the tested topologies. They cannot establish
sustained capacity or public throughput at those MTUs.

**Public paths.** The deployment controller verified the new hashes
on each endpoint. On Hong Kong the route MTU was still 1200 and JP2
reported 1500. The standard QUIC client returned
`route MTU too small for a 1200-byte QUIC payload` in 7.52 ms measured
from process launch. No session opened and no application data was
sent. There is no Hong Kong QUIC rate. The earlier TCP/TLS and HTTPS
measurements remain the applicable public results for that path.

On VM3925 and JP2 the reported route MTU was 1500 for both transfers.
The smaller packet limit did not apply. Repeated the one-stream
standard Quinn QUIC test at 5 Mbps for 12 seconds per direction,
Swift FEC 1/4 and both MTUs 1400. Upload delivered all 7,500,000
bytes in 11.9944 receiver seconds (5.0023 Mbps). Download delivered
all 7,500,000 bytes in 11.9940 seconds (5.0025 Mbps). Verified both
authenticated receipts, sender and receiver bytes, receiver bins and
elapsed rates. Both hosts reported zero TUN drops, sampled kernel
socket drops and sampled inner TCP retransmissions. The earlier
4.381 Mbps download and this full transfer illustrate variation
across runs. The rate-limited test overlapped with isolated tests.
The [subsequent client check](#public-hub-carrier-rotation-2026-12-14)
leaves host co-location unverified. The test cannot attribute the difference to this
change or identify a provider policy or filtering system.

The controller confirmed identical before and after route, MTU and
queue configuration digests, unchanged JP2 production process and
activation, and removal of temporary processes, listeners, files and
devices. Production remains unchanged.

**Local verification.** The [authenticated endpoint test](../crates/l2tunnel-quic/src/tests.rs)
checks rejection one byte below the minimum, the maximum datagram
and one byte over in both directions at UDP budgets 1200, 1252 and
1472. Ran `cargo test --locked --offline -p l2tunnel-quic --lib -- hub_`
and `python3 tools/check.py`. Rust passed 3,327 tests with six ignored.
Python ran 729 with five skips and two existing UDP echo socket
warnings. The simulator passed 1,895 tests and two subtests.

Ran `python3 tools/benchmark_protocol_matrix.py --output ...`
and `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`.
Common passed 13/13 and Hub passed 16/16. The standalone matrices
had lower medians than the previous archived runs. Rechecked both
releases on the same CPU sets in private namespaces. All 26 Common
and 64 Hub trials completed. Across Common cases the median paired
changes were +3.87% for the four-stream download and +1.94% for
the TCP meter. Hub used two trials per version per case, reversing
the version order between pairs. Median changes in per-case means
were −0.13% down and −0.09% up.

The medians hide differences. In twelve further Common trials the
1500-over-1280 four-stream mean was 306.80 versus 331.78 Mbps
on the old build. The TCP meter ran faster on the new build.
The 4096-over-1300 FEC four-stream gap narrowed from 29% to 3%.
Keep the earlier 1500-over-1280 issue open. Common uses no new
route lookup.

Repeated six lossy Hub cases with three more paired seeds (31249
through 31251). All 36 trials completed. At 70 ms RTT and 10% loss,
the first 25% drop in Swift QUIC upload did not recur across seeds.
Median upload was 50.94 Mbps on the old version and 54.21 on the new.
Median download was 41.76 and 45.70 respectively. Legacy QUIC
download medians were 7.11 and 7.26. The separate QUIC-like UDP
carrier had a lower download median of 48.43 versus 51.96 Mbps.
The range within each version leaves individual lossy rates uncertain.
These comparisons did not establish a consistent throughput regression
from the new Linux startup check.
Ran `sudo python3 tools/opengfw_lab.py --run-matrix ...` across
nine private groups of four carriers and eight rulesets. In the
first run four Common cases hit subprocess ping timeouts. Preserved
that run and repeated the entire matrix, spacing group starts
three seconds apart. All 288 verdicts matched the previous build.
There were 229 successful transfers, 59 policy blocks and zero
failed cases. All 36 observation cases passed. All 120 Hub
snapshots contained the expected counters with zero worker queue
overflow drops. These are isolated lab observations. No native
platform qualification, remote CI or release qualification is claimed.

Local receipts are in
`work/common-hub-migration-20261214/quic-route/`. See
`release/build.json`, `baseline.jsonl`, `quicmtu.jsonl`, `mixed.jsonl`,
`repeat.jsonl`, `verify_mtu.py`, `hk-results.json`,
`quic-rate-results.json`, `verify_public.py`, `check.log`,
`common/receipt.json`, `hub.json`, `common-pair.txt`, `hub-pair.txt`,
`recheck/`, `loss-extra/` and `gfw-second-report.txt`.
OpenGFW receipts use `work/zqc14[0-8]/` and `work/zqd14[0-8]/`.
The private namespaces and host namespace inventories ended empty.

#### Public Hub rate steps, 2026-12-14

**FIX-07, one-peer Linux Hub.** Used the
[route-aware release](#linux-hub-quic-route-limits-2026-12-14)
from `ec7554f` for all legs. The controller verified both executable
hashes on both machines. Each transfer opened a new Hub session
with JP2 as server, a single TCP application stream, TUN and path
MTUs 1400, one MUX channel in each direction and a 100 Mbps peer
budget. No extra framing, fallback, retries or injected loss.
All directions below are relative to the client.

The [shared checker](../tools/hub_wan_report.py) replaces per-run
calculations for flat receipts with endpoint digests. It reuses
the native throughput reader and validates the deployment manifest,
host state, meter roles, authenticated delivery, both payload hashes,
bins, elapsed times, case order within each direction and totals.
It recomputes receiver Mbps over the first payload through EOF.
The low column is the slowest complete one-second interval, including
the first. The sender is paced and may stop short of the byte target.
A verified partial means all written bytes reached the receiver.
A target shortfall cannot be interpreted as a network packet loss rate.
See the [commands and format](modules/multi-client-hub.md#checking-public-hub-transfer-rates).

**VM3925 rate steps.** Standard Quinn QUIC negotiated Swift FEC 1/4.
Both endpoints reported IPv4 route MTU 1500. Offered 10, 20 and
40 Mbps for 12 seconds with a 16-second drain bound. Each direction
advanced only after full authenticated delivery at 90% of target rate
or better. Higher download steps were skipped after the first miss.

| Direction | Offered Mbps | Received / target bytes | Receiver seconds | Mbps | Low Mbps |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 10 | 15000000 / 15000000 | 11.988 | 10.01 | 9.32 |
| Download | 10 | 13414400 / 15000000 | 12.725 | 8.43 | 0.075 |
| Upload | 20 | 30000000 / 30000000 | 12.012 | 19.98 | 6.41 |
| Upload | 40 | 45428736 / 60000000 | 12.370 | 29.38 | 4.34 |

Verified 103,843,136 application bytes. The third full second of
download delivered 9,436 bytes. Around the stall, JP2's inner TCP
sender recorded 276 unacknowledged segments against a congestion
window of 276, with 795,088 bytes still unsent. The acknowledgement
counter was unchanged between 2.44 and 2.74 seconds after the first
sender sample. The smoothed RTT estimate reached 1,333,663 µs.
The sender recorded one retransmission and no measured receive-window
limited time. Both outer UDP sockets reported zero sampled kernel
drops. None of these observations measures QUIC retransmissions or
locates the cause of the delay on the public path.

**Hong Kong at 80 Mbps.** The route MTU was still 1200, below the
IPv4 minimum for standard QUIC. Native TCP/TLS and HTTPS HTTP/2 used
Direct, default TCP MSS and a 10-second sender window per direction.
Both endpoints reported effective MSS 1148.

| Carrier | Direction | Receiver seconds | Mbps | Low Mbps |
| --- | --- | ---: | ---: | ---: |
| TCP/TLS | Upload | 9.994 | 80.05 | 63.27 |
| TCP/TLS | Download | 9.988 | 80.10 | 62.95 |
| HTTPS | Upload | 10.014 | 79.89 | 62.51 |
| HTTPS | Download | 9.982 | 80.15 | 62.49 |

Each sender wrote exactly 99,999,744 of 100,000,000 target bytes.
That is 24,414 complete 4096-byte blocks. All four receivers
confirmed the payload and checksum, 399,998,976 bytes in total.
The identical 256-byte shortfalls occurred before transmission.
All four runs remain partial under the exact byte rule. Each low
occurred in the first second. Subsequent complete seconds delivered
at least 75.53 Mbps. Neither carrier established an advantage here.

**VM3925 matched carriers.** Used the same JP2 port sequentially,
one 12-second 5 Mbps send window per leg, 7,500,000 target bytes
and up to 16 seconds of drain. Both stream carriers requested
client MSS 1400 with the raw capsule off and negotiated Direct.
Both ends reported effective MSS 1388. Standard QUIC negotiated
Swift FEC 1/4. These are comparisons of the deployed combinations.
The transport and record engine both vary.

| Carrier | Direction | Received bytes | Receiver seconds | Mbps | Low Mbps |
| --- | --- | ---: | ---: | ---: | ---: |
| TCP/TLS | Upload | 7500000 | 11.994 | 5.003 | 4.74 |
| TCP/TLS | Download | 7311360 | 15.450 | 3.786 | 0.35 |
| QUIC | Upload | 7499776 | 12.002 | 4.999 | 2.25 |
| QUIC | Download | 7500000 | 12.011 | 4.995 | 3.59 |
| HTTPS | Upload | 7499776 | 12.074 | 4.969 | 3.98 |
| HTTPS | Download | 2539520 | 13.384 | 1.518 | 0.83 |

Verified 39,850,432 application bytes. QUIC was the only carrier
to complete the download target. For TCP/TLS and HTTPS downloads,
JP2's sampled outer TCP retransmission counts reached 2,536 and
979 respectively. Sampled retransmitted bytes reached 3,112,774
and 1,068,933. These are cumulative socket observations. Dividing
the counts by transferred application bytes would not give a
packet loss probability. No TUN drops were observed.

**Scope and checks.** Measurements were sequential and overlapped
with local project checks. [Client identity](#public-hub-carrier-rotation-2026-12-14)
limits conclusions about shared CPU load. They show rates during
short windows. A different time or direction can change the result.
The data cannot distinguish provider QoS, filtering, competing
traffic and other path conditions. Keep automatic carrier choice
and claims about public classification out of these results.

The controller verified all temporary resources removed, matching
before and after host digests, unchanged routing, MTU, qdiscs and
JP2 production process and activation. Verified all 543,692,544
received application bytes across 14 runs. Local namespace inventory
ended empty. No daemon, client binary, wire or default changes.

Ran `python3 tools/check.py`. Rust passed 3,327 tests with six
ignored. Python ran 737 tests with five skips and two existing UDP
echo socket warnings. The simulator passed 1,895 tests and two
subtests. The fixed-rate case added during that run was picked up
in the separate rerun of its entire test group, which passed 338
tests including all nine [report tests](../tools/test_hub_wan_report.py).
Also checked the preceding 5 Mbps QUIC receipts with the same reader.

Local receipts are under
`work/common-hub-migration-20261214/wan-rate-steps/`. See
`ready.json`, `vm-results.json`, `hk-results.json`,
`matched/vm-results.json`, `check_routes.py`, `metrics-vm.txt`,
`check.log` and `final-group.log`. The historical public receipts
remain unchanged.

#### Hub QUIC transport observations, 2026-12-14

**FIX-07, implemented and integration-tested on Linux.** Common and
Hub share [one typed Quinn sample](../crates/l2tunnel-quic/src/transport_sample.rs).
Common keeps its existing counter names. Hub previously refreshed RTT
only every 64 DATAGRAM sends. The session now reads Quinn on existing
telemetry turns, including when writes stall. Local Hub
[status and peers](modules/multi-client-hub.md#reading-quic-transport-counters)
associate the observation with a peer, lane and generation. No extra
wire message, timer, default change or automatic carrier switch.

**JP2 and VM3925.** Repeated the [10 Mbps step](#public-hub-rate-steps-2026-12-14)
twice with native QUIC, Swift FEC 1/4, one TUN peer and a fresh
session per direction. Each sender had 12 seconds to write 15,000,000
bytes. The controller checked the new release on both hosts. The
receiver authenticated every byte written in all four cases. Rates
cover first payload through EOF. The low column includes only complete
one-second receiver intervals. These short paced runs measure delivery
at one target and do not establish maximum sustained speed.

| Trial | Sender → receiver | Bytes delivered | Receiver Mbps | Low Mbps | Drain s | JP2 median Quinn RTT ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | VM3925 → JP2 | 15,000,000 | 10.01 | 0.708 | 0.459 | 178.8 |
| 1 | JP2 → VM3925 | 15,000,000 | 10.02 | 3.947 | 0.068 | 102.6 |
| 2 | VM3925 → JP2 | 15,000,000 | 9.99 | 4.117 | 0.087 | 80.9 |
| 2 | JP2 → VM3925 | 13,852,672 | 7.86 | 0.022 | 2.154 | 74.1 |

JP2 polled its local control socket every 200 ms. Recomputed the
deltas between the first and last observations inside the JP2 inner
TCP_INFO window extended by 200 ms on each side. All counters were
monotonic within one generation, lane and record epoch per leg.
The following sender statistics describe downloads only. During an
upload, JP2 sends reverse traffic and cannot report the client's
outbound QUIC losses.

| Download | Quinn declared lost / sent | UDP payload bytes sent | Swift sources | Repairs | Retransmits | Peak sampled inner sender RTT ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 14,529 / 46,212 | 48,652,324 | 16,410 | 23,413 | 569 | 195.2 |
| 2 | 20,629 / 39,360 | 47,328,727 | 13,082 | 18,571 | 5,702 | 1,096.6 |

The second download delivered just 2,696 bytes in its second full
second. Its median outer RTT was lower even as peak inner RTT and
Swift retries rose. JP2 sent about 3.24 and 3.42 UDP payload bytes
per delivered application byte in the two windows, including recovery
and control traffic. Quinn can declare loss late or spuriously. Its
counts cannot establish how many packets disappeared on the wire.
Neither endpoint recorded inner TCP retransmissions, socket drops,
TUN drops or a Hub deadline. JP2 recorded zero peer queue drops.
These observations do not identify an ISP policy, GFW filtering or
the location of a bottleneck. HK was excluded from this QUIC repeat
because its [observed route MTU](#linux-hub-quic-route-limits-2026-12-14)
was 1200. Its earlier TCP and HTTPS measurements remain separate.

The controller removed temporary units, listeners, sockets, devices
and files. Both rounds preserved baseline host digests, routes, MTUs,
qdiscs and the JP2 production service process and activation.

**Isolated queue control.** A three-second TUN download with 35 ms
of delay each way and no injected loss still recorded 302 Quinn
loss declarations in 24,232 sends. With 10% injected in each
direction the counts were 4,360 / 28,071. With 26% down and 2% up
they were 2,359 / 9,356. The same release exposed samples through
both control commands for native DATAGRAM and omitted them for
legacy streams and UDP `quic-like`. The old build omitted them in
all cases.

To isolate the first observation, repeated the delay-only case with
no explicit shaper, alternating builds within each queue setting.
Changed only the two private netem queue limits between groups.
Read kernel qdisc drop deltas at both ends of every transfer.

| Limit in packets | Build | Median of three downloads, Mbps | Server egress drops by trial |
| ---: | --- | ---: | --- |
| 1,000 | Previous | 73.95 | 17,904 / 9,550 / 2,728 |
| 1,000 | Current | 90.52 | 22,760 / 25,703 / 18,991 |
| 40,000 | Previous | 246.34 | 0 / 0 / 0 |
| 40,000 | Current | 249.06 | 0 / 0 / 0 |

Reverse drops were zero throughout. The new sender's declared loss
counts matched all three small-queue drop deltas. One large-queue
run reported 13 declarations with zero qdisc drops. Delayed labs can
lose packets to a full queue even with random loss disabled. Preserve
queue counts alongside future rate comparisons. This experiment
does not locate drops on either public route. Lab defaults are unchanged.

**Verification.** Ran `python3 tools/check.py` with 3,328 Rust tests
passed and six ignored, 738 Python tests run with five skips and two
existing UDP echo socket warnings, and 1,895 simulator tests plus
two subtests passed. Rebuilt using
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`
(daemon `9eae8b6ae647`, control `3de7abaaa988`). Ran
`sudo python3 tools/opengfw_lab.py --run-matrix` in nine isolated
groups. All 288 verdicts matched the previous run, with 229 survivors,
59 expected policy blocks and zero failures. All 36 observation cases
passed. The 120 Hub UDP snapshots recorded zero receive queue overflows.

Ran `python3 tools/benchmark_protocol_matrix.py --output ...`
(13/13 Common) and `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 ...`
(16/16 Hub, 32 directions). Against the prior run, Common median
four-stream download went from 363.82 to 381.39 Mbps and median TCP
from 317.67 to 339.48 Mbps. The largest individual decline was 4.9%
for four-stream UDP quic-like FEC 1/8. Hub median download/upload
went from 509.84/485.76 to 557.47/567.60 Mbps. No unexpected
regression was observed. These short comparisons do not demonstrate
a speedup caused by telemetry. Namespace inventory ended empty.

Local receipts under `work/common-hub-migration-20261214/quic-counters/`
include `trial-{1,2}/vm-results.json`, their `verified.json` reports
from `tools/hub_wan_report.py`, `verify_transport.py`, `transport.txt`,
`control-summary.txt`, `queue_pairs.jsonl`, `queues.txt`,
`gfw-report.txt`, `common-compare.txt`, `hub-compare.txt`, hashes
and `check.log`.

#### Hub recovery cost on JP2 and isolated links, 2026-12-14

**FIX-07, Linux Hub diagnostics and matched download tests.** Kept
the [previous release](#hub-quic-transport-observations-2026-12-14)
and defaults unchanged. Tested whether the UDP payload cost observed
on JP2 was necessary to sustain delivery. In all comparisons, A is
Swift FEC with a negotiated 1/4 floor, B is Swift ARQ at 0/8 and C
is Swift FEC with a 1/8 floor. Both FEC modes can add repairs above
their negotiated floors. All three use native Quinn QUIC DATAGRAM.

**JP2 to VM3925, FEC and ARQ.** Used four consecutive fresh
sessions, one TCP download apiece at a 10 Mbps target over 12 seconds.
Same JP2 port, standard framing, no fallback or retries, TUN and path
MTUs 1400, one channel each way and 100 Mbps peer budget. This tests
the VM3925 path. The [HK path](#public-hub-rate-steps-2026-12-14)
had insufficient route MTU for native QUIC in the previous campaign.

| Order | Profile | Received bytes | Mbps | Lowest full second Mbps | UDP payload / delivered byte | Swift repairs | Swift retransmits |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | A | 15,000,000 | 9.89 | 4.497 | 3.24 | 23,293 | 696 |
| 2 | B | 6,635,520 | 3.84 | 1.359 | 1.46 | 15 | 1,967 |
| 3 | B | 5,758,976 | 3.45 | 1.413 | 1.44 | 5 | 1,601 |
| 4 | A | 13,070,336 | 7.12 | 1.057 | 3.40 | 17,403 | 5,328 |

Only the first sender reached the 15 MB target. Every written byte
arrived and matched its authenticated digest. ARQ used less than
half the UDP payload per application byte of either FEC run, but its
best rate was below the slower FEC rate. Disabling proportional repairs
would sacrifice delivery on this path. Swift ARQ can still emit
[a single tail probe](../crates/l2tunnel-swift/src/sender.rs#L555)
when idle so the receiver can discover missing data. The
[Hub counter](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs#L961)
includes tail and proportional repairs.

The highest adaptive tier, 3/2, appeared in 56 of 64 and 68 of 76
distinct observations in the FEC windows. Both ARQ windows stayed at
0/8. The final FEC run peaked at 2.04 seconds of sampled inner sender
RTT. Neither host reported kernel socket or TUN drops in these runs.
A high cost does not identify the loss mechanism or prove filtering.

**Isolated control.** Repeated A B B A and C A A C separately for
each loss profile. Each leg used its own Linux namespaces, a single
TCP download paced at 10 Mbps for up to eight seconds, MTU 1400,
100 Mbps outer shaping in each direction, 35 ms each way and
40,000-packet netem queues. Compared receiver hashes and byte counts
against the sender. Recorded JP2-equivalent server counters around
the transfer, including 320 ms for the last sample after completion.
This interval differs from the public observer window. For nonzero
loss, the first pair used seed 31248 and the second 48761, each
reset after warmup. Matching kernel seeds do not guarantee matching
packet histories across modes. Each table entry gives both trials
in that order. Costs are server UDP payload bytes per application
byte delivered.

| Loss down/up | A Mbps | B Mbps | A cost | B cost |
| --- | --- | --- | --- | --- |
| 0/0% | 10.001, 10.001 | 10.001, 10.001 | 1.441, 1.442 | 1.112, 1.112 |
| 10/10% | 10.002, 9.809 | 9.828, 9.953 | 1.748, 1.687 | 1.203, 1.213 |
| 26/2% | 10.002, 10.002 | 2.305, 1.982 | 2.417, 2.526 | 1.444, 1.464 |

| Loss down/up | A Mbps | C Mbps | A cost | C cost |
| --- | --- | --- | --- | --- |
| 0/0% | 10.000, 10.001 | 10.001, 10.001 | 1.441, 1.441 | 1.276, 1.276 |
| 10/10% | 10.001, 10.001 | 10.002, 10.001 | 1.750, 1.748 | 1.635, 1.635 |
| 26/2% | 10.001, 10.002 | 9.999, 10.009 | 2.415, 2.551 | 1.996, 2.501 |

Both FEC floors delivered all 10,000,000 bytes in every trial.
The lower floor saved about 11% on the clean delayed link. At
26/2% the savings ranged from 2% to 17% and both floors finished
at the same 5/4 adaptive tier. Neither the imposed random loss nor
its direction can be inferred for JP2 from these experiments.

**JP2 to VM3925, confirmed repair floors.** Repeated the public
download procedure in C A A C order. Checked the client's negotiated
numerator and denominator on every connection. The last column counts
distinct server samples at the maximum adaptive tier after eliminating
repeated timestamps.

| Order | Profile | Received bytes | Mbps | Lowest full second Mbps | UDP payload / delivered byte | 3/2 observations |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | C | 15,000,000 | 9.996 | 5.069 | 3.19 | 52/63 |
| 2 | A | 10,629,120 | 6.624 | 1.024 | 3.51 | 60/68 |
| 3 | A | 15,000,000 | 9.857 | 4.454 | 3.21 | 47/64 |
| 4 | C | 11,902,976 | 6.594 | 1.294 | 3.43 | 67/76 |

Both floors met the target once and missed once. Most observations
were already well above either floor. There is no consistent speed
advantage here to justify a default change. These are short, sequential
transfers at an offered rate, sensitive to changes along the path.
Across the two public comparisons, all 92,996,928 written bytes
matched at the receivers. The deployment controller verified the
binaries on both hosts, cleaned up each temporary session and confirmed
unchanged route, qdisc, MTU, host digests and JP2 production activation.

**Transient loss control.** Used four further 32-second downloads in
the shaped lab with 26/2% loss initially. Turned random loss off on
both owned egress queues about 7.15 seconds after launching the
receiver. Rechecked delay, shaping rate and queue limits. Timed the
first observed return to the floor from completion of the two changes
and readback. Sampled about every 100 ms. Both qdiscs recorded zero
further drops. All four receivers verified 40,000,000 bytes.

| Floor | Seed | First tier after change | Return to floor, s | Longest observed interval without new sources before return, s | Sources / repairs until return |
| --- | ---: | --- | ---: | ---: | ---: |
| 1/8 | 31248 | 3/2 | 24.36 | 5.86 | 28,487 / 19,781 |
| 1/4 | 31248 | 5/4 | 12.03 | 0 observed | 14,713 / 10,852 |
| 1/4 | 48761 | 5/4 | 12.82 | 0.83 | 15,556 / 11,081 |
| 1/8 | 48761 | 5/4 | 15.86 | 0 observed | 19,511 / 11,787 |

Between the first post-change observation and the return to the floor,
the server recorded zero additional Swift retransmits or Quinn loss
declarations in every trial. Idle spans use the first and last native
sample timestamps with the same cumulative source count. Shorter gaps
can be invisible. The longest interval includes a 5.86-second stretch
without new sources. Its cause is unresolved. Even the uninterrupted
1/4 trial sent 10,852 repairs while stepping down over 12 seconds.

The [adaptive controller](../crates/l2tunnel-swift/src/sender/adaptive.rs#L108)
normally requires eight qualifying clean windows per downward step,
at least 250 ms apart with nonzero repairs. It accumulates sources
across short windows and can hold a tier when feedback still reports
gaps. This fits the two-second steps recorded in the uninterrupted
1/4 run. A faster decrease needs a repeat-loss control to detect
extra stalls when loss returns. These isolated changes do not show
that loss stopped on the public route.

**Measurement changes and validation.** The
[shared stream meter](../tools/benchmark_stream.py) now samples
installed netem queues with or without a seed. Each direction records
the requested random loss separately from the observed root qdisc
limit and counter changes. Backlog and queue length remain gauges.
A missing qdisc, a counter reset or a changed limit invalidates an
observed stream. On a lossy link the kernel's total includes both
loss injection and queue exhaustion. It cannot apportion those causes.

Ran seven isolated cases through the Hub and 100/10 benchmark
`run_cell` entry points, three seconds per direction. All 14 streams
had verified byte counts and both queue boundaries. On the unshaped
Hub delay-only case, server egress recorded 25,223 drops during
download at the 1,000-packet limit. Both 100/10 cases without
random loss, Hub QUIC and Common quic-like, recorded zero drops at
the 40,000-packet limit. These setups also differ in shaping. Use
the [paired queue comparison](#hub-quic-transport-observations-2026-12-14)
to isolate the limit. Also checked unseeded and seeded Hub at 10/10%
and both shaped modes at 10/2%. The private namespace inventories
ended empty and the host inventory stayed empty.

The [offline checker](../tools/hub_wan_report.py) accepts an explicit
[direction schedule](modules/multi-client-hub.md#checking-public-hub-transfer-rates)
and still requires both directions by default. For downloads with
server QUIC observations, it recomputes the UDP cost from the server
clock and cumulative counters. Invalid lane, generation, epoch,
clock and counter transitions fail validation. Rechecked 18 earlier
legs across the two routes. Ran
`python3 -B -m unittest tools.test_benchmark_stream tools.test_hub_wan_report`
(53 passed) and `python3 tools/check.py` (3,328 Rust tests passed,
six ignored, 744 Python tests run with five skips, 1,895 simulator
tests and two subtests passed). Two existing UDP echo socket warnings
remain. No protocol, release binary, wire or runtime change.

Local evidence under `work/common-hub-migration-20261214/recovery-cost/`
includes `ready.json`, `leg-*/vm-results.json`, `leg-*/verified.json`,
`floor-public/`, `boundaries.jsonl`, `pace.jsonl`, `floors.jsonl`,
`review.py`, `review.txt`, `floor_verify.py`, `transient.jsonl`,
`transitions.txt` and `check.log`.

#### Swift recovery during recurring loss, 2026-12-14

**FIX-07, sustained public downloads.** JP2 used the unchanged Linux
release from the [previous comparison](#hub-recovery-cost-on-jp2-and-isolated-links-2026-12-14).
Each row is one new session. The receiver rate includes the time it
took to finish delivery. The minimum covers complete receiver seconds.

| JP2 destination | Hub carrier and mode | Target Mbps × sender seconds | Verified bytes | Receiver Mbps | Minimum Mbps | Drain seconds |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| VM3925 | Native QUIC DATAGRAM, Swift FEC 1/4 | 10 × 35 | 37,027,840 | 7.18 | 0 | 6.318 |
| HK | TCP/TLS Direct | 80 × 20 | 199,999,488 | 80.08 | 55.54 | 0.059 |
| HK | HTTPS/H2 Direct | 80 × 20 | 199,999,488 | 80.07 | 61.26 | 0.059 |

All written bytes arrived with matching digests. All three senders
fell short of the scheduled volume, by 6,722,160 bytes on VM3925
and 512 bytes on each HK leg. These paced transfers do not establish
maximum rates. The HK connections used MSS 1148 with 18 and zero
inner TCP retransmissions respectively. The previously observed HK
route MTU of 1200 precluded native QUIC. A cross-route comparison
cannot isolate the carrier, QoS or filtering.

On VM3925 the 40th receiver second was empty. JP2 sent 122,453,921
UDP payload bytes (3.31 per delivered application byte). Quinn
declared 48,762 packets lost while sending 100,949. Those counters
cannot measure physical packet loss directly. Swift sent 34,224
sources, 51,592 repairs and 9,912 retransmissions. The adaptive
ratio was 3/2 in 201 of 209 distinct samples. The peak sampled
inner TCP RTT was 4.49 seconds and the peak sampled Quinn RTT was
178 ms. There were zero inner TCP retransmissions and no observed
socket or TUN drops. Late in the JP2 trace the source count held at
34,223 for about 4.2 seconds while Swift sent 394 retransmissions
and 91 repairs. Endpoint clocks are independent. These samples do
not identify the cause of the gap at the receiver.

**Decision on faster FEC reduction.** Kept the existing controller.
A local experiment shortened subsequent clean steps above a 1/2
ratio from eight to four qualifying windows after the first normal
decrease. It required sustained ACK progress, at least four reports
per window, no missing sources or retries and no oscillation penalty.
It never ran on the public endpoints.

For each schedule we paired 32 seeds at both 1/4 and 1/8 floors.
The first four schedules start with seven seconds of 26% forward
and 2% reverse loss. The table shows aggregate changes in forward
Swift bytes and retransmissions. The last column compares median
per-run maximum ordered delivery gaps ending at or after 13 seconds.

| Loss after initial episode | Swift bytes | Retransmissions | Gap in ms, existing → experiment |
| --- | ---: | ---: | ---: |
| None | −4.06% | unchanged | 2 → 2 |
| Seven seconds starting at 13 s | −0.13% | +6.06% | 23 → 25 |
| Seven seconds starting at 16 s | −0.92% | +8.43% | 27 → 51 |
| Three seconds every ten seconds | −0.39% | +4.61% | 21 → 22.5 |

With loss returning at 16 seconds, the gap increased in 53 of 64
pairs. Continuous 26% and 10% forward loss controls were unchanged.
A six-window variant saved 2.03% after a single episode but raised
the worst late gap from 66 to 79 ms when loss returned at 16 seconds.

**Isolated Linux Hub.** Repeated the single and 13-second recurrence
profiles on native QUIC with 1400-byte TUN, 100 Mbps links, 35 ms
each way and 40,000-packet queues. Used seeds 31248 and 48761 at
both floors and alternated build order. All 16 transfers delivered
43,750,000 verified bytes at a 10 Mbps target over 35 seconds.
For a single episode the median time from clearing loss to observing
the floor fell from 14.85 to 10.93 seconds. Median UDP payload per
application byte fell from 1.793 to 1.781, while median retries
rose from 137 to 184. With recurrence the respective figures were
2.355 to 2.325 and 227.5 to 277. Parallel runs used disjoint CPU
sets but shared a host. One existing-build transfer paused between
reads for 2.612 seconds. Eight instrumented repeats delivered the
full volume with maximum intervals of 142–266 ms, zero inner TCP
retransmissions and no TUN drops. That pause remains unexplained.

**Reproducing clustered loss.** Run the
[Swift example](../crates/l2tunnel-swift/examples/adaptive_recovery.rs)
with the following command.

```sh
cargo run --release --locked --offline -p l2tunnel-swift --example adaptive_recovery -- --all
```

Each run checks 35,000 ordered 1,250-byte payloads with a virtual
clock, 35 ms one way, up to one new packet and eight forward slots
per millisecond. Loss decisions depend on seed, time and slot.
Swift bytes exclude feedback and outer framing. The tail starts
when Swift emits the last new source and ends at final delivery.
All 512 rows matched the corresponding standalone replay metrics.

Both tail schedules use 26% forward loss through 30 seconds, then
48% nominal loss, with 2% feedback loss throughout. Sharing one
forward drop decision across a 20 ms interval changes the distribution
of losses. Realized drop counts can differ between schedules.

| Forward loss after 30 s | Median tail ms | Maximum tail ms | Maximum gap ms | Runs with gap over 1 s |
| --- | ---: | ---: | ---: | ---: |
| Independent per slot | 35 | 190 | 400 | 0/64 |
| Shared across 20 ms | 274.5 | 5,849 | 4,873 | 12/64 |

At seed 24 and floor 1/4, the [sender](../crates/l2tunnel-swift/src/sender.rs#L407)
sent three copies of source 34,229 at each of 36,196, 37,813 and
39,813 ms. All nine dropped. The next three passed at 40,813 ms,
and ordered delivery resumed at 40,848 ms. This replay demonstrates
a mechanism in Swift. Whether the JP2 route exhibits this loss
pattern remains unknown.

**Exploratory retry spacing.** In a separate local replay with the
same library, held extra copies of consecutive same-source sends
within a poll batch after the final source. Retained the first copy
and delayed the others by one or two spacing intervals. Each delayed
copy consumed a forward slot on release, still capped at eight per
millisecond. The sender had already counted those copies as sent.
This models an external queue and cannot validate sender timing or
cancellation. The 128 zero-delay controls matched the original
tail profiles. All 384 replays delivered the expected payloads.

| Spacing | Clustered runs with tail over 1 s | Maximum tail ms | Tails improved / worse | Largest increase ms | Runs with late gap over 1 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 8/64 | 5,849 | — | — | 12/64 |
| 5 ms | 6/64 | 3,750 | 7 / 4 | 2 | 12/64 |
| 20 ms | 5/64 | 3,750 | 9 / 4 | 1,186 | 12/64 |

At seed 24 with floor 1/4 the tail fell to 2,185 and 657 ms
respectively. The 20 ms setting left four queued copies across
all clustered runs at final delivery. Under independent loss, 5 ms
spacing preserved all tail times while raising two late gaps by up
to 4 ms. At 20 ms, two tails grew by up to 15 ms.

A follow-up varied the interval sharing one forward loss decision
across 1, 5, 10, 20 and 40 ms. All 640 runs delivered in order.
The repeated 20 ms controls and 5 ms spacing results matched the
first experiment. At 1, 5 and 10 ms, spacing copies by 5 ms changed
neither tail times nor maximum late gaps. At 40 ms it lengthened
12 of 64 tails by up to 901 ms, improved none and raised the number
of tails over one second from eight to ten. No delayed copies were
pending at completion. At seed 15 the tail rose from 261 to
1,162 ms at both floors. At 1/4 with spacing, source 34,078 finally
got through at 35,685 ms. Source 34,079 missed at 35,675 and
35,680 ms and next went out at 36,127 ms. Keep the current policy.
A fixed spacing interval is unreliable across these schedules. Investigate when
the oldest missing source becomes eligible for a new attempt,
including feedback and idle probe timing, before changing the sender.

**Validation.** The experimental build passed `python3 tools/check.py`.
The isolated OpenGFW matrix reproduced all 288 verdicts (229 survived,
59 expected blocks, zero errors). All 13 Common and 16 Hub speed
cases completed. Individual throughputs varied. In three alternating
repeats per build, delayed native QUIC median download/upload moved
from 48.53/53.28 to 51.47/46.26 Mbps and QUIC-like from 52.81/41.54
to 45.16/41.09 Mbps. These data do not rule out regressions.
Reverted the experiment and rebuilt `l2tunneld` and `l2tunnelctl`
in release mode. Both SHA-256 digests matched the original binaries.
The host namespace inventory was empty after cleanup.

Ran `python3 tools/check.py` again on the restored build (3,328 Rust
tests passed, six ignored, 744 Python tests run with five skips,
1,895 simulator tests and two subtests passed). The two existing
UDP echo socket warnings remain. After adding the last two replay
profiles, independently reran the three example tests in test and
release profiles, `cargo fmt --all --check`, strict all-target
workspace Clippy with all features, and `python3 -B tools/check_checklists.py`.

Local evidence under `work/common-hub-migration-20261214/fec-cooldown/`
includes `sustained/leg-*/results.json`, `verify-public.py`,
`candidate.patch`, `lab_stats.txt`, `stalls.jsonl`, `extended.csv`,
`crosscheck.txt`, `replay/summary.txt`, `replay/trace.txt`,
`replay/spacing-report.txt`, `replay/lengths-report.txt`,
`replay/trace15.txt`, `gfw-report.txt`, `compare.txt`, `delayed.jsonl`,
`final.sha256` and `final-check.log`.

#### Swift feedback and idle probes on Hub QUIC, 2026-12-14

**FIX-07, tracing recovery.** Kept the release retry policy, control
wire and peer meter format unchanged. The
[Swift sender](../crates/l2tunnel-swift/src/sender.rs) counts accepted
feedback, reports requesting the cumulative ACK base and reports
that actually queued that source. Duplicate offsets within one report
count once. Repeated requests for an already queued source or a retry
still inside its timeout are visible separately from new retry batches.
The [QUIC runner](../crates/l2tunnel-runtime/src/hub/session_runner.rs)
publishes this state on the existing lane sampling turn. See
[local Swift recovery observations](modules/multi-client-hub.md#local-swift-recovery-observations)
for the fields and limits.

**Previously recorded public downloads.** Rechecked nine JP2 to
VM3925 QUIC downloads at a 10 Mbps target with the
[WAN report](../tools/hub_wan_report.py). The sender clock gives
the interval between samples with an unchanged source count and a
rising retransmission count. A dash indicates no qualifying interval.
The earlier builds lacked ACK base and request counters.

| Sender seconds | Swift mode and floor | Receiver Mbps | Longest observed interval ms | Retries | Repairs |
| ---: | --- | ---: | ---: | ---: | ---: |
| 12 | FEC 1/4 | 9.89 | — | — | — |
| 12 | ARQ | 3.84 | 267 | 1 | 2 |
| 12 | ARQ | 3.45 | 172 | 14 | 1 |
| 12 | FEC 1/4 | 7.12 | 1,716 | 496 | 82 |
| 12 | FEC 1/8 | 10.00 | 155 | 19 | 0 |
| 12 | FEC 1/4 | 6.62 | 229 | 33 | 18 |
| 12 | FEC 1/4 | 9.86 | 232 | 137 | 32 |
| 12 | FEC 1/8 | 6.59 | 598 | 6 | 9 |
| 35 | FEC 1/4 | 7.18 | 4,227 | 394 | 91 |

In the last run JP2 received reverse datagrams during the interval.
Those datagrams need not contain Swift feedback. The original trace
cannot distinguish between repeated requests for one source and
progress across several holes. It also cannot establish physical
loss, QoS or filtering. The
[HK Direct sessions](#swift-recovery-during-recurring-loss-2026-12-14)
do not use Swift. No new public deployment was made in this step.

**Controlled reproduction.** Under the previous 35-second replay
schedule, the new sender reproduced all 512 CSV rows byte for byte.
Three traces at the 1/4 floor show distinct failures of ordered
delivery. Each interval below has an unchanged ACK base.

| Loss grouping and seed | Interval ms | ACK base | Unconfirmed | Feedback blocks | Head requests | Head batches queued | Idle repairs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 24 | 36,010–40,815 | 34,229 | 225 | 15 | 15 | 4 | 21 |
| 10 ms, 16 | 35,154–39,327 | 34,453 | 1 | 0 | 0 | 0 | 21 |
| 40 ms, 32 | 35,253–40,327 | 34,334 | 120 | 0 | 0 | 0 | 21 |

In the first trace the receiver requested source 34,229 at 36,010,
36,011 and 36,012 ms, before the 115,385 µs retry timeout allowed
a repeat. The timer guards retries. Its expiry alone does not queue
a new one. A probe at 36,126 ms elicited another request at 36,196 ms.
After two more lost probe bursts the next eligible request arrived
at 37,813 ms. A repair covers at most the newest 64 sources, so it
cannot directly recover this older hole. In the second trace only
the final source remained. A probe could recover it directly. In
the third trace the first head request after the interval arrived
at 40,328 ms. A retry-only report would miss both quiet intervals.

**Timing experiments.** Ran the baseline and 26 temporary source
variants outside the workspace build, each across 384 runs with 70 ms
RTT, seeds 1–32, two FEC floors and six loss patterns. The patterns
after 30 seconds were independent loss per slot or one shared loss
decision per 1, 5, 10, 20 or 40 ms. All payloads arrived in order.
Restarting the probe timer on an eligible head request outside the
coding window improved seven tails and worsened four, by up to
516 ms. Two more feedback reports 150 ms apart after the normal
reports improved 40 tails with none worse in this set.

Checked eight variants and the original separately on 640 cases each,
seeds 33–64 at 30, 70, 130 and 180 ms RTT, floor 1/4, with the same
patterns except 1 ms grouping. Each tail runs from last source emission
to final ordered delivery. All 5,760 transfers completed. The table
shows selected results relative to the original, including paired
regressions hidden by aggregate improvements.

| Offline schedule | Tails over 1 s | Maximum ms | Faster / slower | Largest increase ms |
| --- | ---: | ---: | ---: | ---: |
| Original | 99 | 13,646 | — | — |
| Two more reports 150 ms apart | 76 | 10,156 | 74 / 16 | 4,232 |
| Four more reports 250 ms apart | 82 | 10,156 | 59 / 16 | 1,970 |
| Space redundant probes evenly after initial backoff | 84 | 6,850 | 61 / 8 | 1,577 |
| Space probes starting with the first burst, up to one retry interval apart | 63 | 7,072 | 106 / 30 | 5,024 |

The feedback variants target gaps older than the coding window
without local stream pressure. The probe variants split redundant
heavy-FEC probes when the reported recent loss count is zero and
RTT is known. They use synchronous polling in the replay. They do
not qualify asynchronous carrier custody, wakeups or production
performance. The last variant also lengthened one independent-loss
tail from 476 to 607 ms. None of the variants is enabled.

**Linux Hub QUIC validation.** Rebuilt the release daemon and
controller. Compared both builds over isolated Linux TUN with a
1400-byte MTU, native QUIC, Swift FEC 1/4, one channel in each
direction, 100 Mbps links, 35 ms each way and 40,000-packet queues.
Paced one TCP download at 10 Mbps for 12 seconds per session. Used
two independent directional loss settings, with seeds 31248 and
48761. Reversed build order between seeds. All eight runs delivered
15,000,000 bytes and matched the sender SHA-256 digest.

| Forward / reverse loss | Seed | Original Mbps | Observed build Mbps | Feedback reports | Head requests | Head retry batches | Idle repairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 26% / 2% | 31248 | 10.05 | 10.00 | 7,241 | 42 | 34 | 0 |
| 26% / 2% | 48761 | 10.01 | 10.00 | 6,230 | 38 | 27 | 6 |
| 48% / 2% | 31248 | 9.87 | 10.06 | 6,637 | 78 | 56 | 15 |
| 48% / 2% | 48761 | 10.20 | 10.20 | 7,063 | 72 | 64 | 75 |

Rates use the first received bytes through EOF. The counters use
the full instrumented server observation including drain. In the
first 48% run with the new build, the longest interval with a fixed
source count and ACK base was 209 ms. One source remained unconfirmed
and the sender emitted six probes. It accepted three feedback reports
without a head request. The last requested sequence was 14,256,
already retired relative to ACK base 14,372. This is why the report
separates head requests from feedback traffic. The 26% runs' longest
read intervals were 157 and 317 ms with the new build versus 75 and
94 ms originally. At 48% they were 237 and 313 ms versus 383 and
253 ms. Two runs per build and condition cannot establish latency
equivalence. With 48% forward loss the test applied impairment after
setup. One original-build qdisc change timed out before sending data.
Reran only that case with the setup allowance raised from 2 to 30 s.
These independent losses do not reproduce a measured JP2 loss pattern.

**Regression checks.** Ran `cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
The isolated `sudo python3 tools/opengfw_lab.py --run-matrix` cases ran
in nine private namespace groups. All 288 verdicts matched the prior
release (229 survived and 59 expected blocks). All 36 observation
cases passed and all 120 Hub snapshots had zero UDP worker queue drops.
OpenGFW is a lab control. It cannot identify policies on the JP2 route.

Ran `python3 tools/benchmark_protocol_matrix.py --output …` and
`python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output …`
twice. The initial Common run passed 12/13. The 1500-over-1280 case
lost all small pings despite a successful large DF ping, valid capture
and working transfers. All 16 Hub cases passed, but the first run
also had lower rates on legacy and Direct carriers. Lab setup processes
were observed waiting on the kernel routing lock during concurrent
tests. The cause of the ping loss remains uncertain.

The complete repeats passed 13/13 Common and 16/16 Hub with zero
ping loss at both sizes in the previously failing case. Median Mbps
across cells are shown below. Individual cases vary substantially.
The table uses the earlier QUIC counter build as the reference.

| Metric | Earlier build | Initial run | Repeat |
| --- | ---: | ---: | ---: |
| Common four-stream test | 381.39 | 190.59 | 434.47 |
| Common TCP over TUN | 339.48 | 188.27 | 353.32 |
| Hub download | 557.47 | 283.35 | 573.76 |
| Hub upload | 567.60 | 320.62 | 619.09 |

The repeated native Hub QUIC 70 ms, 10% loss cell was down from
66.57/50.10 to 47.58/41.27 Mbps download/upload. To compare with
the immediately preceding binaries under the same conditions,
alternated the two builds on fixed CPU sets within each pair. Each
direction used native QUIC, Swift FEC 1/4, TUN MTU 1500 and a
four-second stream. The impaired pairs used matching netem seeds
(31248, 48761 and 9237). The 1,000-packet queues count both injected
loss and queue exhaustion in the same drop total.

| Added RTT and configured loss per direction | Median download Mbps, original → new | Median upload Mbps, original → new | Pairs faster on new build, download / upload |
| --- | ---: | ---: | ---: |
| 0 ms, 0% | 464.03 → 460.92 | 457.38 → 460.52 | 4/9 and 6/9 |
| 0 ms, 10% | 460.34 → 437.93 | 462.34 → 454.68 | 2/9 and 2/9 |
| 70 ms, 10% | 56.48 → 45.44 | 47.31 → 46.75 | 4/9 and 6/9 |

At 70 ms, the median paired download change was −10.06%.
Download rates ranged from 42.94 to 68.65 Mbps originally and
36.44 to 64.79 Mbps with observations. Median server qdisc drops
as a fraction of packets sent plus dropped were 38.90% and 38.23%.
The corresponding ratios at zero added delay were 10.00% and 9.99%.
The lowest 10% loss, zero added delay download was 240.20 Mbps
on the new build. It remains in the comparison. The median paired
download change for that condition was −4.75%.

For six additional matched pairs at 70 ms and 10% loss, used
the lab's 40,000-packet namespace pair without a rate cap. The
normal Hub seed checker rejected the wider queue before traffic,
so the larger-queue trials used the existing `bm100` pair with
the same Hub settings and read back both directional seeds and
limits. One TCP listener failed to become ready within five seconds.
Preserved that receipt and repeated the incomplete case. Median
server drop fractions fell to 10.02% and 9.99%. Median download
rates were 226.645 and 180.22 Mbps, with the new build faster in
two of six comparisons. Median paired download change was −20.85%.
These are separate trial groups on a shared host. The wider queue
improved observed rates for both builds. It does not explain the
entire difference between them.

**Open performance finding.** The matrices passed on repeat but
the paired loss tests leave a possible regression. No public
endpoint was changed in this step. Before deploying
the additional observations, isolate the cost of request counting
from the cost of publishing the larger sample, and repeat matched
runs on a quiet host. The replay results establish unchanged codec
output and timing under an injected clock, not equal CPU cost.

Ran `python3 tools/check.py` (3,329 Rust tests passed, six ignored,
748 Python tests run with five skips, 1,895 simulator tests and two
subtests passed). The existing UDP echo test emitted two socket
warnings. The focused sender test covered reserved and ordinary
storage, duplicate offsets, queued requests, the retry boundary,
invalid reports and ACK progress. The live Linux Hub QUIC test
checked an idle sender sample. All 16 WAN report tests passed.
Private lab cleanup checks passed and the host namespace inventory
was empty. No remote CI or device qualification.

Local evidence under `work/common-hub-migration-20261214/swift-probe/`
includes `verified-public.txt`, `retry-history.json`, `proof.txt`,
`current/trace.txt`, `hold-summary.txt`, `steady_hold.txt`,
`spread_hold.txt`, `release.sha256`, `lab-verified.json`,
`gfw-report.txt`, `first-summary.txt`, `repeated-comparison.txt`,
`paired-rates.txt`, `wide-rates.txt`, `focused.log` and `check.log`.

#### Carrier delivery intervals and Hub queue limits, 2026-12-14

**FIX-07, public Hub evidence.** Rechecked 13 existing transfers from
the [rate steps](#public-hub-rate-steps-2026-12-14) and
[sustained downloads](#swift-recovery-during-recurring-loss-2026-12-14).
The [WAN checker](../tools/hub_wan_report.py) now counts complete
receiver seconds delivering strictly less than half the offered rate.
The denominator includes drain through EOF, starting at first payload.
Empty trailing whole seconds count as zero. The last partial second is
excluded from the counts and included in total Mbps. The threshold
is descriptive and does not change the existing step criteria.

| Client | Hub carrier | Target Mbps × sender seconds | Download Mbps | Download seconds below half / complete | Upload Mbps | Upload seconds below half / complete |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| VM3925 | TCP/TLS Direct | 5 × 12 | 3.786 | 5/15 | 5.003 | 0/11 |
| VM3925 | Native QUIC Swift FEC 1/4 | 5 × 12 | 4.995 | 0/12 | 4.999 | 1/12 |
| VM3925 | HTTPS Direct | 5 × 12 | 1.518 | 13/13 | 4.969 | 0/12 |
| HK | TCP/TLS Direct | 80 × 10 | 80.096 | 0/9 | 80.047 | 0/9 |
| HK | HTTPS Direct | 80 × 10 | 80.146 | 0/9 | 79.891 | 0/10 |
| VM3925 | Native QUIC Swift FEC 1/4 | 10 × 35 | 7.181 | 15/41 | — | — |
| HK | TCP/TLS Direct | 80 × 20 | 80.076 | 0/19 | — | — |
| HK | HTTPS Direct | 80 × 20 | 80.070 | 0/19 | — | — |

Only the 5 Mbps TCP/TLS upload and QUIC download reached the exact
byte targets. All written bytes matched the receiver digests. Each
HK leg fell short by 256 or 512 bytes at the sender. The 1200-byte HK
route MTU prevented a native QUIC comparison. These are paced tests.
They cannot establish ceiling rates. The directional difference on
VM3925 warrants repeated, interleaved trials on the same route with
matched offers and fresh sessions. The carrier, recovery engine and
time window varied. No endpoint evidence identifies provider QoS,
GFW filtering or a specific location of loss. Keep route, direction,
carrier and negotiated mode separate when choosing a profile.

**Linux lab.** Added [explicit netem limits](modules/multi-client-hub.md#comparing-hub-queue-limits)
to the Hub benchmark. Both limits passed the native QUIC 70 ms,
10% cell with four-second streams and seed 31248. Server download
drop fractions were 10.07% at 1,000 packets and 10.00% at 40,000.
The previous 39% observation therefore does not recur on every
small-queue run. A configured queue size alone cannot establish
overflow. The kernel combines injected loss and queue drops.

**Release comparison.** Repeated native QUIC, Swift FEC 1/4, TUN
MTU 1500 on two disjoint CPU sets on the shared host. Each group
used four blocks with seeds 31248, 48761, 9237 and 28813. Each
block contained all four server/client combinations of the binary
pair from the [previous comparison](#swift-feedback-and-idle-probes-on-hub-quic-2026-12-14).
Each combination appeared once in every order position. Checked
both running executable digests, both directional seeds, limits
and endpoint byte counts for every stream. Each new session ran
a four-second upload followed by a four-second download.

| Added RTT, queue packets | Server / client | Median download Mbps | Median upload Mbps |
| --- | --- | ---: | ---: |
| 0 ms, 1,000 | Earlier / earlier | 114.23 | 147.05 |
| 0 ms, 1,000 | New / earlier | 146.79 | 117.18 |
| 0 ms, 1,000 | Earlier / new | 116.38 | 144.81 |
| 0 ms, 1,000 | New / new | 158.91 | 136.28 |
| 70 ms, 40,000 | Earlier / earlier | 122.76 | 61.13 |
| 70 ms, 40,000 | New / earlier | 88.02 | 41.34 |
| 70 ms, 40,000 | Earlier / new | 75.33 | 73.83 |
| 70 ms, 40,000 | New / new | 96.31 | 71.05 |

At 70 ms the new pair was slower in three of four downloads
(median paired change −22.76%) and faster in three of four uploads
(+48.77%). Changing only the server improved four of eight downloads.
Changing only the client improved three of eight. At zero delay the
new pair was faster in all four downloads. Host load varied markedly
and overlapped with a build and project checks. No CPU set was
exclusive. Keep the possible lossy download regression open.

**Cost of request counting.** Built a temporary release executable
from an archive of `d06432f`. Two test-only switches independently
controlled counting cumulative head requests and including the
Swift observation in the lane sample. They were read once at lane
startup. The production workspace binaries retained their original
digests. The diagnostic executable stayed in private Linux labs.

First used the same modified Swift library source in an optimized,
single-thread timing test. Generated actual receiver feedback for
64 source transmissions using Swift ARQ and repeated the same
report at a fixed timestamp with any requested retries already
queued. Checked the feedback, head and retry counters. Alternated
order over 16 pairs per row with 200,000 calls per timed batch.

| Requests per report | Counting off, median ns/call | Counting on, median ns/call | Median paired difference ns/call |
| ---: | ---: | ---: | ---: |
| 0 | 38.52 | 38.23 | −0.72 |
| 1 | 41.17 | 40.34 | −0.46 |
| 8 | 62.08 | 61.11 | +0.01 |
| 32 | 128.71 | 133.29 | +4.14 |

These small differences include scheduling noise. This test omits
advancing ACKs, fresh retry enqueue work, packet I/O and telemetry.
It does not measure end-to-end speed.

**Independent switches.** Checked both running daemon hashes and
the selected switches at both ends in four separate sessions. Read
the server control socket after a two-second download. With sample
publication off, both sessions omitted Swift recovery. With it on,
the counting-disabled session showed 259 feedback reports, zero
head requests and zero retry batches. The enabled session showed
594 reports, 11 head requests and seven retry batches. The timed
trials below used no control socket. They exercise in-process
publication and exclude JSON serialization and polling.

Ran eight four-session blocks at 70 ms added RTT, 10% loss per
direction and 40,000 packets per queue. Reused the release trial
order with the switch positions replacing the endpoint versions.
Each CPU set ran four blocks with different seeds. Both endpoints
used the same setting. One preflight could not verify both startup
markers before traffic. Retained the error and restarted at the
unmeasured case with a bounded log recheck. The repeat found both
markers immediately. All 32 measured cases passed.

| Switch enabled | Download faster | Median paired download change | Median paired upload change | Median paired download CPU cost change |
| --- | ---: | ---: | ---: | ---: |
| Count requests, publication held fixed | 7/16 | −3.96% | +0.66% | −1.66% |
| Publish Swift sample, counting held fixed | 7/16 | −4.51% | +18.77% | −1.62% |
| Both versus neither | 3/8 | −4.65% | +36.23% | −4.63% |

CPU cost combines both daemons' user and kernel seconds per GB of
delivered application data. The 16 contrasts per switch share eight
blocks. Treat them as descriptive comparisons. With both off, download
ranged from 34.02 to 212.70 Mbps. With both on it ranged from 46.11
to 141.51 Mbps. Median server drop fractions were 10.07% and 10.04%.
The one-minute host load average at trial start ranged from 159 to
204. Neither switch shows a consistent added CPU cost here. The
temporary binary retains the same structure sizes and executable
layout across the four settings. It cannot isolate differences
in memory layout or generated code between the release builds.

**Decision.** Keep production and recovery settings unchanged.
Repeat the paired delayed-link tests on a quiet host before deploying
the new observations. Preserve the separate public carrier comparisons
above. No fresh Internet traffic or production changes in this step.

**Checks.** Ran the two focused unittest modules (62 passed) and
`python3 tools/check.py` (3,329 Rust tests passed, six ignored, 753
Python tests run with five skips, 1,895 simulator tests and two
subtests passed). Two existing UDP echo socket warnings remain.
The 32 release and 32 diagnostic measurements used isolated Linux
namespaces. All private inventories were empty after the runs and
the host namespace list was empty. No remote CI or device tests.

Local evidence under `work/common-hub-migration-20261214/quic-isolation/`
includes `wan.txt`, `public.json`, `cli.jsonl`, `release-complete.txt`,
`variant.patch`, `variant.sha256`, `micro_report.txt`, `proof.txt`,
`lab-report.txt`, the raw per-session JSONL files, `focused.log` and
`check.log`.

#### Public Hub carrier rotation, 2026-12-14

**FIX-07, JP2 to Hong Kong.** Reused the exact binary pair from
the [sustained transfers](#swift-recovery-during-recurring-loss-2026-12-14)
and the earlier 80 Mbps, ten-second offer. Between 19:27 and
19:30 UTC the deployment controller ran four fresh, sequential,
single-stream downloads, reversing the order in the second round.
Both native TCP/TLS and HTTPS negotiated Direct with no compression,
device and path MTUs 1400, one channel each way and a 100 Mbps peer
budget. Both used default MSS. JP2 reported route MTU 1500, HK 1200
and the sender observed MSS 1148 in every session. No native QUIC
rate is available for this HK path.

| Round | Order | Hub carrier | Receiver Mbps | Lowest full second Mbps | Drain ms | JP2 sampled outer TCP retransmissions |
| ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 1 | 1 | TCP/TLS | 80.150 | 64.230 | 58.6 | 2 |
| 1 | 2 | HTTPS | 80.216 | 62.515 | 58.2 | 4 |
| 2 | 1 | HTTPS | 80.152 | 63.400 | 60.9 | 0 |
| 2 | 2 | TCP/TLS | 80.154 | 64.349 | 58.1 | 0 |

Each sender wrote 99,999,744 of 100,000,000 scheduled bytes.
The four authenticated receivers verified 399,998,976 bytes in
total. All four results are partial under the exact byte criterion.
The 256-byte shortfall per leg occurred at the sender. Receiver time
from first payload through EOF was 9.973 to 9.981 seconds, explaining
rates slightly above the offer. All minima were in the first second.
The remaining complete seconds delivered at least 79.79 Mbps.
Neither carrier had a complete second below half the offered rate
in 18 complete seconds apiece. The faster carrier changed with
order. Two rounds at this offer establish neither a durable advantage
nor a capacity ceiling. The receipts do not identify provider QoS or
GFW filtering.

**Client identity.** The planned nine VM3925 downloads did not run.
Preflight found a new DHCP host route on the controller's VM3925 SSH
target. The controller established that this entry did not affect
its route to JP2. The VM3925 target used `eth0` and its boot identity
differed from that of the current Linux build environment, whose
default route uses `enp6s18`. Treat VM3925 as the historical SSH
target label. Its earlier results cannot establish the speed of this
build environment. Keep the two clients separate until the intended
local endpoint is confirmed. No host routes were modified.

**Verification.** The [rotation checker](modules/multi-client-hub.md#checking-a-carrier-rotation)
reuses single-transfer receipt checks. It verified all four HK legs
against a single release manifest, matching baseline digests and
the expected order on the server clock. Each status summary and
cleanup record matched its receipt. The JP2 and HK host baselines
also matched the earlier sustained run. No sampled TUN drops or Hub
deadlines. The controller confirmed cleanup of temporary processes,
listeners, control sockets, TUN devices and files, unchanged routing,
MTUs and qdiscs, and unchanged JP2 production process and activation.
Offline negative checks rejected a missing leg, a duplicate, a swap
of the two HTTPS receipts and an incorrect carrier order.

Ran `python3 -B -m unittest tools.test_hub_wan_report` (20 passed)
and `python3 tools/check.py` (3,329 Rust tests passed, six ignored,
756 Python tests run with five skips, 1,895 simulator tests and two
subtests passed). Two existing UDP echo socket warnings remain.
The local namespace inventory was empty. Only the offline checker,
tests and documentation changed. No new runtime build was deployed.

Local evidence in `work/common-hub-migration-20261214/wan-rotation/`
includes `preflight.json`, `identity.json`, `ready.json`, `status.json`,
the individual `results.json` receipts for legs 4, 5, 9 and 10,
`HK.json`, `HK.txt`, `negative.json`, `check.log` and `evidence.sha256`.

#### Public Hub pacing and Direct frame sizes, 2026-12-14

**FIX-07, sender deadline.** All four [previous 80 Mbps HK
downloads](#public-hub-carrier-rotation-2026-12-14) stopped at
24,414 successful sends of 4,096 bytes. The sender sleeps until its
start time plus accepted bytes divided by offered bytes per second.
With full writes the final 256 bytes were scheduled for 9.9999744
seconds. That left 25.6 µs to wake, poll and initiate another write.
The old receipts do not record the actual final wakeup. A local
socket pair reproduced the exact 256-byte shortfall. This identifies
a sender-side explanation without inferring network loss.

The [meter helper](../tools/hub_wan_pacing.py) puts the partial
block first. For 80 Mbps the final 4,096-byte write now has a
nominal 409.6 µs window. The original rate allowance, byte target,
ten-second write deadline, maximum 16-second drain and digest check
remain. Only accepted bytes advance the cursor. See
[the report checks](modules/multi-client-hub.md#pacing-the-hub-wan-sender).

With a simulated 60 µs wake delay the staged meter loop delivered
the full target at 80 and 95 Mbps in both normal and short-write
tests. A final poll delayed to the deadline correctly left 4,096
bytes unsent at each rate. Another local replay limited every write
to 1,807 bytes, leaving 482 unsent at both rates. The helper cannot
guarantee a timely last send when the socket splits the final block.
On a local socket pair the revised loop completed both targets.
The original 95 Mbps run missed 359,216 bytes, more than the final
remainder. No run was extended or reclassified to pass.

**JP2 to HK.** Kept the earlier public daemon and controller
binaries, default outer MSS, Direct, one stream, one MUX channel
each way, logical path MTU 1400 and a 100 Mbps peer budget. Each
carrier advanced independently after verifying the full 80 Mbps
target. The receiver rate includes drain from first payload to EOF.
The second rate column uses complete receiver seconds after
the first, excluding any final partial second. This secondary
measurement can include data queued during startup. It does not
replace end-to-end goodput.

| TUN MTU | Carrier | Offer Mbps | Verified bytes / target | Receiver Mbps | Mean after first full second, Mbps | Drain ms | Unsent inner TCP bytes at drain start |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1400 | TCP/TLS | 80 | 100,000,000 / 100,000,000 | 80.16 | 82.16 | 58.5 | 120 |
| 1400 | HTTPS | 80 | 100,000,000 / 100,000,000 | 80.11 | 82.16 | 58.5 | 176 |
| 1400 | HTTPS | 95 | 117,349,168 / 118,750,000 | 86.66 | 91.70 | 909.7 | 5,789,868 |
| 1400 | TCP/TLS | 95 | 117,533,488 / 118,750,000 | 87.75 | 92.82 | 788.1 | 4,507,564 |
| 1375 | TCP/TLS | 95 | 118,750,000 / 118,750,000 | 92.07 | 94.87 | 392.1 | 3,407,996 |
| 1375 | HTTPS | 95 | 118,750,000 / 118,750,000 | 91.62 | 94.39 | 442.8 | 3,906,767 |

The 80 Mbps senders initiated their last successful writes 343.0 and
343.6 µs before the deadline. At 95 Mbps and MTU 1400 the two senders
each had one blocked poll and finished with over 4 MB in the inner TCP
send queue still awaiting transmission. Every written byte was received
and verified. The missed application target measures a different
quantity from network packet loss.

**What the Hub charges.** The [profile calculation](../crates/l2tunnel-hub/src/transport_profile.rs#L976)
reserves 16 bytes for standard TCP/TLS and 24 for HTTPS H2. The
[Direct path](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs#L1231)
uses a one-byte tag in the initial epoch and an additional eight
bytes per fragment. With inner fragmentation enabled, a 1,400-byte
packet needs two Hub frames under these profiles. The
[rate pacer](../crates/l2tunnel-runtime/src/hub/session_pipeline.rs#L1413)
charges each frame separately, including the per-carrier allowance.
These are budget charges, not captured Internet wire sizes.

Ran the Rust Hub negotiation, enqueue, paced polling and reassembly
paths with injected microsecond time. Each condition delivered
11,000 packets byte-for-byte. Measured the last 10,000 to exclude
the initial burst. Used Direct with no compression, 100 Mbps in
both directions, logical path MTU 1400, initial epoch, full-sized
IPv4 packets and 52 bytes of inner IP/TCP headers. The calculated
sustained application rate is 100 times TCP payload divided by
charged bytes per packet. Timed rates agreed within 0.001 Mbps.

| Carrier | TUN MTU | Hub frame lengths | Charged bytes | Replay Mbps |
| --- | ---: | --- | ---: | ---: |
| TCP/TLS | 1400 | 1384 + 34 | 1450 | 92.966 |
| TCP/TLS | 1384 | 1384 + 18 | 1434 | 92.887 |
| TCP/TLS | 1383 | 1384 | 1400 | 95.071 |
| TCP/TLS | 1375 | 1376 | 1392 | 95.043 |
| HTTPS | 1400 | 1376 + 42 | 1466 | 91.951 |
| HTTPS | 1376 | 1376 + 18 | 1442 | 91.817 |
| HTTPS | 1375 | 1376 | 1400 | 94.500 |

The live captures contain TUN and TCP counters but lack frame-level
Hub traces. The replay tests a plausible mechanism. It cannot
establish the exact frame sequence on JP2, link capacity, provider
QoS or filtering. The threshold also depends on the negotiated
profile and epoch. For example, an epoch extension consumes four
more bytes per frame.

**Public check of the single-frame size.** Reversed the order of the
two 95 Mbps carriers for a second pair of fresh sessions. Changed
only the disposable TUN MTU in each negotiated profile. The inner
TCP MSS fell from 1348 to 1323 bytes. JP2 mean outgoing TUN packet
length fell from about 1400 to 1375 bytes. The observed outer TCP
MSS stayed at 1148 bytes. Both senders initiated their final
successful writes before the ten-second deadline and completed
118,750,000 bytes. Each still had over 3 MB waiting
for transmission at drain start. Startup and drain affect the
receiver rate even when the sender meets its target.

TCP/TLS gained 4.31 Mbps and drained 396 ms sooner. HTTPS gained
4.95 Mbps and drained 467 ms sooner. The averages after the first
second were within 0.3 Mbps of the four replay estimates at the
95 Mbps offer. Across all six transfers, the receiver verified
672,382,656 bytes. No complete second fell below half the offered
rate. There were no reported TUN drops or Hub deadlines. One sample
per condition leaves time and route variation unresolved. Repeat
both sizes in interleaved order before changing defaults. Treat
1375 as a candidate for this Direct profile only.

**Verification and receipts.** Under
`work/common-hub-migration-20261214/`, retain `wan-pacing/` for
the first four legs and `wan-direct-mtu/` for the last two. Each
has a binary manifest, meter provenance, controller status and raw
`leg-*/results.json`. The staged meter and helper hashes matched
across both sets. The second worker checked the smaller MTU and
has a separate recorded hash. Both controllers finished without
skips. Each cleanup confirmed the temporary units, listener,
TUN devices, files and control sockets were gone. Main IPv4 routes,
host link MTUs, qdiscs and the production JP2 service identity
matched the baseline. The build host had no network namespaces
listed after verification.

Ran the local socket pair and meter replay in `wan-pacing/`,
the Rust replay via `pace.sh` with existing local test libraries,
`python3 -B wan-pacing/verify.py` and
`python3 -B wan-direct-mtu/compare.py` (paths relative to the
evidence directory). The latter writes `verified.json` with all
six observations. Rechecking the earlier HK rotation produced
byte-identical JSON. All 25 Hub WAN report tests passed.
`python3 tools/check.py` passed with 3,329 Rust tests passed and
six ignored, 761 Python unittest cases run with five skipped, and
1,895 simulator tests plus two subtests passed. The UDP self-test
emitted two socket resource warnings. No runtime, carrier default
or production configuration changed in this measurement work.

#### Paired Direct MTU downloads, 2026-12-14

**FIX-07, JP2 to HK.** Repeated the [single-frame size comparison](#public-hub-pacing-and-direct-frame-sizes-2026-12-14)
using eight fresh public sessions, one sender, one worker build and
the same two binaries and meter as before. Each application offered
95 Mbps for ten seconds with up to 16 seconds for drain. Changed
only the disposable TUN size within each carrier profile. The second
round reversed the whole first round. Both hosts kept their original
link and route MTUs. The JP2 and HK routes reported 1500 and 1200
bytes respectively. The negotiated path MTU stayed at 1400 bytes
and the peer budget at 100 Mbps. The outer TCP MSS was 1148 in all
eight sessions. The inner sender MSS tracked the device MTU minus
52 bytes.

| Order | Carrier | Device MTU | Verified bytes | Receiver Mbps | Seconds 2–9 Mbps | Drain ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 1375 | 118,750,000 | 92.10 | 94.90 | 389 |
| 2 | TCP/TLS | 1400 | 118,541,104 | 87.66 | 92.71 | 892 |
| 3 | HTTPS | 1375 | 118,639,408 | 91.53 | 94.27 | 442 |
| 4 | HTTPS | 1400 | 117,242,672 | 86.73 | 91.84 | 893 |
| 5 | HTTPS | 1400 | 117,459,760 | 86.82 | 91.88 | 901 |
| 6 | HTTPS | 1375 | 118,750,000 | 91.64 | 94.36 | 436 |
| 7 | TCP/TLS | 1400 | 118,692,656 | 87.71 | 92.72 | 900 |
| 8 | TCP/TLS | 1375 | 118,750,000 | 92.15 | 94.95 | 385 |

Receiver Mbps covers first payload through EOF. The secondary
rate uses the same eight complete receiver seconds across all
runs. Both include application bytes only. The smaller size
improved end-to-end delivery in all four pairs. The two-run means
increased from 87.68 to 92.12 Mbps for TCP/TLS (+5.06%) and from
86.78 to 91.58 for HTTPS (+5.54%). Mean drain fell by 509 and
458 ms respectively. During seconds 2–9 the gains were smaller
at 2.21 and 2.46 Mbps. Short-transfer results should not be
extrapolated to sustained rates.

HK verified all 946,825,600 bytes accepted by the senders. Three
of four smaller-MTU runs reached 118,750,000 bytes. The first
smaller HTTPS run fell short by 110,592 bytes. All four larger
runs missed the sender target. None of 80 complete receiver seconds
fell below half the offer. No reported TUN drops or Hub deadlines.

**Stream overhead.** For each session, divide the received bytes in
the last HK outer TCP sample by the verified application bytes.
Mean ratios fell from 1.06116 to 1.04626 for TCP/TLS and 1.06676
to 1.05166 for HTTPS. Subtracting the JP2 TUN transmit-byte delta
from the same HK socket count and dividing by transmitted TUN
packets gave 30.4 to 9.2 and 38.0 to 16.3 extra bytes per packet.
These estimates include handshake and control traffic and exclude
outer network headers. The endpoint socket snapshots are asynchronous.
After subtracting retransmissions, the JP2 send counter matched
the HK receive counter in seven runs. In leg 5 the later JP2 sample was 88 bytes higher.
Application digests matched exactly in all eight.

These observations agree with the earlier Rust fragmentation replay.
There is no live frame trace. The test favors 1375 for these initial
Direct sessions with no compression, a single MUX channel each way
and default outer MSS. It does not qualify a global default, a
different peer, upload direction or protection profile.

**Historical VM3925 comparison.** Rechecked the [earlier 5 Mbps
sessions](#public-hub-rate-steps-2026-12-14) from `ec7554f`. No new
VM3925 or build-host traffic. Compared the outer sender's final
`bytes_retrans` and `bytes_sent` and checked cumulative counters
for regressions. For persistence, used adjacent socket samples
between the same sender's inner meter authentication and final
sample, including drain. Download samples were about 187–193 ms
apart and upload samples about 204–222 ms apart.

| Carrier | Direction from client | Outer bytes sent | Retransmitted bytes | Share | Intervals with more retransmitted bytes | Inner TCP retransmitted bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| TCP/TLS | Upload | 7,995,536 | 16,504 | 0.21% | 5/59 | 224 |
| TCP/TLS | Download | 10,905,824 | 3,112,774 | 28.54% | 80/81 | 64 |
| HTTPS | Upload | 8,047,086 | 37,491 | 0.47% | 10/56 | 0 |
| HTTPS | Download | 3,808,666 | 1,068,933 | 28.07% | 69/71 | 0 |

Retries persisted across the two VM3925 downloads. In the new HK
pairs just one interval showed retransmissions, 2,296 bytes in leg 1.
The earlier tests used a different time window, binary, offer
and effective outer MSS of 1388. Neither these per-socket byte shares
nor the interval counts measure packet loss probability or identify
QoS, filtering or a failing hop. QUIC has a different accounting
domain. The [client identity discrepancy](#public-hub-carrier-rotation-2026-12-14)
still prevents assigning the VM3925 results to this build host.

**Reproduction and checks.** The [paired report command](modules/multi-client-hub.md#comparing-two-direct-tun-sizes)
uses the same release, cleanup, pacing, receipt and monotonic
time checks as the carrier rotation. The earlier HK rotation JSON
was byte-identical after the refactor. Twelve negative checks on
copies of the new measurements rejected missing or extra legs,
duplicate or swapped legs and changes to the settings, cleanup,
device, worker, route MTU or sender clock. The controller finished
without skips. Each cleanup confirmed removal of temporary units,
listeners, TUN devices, control sockets and files. Both hosts'
main IPv4 routes, link MTUs and qdiscs matched their baselines.
JP2's production process and activation were unchanged.

The local evidence directory is
`work/common-hub-migration-20261214/wan-mtu-pairs/`. It contains
`ready.json`, `meter-provenance.json`, `status.json`, eight
`leg-*/results.json` receipts and `final-checked.json`.
After generating `checked.json` with the documented command, run
`python3 -B "$b/verify.py"`, `python3 -B "$b/outer.py"` and
`python3 -B "$b/negatives.py"` from the repository root with
`b` set to that directory. The VM3925 source is the unchanged
`../wan-rate-steps/matched/vm-results.json` and its manifest.

`python3 tools/check.py` passed with 3,329 Rust tests passed and
six ignored, 765 Python unittest cases run with five skipped, and
1,895 simulator tests plus two subtests passed. After the Linux
tooling group ran, additional malformed-input checks exposed an
exception on a null profile and an accepted floating-point size.
Fixed both and reran all 30 WAN report tests and the enclosing
359-test Linux group successfully. The measurements and negative
results were unchanged. The full check emitted two existing UDP
echo socket warnings. The local namespace list was empty.
See `check.log`, `final-group.log` and `evidence.sha256`.
This checkpoint changes only offline reporting, tests and documentation.

#### Linux build host and JP2 route, 2026-12-14

**FIX-07, client identity.** Compared a fresh challenge bound to
the current Linux boot with the deployment controller's build
connection. The proof, hostname `ubuntu-dev` and default device
`enp6s18` matched. The boot also matched the earlier build record.
The historical `VM3925` SSH target had a different boot identity
and device. The WAN reader rejected relabeling its six matched
transfers or HK's four 80 Mbps transfers as `ubuntu-dev`.

The build host's route lookup for JP2 selected the existing
`Mihomo` TUN, MTU 1500, for both the login user and root. This
identifies the local interface. It cannot establish the onward
path, exit address or traffic policy. No routing changes were made.

**Isolation preflight.** The original release opens its named
TUN in the same network namespace as its transport sockets.
An empty namespace has no route through the host's Mihomo.
The controller stopped before contacting JP2 or staging secrets.
All nine planned transfers were skipped. Independent hashes of
the main and policy routing tables, IPv4 rules, links, queue
disciplines and namespace inventory matched the starting snapshot.
No application traffic was sent during this preflight. The local
records are in `work/common-hub-migration-20261214/wan-build-host/`
under `preflight.json`, `status.json`, `before.json` and `after.json`.

**Private adapter experiment.** Used a separate source archive
of `0db04e4`. Its libraries and apps match `a4db912`, the revision
with the [Quinn transport observations](#hub-quic-transport-observations-2026-12-14).
Verified 1,436 Git objects in the extracted source set. Only
`crates/l2tunnel-platform-linux/src/lib.rs` differed, by the
temporary patch recorded under `wan-owned-tun/adapter.patch`.
Built with `cargo build --release --locked --offline --jobs 14 -p l2tunneld`.
The diagnostic daemon hash starts with `5b3e34920ebc`. The existing
`3de7abaaa988` control binary was unchanged. The build warned about
two unused functions for opening a TUN by name. Neither this adapter
nor the modified daemon is part of the shipping workspace.

The private launcher creates a nonpersistent IP TUN in its own
network namespace and checks the kernel device name and flags using
`TUNGETIFF`. A local Unix socket pair passes the descriptor to the
outer process. The daemon receives it on standard input. Instead
of opening a host interface, the test adapter duplicates the file,
checks its device number against `/dev/net/tun`, and verifies the
interface name, access mode and nonblocking flag from Linux fdinfo.
The launcher remains responsible for validating `IFF_TUN | IFF_NO_PI`
and namespace ownership. A name check alone cannot prove either.

**Local verification.** Ran `bash "$b/test.sh" 1` with `b` set to
`work/common-hub-migration-20261214/wan-owned-tun`. The harness
started in an isolated namespace containing only loopback, created
two further unnamed namespaces for the inner devices, then dropped
supplementary groups, GID and UID before running the Hub processes.
Neither daemon had effective capabilities. The client rejected
a non-TUN input, the wrong TUN name and a blocking descriptor.
TCP/TLS, native QUIC and HTTPS each delivered 7,500,000 bytes to
the client and returned an exact SHA-256 digest. The launcher sent
SIGTERM after verification. Clients exited on that signal, servers
exited successfully, and all temporary processes were reaped.
The host state digests still matched and no named namespace remained.
These loopback tests qualify the descriptor handoff only.

**First public attempt and observer repair.** Both endpoints passed
the isolated descriptor and service-user checks. The TCP/TLS download
delivered all 7,500,000 bytes in 11.868 receiver seconds (5.056 Mbps
including drain). This uses the interval from first payload through
EOF. The sender's own window was 12.000 seconds. Outer TCP MSS values
were 1448 on JP2 and 1388 on the client. Retain these as separate
observations given the existing local route.

QUIC established a Hub session with Swift FEC 1/4. The JP2 peer
sampler recorded 121 errors and no valid samples. Its 24-second
readiness wait expired before meter authentication. The campaign
stopped with no QUIC application data and no HTTPS attempt.
Both receipts and terminal records matched. Temporary resources
were released and host state matched the preflight. Exclude this
attempt from the corrected rotation.

The observer was running as root while the Hub owned a non-root
[administration socket](../crates/l2tunnel-client-core/src/local/transport/unix.rs#L110).
The original error count alone did not establish why requests failed.
In a new isolated QUIC session, a UID 0 request was reset. The same
`peers` query as the daemon owner returned QUIC transport counters.
The controller independently reproduced three resets with the old
sampler and collected 13 valid samples with no errors from its
replacement in the same session. The revised observer runs under
the daemon UID and checks the server process and credentials. Socket
permissions, server authorization and the measurement gates stayed
unchanged. See `wan-owned-tun/observer-review.json`, `uid-test.log`,
`leg-1.checked.json` and the two original `leg-*/results.json` files.

**Corrected build-host rotation.** Used fresh sessions for JP2 to
`ubuntu-dev` downloads. The three orders were TCP/TLS, QUIC, HTTPS
then QUIC, HTTPS, TCP/TLS then HTTPS, TCP/TLS, QUIC. Each sender
offered 5 Mbps over 12 seconds with up to 16 seconds for drain.
Both negotiated MTUs were 1400, with one channel each way, no
compression and a 100 Mbps peer budget. TCP/TLS and HTTPS used
Direct with a client MSS request of 1400. QUIC used Swift FEC 1/4.

The receiver clock starts at first payload and ends at EOF.
Buffered data can arrive in bursts, giving a rate above the sender
offer over this shorter interval. The second rate includes the wait
from the authenticated meter start to first payload. It excludes
initial connection and authentication time. Count dips below 2.5 Mbps
only in complete one-second bins after the first full second.

| Carrier | Full transfers | Median receiver Mbps (range) | Median Mbps including first wait | Median wait ms | Dips / eligible seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| TCP/TLS | 3/3 | 5.098 (4.830–5.123) | 4.857 | 584 | 4/31 |
| QUIC | 3/3 | 5.014 (5.009–5.014) | 4.876 | 332 | 0/30 |
| HTTPS | 3/3 | 5.014 (5.007–5.017) | 4.864 | 351 | 2/30 |

All nine first seconds were below half rate. Including them gives
the report's 7/34, 3/33 and 5/33 respectively. All 67,500,000
application bytes arrived. The longest transfer took 12.744 seconds
from meter start through EOF (TCP/TLS, leg 6). No inner TCP retries,
TUN drops or Hub deadline events were observed. The shared client's
aggregate busy CPU fraction ranged from 12% to 29% across transfers.
These host totals cannot exclude delays on an individual thread.

The corrected observer supplied 304 QUIC samples with zero errors.
Across the three JP2 measurement windows, Quinn reported 1,242
packets lost and 50,771 sent (2.45%). Swift sent 139 retransmits
and 8,951 repairs. JP2 sent 1.62–1.72 UDP payload bytes per received
application byte. These are transport counters. They cannot establish
where losses occurred or how many repairs were needed for delivery.
For TCP/TLS and HTTPS, neither outer socket reported retransmissions.
JP2 reported MSS 1448 and RTT 109–115 ms. The local socket reported
MSS 1388 and RTT 13–16 ms. The two views do not establish one
end-to-end TCP connection through the existing Mihomo route.

QUIC was the steadiest of these short downloads and incurred
substantial extra traffic. The 5 Mbps offer leaves the throughput
ceiling unknown. The profiles differ in recovery as well as transport.
These measurements cannot attribute the variation to QoS or GFW
filtering, rank uploads, or predict performance on the HK route.
Keep defaults unchanged pending higher offers on the same path.

**Verification.** The controller's preflight, binary hashes, service
identities, worker and observer hashes, schedule, per-leg results and
terminal record agreed. Both hosts matched the initial baseline after
each leg. The local post-rotation snapshot matched the original
routes, rules, links, qdiscs and empty namespace inventory. The Hub
reporter rejected the interrupted QUIC attempt and reproduced the
earlier HK rotation and MTU reports byte for byte.

From the repository root, with the saved local receipts available,
run the following in Bash. The independent checks also need the
original diagnostic binaries and host load samples.

```bash
c=work/common-hub-migration-20261214/wan-owned-rotation
sha256sum --quiet -c "$c/evidence.sha256"
python3 -B tools/hub_wan_report.py "$c"/leg-{1..9}/results.json --rotation \
  --ready "$c/ready.json" --client ubuntu-dev --peer JP2 \
  --carriers tcp quic https --rates 5 --seconds 12 --directions download
python3 -B "$c/analyze.py"
python3 -B "$c/stability.py"
```

All 34 report tests passed. `python3 tools/check.py` passed locally
with 3,329 Rust tests passed and six ignored, 770 Python checks
including five skips, and 1,895 simulator tests plus two subtests
passed. The UDP echo test emitted socket resource warnings.
See `wan-owned-tun/owned-check.log` and `wan-owned-rotation/tests.log`.
Only the offline reporter, tests and documentation changed in the
workspace. The isolated adapter remains a private test build.

#### JP2 to Linux build host at higher rates, 2026-12-14

**FIX-07, serial rate steps.** Used the [same private diagnostic
binaries and Linux service route](#linux-build-host-and-jp2-route-2026-12-14).
The route lookup still selected Mihomo at MTU 1500. Both end hosts
matched their earlier baselines. The carrier profiles, owner observer,
remainder-first pacing helper, 12-second sender window and 16-second
drain limit matched the 5 Mbps runs. The controller changed the rate
and target guards, worker hash pin and schedule. It verified full
writes, short writes and a late final request offline at each rate.

Each step used a new Hub session for each eligible carrier. After a
verified download below 75% of target bytes, the controller omitted
that carrier from higher rates. An incomplete transfer can still
confirm every byte the sender actually wrote. For a speed pass the
receiver needs the full target and at least 90% of the offered rate
between first payload and EOF. Meter Mbps also includes the wait for
first payload after authentication. Dips count complete seconds below
half the offer after the first full second.

| Leg | Carrier | Offered Mbps | Received / target bytes | Receiver Mbps | Meter Mbps | Drain ms | Dips / seconds | Speed pass |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | TCP/TLS | 10 | 15,000,000 / 15,000,000 | 9.99 | 9.73 | 323 | 2/11 | Yes |
| 2 | QUIC | 10 | 15,000,000 / 15,000,000 | 8.67 | 8.47 | 2,165 | 2/12 | No |
| 3 | HTTPS | 10 | 15,000,000 / 15,000,000 | 10.03 | 9.74 | 292 | 1/10 | Yes |
| 4 | QUIC | 20 | 14,074,752 / 30,000,000 | 8.33 | 8.13 | 1,844 | 8/12 | No |
| 5 | HTTPS | 20 | 30,000,000 / 30,000,000 | 17.66 | 17.26 | 1,912 | 4/12 | No |
| 6 | TCP/TLS | 20 | 13,411,200 / 30,000,000 | 7.49 | 7.32 | 2,649 | 10/13 | No |
| 7 | HTTPS | 40 | 60,000,000 / 60,000,000 | 36.06 | 35.03 | 1,657 | 2/12 | Yes |

All seven downloads matched their authenticated receipts. The sender
and receiver totals were 162,485,952 bytes. For legs 4 and 6, the
sender ran out of time with 46.92% and 44.70% of the planned bytes
written, respectively. Both reached EOF with every written byte.
Slots 8 and 9 record the two 40 Mbps skips, with zero application
bytes, no deployment and the last verified cleanup. No Hub deadline
events or TUN drops were observed. Independent checks of the host's
routing tables, rules, links, qdiscs and namespaces matched the
starting state after the campaign.

**Interpreting the short runs.** HTTPS at 40 Mbps passed by a small
margin. Its first three complete receiver seconds delivered 0.80,
3.17 and 12.96 Mbps before later bursts caught up. The sender had
up to 13.21 MB unsent on its inner TCP socket at sample times.
The 20 Mbps TCP/TLS transfer, despite a slower average, reported
zero retransmissions at both outer sockets. None of the five JP2
outer TCP samples at transfer end reported retries. On the client
the two higher HTTPS runs recorded two and one retransmissions.
There was one inner TCP retransmission on the 20 Mbps HTTPS leg.

QUIC at 10 and 20 Mbps respectively recorded 109 and 108 observer
samples without errors. Quinn reported 1,022/26,098 and 547/25,262
packets lost (3.92% and 2.17%). Swift sent 286 and 55 retransmits,
with 7,056 and 3,824 repairs. Server UDP payload cost was 1.75 and
1.48 bytes per application byte. No sampled UDP socket drops or
JP2 peer transmit drops appeared. Inner TCP RTT peaked at 2.65 and
1.18 seconds during the active sender windows. Lower reported
packet loss alone did not predict higher delivered throughput.

Aggregate CPU busy time on the shared build host ranged from 33% to
60% per transfer while low-priority workspace validation was active.
The earlier 5 Mbps campaign measured 12–29%. There was one session
per tested combination. Rate, timing, host load and the existing
Mihomo path can all affect the comparison. The two skipped slots
supply no capacity measurement. These results do not establish
transport-specific shaping, filtering or a stable carrier preference.

**Offline verification.** The [step reader](modules/multi-client-hub.md#checking-fresh-sessions-at-higher-rates)
recomputes the advancement decisions and checks only the measured
sessions. The independent script also checks both skip files against
their source transfers, the final controller totals, observer identity
and host state. Run in Bash with the local receipts and binaries.

```bash
c=work/common-hub-migration-20261214/wan-owned-steps
python3 -B tools/hub_wan_report.py "$c"/leg-{1..7}/results.json --rate-steps \
  --ready "$c/ready.json" --client ubuntu-dev --peer JP2 \
  --carriers tcp quic https --rates 10 20 40 --seconds 12 --directions download
python3 -B "$c/analyze.py"
```

The 39 WAN reporter tests passed. Twelve altered copies of the
measured series failed as expected, including a route change
consistent within one session, an incorrect advancement decision,
missing observations and an extra skip supplied as a transfer.
The original 5 Mbps build-host rotation, 80 Mbps HK rotation and
95 Mbps HK MTU comparison produced byte-identical reports.
`python3 tools/check.py` passed locally with 3,329 Rust tests
passed and six ignored, 775 Python tests including five skips, and
1,895 simulator tests plus two subtests passed. The UDP echo test
again issued socket resource warnings. The changes cover the offline
reporter, tests and documentation. See `wan-owned-steps/check.log`,
`negative.txt`, `verified.txt`, `details.json` and `evidence.sha256`.

#### Matched JP2 build-host downloads at 15 Mbps, 2026-12-14

**FIX-07, fixed-rate comparison.** The [higher-rate steps](#jp2-to-linux-build-host-at-higher-rates-2026-12-14)
had a single session per combination. To measure variation between
sessions, repeated the original 5 Mbps carrier order at 15 Mbps.
Each carrier ran once in every position across three rounds. Each
new 12-second session targeted 22,500,000 bytes, regardless of the
previous outcome. The same build, observer, route, profiles, pacing
and drain limit were verified. The meter and worker guards changed
to accept the new fixed target. Build-host CPU busy time was 13–16%
during these transfers. The local test suite overlapped part of the run.

The receiver rate starts with the first application byte. The meter
rate includes the initial wait from the end of authentication. The
first three seconds are measured from first payload. Each dip is
a full second below 7.5 Mbps. The two dip columns report counts
over eligible full seconds, first excluding one second per transfer,
then excluding three to examine the startup effect.

| Carrier | Receiver Mbps by round | Full targets | Median meter Mbps | Median first wait ms | Median first 3 s Mbps | Dips after first second | Dips after third second |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TCP/TLS | 15.08, 14.72, 15.01 | 3/3 | 14.39 | 330 | 2.14 | 6/31 | 0/25 |
| QUIC | 15.05, 15.02, 15.01 | 3/3 | 14.63 | 313 | 15.05 | 2/30 | 1/24 |
| HTTPS | 14.59, 14.82, 6.37 | 2/3 | 14.21 | 347 | 2.14 | 12/37 | 6/31 |

All six Direct sessions started below half rate for three consecutive
seconds. The median over seconds 4–6 rose to 23.40 Mbps for TCP/TLS
and 22.55 for HTTPS as buffered bytes arrived. All six later HTTPS
dips came from the third round. That session wrote 13,460,128 bytes
by the deadline and took 5.24 seconds to drain. Both sockets reported
zero outer TCP retries, as did the other five Direct sessions.
No inner TCP retries, Hub deadline events or TUN drops appeared.

QUIC had the highest median meter rate and the smallest spread of
receiver rates. Its three opening intervals averaged 15.21, 15.05
and 8.86 Mbps respectively. The 283 valid JP2 observations showed
no observer errors or sampled kernel socket drops. Quinn reported
3,435 packets lost out of 106,012 sent (3.24%). Swift sent 296
retransmits and 18,360 repairs. UDP payload cost ranged from 1.43
to 1.53 bytes per application byte, including control traffic.

The 193,460,128 received bytes matched both the authenticated sender
totals and the terminal record. All nine sessions verified cleanup.
Host network snapshots matched before and after the run. Across the
two new campaigns, 16 measured downloads delivered 355,946,080
bytes. The two skipped slots are excluded.

This rotation demonstrates that QUIC can exceed the 8–9 Mbps seen
in the earlier steps. It also shows TCP/TLS catching up after slow
starts and HTTPS varying considerably between sessions. Three short
trials per carrier on an existing Mihomo path leave maximum rates,
long-duration behavior and the causes of variation open. Repeat
matched longer transfers while sampling queues and host scheduling
before changing defaults. No upload or new JP2–HK run is included.

**Reproduction.** In Bash, with the local diagnostics and receipts,
run the following from the repository root.

```bash
c=work/common-hub-migration-20261214/wan-owned-15
sha256sum --quiet -c "$c/evidence.sha256"
python3 -B tools/hub_wan_report.py "$c"/leg-{1..9}/results.json --rotation \
  --ready "$c/ready.json" --client ubuntu-dev --peer JP2 \
  --carriers tcp quic https --rates 15 --seconds 12 --directions download
python3 -B "$c/analyze.py"
python3 -B "$c/startup.py"
python3 -B "$c/table.py"
```

#### Longer JP2 Hub downloads in both orders, 2026-12-14

**FIX-07, measurement design.** Extended the [matched 15 Mbps
downloads](#matched-jp2-build-host-downloads-at-15-mbps-2026-12-14)
from 12 to 30 seconds. Each fresh session used one paced inner TCP
download, a 56,250,000-byte target and up to 16 seconds to drain.
The plan called for TCP/TLS, HTTPS and QUIC on the Linux build
host, then the reverse order. On HK the plan used TCP/TLS and HTTPS,
then HTTPS and TCP/TLS. The [HK route MTU of 1200](#linux-hub-quic-route-limits-2026-12-14)
excluded the native QUIC profile. Sessions ran serially. Forward
and reverse order place every carrier at the same average position
within its route. Two observations cannot control for longer trends.

The [paired report](modules/multi-client-hub.md#repeating-transfers-in-reverse-order)
retains the rate from first payload to EOF and the meter rate that
includes the initial wait after authentication. The first three
seconds measure delivery starting at the first payload. Selected
receiver seconds 7–24 before examining results, leaving six seconds
at either end of the nominal interval. This gives a common 18-second
window independent of the drain duration. Dips count full seconds
in this window under 7.5 Mbps. The window may include buffered bytes.

**JP2 to the Linux build host.** All 337,500,000 application bytes
arrived. The controller confirmed the same diagnostic daemon,
unprivileged observer, isolated TUN handoff and service route through
Mihomo at MTU 1500 as in the 12-second comparison. The original
negotiated profiles were unchanged, including the 1400 device and
path MTUs, one channel each way, no compression, Direct with a client
MSS request of 1400 for TCP/TLS and HTTPS, and Swift FEC 1/4 for QUIC.

| Leg | Carrier | Meter Mbps | Receiver Mbps | First 3 s Mbps | Seconds 7–24 Mbps | Dips / 18 | Drain ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 14.74 | 15.02 | 2.89 | 14.87 | 0/18 | 550 |
| 2 | HTTPS | 14.79 | 14.94 | 3.82 | 14.88 | 2/18 | 435 |
| 3 | QUIC | 14.83 | 15.00 | 15.03 | 15.00 | 0/18 | 287 |
| 4 | QUIC | 14.47 | 14.77 | 16.76 | 15.00 | 0/18 | 1,105 |
| 5 | HTTPS | 14.77 | 14.95 | 2.55 | 14.95 | 0/18 | 442 |
| 6 | TCP/TLS | 14.72 | 14.87 | 3.68 | 14.98 | 0/18 | 571 |

TCP/TLS and HTTPS averaged 3.28 and 3.18 Mbps in the opening three
seconds, then 26.78 and 26.61 Mbps over seconds 4–6. Their respective
middle averages were 14.93 and 14.92 Mbps. The earlier 6.37 Mbps
HTTPS session did not recur in either longer run. Neither JP2 TCP
socket reported retransmissions. The client reported one in leg 2.
Observed outer MSS values remained 1448 on JP2 and 1388 locally.

QUIC averaged 15.89 Mbps in the first three seconds, but both first
seconds fell below 1.1 Mbps before catch-up bursts. The 374 observer
samples had no errors. Quinn reported 2,617/92,046 and 1,644/87,950
packets lost, respectively. JP2 sent 1.52 and 1.43 UDP payload bytes
per application byte. Swift sent 161 and 125 retransmits and 17,457
and 13,969 repairs. The second session took longer to drain despite
fewer reported losses. One inner TCP retransmission appeared in leg 3.
Neither QUIC run recorded a kernel socket or peer transmit drop.

Aggregate host CPU busy time ranged from 11% to 52%. Workspace
checks ran at reduced priority on four CPUs during this comparison.
The Linux client's largest measured main-thread runnable wait was
18.90 ms total in leg 2. The scheduler counters cover only the main
thread. They cannot exclude a stall on a worker or on another hop.
Both hosts matched their preflight baseline after each leg. The
build-host routes, rules, links, qdiscs and empty namespace list also
matched the independent snapshot before HK testing.

**JP2 to HK.** All 225,000,000 bytes arrived. The controller
retained the [earlier HK daemon and Direct 1400
settings](#paired-direct-mtu-downloads-2026-12-14), without an
explicit client MSS. The device and path MTUs were 1400. The
unchanged route MTUs were 1500 on JP2 and 1200 on HK. Both endpoint
sockets reported TCP MSS 1148 throughout.

| Leg | Carrier | Meter Mbps | Receiver Mbps | First 3 s Mbps | Seconds 7–24 Mbps | Dips / 18 | Drain ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 14.97 | 15.00 | 15.02 | 15.00 | 0/18 | 58 |
| 2 | HTTPS | 14.97 | 15.00 | 15.03 | 15.00 | 0/18 | 58 |
| 3 | HTTPS | 14.97 | 15.00 | 15.04 | 15.00 | 0/18 | 59 |
| 4 | TCP/TLS | 14.97 | 15.00 | 15.02 | 15.00 | 0/18 | 60 |

First-payload waits were 62–64 ms, compared with 310–637 ms on
the build host. No HK session showed inner or outer TCP retries,
TUN drops or a Hub deadline event. No complete receiver second
after the first fell below 7.5 Mbps. All four host cleanup records
matched. The first three appear under `previous_trials` in the
controller's terminal record. The fourth appears under `completed`.
The last JP2 to build-host sender interval, including drain, ended
before the first JP2 to HK meter began on the JP2 monotonic clock.

**Inner TCP startup.** Examined the JP2 sender's inner TCP samples
from all 19 authenticated 15 Mbps downloads, including the preceding
nine 12-second sessions. The Linux sender reported an MSS of 1,348
bytes and a congestion window of 12 segments at authentication in
every session. At each sample, compared `snd_cwnd × snd_mss` with
`1,875,000 × RTT in seconds`, the application bytes offered in one
observed round trip. The table gives the first sample at or above
that amount, timed from the start of the JP2 meter. The delivery
column uses the receiver's first three complete seconds from first
payload. The two clocks are independent.

| Destination and profile | Runs | First qualifying sample, median (range) | Median opening Mbps |
| --- | ---: | ---: | ---: |
| HK Direct TCP/TLS and HTTPS | 4 | 0.25 s (first sample in all four) | 15.02 |
| Build host Direct TCP/TLS and HTTPS | 10 | 3.72 s (3.07–4.38) | 2.45 |
| Build host QUIC with Swift FEC | 5 | 2.10 s (1.93–2.75) | 15.05 |

On the build-host route, every session had unsent bytes at JP2
while at least 90% of its inner congestion window was unacknowledged
at one or more earlier samples. This occurred in 70 of 120 such
pre-threshold samples on Direct and 20 of 36 on QUIC, excluding
authentication. HK had no intervening sample. Gaps between samples
reached 349 ms. These observations are consistent with a startup
constraint on the test TCP connection. They cannot give an exact
crossing time or identify a sole bottleneck. The inner window belongs
to the sender's TCP stack. It is separate from outer carrier congestion
control, Swift recovery, and the tunnel's channel budget.

On the build-host route the largest repeated difference at this
offer was early delivery. Mean rates in the middle window differed
by less than 0.09 Mbps between carriers. The two routes used distinct
adapters, client MSS settings and network paths. HK's quick start
cannot isolate QoS or GFW behavior on the existing Mihomo path. The
offer caps these observations, and all sessions were downloads.
No runtime or production defaults were changed.

**Reproduction.** With the original diagnostics and local receipts,
run in Bash from the repository root. The verifier also matches the
meter and worker revision chain, the observer identity, the baseline
of each route, per-session queue and clock samples, the order across
both campaigns and each controller's terminal summaries and totals.

```bash
b=work/common-hub-migration-20261214
c="$b/wan-owned-30s"
h="$b/wan-hk-30s"
sha256sum --quiet -c "$c/evidence.sha256"
python3 -B tools/hub_wan_report.py "$c"/leg-{1..6}/results.json \
  --reverse-pairs --ready "$c/ready.json" --client ubuntu-dev --peer JP2 \
  --carriers tcp https quic --rates 15 --seconds 30 --directions download
python3 -B tools/hub_wan_report.py "$h"/leg-{1..4}/results.json \
  --reverse-pairs --ready "$h/ready.json" --client HK --peer JP2 \
  --carriers tcp https --rates 15 --seconds 30 --directions download
for client in ubuntu-dev HK
do
  python3 -B "$c/verify.py" "$client"
  python3 -B "$c/table.py" "$client" counters
  python3 -B "$c/negative.py" "$client"
done
python3 -B "$c/windows.py"
```

All 42 report tests passed. The paired reader rejected 12 altered
build-host series and 10 altered HK series. These included a repeated
middle session, mismatched receiver clocks, changed pacing evidence
and a changed baseline. Both the earlier 15 Mbps rotation and the
rate steps, and the 80 Mbps and 95 Mbps HK reports, reproduced
byte for byte. The HK historical manifest pins the reader and its
tests to `b10b0db`. Verify those entries against the Git objects at
that revision and the remaining files against the saved artifacts.

**Separate Common regression observation.** The first local
`python3 tools/check.py` invocation ran under `nice -n 15 taskset -c
8-11` to reduce contention during the downloads. The
[SOCKS5 lifecycle test](../crates/l2tunnel-client-core/src/service/tests/proxy_common.rs#L588)
reported `whole-message control error: Expired` and then an early
EOF. The test uses a separate Common proxy connection on loopback.
The error alone cannot distinguish the [submission deadline,
held message and reassembly expiry cases](../crates/l2tunnel-management/src/messages.rs#L975).

The same compiled test passed five isolated repeats with normal
scheduling. With `L2TUNNEL_TRACE_FAILURE=1` it passed 30 more at
normal priority and 30 under the original CPU and priority settings.
Five further runs of the test and the four tests immediately before
it also passed in the original sequence. No controlled repeat
reproduced the expiry. Keep the cause open. On recurrence, retain
the [driver's bounded failure snapshot](../crates/l2tunnel-runtime/src/secure_udp/transport/driver.rs#L672)
and the sender's outstanding deadlines. No timeout, assertion or
runtime behavior was changed. The original failure and repeat logs
are in `wan-owned-30s/check.log`, `proxy-repeat.log`,
`proxy-normal.log`, `proxy-pinned.log` and `group.log`.

The complete `python3 tools/check.py` rerun under normal scheduling
passed locally. It recorded 3,329 Rust tests passed and six ignored,
778 Python tests including five skips, and 1,895 simulator tests plus
two subtests passed. The UDP echo test emitted socket resource
warnings. See `wan-owned-30s/normal-check.log`. These offline reader
and documentation changes did not alter the shipping protocol or
runtime. The public observations are separate from CI and release
qualification.

#### Paired Hub uploads to JP2, 2026-12-14

**FIX-07, direction comparison.** Repeated the [30-second
downloads](#longer-jp2-hub-downloads-in-both-orders-2026-12-14)
with the clients sending to JP2. Matched each leg by route, position,
daemon hash, carrier, negotiated profile and pacing schedule. Uploads
ran later than downloads. Each fresh session offered 15 Mbps for
30 seconds with up to 16 seconds to drain. Sending all 56,250,000
application bytes before the cutoff and confirming them at JP2 counts
as a full transfer. A shortfall measures bytes the sender could not
write in time. All bytes accepted by the senders arrived with matching
digests.

Only the download column in the tables comes from the earlier campaign.
Rates use first payload through EOF on the receiver's clock. MB are
decimal. The opening three seconds and middle 18 seconds start at
receiver seconds 1 and 7 respectively. Dips count middle seconds below
7.5 Mbps. A burst of buffered data can raise an interval above the offer.
Drain uses the sender's clock. The report also retains the meter rate,
which includes the wait for the first payload after authentication.

**Linux build host to JP2.** The selected client was `ubuntu-dev`,
distinct from the historical VM3925 SSH target. The isolated TUN
diagnostic daemon (`5b3e34920ebc`) used one lane, a 1400-byte device
and path MTU and the existing Mihomo route at MTU 1500. TCP/TLS and
HTTPS used Direct with client MSS request 1400. Outer MSS was 1388
on the client and 1448 on JP2. Native QUIC used Swift FEC 1/4.

| Leg | Carrier | Sent and confirmed MB | Upload Mbps | Download Mbps | First 3 s Mbps | Seconds 7–24 Mbps | Dips / 18 | Drain ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 25.16 | 6.34 | 15.02 | 1.67 | 7.54 | 10/18 | 2,007 |
| 2 | HTTPS | 45.32 | 11.73 | 14.94 | 1.65 | 14.31 | 2/18 | 1,183 |
| 3 | QUIC | 56.25 | 15.00 | 15.00 | 6.25 | 16.79 | 0/18 | 287 |
| 4 | QUIC | 56.25 | 15.00 | 14.77 | 4.99 | 17.27 | 0/18 | 291 |
| 5 | HTTPS | 49.30 | 12.71 | 14.95 | 1.36 | 16.14 | 3/18 | 1,325 |
| 6 | TCP/TLS | 47.89 | 12.52 | 14.87 | 1.69 | 14.45 | 3/18 | 879 |

JP2 received 280,176,480 of 337,500,000 offered bytes. Only QUIC
finished both full uploads. Direct took 11.13–11.98 seconds to first
observe an inner TCP window large enough for one measured round trip
at the offer, compared with 3.07–3.73 seconds on the matched downloads.
QUIC took 5.60 and 6.06 seconds uploading versus 2.10 and 2.75 seconds
downloading. The inner sender's window at authentication was 10 segments
on upload and 12 on download, with MSS 1348. The comparison uses the
first active sample satisfying `snd_cwnd × snd_mss ≥ 1,875,000 × RTT`
with RTT in seconds. Sampling limits the timing precision.

Direct stayed slow beyond startup. Median smoothed RTT of the inner
sender socket rose from 303–328 ms in the first six seconds to
888–2,316 ms in the last six. The corresponding final medians for
Direct downloads were 295–313 ms. Both QUIC uploads ended at 282–283 ms.
The client's outer TCP retransmission counters were 119 and 38 for
TCP/TLS and 0 and 11 for HTTPS, in run order for each carrier. JP2
reported zero. Even the HTTPS run without outer retransmissions at
either endpoint missed the target. These measurements cannot locate
the queue. The inner TCP window, carrier congestion control and tunnel
admission budget operate independently.

The server observer captured 185 and 183 QUIC samples without errors.
JP2 received 88,633,235 and 79,204,057 UDP payload bytes, or 1.58
and 1.41 bytes per verified application byte. Swift reported 68 and
207 recoveries and 19,974 and 12,929 duplicates. Neither run showed
kernel socket or peer receive drops. The [report](modules/multi-client-hub.md#repeating-transfers-in-reverse-order)
uses server receive counters for uploads. They cannot establish
client transmission cost or the fraction lost before arrival.

Host CPU busy time was 76.5% and 73.4% on the first two legs during
workspace checks, then 13–15% on the remaining legs. The second pair
of Direct uploads also fell short under lighter load. The onward path
from Mihomo is unknown. Load, session timing and intermediary behavior
remain uncontrolled, so the difference cannot identify QoS or GFW
treatment. A quiet repeat with queue samples at each endpoint would
help separate the build host's contribution from the path.

A retrospective split of the client write bins at 12 seconds, near
the observed Direct window crossings, shows how the deficit grew.
Direct accepted 5.08–5.79 Mbps in the first 12 seconds. Over the
remaining 18 seconds, the first TCP/TLS leg averaged 7.78 Mbps.
The other three Direct legs accepted 16.28–18.53 Mbps while catching
up. QUIC accepted 13.98 and 15.00 Mbps in the opening 12 seconds.
These are application writes on the sender, measured independently
of the receiver bins.

**HK to JP2.** The original HK daemon (`9eae8b6ae647`) used Direct
with device and path MTU 1400 and no client MSS override. Route MTUs
were 1200 on HK and 1500 on JP2. The [HK route
limit](#linux-hub-quic-route-limits-2026-12-14) excluded native QUIC.

| Leg | Carrier | Sent and confirmed MB | Upload Mbps | Download Mbps | First 3 s Mbps | Seconds 7–24 Mbps | Dips / 18 | Drain ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 56.25 | 15.00 | 15.00 | 15.04 | 15.00 | 0/18 | 59 |
| 2 | HTTPS | 56.25 | 15.00 | 15.00 | 15.02 | 15.00 | 0/18 | 59 |
| 3 | HTTPS | 56.25 | 15.00 | 15.00 | 15.01 | 15.00 | 0/18 | 59 |
| 4 | TCP/TLS | 56.25 | 15.00 | 15.00 | 15.03 | 15.00 | 0/18 | 59 |

All 225,000,000 offered bytes arrived. Both endpoints reported MSS
1148. JP2 reported one outer TCP retransmission in leg 3. HK reported
none. The inner window first covered a round trip at the offer at
0.50 seconds uploading and 0.25 seconds downloading. All six-second
median inner RTTs were 58–59 ms in both directions. There was no
comparable late increase. The offer bounds this comparison. Earlier
[JP2 to HK rate steps](#public-hub-pacing-and-direct-frame-sizes-2026-12-14)
measured higher download rates.

**Cross-checks.** Across both routes the inner sender counters
`rwnd_limited_us` and `sndbuf_limited_us` showed zero growth between
authentication and the final active sample in all 20 matched transfers.
These counters cannot exclude short stalls between observations.
No upload recorded an inner TCP retransmission, TUN drop or Hub
deadline event. JP2's receiver samples confirm that the build-host
series ended before HK began. Both controllers confirmed cleanup
against each host baseline. An independent build-host comparison
also matched before and after. No local test namespace remained.

**Verification.** Local receipts and diagnostic scripts are under
`work/common-hub-migration-20261214`. From the repository root in Bash,
with the original binaries and download evidence available, replay with

```bash
u=work/common-hub-migration-20261214/wan-owned-upload
h=work/common-hub-migration-20261214/wan-hk-upload
sha256sum --quiet -c "$u/evidence.sha256"
python3 -B tools/hub_wan_report.py "$u"/leg-{1..6}/results.json --reverse-pairs \
  --ready "$u/ready.json" --client ubuntu-dev --peer JP2 \
  --carriers tcp https quic --rates 15 --seconds 30 --directions upload
python3 -B tools/hub_wan_report.py "$h"/leg-{1..4}/results.json --reverse-pairs \
  --ready "$h/ready.json" --client HK --peer JP2 \
  --carriers tcp https --rates 15 --seconds 30 --directions upload
for client in ubuntu-dev HK
do
  python3 -B "$u/verify.py" "$client"
  python3 -B "$u/compare.py" "$client"
  python3 -B "$u/negative.py" "$client"
done
python3 -B "$u/windows.py"
```

The reader rejected 18 altered build-host sequences and 12 altered
HK sequences. Changing the server's outgoing QUIC counters left the
upload result unchanged. Four previous download reports reproduced
byte for byte. All existing fields in 14 older mixed-direction
transfers matched. The 45 focused report tests passed. Local
`python3 tools/check.py` passed with 3,329 Rust tests passed and six
ignored, 781 Python tests including five skips, and 1,895 simulator
tests plus two subtests passed. The UDP echo test emitted socket
resource warnings. The changes cover offline reporting, tests and
documentation only. No shipping runtime or carrier defaults changed.

#### Build-host upload repeat and TCP progress, 2026-12-14

**FIX-07, real Hub traffic.** Repeated the [six build-host uploads
to JP2](#paired-hub-uploads-to-jp2-2026-12-14) on `ubuntu-dev` with
workspace checks held until controller cleanup. Retained the verified
diagnostic daemon, meter, worker, server observer, controller, route
through Mihomo, one-lane profiles and reverse order. All six sessions
used new connections. Each offered 15 Mbps for 30 seconds with up to
16 seconds for drain. The machine remained shared. CPU busy time was
10–23% across the six sessions, compared with 73–77% in the first two
sessions of the earlier run.

The rates are verified payload from first byte through EOF. The prior
column gives the earlier upload in the same position. All other columns
describe the repeat. MB are decimal. Final RTT and gap are sample
medians over seconds 25–30 of the sender's window. The [progress
report](modules/multi-client-hub.md#comparing-inner-tcp-progress)
compares positions on the inner TCP connection. Each endpoint measures
elapsed time independently. A gap of zero means the samples did not
show extra delay at the median. The widest interval between receiver
samples across all 26 matched transfers was 498 ms.

| Leg | Carrier | Prior Mbps | Repeat Mbps | Confirmed MB | CPU busy | Final inner RTT, ms | Final gap, ms | Drain, ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | TCP/TLS | 6.34 | 15.00 | 56.25 | 17.7% | 277 | 0 | 407 |
| 2 | HTTPS | 11.73 | 14.95 | 56.25 | 18.0% | 582 | 22 | 614 |
| 3 | QUIC | 15.00 | 15.00 | 56.25 | 10.3% | 284 | 0 | 285 |
| 4 | QUIC | 15.00 | 14.68 | 55.16 | 17.1% | 642 | 121 | 356 |
| 5 | HTTPS | 12.71 | 3.45 | 15.54 | 18.4% | 4,781 | 6,328 | 6,322 |
| 6 | TCP/TLS | 12.52 | 15.00 | 56.25 | 22.8% | 281 | 0 | 308 |

JP2 confirmed all 295,700,320 bytes accepted by the senders out of
337,500,000 offered. Legs 4 and 5 reached EOF with fewer bytes than
planned. In leg 5 all 18 middle seconds were below 7.5 Mbps. In leg
6 the first three seconds averaged just 1.31 Mbps but later delivery
caught up. No Hub deadline was recorded.

Across both upload campaigns, QUIC filled three of four targets and
averaged 14.92 Mbps. TCP/TLS filled two and averaged 12.22 Mbps.
HTTPS filled one and averaged 10.71 Mbps. These are arithmetic means
of receiver rates at one offer. The earlier HK uploads held 15 Mbps
on both Direct carriers and had zero median closing gap. HK remains
a separate route and profile with no native QUIC result at MTU 1200.

**Where the HTTPS delay appeared.** The two HTTPS repeats had similar
aggregate CPU use and markedly different rates. At the end of leg 5
the inner sender had a median of 736 bytes unsent. The receiver
kernel still trailed the sender's unique byte count by a median of
6.33 seconds using relative elapsed times. Delays in reading already
delivered data from the inner socket cannot explain this observation.
There were no inner retries. The local outer socket reported 134
retransmissions covering 77,402 bytes. JP2 reported zero.

Checked the outer TCP stream separately. The worker timing
note in
`wan-owned-quiet/timing.json` matches the two local campaigns' meter
and worker hashes. The worker records each wall timestamp after a
synchronous socket poll. For each local ACK observation in seconds
25–30, subtract 65,536 bytes from the cumulative ACK counter and
find the last JP2 receive observation still below this value. Use
the **previous** JP2 poll's completion as the earlier time boundary
for that observation. Measure from sender start locally and from first
payload on JP2. This avoids cross-host clock offsets and discounts
the initial wait and one receiver polling interval. The two socket
counters finished within 89 bytes in all eight Direct uploads. Local
wall and monotonic elapsed times in the meter samples agreed within
0.13 ms. The 64 KiB allowance is a sensitivity check.

All eight late ACK samples in leg 5 still led the corresponding JP2
observations by 4.76–6.51 seconds, with median 5.88 seconds. Peak
sampled client send and JP2 receive queues were only 13,039 and 4,164
bytes. The other three Direct repeats had median zero. In the earlier
four Direct uploads the medians ranged from 0.11 to 1.33 seconds.
These are separate socket views on a mediated path. If the stream
bytes correspond, some delay is between local acknowledgment and
arrival at JP2. The counters cannot identify the intermediary's
buffer, the physical path, the policy of a provider or a GFW effect.

**Local QUIC drop evidence.** Leg 3 delivered the full target but
the client TUN counted 259 transmit drops. Every other TUN drop
delta across these 26 transfers was zero. Inner TCP retransmissions
in this leg rose from zero at 15.45 seconds to 52 at 15.76 seconds
and 259 at 16.07 seconds, totaling 348,484 bytes. The client's TUN
reported `fq_codel` and transmit queue length 500. Between 14.87
and 15.16 seconds the sender wrote only 4,096 more bytes while
its inner unsent count fell from 1,011,700 to 52. The device counters
cover the full session. They cannot time individual drops or establish
a match to individual retries.

Leg 4 had zero inner retries and zero TUN drops but missed the
application target by 1,093,632 bytes. The two runs used 1.48 and
1.85 received UDP payload bytes per delivered application byte,
respectively. Swift reported 391 and 350 recoveries. Neither run
showed a sampled server socket or peer receive drop.

The [standalone Hub client](../crates/l2tunnel-client-core/src/hub_config/connect.rs#L100)
currently discards the [attachment counts](../crates/l2tunnel-client-core/src/hub_config/attachment.rs#L138)
that the [service owner](../crates/l2tunnel-client-core/src/service/owner/hub.rs#L202)
records. The diagnostic copy matched the checkout for the client
connection and attachment code. Before tuning queues, retain these
counts per session and correlate TUN drop increments with read batches,
client admission refusals and sender bursts. Keep TUN, Hub and outer
socket drops separate. No runtime setting changed.

**Reproduction.** The raw receipts, worker timing note and private
audit scripts are under `work/common-hub-migration-20261214`. Run
from the repository root with the original files available.

```bash
q=work/common-hub-migration-20261214/wan-owned-quiet
t=work/common-hub-migration-20261214/wan-quiet-audit
sha256sum --quiet -c "$t/evidence.sha256"
python3 -B tools/hub_wan_report.py "$q"/leg-{1..6}/results.json \
  --ready "$q/ready.json" --client ubuntu-dev --peer JP2 --carriers tcp https quic \
  --rates 15 --seconds 30 --directions upload --reverse-pairs --progress-gaps
python3 -B "$q/verify.py" ubuntu-dev
python3 -B "$q/negative.py" ubuntu-dev
python3 -B "$t/audit.py"
python3 -B "$t/outer.py"
python3 -B "$t/cli.py"
```

Each controller cleanup matched its host baselines. The independent
local preflight and final network snapshots matched and the namespace
list remained empty. The verifier rejected 18 altered sequences.
All five paired reports retained every prior field. A separate linear
scan reconstructed the new results from application writes, unsent
counts and terminal receive totals. The command line also rejected
seven altered copies of leg 3, including removal of the transmit drops,
and an unpaired request. Default output for the repeat was identical
byte for byte. All 49 focused report tests passed.

Local `python3 tools/check.py` passed after the public transfers.
Rust reported 3,329 passed and six ignored. The Python suites ran
785 tests including five skips. The simulator passed 1,895 tests and
two subtests. The existing UDP echo test emitted socket resource
warnings. See `wan-quiet-audit/check.log`. These changes affect the
offline reader, its tests and documentation. Public measurements
remain separate from release qualification and CI.

#### Standalone Hub attachment counts, 2026-12-14

**FIX-07 and HUB-PAR-06.** The [JP2 build-host repeat](#build-host-upload-repeat-and-tcp-progress-2026-12-14)
found 259 client TUN transmit drops during an upload that reached its
full byte target. The [standalone Linux client](../crates/l2tunnel-client-core/src/hub_config/connect.rs)
discarded its per-turn observations and created a shutdown channel
with no signal sender. The previous release ended on SIGTERM and
SIGINT with zero disconnect events after successful TCP/TLS and QUIC
pings respectively.

The updated client routes both signals through the existing session
owner. It retains a fixed set of counters in the forwarding callback,
then serializes them once in the [terminal event](modules/multi-client-hub.md#standalone-linux-hub-client-shutdown).
No polling task, queue size, carrier setting, wire format or service
API changed. Headless sessions keep the original event. Unit tests
cover failed writes, refusals, saturation, exit reason preservation and
the distinction between idle and absent devices. The [unprivileged
process test](../tools/test_profile_daemon.py) uses TCP/TLS on loopback
to exercise both signals with a headless and an idle VXLAN client.

**Private Linux namespaces.** The debug and release builds passed the
same five scenarios. Each signal ended the process successfully with
one shutdown event for the active session. Restarting the server caused
a peer closure followed by a fresh authenticated session. That run
recorded six reads before reconnect and two after, with eight TUN TX
packets total. Additional TCP/TLS and HTTPS release checks using
SIGTERM matched six device reads and five successful writes apiece,
from a zero baseline through client exit with the server still running.

In the controlled QUIC test, we paused only the test reader process,
sent 1,024 datagrams of 1,200 bytes into the client's private TUN
and resumed it. The link used MTU 1400 and transmit queue length
500. All 530 TX drops occurred during the pause. The release client
read 502 packets over the full session including setup and pings,
admitted all 502 and reported zero refusals. The largest turn read
256 packets. The client recorded 13 successful writes to the device.
The test reproduces a way to lose packets before admission. It
cannot establish why the previous public session lost packets.

**HK to JP2 with the rebuilt release.** Tested TCP/TLS then HTTPS,
one fresh ten-second Hub upload apiece. Each offered 80 Mbps with a
100,000,000-byte target and a maximum 16-second drain. Used Direct,
one channel each way, 1400-byte device and path MTUs, no client MSS
override and a 100 Mbps peer budget. Route MTUs remained 1200 on HK
and 1500 on JP2. Both sockets reported MSS 1148. The controller pinned
daemon `08b6fb238e53` and control binary `dfc93d873c25` and stopped the
isolated HK client before the JP2 server.

| Carrier | Receiver Mbps | Meter Mbps | Drain ms | HK reads | Admitted IP bytes | HK writes | Peak batch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| TCP/TLS | 80.05 | 80.00 | 59.45 | 74,260 | 103,861,549 | 34,695 | 94 |
| HTTPS | 80.07 | 80.00 | 59.06 | 74,257 | 103,861,393 | 26,552 | 131 |

JP2 confirmed both full payloads and digests. Receiver Mbps starts at
first payload and ends at EOF. Meter Mbps includes the initial wait
after authentication. The fixed offer and single trials cannot
establish either carrier's maximum. Neither leg reported inner or
outer TCP retransmissions, device drops, failed writes, refused
packets or Hub deadlines. Each client emitted one intentional shutdown
event with exit status zero. The reader reached EOF and was joined.
The controller confirmed host and production service baselines after
each transfer.

The pre-attachment TUN counters started at zero. Successful reads,
admitted bytes and writes in each event exactly matched full-session
TX packets, TX bytes and RX packets respectively. Both initial meter
snapshots already had one TX packet of 48 bytes. The TCP/TLS final
meter snapshot also preceded one TX packet of 48 bytes. Using only
the meter samples would incorrectly show two extra reads for TCP/TLS
and one for HTTPS. The last pre-stop and stable post-exit snapshots
agreed. The verifier rejected 13 altered copies, including swapped
sampling boundaries, a fabricated refusal and a second exit event.
The build-host TUN drop observation still needs a live time series
on that route.

**Regression checks.** Rebuilt with
`cargo build --release --locked --offline -p l2tunneld -p l2tunnelctl`.
The isolated `sudo python3 tools/opengfw_lab.py --run-matrix`
runs covered 288 cases in nine private namespace groups. Verdicts
matched the previous release with 229 surviving and 59 expected
blocks. All 36 observation cases passed and all 120 Hub snapshots
were populated. No case errors or leaked namespaces appeared.
The isolated speed runs passed 13/13 Common cases with
`python3 tools/benchmark_protocol_matrix.py --output …` and 16/16 Hub
cases with `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output …`.
Compared with the last complete [Swift observation
repeat](#swift-feedback-and-idle-probes-on-hub-quic-2026-12-14),
median changes across matched cases were −0.2% for Common four-stream,
+2.5% for Common TCP over TUN, +3.9% for Hub download and +4.4% for
Hub upload. The passing criteria include positive throughput and do
not rule out an individual regression.

**Open legacy QUIC finding.** The four-second Hub matrix case
`l3-quic-legacy-70ms-10pct` fell from 14.50 to 3.48 Mbps download
and from 6.78 to 6.65 Mbps upload. Repeated this isolated case with
TUN MTU 1500, FEC off, 35 ms delay and 10% independent loss per
direction. Used the previous release daemon `1319975ff2e8` (A) and
the updated release (B), each with its own control binary. For seeds
31248 and 48761, the four-second orders were ABBA and BAAB. The
twelve-second orders were BAAB and ABBA. Adjacent runs form a pair.
Rates below are medians in Mbps across pairs that completed the
specified direction.

| Duration | Direction | Complete pairs | Previous | Updated | Updated faster |
| --- | --- | ---: | ---: | ---: | ---: |
| 4 s | Download | 4/4 | 9.04 | 4.31 | 1/4 |
| 4 s | Upload | 4/4 | 6.325 | 5.695 | 1/4 |
| 12 s | Download | 3/4 | 16.45 | 16.93 | 2/3 |
| 12 s | Upload | 4/4 | 13.035 | 18.105 | 3/4 |

The last B download at seed 31248 timed out at 27 seconds including
the 15-second drain allowance. The sender recorded 53,000,872 bytes
and the receiver recorded 50,457,176. The driver saved the failed
receipt before stopping. Its A partner reached 14.77 Mbps. Both
remain outside the completed download pairs above. Finished the four
planned runs at seed 48761 and ran one extra AB pair at seed 31248.
The extra downloads reached 20.25 and 16.05 Mbps and uploads reached
23.45 and 17.46 Mbps. The extra pair leaves the timeout on record.
All private namespace lists were empty after cleanup.

Short downloads show a possible regression. The longer runs give
mixed results and one completion failure. Capture stream progress
and loss recovery around the drain deadline before assigning a cause.
This case uses legacy QUIC. The build-host WAN measurements used
Swift. These local loss tests cannot identify a provider policy or
explain the build-host TUN drops.

**Local verification.** `python3 tools/check.py` passed on Linux
including the signal test. It reported 3,332 Rust passes, six ignored,
786 Python unittest cases including five skips, and 1,895 simulator
passes plus two subtests. The UDP echo self-test still produced
unclosed-socket warnings. No release was cut. Private evidence remains
under `work/common-hub-migration-20261214/`. The manifest covers 93
files including both WAN legs and the failed local transfer. Its
SHA-256 is `e8f8c971076a0d9257f4e61eb6f0f99ee1ffee28f6d75931dcf8285c47c42e25`.
The speed verifier checks the timeout separately from completed
transfers. Run these checks from the repository root.

```sh
b=work/common-hub-migration-20261214/hub-session-counts
sha256sum --quiet -c "$b/evidence.sha256"
python3 -B "$b/verify.py"
python3 -B "$b/verify-hk.py"
python3 -B "$b/reject-hk.py"
python3 -B "$b/check-speed.py"
```

#### Sender queue changes and Hub reader timing, 2026-12-14

**FIX-07.** Added the [largest observed fall in unsent TCP bytes](modules/multi-client-hub.md#comparing-inner-tcp-progress)
to the optional paired progress report. The [reporter](../tools/hub_wan_progress.py)
uses adjacent write samples inside the planned window. It reports
elapsed times, unsent bytes at both ends, new writes, unique bytes
sent and retries. The default paired output is unchanged. Recomputed
all 26 transfers from the five earlier 30-second campaigns. Removing
only the new field reproduced all five previous progress reports.
An independent calculation selected each interval using the change in
TCP bytes sent minus retries and new writes.

**Historical public measurements.** The earlier [build-host upload
with 259 TUN drops](#build-host-upload-repeat-and-tcp-progress-2026-12-14)
had its largest decrease between 14.871 and 15.162 seconds. The
sender wrote 4,096 bytes as unsent data fell by 1,011,648 bytes.
The inner TCP stream advanced by 1,015,744 unique bytes. The sampled
retry count stayed flat in this interval and increased later. The
TUN counters covered the session as a whole.

| Historical 15 Mbps upload | Largest observed decreases across four sessions, bytes | Sessions with TUN TX drops |
| --- | ---: | ---: |
| HK TCP/TLS and HTTPS combined | 95,608–116,192 | 0 |
| Build host TCP/TLS | 522,692–808,420 | 0 |
| Build host HTTPS | 204,108–1,051,584 | 0 |
| Build host Swift QUIC | 136,956–1,011,648 | 1 |

The earlier HTTPS session with a larger decrease had no drops. A net
decrease over a sampling interval cannot resolve the delivery pattern
within it. These measurements alone do not identify QoS or filtering.

**Matching the two endpoints by byte position.** Used the positions
in the TCP stream independently of absolute time on either host.
Across all 16 uploads, the sender's final ACK count was one byte above
the receiver's final TCP count. All ten downloads had zero offset.
The affected upload had 33 bytes of authentication before its payload.
Subtracting the observed one-byte offset from its ACK counts gives
these positions, which still include authentication.

| Observation | TCP bytes |
| --- | ---: |
| Unique bytes sent at client second 14.871, also observed at JP2 | 18,665,149 |
| ACK count at client second 15.162, adjusted | 18,665,149 |
| Unique bytes sent at client second 15.162 | 19,680,893 |
| Adjusted ACK count at both 15.758 and 16.066 seconds | 19,332,409 |
| JP2 receive count at receiver second 15.661 | 19,332,409 |

The initial ACK advance was 1,442,360 bytes, exactly 1,070 full
segments at MSS 1,348. The sender had 1,070 unacknowledged segments
at the first sample. Its congestion window grew from 1,072 to 1,327
segments. The ending sample showed 754 outstanding segments.

JP2's intermediate position was 667,260 bytes into that send interval,
or 495 full segments. The remaining **348,484 bytes** equal the
entire subsequent retransmission count in bytes, consistent with 258
full segments and 700 bytes. At both samples with the same ACK
position the sender reported 259 lost segments. It had retried 52 at
the first sample and 259 at the second. The client TUN recorded 259
TX drops over the complete session.

This was the only transfer with retries after authentication among
26 sessions covering 2,915 adjacent write sample pairs. The equality
also holds using application writes minus unsent bytes on the sender
and application reads at JP2. Altering the intermediate receive count,
ACK count, retry bytes or loss count broke the match. This retrospective
comparison identifies a candidate interval for further tracing.
The observations lack packet identities, exact per-packet sequence
ranges and drop times. Other loss patterns could produce the same
counters. No provider policy can be inferred from the match.

**Private timing probe.** Started from `22df16b`. Checked 1,437
archived Git objects after reversing the recorded patches. Only the
[private Linux TUN adapter](#linux-build-host-and-jp2-route-2026-12-14)
and standalone client timing code differed. Built with
`cargo build --release --locked --offline --jobs 14 -p l2tunneld`.
The adapter left two named-device helpers unused. The diagnostic
daemon `bc546e9943f2` retains up to 3,200 nonempty 20 ms bins in
memory and emits them once at disconnect. Each row records the last
callback time and cumulative counts, the peak read batch in the bin
and the last read batch. These changes are private to the experiment.

The isolated launcher passed three invalid-descriptor checks and
unprivileged 7.5 MB uploads over TCP/TLS, HTTPS and Swift QUIC with
matching reverse digests. The controller verified both endpoint
preflights, the Linux build host identity and the existing Mihomo
route at MTU 1500. Automatic approval review rejected the forwarded
authorization for public transfers. That attempt ended before the
first transfer with zero application bytes and verified cleanup on
both hosts. Independent local network snapshots matched.

**Controlled timing check.** Sent 768 numbered 1,348-byte UDP
payloads per trial through Swift QUIC FEC 1/4 using two private inner
namespaces and isolated outer loopback. In the pause case, we verified the test client
had stopped before sending. TUN MTU was 1400 and TX
queue length 500. These payloads exercise the device reader without
the inner TCP stream's retransmission behavior. All trials had one
48-byte packet before the measured burst.

| Test | Sender interval, ms | Distinct datagrams received | TUN TX drops | Peak read batch | Hub refusals |
| --- | ---: | ---: | ---: | ---: | ---: |
| Paced at 15 Mbps | 551.58 | 768 | 0 | 11 | 0 |
| Unpaced | 16.59 | 768 | 0 | 256 | 0 |
| Unpaced with reader paused | 5.44 | 499 | 269 | 256 | 0 |

The paused trial recorded 269 drops between polls bracketing
2.10–27.90 ms after sender start. No successful TUN TX packets or
callback reads appeared in that interval. The snapshot immediately
after the send already contained all 269 drops. The launcher sent the resume signal
at 131.04 ms. All 499 successful reads and admissions followed the
resume. A peak batch of 256 also occurred in the lossless burst, so
that counter alone cannot diagnose a stall. The trial establishes
the order of events locally. It cannot establish a cause for the
earlier public loss.

The first harness expected at least three bins and stopped on a short
burst. Corrected it to accept the probe's documented 1–3,200 bins and
reran the three cases. Periodic polls were at most 28.32 ms apart.
After stopping the sampler, joining the receiver delayed the terminal
snapshot by up to 109.40 ms. Checked that no TX packets or drops
appeared during that gap. The verifier rejected 22 altered copies.

Repeated the pause with three client TX queue lengths. Verified
the effective length, MTU 1400 and `fq_codel` in each private client
namespace. The server retained length 500. Each launcher waited at
least 125 ms after sending before resuming the reader.

| Queue length | Distinct datagrams received | TUN TX drops | Peak read batch |
| ---: | ---: | ---: | ---: |
| 128 | 127 | 641 | 127 |
| 500 | 499 | 269 | 256 |
| 1,000 | 768 | 0 | 256 |

In all three cases the snapshot before resume had already counted
all drops and zero successful TX packets beyond the setup packet.
Every successful burst read followed the resume. The largest queue
held the burst through the entire pause. This trades loss for waiting
in this test. It does not establish an optimal queue for TCP or the
public route. No host queue or shipping setting changed.

**Separate legacy QUIC check.** Repeated the [12-second isolated
loss test](#standalone-hub-attachment-counts-2026-12-14) at seed 31248
in updated, previous, previous, updated order. Kept the original
15-second drain allowance. A private sampling thread used the existing
[TCP_INFO decoder](../tools/throughput_probe.py) about every 100 ms
on each endpoint. The times below measure receiver EOF relative to
the planned end of sending using the common local monotonic clock.

| Build | Upload Mbps | Download Mbps | Download EOF after planned end, ms | Download TCP retries by sender shutdown |
| --- | ---: | ---: | ---: | ---: |
| Updated | 15.38 | 25.87 | 360 | 11 |
| Previous | 14.04 | 15.10 | 473 | 0 |
| Previous | 15.56 | 28.43 | 608 | 260 |
| Updated | 16.12 | 15.02 | 555 | 0 |

All eight streams completed with matching counts and no leaked
namespaces. The earlier timeout had a 2,543,696-byte sender/receiver
difference at the deadline. Successful downloads still had roughly
2.00–2.57 MB unacknowledged at sender shutdown, a different sampling
boundary. The outstanding volume alone cannot distinguish ordinary
drain from a prolonged stall. The previous failure remains open.

**Reproduction.** Private records remain under
`work/common-hub-migration-20261214`. Run from the repository root.
The evidence manifest covers 117 files including the 26 historical
inputs, the zero-traffic preflight and the raw local traces. The
review manifest binds that list, the CLI output, the later
byte-position analysis script and the local workspace test log.

```sh
base=work/common-hub-migration-20261214
b="$base/wan-counts-build"
sha256sum --quiet -c "$b/review.sha256"
sha256sum --quiet -c "$b/evidence.sha256"
python3 -B "$b/history.py"
python3 -B "$b/positions.py"
python3 -B "$b/verify_udp.py"
python3 -B "$b/negative_udp.py"
python3 -B "$b/queue.py"
python3 -B "$base/legacy-drain-trace/verify.py"
```

All 52 focused WAN report tests passed. CLI replay confirmed identical
default output bytes and preserved all prior optional fields across
the five campaigns. Local `python3 tools/check.py` passed with 3,332
Rust passes and six ignored, 789 Python unittest cases with five skips,
and 1,895 simulator tests plus two subtests. The UDP echo self-test
emitted two existing unclosed-socket warnings. These changes affect
offline reporting, tests and documentation only. The private diagnostic
build is separate from the release binaries.

#### TCP reader pause and benchmark device counters, 2026-12-14

**FIX-07.** Reproduced the [earlier byte-position pattern](#sender-queue-changes-and-hub-reader-timing-2026-12-14)
using the unmodified Linux release in private namespaces. A paused
reader with a 500-packet queue produced the same *kind* of gap as the
JP2 upload. The experiment shows a sufficient condition. The public
trace still lacks simultaneous reader and device samples, so it does
not establish the cause of the 259 public drops. The controller's
public preflight remained terminal with zero attempts. No new WAN rate
was measured in this checkpoint.

**Local setup.** Used release daemon `08b6fb238e53`, CLI
`dfc93d873c25`, a fresh Linux TUN at MTU 1400 per endpoint, Hub
native QUIC with Swift FEC 1/4 and a 100 Mbps client budget. The
outer veth had 140 ms netem delay per direction and no injected loss.
Both inner TUNs used `fq_codel`. The server retained queue length
500. Only the client's TUN length varied. A helper in the private
outer namespace opened the TCP endpoint sockets in their respective
owned namespaces. For the pause it stopped the client process before
sending, waited for the stopped state and resumed it about 125 ms
after starting the burst. This stops the whole client including its
transport. The control left the process running. No public endpoint
or existing host interface was used.

Each measured TCP stream began with a 1,015,744-byte write, the
number of unique bytes sent in the historical interval. At MSS 1,348
this fits 753 full segments and a 700-byte tail. A further 107,840
bytes followed at 150 ms. The receiver returned a SHA-256 digest of
all 1,123,584 bytes. Collected TCP_INFO and TUN counters at roughly
10 ms intervals and reconciled each terminal event with the full
device counters. Timings use the same local monotonic clock from the
first write through first delivery, completion of the initial burst
or receipt of EOF. They exclude warmup. The burst timing cannot establish sustained
throughput.

**Kernel defaults.** Used normal TCP socket buffers and initial
windows with the [paced write helper](../tools/hub_wan_pacing.py)
to send 28,125,000 warmup bytes at 15 Mbps. After the receiver
confirmed all warmup bytes, the application waited 2 ms before
starting the measured exchange. Reversed the order on the second
pass. The sender's smoothed RTT was about 282–284 ms at the start.
In all eight trials the sender had 754 outstanding segments and
zero unsent bytes at the 125 ms sample. Median times are in ms.

| Reader | Queue | TX drops per run | First delivery | Burst complete | EOF |
| --- | ---: | --- | ---: | ---: | ---: |
| Running | 500 | 0, 0 | 144.76 | 256.00 | 429.64 |
| Running | 1,000 | 0, 0 | 148.84 | 256.99 | 434.79 |
| Paused | 500 | 263, 261 | 278.84 | 1,199.91 | 1,200.13 |
| Paused | 1,000 | 0, 0 | 275.35 | 381.34 | 475.81 |

With the larger queue, median burst completion still took 124 ms
longer during a pause than with a running reader. With the smaller
queue the extra delay was 944 ms. The larger queue preserved the
payload during this particular pause. The running-reader trials
give no reason to expect an across-the-board speed increase.

An additional four trials used the same warmup and a 350 ms wait.
The sender's congestion window halved between the pre-write and
125 ms observations. Only 412–528 segments were outstanding. In the
paused 500-packet case 420 segments were outstanding and 449,584
bytes remained unsent. None of the four trials recorded a drop.
An application write alone cannot establish how much reached the
TUN queue during a stall.

**Controlled windows.** In a separate group, requested an initial
1,072-segment congestion window on the private client route, an
initial 1,500-segment receive window on the private server route
and 2 MiB socket buffer requests. Checked actual TCP_INFO rather
than assuming those requests guaranteed a full flight. After only
one byte of warmup the advertised window limited the burst to
49 outstanding segments. After 129,408 bytes of warmup three trials
had 245 outstanding. Increasing warmup to 1,348,000 bytes produced
the intended 754 in two preliminary trials and all twelve repeats.

| Reader | Queue | TX drops per repeat | Median burst completion, ms |
| --- | ---: | --- | ---: |
| Running | 500 | 0, 0, 0 | 341.09 |
| Running | 1,000 | 0, 0, 0 | 341.19 |
| Paused | 500 | 257, 257, 260 | 1,228.80 |
| Paused | 1,000 | 0, 0, 0 | 458.05 |

**Accounting.** Across all 30 trials, six had drops, all with the
reader paused and a 500-packet queue. Every drop had already appeared
before resume. In each affected stream the TUN drop count, peak
sampled lost-segment count and final retransmission count agreed.
The acknowledged and received byte positions both stayed at the
initial burst length minus the eventual retransmitted bytes for
over 100 ms, after removing warmup offsets. All payload digests
matched. No client admission refusals or failed device writes
occurred. Twenty altered copies failed verification. These results
keep local TUN loss, Hub refusal and outer network loss separate.

**Shared benchmark evidence.** The [Common matrix](../tools/benchmark_protocol_matrix.py)
now uses the [same trial and device observations](../tools/benchmark_stream.py)
as the Hub and 100/10 Mbps single-stream labs. Both use the native
matrix's [link and counter validation](../tools/common_native_observe.py).
Snapshots surround the existing TCP workers. The timed send, byte
validation, receiver clock and rate calculation are unchanged. The
[Hub option](modules/multi-client-hub.md#inspecting-the-inner-device-queues)
`--tun-queue` selects the inner device queue independently of the outer
netem limit. Defaults remain unchanged.

| Isolated lab | Passing cases | Measured transfers | Transfers with device drops | Inner TX drops |
| --- | ---: | ---: | ---: | ---: |
| Common four-stream TCP | 13/13 | 13 | 8 | 1,862 |
| Hub single-stream TCP | 16/16 | 32 | 14 | 3,339 |
| Hub with explicit inner and outer limits | 1/1 | 2 | 0 | 0 |
| 100/10 Mbps Common and Hub | 2/2 | 4 | 0 | 0 |

Rechecked 102 endpoint records across 51 measurements against raw
stream counts, timing and before/after counters. All drops occurred
on the payload sender's TX path. No RX drops or device errors appeared.
The Common matrix used 1,000 packets, Hub inherited 500 on TUN and
1,000 on TAP, and the 100/10 Mbps lab used 4,000. The override case
verified 1,000 on TUN and 40,000 on each netem queue. The 100/10
Mbps QUIC-like tests reached 72.42/6.32 Mbps down/up on Hub and
71.82/7.24 on Common at 70 ms added RTT and 10% loss per direction.
These are local lab observations. The matrices vary in topology,
workload and impairment. Their drop counts cannot rank the modes.

**Throughput remains open.** Against the earlier
[attachment-count run](#standalone-hub-attachment-counts-2026-12-14)
with the same release binaries, the median per-case changes were
−29.1% for Common TUN, −31.8% for its in-process test, −9.4% for
Hub download and −13.1% for Hub upload. Common and Hub ran together
on separate CPU sets. Workspace checks overlapped part of the
comparison. Background load was uncontrolled.

Repeated one case per mode serially with tools from `0e549dd` (A)
and the updated tools (B). Both used the same release executables.
Ran ABBABAAB for Common then Hub, followed by BAABABBA for Hub then
Common. Each adjacent pair has one A and one B. The table reports
the median of `100 × (B/A − 1)` across pairs. Common used
`mtu_1500_over_1300` with four streams. Hub used
`l3-quic-v2-10pct-loss` at four seconds per direction with seed
31248. These are isolated throughput tests without a WAN hop.

| Measurement | First four pairs | Next four pairs | All eight pairs |
| --- | ---: | ---: | ---: |
| Common TUN | −15.8% | −3.0% | −6.5% |
| Common in-process | −22.1% | +14.9% | −1.0% |
| Hub download | −46.5% | −3.1% | −31.8% |
| Hub upload | −24.8% | +4.6% | −4.0% |

In both Common TUN and Hub download, seven of eight pairs were
slower with B. Individual Hub download rates ranged from 162 to
470 Mbps with A and 143 to 450 Mbps with B. Device reads occur
outside the measured interval, but they
change the spacing between setup and traffic. These data cannot
separate that effect from host contention or scheduling. Retain
this as a possible benchmark regression. Repeat on an idle host
with fixed CPU placement and simultaneous scheduling observations
before using the revised tools for performance thresholds.

**Checks and local evidence.** Ran
`python3 -B -m unittest tools.test_benchmark_stream tools.test_common_native_matrix`
(83 passed) and `python3 tools/check.py` (exit 0, 3,332 Rust
tests passed and six ignored, 793 Python unit tests including five
skips, 1,895 simulator tests and two subtests passed). The UDP echo
self-test emitted two unclosed-socket warnings. No namespaces
remained. No runtime, protocol or shipping default was changed.
These checks cover local Linux only.

The private evidence directory contains the lab scripts, raw
observations, per-case receipts, comparisons and test logs. The
138-file manifest includes the two earlier comparison receipts.
Its SHA-256 is
`45d7692c14506da8ec12e8abb05d8998370d9c6aaa905354563456a7e251e69a`. Replay
the checks from the repository root with

```sh
b=work/common-hub-migration-20261214/tcp-reader-queue
sha256sum --quiet -c "$b/evidence.sha256"
python3 -B "$b/verify.py"
python3 -B "$b/negative.py"
python3 -B "$b/matrix.py"
python3 -B "$b/compare.py" common hub
python3 -B "$b/orders.py"
```

#### Outer TCP progress on the JP2 routes, 2026-12-14

**FIX-07.** Replayed the [30-second downloads](#longer-jp2-hub-downloads-in-both-orders-2026-12-14),
[uploads](#paired-hub-uploads-to-jp2-2026-12-14) and
[build-host repeat](#build-host-upload-repeat-and-tcp-progress-2026-12-14).
All 26 public receipts matched the original SHA-256 manifests.
This was an offline analysis of existing transfers. The subsequent
instrumented upload attempt still had zero public sessions.

The [optional report](modules/multi-client-hub.md#comparing-outer-tcp-progress)
compares sender acknowledgments and receiver kernel byte counts for
the outer Direct TCP/TLS and HTTPS connections. It discounts startup,
uses the preceding receiver poll to bound observation time and allows
65,536 bytes and 10 ms of separation. See the
[worker timing note](#build-host-upload-repeat-and-tcp-progress-2026-12-14)
for the two local upload campaigns. Application and kernel counters
describe different layers. The six Swift QUIC runs have no comparable
outer TCP connection.

**Observed separation.** Each application sender offered 15 Mbps for
30 seconds, targeting 56,250,000 bytes. An ACK poll counts as positive
if the adjusted byte position still exceeded the first eligible
receiver count. The closing median uses sender seconds 25–30 and
can observe lag through drain. Polls are correlated and their spacing
differs by host. Compare transfers individually.

| Direct transfers | Full targets | Positive / matched polls | Positive closing median gap |
| --- | ---: | ---: | ---: |
| JP2 → HK | 4/4 | 0/636 | 0/4 |
| HK → JP2 | 4/4 | 0/576 | 0/4 |
| JP2 → build host | 4/4 | 0/635 | 0/4 |
| Build host → JP2, first campaign | 0/4 | 57/126 | 4/4 |
| Build host → JP2, repeat | 3/4 | 31/145 | 1/4 |

One final JP2 → HK ACK poll could not be bracketed and was excluded.
All five incomplete build-host Direct uploads had positive closing
medians. Their individual results follow. First positive and first
retry times refer to the first sender polls showing each event.
Absence of an observed retry does not establish a lossless path.

| Campaign and leg | Carrier | Receiver Mbps | First positive, s | First outer retry, s | Median closing lead, bytes | Median closing gap, ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| First 1 | TCP/TLS | 6.34 | 13.01 | 9.48 | 1,246,318 | 1,323 |
| First 2 | HTTPS | 11.73 | 17.11 | None | 535,429 | 402 |
| First 5 | HTTPS | 12.71 | 17.01 | 20.14 | 804,374 | 404 |
| First 6 | TCP/TLS | 12.52 | 17.15 | 17.15 | 339,503 | 101 |
| Repeat 5 | HTTPS | 3.45 | 11.00 | 15.08 | 1,766,730 | 5,872 |

**Two HTTPS uploads on the same build host.** In the repeat, legs 2
and 5 both started slowly. Leg 2 caught up. Leg 5 had an increasing
inner smoothed RTT even though the local outer socket continued
reporting a short RTT. Receiver rates below use complete six-second
windows from first payload. Sender medians use six-second windows
from local meter start. They do not assume synchronized clocks.

| Elapsed seconds | Leg 2 receiver Mbps | Leg 5 receiver Mbps | Leg 5 inner RTT, ms | Leg 5 local outer RTT, ms | Leg 5 median lead, bytes | Leg 5 median gap, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0–6 | 2.35 | 2.29 | 319 | 0.14 | 0 | 0 |
| 6–12 | 7.99 | 4.62 | 442 | 0.20 | 0 | 0 |
| 12–18 | 22.12 | 4.91 | 1,504 | 0.50 | 777,375 | 1,244 |
| 18–24 | 22.44 | 3.75 | 3,412 | 1.47 | 1,709,574 | 3,932 |
| 24–30 | 19.56 | 2.67 | 4,781 | 0.96 | 1,766,730 | 5,872 |

Leg 2 reached 14.95 Mbps overall after catching up above the
nominal pace. Its seven positive polls never produced a positive
six-second median. Leg 5 had 24 consecutive positive polls through
the final sender window. Both sessions finished without inner TCP
retries or TUN drops. The leg 5 byte lead was already visible before
the first sampled outer retry. Across all five incomplete uploads,
the sequence varied. A single retransmission count cannot explain
which event came first.

With a stricter allowance of 256 KiB and 250 ms, four of the five
incomplete uploads retained a positive closing median. With 1 MiB
and one second, only repeat leg 5 retained one. Its eight closing
polls still gave a median lead of 481,482 bytes and gap of 1,832 ms.
These are sensitivity checks. The totals, timing and byte-position
assumptions cannot identify a queue owner, a QoS policy or GFW
classification. The current build host is
[`ubuntu-dev` through Mihomo](#linux-build-host-and-jp2-route-2026-12-14).
The historical VM3925 target is distinct. The build host used daemon
`5b3e34920ebc` and HK used `9eae8b6ae647`, with different route MTUs
and client configurations. Hold those variables fixed within a route
when comparing carriers.

**Application progress across all 26 transfers.** Bracketed each
milestone between adjacent receiver application byte observations
since the authenticated meter started, including the first-payload
wait. Cross-checked every bracket against the corresponding
one-second receiver bin. The table gives the earliest lower and
latest upper bounds across each group, rounded outward to 0.1 s.
These are positions in a longer transfer. A separate short request
could behave differently.

| Path | Carrier | First 1 MB, s | First 10 MB, s | Reached 50 MB | Full 56.25 MB |
| --- | --- | ---: | ---: | ---: | ---: |
| HK both ways | TCP/TLS and HTTPS | 0.5–0.8 | 5.2–5.6 | 8/8 | 8/8 |
| JP2 → build host | TCP/TLS | 2.5–3.9 | 5.5–6.0 | 2/2 | 2/2 |
| JP2 → build host | HTTPS | 3.1–3.6 | 5.6–6.5 | 2/2 | 2/2 |
| JP2 → build host | Swift QUIC | 1.9–3.0 | 5.4–5.8 | 2/2 | 2/2 |
| Build host → JP2 | TCP/TLS | 2.0–4.9 | 7.5–15.0 | 2/4 | 2/4 |
| Build host → JP2 | HTTPS | 3.9–5.3 | 12.7–20.2 | 1/4 | 1/4 |
| Build host → JP2 | Swift QUIC | 1.7–3.6 | 7.7–12.8 | 4/4 | 3/4 |

All four Swift QUIC uploads reached 50 MB within 28.8 seconds.
One run missed the full target despite zero TUN drops
and inner retries. The [separate QUIC drop observation](#sender-queue-changes-and-hub-reader-timing-2026-12-14)
came from a completed transfer. These data favor keeping QUIC in the
build-host comparison and inspecting the local upload path before
changing queue or carrier defaults. The HK route MTU excluded native
QUIC. No cross-route QUIC comparison is available.

**Reproduction.** The private directory contains the raw-input
checksums, independent linear scan, application milestone checks
and `jp2-delivery.png`. The standalone CLI check compares both older
output formats against `e34937f` and checks the enhanced output
against the saved reports. All ten mutated receipt cases and both
invalid option combinations were rejected. From the project root,
with the private recordings available, run

```sh
b=work/common-hub-migration-20261214/wan-outer-progress
sha256sum --quiet -c "$b/evidence.sha256"
python3 -B "$b/cli.py"
python3 -B "$b/independent.py"
python3 -B "$b/windows.py"
python3 -B "$b/delivery.py"
```

Open `jp2-report.html` in the same directory to inspect the
individual runs. The self-contained report embeds the chart and
selected measurements. Checked all 26 expandable entries and 100
Direct windows at widths of 390 and 1,230 pixels in offline Chromium.
Only the local file was requested. The 79-file manifest covers the
inputs, analysis code and reports. Its SHA-256 is
`eef116812c7b545e75e3ec39f51dda0c34992c805031d8326f7495d388796386`.

**Verification.** `python3 -B -m unittest tools.test_hub_wan_report`
passed 56 tests. `python3 tools/check.py` finished on 2026-12-15 UTC
with exit 0. It passed 3,332 Rust tests with six ignored, ran 797
Python unit tests with five skips and passed 1,895 simulator tests
and two subtests. The existing UDP echo self-test emitted two
unclosed-socket warnings. This checkpoint changes offline analysis
only. No runtime settings, public deployments or host routes changed.

#### Standalone Hub client status, 2026-12-15

**FIX-07, service ownership.** The [Linux client](../crates/l2tunnel-client-core/src/hub_config/connect.rs)
can expose its existing local counters through an optional
[read-only status socket](modules/multi-client-hub.md#standalone-linux-hub-client-counters).
It reuses the standalone listener, same-UID checks, connection bounds,
command framing, CLI and [peer serializer](../crates/l2tunnel-client-core/src/hub_config/diagnostics.rs).
No server update, remote meter request or change to the wire protocol
is needed. Without the option there is no new listener. Status reads
the session handle on demand. The handle is cleared before reaping
the lanes and backing off. Each successful connection starts a new
elapsed clock. The client omits server-only generation and authentication
times. Compare both connection IDs before computing counter differences.

The initial paired test exposed an empty telemetry snapshot between
the connection banner and first pipeline update. Both single and paired
external clients showed zero MUX counts at that point despite negotiating
four transmit and two receive channels. Status now reports unavailable
until a nonzero record epoch has been published. An attached but quiet
lane may still be waiting for its first individual update. A nonzero
merged epoch establishes that at least one lane has published.

**Public evidence.** Three earlier JP2 to VM3925 downloads used paired
RawPacket, Swift FEC, four MUX channels per direction, 1,400-byte device
and path MTUs, and a 100 Mbps peer budget and outer shaper. VM3925
routed to JP2 via eth0. The build host was excluded. Across the three
iperf3 TCP runs, 470,548,480 bytes arrived in 105.556 seconds of measured
receive time, or 35.66 Mbps. One stream delivered 35.14 and 36.19 Mbps.
Four streams delivered 35.41 Mbps.

JP2 recorded 381,130 sources, 504,951 repairs and 1,836 retransmissions
in a shared observation bracket. Other traffic can contribute. JP2's
queue carried 2.632 bytes per received application byte, with zero
reported queue drops. Swift went from 1/4 before the trials to 3/2
afterward. JP2's own recovery counters measure traffic received at JP2.
The VM3925 Swift counters were missing. Neither the loss rate nor the
cause of the repair increase can be recovered from those receipts.
The subscriber reported 2,000 Mbps down and 50 Mbps up. An observation
of loss on UDP cannot establish loss on RawPacket.

**Budget sensitivity.** Reused the deployed daemon binary in private
Linux namespaces. Each trial used a new session and one TCP stream.
The outer shapers were 100 and 50 Mbps with 2,200-byte bursts and
100 ms queue allowance. A separate namespace added 35 ms each way and
2% reverse loss. Forward loss was either independent 45% or a 55 Mbps
policer with an 8 KiB burst followed by 2% independent loss. These
were chosen stress cases. The actual route's loss process is unknown.
Some 100 Mbps lab runs also dropped traffic at the sender shaper.

| Forward impairment | 100 Mbps budget | 70 Mbps budget | 60 Mbps budget |
| --- | ---: | ---: | ---: |
| Policer and random loss | 39.35 | 42.56 | 40.69 |
| Independent loss | 36.18 | 24.80 | 21.61 |

Values are median receiver Mbps over 20-second sends, rotating the order
across netem seeds 48761, 41577 and 96621. All three pairs in each
model agreed on the direction of the 100 to 70 Mbps change. In another
12 runs, a 90 Mbps budget lowered median sender backlog in all six pairs,
but mean inner TCP RTT increased in all three independent-loss pairs.
Leave production settings unchanged pending receiver measurements.

**Checking the receiver measurement.** Ran the previous server
(`08b6fb238e53`) and rebuilt client (`12e1c7a125e5`) with the same paired
RawPacket profile. Each row is one independent download over a private
three-namespace route on a shared build host. The gap is one minus the
ratio of received to sent wire packets. The queue comparison uses router
forwarded packets and the sender's shaper packets plus drops. Both sets
of counters bracket the test, including control packets, with 650 ms
for drain. They are sampled at different times. The final column is
the client's recovered count divided by the server's source count.

| Forward impairment | Budget Mbps | Delivered Mbps | Hub gap % | Queue gap % | Recovered % |
| --- | ---: | ---: | ---: | ---: | ---: |
| Delay only | 100 | 58.01 | 0.00 | 0.00 | 0.18 |
| Independent 26% | 100 | 47.46 | 25.82 | 25.82 | 25.85 |
| Independent 45% | 100 | 28.75 | 45.23 | 45.00 | 44.60 |
| Independent 45% | 90 | 23.81 | 44.92 | 44.91 | 44.90 |
| Independent 45% | 70 | 21.47 | 44.98 | 44.99 | 44.56 |
| Policer and random loss | 70 | 33.04 | 21.07 | 21.07 | 23.07 |
| Policer and random loss | 90 | 33.25 | 33.28 | 33.27 | 35.61 |
| Policer and random loss | 100 | 32.58 | 37.43 | 37.42 | 39.36 |

The first two sends lasted 8 and 12 seconds. The remaining six lasted
15 seconds. Both lane IDs and connection IDs matched throughout, and
the endpoint byte counts agreed. No observed TUN, Hub or sender TBF
drops occurred in these eight tests. All 64,765 wire packets arrived in
the delay-only case while the client counted 84 recoveries. A recovery
does not imply permanent loss. Across the two budget sweeps, the gap
stayed within 0.31 percentage points under independent loss and changed
by 16.36 points under the policer. This demonstrates a useful diagnostic
in the lab. It does not establish the cause on VM3925. No live endpoint
was modified or retested in this change.

The external lifecycle check started single and paired clients before
the server, verified pending status and rejection of a mutation, compared
lane IDs with the server after authentication, then sent SIGTERM with
a partial request open. Both first successful samples reported epoch
one and the negotiated 4/2 MUX counts. Both clients stopped cleanly and
removed their sockets.

**Regression checks.** Built both applications with
`cargo build --locked --offline --release -p l2tunneld -p l2tunnelctl`.
Ran `tools/opengfw_lab.py --run-matrix` in nine private groups.
All 288 outcomes matched the previous binary, with 229 survivors,
59 expected blocks and zero cell errors. All 120 Hub snapshots
contained the expected counters. Ran `tools/benchmark_protocol_matrix.py`
and `tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248`.
All 13 Common and 16 Hub cases passed.

Compared with the preceding day's build-host run, median per-case
changes ranged from −64% to −71% across the four speed metrics.
Re-ran both binaries concurrently on separate CPU sets, alternating
assignments between cells, with the same seed and durations.
Both builds passed all 29 cases. The following rates describe the
shared Linux host. The last column takes the median of the per-case
percentage changes, so it can differ from the change in median rates.

| Metric | Previous median Mbps | Current median Mbps | Median paired change |
| --- | ---: | ---: | ---: |
| Common tunnel test | 112.00 | 126.54 | −7.4% |
| Common inner TCP | 102.00 | 94.30 | −2.8% |
| Hub download | 177.66 | 171.76 | +0.3% |
| Hub upload | 144.77 | 165.31 | −2.9% |

Also compared 12-second paired RawPacket downloads under independent
45% loss at 100 Mbps, using the previous server in both arms. With
seeds 31248, 41577 and 96621 the previous client delivered 28.28,
28.31 and 29.11 Mbps. With the new client sampled about every
250 ms the rates were 32.87, 26.08 and 27.76 Mbps. Both arms sampled
the server. The runs showed no consistent direction across seeds.
The comparison combines a binary change and polling and cannot
exclude a smaller regression. No namespace was left behind.

Ran `python3 tools/check.py` on the corrected client. It passed with
3,334 Rust tests passed and six ignored, 797 Python tests run with
five skips, and 1,895 simulator tests and two subtests passed.
Two existing UDP echo socket warnings remain. Rechecked the checklist,
formatting and release hashes. Local evidence is under
`work/common-hub-migration-20261215/` in `wan-vm3925-hk-repeat`,
`swift-load` and `client-status`. Main results are in `current-metrics.json`,
`check-current.log`, `gfw-report.txt`, `matched/compare.txt` and the
`repeat-*.jsonl` receipts in the last directory. The original binaries
are preserved in `client-status/previous/`.

### Architecture cleanup, 2026-12-16

FIX-07, SW-01 and FIX-12. This checkpoint covers the following paths.
The product-wide audit and native platform gates stay open.

| Path | Change | Regression coverage |
| --- | --- | --- |
| [Common budgets](../crates/l2tunnel-runtime/src/secure_udp/transport/rate_budget.rs) | Refuse crossed requests, replay the last exact reply and ignore old or conflicting IDs. An unconfirmed submitted request ends the session. Both live changes and new record epochs derive the burst from the plan and current override. | [Driver fixtures](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/control_replies.rs) exercise crossed frames, stale IDs, reply capacity, pre-submission timeout, exact expiry, echoed fields and token accounting around 4 MiB. |
| [Paired Hub updates](../crates/l2tunnel-runtime/src/hub/client_operations.rs) | Protect the downlink from the instant the primary accepts a command into its queue. Preserve a usable pair on clean refusal. Stop the downlink on cancellation, lost reply, uncertain primary state or failed second update. | [Paired control](../crates/l2tunnel-runtime/src/hub/tests.rs) injects replies on the primary command channel, including cancellation before the caller reads a successful reply. [Runner tests](../crates/l2tunnel-runtime/src/hub/session_runner.rs) distinguish a refusal from a session that requires new authentication. |
| [Hub attachments](../crates/l2tunnel-client-core/src/hub_config/attachment.rs) | Permanent I/O errors end forwarding and retain their error kind. Temporary pressure stays bounded. A fixed VXLAN client withdraws the Swift device MTU capability. | Device fixtures cover interrupted reads, writes under pressure and a failed write mid-batch. [Profile tests](../crates/l2tunnel-client-core/src/hub_config/tests.rs) check the capability and the resolved MTU and peer supplied to the attachment factory. |
| [Windows daemon](../apps/l2tunnel-windows/src/host.rs) | Use one native builder for Common and Hub. Build from the validated configuration after overrides. Check both Wintun peers against the adapter subnet. | Portable CLI tests check subnet rejection and the migration message before any option or device I/O. Native Windows verification remains open. |
| [Client controls](../crates/l2tunnel-client-core/src/local/tuning.rs) | Desktop can set a first finite Hub budget and keeps an untouched exact rate. CLI and desktop share operation summaries. | [Headless UI tests](../crates/l2tunnel-desktop-ui/src/gui_tests.rs) exercise the first finite budget and a one-direction edit. |
| [Packed](../crates/l2tunnel-codec/src/packed.rs) and [ARQ](../crates/l2tunnel-recovery/src/arq/body.rs) | Apply the count limit in one packer on admission of the final unit. ARQ and CompactARQ share canonical integer encoding and decoding. | Count limits 1, 2 and 255, exact bytes, backpressure, timers and existing Python vectors. |

The preserved Python packer emitted the same bytes as the Rust fixtures
at limits one and two. At exactly 500 µs, processing the timer first
emitted a 72-byte source. Processing the second unit first emitted a
150-byte source. Rust consistently processes the deadline first. The
255-unit Rust case uses a larger symbol than Python's default 1,460 bytes.
See `work/architecture-cleanup-20261216/packed-boundary.txt`. The simulator
and its historical receipts remain unchanged.

The retired Windows standalone `connect` parser, its unsupported executor
and the unused Hub `SyncPairedRates` and `SyncPairedTuning` commands and
pipeline setters have been removed. External Rust callers using these
symbols must migrate to the daemon or negotiated Hub operations. The
Common busy refusal uses code 2 in the existing v1 frame. Older requesters
may report a malformed reply for that code. A paired update still has no
atomic rollback. The [Swift notes](modules/swift.md#adaptive-wire-pacing)
distinguish test-injected drain limits from negotiated receiver credit.

#### Local checks and performance comparison

Local receipts are in `work/architecture-cleanup-20261216/`. The control
binaries came from the existing workspace at `aaaac157`. Both builds include
the separate, unchanged RawPacket and smoltcp edits in this checkout.
The local checkpoint excludes those edits. Swift adaptive pacing was off.
These measurements describe isolated Linux namespaces on a shared host.

- `python3 tools/check.py` passed on the final sources (`full2.log`).
  The run included 3,360 Rust passes with six ignored, 803 Python tests
  with five skips and 1,895 simulator passes plus two subtests. The UDP
  echo self-test still emitted two unclosed socket warnings.
- Ran `cargo fmt --all`, workspace Clippy with all targets and features and
  `-D warnings`, focused codec, recovery, Common, Hub, client and desktop
  tests, and `cargo check --locked --all-features --target x86_64-pc-windows-gnu -p l2tunnel-windows`.
  The final Hub tests in `rpc.log` cover cancellation, an uncertain RPC and
  lost commit or acknowledgement. See `test1.log`, `test2.log` and `suite2.log`
  for the earlier focused checks.
- Rebuilt `cargo build --release --locked --offline --bin l2tunneld --bin l2tunnelctl`
  with LTO disabled and 16 codegen units. See `original.sha256`,
  `release3.log` and `final/release.sha256`. After changing the handling of
  uncertain primary replies, repeated both matrices with the new binaries.
  The earlier runs remain in the parent directory.
- Ran `sudo python3 tools/opengfw_lab.py --run-matrix` in nine disjoint
  private network and mount namespaces. All 288 verdicts matched the
  preceding local build, with 229 survived, 59 expected blocks, zero cell
  errors, 36 observation passes and 120 complete Hub snapshots. See
  `work/arf160` through `work/arf168` and `final/gfw-report.txt`.
- Ran `python3 tools/benchmark_protocol_matrix.py --output ...` and
  `sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output ...`
  in isolated networks with the CPU assignments reversed on the second run.
  Each build passed all 13 Common and 16 Hub cases twice. Taking the
  geometric mean of the two ratios per case and then the median across
  cases gave +0.75% for Common in-tunnel downloads, +0.15% for Common
  TUN TCP, −0.39% for Hub downloads and −9.66% for Hub uploads.
  See `final/matrix-summary.txt` and `final/audit.log`.

The following repeats used alternating order on the same cores. Each
entry shows the median percentage change across 12 updated/control
pairs. Each group also included four control/control pairs. The Common
download uses the harness's fixed three-second in-tunnel test. Kernel
TCP and Hub directions used five seconds. The second series for two
cases moved to different cores and used different loss seeds where
applicable. See `final/matched.txt`, `matched2.txt`, `rotated.txt` and
`hubrepeat.txt` in that directory.

| Case | Download | Common TUN TCP or Hub upload |
| --- | ---: | ---: |
| Common media-like ARQ | +4.93% | −4.83% |
| Common 4096 over 1400 | −1.34% | +3.71% |
| Common OpenVPN-like ARQ | −3.16% | −4.80% |
| Common TLS-like ARQ | −2.47% | +1.35% |
| Common QUIC-like FEC 1/8 | −12.96%, then +0.40% | −1.04%, then +3.77% |
| Hub L3 QUIC v2, 70 ms, 10% loss | +7.34%, then −1.15% | −9.08%, then +0.32% |
| Hub L3 QUIC-like v2, clean | −6.57% | +1.88% |
| Hub L2 QUIC v2, 10% loss | −5.00% | −5.75% |

To check the lower Hub upload median, I repeated all 16 cases at four
seconds per direction. Each case had four pairs on the same CPU set,
alternating order with matched loss seeds. Two additional attempts on
legacy QUIC hit TCP sender timeouts, one on the L3 control and one on the
L2 updated build. Those attempts remain in `final/allpairs/`. The 61
original complete pairs gave +1.48% download and −2.88% upload. Running
the three missing pairs in `final/resume-*` brought the totals to 64,
with +1.97% download and −2.78% upload. Median upload changes were +2.56%
with the control first and −4.41% with the updated build first. See
`final/summary.txt` and `final/allpairs/comparison.json`.

L2 QUIC v2 at 10% loss and clean L3 QUIC v2 each had lower uploads in
all four short pairs (median −35.36% and −12.31%). With eight seconds
per direction on different CPU sets, 12 more pairs per case gave +6.66%
and +4.31% respectively (`final/longer.txt`). Both builds had severe
outliers. Some identical-build comparisons also differed by more than
the measured changes. The short upload deficit merits monitoring. These
runs establish neither a consistent regression nor a throughput gain.

`final/verify_runs.txt` accounts for all 514 supplemental attempts,
including both timeouts. The private namespace checks and before/after
host lists were empty. No public link or native Windows device was
tested. The full release-only lossy matrix was outside this checkpoint.

### Live update recovery, 2026-12-16

FIX-07 and FIX-12 follow-up to [architecture cleanup](#architecture-cleanup-2026-12-16).
The original LT-06 real-device evidence remains separate. Local logs and
comparison binaries are under `work/live-update-recovery-20261216/`.
The control binaries were saved from the preceding local build at
`82630914`. Both builds include the pre-existing RawPacket work in the
working tree. See `original.sha256`, `release.sha256` and `before.patch`.

- [Common](modules/live-tuning.md#live-budget-agreement) retains the
  original two-second ACK deadline. A second phase verifies the outcome
  without reissuing the mutation. The loopback test withheld reply service
  until the original ACK expired, then confirmed the rates on the same
  authenticated session. Direct dispatch tests exercise late ACKs, a
  never-applied request arriving after verification, cached refusal,
  mismatched rates, identity checks and the hard deadline.
  Unresolved agreement still ends the session.
- [Paired Hub](modules/multi-client-hub.md#hub-v2-transition-limits)
  reserves queue space and keeps a bounded update owner alive after
  caller cancellation. The UDP and TCP/TLS loopback test injected a
  downlink command refusal, checked the restored primary rates through
  remote meters and completed a directional rate change and a Direct
  epoch switch on the same pair. A second test used two UDP lanes,
  observed the primary FEC and device MTU change before an injected
  refusal, and checked restoration of both profiles and retention of
  independent rates. Controlled channel tests cover queue
  saturation, disagreement and an inexact restoration. The service
  distinguishes interrupted pairs from clean refusals.
- The record pipelines each verify their own authenticated READY and
  drain before voting. Two votes must agree on the next epoch. Tests
  cover early COMMIT suppression, withdrawal and mismatched epochs.
  A lost confirmation after release can still require fresh authentication.
  This is a local commit barrier. Rollback of committed epochs and
  simultaneous application across remote peers remain outside its scope.
  The runtime command enum gains `PairedRecordSwitch` for the internal
  runners. External exhaustive Rust matches must cover that variant.

Local verification used Linux with the Rust test profile optimized at
level 1, with debug assertions and overflow checks. Commands included
`cargo test --locked --all-features -p l2tunnel-runtime --lib -- paired_ control_replies record_switch::tests`
(31 passed in `focus5.log`). Running the four cancellation and loopback
recovery tests 20 times gave 80 passes (`repeat5.log`). Both
`cargo check --locked --all-features --target x86_64-pc-windows-gnu -p l2tunnel-windows`
and `cargo check --locked --target aarch64-linux-android -p l2tunnel-android`
passed (`cross4.log`). These were cross-compiles only.

The final `python3 tools/check.py` run passed (`verify5.log`). The Rust
suites recorded 3,367 passes and six ignored tests. Python tooling
recorded 803 tests including five skips. The simulator recorded 1,895
passes and two passing subtests. The UDP echo self-test still emitted
two unclosed-socket warnings.

Rebuilt `l2tunneld` and `l2tunnelctl` with `cargo build --release --locked --offline`
using 16 codegen units and LTO disabled. The isolated speed comparison used
`python3 tools/benchmark_protocol_matrix.py --output ...` and
`sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output ...`.
Both builds passed all 13 Common and 16 Hub cases in each of two CPU
placements. Taking the geometric mean of each case's updated/control
ratios across placements and then the median across cases gave the
following short-run changes (`matrix-summary.txt`).

| Metric | Median change |
| --- | ---: |
| Common in-tunnel download | −8.21% |
| Common TUN TCP | −2.75% |
| Hub download | −3.62% |
| Hub upload | −5.94% |

The same-core follow-ups alternated build order and used matching
loss seeds where applicable. Common used three seconds for the in-tunnel
download. TUN TCP and both Hub directions used five seconds. The table
gives the median percentage change per completed pair. Each case also
had control/control runs. For example, the two initial placements put
Common media-like ARQ downloads 36% lower, but six of the 12 paired
runs improved. The identical-build median was +24.30% in that case.

| Case | Updated/control pairs | Download | Common TUN TCP or Hub upload |
| --- | ---: | ---: | ---: |
| Common media-like ARQ | 12 | −0.38% | −1.02% |
| Common TLS-like ARQ | 12 | +7.86% | −8.73% |
| Hub L2 QUIC v2, 10% loss | 12 | +17.80% | +1.66% |
| Hub L3 QUIC-like, 70 ms, 10% loss | 12 | +8.81% | +8.97% |
| Hub L3 TCP v2, clean | 12 | −2.24% | −6.99% |
| Hub L3 legacy QUIC, clean | 9 | +8.61% | +22.74% |
| Hub L2 legacy QUIC, 10% loss | 6 | +120.83% | +11.12% |
| Hub L3 legacy QUIC, 70 ms, 10% loss | 6 | −0.24% | +17.59% |

`supplement.txt` accounts for 238 supplemental attempts, including
12 incomplete attempts (seven control, five updated). Two Common control
runs lacked a download report. Six legacy Hub runs hit TCP sender
timeouts and four hit ping timeouts. The table excludes incomplete
pairs. The 29 control/control pairs showed considerable variation,
including a 99% download drop in one impaired case. The lower initial
medians deserve monitoring. No drop above 10% in both initial placements
repeated at that magnitude in the corresponding matched median. These
short tests cannot establish a gain or rule out smaller regressions.

Ran `sudo python3 tools/opengfw_lab.py --run-matrix ...` in isolated
networks. Two attempts concurrent with speed tests hit two and four
ping timeouts respectively, in different cells (`work/rcv160` through
`work/rcv168` and `work/rvl160` through `work/rvl165`). The complete
standalone run with the same binaries (`work/rvs160` through
`work/rvs168`) matched all 288 preceding local verdicts with 229
survivals, 59 expected blocks, zero failures, 36 observation passes
and 120 complete Hub telemetry snapshots. See `final/gfw-report.txt`
and `audit.log`. The private namespace checks and host before/after
lists were empty. No public link, native Windows or Android device,
or release-only 304-case lossy qualification was exercised.

### Atomic paired updates and Common reconciliation, 2026-12-16

This FIX-07 and FIX-12 change follows [live update recovery](#live-update-recovery-2026-12-16).
The earlier LT-06 device qualification is unchanged. All comparisons
used local Linux builds with the pre-existing RawPacket and smoltcp
changes in the working tree. Control binaries match the preceding
`79e823cd` checkpoint's local receipts. Logs and checksums are under
`work/paired-atomic-20261216/`.

- [Paired Hub](modules/multi-client-hub.md#atomic-paired-updates) uses a
  single decision for rates, tuning and records. Kind 17 and bit 18
  apply to new peers. Two queue permits and the same generation-scoped
  transaction replace sequential commands and inverse writes.
  The Rust runtime's `Paired` command replaces `PairedRecordSwitch`.
  The obsolete `PartialLaneUpdate` error was removed. The protocol adds
  `HubControlMsg::Paired` and Common adds `RateBudgetError::OutcomeUnknown`.
  Consumers matching the Rust enums exhaustively must update their matches.
- [Protocol tests](../crates/l2tunnel-hub/src/control/tests.rs) cover
  lengths, tags and round trips. [Pipeline tests](../crates/l2tunnel-runtime/src/hub/session_pipeline/paired_tests.rs)
  check two distinct votes, digest disagreement, one lost APPLIED reply,
  different effective grants, immediate observation before the next lane
  turn, expiry and lane replacement. If both APPLIED messages arrive at
  expiry, both client lanes stop and the server retains its commit.
  [Loopback tests](../crates/l2tunnel-runtime/src/hub/tests.rs)
  cover the mixed-version refusal, queue admission, cancellation, paired
  directional rates, Swift FEC and MTU, and a Direct epoch. The old-peer
  case masks the feature in the observed profile.
- [Common](modules/live-tuning.md#live-budget-agreement) detaches the local
  caller when the result is unknown. The authenticated budget exchange
  retains one command slot and retries a read-only check. The [loopback
  test](../crates/l2tunnel-runtime/src/secure_udp/transport/tests/common_selected/control_replies.rs)
  withheld reply service for 6,050 injected one-millisecond turns,
  observed an unknown result and a busy slot, confirmed the original
  budget and performed another change on the same session. A permanent
  absence of proof can leave live budget tuning unavailable.

`cargo test --locked --all-features -p l2tunnel-runtime -p l2tunnel-hub --lib -- paired_ control_replies record_switch::tests`
passed 33 runtime and three protocol tests (`focus2.log`). Running the
seven paired and delayed-outcome regressions 20 times recorded 140
passes (`repeat.log`). The release daemon and CLI were rebuilt with
`cargo build --release --locked --offline --bin l2tunneld --bin l2tunnelctl`,
16 codegen units and LTO disabled (`release.log`).

The local Linux `python3 tools/check.py` run (`verify.log`) passed. Adding
the test for both late APPLIED messages brought the Rust result from
3,370 to 3,371 passes with six ignored (`verify2.log`). The production
sources and release binaries were unchanged. The Python tool suites ran
803 tests with five skips and two unclosed-socket warnings during the
self-tests. The simulator reported 1,895 passes and two passing subtests.
`cargo check --locked --all-features --target x86_64-pc-windows-gnu -p l2tunnel-windows`
and `cargo check --locked --target aarch64-linux-android -p l2tunnel-android`
passed (`cross.log`). These are compilation checks only.

Two local speed passes ran
`python3 tools/benchmark_protocol_matrix.py --output ...` and
`sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output ...`.
The same harnesses used the saved control binaries for comparison.
The second pass swapped CPU assignments. Each build passed 13 Common
and 16 Hub cases per pass (116 measurements across both builds).
For each case, `matrix-summary.txt` combines the two new/control ratios
by geometric mean. Median changes across cases were −0.83% for Common
in-tunnel download, −3.32% for Common TUN TCP, −1.03% for Hub download
and −0.40% for Hub upload.

Three measurements declined more than 10% on both CPU assignments.
Each was repeated in 12 control versus updated pairs on matched cores,
plus four control versus control pairs. Build order alternated, the
transfer duration was five seconds and paired Hub trials shared the
same loss seed. All 96 trials completed (`matched.txt`). The table
shows median changes within pairs for the originally flagged metrics.

| Case and metric | Pass 1 | Pass 2 | Matched builds | Same build twice |
| --- | ---: | ---: | ---: | ---: |
| Common `mtu_4096_over_1300_fec` in-tunnel download | −12.62% | −10.20% | +0.37% | −11.54% |
| Hub `l3-quic-like-70ms-10pct` download | −11.47% | −14.41% | +4.21% | −4.11% |
| Hub `l3-quic-legacy-70ms-10pct` upload | −10.25% | −12.44% | +5.75% | +24.77% |

The large decreases did not persist on matched cores. The control
pairs also varied substantially. These results cannot establish a
small performance change or predict public link speeds.

The isolated `sudo python3 tools/opengfw_lab.py --run-matrix ...` regression
ran twice in nine parallel groups. Four cells in the first pass and ten
different cells in the second failed when the lab's single-ping process
exceeded its timeout (`serial/report-before.txt`). All 14 affected cells
were repeated individually with the original settings and binary hashes.
Combining the second pass with those serial results yielded 229 SURVIVED,
59 expected BLOCKED, zero remaining failures and no verdict changes
against the previous local build (`serial/gfw-report.txt`). Neither
parallel pass alone was clean. All 36 observation cases passed and
all 120 Hub snapshots had the expected counters. Binary, receipt and
namespace checks passed (`audit.log`). The labs left no named network
namespaces behind.

These are local protocol and runtime checks. They do not cover remote
CI, physical devices, public routes or the 304-cell lossy release gate.

### RawPacket server timing and paired setup traces, 2026-12-17

This FIX-07 checkpoint integrates the [server retry timer and setup
observer](modules/multi-client-hub.md#paired-hub-server-retry-timing)
that were present in the [previous Linux build](#atomic-paired-updates-and-common-reconciliation-2026-12-16).
The December 15 experiments used different binaries. The original local
receipts under `work/common-hub-migration-20261215/` are
`vm3925-retry-floor/report.md`, `vm3925-retry-floor/release-results.md`
and `vm3925-lane-trace/report.md`. Receipts for the current checkpoint
are under `work/edits-integration-20261217/`.

- Applied `smoltcp-0.14.0-bootstrap-rto.patch` with `patch --fuzz=0` to
  the previous source at `7731b9e1`. The result matched the checked-in
  TCP source byte for byte. `python3 tools/check_smoltcp_source.py` verified
  the three incremental patch identities, all 134 files and local selection
  (`patch.log`). The standalone `cargo test --manifest-path third_party/smoltcp/Cargo.toml --locked --offline --lib --no-default-features --features std,medium-ip,proto-ipv4,proto-ipv6,socket-tcp,socket-tcp-reno`
  run passed 435 tests (`vendor.log`).
- `cargo build --release --locked --offline --bin l2tunneld --bin l2tunnelctl`
  with 16 codegen units and LTO disabled returned the same SHA-256 hashes
  as the previous build (`release.sha256`). No timing change was introduced
  between those two builds.
- `python3 -m unittest tools.test_hub_wan_setup` passed seven tests. The
  observer validates the Hub's 32-bit peer IDs and 64-bit generations.
  Three fresh private Linux RawPacket pairs used the release daemons,
  TUN, Swift FEC 1/4, 4/4 MUX and MTU 1400 with no injected loss.
  Each trace observed an empty server, uplink and then both lanes.
  Client connection events and inner pings confirmed all three sessions
  independently. All 18 polls succeeded with zero skipped transitions
  (`traceprobe.py`, `live.log`).
- `sudo python3 tools/opengfw_lab.py --run-matrix ...` ran in six private
  groups. All 288 verdicts matched the prior reference on the first pass.
  The lab recorded 229 SURVIVED, 59 expected BLOCKED, zero errors, 36
  observation passes and 120 complete Hub snapshots (`gfw-report.txt`).
- `python3 tools/benchmark_protocol_matrix.py --output ...` passed 13/13
  Common cases. The isolated `sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output ...`
  passed 16/16 Hub cases. All reported positive rates.
  Two metrics fell more than 10% below both prior samples of the same
  binaries. Each case passed five repeats on the original CPU assignment.
  Common `udp_quic_like_arq` TUN TCP measured 107.88 Mbps initially and
  363.62 Mbps at the repeat median. Hub `l3-quic-legacy-clean` upload
  measured 136.21 and 648.11 Mbps respectively. The clean-only Hub command
  rejected the loss seed before running, so the five repeats omitted it.
  Neither drop persisted. The private and host namespace checks found no
  leaks (`final-audit.log`). These runs cannot estimate a WAN speed gain.
- `python3 tools/check.py` passed on Linux with 3,371 Rust passes and six
  ignored tests, 804 Python tooling tests including five skips and 1,895
  simulator passes with two passing subtests (`check.log`). The Python
  self-tests still emitted two unclosed-socket warnings. No public route,
  physical device or release qualification was performed.

## GUI walkthrough 2026-12-17

FIX-07, CL-18, CL-31 and CL-33. Local receipts and screenshots are under
`work/gui-walkthrough-20261217/`. Lab addresses, throughput and timing
describe isolated clients on this Linux host. Public route qualification
and release testing are outside this walkthrough.

### Desktop

* The [shared GUI](modules/desktop-gui.md#editing-and-recovery) keeps service
  edits separate from the attachment, preserves rejected SOCKS5 drafts and
  drops carrier choices from earlier sessions. Profile reads expose Retry
  and Cancel. Profile saves ignore stale action results. A failing click
  test reproduced validation text pushing the footer below the screen.
  The editor now reserves the measured footer before scrolling the form.
* `cargo test --locked --offline -p l2tunnel-desktop-ui` passed all 62
  tests. Rebuilt the Linux GUI with `cargo build --release --locked --offline
  -p l2tunnel-linux --features gui --bin l2tunnel-linux-gui` with LTO off
  and 16 codegen units. Used the existing release daemon and CLI.
* Ran [verify_linux_real_ui_e2e.py](../tools/verify_linux_real_ui_e2e.py)
  via a local click logger under Xvfb. The file picker test now matches
  actions to the correct row. The fake client, server and offline workflows
  passed 17 steps across eight pages (`walk3/receipt.json`). The real
  Common TUN workflow passed 12 steps (`finalreal/receipt.json`) inside
  private network and mount namespaces. HTTP transfers and pings passed
  across three live UDP cover changes in one generation with zero ping
  loss. Tuning, budget, in-tunnel tests, diagnostics, disconnect,
  reconnect and stop passed. No named namespace remained.
* Cross-built `l2tunnel-windows-gui` with `--target x86_64-pc-windows-gnu`
  and `--features gui`. Exercised the eight navigation entries, Advanced
  and Change service with an unanswered pipe on Wine and Xvfb
  (`winewalk.log`, `wine-*.png`). Native Windows, UAC, driver and service
  installation remain separate checks.

### Android

* Overview guides an empty or incomplete profile to setup and distinguishes
  the current session from the next selection. The editor preserves Hub
  keys, TLS settings and privilege choices. Duplicating a profile retains
  the manifest and certificate. Unreadable settings cannot silently become
  a blank Common profile. Diagnostics report IPv4 and IPv6 redaction,
  cancellation and write failures in Stats. The Connection test actions
  wrap as whole buttons on smaller screens.
* Built both JNI ABIs with `scripts/build-android-rust.sh`
  and used `clients/android/scripts/run-gradle.sh --offline --max-workers 6
  :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest`.
  All 76 JVM tests passed. The Android 15 API 35 x86_64 emulator ran all
  four instrumentation cases in portrait and again in landscape. Preview
  checks now wait for the incoming intent, scroll the dialog and assert
  the mode, endpoint and confirmation state. Walked all four tabs,
  created and saved an incomplete profile, checked the updated prompt and
  canceled then completed an export through the system picker.
* A local driver (`android-live.py`) used helpers from
  [verify_android_real_ui_e2e.py](../tools/verify_android_real_ui_e2e.py)
  in private network namespaces with the emulator's loopback alias, fresh
  profiles and temporary Linux peers. On the final APK, five pings passed
  through Common TUN both before and after a live switch from quic-like to
  media-like (`mobile4/result.json`). Five Hub TUN pings passed in a
  separate run (`mobile5/result.json`). Both showed Connected, displayed
  live controls and counters, then disconnected and removed `tun0`.
  No host routes changed. The private ADB servers and emulator stopped.
* An earlier Common connection timed out during setup. The cause remains
  unknown. Two subsequent Common attempts passed. The combined final
  session lost the emulator after Hub connected, so Hub teardown evidence
  comes from the separate repeat (`finalhub.log`). These results cover
  local UI operation, with physical devices, root backends and long-run
  connection reliability still open.

### Local checks

`python3 tools/check.py` passed (`verify.log`). It recorded 3,373 Rust
passes and six ignored tests, 805 Python tooling tests including five skips,
and 1,895 simulator passes with two passing subtests. The existing Python
UDP self-test still emitted unclosed-socket warnings. Android Gradle and
emulator checks ran separately. No remote CI or public endpoints were used
for these GUI flows.

## Android Common listener rollover 2026-12-17

FIX-07, CL-30 and CL-33. The original Android failure screenshot lacked a
retained setup result and a server timeline. A controlled test reproduced
that screen and identified a failure in the Android lab listener. The cause
of the historical attempt remains unconfirmed.

The [Android UI lab](../tools/verify_android_real_ui_e2e.py) started a
30-second Common server operation before the UI finished provisioning.
Its watchdog reloaded the stored profile on every expiry. A client that
received a Retry just before expiry could send its Echo to a different
[admission owner](../crates/l2tunnel-client-core/src/service/owner.rs).
Cookie issue times use elapsed time on that owner. With a new origin the
old issue time is in the future, so the
[gate](../crates/l2tunnel-udp-control/src/gate.rs) correctly ignores the Echo.
Android was already sending Noise and retrying the Echo. It exhausted its
admission attempts before its own setup deadline.

The lab now starts both Common listeners just before Connect. After expiry,
it issues `service connect --detach` on the retained plan, preserving the
cookie clock and replay history. It checks the daemon identity and skips
pending operations, active recovery and nonterminal phases. An already
connected session cannot be replaced. Cookie expiry, retry limits and
authentication checks are unchanged.

### Reproduction and checks

Local receipts live in `work/android-common-20261217/`. A private Linux
network namespace contained the Android 15 x86_64 emulator, test TUN and
Linux Common peer. The local driver held initial datagrams to target
arrival 100 ms before the server deadline and added 125 ms each way.
This placed the challenge and reply on opposite sides of listener expiry.
It preserved packet contents. The server operation trace and the Android
v5 result distinguish a listening timeout from a client setup failure.

| Listener under test | Runs | Result |
| --- | --- | --- |
| Reload profile on expiry | `oldtimer`, `oldagain` | Both failed at Noise with `Runtime(AdmissionAttempts)` after 16.92 and 16.44 seconds |
| Retain the plan on expiry, same APK | `fixed1`, `fixed2` | Both connected on the first Android operation, five of five pings per run |
| Retain the plan, final APK | `finaledge` | Connected across listener expiry, five of five pings and clean disconnect |
| Start after provisioning, no added delay | `direct` | Client setup took 483 ms, five of five pings and clean disconnect |
| Original listener, no added delay | `timings1`, `timings2` | Both connected and passed five of five pings each |

Overview and Stats now [report the verified setup stage](modules/local-operations.md#android-change-results)
and failure category. `oldtimer/failed-view.png` matched the observed
operation. Unavailable or mismatched evidence gives no inferred diagnosis.
The old listener also succeeded during ordinary startup, so the delayed
test measures a specific race and does not estimate its field frequency.

`python3 tools/check.py` passed with 3,373 Rust passes and six ignored
tests, 807 Python tooling tests including five skips, and 1,895 simulator
passes with two passing subtests. Existing Python UDP self-tests emitted
unclosed-socket warnings. The offline Android Gradle debug build and
`:app:testDebugUnitTest` passed all 81 tests. All four device instrumentation
tests passed on the emulator. Physical-device, WAN and full jumbo matrix
qualification remain separate.

## Common profile reload and Hub listener lifetime (2026-12-17)

FIX-07 and CL-24. A v5 request to start listening by profile name
[prepares a new plan](../crates/l2tunnel-client-core/src/service/profiles.rs).
A client could receive a valid Common UDP Retry just before the old
operation expired and send Echo to a listener with a different monotonic
origin. The unchanged cookie check discarded that apparently future issue
time. The original client continued to send Echo and Noise until its
attempts ran out. Reconnecting with the retained plan already preserved
the owner.

[Request acceptance](../crates/l2tunnel-client-core/src/service.rs) records
the plan and its stored name together. A refused request leaves both
untouched. Retaining the plan keeps its name, while a direct replacement
clears it. This prevents a subsequent named load from inheriting an
unrelated direct listener's state.

The [reload check](../crates/l2tunnel-client-core/src/service/prepared.rs)
shares only the reusable admission owner on compatible consecutive loads
of the same named direct UDP responder, including the Common proxy backend.
It compares the effective responder contract and peer settings, replay
policy, masking mode and actual provisioned secrets. A profile name or key
path alone cannot establish equivalence. The operation still loads current
masking and live-tuning policy. The original deadline, cookie lifetime,
endpoint binding, replay quarantine and retry bounds are unchanged.
There is no automatic relisten, persistence across process exit, or
resumption of a Noise exchange after Echo has already been accepted.

The [Common service test](../crates/l2tunnel-client-core/src/service/tests/secure_udp_transaction_setup.rs)
uses a file-backed v5 profile, real loopback UDP and paused Tokio time.
Before the fix, running `cargo test --locked --offline -p l2tunnel-client-core --lib common_udp_profile_reload_accepts_in_flight_retry_echo_after_listener_expiry`
failed with client `TimedOut`. The same schedule now exchanges a packet.
Separate tests cover independent plans, named and direct requests, and
changes to the admission key, cookie key, path and replay policy. The
three profile reload tests also passed 20 consecutive runs of the final
workspace test binary. The Hub listener test passed four repeats
(`work/live-handshake-20261217/stress.log`).

The [Hub UDP regression](../crates/l2tunnel-runtime/src/hub/tests/registration.rs)
waits through three idle setup windows and a cache sweep, then connects
a client on the original listener. Hub starts each deadline at the first
handshake message. Its long-lived listener has no Common Retry cookie
or corresponding reload to repair. Existing dropped-flight, per-entry
expiry, generation and paired reconnect tests also passed. Explicitly
restarting a Hub still discards pending exchanges.

### Linux release binary checks

Final receipts are under `work/live-handshake-20261217/final/`. Rebuilt with
`cargo build --offline --locked --release --bin l2tunneld --bin l2tunnelctl`
with LTO disabled and 16 codegen units. The same pre-change client and
control tool ran against both daemon versions in private Linux network
and mount namespaces with dynamic UDP, Common QuicLike and TUN. Each
daemon received an explicit same-profile connect request after the
original 30-second operation expired. Server-side packet times in
`asym-*.log` and `symmetric-*.log` place the first reply before expiry
and the client's Echo and Noise after it.

| Injected delay | Original server | Patched server | Inner pings after both endpoints connected |
| --- | --- | --- | --- |
| 350 ms toward server | Client failed, permission denied | 2/2 ready, 490–858 ms after reload | 10/10 |
| 125 ms each way | Client failed, permission denied | 2/2 ready, 341–346 ms after reload | 10/10 |

An earlier pilot started pings when only the server reported ready.
Each patched run received four of five replies. A separate timing
pilot missed the boundary and was excluded. These tests isolate a
specific ordering with Linux binaries. They do not measure public
network incidence or qualify a physical Android device.

A second control replaced only the temporary server cookie key at the
same file path before reloading. The outstanding client failed admission,
as expected. A fresh client connected to that listener and passed five of
five pings (`../rotation.log` relative to the final receipts).

The release Hub server used its default 15-second handshake timeout and
125 ms each way. The first UDP message reached the server at 29.999 s in
one private pair and 31.296 s in another, measured from observing the bound
socket. Both original listeners accepted the client and passed five of five
measured TUN pings each (`hub-across.log`, `hub-idle.log`).

### Regression checks

- `sudo python3 tools/opengfw_lab.py --run-matrix ...` ran in six
  private groups. Of 288 cells, 280 matched the reference immediately.
  The lab timed out waiting for eight ping subprocesses during concurrent
  tests. All eight matched on individual reruns with unchanged limits.
  Combined results were 229 SURVIVED, 59 expected BLOCKED, zero changed
  verdicts and 120 complete Hub snapshots (`gfw/`, `serial/`, `audit.log`).
- `python3 tools/benchmark_protocol_matrix.py --output ...` passed all 13
  Common cases and `sudo python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output ...`
  passed all 16 Hub cases on both builds. No Common measurement dropped
  by more than 10% on the final comparison. Six measurements across five
  lossy Hub cases crossed that threshold. Each received six matched pairs
  alternating build order on the same CPUs. Two ping subprocess timeouts
  interrupted one pair per L2 case, one on each build. The affected
  comparisons resumed after the filter matrix finished (`two/compare.txt`,
  `pairs/`, `supplement/`, `recheck.txt`).
- `python3 tools/check.py` passed with 3,377 Rust tests and six ignored,
  807 Python tooling tests including five skips, and 1,895 simulator
  tests plus two subtests. The existing Python UDP self-test emitted
  unclosed-socket warnings. See `work/live-handshake-20261217/verfinal.log`.

Two Hub download cases were still more than 10% slower at the median of
the first six pairs. Eight more pairs per case used fresh matched seeds
alongside eight original-versus-original controls per case. Median paired
percentage changes are shown below. The last column gives the median
absolute percentage change between two runs of the original binary.

| Hub case | First six | Next eight | All 14 | Original control variation |
| --- | ---: | ---: | ---: | ---: |
| `l3-quic-legacy-70ms-10pct` | −13.08% | −0.74% | −4.34% | 28.50% |
| `l2-quic-v2-10pct-loss` | −12.75% | +1.15% | −0.79% | 6.20% |

The large drops did not persist. The noisy measurements cannot rule out
a smaller change or predict WAN throughput. All private namespace cleanup
checks passed and the host namespace list was empty before and after
(`variance.txt`, `audit.log`). No external peers or production services
were used.

## Handshake restart and Android wake (2026-12-17)

Under FIX-07, CL-30, CL-33 and CL-38, the surviving client or listener
can replace a stalled authentication within the operation it already
accepted. A restarted daemon must still load the matching profile and
start listening. A successful replacement has a new authenticated session.
These tests make no claim about retaining in-flight delivery across sessions.

### Common and Hub setup

- Common first reproduced three failed service tests on real loopback UDP
  with a paused clock. A responder that had issued Retry or accepted Echo
  could disappear. A client could also disappear while the responder was
  waiting for Noise. In each case the survivor was still trying to finish
  the old exchange. The service now bounds lack of progress, drops the
  attempt and creates one fresh exchange. The original deadline, remaining
  gate and Joining attempts, pins and socket protection still apply. A
  live responder keeps its admission and replay state. Direct UDP listeners
  have no extra timeout before admitting a ticket.
- The [five service tests](../crates/l2tunnel-client-core/src/service/tests/secure_udp_transaction_restart.rs)
  also replace either peer before membership completes. They require the
  original operation on the survivor, exactly one device attachment per
  endpoint and data transfer in both directions. A fresh outer connection
  is required when a verified carrier loses its inner exchange. The
  [maintained socket tests](../crates/l2tunnel-client-core/src/service/owner/common/maintained_socket_tests.rs)
  exercise refused TCP, interrupted TLS on loopback and an HTTPS transport
  closing over a Tokio duplex stream. No new test kills a QUIC or raw
  packet peer in its outer setup. Provider errors without a distinguishable
  transport cause remain terminal.
- Hub replays an unanswered confirmation on the original lane before
  allowing one fresh handshake. A paired client replaces both lanes under
  the earlier of their deadlines. A closed stream during setup can use the
  same allowance. Connect refusal has four bounded delays of 100, 250, 500
  and 1,000 ms. The client protects each new socket. Explicit authentication
  and configuration errors cannot grant a retry. Successful UDP activation
  retires older pending challenges for that peer and lane. The
  [listener replacement tests](../crates/l2tunnel-runtime/src/hub/tests/registration/restart.rs)
  include a delayed confirmation, paired UDP downlink, OpenVPN-like and
  masked UDP, and TCP/TLS interruption before and after the server reply.

### Android sleep and link loss

A disposable x86_64 Android 15 emulator used its own network namespace
with a loopback uplink to temporary Linux peers. All checks below used
the app's unprivileged TUN path. The initial forced-idle check reached
ACTIVE because the image shipped with idle disabled. Subsequent sleep
checks verified Asleep and IDLE on the disposable emulator.

- With Wi-Fi off and mobile data disabled, Common incorrectly reported
  a protocol failure. A diagnostic build captured retry exhaustion for
  a control source before the heartbeat deadline. The runtime now matches
  that source to its outstanding Ping or Pong and preserves the typed peer
  timeout through control I/O. A profile message exhausting retries in
  the same stream stays a protocol failure even with a concurrent Ping.
- During a Hub peer restart the app's default-network callback followed
  its own VPN. Receive counts stayed flat and Android never submitted a
  reconnect. Native recovery finally restored traffic about 75 seconds
  after waking. The revised callback requests an Internet-capable
  non-VPN network explicitly. Devices before API 31 use passive callbacks
  with standby tracking. After wake, receive progress on the same service
  and generation suppresses replacement. Recovery checks cannot race an
  already reported operation or native recovery.
- Android can restart the foreground service with a null intent. A
  one-shot marker identifies the last connected profile independently
  of editor selection. A cold restore waits up to 30 seconds for a usable
  link and starts a single login. A disconnect or revocation clears the
  marker. Activity recreation also no longer reopens a consumed import URI.
  This does not cover reboot, user force-stop, device-specific power
  management or a physical Wi-Fi to cellular handover.

### Verification and limits

Local receipts live under `work/handshake-restart-20261217/`. All network
checks ran locally. No production listener or public peer participated.

- `before3.log` records the original three failures. `focus4.log` records
  five Common service restart passes and three TLS/HTTPS and policy passes.
  `live2.log` covers remaining deadlines, exhausted allowances, Ping/Pong
  expiry and ARQ exhaustion alongside a profile change.
- Built `l2tunneld` and `l2tunnelctl` with `cargo build --locked --offline
  --release --bin l2tunneld --bin l2tunnelctl`, LTO disabled and 16 codegen
  units. In a private Linux network namespace the test withheld the first
  Noise reply, verified a pending handshake with only loopback present,
  killed the real server and started another with matching credentials.
  The original client connected on its first operation about 5.2 seconds
  after interruption. All three processes and temporary credentials were
  removed. See `process/attempt3.log` and `process/cleanup.log`. Two earlier
  attempts used an unsupported dynamic bind address and stopped before
  sending packets.
- `scripts/build-android-rust.sh` and the Gradle tasks
  `:app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest`
  passed. Both ARM64 and x86_64 libraries in the APK matched their built
  bytes. All 98 JVM tests and four Android instrumentation tests passed
  (`verified-apk.log`, `lab/final-instrumentation.log`). The app APK hash
  begins with `bd0e5010a92a`. Final peers used daemon `08fbf7baf29c` and CLI
  `46f791253f66` (`final/release.sha256`, `lab/final.sha256`).
- The final emulator lost the Linux peer during deep idle. Common completed
  fresh authentication during idle and returned five replies on the
  replacement TUN within a second of the first wake observation. Hub lost
  four groups of five probes while waiting for its heartbeat, authenticated
  generation 2 after 18.0 seconds and returned five replies by 18.8 seconds.
  The failed probes record the interruption during recovery.
- After killing the Android app process, the replacement service restored
  the previously connected profile in both modes while a different profile
  was selected in the editor. All five probes succeeded by 7.4 seconds for
  Common and 6.0 seconds for Hub. See `lab/final-common-peersticky.log` and
  `lab/final-hub-peersticky.log`.
- With the peer still running, both modes kept the same generation through
  Doze and passed five probes before sleep and five after. With cellular
  disabled, switching Wi-Fi off then lost all five probes in each mode.
  Switching it back on restored five out of five without an operator
  command. Common moved from tun0 to tun1 after peer timeout. Hub recovered
  from an I/O error on tun0. Disconnect cleared the TUN and marker in all
  four sessions. The final suite did not include a separate on-device failed
  login. See [four emulator sessions](../work/handshake-restart-20261217/lab/final-verified.json)
  and [emulator cleanup](../work/handshake-restart-20261217/lab/cleanup-checks.log).
- `sudo python3 tools/opengfw_lab.py --run-matrix` ran across six isolated
  groups. Two ping subprocesses timed out. The identical cases
  (`hub-quic-like` with `block-wireguard`, `quic-blocked` with
  `allow-only-google-sni`) passed separately. All 288 outcomes matched the
  previous matrix, with 229 surviving and 59 expected blocks, all 36
  observation cases passing, all 120 Hub snapshots populated and no
  remaining cell errors (`final/audit.log`, `final/serial/`).
- `python3 tools/check.py` passed with 3,397 Rust tests and six ignored,
  807 Python tooling tests including five skips, and 1,895 simulator
  tests plus two subtests (`check4.log`). The existing Python UDP
  self-test still emitted unclosed-socket warnings. An earlier overlapping
  build invalidated two doctest dependencies. The completed check ran all
  doctests successfully.

### Speed checks

Compared the final release binaries to the preceding local build
(`original.sha256`) using `python3 tools/benchmark_protocol_matrix.py --output …`
and `python3 tools/benchmark_hub_speed.py --duration 4 --netem-seed 31248 --output …`.
Both builds passed all 13 Common cases. On the first Hub matrix both lost
the same legacy L2 case to a ping subprocess timeout. A complete repeat with
the CPU assignments exchanged passed 13/13 Common and 16/16 Hub on each
build. Median per-case changes on that repeat were −0.4% for Common's tunnel
test, +0.6% for Common TCP, −4.6% for Hub download and −6.0% for Hub upload
(`final/one/compare.txt`, `final/two/compare.txt`).

Ten cases showed a drop greater than 10% on at least one metric in either
matrix. Each received four additional control and candidate pairs with
alternating order. For `l3-quic-legacy-70ms-10pct`, upload still varied
substantially. Four additional pairs brought the median change across ten
pairs to −11.1%. Four original-versus-original pairs had a median absolute
change of 45.5%. The final check added eight more pairs for each comparison
using fresh matched seeds.

Across all 18 matched pairs, that upload was 9.9% slower at the median.
The 12 original-versus-original controls had a median absolute difference
of 26.1%. The variation leaves a possible slowdown unresolved. Across the
matrix, taking each case's median paired change first, then the median of
those case values, gave +4.44% and +1.07% for Common tunnel and TCP,
−0.07% and −0.25% for Hub download and upload. Only the flagged cases
received additional runs. These local measurements do not estimate WAN
performance. See `final/validation.txt`, `final/cleanup.log` and
`final/end_audit.log`. All namespace checks passed. The private emulator,
ADB server, temporary profiles, SDK and test credentials were removed.
No release was cut or published.

## Hub TAP interface transitions (2026-12-17)

During v0.4.0 qualification, 34 of the first 49 cells in the 70 ms RTT,
15% loss per direction, 100 Mbps matrix failed both attempts. The server
was still running when the authenticated Hub client exited. During the
live namespace and MAC change in cell 001, the Linux client received
two EIO errors on 86-byte writes to its TAP descriptor. The first run
stopped after confirming the failure. The logs are under
`work/bench-lossy-15pct-20261217-v040/` in `run.log` and `diag/try-1.log`.

Under FIX-07, the Hub native packet loop now uses the same transient
error classification as Common. A failed native write drops that packet
and does not count it as written. A transient read yields until new
readiness. A device removal, a closed descriptor or an unrelated I/O
error still terminates forwarding. The VXLAN path keeps its own policy.

The client-core test
`native_link_transition_drops_only_failed_writes_and_resumes_on_readiness`
passed during `python3 tools/check.py`. Three previously failing Hub TAP
cells (quic-like, tls-like and udp-obfs) passed on the first attempt with
the repaired development build and the same link transition. The
`provisional/` receipts in that directory include both directions and
namespace cleanup. These three checks are separate from the required
full release matrix on the packaged binaries.

The packaged Linux x86-64 binaries from `8468f71b` passed the full matrix
with `sudo python3 tools/benchmark_lossy_matrix.py --run --output work/bench-lossy-15pct-20261217-v040-r3 --workers 6 --retries 1`
inside private network, PID and mount namespaces. Of 304 combinations,
301 passed on the first attempt and three on the one allowed retry.
All three protocol checks passed. Every accepted result met the floors
in both directions. The lab retained the accepted measurements only.
The local `audit.log` verifies the binary hashes, plan and namespace
cleanup. The isolated OpenGFW run matched all 288 expected verdicts
(`work/release-040-20261217/gates4/gfw-audit.txt`).

### RawPacket send recovery and profile safety, 2026-12-21

- **Common (FIX-07).** The [raw adapter](../crates/l2tunnel-raw-io/src/linux.rs)
  maps interrupted and kernel-buffer refusals to the existing bounded
  would-block path. A partial write remains terminal. The compact Ping test
  checks exact bytes, one accepted token and receipt only after acceptance.
  Liveness and delivery feedback now retire independently in the
  [control owner](../crates/l2tunnel-runtime/src/secure_udp/control.rs).
- **Hub (CH-25).** The Linux client reserves 4 MiB during userspace bootstrap
  and requests window scale 7. Android and the server retain 2 MiB and scale 6.
  The [packet loop](../crates/l2tunnel-runtime/src/hub/session_runner.rs)
  holds one sealed packet on WouldBlock, Interrupted or Linux/Android ENOBUFS.
  Retries have a 1 ms minimum interval and share the original 5 s deadline.
  Receive, cancellation and shutdown stay active. Sequence advances on a
  complete send. Incoming payloads must pass opening and replay checks before
  moving the ACK frontier. These rules also apply to the shared raw capsule
  loop. [Direct packet tests](../crates/l2tunnel-runtime/src/hub/tests/raw_send.rs)
  cover an isolated final packet, concurrent inbound progress, replay,
  corruption, short write, cancellation and expiry. Direct reassembly now
  checks the existing size limit before retaining each unique fragment.
- **Shared recovery (SW-01).** The scalar Swift fallback for x86-64 without
  SSSE3 has byte and coefficient parity coverage. Its performance on such
  machines remains unqualified.
- **Profile safety (APP-01, APP-02).** The [wizard](../crates/l2tunnel-client-core/src/local/wizard/output.rs)
  uses exclusive creation and rolls back its own files on failure. Each
  [Common import](../crates/l2tunnel-client-core/src/local/share_uri/common_import.rs)
  owns a separate generation. Abandonment releases its files. A save with an
  uncertain outcome retains them because a stored profile may reference them.
  Linux CLI and desktop model tests cover collisions, abandonment and saved
  paths. Native desktop and Android operation remain separate checks.

Socket acceptance only transfers custody to the kernel. Downstream loss
still depends on the negotiated recovery engine. A directional pair provides
no guarantee of migration of an existing flow to a healthy physical path.

#### Local performance and qualification

The [matched measurements](../work/raw-recovery-20261221/RESULTS.md) compare
the local pre-cleanup build (`c21f4418ead9`) with `a818fedc36ad`. The
single-stream tests ran in private Linux network namespaces at 60 ms RTT,
100/10 Mbps and 0% or 1% unseeded loss. All 32 sessions passed. Changes in
receiver median rates ranged from −0.197% to +0.119%. A separate 15% loss
series passed 15/16 cells per build. Both missed one Common AEAD setup.
The logs do not localize the failed exchange. All Hub setups passed.

**Uncapped Common throughput remains open.** On the four-stream RawPacket
ARQ test the control and integrated medians were 145.84 and 131.48 Mbps
across alternating sessions. In eight simultaneous pairs that exchanged CPU
assignments they were 168.43 and 151.96 Mbps. Host load varied and the
integrated build won three of the eight pairs. The lower medians in both
series prevent a no-regression claim. Follow-up should compare the same
compiler profile and machine placement while varying one source change at a
time. Keep production unchanged pending qualification.

The Linux workspace check passed, including Clippy, the Rust and Python tests
and the simulator. The isolated protocol matrix passed 13/13. The OpenGFW
audit recorded 229 surviving and 59 blocked cases, zero harness errors and
288 namespace cleanups. The totals match the earlier run. Release acceptance
and real Internet measurements remain separate.

### RawPacket setup window recovery, 2026-12-21

FIX-07 and MOD-RAWTRANS-07. This checkpoint covers Common's userspace TCP
bootstrap and the transition to authenticated packets. The Hub listener
already selected the measured retransmission floor. The separate Hub
client, the kernel TCP/TLS carrier and inner TCP policies are unchanged.

The original [paired test](../crates/l2tunnel-raw-io/src/handoff/pairing/packet/transaction_tests.rs)
adjusted the Hello proof without adjusting the local send limit. Its small
packet ring also clipped the window. With a 1 MiB window, scale 5 and a
consistent local snapshot, the old receiver expired after a lost Hello.
The local sender had accepted 1,048,416 bytes while the peer advertised
1,048,576. The gate compared the incoming window with the smaller send
limit before the existing complementary proof could accept the difference.

The [receive gate](../crates/l2tunnel-raw-io/src/handoff/pairing/packet/gate.rs)
now uses the authenticated peer advertisement for incoming geometry.
It retains the conservative send limit. Tests cover early arrival, a
lost and retried Hello, changed outer headers, a second internally
consistent but conflicting Hello, bidirectional compact data and feedback
retirement. An accepted window above the advertisement still fails.

Both roles of the Common Full and Half pairing engine now select the
existing 200 ms floor after an RTT sample. The one-second initial retry,
exponential backoff and original deadline remain in place. An
[injected-clock test](../crates/l2tunnel-raw-tcp/src/tests.rs) drops a
prefix, three retries and the first confirmation at 60 ms RTT. Only the
measured bootstrap option met a 30-second deadline. Both delivered the
same stream when allowed to finish. This schedule is a controlled model
of an earlier failure before Hello. The observed headers do not identify
every dropped transmission.

#### Local Linux comparison

[Results and receipts](../work/raw-recovery-20261221/trace/RESULTS.md)
compare `a818fedc36ad` with `7baeb231f48c`. All network benchmarks used
private namespaces. The comparison includes both changes and unseeded
loss. No public endpoints participated.

- **Common setup.** At 100 Mbps, 60 ms RTT and 15% independent loss per
  direction, one build at a time, the control connected 32/36 and the
  candidate 36/36. Median successful setup fell from 5.31 to 2.57 seconds.
  The client observed 32,763 window units followed by 32,768 at all four
  control timeouts. Both matching candidate attempts connected. Earlier
  overlapping series lost four workers per build before login measurement.
- **Both modes.** All twelve RawPacket TUN burst cases passed at 0%, 1%
  and 15% loss. The first 100/10 Mbps speed series had four failed candidate
  sessions in one round. The separate repeat passed all 32. At 1% loss,
  median receiver downloads rose from 70.92 to 71.71 Mbps in Common and
  68.11 to 68.48 Mbps in Hub. Across both directions and loss profiles,
  median changes ranged from −0.50% to +1.12%.
- **Uncapped Common.** In the separate eight-pair crossover the candidate
  won six four-stream receiver tests, with a median of 209.46 against
  202.26 Mbps. Internal speed medians fell from 336.98 to 329.57 Mbps.
  One earlier simultaneous pair failed on both builds. We cannot establish
  the cause of the overlapping timeouts or guarantee throughput parity.

The Linux workspace check, formatting, final all-target Clippy and 219
focused tests passed, with two ignored tests. The release daemon and CLI
were rebuilt and verified after the final test changes. The isolated
protocol speed matrix passed 13/13. The first OpenGFW run recorded 12
ping command timeouts in different groups during the concurrent series.
All 288 cases completed namespace cleanup. A separate full rerun had
zero harness errors and matched the previous build for every carrier and
ruleset combination (229 survived and 59 blocked). All 288 cleanups were
confirmed and no lab namespaces remained.

The physical-path failover requirement remains open. Full and Half describe
lane roles during pairing. Neither this handshake correction nor the
speed measurements demonstrate migration of an established inner flow
to another physical path.

### RawPacket throughput at MTU 1500, 2026-12-21

FIX-07, CH-25 and SW-01. Implemented and integration-tested on Linux.
The traffic phase uses the userspace RawPacket protocol in both modes.
The TCP streams in this benchmark are application traffic through TUN.

- **Common.** After consuming a verified record, the selected receiver can
  use the remaining physical turn quota to read another packet. Each read
  reserves two units from the same 32-unit budget. A pending candidate stays
  pinned until its verdict. Half mode starts with the next lane. The first
  fatal read error survives cancellation. The driver keeps its receive
  buffer through handoff and uses the inspected packet for admission.
  A blocked send still captures the charged packet identity for retry.
- **Swift Records.** The header codec decodes the deltas once, checks the
  reconstructed header against the original and copies the unmodified
  payload once. It folds the Internet checksum after bounded blocks.
  Reference tests exercise carry, odd tails and block boundaries.
- **Hub.** The dedicated raw session runner seals data and control directly
  after the header in the wire buffer. Only the exact sealed length enters
  the checksums, send, retry and sequence accounting. A blocked packet
  retains its original bytes and deadline. In a separate comparison against
  `c0c5116f`, all 3,044 packet encodings matched byte for byte and both
  encoders rejected oversized packets.

#### Measurement method

Compare the previous release build at `c0c5116f` with the optimized
build on the same Linux host. Use private PID, mount and network namespaces,
a veth pair, two real TUN devices, MTU 1500 throughout and no injected loss,
delay or link shaping. Use four inner TCP streams for five seconds in each
direction, client upload first. Repeat in ABBA BAAB order with a new session
per leg. Compute aggregate receiver Mbps over elapsed time through EOF,
matching all four sender and receiver byte counts by port. Check daemon
hashes, live raw protocol-6 sockets and interface MTUs. Hub uses one peer
in L3 per-peer TUN mode. Common uses the `raw_packet_arq` profile from
`tools/benchmark_protocol_matrix.py`. All three profiles have FEC off.

#### Results for the final release build

| Profile | Prior up / down (Mbps) | Optimized up / down (Mbps) | Wins up / down |
| --- | ---: | ---: | ---: |
| Common Swift ARQ | 192.55 / 222.32 | 376.93 / 370.45 | 4 of 4 / 4 of 4 |
| Hub Swift ARQ | 801.11 / 763.93 | 797.67 / 769.18 | 1 of 4 / 3 of 4 |
| Hub Direct | 563.06 / 559.95 | 543.69 / 555.22 | 1 of 4 / 2 of 4 |

These are medians of five-second transfers per direction. Common improved
95.8% up and 66.6% down, but fell short of 400 Mbps on the short medians.
Hub stayed above 400 Mbps throughout. Swift ARQ changed by −0.4% up and
+0.7% down. Direct changed by −3.4% up and −0.8% down. The new Hub sender avoids a
payload copy per packet and a separate 4 KiB staging buffer.
These samples do not establish a Hub speedup or guarantee parity.

Three additional ten-second runs on the optimized build measured the
following receiver rates. They were a separate series, without a concurrent
baseline. Host load varied. The shorter tests overlapped the isolated
regression matrix. Duration alone cannot explain the difference.

| Profile | Upload Mbps | Download Mbps | Median up / down |
| --- | --- | --- | ---: |
| Common Swift ARQ | 411.84, 422.77, 416.55 | 426.04, 430.79, 386.00 | 416.55 / 426.04 |
| Hub Swift ARQ | 826.13, 842.50, 856.45 | 714.07, 830.38, 852.26 | 842.50 / 830.38 |

All 240 flows in these two series matched byte counts through EOF. The
candidate reported sender TUN drops under saturation, up to 393 per
transfer for Common and 1,710 for Hub. The TCP byte totals therefore
cannot be used as evidence of zero packet loss.

Linux release hashes (SHA-256) for the measured build are
`412304243baac1ec458779a3ae8b1a393a4fd93c87bd4407b79f7927a4766683`
for the daemon and
`a0e5686d5436bb35c035839c7a6b6fc715fab127c380bb1f417c3f35727116c0`
for the CLI. The prior daemon was
`7baeb231f48c7ebdc45e358f334f2305befe8dd585dbfd012d5cf62d354df7a7`.

#### Delay and packet loss

The follow-up uses the same MTU 1500 and four TCP streams with Swift ARQ,
no FEC and no explicit link rate. Each outer interface has 30 ms netem
delay, a 40,000-packet queue and independent random loss. Run ABBA at
each loss level, six seconds up then six seconds down. Each value is
the median of two sessions. The random sequences differ. Two initial
Common setup attempts, one per build, timed out before data transfer.
They were retained separately. The measured series used a private
mode-0700 control directory as in the standard runner.

| Mode | Loss per direction | Prior up / down (Mbps) | Optimized up / down (Mbps) |
| --- | ---: | ---: | ---: |
| Common | 0% | 121.79 / 120.66 | 122.12 / 119.85 |
| Common | 1% | 111.99 / 109.86 | 111.98 / 107.98 |
| Common | 15% | 26.86 / 25.12 | 30.35 / 28.85 |
| Hub | 0% | 499.11 / 523.70 | 466.44 / 509.11 |
| Hub | 1% | 79.35 / 125.52 | 109.63 / 114.08 |
| Hub | 15% | 14.31 / 18.53 | 15.79 / 17.07 |

All 192 streams in the 24 measured sessions matched byte counts through
EOF. The qdisc counters showed aggregate drops of 1.00% and 14.90% in
Common and 1.01% and 14.87% in Hub. This is outer packet loss. All four
inner TCP streams completed in every measured direction. Neither mode
reached 400 Mbps with loss. Hub download was lower in five of six
adjacent comparisons. Treat this as a regression signal. Independent
random draws and two trials per build leave causation unresolved.

Common's lab policy selects a
[1 MiB horizon](../tools/benchmark_setup.py#L228). The
[compact sender](../crates/l2tunnel-raw-io/src/handoff/pairing/packet/compact_owner.rs#L226)
limits new data relative to peer retirement and reserves
[eight segments](../crates/l2tunnel-raw-io/src/handoff/pairing/packet/compact.rs#L47).
With full credit, the usable horizon at MTU 1500 is at most
1,048,576 − 8 × 1,460 = 1,036,896 bytes. At one credit refresh round
trip of 60 ms that supports about 138 Mbps before overhead. Sustaining
400 Mbps at this delay requires at least 3,000,000 payload bytes in
flight. This is a bound for this Common profile, separate from the
inner TCP window. It does not isolate the cause of Hub's response to loss.

#### Linux regression checks

The final workspace check passed, including 1,895 simulator tests.
The protocol matrix passed 13/13. Its single Common RawPacket receiver
result was 390.29 Mbps against 204.35 previously. Three other individual
cells were lower than their historical controls (TLS-like UDP −9.6%,
OpenVPN-like UDP −5.5%, QUIC −12.8%). These single samples cannot
establish performance parity across carriers. All 288 OpenGFW verdicts
matched the control (229 survived, 59 blocked), with zero harness errors
and 288 confirmed namespace cleanups.

The separate 100 Mbps lossy UDP matrix passed 12/12 RawPacket cases
on the first attempt at 60 ms RTT and 0%, 1% and 15% loss. It uses a
1400-byte TUN, 1,150-byte application datagrams and a different repair
profile. At 15% loss, median Hub download across its two options fell
from 56.37 to 52.13 Mbps. Common changed from 67.06 to 66.92 Mbps.
Passing class floors does not demonstrate a throughput gain.

The saved local harnesses, individual observations and comparison tables
are under `work/raw400`. No public WAN, physical path migration, release
qualification or production deployment was performed.

### RawPacket adaptive flight and recovery, 2026-12-21

The [final six sessions](#serial-30-second-confirmation) exceeded
350 Mbps in every direction with one CPU per endpoint, four TCP
streams and the profile-guided binary. See [compatibility and scope](#linux-verification-of-e)
for different CPU budgets, one-stream rates and first-attempt failures.

This follow-up covers FIX-07, SW-01, CH-25, MOD-RCREDIT-02 and
MOD-RAWPHASE-06..09. The [RawPacket lab](../tools/benchmark_raw_windows.py)
checks the actual daemon executables, protocol-6 raw socket inodes and
namespace identities on both ends. TCP sockets belong to the four inner
application streams. No TCP/TLS outer socket, UDP substitution, Internet
route or production service participates.

#### Method

- Use independent Linux network, PID and mount namespaces. Each fresh
  session runs upload then download, with both TUN and path MTU 1500.
  Give each direction 30 ms of netem delay and independent random loss.
  Report actual per-direction drops and bytes at the affected egress.
- Keep the endpoint-pair lab for comparison with the historical regression.
  The separate-link lab puts netem in a third namespace and uses dedicated
  receive CPUs for the link and TUN devices. This moves emulation work off the
  endpoints and changes CPU placement. Compare versions within one topology.
- In the single-core series, bind each daemon to a single logical CPU
  before startup. Exclude those CPUs from the benchmark drivers. The
  stricter shared-core series binds both daemons to one CPU. Reject runs
  if any live daemon thread has a different mask at a check, if there is
  no in-transfer sample, or if an owned raw socket changes. The lab
  reads Linux socket drop counters before and after the transfer. Those
  counters measure additional local drops outside the configured netem loss.
- Require per-stream byte counts, SHA-256, EOF, unchanged live sockets
  and successful cleanup. Aggregate delivered bytes over the time from
  first sender start to final receiver EOF. This includes startup and drain.
  For a change in loss, only full one-second receive buckets entirely
  inside a phase count toward its rate. Both checks retain failed runs.
- The [Common large-window profile](modules/raw-common-carrier.md#large-window-rawpacket-plans)
  uses one full-duplex lane, four Swift channels, 2,048 source slots per
  channel, a 5 MiB horizon, 2 MiB and 2,048 datagram credit floors, a
  2 ms credit period and 1,000 Mbps symmetric application budget.
  Hub uses per-peer L3 TUN, one Swift channel per direction and no speed cap.
  [Adaptive source flight](modules/swift.md#rawpacket-flight-and-recovery),
  receiver credit and endpoint TCP windows have different owners.

#### Controls and one-core diagnosis

Each speed pair below is **upload / download in decimal Mbps** from the
client's perspective. The dated receipts are local under `work/raw350`.
The short hashes identify the daemon executable. Each raw session also
records the CLI digest and live executable checks. All traffic stayed
inside the Linux lab. A logical CPU on this KVM guest is a vCPU.

| Label | Daemon SHA-256 prefix | Build |
| --- | --- | --- |
| Previous | `f81273afe6aa` | `c0c5116f` |
| Control | `412304243baa` | `2557aff5`, the raw400 release build |
| R16 | `e6b5214f5176` | Adaptive flight and recovery before socket grant retry |
| R17 | `33b04a643748` | Ordinary release, socket grant retry and merged Rustls pin |
| D | `af3dd3dc38ee` | Same code as R17, profile-guided release |
| R18 | `f3951e901698` | Ordinary release, sparse sender protection |
| E | `453ca63520cf` | Same code as R18, profile-guided release |

**Hub with Swift ARQ, per-endpoint netem.** Three fresh runs per cell
in rotating order, four streams, 12 seconds each way. All 27 sessions
completed and cleaned up. This tests retransmission recovery without a
proportional repair floor. See `coreAR17.csv` and `coreAR17.sha256`.

| Loss each way | Previous | Control | R17 |
| --- | ---: | ---: | ---: |
| 0% | 537.18 / 584.89 | 530.02 / 553.63 | 536.77 / 559.13 |
| 1% | 93.55 / 142.84 | 120.45 / 152.53 | 175.96 / 213.09 |
| 15% | 26.50 / 28.78 | 28.48 / 31.80 | 72.10 / 88.49 |

**Hub download regression in the earlier matrix.** Repeat the distinct
100 Mbps RawPacket UDP application workload with TUN MTU 1400, 30 ms
per direction and 1/4 repair. Bind the entire cell, including traffic
generators, to one CPU. Run the control and R17 in ABBA order for both
RawPacket options per runtime. The four-sample medians below include
both options. All 48 cells passed on the first attempt. Compare only
within this workload. The Common 1% medians were slightly lower.
See `ud17-*/results.csv` and `ud17.log`.

| Loss | Hub control | Hub R17 | Common control | Common R17 |
| --- | ---: | ---: | ---: | ---: |
| 0% | 41.79 / 41.21 | 50.65 / 50.78 | 70.03 / 70.20 | 70.27 / 70.00 |
| 1% | 39.82 / 38.65 | 48.73 / 48.57 | 70.68 / 70.47 | 68.88 / 69.67 |
| 15% | 48.88 / 47.93 | 71.61 / 72.55 | 63.92 / 65.85 | 66.83 / 68.28 |

**Common socket grant.** On the separate link with 15% loss and a
1/3 adaptive floor, alternate R16 and R17 for four sessions each, 20
seconds per direction. The receiving sockets lost another 20,060
packets on upload and 12,814 on download with R16. Both counts were
zero with R17. Median rates rose from 296.19 / 314.11 to 351.66 / 328.65.
The worst per-stream read gaps fell from 404 / 336 ms to 188 / 212 ms.
The inner device and netem counters are separate. Socket success does
not rule out TUN queue loss. See `buffer17.csv` and `buffer17.sha256`.

**Profile-guided comparison.** Four streams, 24 seconds per direction,
1/3 repair floor, 15% loss per direction, one CPU per daemon on the
separate-link lab. Use BAABABBA order with D as B. The conventional
release for Common used identical large-window settings. The Hub
comparison used the previous raw400 control. Training used separate
sessions and no training rate enters the results.

| Mode | Reference median | D median | D observed range | D complete |
| --- | ---: | ---: | ---: | ---: |
| Common | R17 353.61 / 326.03 | 399.88 / 360.82 | 378.6–420.5 / 310.1–367.9 | 4/4 |
| Hub | Control 631.26 / 626.46 | 461.99 / 479.33 | 442.3–510.4 / 464.0–672.3 | 3/4 |

See `one17C.csv`, `one17H.csv` and their receipt manifests. The Hub
setup failure happened before delivery. The harness had only its
setup error category. All 30 fresh setup-only attempts (`setup17D-*`)
then connected within 5.27 seconds. The failed attempt remains counted.
Host load varied, including parallel matrix work on other CPUs.
A four-stream median above 350 does not guarantee a minimum rate,
nor does it make a slower Hub result equivalent to the control.

**Changes on an established session.** Eight 36-second runs
(`steps17.csv`) kept the original streams through 0%, 15% and 0% loss,
12 seconds each. All delivered exact bytes without replacing the raw
sockets. The two D Common downloads averaged 409.0 and 388.8 Mbps in
the lossy phase. Hub averaged 626.3 and 517.9. In the last Hub trial
the following clean phase delivered only 327.4 Mbps. Its send repair
ratio was 1/3 at each boundary. Neither a clean link nor unchanged
outer settings imply that the inner TCP windows have recovered.

**Additional measurements.** In the instrumented Hub sessions
(`x17-*`), a slow 257 Mbps download had a 4,096-source limit in 71 of
76 samples. Median occupied slots were only 1,510. The four application
TCP windows together had a median of 1,434 packets. The TUN transmitted
with 1,326 local drops, while raw socket drops were zero. The reverse
Swift sender often stayed at 1/3 in the new code. The control frequently
used 1/2 or 2/3 for that direction. A 1/2 floor in both directions
(`half17-*`) delivered 627–636 Mbps down in three trials. This motivates
testing a smaller change for light reverse traffic. It does not isolate
the effect of ACK protection from other timing and loss differences.

Earlier exploratory runs remain separate, including failed transfers
in `rc15`, `reA`, `reB`, `ar16` and `coC16`. Some coincided with
multi-second gaps in an independent 100 ms scheduling check. No clock
correction, time subtraction or replacement of a failed run was applied.

**Compatibility of D.** The isolated Linux carrier matrix offers UDP
traffic at 100 Mbps, 70 ms RTT and independent 15% loss in each direction.
It tests ten carriers for both Common and Hub, covering TAP, TUN and
selected wire combinations. It has separate class floors, a minimum
packet count for streams and three protocol checks. It cannot qualify
350 Mbps. Each pinned matrix worker shares one logical CPU across its
two endpoints and traffic generators. Independent cells can run in parallel.

| Daemon and receipt | Workers | First attempt | After retries | Protocol checks |
| --- | ---: | ---: | ---: | ---: |
| Control, `matrixRef` | 12 | 297/304 | Disabled | 3/3 |
| D, `matrixD` | 12 | 300/304 | Disabled | 3/3 |
| D, `matrixDAll` | 8 | 291/304 | 304/304 | 3/3 |

All 16 RawPacket cases passed first try in each 12-worker run.
D's four misses were Common TAP QUIC cases. All four passed individually
on fresh sessions. In the separate eight-worker run ten cases took two
attempts and three took three. Those 13 included three Common TAP
RawPacket cases. The first-attempt failures in that run were not saved
by the original harness. Later receipts keep the earlier measurements
and classified failures under `prior_attempts` in `results.json`.

**Scope of the speed result.** Each row below is a single separate
20-second-per-direction session using D (`scopeD.csv`). Keep the
1/3 floor, 15% impairment and MTU 1500 except on the clean row.
The shared CPU variant still uses independent load generators. The
direct pair places netem on the endpoints. Both topologies use Linux
namespaces, with no external host in the data path.

| Change from four streams on the separate link | Common up / down | Hub up / down |
| --- | ---: | ---: |
| One application stream | 205.76 / 253.43 | 307.03 / 292.48 |
| Both daemons share one logical CPU | 205.40 / 184.84 | 327.46 / 375.96 |
| Direct veth pair with endpoint netem | 255.36 / 218.47 | 245.97 / 363.70 |
| Clean, proportional FEC off | 566.61 / 543.44 | 702.12 / 697.80 |

**Light reverse traffic.** R18 (`f3951e901698`) and its profile-guided
build E (`453ca63520cf`) allow a limited increase in repair protection
for repeated recent requests on low-rate RawPacket senders. The test
uses measured activity on the sending channel. It requires no packet
inspection, new frame type or peer upgrade.

In six instrumented, 20-second Hub sessions, the R17 download median
was 427.87 Mbps, R18 reached 524.00 and the control reached 592.92.
There were only two sessions per build. In eight separate Common
sessions the R17 and R18 medians were 337.40 / 301.63 and
315.38 / 292.63. All bytes passed. The last R18 Hub download and
an R18 Common upload had zero delivered bytes during the same four
whole monotonic seconds (1189691 through 1189694) in distinct
namespaces on disjoint CPU sets. The slowest Hub read gap was 4.96 s.
That coincidence limits causal conclusions. See `hub18trace.csv`
and `common18trace.csv`. Both series include these pauses.

**Mixed versions.** With the control and R18 at opposite ends, test
both upgrade orders, Common and Hub, and 0% and 15% loss. The eight
sessions each transferred four TCP streams for six seconds up and six
seconds down at MTU 1500 and 60 ms RTT. Common used the existing 1 MiB
horizon and the client build's stock storage settings. All 16 transfers
passed the byte, executable, raw socket and cleanup checks. See
`mix18.csv` and the eight `mix18-*` receipts under `receipts/`. This
checks interoperability on the shared plan, without claiming that older
clients can request a new large-window configuration.

#### Linux verification of E

The build used Rust 1.92.0 for `x86_64-unknown-linux-gnu`, the
[profile-guided builder](../scripts/build-linux-raw-pgo.sh) and eight
separate training sessions. The ordinary and profile-guided builds had
identical Rust source, Cargo inputs and build script. All subsequent
measurements used uninstrumented binaries. SHA-256 values for E follow.

| Artifact | SHA-256 |
| --- | --- |
| `l2tunneld` | `453ca63520cf2c0c0b619df436c1f61853bd656aa1627e5844be9fb994072ad6` |
| `l2tunnelctl` | `d9a6f43cc72fcb6080014cf5b4f30a3bc1d43a58f9f2b6c52b8cdce279a2ca5e` |
| Training profile | `fd90b2a7f5b60bf79b075607a277dbc45fd8e9081a5447cd7f90eb495f021777` |

**All-carrier checks.** In `matrixE`, the full Linux 70 ms RTT,
15% per-direction loss and 100 Mbps matrix passed 304/304 and 3/3
contracts. Run with `--pin-workers --workers 12 --retries 2`, one CPU
per cell. All 16 RawPacket cells passed first try. Overall 302/304
passed first try. Hub TUN QUIC cells 126 and 127 received 28.138 and
26.736 Mbps in reverse, below their unchanged 30 Mbps floor. Both
passed on the second attempt. In six additional isolated tests with
one worker and no retries, both passed three times each with reverse
rates of 51.74–64.17 Mbps. See `checkE126-*` and `checkE127-*`.
This does not rule out intermittent failures. For each performance
class the medians across matching passing cells were at least as high
as the control in both directions. Individual cells varied.

For an independent test with retries disabled, run the same 304 cells
again (`matrixEOnce`). The result was 297/304 and 3/3 contracts.
All 16 RawPacket cells passed again. Six Hub TAP cases (001–006)
fell below 30 Mbps in one direction and Common TAP TCP case 168 failed
during authentication. These seven passed when repeated serially,
using the same binaries, settings and thresholds, one attempt each.
The 13 individual rechecks of nine distinct cases across the two
matrices are recorded alongside the two matrix reports in
`coverageE.sha256`. The no-retry control also passed 297/304, with
different failures. The data do not establish that the misses are
caused by the changed code or by host scheduling.

To repeat these checks, select the same release binaries and use a
fresh output path for each invocation. The lab runs inside private
network, PID and mount namespaces. For the second pass use `--retries 0`.
For an individual recheck add `--filter cell-126 --skip-contract-checks`
and use one worker with zero retries.

```sh
sudo unshare --net --mount --pid --fork --kill-child --mount-proc \
  --propagation private /usr/bin/python3 -IB tools/benchmark_lossy_matrix.py \
  --run --pin-workers --workers 12 --retries 2 --output work/raw-full
```

**Loss changes on live streams.** Start at 0%, set independent 15%
loss in both directions, then clear loss. Each row below uses a separate
session. Use the three equal-length phases in `--step`. The phase
means use receiver buckets completely within the stated interval.
The trace sessions added sender reads about every 200 ms. All eight
sessions retained their streams and raw sockets through both changes
and passed content verification.

| Mode | Direction | FEC floor | Seconds per phase | Before | During | After |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Common | Up | 1/3 | 12 | 301.9 | 381.2 | 362.4 |
| Common | Down | 1/3 | 12 | 310.4 | 387.3 | 362.3 |
| Hub | Up | 1/3 | 12 | 500.4 | 520.4 | 587.3 |
| Hub | Down | 1/3 | 12 | 623.7 | 580.4 | 660.1 |
| Common | Down | 1/8 | 15 | 424.1 | 450.5 | 449.6 |
| Hub | Down | 1/8 | 15 | 671.4 | 552.7 | 629.2 |
| Common, traced | Down | 1/8 | 15 | 456.7 | 433.5 | 452.6 |
| Hub, traced | Down | 1/8 | 15 | 702.7 | 502.3 | 458.0 |

The first completed sample showing an increase from 1/8 to 1/6 arrived
439 ms after the loss change in all four Common channels and 287 ms
after the change in Hub. Both reached 1/4. One Common channel briefly
used 1/3. After clearing loss, Common was back at 1/8 within 3.28–4.35 s
depending on channel and Hub within 4.37 s. The largest sampling
intervals were 468 and 235 ms respectively. These are observation
times relative to completion of the respective netem change. Even with
protection back at 1/8, the last Hub download did not recover its
initial speed. See `steps18.csv`, `adaptE.csv`, `traceE.csv` and their
receipt manifests.

**Rerun of the original regression.** Repeat the 100 Mbps TUN MTU
1400 workload, four seconds in each direction plus one second of
drain, same worker placement and ABBA order as `ud17`. Record both
RawPacket options per runtime and include all four values in each
median. All 24 E cells passed without retries. The control passed
23/24. Its final 15% Hub download without cover measured 28.937 Mbps,
below the 30 Mbps floor. See `ud18-*/results.json`.

| Loss | Hub control | Hub E | Common control | Common E |
| --- | ---: | ---: | ---: | ---: |
| 0% | 42.00 / 44.08 | 72.32 / 51.57 | 70.15 / 70.45 | 70.32 / 69.93 |
| 1% | 40.44 / 36.75 | 49.95 / 49.79 | 70.83 / 70.88 | 70.53 / 71.04 |
| 15% | 49.02 / 43.51 | 75.49 / 78.11 | 66.52 / 65.74 | 67.54 / 69.14 |

**Paired 24-second comparison.** Repeat the D test at a 1/3 floor,
now with E as B. Use the same CPU assignments, 60 ms RTT, MTU 1500,
four application streams and independent 15% loss per direction.
Every completed stream matched its SHA-256 digest. No completed
transfer recorded extra raw socket drops. See `one18C.csv`,
`one18H.csv` and their receipt manifests.

| Mode | Reference median | E median | E range | E complete |
| --- | ---: | ---: | ---: | ---: |
| Common | R18 347.34 / 330.29 | 404.49 / 370.34 | 375.1–427.3 / 285.6–385.3 | 4/4 |
| Hub | Control 588.86 / 598.98 | 593.93 / 640.69 | 469.3–614.4 / 617.9–655.1 | 3/4 |

One E Hub client logged `hub_connected`, then a readiness ping
subprocess exceeded its timeout before throughput measurement. Both
daemons were still running. The failed trial is counted separately and
has no throughput sample. All 20 fresh Hub setup-only checks then
passed in 2.10–6.66 seconds (median 2.73, `setup18E.sha256`). The
lowest E Common download included a
3.65-second read gap. Two whole seconds of that gap also had zero
bytes in a concurrent, independent Common pair lab. No interval was
removed. This is insufficient evidence to attribute the two pauses
to a particular component.

**Changing the Common repair floor.** At the same loss, delay, MTU and
duration, run fresh sessions in 1/8, 1/4, 1/4, 1/8 order on a separate
CPU pair. Keep adaptive repair enabled. Both 1/8 runs reached at least
1/4 on all four active channels. The 1/8 median was 384.38 / 383.06 and
the 1/4 median was 408.55 / 384.12. All four runs exceeded 350 Mbps
in both directions. The largest flow read gap was 1.096 seconds. These
small samples do not establish a universally better floor. See
`ratios18C.csv`.

**Limits of that result.** Repeat the one-session sensitivity checks
on E. These eight sessions all transferred the correct bytes. Several
operating points were well below 350 Mbps. See `scopeE.csv`.

| Change from four streams on the separate link | Common up / down | Hub up / down |
| --- | ---: | ---: |
| One application stream | 253.17 / 262.44 | 158.12 / 330.60 |
| Both daemons share one logical CPU | 196.01 / 176.72 | 320.64 / 353.77 |
| Direct veth pair with endpoint netem | 243.30 / 191.59 | 307.87 / 385.12 |
| Clean, proportional FEC off | 525.09 / 561.64 | 701.38 / 700.17 |

The corresponding 1/4 tests in `strictE.csv` measured 231.73 / 291.80
for one Common stream and 239.36 / 312.03 for one Hub stream. With
four streams and both daemons sharing one CPU they measured
208.42 / 201.58 and 331.59 / 252.23 respectively. All four Hub streams
had no delivered bytes in seconds 1191087 through 1191091 of the
shared-CPU download. The largest gap lasted 5.744 seconds. An independent
process pinned to the same CPU, 168, took 5.777 seconds between two
100 ms timer checks spanning those five seconds (`jitter18-cpu168.jsonl`).
This confirms that delays affected work outside the daemon. The cause
of the delay and the fraction attributable to the transport remain open.
All measured times and bytes are retained.

With proportional FEC disabled and endpoint netem at 15% loss each
way, the Hub ARQ comparison (`coreARE.csv`) measured 26.42 / 29.68
for the control and 68.02 / 93.02 for E. Both completed three sessions.
The earlier `c0c5116f` binary completed two of three sessions with
29.45 / 36.81. Its other client exited during setup. The ARQ-only
profile did not approach the 350 Mbps goal.

#### Local checks and scripted regressions

- `python3 tools/check.py` passed with 3,630 Rust tests and six ignored,
  823 Python unit tests, 1,895 simulator tests and two simulator subtests.
  The first E check stopped on the clock uncertainty bound for the
  measured proxy loopback test. That exact test and the subsequent full
  suite passed with the same timing bounds. The checklist validator
  found 1,916 unique tasks and 49 parity gates. See `check18.log`,
  `clock18.log` and `check18b.log`.
- Use `sudo python3 tools/opengfw_lab.py --run-matrix` split into 12
  isolated groups of three carrier profiles and eight rulesets. Each
  group runs on one logical CPU. The first two E runs had 12 and five
  subprocess timeouts respectively. The failed cases did not overlap.
  Both runs retained their failures in `regression/short48` and
  `regression/recheck/short48`. The third run on CPUs 212–223 kept
  the same cases and deadlines. It completed all 288 with zero errors
  and matched every control verdict (229 survived and 59 blocked).
  Independent timers on those CPUs had no interval above 111.4 ms
  for a requested 100 ms wait. All 24 RawPacket verdicts matched the
  control in all three runs. Each run logged 288 topology cleanups.
  See `regression/independent/short48` and
  `regression/independent/comparison.txt`. These results concern only
  this isolated lab's rules.
- On CPU 192, `python3 tools/benchmark_protocol_matrix.py --output
  work/raw-protocol` passed 13/13 with the control and E. This clean,
  zero-added-delay suite uses a different timer from the 60 ms lab.
  The median of the per-case TCP throughput ratios was 1.20. One case
  (`mtu_9000_over_1400`) fell from 306.71 to 243.87 Mbps. Repeat just
  that case with `--case mtu_9000_over_1400` and fresh output paths,
  keeping its original ports and 3.5-second duration. In ABBA BAAB
  order with A as control and B as E, the TCP medians were 286.25
  and 340.32 Mbps respectively. The associated tunnel download medians
  were 340.57 and 394.44. The original slowdown did not repeat. Each
  pair of binaries was verified before and after use. See
  `regression/control`, `regression/protocol48` and `regression/mtu9k`.

#### Serial 30-second confirmation

Use the release pair in `target/release` on the separate emulated
link. Run Common, Hub, Hub, Common, Common and Hub in that order.
Each session uses a fresh pair of daemons and transfers four TCP
streams up for 30 seconds and then down for 30 seconds. Keep MTU 1500,
60 ms RTT and independent 15% loss in both directions. Use the
[large-window commands](modules/raw-common-carrier.md#reproduce-the-linux-large-window-test)
with `--seconds 30`, `--fec 1/4` for Common and `--fec 1/3` for Hub.
These are starting repair floors. One logical CPU was assigned to each
daemon, using the same CPU pair in every run. No other project test
or build ran concurrently.

| Mode | Median up / down | Upload range | Download range | Longest read gap | TUN TX drops |
| --- | ---: | ---: | ---: | ---: | ---: |
| Common | 407.14 / 380.74 | 391.42–407.68 | 380.36–403.51 | 306 ms | 4,056 |
| Hub | 439.74 / 586.31 | 379.91–513.37 | 583.13–651.11 | 408 ms | 5,230 |

All 12 directions exceeded 350 Mbps, with a minimum of 379.91 Mbps.
The actual loss fractions on the emulated paths ranged from 14.92% to
15.14%. The 48 streams delivered 20,933,853,904 bytes with exact byte
counts and matching SHA-256 hashes. The raw sockets dropped zero packets.
The TUN TX counts in the table are totals over six transfers per mode.
They refer to the sending TUN device and exclude reverse-path ACKs.
The highest drop fraction for one such transfer was 0.1613%. Independent
100 ms checks on the two daemon CPUs had a longest interval of 109.9 ms.
See `serial18.csv`, `serial18-counters.csv` and `serial18.sha256`.

Across all the E-only RawPacket speed experiments, including the
sensitivity and loss-change cases, 40 of 41 sessions completed.
The failed setup is included in the 41. All 264 completed TCP streams
matched across 72 directional transfers. The 20 setup-only checks and
mixed-version experiments are separate. The host namespace inventory
was empty before and after testing. No production changes, public WAN
measurements, mobile qualification or release publication were made.

### v0.4.1 Linux package checks

TEST-13 and RELEASE-04. On 2026-12-21 the Linux x86-64 release
candidate used the following SHA-256 values after stripping.

| Program | SHA-256 |
| --- | --- |
| `l2tunneld` | `c2c2b7efd9030a98315560bad642f638aa4439490b16dc54ab2008ece3bfa589` |
| `l2tunnelctl` | `da6257f16f2dd9ba2c35bb882441795d1b6e79f5f7ae3eaff377191bc980039a` |

- Run `sudo python3 tools/benchmark_lossy_matrix.py --run --workers 12
  --pin-workers --retries 2 --output work/bench-lossy-15pct-20261221-v041`
  inside a private network and mount namespace. Each worker used one
  logical CPU. The 304 combinations and all class floors matched the
  v0.4.0 plan. At 100 Mbps, 70 ms RTT and 15% independent loss each
  way, 302 cases passed first try, including all 16 RawPacket cases.
  Hub TAP TCP cell 018 delivered two forward packets and Common TUN
  TCP cell 250 failed setup. Both passed on the first retry. All 304
  final results met both directional floors and the three protocol
  checks passed. Cleanup left only loopback inside the enclosing
  namespace and no named namespaces on the host.
- Run `sudo python3 tools/opengfw_lab.py --run-matrix` in 12 isolated
  groups, on one logical CPU each. All 288 verdicts matched the prior
  [Linux build](#linux-verification-of-e), with 229 survived, 59 blocked,
  zero execution errors and 288 cleanups. These are local lab outcomes.
- Use the [rolling upgrade test](modules/raw-common-carrier.md#reproduce-the-linux-large-window-test)
  against the published v0.4.0 Linux package. Run both upgrade orders
  with Common and Hub at 0% and 15% loss per direction. Use the bridge,
  MTU 1500, 60 ms added RTT, a 1/4 repair floor and four TCP streams
  for five seconds each way. Keep the ordinary plan on both ends.
  All eight sessions passed with matching byte counts and hashes for
  all 64 streams, totaling 2,788,564,416 delivered bytes. These checks
  cover interoperability with the older peer. Larger profiles require
  a separate performance test with both endpoints upgraded.

One earlier instrumented Common session reached its setup deadline at
15% loss. Its receipt was retained. The fresh eight-session training
series completed with 16 profiles. Training rates are excluded from
all release measurements.

### RawPacket client admission and adaptive repair, 2026-12-21

FIX-07, CH-25 and SW-01 cover the dedicated Hub RawPacket client and
the shared [Swift repair controller](modules/swift.md#rawpacket-flight-and-recovery).
The client retains the 1,024-slot FIFO. At saturation it keeps one
packet in the existing read buffer while waiting for a slot or shutdown.
It yields under backlog and excludes bare ACKs only after handoff. A
best-effort bind to the selected local IPv4 address reduces unrelated
socket reads. Tuple checks, record opening, replay handling, the
shared multi-peer listener and the wire format retain their prior rules.

The client control socket reports `raw_ingress` for the primary lane
in `hub status`. For a single full-duplex session this includes the
downlink. A separate paired downlink is outside that snapshot. Do not
compare primary-only counters to merged totals across multiple lanes.
Take differences within one connection after allowing queued work to
drain. `received` includes other traffic and empty ACKs. Subtract
`malformed`, `unmatched` and `empty` before comparing with `enqueued`.
`full` counts waits. An `open_failed` record never enters the pipeline.
Compare `decoded` with `accepted` and `port_full` at the virtual port,
then compare with TUN receive counters and the application’s byte counts.
The FIFO histogram `wait_us_log2` starts at admission, excluding socket
residence and pre-admission waiting. `max_backlogged_gap_us` measures the
longest gap after a drain that left packets queued. It includes time
spent doing other work. Producer and consumer snapshots update by batch.

One decoded prefix can exceed the capacity of the virtual port. The
dedicated client hands it off in chunks of at most 64. If yielding at
half capacity still leaves too little room for the next chunk, the
whole turn shares a one-millisecond deadline. A timeout suppresses waits
until the observed queue drains below half. Scheduling can delay wakeup
past the requested deadline. Check `port_waits`, `port_timeouts`,
`port_stalled`, `max_port_wait_us` and `port_full` together. This
does not make delivery lossless under sustained overload.

The isolated Linux checks use separate link, client and server namespaces,
a private identity per run, one logical CPU per daemon, four inner TCP
streams, MTU 1500 and 60 ms nominal RTT. Controlled client pauses and
burst delivery are independent stress tests. They do not identify what
happened on any particular public path.

The instrumented v0.4.1 reader discarded 108,944 of 634,955 matching
data packets in one overload trial with no kernel socket drops. All
526,011 remaining data records opened. The virtual port separately
rejected 1,129 decoded packets. In three matched 30-second trials with
70 ms client pauses every 500 ms and asymmetric loss, changing just the
server left median download at 156 Mbps. Changing just the client
raised it from 157 to 453 Mbps and eliminated pre-open FIFO loss.
This comparison preceded the final bounded device wait. With 40 ms
arrival grouping the wait reduced virtual-port rejects from 934 to 269
across three pairs. The virtual interface also lost packets before the
socket. These counts belong to different stages.

In six sender-only pairs with repeated severe-loss reversals at 20
or 65 Mbps, return to the configured 1/3 floor took about 14 seconds
instead of 48. The return is timed from the start of the final sustained
lower-loss phase to the first once-per-250-ms poll at the floor. Both
versions raised protection back to 3/2 within 1.6 seconds of new severe
loss. The earlier reduction spent fewer repair bytes at the cost of
more retransmissions. At 5 Mbps a separate comparison took about 24
seconds with either version. Local receipts, per-stage counts and
reproduction commands are in `work/rx041-20261221/`.

The freshly profiled Linux candidate and the published v0.4.1 archive
completed 84 matched sessions, 132 measured directions and 133,439,863,416
verified application bytes. Each primary condition used six pairs, three
in each order, with 30 seconds of traffic per direction plus drain. The
download loss rates were 35% below 300 IPv4 bytes and 5% above or at
300 bytes. The reverse rates were 0.5% and 0.13%. The TUN shapers
limited server and client output to 500 and 40 Mbps.

| Condition | Download Mbps, release / candidate | Upload Mbps, release / candidate |
| --- | ---: | ---: |
| Clean | 461.72 / 465.50 | 38.43 / 38.45 |
| Size-dependent loss | 437.64 / 455.30 | 38.06 / 38.07 |
| Same loss with 70 ms receiver pauses every 500 ms | 127.95 / 393.51 | 38.44 / 38.15 |
| Unshaped, independent 15% loss each way | 533.60 / 551.09 | 517.22 / 521.74 |

Across the candidate downloads, all 54,038,507 matching nonempty packets
entered the FIFO and opened. No raw socket drops were observed. Of
38,879,874 decoded packets, 103 hit the full virtual port, all in
separate 40 ms arrival-grouping tests. In 293 of 300 distinct observed
windows at 3/2 during those tests, peers reported substantial gaps or
requests beyond the active window. Continued high protection in that
case is consistent with ongoing pressure.

Seven initial pairs tripped an independent 250 ms scheduling guard.
The full pairs were repeated and the original observations retained.
One candidate upload paused for 3.49 s with healthy independent timers
and remains in the results. A separate traced upload ran at 290.66 Mbps.
The figures are medians under the specified lab conditions. Timing,
ordering effects and individual stalls limit conclusions about other
workloads or field performance.

Four final mixed-version groups alternated all four client/server
combinations. An additional 220 Mbps bridge limit applied after repair.
Each session offered 65 Mbps for 30 seconds, beginning with six seconds
of severe loss and pausing the client for 150 ms every half second.
The link schedule started 0.69–2.94 seconds before the first TCP
send. The release pair and the server-only update delivered 55.00 and
55.38 Mbps. Updating the client alone or both endpoints delivered
64.93 Mbps. The final four client-only downloads reached the 1/3 floor
using the original server. The longest individual client-only read gap
still reached 1.05 seconds.

Six separate final pairs varied loss at fixed offers of 20 or 65 Mbps.
After repeated reversals, candidate time to 1/3 was 14.35 seconds at
both offers. Release medians were 48.35 and 48.10 seconds. During the
54-second recovery interval the candidate sent about 29% fewer record
bytes and made more retransmissions. It changed tiers more often during the
preceding bursts. Across 24 renewed severe episodes per build, the
slowest return to 3/2 was 2.55 seconds on the release and 3.05 on the
candidate. A separate complete reverse-path interruption showed zero
feedback and zero new decision windows for 5.25 seconds. Protection
remained at 3/2 until feedback returned.

Three pairs changed the application offer within the same session.
During the first 12 seconds at 1 Mbps, the candidate saw only five
or six new decision windows. Both arms remained at 3/2. After the
rate rose to 65 Mbps, all three candidate sessions reached 1/3 within
14.3 seconds. The release never reached the floor in the 54-second
lower-loss interval. The candidate used fewer record bytes but made
more retransmissions and had a longer worst read gap, 344 vs 218 ms.
These were the first complete pairs to pass the independent clocks.
The first two attempts per pair had correlated host timing interruptions.

The stock RawPacket benchmark, run serially across six additional
pairs per mode, gave Common medians of 353.85/384.57 Mbps down/up on
v0.4.1 and 380.95/375.05 on the candidate. Two candidate downloads
were below 350 Mbps. Hub medians were 636.80/493.41 and 651.02/615.92
respectively. All four original pairs with timer interruptions were
Hub release runs. Including all first attempts changes the Hub upload
comparison to 518.95/497.89 Mbps. A stable upload improvement remains
unproven. No public link was tested or changed.

Three unpaused serial repeats of the asymmetric conditions measured
475.87/38.34 Mbps down/up on the release and 476.64/38.04 on the
candidate. In one additional device-pressure event the client rejected
261 decoded packets after opening all matched records. Three more
pairs on the same CPUs with the same seed did not reproduce it.
Across the main and supplementary instrumented trials, 68 downloads
with the final client opened all 78,401,903 matching nonempty packets.
The bounded device port rejected 364 of 55,484,806 decoded packets in
two intervals. Resolving pressure before record acceptance still leaves
a separate potential bottleneck at the device.
