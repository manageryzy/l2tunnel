# Common and Hub TLS bundle lab

This Linux lab measures continuity and verified application throughput between two local TUN endpoints. It uses the real TCP/TLS daemons, fresh lab identities, one virtual link and injected impairments. Forwarding through a third peer, public Internet performance and other carriers require separate tests.

## Prerequisites and isolation

Run the commands below from the repository root. Use a trusted checkout and trusted daemon binaries. Each binary directory must contain matching `l2tunneld` and `l2tunnelctl` executables. Save an unchanged baseline in its own directory before rebuilding the candidate.

Requirements include Linux with network and PID namespaces, TUN, veth, netem, TCP socket destruction, Python 3.12 or later, Bash, coreutils, util-linux, iproute2, iptables with the statistic and length matches, ethtool, ping, OpenSSL and noninteractive `sudo -n` for the local wrapper. The optional BBR experiment requires available and permitted kernel support.

Use `run.sh` to start a trial. It creates private network and PID namespaces before running Python as root. The harness requires PID 1 and loopback alone, then creates the second isolated network namespace. It configures only its own virtual interfaces and queues. Each attempt creates new temporary credentials. The wrapper limits each trial to 150 seconds. Exiting PID 1 destroys the remaining processes. Reports contain namespace IDs, executable hashes and test diagnostics. Use fresh output paths for every campaign.

```bash
lab=tools/tls_bundle_lab
candidate=target/release
baseline=/path/to/unchanged/release
out=$(mktemp -d)
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 2 --scenario smoke
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 4 --scenario blocked \
    --slot 0 --fault-seconds 3 --direction down --rate 100 --detail
```

A single invocation prints one JSON object. `down` sends server to client and `up` reverses that direction. One lane leaves the bundle switches unset. Two or four lanes set `LAB_BUNDLE_LANES` and `LAB_BOND_METRICS=1` on both daemons. Common uses a dynamic client port, full-duplex retained TLS and TUN MTU 1500. Hub uses Direct TLS, outer-only protection, one per-peer TUN, no paired directional lanes and TUN MTU 8192. Both use one logical application channel and disable the raw TCP capsule. Use the same MTU on both arms of any comparison.

## Saturated physical queues

Run `cargo test --locked -p l2tunnel-runtime --all-features --lib -- bundle::`
to exercise a single free writer queue entry under a paused clock.
The tests use each possible survivor on two or four sockets, with
and without a transmit limit. They also cover a still-usable original
socket, stale generations, control promotion and physical flushes.
Ordinary network holds show end-to-end recovery but cannot force a
particular queue to expose exactly one place between scheduler ticks.

The same tests simulate a 1 Mbps cap with two paid maximum records
followed by a third and two small controls. Check the second control
by 64 ms and the waiting data by 320 ms in this fixture. Those bounds
refer to local admission under the stated load. Wire and device delay
require separate instruments. A denied follow-up must preserve the
displaced data's turn and the original control's position.

## Shared transmit budget

Run from the repository root with a two- or four-socket TLS profile.
The lab sets `LAB_BUNDLE_TX_BPS` separately on each daemon. The sender
is the server for `down` and the client for `up`. The reverse budget
defaults to the same value. Each endpoint accepts decimal integers
from 1,000,000 to 10,000,000,000 bit/s. Omit both options for the
uncapped scheduler. Existing logical rate controls remain in force.

```bash
bash tools/tls_bundle_lab/run.sh --bin target/release --mode common \
    --file-bundle --lanes 2 --direction up --scenario clean --duration 8 \
    --rate 100 --bundle-tx-bps 20000000 --bundle-reverse-bps 3000000
bash tools/tls_bundle_lab/run.sh --bin target/release --mode hub \
    --file-bundle --stream-direct 9000 --lanes 4 --direction down \
    --scenario blocked --slot 0 --fault-seconds 3 --rate 100 \
    --bundle-tx-bps 20000000 --bundle-reverse-bps 3000000
```

One local limit covers every generation of the same authenticated parent.
Separate Hub clients have separate budgets. The limit covers encoded
bundle records submitted to TLS. TLS handshakes, slot authentication,
TLS overhead, TCP ACKs, kernel retransmission and IP framing are outside
this measurement. Check device counters separately for link utilization.
The lab applies a distinct 100 Mbps netem rate in each example.

With `LAB_BOND_METRICS=1` the scheduler emits one line per reporting
tick, nominally every 250 ms. No record tracing is needed.

```text
BOND_BUDGET bps burst elapsed_us pending paid uncertain data repair control pulse throttled released peak
```

* The clock starts with the parent. Burst bytes equal
  `2 × max(32819, floor(bps / 2000)) + 12288` for either width.
  Pending is the current unspent reservation in bytes. Peak is its
  high-water mark. Other counts are cumulative within this parent.
* Paid counts exact encoded bytes after TLS flush. It equals the sum
  of original data, repairs including retried controls, independent
  controls and empty pulses. Pulses include standalone bundle ACKs.
  Mixed records, global fences and user feedback spend data capacity.
  A partial write without a completed flush adds only the accepted
  prefix to uncertain. Both paid and uncertain consume credit.
* Released counts unused reservation bytes including header differences
  and pre-write cancellation. Throttled counts refused reservation
  attempts. The same pending record may try again. The count excludes
  deferrals made during lane selection and is not packet loss.
* The JSON `budget` field stores both series and rate readbacks.
  The checker verifies the burst, classes, coverage, monotonic totals
  and every sampled interval against the budget. For any start and end,
  the increase in paid plus uncertain and the final pending bytes must
  fit one burst plus generated credit. Allow one microsecond for clock
  truncation and round generated bytes up once. A completed traffic
  run also needs payment through TCP drain. A smoke test covers setup
  and the first sample only. An unexercised high ceiling can still pass.

## Generated bundle profiles

`--file-bundle` replaces the environment width with a generated TCP profile
on each side. It requires `--lanes 2` or `--lanes 4` and rejects Common
deadline and channel overrides. Metrics still use the lab environment.
Common runs the offline wizard, checks both plans and three recovery
deadlines, then changes only the test device and control sockets. Hub runs
`hub init` and `hub add-peer`, checks the inherited width, then applies
the Direct, outer-only and MTU settings for this fixture. This exercises
the generated listener policy and peer pairing. The additional Hub
workload settings differ from a fresh configuration.

```bash
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 2 --file-bundle \
    --scenario all --bidirectional --fault-seconds 15 --rate 100 --timeline
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 4 --file-bundle \
    --scenario blocked --slot 0 --fault-seconds 3 --rate 100
bash "$lab/run.sh" --bin "$baseline" --mode common --lanes 1 --common-repair 1/4 \
    --scenario clean --rate 100 --streams 4 --duration 8
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 2 --file-bundle \
    --scenario clean --rate 100 --streams 4 --duration 8
```

The default Common benchmark plan disables repair. For comparisons with
the wizard use `--common-repair 1/4` on the single-connection plan arms.
This setting matches the repair fraction. Record the actual
`common_descriptor_sha256` in each arm. The bundle wizard reserves more
room for framing than the old preset, so the resulting Swift datagram
sizes can differ. Treat a retuned baseline as a separate control. Rotate
arm order and retain every attempt, including any missing samples.

## Physical connection snapshots

`--lane-snapshots` adds a local API v5 check to a two- or four-connection
run with a hold of at least three seconds. Use `--scenario blocked --slot 0`
to retire the primary, select another slot to exercise a gap in the index,
or use `--scenario all --bidirectional` to retire the entire bundle.

```bash
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 2 --file-bundle \
    --scenario blocked --slot 0 --fault-seconds 3 --rate 100 --lane-snapshots
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 4 --file-bundle \
    --scenario blocked --slot 1 --fault-seconds 3 --rate 100 --lane-snapshots
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 --file-bundle \
    --scenario all --bidirectional --fault-seconds 3 --rate 100 \
    --lane-snapshots --listener-snapshots
```

Common uses `stats show --json` on both private control sockets. Direct
`hub-connect` serves a different API, so this option runs the Hub client
through `l2tunneld daemon` with its own temporary store and the same generated
client configuration. By default the Hub server still uses `hub-serve`
and only the client receives v5 queries.

`lane_checks` records three samples. The first precedes the measured traffic.
The second requires retirement of every targeted generation at both ends and
must finish within the final 750 ms of the block. The last follows replacement
and traffic drain. Each checks both kernels' established TCP tuples against
the authenticated slot map and each queried service's exact local and remote
endpoints. Every targeted slot must disappear and return with a new TCP tuple
and a later slot generation. During a complete outage, each API must return
an explicit empty `lanes` list and neither kernel may report an established
outer socket. Healthy slots retain their tuples and indices.
Service instance, parent generation and both configured logical MUX widths
must stay constant. Physical connection counts may change. Aggregate wire
counters must remain absent from individual lane rows. Reports retain slot
numbers, generations, widths and sample times without copying CLI replies.
Use separate runs for throughput comparisons because these service queries
add observer work.

For Hub only, `--listener-snapshots` also starts the server as a private
v5 daemon with a separate temporary profile, store and control socket.
The listener's aggregate `service status` must match the authenticated
socket count while retaining one logical peer, even when every outer
socket is disconnected. Its service generation must remain constant.
The listener refreshes its cache every 500 ms. The check allows up to
nine reads within a 700 ms sampling window, without extending the
block. Each `lane_checks` phase records the listener's `outer_connections`,
`active_peers` and read attempts. No listener peer list is requested.

## Matched speed measurements

```bash
COUNTS='1 default 2 4' bash "$lab/matched.sh" "$out/speed" \
    "$baseline" "$candidate" both perf 100
for arm in default 2 4
do
    python3 -IB "$lab/compare.py" "$out/speed/1" "$out/speed/$arm" \
        --require-full --min-duration 8 --min-reps 3
done
```

`matched.sh` runs serially and rotates the arm order between repetitions. The default arms are 1, 2 and 4. Arm 1 uses the baseline with bundling off. The optional `default` arm uses the candidate with bundling off. Arms 2 and 4 use candidate bundles. Set `BBR=1` only for a separate congestion-control experiment. It requests `--bundle-bbr` on bundled arms and checks the algorithm on every socket at setup. The OS default stays unchanged.

The link adds 30 ms delay per direction with segmentation and receive offload disabled. A single outgoing netem queue per direction limits all lanes together to 100 Mbps and 1000 packets. Select 0 as the final argument for an unshaped link with a 12000 packet limit. Direct `run.sh` calls default to unshaped. The loss workload randomly discards 1% of IPv4 TCP packets longer than 52 bytes at the receiving outer interface in the tested direction after opening the application flows. Each trial draws fresh random loss.

`perf` runs clean and loss workloads in both directions with one and four TCP streams, for both modes. Each arm repeats each condition three times by default. To narrow a pilot use `fast` for downloads, select `common` or `hub` in place of `both`, or set `REPS`, `DURATION`, `LOADS`, `LOSS`, `STREAMS` or `DIRECTIONS`. Keep system load comparable. The runner records order and hashes, checks hashes between attempts and retains failures. The separate `matrix.sh` can run multiple concurrent trials and is useful for smoke and fault coverage.

The sender uses a random buffer per TCP stream with a stream identifier and current byte offset in each send buffer. The observer verifies lengths and SHA-256 through EOF on every stream. Goodput includes drain time. A separate 16-byte UDP challenge with a sequence number is echoed about every 50 ms. Percentiles describe successful replies. Missing, duplicate and reordered requests and replies are counted separately.

The comparison requires equal attempt counts, successful verified traffic, at least three repetitions per arm and at least eight seconds of offers by default. It flags any cell with lower candidate median goodput. `--require-full` additionally requires all 16 mode, workload, direction and stream combinations for every observed rate, duration and loss profile, including combinations absent from both directories. A positive loss percentage is required for the loss workload. A successful comparison is a TCP median screen. Missing UDP echoes are reported as totals separately for each arm, including any outstanding when the final drain ends. Echo percentiles include only received replies. Inspect individual rows for scatter, latency and changes in loss. Each run uses a single Python observer, which can constrain very fast workloads.

## Failure and recovery

```bash
REPS=1 bash "$lab/matched.sh" "$out/blocked" "$baseline" "$candidate" both blocked 100
JOBS=1 bash "$lab/matrix.sh" "$out/fault2" "$candidate" 2 faults
JOBS=1 bash "$lab/matrix.sh" "$out/fault4" "$candidate" 4 faults
python3 -IB "$lab/analyze_faults.py" "$out/blocked/2" "$out/blocked/4" \
    "$out/fault2" "$out/fault4"
```

The matched `blocked` plan tests every slot in both directions for 0.5, 3 and 15 seconds. `HOLDS` and `SLOTS` select subsets. Two TCP flows and an independent UDP echo are active before injection. Fault runs require verified TCP bytes, ordered and complete UDP echoes, evidence of pre-fault data on each bundled slot and continuity of the parent tunnel.

| Scenario | Injection |
| --- | --- |
| `drop` | Block the selected original TCP tuple. A replacement can start immediately. |
| `blocked` | Also block new SYN or SYN-ACK packets for the hold. Other established sockets remain available. |
| `rst`, `repeat`, `rotate` | Destroy the selected socket once, three times in a fixed slot or three times rotating slots. |
| `all` | Block every carrier tuple, including new connections. Add `--bidirectional` to stop both directions and require nonzero drop counts on both. |
| `tail` | Send one final UDP probe after blocking a tuple and stop subsequent application offers. Transport heartbeats and acknowledgments continue. |

`analyze_faults.py` reports a violation for an observed single-lane application gap of 500 ms or longer, sender exclusion observation over 500 ms, or any stream taking over 3000 ms to deliver after all-lane restoration. These conservative lab thresholds apply at 60 ms RTT with sufficient surviving capacity. Exit code 1 indicates violations or invalid attempts. Exit code 0 covers only measured gates. `--strict` also returns 2 for unresolved qualification claims. `--verbose` lists individual rows and untested blocked combinations.

The observer uses one monotonic clock. Timers start after injection and after removal. Detection is inferred from new sender suspect or down log entries for that slot and generation. It includes polling delay. The next mapped generation measures socket replacement. Gap vectors list bulk TCP, sparse TCP and UDP echo. `across_fault_ms` spans the last delivery before injection to the first after it. `cleared_to_delivery_ms` measures first delivery after removal. JSON null means no subsequent sample. Observer loop gaps and skipped UDP offer intervals remain visible and never excuse a failure.

Per-lane counters show aggregate payload publication in roughly 250 ms snapshots. A quiet tail delivery alone cannot prove the probe took the blocked lane. Separate instrumentation is needed for writer-task failures, graceful EOF, exact authenticated readiness and Hub fabric versus TUN completion.

## Complete outages

### First replacement attempts stay silent

`--stale-rejoin` exercises unmodified binaries with a full bidirectional
outage. It requires `iptables-restore` and two or four slots. Run separately
from lane snapshots and record tracing.

```bash
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 2 --file-bundle \
    --scenario all --bidirectional --direction down --rate 100 --stale-rejoin
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 4 --file-bundle \
    --scenario all --bidirectional --direction up --rate 100 --stale-rejoin
```

The first private filter transaction drops both directions of all original
tuples. It allows new TCP handshakes while withholding all subsequent
server segments. The observer requires both endpoints to retire every
original generation and simultaneously show the full set of replacement
TCP sockets as established. The server must have received client bytes
and sent a response. The client must have received no server payload.
This stalls TLS setup before the rejoin nonce exchange. It gives no
evidence about stalls inside that exchange.

As soon as those conditions hold, one filter transaction switches to
blocking only the pending tuples. Fresh connections are free to join.
The default three seconds is a ceiling for this first phase. Actual hold
duration is `events[0].cleared - events[0].active`. A trial fails if there
are extra or missing first SYNs, if any original or pending tuple has
zero drops in either direction, or if a slot fails to advance by at least
two generations to a fresh tuple. The pending tuple rules remain in
place through traffic drain. `events[0].stale.fresh_from_release_ms`
uses the instant before the release command as the clock origin.
Both TCP streams must deliver through their first post-command write
and the first post-command UDP request must return within 3000 ms.
`analyze_faults.py` reports these trials separately from fixed holds.

### Fixed holds

Use fresh directories for each run. Use `--common-outage` only on
a new paired two- or four-slot Common lab session. Omit this flag
to reproduce the original shorter deadlines. Hub uses its own plan.

```bash
mkdir "$out/all"
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 4 \
    --scenario all --bidirectional --direction down --fault-seconds 15 \
    --rate 100 --common-outage --timeline > "$out/all/common.json"
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 \
    --scenario all --bidirectional --direction up --fault-seconds 15 \
    --rate 100 --timeline > "$out/all/hub.json"
python3 -IB "$lab/analyze_faults.py" "$out/all"
```

The flag sets `runtime.lifetime.pong_timeout_micros`,
`runtime.streams.liveness.message_lifetime_micros` and
`transport.record_timeout_micros` to 25,000,000 on both Common
peers before establishment. The original five-second liveness and
ten-second TLS deadlines can expire before a 15-second outage ends.
This setting does not pause timers, change the session lease, extend
native custody or replace the 30-second bundle retention limit.

For `all`, require a newly offered write on each existing TCP socket
through its complete end offset and a new numbered UDP reply within
three seconds after clearing the rules. Earlier buffered bytes can
satisfy the separate first-read measurement only. The harness continues
offering traffic for at least eight seconds after recovery work and
checks each subsequent gap against 500 ms. See `events[0].fresh` for
offsets, sequence, times and remaining observation length. An unexpected
sibling exit, an extra replacement, a missing generation or lack of
progress after restoration can fail an otherwise byte-exact trial.
Run the analyzer even when the harness reports `ok`.

`udp_sockets` records application socket buffers and Linux drop
counters by inode. Optional `--probe-rcvbuf 212992` requests an enlarged
receive buffer on the UDP probes for diagnosis. Compare the effective
size and keep this override out of ordinary acceptance runs.
`--timeline` samples application progress, numeric bundle events and
Linux per-thread scheduling near 25 ms intervals. Each timeline row
contains start and end times in ms, progress, endpoint thread lists
and observed events. Each thread lists ID, start ticks, state, CPU
microseconds, runnable wait microseconds and timeslices. Sampling
gaps include observer delays. The trace cannot establish the precise
instant of a scheduler decision. Leave it off for speed comparisons.

## Optional record attribution

Use the numeric trace only for isolated single-fault diagnostics. It increases logging work and changes the Hub test TCP port selection. Keep it outside speed comparisons.

```bash
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 --rate 100 \
    --scenario blocked --slot 0 --direction down --fault-seconds 3 \
    --trace-records --trace-keepalive 1
python3 -B -m unittest tools.tls_bundle_lab.test_record_trace
```

`--trace-records` enables `LAB_BOND_METRICS=1` and `LAB_BOND_RECORD_TRACE=1` at both endpoints. It supports blocked, drop, rst, all and tail. Optional `--trace-keepalive` requests a Hub keepalive interval in seconds for short trials. The usual request is 15 seconds. An absent control record leaves control delivery unverified.

The Hub direct IPv4 single-channel job derives order buckets from the actual TCP and UDP socket pairs. TCP 0 carries bulk data, TCP 1 carries sparse requests, and the UDP bucket represents outgoing probes. The harness binds distinct TCP ports for each test flow. Legacy Common traces only supply a user class. Newer writers identify logical channels when both markers are present. The control tag groups independent control types. No tag identifies individual application writes, keepalive types or native receipts.

For the measured direction, `record_trace.flows` joins initial issue, any repair, first receiver arrival and reader consumption by sequence, slot and generation. The `verified` counts and `examples` require all four stages to land in the same phase by local log byte offsets. Injection and restoration transitions are excluded. A `victim_repair` sample shows a record initially offered to the targeted generation and subsequently sent over a different slot during the fault. The four phase labels cover issue, successful-copy dispatch, arrival and consumption. Check `anomalies`, `collisions`, per-phase coverage and `unverified` before attributing traffic. A successful application job alone does not imply trace coverage.

### Quiet final UDP record

The plain `tail` scenario blocks the original TCP tuple and allows replacement
connections. It remains a control. Use `--sustained-tail` with `--trace-records`
to also suppress new handshakes until rule removal. The lab counts original
tuple drops separately from handshake drops. Each trial offers one final
numbered UDP request after the cut. Both application TCP sockets must retain
their byte counts through drain. The original request must reach the receiver
and its exact echo must return before removal begins and within 500 ms of
the offer. No later outbound application writes are allowed. Transport
heartbeats, acknowledgments and protocol repairs remain active.

```bash
mkdir "$out/tails"
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 \
    --scenario tail --sustained-tail --trace-records --rate 100 \
    --slot 0 --direction down --fault-seconds 3 > "$out/tails/hub.json"
bash "$lab/run.sh" --bin "$candidate" --mode common --lanes 4 \
    --scenario tail --sustained-tail --trace-records --tail-drain --rate 100 \
    --slot 1 --direction up --fault-seconds 3 > "$out/tails/common.json"
python3 -IB "$lab/trace_summary.py" "$out/tails"
python3 -IB "$lab/analyze_faults.py" --require-tail-victim "$out/tails"
```

`--tail-drain` stops TCP offers 300 ms before the scheduled cut and requires
both receivers to have read all earlier TCP bytes before injection. This
separate workload leaves continuous TCP gaps across the cut unverified.
Numbered UDP offers follow the same schedule in both workloads.

`tail_probe` records offer, first request and first reply on the lab clock in
seconds. Log offsets bracket the offer and request at both endpoints. A
victim witness requires a unique initial issue on the targeted generation,
exactly one repair and first receipt via a pre-existing sibling inside this
bracket. Reader consumption must also occur during the cut. Both endpoints
must agree on the sibling generation before, during and after the hold.
The analyzer rejects collisions, incomplete ownership evidence, ambiguous
records and observations that cross phase boundaries.

* `unique_hub_udp` requires the direct IPv4 UDP bucket to contain exactly one
  issue per tiny probe and a single issue in this window.
* `unique_common_user` requires exactly one forward User issue in the window
  across **all** Common channels and User barriers. This is a timing
  association in the isolated workload. It cannot identify individual
  packets in a packed record or prove a separate native device receipt.
  `record_trace.tail` reports issue, arrival and consumption counts with
  up to eight candidate sequences for diagnosing ambiguous windows.

`--require-tail-victim` returns 1 on a measured failure or invalid input
and 2 when a supplied tail lacks a witness. Exit 0 covers only the measured
tail gates for those rows. A healthy initial route frequently leaves the
victim untested. Preserve every attempt and vary the slot or trace offset
in separate trials. Older tuple-only receipts cannot qualify for this count.

### Hub blocked-slot reader evidence

Use only saved single-slot Hub `blocked` JSON files with `--trace-records`.

```bash
python3 -IB "$lab/hub_attribution.py" --strict "$out"/hub-*.json
python3 -B -m unittest tools.tls_bundle_lab.test_hub_attribution
```

The analyzer checks the original application and fault gates, owner continuity, the injected port and generation, and both endpoints' slot snapshots. It reports evidence per input row. Exit 1 means an observed violation, a malformed file or a wrong workload. With `--strict`, exit 2 means evidence is incomplete. No attempt is removed for a poor result.

For each of the three user buckets, strict coverage requires a direct first receipt and reader consumption on the target before injection, on the same sibling generation before and during the fault, and on a newer target generation after clearance. A separate sample must show issue on the blocked generation during the fault and exactly one repair, first receipt and consumption via a pre-existing sibling during the fault. `route_witnesses` keeps one sequence and receiver ordinal pair per route and group, up to 16 routes per group. Direct samples exclude every sequence with a repair. Controls are reported separately and do not count toward user coverage.

Strict coverage also requires one ordered pair of distinct user buckets where a direct later sequence on a healthy slot reached consumption before first arrival of an earlier repaired sequence. The earlier issue may precede injection. `ordering.hub_passes` saves one example per observed pair. Older archives can supply one representative pair and weaker `receipt_path` and `sample_repaired` counts. Their phase totals combine direct and repaired copies, so these totals cannot satisfy the direct gate.

This evidence ends at the bundle reader. A tag names a 64-way bucket derived from the test tuple. The harness excludes collisions among its known sockets and bucket zero, but cannot exclude unrelated traffic in a bucket or distinguish a TCP payload from an ACK. A dispatch log cannot prove socket flush. Linking an application byte range or probe to native delivery would need per-frame identifiers on both sides of packing, fragmentation, repair, Hub forwarding and device writes. Common additionally needs a trace of learned MUX assignments and all frames in a Swift symbol. Neither timing nor a channel ID supplies that link.

## Daemon cost and combined evidence

```bash
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 --rate 100 \
    --scenario clean --streams 4 --cpu > "$out/hub-cpu.json"
python3 -IB "$lab/trace_summary.py" "$out/traces" "$out/hub-cpu.json"
```

`--cpu` samples both daemon thread groups from Linux `/proc/PID/stat` just before the workload clock starts and when the observer sees EOF on every inner TCP stream. This includes TCP drain. It excludes setup, the final 250 ms UDP grace interval and trace analysis. `daemon_cpu` contains user and system tick deltas and CPU seconds for each endpoint. `min_elapsed_s` and `max_elapsed_s` bound the wall-clock sampling interval across both daemons. Tick quantization applies separately to user and system time at `ticks_per_s`. These process totals exclude helper processes and may exceed elapsed seconds across cores. Use the same option on both arms for cost comparisons.

`trace_summary.py` accepts job files and directories recursively, deduplicating identical paths. It emits JSON and returns nonzero for unreadable or failed jobs. `owners` counts parent generation evidence, `missing` lists unobserved claims separately, and `workloads` groups successful measurements, separating CPU-enabled jobs and trace profiles. Missing evidence stays open even with exit code zero. A stable parent generation does not establish native delivery.

`trace_counts` pools successful jobs with unchanged parent generations and unambiguous traces by mode and scenario across directions and widths. Counts refer to jobs. `continuous_path` requires that the bucket or class had a receipt on both victim and sibling before injection, a sibling during the fault and a newer generation of the victim slot after recovery. `victim_repair_during` requires an actual copy of a victim record dispatched, received and consumed on a sibling during the fault. The latter is a separate claim. An observation gap can also reflect an idle control class. Check `analyze_faults.py` separately for application deadlines and per-job outcomes.

For traced fault trials, `--trace-offset-ms` adds 0 to 999 ms to the two-second
warmup. Sweep this offset to test a periodic control message at different
phases. A control record counts as repaired on a sibling only when its first
issue is on the selected slot and its repair, first receipt and consumption
are on the sibling during the fault. Merely sending a later keepalive on a
healthy socket is separate evidence.

## Common Swift tail witness

The ordinary trace can see more than one packet on a logical channel while
the last UDP request is in flight. Use this disposable instrumented build to
identify the exact packet. Never deploy the resulting binaries. The overlay
uses private copies only and generates a patch and source hashes. Keep the
ordinary release for performance measurements.

```bash
lab=tools/tls_bundle_lab
mkdir -p work
trial=$(mktemp -d "$PWD/work/swift-witness.XXXXXXXX")
python3 -IB "$lab/swift_probe.py" "$trial/src" >"$trial/build.json"
(
    cd "$trial/src" || exit 1
    export CARGO_TARGET_DIR="$trial/target"
    CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 \
        cargo build --locked --release -p l2tunneld -p l2tunnelctl
)
bin="$trial/target/release"
(cd "$bin" && sha256sum l2tunneld l2tunnelctl) >"$trial/hash"
mkdir "$trial/rows"
for offset in 17 149 377 61 193 317 441 565 689 813 937 9 139 263 387 511 635 759 883 1007
do
    for width in 2 4
    do
        for direction in down up
        do
            for ((slot=0; slot<width; slot++))
            do
                name="$trial/rows/common-$width-$direction-$slot-$offset"
                bash "$lab/run.sh" --mode common --file-bundle --bin "$bin" \
                    --lanes "$width" --direction "$direction" --slot "$slot" \
                    --scenario tail --fault-seconds 3 --trace-records --sustained-tail \
                    --trace-offset-ms "$offset" --rate 100 --cpu \
                    --swift-witness --swift-bracket >"$name.json" 2>"$name.err" || \
                    printf 'Failed trial %s\n' "$name" >&2
            done
        done
    done
done
python3 -IB "$lab/swift_grid.py" "$trial/rows" --hashes "$trial/hash"
python3 -IB "$lab/swift_grid.py" "$trial/rows" --hashes "$trial/hash" --bracket
```

This example runs the same cases serially. The recorded Linux campaigns
used disjoint CPU sets for the 12 trials at each offset. Use a fresh
directory and pass the same explicit `--offsets` to both checks for a
shorter schedule. Only the private witness allows offsets up to 1500 ms.
The checker requires both a confirmed victim recovery and a healthy
control on every route. Missing or invalid rows fail with code 1.
Unverified results and incomplete route coverage return 2.

* `--swift-witness` checks a synthetic IPv4 UDP challenge at admission,
  the packed byte interval, the first Swift source, and a digest matching
  that sealed packet to its physical issue. It then checks first receipt,
  direct authenticated acceptance, device commit before application
  observation, and one reader consumption before restoration. The sender
  and receiver retain the original parent. The fault must block a new
  join and the slot must rejoin afterward. A healthy first issue is a
  control, never a successful repair.
* `--swift-bracket` adds a second result. It requires a single identified
  attempt before the application receives the request and its matching
  successful commit after the attempt and before clearing the fault.
  Another CPU can observe a TUN packet before the write-side thread logs
  the commit. Report both outcomes. The second check accepts only an
  identical first result or a specifically identified late commit log.
  Neither result substitutes for the existing whole-window check.
* The verifier fails closed on ambiguous evidence including a record
  spanning sources, a Swift retry learned first or a changed generation.
  The independent offline checker verifies normalized receipts and
  rechecks coverage. It cannot reconstruct the temporary digest joins.
  No probe cookie, packet body or sealed-record digest is in the saved
  witness. Use only the disposable challenge and key material created by
  this lab. The markers and logging affect the timing of individual events.

## Optional 1500-byte routed endpoint

```bash
bash "$lab/run.sh" --bin "$candidate" --mode hub --lanes 2 --scenario clean \
    --streams 4 --direction down --mtu 8192 --rate 100 --routed-server --cpu
```

Use `--routed-server` to place the server-side inner application in a third disposable namespace. The tunnel endpoints retain the requested TUN MTU. Only the isolated server's TUN and private LAN veth forward IPv4, with no NAT. The LAN veth pair has MTU 1500 and TSO, GSO and GRO disabled. The original TUN ping remains a separate health check.

`namespace_ids` lists the router, client and LAN application namespaces in order. `lan.sender_mss` reports negotiated TCP send MSS at connection setup, and `lan.delta` reports both LAN veth counters through drain. Keep these jobs separate from direct endpoint tests. The comparison tool rejects mixed topologies.

## Common logical channels

```bash
for channels in 2 4; do
    bash "$lab/run.sh" --bin "$candidate" --mode common --common-channels "$channels" \
        --lanes 2 --rate 100 --scenario blocked --slot 0 --fault-seconds 3 \
        --direction down --trace-records --cpu > "$out/common-mux-$channels.json"
done
python3 -IB "$lab/trace_summary.py" "$out"/common-mux-*.json
```

`--common-channels` selects 1, 2 or 4 logical channels in both directions independently of `--lanes`. The default lab uses four channels, full-duplex Common v2 Swift, TUN DRR, system TCP, learned connection round robin and repair disabled. An explicit width changes only the two MUX widths and matching Swift widths of the private input fixture before `plan tune`. The harness then runs offline `inspect-common-transaction-plan` on both roles and compares the complete descriptor with the tuned plan. `common_profile` describes this validated input. Live delivery requires separate evidence.

`record_trace.scope=common_channels` requires `BOND_COMMON_CHANNELS 1` from both daemons. The report distinguishes zero-based `channel_N` from `control`, `user_barrier`, independent User `feedback` and global `fence`. An unclassified User record is a barrier across User channels and has no channel credit. Confirm the victim and sibling generations in each channel's `verified` counts. `unverified` lists channels and classes without a fully observed phase. A run with only IDs 0 and 1 observed gives no evidence for IDs 2 and 3. The learned mapping prevents a conclusion about which application stream used any channel. The standard fault load has two TCP flows and one UDP probe flow, so a four-channel configuration can leave channels idle. Older traces without the capability markers keep class-level scope even if the plan requested multiple channels. Do not pool explicit widths in matched comparisons.

## Reader order evidence

A successful application transfer can coexist with a shared stall. `record_trace.ordering` checks for direct evidence of progress on the measured direction. It joins the first receive and consumer notification by sequence and exact slot generation. The source must show a continuous issue sequence. Both endpoints must have recorded the target and healthy generations before injection. The comparison excludes intervening global fences, User barriers and unknown domains. It also excludes ambiguous record traces and legacy Common class-only data.

`eligible_victims` counts original data records issued on the blocked generation before or during the fault, then uniquely repaired, first received on a sibling and consumed during the fault. `later_channel` counts those victims where a higher sequence on a different data channel or Hub bucket was first received and consumed earlier. The later record must originate on an existing healthy sibling and require no repair. Both its issue and delivery must fall inside the active fault window. `later_control` and `later_feedback` count corresponding independent control and User feedback records. `before_repair_rx_*` further requires that the reader consumed the later record before the repaired copy first arrived. Each category credits each victim once. Categories may overlap. Examples contain sequence numbers, tags, routes and destination event ordinals, with at most one pair per category. The ordinals do not measure wall-clock time.

`same_channel_inversions` counts earlier issued data records consumed after at least one later record in the same chain. Controls and feedback have separate counters. The summary reports a failure on any such inversion. It also reports the number of jobs with witnesses alongside aggregate victim counts. Older JSON without event ordering is marked `not_recorded`. Insufficient generation evidence, missing receipts or absence of a uniquely repaired victim leave bypass unverified. A zero count cannot establish that a stall occurred. Reader order alone does not prove native TUN or application delivery.

## Additional Common channel coverage

```bash
bash "$lab/run.sh" --bin "$candidate" --mode common --common-channels 4 \
    --lanes 4 --rate 100 --scenario blocked --slot 0 --fault-seconds 3 \
    --direction down --trace-records --trace-extra-flows --cpu > "$out/more-tcp.json"
python3 -IB "$lab/analyze_faults.py" "$out/more-tcp.json"
python3 -IB "$lab/trace_summary.py" "$out/more-tcp.json"
```

`--trace-extra-flows` is a separate Common blocked diagnostic with a minimum 0.5 second hold. It adds four established sparse TCP sockets offering 256 bytes each every 25 ms. Each socket uses the original SHA-256, byte-count and EOF checks. The original TCP and UDP vectors retain their positions. `mbps` counts the original two TCP flows and `aggregate_tcp_mbps` counts all six, using elapsed time through drain of all sockets. `extra_tcp` reports verified bytes, positive read counts before, during and after injection, maximum consecutive read gap, gap across injection, and first delivery after injection and removal for each added socket. The fault analyzer checks the 500 ms bounds for these sockets and separates this load from the original matrix.

`BOND_COMMON_CHANNELS 1` only announces support for a tag. It gives no evidence of channel activity. Check `record_trace.flows.channel_N.verified` and the summary's `all_channels_continuous` count for the intended width under `extra_tcp`. Per-channel evidence requires actual issue, first receipt and consumption on the relevant generations. Extra sockets increase the opportunity for learned round robin to use each channel. They do not guarantee assignment, and the trace does not disclose which connection used any given channel.

## Whole Hub frames

Use `--stream-direct 1500` or `--stream-direct 9000` with a two- or
four-connection Direct Hub bundle. The latter also enables jumbo frames
within the negotiated device MTU. The harness verifies both enrollment
markers and saves `stream_direct_confirmed`. The marker shows permission
to select this path. Pacing and individual packet size can still cause
fragmentation. Keep the same endpoint MTU on all comparison arms.
Use `--routed-server` separately for real 1,500-byte LAN packets.

## Repair traffic

With `LAB_BOND_METRICS=1`, each parent periodically reports cumulative
outbound payload bytes admitted for repair. Each `BOND_COPIES` line
contains eight integers in this order.

* `retired`, `writer`, `silence`, `hole`, `retry` are disjoint dispatch
  reasons in priority order. Sum only these five for repair payload.
* `beyond_mask` counts offsets at least 64 from the cumulative peer cursor.
  `unflushed` counts outstanding physical flush debt. `young` counts
  records last dispatched less than 105 ms ago. These subsets overlap.

`repair_bytes` keeps the last complete sample per endpoint or null if
unavailable. The sample can trail the end of a run. Count a repeated
dispatch again. Keep parents and directions separate. These bytes exclude
framing and transport retransmissions. The counters cannot establish
whether a missing receipt was caused by packet loss or a delayed echo.

## Disposable worker fault build

`worker_probe.py` snapshots the current build sources and lab under a fresh directory below `work/`. It checks exact edit locations, inserts test-only Rust and Python diagnostics into that copy and saves `WORKER-ONLY.patch`. Use only this private binary with the matching copied wrapper. Never install it, publish it, or reuse it for throughput comparisons. The ordinary daemon and wrapper have no worker fault switches.

```bash
src="$PWD/work/worker-lab-source"
bin="$PWD/work/worker-lab-target"
python3 -IB tools/tls_bundle_lab/worker_probe.py "$src"
(cd "$src" && CARGO_TARGET_DIR="$bin" cargo build --locked --offline --release -p l2tunneld -p l2tunnelctl)
lab="$src/tools/tls_bundle_lab"
mkdir "$PWD/work/worker-lab-jobs"
for mode in common hub; do
    for injection in reader writer blocked eof; do
        bash "$lab/run.sh" --bin "$bin/release" --mode "$mode" --lanes 2 \
            --scenario worker --injection "$injection" --slot 0 --rate 100 --cpu \
            > "$PWD/work/worker-lab-jobs/$mode-$injection.json"
    done
done
python3 -IB "$lab/analyze_faults.py" work/worker-lab-jobs
```

Select `--direction up` to reverse the workload, and `--lanes 4 --slot 3` to test the last of four workers. The observer arms one generation once after warmup. `reader` panics before forwarding the first selected payload to the receiver scheduler. `writer` panics before the selected data batch enters TLS. `blocked` leaves the write future pending inside the existing timeout. `eof` shuts down the selected TLS writer before sending the chosen batch.
The test requires a peer read EOF on the same slot generation, repair of
the same sequence via a live sibling and one receiver consumption. A
sibling may flush before the peer observes EOF. Use
`trigger_to_peer_eof_ms` and `trigger_to_peer_consumed_ms` to distinguish
these events. No additional packet filters are needed. The original application checks, scheduler thresholds and generation replacement checks still apply.

`events[0].worker` binds the injected sequence to a repair on a pre-existing sibling generation. `armed_to_trigger_ms` separates the observer's trigger-file creation from the worker entering the hook. `trigger_to_flush_ms` ends immediately after successful TLS write and flush for that same sequence. `trigger_to_accept_ms` ends when the sender scheduler accepts the flush notification. These use Linux CLOCK_MONOTONIC in the same local time namespace. An inline writer may complete before the dispatch call returns. A flush proves local TLS handoff only. The application hashes and probe observations remain separate. Missing repair, acceptance, retirement or replacement evidence fails the job.

The generated Common worker harness accepts `--trace-extra-flows` to run
four additional checked 4,096-byte writes at 8 ms intervals per stream.
The original bulk connection, sparse TCP and UDP probes continue. The
worker interval runs from arming to observed replacement, with a finite
failure timeout. The measured repair clock starts at injection.
`concurrent_user` counts only later receipts on a different User track
and a previously live sibling before the failed sequence physically
flushes. Context 1027 is feedback. Channels below 1024 identify data.
An empty list provides no proof of concurrent service for that attempt.
Use a fresh target directory for each generated build. Verify binary
hashes before benchmarking and exclude every test-hook binary.

## Repeated failure of the same slot

Generate a private source copy and build both endpoints. Use new paths for each build. Keep these probes out of speed trials and releases.

```bash
src=$PWD/work/slot-lab-src
bin=$PWD/work/slot-lab-bin
out=$PWD/work/slot-lab-results
python3 -IB tools/tls_bundle_lab/slot_probe.py "$src"
(cd "$src" && CARGO_TARGET_DIR="$bin" cargo build --locked --offline --release -p l2tunneld -p l2tunnelctl)
mkdir "$out"
bash "$src/tools/tls_bundle_lab/run.sh" --bin "$bin/release" --mode common \
    --lanes 4 --scenario blocked --slot 0 --direction down --rate 100 \
    --fault-seconds 15 --cut-at-challenge --cpu > "$out/common-4-down-0.json"
python3 -IB tools/tls_bundle_lab/analyze_faults.py "$out"
```

Repeat for Hub, both directions and each slot at widths two and four. Use
3 to 15 seconds. The original tuple stays blocked and the client cuts
each replacement after a new TLS connection receives the server challenge,
before sending its proof. Omit `--cut-at-challenge` to suppress the
replacement dial instead. Four-lane runs also reset a sibling midway and
require it to carry traffic before release. Two-lane runs keep the sole
survivor. A first replacement which maps and then fails is a failed run.

`events[0].slot_hold` records monotonic nanoseconds and the decisions for
the same generation on both endpoints. Remap is a sampled observation.
`first_record.down` and `first_record.up` separately measure the first
new non-control sequence on that replacement. `release_ready_ms` ends
when the outbound slot demonstrates echo readiness. `ready_rx_ms` ends
at receiver admission. `ready_consumed_ms` ends at reader consumption.
`release_consumed_ms` includes reconnect time. These markers stop short
of a device write, Hub forwarding or external application delivery.

## Repair timing

Use the generated runner and a single Linux monotonic clock domain. Use
only the clean and loss scenarios with two or four lanes. The private
runner enables record tracing internally and rejects `--trace-records`.

```bash
src=$PWD/work/repair-lab-src
bin=$PWD/work/repair-lab-bin
out=$PWD/work/repair-lab-result
python3 -IB tools/tls_bundle_lab/repair_probe.py "$src"
(cd "$src" && CARGO_TARGET_DIR="$bin" cargo build --locked --offline --release -p l2tunneld -p l2tunnelctl)
mkdir "$out"
bash "$src/tools/tls_bundle_lab/run.sh" --bin "$bin/release" --mode hub \
    --lanes 4 --scenario loss --rate 100 --streams 4 --duration 8 \
    --loss 1 --direction down --bundle-bbr --stream-direct 9000 \
    > "$out/result.json" 2> "$out/events"
python3 -IB tools/tls_bundle_lab/repair_probe.py --split "$out"
python3 -IB tools/tls_bundle_lab/repair_audit.py "$out"
```

Split unprivileged after exit. Only numeric trace markers enter the new
server `0` and client `1` files. The auditor rejects invalid runs with
exit status 1. Add `--strict` for status 2 on incomplete attribution.
It counts repair payload, separately for each direction. First observation
is at receiver scheduler insertion, including duplicate arrivals.
`observed_in_queue` covers observations between dispatch attempt and
pre-stage timestamps. Actual queue residency and the physical arrival
order are unknown. Published sender retirement before staging is an
overlapping count. Missing retirement evidence is recorded separately.

## Hub keepalive and native device witnesses

These are two independent disposable Linux labs. Use the regular isolation
prerequisites and a fresh snapshot and Cargo target directory per probe.
Cargo can otherwise reuse another copy's executable when source timestamps
predate the last build. The markers are only in the copied sources. Keep
these binaries out of deployment and speed comparisons.

From the workspace root, set `trial` to a fresh path beneath `work/`. The
following example traces a server keepalive during a downstream cut.

```bash
trial="$PWD/work/heartbeat-$(date +%s)"
python3 -IB tools/tls_bundle_lab/keepalive_probe.py "$trial"
(
  cd "$trial" || exit 1
  CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked -p l2tunneld -p l2tunnelctl
  grep -aq 'KA_TX ' target/release/l2tunneld && grep -aq 'KA_RX ' target/release/l2tunneld || exit 1
  mkdir receipts
  bash tools/tls_bundle_lab/run.sh --bin "$PWD/target/release" --file-bundle \
    --mode hub --lanes 2 --slot 0 --direction down --scenario blocked \
    --rate 100 --fault-seconds 3 --trace-records --trace-keepalive 1 \
    --trace-offset-ms 800 >receipts/slot0.json
)
python3 -IB tools/tls_bundle_lab/keepalive_probe.py --audit "$trial/receipts"
```

Use the other slots, direction and width four as separate cases. Change the
offset and filename to vary the alignment of the keepalive with the cut.
The audit returns 1 for invalid evidence or a changed verdict and 2 for a
missing witness in an observed group. Check the group list against the
intended matrix separately. `keepalive_proof` retains numeric rows and
trace cuts. A positive witness joins the exact issued Ping, one repair on
an original sibling, first receipt, consumption and authenticated handling,
then the echoed timestamp and reply through the initiating endpoint's
handler. Timing uses the sender clock through the reply receive batch.
The 500 ms round-trip check does not measure 50 ms continuous control service.
A healthy original assignment gives no evidence of migration.

For the device test, generate a **different** fresh path with
`python3 -IB tools/tls_bundle_lab/device_probe.py "$trial"`, build the same
two programs there and check for `LAB_DEVICE_CHALLENGE` in that daemon.
From the new snapshot run the following command.

```bash
bash tools/tls_bundle_lab/run.sh --bin "$PWD/target/release" --file-bundle \
  --mode hub --lanes 2 --slot 0 --direction down --scenario tail \
  --rate 100 --fault-seconds 3 --trace-records --sustained-tail \
  --trace-offset-ms 149 --device-witness >device-slot0.json
```

`hub_device.status` distinguishes `proven` victim migration, `healthy`
sibling controls, `unverified` and `invalid`. The application must receive
the exact whole Direct IPv4 UDP marker, with the matching native write
already reported. A delayed log can withhold credit. This covers the Hub
per-peer TUN on upload and client TUN on download in the two-endpoint lab.
It does not cover traffic forwarded between clients, fragmented markers,
restarts or durable protocol acknowledgments. The isolated run exports
only the verdict and numeric identifiers. The temporary raw matching
evidence is discarded during cleanup.

## Client-to-client forwarding through the Hub

Use a Linux host with the same namespace and TUN prerequisites as `run.sh`.
`forward.sh` creates three namespaces, two independent TLS bundles and a
shared-TUN Hub with explicit userspace hairpin routing. The Hub must report
kernel IPv4 forwarding disabled. Both links have a 60 ms outer RTT and
100 Mbps per direction. The two-hop inner RTT is about 120 ms before queues.
The examples run only inside the private lab.

```bash
bash tools/tls_bundle_lab/forward.sh --bin "$PWD/target/release" \
  --lanes 2 --leg down --slot 0 --seconds 3 --stream
```

`up` blocks the origin-to-Hub direction. `down` blocks Hub-to-destination.
The receiver filters the selected TCP tuple and new handshakes on that leg.
The other client and sibling tuples remain unfiltered. The stream scenario
uses one established TCP socket at about 8 Mbps and a numbered UDP datagram
every 50 ms. It checks independent TCP hashes and lengths, UDP order, maximum
gaps, progress during the hold and parent lifetime. The harness records
process-loop gaps separately. This is a continuity test. Use the matched
speed runs to measure throughput.

For a packet-level proof, build only in a fresh disposable copy. The
instrumentation and refusal hook must never be deployed.

```bash
trial=$(mktemp -d "$PWD/work/hairpin.XXXXXXXX")
python3 -IB tools/tls_bundle_lab/forward_probe.py "$trial/src" >"$trial/sources.json"
(cd "$trial/src" && CARGO_TARGET_DIR="$trial/target" cargo build --release \
   --locked --offline -p l2tunnelctl -p l2tunneld)
mkdir "$trial/clear" "$trial/refuse"
bash tools/tls_bundle_lab/forward.sh --bin "$trial/target/release" --witness \
  --lanes 2 --leg up --slot 0 --warm 1 --seconds 3 >"$trial/clear/up0.json"
bash tools/tls_bundle_lab/forward.sh --bin "$trial/target/release" --witness \
  --lanes 2 --leg up --slot 0 --warm 1 --seconds 3 --refuse >"$trial/refuse/up0.json"
```

Each proof follows a unique 16-byte application payload and the SHA-256 of
its entire IPv4 packet. Record numbers are local to each session. The source
must use the selected slot before the cut. The quiet packet must be issued
to the blocked writer and first received on another slot. The Hub must
dequeue it from the current member, select the expected other peer and
successfully enqueue it. The destination must open the record, write the
packet to its TUN and receive it in the application exactly once within
500 ms during the hold. There is no later application send until after
restoration. The injection option refuses just the selected write once,
before touching the real device. The proof then needs a real successful
write. Late originals give no extra credit.

Registration and usable rejoin are separate. Long holds require matching
replacement generations and TCP ports on both ends. A 0.5 s hold may keep
the original generation. After a deliberate 1.8 s silence following rule
removal, the same UDP socket must demonstrate delivery on the restored
slot and a sibling. `paths.useful_ms` includes this silence and bounds the
time to observed use from above. It cannot measure earliest readiness.

Vary `--warm` to change the starting slot. Keep every attempt in its
own JSON file. `nonvictim` means the quiet packet originally chose a
healthy lane. It contributes no migration proof. Repeat all slots for
widths 2 and 4 and both legs, with 0.5, 3 and 15 s holds at MTU 1500.
Use 3 s for the refusal matrix. Each directory must contain one build.
The two example rows alone should return incomplete coverage.

```bash
python3 -IB tools/tls_bundle_lab/forward_audit.py --matrix clear "$trial/clear"
python3 -IB tools/tls_bundle_lab/forward_audit.py --matrix refuse "$trial/refuse"
```

Exit status 1 indicates invalid evidence, 2 incomplete coverage, and 0 a
verified victim in every required group. Without `--matrix`, the audit
checks only represented groups. These diagnostic records provide local
evidence. They do not change the transport ACK boundary, enforce durable
end-to-end delivery or identify which encrypted TCP segment the filter dropped.
