# Actual Python CompactARQ Event Oracle

Deterministic parity fixture comparing the maintained Python simulator's
CompactARQ state machines against the Rust `CompactRepeat` implementation in
`l2tunnel-recovery`.

## Regenerate & Verify

Run from the repository root:

```sh
python3 tools/generate_compact_arq_events.py
python3 tools/generate_compact_arq_events.py --check
```

- The generator refuses any change to the six simulator source hashes pinned in
  `source-pins.json`.
- It writes `python-events.json` in this directory and the Rust literal table
  at `src/arq/compact/python_events.rs` (with a scoped `#[rustfmt::skip]`
  attribute; the importing line follows normal `rustfmt` order).
- `--check` reconstructs all events and compares both files byte-for-byte
  without overwriting them. There is no dependency on any ignored `work/`
  directory.

## Oracle Construction

The generator imports the maintained `CompactARQTransport`,
`FirstFlightARQTransport`, `BoundedGapARQTransport`, and `CompactSimulation`
classes and invokes their actual source admission/flush, receipt, feedback,
timeout, and generation-checked feedback timer methods directly:

- `Simulation.send` is retained; only each instance's `Link.finish` receives an
  explicit serialization finish.
- Send callbacks are delivered at explicit arrival times; network departure
  callbacks, unrelated TCP production/timers, and `Simulation.run` are not
  executed.
- No estimator, RTO, feedback qualification, or fast-retry formula is copied
  into the oracle.

## Trace Coverage

The five traces comprise 99 explicit events and 68 actual protocol outputs:

1. Receiver-delay subtraction, naturally reordered stale feedback with a newer
   echo, and an actual timeout retry supplying an unambiguous new RTT sample.
2. Ordinary guarded recovery before and after its actual guard.
3. First-flight acceleration and the original guard on a later attempt.
4. Duplicate receipt resetting three ordinary reports and a rotating bitmap.
5. Bounded-gap spacing measured from any ordinary feedback, advancing missing
   prefixes, and cancelled original timers.

## Modeled Geometry & Qualification Scope

- Python's modeled MTU is 128 bytes and its explicit modeled authentication
  cost is 75 bytes, leaving one bitmap byte after its modeled 52-byte feedback
  header. This is a small deterministic oracle geometry (`75` is not a Rust
  crypto/tag selection).
- Modeled requested IP sizes are recorded as modeled inputs, not Rust v2
  encoded wire sizes. Python models source lengths; the Rust consumer carries
  opaque four-byte payloads of the same length, verifies their identity, and
  separately encodes/parses the selected 52/76-byte Rust v2 format. No Python
  byte encoder or cross-format byte parity is invented.
- The consuming Rust test uses actual `CompactRepeat` sender/receiver owners
  and source output tokens confirmed at recorded physical acceptance times,
  checking flights, cumulative base, unsampled history, RTT state, output
  counts, feedback fields, repeat count, cursor, deadlines, and retained
  capacities.
- Binary64 event times are exported once to nearest nanoseconds; comparisons
  allow at most 1 ns for sum-then-quantize versus summed `Duration` values.
- This finite oracle does not qualify runtime selection, authenticated
  installation, native delivery, performance, all pressure/failure dimensions,
  or complete mode parity.
