"""Trace Hub keepalive migration only in a fresh, disposable lab copy.

Generate with keepalive_probe.py work/<new-dir>. Use that copy's run.sh
with --mode hub --file-bundle --scenario blocked --trace-records
--trace-keepalive 1. Audit saved JSON with keepalive_probe.py --audit DIR.
No keys, control bodies, session identifiers or non-keepalive data are saved.
"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab import analyze_faults, private_source, record_trace
else:
    from . import analyze_faults, private_source, record_trace


def scheduler(src):
    anchor = (
        '                    eprintln!("BOND_ISSUE {seq} {i} {} {context}", key.1);\n'
    )
    return private_source.replace(
        src,
        anchor,
        anchor
        + """
                    // Private Direct + outer-only lab. Never interpret a
                    // data record or a protected inner frame as a control.
                    use l2tunnel_hub::control::{HubControlMsg, TAG_CONTROL};
                    if r.order == Order::Control
                        && let Some((prefix, frame)) = r.bytes.split_at_checked(4)
                        && prefix == (frame.len() as u32).to_be_bytes()
                        && let Some((&TAG_CONTROL, body)) = frame.split_first()
                    {
                        match HubControlMsg::decode(body) {
                            Some(HubControlMsg::KeepalivePing { seq: id, tx_micros: t }) =>
                                eprintln!("KA_TX {seq} 1 {id} {t}"),
                            Some(HubControlMsg::KeepalivePong { seq: id, echo_tx_micros: t }) =>
                                eprintln!("KA_TX {seq} 2 {id} {t}"),
                            _ => {}
                        }
                    }
""",
    )


def pipeline(src):
    # Existing TAG_CONTROL handling already required authentication and decoding.
    # The handler records a ping after queue_control returns. Only a matched
    # Pong on the reverse path establishes that it was successfully issued.
    src = private_source.replace(
        src,
        """                    echo_tx_micros: tx_micros,
                });
            }
            HubControlMsg::KeepalivePong { echo_tx_micros, .. } => {""",
        """                    echo_tx_micros: tx_micros,
                });
                if std::env::var_os("LAB_BOND_RECORD_TRACE").as_deref()
                    == Some(std::ffi::OsStr::new("1"))
                {
                    eprintln!("KA_RX 1 {seq} {tx_micros} {now_micros}");
                }
            }
            HubControlMsg::KeepalivePong { seq, echo_tx_micros } => {""",
    )
    anchor = "                    (self.metrics.rtt_micros * 7 + rtt) / 8\n                };\n"
    return private_source.replace(
        src,
        anchor,
        anchor
        + """                if std::env::var_os("LAB_BOND_RECORD_TRACE").as_deref()
                    == Some(std::ffi::OsStr::new("1"))
                {
                    eprintln!("KA_RX 2 {seq} {echo_tx_micros} {now_micros}");
                }
""",
    )


def runner(src):
    anchor = '            if o.swift_witness and results.get("ok"):\n'
    return private_source.replace(
        src,
        anchor,
        """            if o.mode == "hub" and o.trace_records and o.trace_keepalive:
                from tls_bundle_lab import keepalive_probe
                receipt = json.loads(json.dumps(results))
                results["keepalive_proof"] = keepalive_probe.evaluate(d, receipt)
"""
        + anchor,
    )


TRANSFORMS = {
    "crates/l2tunnel-runtime/src/bundle/scheduler.rs": scheduler,
    "crates/l2tunnel-runtime/src/hub/session_pipeline.rs": pipeline,
    "tools/tls_bundle_lab/run.py": runner,
}

LENGTH = dict(KA_TX=4, KA_RX=4, BOND_ISSUE=4, BOND_REPAIR=3, BOND_RX=3, BOND_CONSUMED=1)
LIMIT = 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def cuts(row, end):
    (event,) = row["events"]
    points = [
        row["trace_start"],
        *(
            event["trace_" + phase]
            for phase in ("before", "active", "restoring", "cleared")
        ),
        end,
    ]
    for pair in points:
        require(
            len(pair) == 2 and all(type(i) is int and i >= 0 for i in pair), "offsets"
        )
    both = list(zip(*points, strict=True))
    for times in both:
        require(
            sorted(times) == list(times) and times[2] < times[3], "fault boundaries"
        )
    return both


def capture(directory, bounds):
    # First locate the small set of keepalive record IDs. Never export bulk
    # logs. Raw rows are [node, start_offset, end_offset, marker, ...numbers].
    rows, ids = [], set()
    for node, times in enumerate(bounds):
        with (directory / str(node)).open("rb") as stream:
            pos = 0
            for line in stream:
                left, pos = pos, pos + len(line)
                if left >= times[-1]:
                    break
                if not line.startswith(b"KA_"):
                    continue
                require(pos <= times[-1] and line.endswith(b"\n"), "partial marker")
                name, *fields = line.split()
                require(name in (b"KA_TX", b"KA_RX") and len(fields) == 4, "marker")
                require(
                    all(v.isdigit() and len(v) <= 20 for v in fields), "numeric marker"
                )
                values = list(map(int, fields))
                if name == b"KA_TX":
                    ids.add((node, values[0]))
                rows.append([node, left, pos, name.decode(), *values])
                require(len(rows) <= LIMIT, "too many markers")
    anomalies = Counter()
    for node, times in enumerate(bounds):
        for kind, fields, _, left, right in record_trace.events(
            directory / str(node), times, anomalies
        ):
            sender = node if kind in (b"BOND_ISSUE", b"BOND_REPAIR") else 1 - node
            if (sender, fields[0]) in ids:
                rows.append([node, left, right, kind.decode(), *fields])
                require(len(rows) <= LIMIT, "too many record events")
    require(not anomalies, "malformed bundle trace")
    return sorted(rows)


def classify(row, end, rows):
    """Replay the proof using only the numeric rows retained in the result."""
    require(
        row["mode"] == "hub"
        and row["scenario"] == "blocked"
        and row["lanes"] in (2, 4)
        and row["direction"] in ("up", "down")
        and row["file_bundle"] is True
        and row["trace_records"] is True
        and row["trace_keepalive"] == 1
        and row["trace_tags"]["control"] == 1024,
        "requires a traced Hub file bundle and one-second keepalives",
    )
    trace = row["record_trace"]
    require(
        trace["scope"] == "direct_ipv4_bucket"
        and not trace["anomalies"]
        and not trace["collisions"]
        and trace["ordering"]["status"] == "observed"
        and all(
            trace["ordering"][f"same_{kind}_inversions"] == 0
            for kind in ("channel", "control", "feedback")
        )
        and row["parent_generations"] == [1, 1]
        and row["disconnects"] == [0, 0]
        and row["parent_reconnected"] is False,
        "ambiguous trace or parent",
    )
    issues, pending, _ = analyze_faults.assess(row)
    require(not issues, "fault acceptance failed")
    bounds = cuts(row, end)
    (event,) = row["events"]
    target = event["slot"], event["epoch"]
    a, b = event["slots_before"]
    initial = {(int(k), v[0]) for k, v in a.items() if k in b and b[k][0] == v[0]}
    require(
        {i for i, _ in initial} == set(range(row["lanes"]))
        and target in initial
        and target[0] == row["slot"],
        "unconfirmed pre-cut generations",
    )
    # The same keepalive number may occur on both endpoints. Bind it to
    # the originating role and timestamp. Never subtract opposite clocks.
    tx, rx, records = {}, {}, {}
    activity = defaultdict(lambda: defaultdict(list))
    last = [0, 0]
    require(len(rows) <= LIMIT, "evidence too large")
    for node, lo, hi, kind, *values in rows:
        require(
            type(node) is int
            and node in (0, 1)
            and kind in LENGTH
            and len(values) == LENGTH[kind]
            and all(type(i) is int and 0 <= i < 2**64 for i in (lo, hi, *values))
            and last[node] <= lo < hi <= end[node],
            "invalid numeric evidence",
        )
        last[node] = hi
        current = bounds[node][2] <= lo and hi <= bounds[node][3]
        if kind in ("KA_TX", "KA_RX"):
            outbound = kind == "KA_TX"
            opcode, serial, timestamp = values[1:] if outbound else values[:3]
            require(opcode in (1, 2) and serial > 0, "unknown keepalive")
            sender = node if outbound else 1 - node
            key = (sender, opcode, serial)
            table = tx if outbound else rx
            require(key not in table, "duplicate keepalive issue or handler")
            table[key] = (timestamp, values[0] if outbound else values[3], lo, current)
            if outbound:
                record = (node, values[0])
                require(record not in records, "ambiguous logical sequence")
                records[record] = key
        else:
            sender = node if kind in ("BOND_ISSUE", "BOND_REPAIR") else 1 - node
            activity[sender, values[0]][kind].append((tuple(values[1:]), lo, current))
    require(
        tx and rx and set(records) == set(activity), "missing probe or record markers"
    )
    for key, (stamp, _, _, _) in rx.items():
        require(key in tx and tx[key][0] == stamp, "unmatched handler")
    paths = {}
    for record, key in records.items():
        log = activity[record]
        require(len(log["BOND_ISSUE"]) == 1, "missing or duplicate issue")
        (slot, epoch, tag), issued, active = log["BOND_ISSUE"][0]
        require(tag == 1024 and issued < tx[key][2], "wrong control identity")
        receipts, reads = log["BOND_RX"], log["BOND_CONSUMED"]
        require(len(reads) <= 1, "duplicate reader consumption")
        origin = slot, epoch
        repairs = log["BOND_REPAIR"]
        dispatched = Counter([origin, *(x[0] for x in repairs)])
        require(
            Counter(x[0] for x in receipts) <= dispatched,
            "receipt without a matching transmission",
        )
        if not active or not tx[key][3]:
            continue
        require(key in rx and receipts and reads, "incomplete active keepalive")
        via, arrival, received = receipts[0]
        require(
            arrival < reads[0][1] and arrival < rx[key][2], "impossible receive order"
        )
        if not (received and reads[0][2] and rx[key][3] and len(repairs) <= 1):
            continue
        # A late copy on the original socket is harmless, but never count it
        # as first delivery or accept two indistinguishable repairs.
        if repairs:
            route, sent, repaired = repairs[0]
            if not (repaired and sent > tx[key][2] and route == via):
                continue
        if origin in initial and via in initial:
            paths[key] = (origin, via, len(repairs), issued, arrival)
    source = int(row["direction"] == "up")
    witnesses = []
    for ping, (origin, via, count, _, _) in paths.items():
        if (
            ping[:2] != (source, 1)
            or origin != target
            or via[0] == target[0]
            or count != 1
        ):
            continue
        pong = (1 - source, 2, ping[2])
        if pong not in paths:
            continue
        _, reply, _, sent, arrived = paths[pong]
        stamp = tx[ping][0]
        require(tx[pong][0] == stamp, "wrong echoed timestamp")
        require(rx[ping][2] < sent and tx[ping][2] < arrived, "reply predates request")
        elapsed = rx[pong][1] - stamp
        require(0 < elapsed < 1000 * analyze_faults.GAP_MS, "keepalive RTT deadline")
        witnesses.append(
            dict(
                serial=ping[2],
                ping_record=tx[ping][1],
                pong_record=tx[pong][1],
                origin=list(origin),
                via=list(via),
                reply=list(reply),
                rtt_us=elapsed,
            )
        )
    if pending:
        return dict(status="unverified", missing=sorted(pending))
    return dict(status="verified" if witnesses else "unverified", witnesses=witnesses)


def evaluate(directory, row):
    proof = {}
    try:
        proof["end"] = record_trace.offsets(directory)
        proof["rows"] = capture(directory, cuts(row, proof["end"]))
        proof.update(classify(row, **proof))
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OSError,
    ) as error:
        proof.update(status="invalid", error=str(error)[:100])
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    if not args.audit:
        private_source.generate(args.directory, TRANSFORMS, "keepalive-trace.patch")
        return 0
    groups = Counter()
    failures = []
    for path in sorted(args.directory.glob("*.json")):
        try:
            row = json.loads(path.read_text())
            proof = row["keepalive_proof"]
            result = classify(row, proof["end"], proof["rows"])
            require(
                proof == dict(result, end=proof["end"], rows=proof["rows"]),
                "stale verdict",
            )
            group = f"{row['lanes']}/{row['direction']}/{row['slot']}/{row['fault_seconds']}"
            groups[group] += int(result["status"] == "verified")
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            OSError,
        ) as error:
            failures.append([path.name, str(error)[:100]])
    print(json.dumps(dict(verified_per_group=groups, invalid=failures)))
    return 1 if failures else 0 if groups and all(groups.values()) else 2


if __name__ == "__main__":
    sys.exit(main())
