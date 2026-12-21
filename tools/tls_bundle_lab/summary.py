"""Parse the completed rows without dropping failed or incomplete runs."""

import json
import statistics
import sys
from pathlib import Path
from collections import defaultdict

if __package__:
    from . import analyze_faults
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import analyze_faults


def record(p, groups):
    row = json.loads(p.read_bytes())
    scenario = row["scenario"]
    issues = []
    if scenario in analyze_faults.EVENTS or scenario == "worker":
        if row["lanes"] in (2, 4):
            issues, pending, _ = analyze_faults.assess(row)
            if scenario == "worker" and scenario not in analyze_faults.EVENTS:
                pending.add("worker-specific proof requires the generated analyzer")
            if pending:
                print("UNVERIFIED", p.name, ", ".join(sorted(pending)))
            if scenario == "tail":
                proof = analyze_faults.tail_credit(row, issues, pending)
                print("TAIL", p.name, proof or "UNVERIFIED")
        elif row["lanes"] != 1:
            raise ValueError("invalid lane count")
    elif scenario not in {"clean", "loss", "smoke"}:
        raise ValueError("unknown scenario")

    if not row["ok"] or any(row["disconnects"]):
        print("ERROR", p.name, row.get("error", "disconnect"), row.get("errors", ""))
        return 1
    if scenario in {"clean", "loss"}:
        sample = row["mbps"], row["udp"]["p99_ms"], max(row["max_gap_ms"][:-1])
        if not all(analyze_faults.duration(value) for value in sample):
            raise ValueError("invalid speed sample")
        groups[(row["mode"], scenario, row["direction"], row["streams"])].append(sample)
    elif scenario != "smoke":
        print(
            p.stem,
            row["max_gap_ms"],
            row["udp"],
            row["queue_peaks"],
            [
                round(1000 * (e["replacement"] - e["active"]))
                if "replacement" in e
                else "-"
                for e in row["events"]
            ],
        )
    if issues:
        print("ERROR", p.name, ", ".join(issues))
        return 1
    return 0


def summarize(path):
    groups = defaultdict(list)
    failures = 0
    total = 0
    for p in sorted(path.glob("*.json")):
        total += 1
        try:
            failures += record(p, groups)
        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
            AttributeError,
            IndexError,
        ) as exc:
            print(
                "ERROR",
                p.name,
                "no result" if isinstance(exc, json.JSONDecodeError) else str(exc),
            )
            failures += 1
    print(
        "mode scenario direction streams n median_mbps median_P99_echo_ms peak_tcp_gap_ms"
    )
    for key, rows in sorted(groups.items()):
        rates, echoes, gaps = zip(*rows)
        print(
            *key,
            len(rows),
            statistics.median(rates),
            statistics.median(echoes),
            max(gaps),
        )
    print("ran", total, "failures", failures)
    return int(failures != 0 or not total)


if __name__ == "__main__":
    sys.exit(summarize(Path(sys.argv[1])))
