"""Audit single blocked-slot Hub receipts at bucket and reader granularity only."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

if __package__:
    from . import analyze_faults, trace_summary
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import analyze_faults
    import trace_summary


DATA = ("tcp_0", "tcp_1", "udp")


def agreed(event, phase):
    sides = event.get("slots_" + phase, [])
    if len(sides) != 2:
        return set()
    a, b = [{(int(k), v[0]) for k, v in side.items()} for side in sides]
    return a & b


def witnesses(info, group, target):
    """First consumed copies only, with a single possible physical dispatch."""
    repair = group.startswith("repair_")
    issue = group.removeprefix("repair_")
    final = "during" if repair else issue
    paths = set(trace_summary.paths(info, final))
    for key, example in info.get("route_witnesses", {}).get(group, {}).items():
        via = tuple(example["via"])
        rx, consumed = example["rx_consumed"]
        if (
            key == f"{via[0]}/{via[1]}"
            and example["seq"] >= 0
            and tuple(example["origin"]) == (target if repair else via)
            and example["repairs"] == int(repair)
            and list(example["phases"]) == [issue, final, final, final]
            and 0 <= rx < consumed
            and (issue != final or via in paths)
        ):
            yield via


def coverage(info, target, siblings, replacements):
    before, during, after = (
        set(trace_summary.paths(info, p)) for p in ("before", "during", "after")
    )
    # Pre-witness summaries can include a repair in a verified count.
    arrival = bool(
        target in before and before & during & siblings and after & replacements
    )
    sample = info.get("victim_repair") or {}
    repaired = bool(
        sample
        and sample["seq"] >= 0
        and tuple(sample["origin"]) == target
        and tuple(sample["via"]) in siblings
        and sample["phases"][0] in ("before", "during")
        and list(sample["phases"][1:]) == ["during"] * 3
    )
    direct_before, direct_during, direct_after, repair = (
        set(witnesses(info, p, target))
        for p in ("before", "during", "after", "repair_during")
    )
    return dict(
        receipt_path=arrival,
        sample_repaired=repaired,
        direct_before_target=target in direct_before,
        direct_stable_sibling=bool(direct_before & direct_during & siblings),
        direct_replacement=bool(direct_after & replacements),
        unique_repair_during=bool(repair & siblings),
    )


def passes(order, labels, target, siblings):
    """Validate same-receiver ordinal inequalities, never compare daemon clocks."""
    examples = list(order.get("hub_passes", {}).values())
    if first := order["examples"].get("channel"):
        examples.append(first)
    for pair in examples:
        victim, later = pair["tags"]
        vr, vc = pair["victim_rx_consumed"]
        hr, hc = pair["later_rx_consumed"]
        if (
            victim in labels
            and later in labels
            and victim != later
            and 0 <= pair["victim"] < pair["later"]
            and tuple(pair["origin"]) == target
            and tuple(pair["repaired_via"]) in siblings
            and tuple(pair["healthy_via"]) in siblings
            and pair["before_repair_rx"] is True
            and 0 <= hr < hc < vr < vc
        ):
            yield labels[victim] + ">" + labels[later]


def bucket_evidence(row, issues, missing):
    if row["mode"] != "hub" or row["scenario"] != "blocked":
        raise ValueError("requires Hub single blocked-slot traces")
    if trace_summary.owner(row) != "same_generation":
        missing.add("owner")
        return {}
    trace = row.get("record_trace", {})
    if trace.get("scope") != "direct_ipv4_bucket" or not row.get("trace_records"):
        missing.add("direct_ipv4_bucket")
        return {}
    order = trace["ordering"]
    labels = {row["trace_tags"][name]: name for name in DATA}
    if (
        len(labels) != len(DATA)
        or any(not 0 < tag < 64 for tag in labels)
        or trace["collisions"]
        or trace["anomalies"]
        or order.get("status") != "observed"
    ):
        missing.add("unambiguous buckets and ordering")
        return {}
    if order["same_channel_inversions"] or order["same_control_inversions"]:
        issues.append("same-context inversion")
        return {}
    (event,) = row["events"]
    target = event["slot"], event["epoch"]
    before = agreed(event, "before")
    if (
        row["slot"] != target[0]
        or row["ports"][str(target[0])] != [target[1], event["port"]]
        or target not in before
    ):
        missing.add("target generation")
        return {}
    siblings = {
        lane for lane in before & agreed(event, "during") if lane[0] != target[0]
    }
    replacements = {
        lane
        for lane in agreed(event, "after")
        if lane[0] == target[0] and lane[1] > target[1]
    }
    result = {}
    for name in (*DATA, "control"):
        flags = coverage(trace["flows"][name], target, siblings, replacements)
        for key, value in flags.items():
            if value:
                result[name + "/" + key] = 1
            elif name in DATA and key not in ("receipt_path", "sample_repaired"):
                missing.add(name + "/" + key)
    pairs = set(passes(order, labels, target, siblings))
    if not pairs:
        missing.add("cross-bucket reader progress")
    else:
        result["cross-bucket reader progress"] = 1
        for pair in pairs:
            result["observed passes/" + pair] = 1
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    observed, pending, failures = Counter(), {}, {}
    files = sorted(set(args.files))
    for path in files:
        try:
            row = json.loads(path.read_bytes())
            issues, missing, _ = analyze_faults.assess(row)
            observed.update(bucket_evidence(row, issues, missing))
            if issues:
                failures[str(path)] = issues
            if missing:
                pending[str(path)] = sorted(missing)
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            IndexError,
            AttributeError,
        ) as e:
            failures[str(path)] = [str(e)]
    print(
        json.dumps(
            dict(
                scope="Hub bucket through bundle reader only",
                attempts=len(files),
                observed_rows=observed,
                failures=failures,
                missing=pending,
            ),
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failures else 2 if args.strict and pending else 0


if __name__ == "__main__":
    raise SystemExit(main())
