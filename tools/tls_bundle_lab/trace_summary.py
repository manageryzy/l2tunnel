"""Read-only multi-job evidence for the TLS bundle lab."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median
import sys

if __package__:
    from . import analyze_faults
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import analyze_faults


def owner(row):
    """A new generation of a single lane is not a new session owner."""
    roots = row.get("parent_generations") or []
    disconnects = row.get("disconnects") or []
    if row.get("parent_reconnected") or any(n > 1 for n in roots):
        return "replaced"
    if any(disconnects):
        return "disconnected"
    if row.get("lanes") == 1:
        return "unbundled"
    if (
        roots == [1, 1]
        and disconnects == [0, 0]
        and row.get("parent_reconnected") is False
    ):
        return "same_generation"
    return "unknown"


def paths(info, phase):
    for lane, count in info["verified"].get(phase, {}).items():
        if count > 0:
            slot, epoch = lane.split("/")
            yield int(slot), int(epoch)


def evidence(info, target):
    slot, epoch = target
    before = set(paths(info, "before"))
    before_sibling = any(i != slot for i, _ in before)
    during = any(i != slot for i, _ in paths(info, "during"))
    after = any(
        i == slot and generation > epoch for i, generation in paths(info, "after")
    )
    repair = info.get("victim_repair") or {}
    repaired = bool(
        repair
        and tuple(repair["origin"]) == target
        and repair["via"][0] != slot
        and repair["phases"][1:] == ["during"] * 3
    )
    return dict(
        before_victim=target in before,
        before_sibling=before_sibling,
        during_sibling=during,
        after_new_generation=after,
        victim_repair_during=repaired,
        continuous_path=target in before and before_sibling and during and after,
    )


def record_order(scope, trace, counts, missing):
    order = trace.get("ordering") or {}
    if order.get("status") != "observed":
        missing[f"{scope}/ordering/{order.get('reason', 'not_recorded')}"] += 1
        return False
    key = f"{scope}/ordering"
    totals = counts[key]
    totals["observed_rows"] += 1
    totals["matched_records"] += order["matched_records"]
    kinds = ["channel", "control"]
    if "feedback" in trace["flows"]:
        kinds.append("feedback")
    for kind in kinds:
        inversions = f"same_{kind}_inversions"
        totals[inversions] += order[inversions]
    if "bypass_unverified" in order:
        missing[f"{key}/{order['bypass_unverified']}"] += 1
    else:
        totals["eligible_rows"] += 1
        totals["eligible_victims"] += order["eligible_victims"]
        for kind in kinds:
            for prefix in ("later_", "before_repair_rx_"):
                name = prefix + kind
                totals[name] += order[name]
                totals[name + "_rows"] += int(order[name] > 0)
    return any(order[f"same_{kind}_inversions"] for kind in kinds)


def summarize(records):
    groups = defaultdict(list)
    observed = defaultdict(Counter)
    missing = Counter()
    owners = Counter()
    failed = []
    for path in records:
        sample = None
        try:
            row = json.loads(path.read_text())
            mode = row["mode"]
            if mode not in ("common", "hub") or row["lanes"] not in (1, 2, 4):
                raise ValueError("unknown mode or width")
            state = owner(row)
            owners[state] += 1
            if row.get("ok") is not True or state in {"replaced", "disconnected"}:
                failed.append(dict(file=str(path), reason=row.get("error", state)))
                continue
            if state == "unknown":
                missing["owner_generation"] += 1
            cpu = row.get("daemon_cpu")
            if cpu is None:
                missing["cpu"] += 1
            key = {
                k: row.get(k)
                for k in (
                    "daemon",
                    "mode",
                    "lanes",
                    "direction",
                    "scenario",
                    "rate",
                    "mtu",
                    "bundle_bbr",
                    "trace_records",
                    "trace_keepalive",
                    "bidirectional",
                )
            }
            if row["scenario"] in ("clean", "loss"):
                key.update(
                    streams=row["streams"], duration=row["duration"], loss=row["loss"]
                )
            else:
                key.update(hold=row.get("fault_seconds"), slot=row.get("slot"))
            if row.get("routed_server"):
                key["routed_server"] = True
            if row.get("common_channels"):
                key["common_channels"] = row["common_channels"]
            if row.get("trace_extra_flows"):
                key["trace_extra_flows"] = True
            if row.get("sustained_tail"):
                key["sustained_tail"] = True
                key["tail_drain"] = row.get("tail_drain", False)
            association = None
            if row["scenario"] == "tail" and row["lanes"] > 1:
                issues, pending, _ = analyze_faults.assess(row)
                if issues:
                    failed.append(dict(file=str(path), reason=", ".join(issues)))
                    continue
                association = analyze_faults.tail_credit(row, issues, pending)
                if not association:
                    missing["sustained_tail_attribution"] += 1
            key["cpu_measured"] = cpu is not None
            sample = (
                state,
                row.get("mbps"),
                max(
                    [
                        *row.get("max_gap_ms", []),
                        *(v["max_gap_ms"] for v in row.get("extra_tcp", [])),
                    ]
                    or [None]
                ),
                [cpu[s]["cpu_s"] for s in ("server", "client")] if cpu else None,
            )

            trace = row.get("record_trace")
            if not trace:
                missing["record_trace"] += 1
                continue
            if trace["anomalies"] or trace["collisions"]:
                missing["trace_anomalies_or_collisions"] += 1
                continue
            if state != "same_generation":
                missing["trace_without_stable_owner_evidence"] += 1
                continue
            if len(row["events"]) != 1:
                missing["single_target"] += 1
                continue
            event = row["events"][0]
            target = (event["slot"], event["epoch"])
            classes = ["user_class"] if mode == "common" else ["tcp_0", "tcp_1", "udp"]
            if mode == "common":
                missing["common_flow_attribution"] += 1
            expected = "class" if mode == "common" else "direct_ipv4_bucket"
            channels = row.get("common_trace_width")
            extras = ["control", "fence"]
            if mode == "common" and channels is not None:
                if (
                    channels not in (1, 2, 4)
                    or row.get("common_channel_markers") != [True, True]
                    or row.get("common_channels", channels) != channels
                ):
                    missing["channel_capability"] += 1
                    continue
                classes = [f"channel_{index}" for index in range(channels)]
                extras.extend(["user_barrier", "feedback"])
                expected = "common_channels"
            if trace["scope"] != expected:
                missing["trace_scope"] += 1
                continue
            scope = f"{mode}/{row['scenario']}"
            if row.get("sustained_tail"):
                scope += "/sustained"
                if row.get("tail_drain"):
                    scope += "/drained"
            if row.get("routed_server"):
                scope += "/routed"
            if channels:
                scope += f"/mux{channels}"
            if row.get("trace_extra_flows"):
                scope += "/extra_tcp"
            if record_order(scope, trace, observed, missing):
                failed.append(
                    dict(file=str(path), reason="inverted order within one chain")
                )
                sample = None
                continue
            fields = {}
            for name in classes + extras:
                info = trace["flows"].get(name)
                if not info or not info["verified"]:
                    missing[f"{scope}/{name}"] += 1
                    continue
                fields[name] = evidence(info, target)
            for name, data in fields.items():
                counts = observed[f"{scope}/{name}"]
                counts.update(data)
                for part, present in data.items():
                    if not present and part != "continuous_path":
                        missing[f"{scope}/{name}/{part}"] += 1
                counts["observed_rows"] += 1
            totals = observed[f"{scope}/rows"]
            totals["traced"] += 1
            totals[
                "all_channels_continuous" if channels else "all_users_continuous"
            ] += all(
                fields.get(name, {}).get("continuous_path", False) for name in classes
            )
            if association:
                totals["tail_received_via_sibling"] += 1
                totals[association] += 1
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            IndexError,
            AttributeError,
        ) as error:
            sample = None
            failed.append(dict(file=str(path), reason=f"invalid receipt ({error})"))
        finally:
            if sample is not None:
                groups[tuple(key.items())].append(sample)
    aggregates = []
    for key, samples in groups.items():
        states, speeds, gaps, processors = zip(*samples)
        entry = dict(key)
        entry.update(rows=len(samples), owners=Counter(states))
        if None not in speeds:
            entry["median_mbps"] = median(speeds)
        if None not in gaps:
            entry["max_gap_ms"] = max(gaps)
        if None not in processors:
            server, client = zip(*processors)
            entry.update(
                median_server_cpu_s=median(server), median_client_cpu_s=median(client)
            )
        aggregates.append(entry)
    return dict(
        files=len(records),
        failed=failed,
        owners=owners,
        missing=missing,
        trace_counts=observed,
        workloads=aggregates,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, nargs="+")
    args = parser.parse_args()
    records = sorted(
        {
            path.resolve()
            for item in args.inputs
            for path in (item.rglob("*.json") if item.is_dir() else [item])
        }
    )
    if not records:
        parser.error("no JSON jobs found")
    report = summarize(records)
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report["failed"]))


if __name__ == "__main__":
    raise SystemExit(main())
