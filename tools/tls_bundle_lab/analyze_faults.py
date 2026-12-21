"""Check saved TLS bundle fault receipts for observed failures and evidence gaps.

Exit 1 for measured violations, failed or malformed attempts. Exit 2 when
--strict requires a complete qualification and unresolved claims remain.
"""

import argparse
from collections import Counter, defaultdict
import itertools
import json
import math
import re
from pathlib import Path

# Use the conservative floor without assuming a prior clean per-stream P99.
GAP_MS = 500
DETECT_MS = 500
RESTORE_MS = 3000
EVENTS = {"rst", "repeat", "rotate", "blocked", "all", "drop", "tail"}
COVERAGE = set(
    (mode, lanes, direction, slot, hold)
    for mode, lanes, direction, hold in itertools.product(
        ("common", "hub"), (2, 4), ("down", "up"), (0.5, 3, 15)
    )
    for slot in range(lanes)
)


def duration(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def check_generations(row, events, issues, pending):
    """An unexpected physical loss invalidates single-slot isolation.

    Repetitions may intentionally hit the same slot, but only on the
    recorded generation for each injection. A generated challenge test
    may also reset one named sibling midway through a four-slot hold.
    """
    logs = row.get("lane_lifecycle")
    if not isinstance(logs, list) or len(logs) != 2 or not all(logs):
        pending.add("both endpoint lane histories")
        return
    if row["scenario"] == "all":
        return
    targets = set()
    for event in events:
        key = event.get("slot"), event.get("epoch")
        if key in targets:
            issues.append("reused injection generation")
        targets.add(key)
        sibling = event.get("slot_hold", {}).get("sibling")
        if sibling:
            if row["lanes"] != 4 or sibling["slot"] != (event["slot"] + 1) % 4:
                issues.append("invalid independent reset")
            else:
                targets.add((sibling["slot"], sibling["epoch"]))
    for side, lines in zip(("server", "client"), logs, strict=True):
        closed = set()
        current = {}
        for line in lines:
            m = re.fullmatch(r"BOND_(UP|DOWN) (\d+) (\d+)(?: [a-z_]+)?", line)
            if not m:
                if not line.startswith("BOND_SUSPECT "):
                    issues.append(side + " malformed lifecycle")
                continue
            lane, epoch = int(m[2]), int(m[3])
            key = lane, epoch
            if lane >= row["lanes"]:
                issues.append(side + " invalid lane")
            if m[1] == "UP":
                if lane in current:
                    if current[lane] >= epoch:
                        issues.append(side + " non-advancing generation")
                    if (lane, current[lane]) not in targets:
                        issues.append(f"{side} unexpected replacement {lane}/{epoch}")
                current[lane] = epoch
            else:
                if key in closed or key not in targets:
                    issues.append(f"{side} unexpected exit {lane}/{epoch}")
                closed.add(key)
        if len(current) != row["lanes"]:
            pending.add("incomplete lane history")
        if not all((slot, epoch) in closed for slot, epoch in targets) and row[
            "scenario"
        ] in ("rst", "repeat", "rotate"):
            issues.append(side + " injected reset not observed")


def verify_returned_lanes(row, event, issues, pending):
    """Observe both endpoints of each restored physical generation."""
    checkpoints = [
        event.get(k) for k in ("slots_before", "slots_during", "slots_after")
    ]
    if any(not isinstance(c, list) or len(c) != 2 for c in checkpoints):
        pending.add("both endpoint generation snapshots")
        return
    for lane in range(row["lanes"]):

        def entries(pair):
            for side in pair:
                entry = side.get(str(lane), side.get(lane))
                if (
                    not isinstance(entry, list)
                    or len(entry) != 3
                    or not all(type(v) is int and v >= 0 for v in entry)
                ):
                    raise ValueError("invalid lane snapshot")
                yield entry

        try:
            original, outage, resumed = [list(entries(pair)) for pair in checkpoints]
        except ValueError:
            issues.append(f"missing generation snapshot on slot {lane}")
            continue
        epoch = resumed[0][0]
        if resumed[1][0] != epoch or original[0][0] != original[1][0]:
            issues.append(f"different endpoint generations on slot {lane}")
        if epoch < original[0][0] or (
            row["fault_seconds"] >= 3 and epoch == original[0][0]
        ):
            issues.append(f"no new generation on slot {lane}")
        for old, new in zip(outage, resumed, strict=True):
            if old[0] > epoch or any(
                new[k] <= (old[k] if old[0] == epoch else 0) for k in (1, 2)
            ):
                issues.append(f"no bidirectional progress on slot {lane}")
                break


def check_fresh(row, event, issues, pending):
    fresh = event.get("fresh")
    if fresh is None:
        pending.add("post-restoration TCP offsets and UDP marker")
        return
    marks = fresh.get("tcp_end_offsets", [])
    verified = row.get("tcp_verified", [])
    if (
        len(marks) != 2
        or len(verified) != 2
        or not all(
            type(mark) is int and 0 < mark <= size
            for mark, size in zip(marks, verified)
        )
    ):
        issues.append("invalid post-restoration TCP markers")
    probe = fresh.get("udp_sequence")
    if type(probe) is not int or not 0 <= probe < row["udp"].get("received", 0):
        issues.append("invalid post-restoration UDP marker")
    follow = fresh.get("offered_after_clear_s")
    if not duration(follow) or follow < 8:
        issues.append("insufficient post-restoration offers")
    for key in ("resume_ms", "max_gap_ms"):
        v = fresh.get(key, [])
        if not isinstance(v, list) or len(v) != 3 or not all(duration(t) for t in v):
            issues.append("missing post-restoration " + key)


def stale_evidence(row, event):
    """An event-triggered release needs proof of the entire stalled dial set."""
    try:
        n = row["lanes"]
        hold = event["stale"]
        initial = row["ports"]
        closed = hold["original_ports"]
        pending = hold["pending_ports"]
        newer = hold["rejoined"]
        live = [newer[str(i)][1] for i in range(n)]
        if not (
            row["scenario"] == "all"
            and row["bidirectional"] is True
            and n in (2, 4)
            and row["fault_seconds"] == 3
            and event["active"]
            <= hold["retired"]
            <= event["remove_begin"]
            <= event["cleared"]
            <= event["replacement"]
            and 0 < event["cleared"] - event["active"] <= 3
            and len(closed) == len(pending) == len(newer) == hold["first_syns"] == n
            and len(set(closed + pending + live)) == 3 * n
            and len(row["lane_lifecycle"]) == 2
            and row["parent_generations"] == [1, 1]
        ):
            return False
        for field in ("original_in", "original_out", "pending_in", "pending_out"):
            if len(hold[field]) != n or not all(
                type(v) is int and v > 0 for v in hold[field]
            ):
                return False
        for i, p in enumerate(closed):
            epoch, port = initial[str(i)]
            if p != port or newer[str(i)][0] < epoch + 2:
                return False
            for history in row["lane_lifecycle"]:
                if not any(
                    line.startswith(f"BOND_DOWN {i} {epoch} ") for line in history
                ):
                    return False
        for p in pending:
            server = event["during_wire"][str(p)]
            client = hold["client_wire"][str(p)]
            if (
                min(
                    server["bytes_received"], server["bytes_sent"], client["bytes_sent"]
                )
                <= 0
                or client.get("bytes_received", 0)
                or client.get("data_segs_in", 0)
                or server.get("bytes_acked", 0) > 1
            ):
                return False
        extra = 1000 * (event["cleared"] - event["remove_begin"])
        resume = event["fresh"]["resume_ms"]
        return (
            len(resume) == 3
            and all(duration(v) and v > 0 for v in resume)
            and hold["fresh_from_release_ms"] == [v + extra for v in resume]
        )
    except (TypeError, KeyError, IndexError, AttributeError):
        return False


def tail_association(row, event):
    """Require a single possible forward record between offer and request.

    A channel alone never identifies an application in Common. Direct Hub
    also checks the collision-free UDP bucket and its complete issue count.
    """
    trace = row.get("record_trace", {})
    tail = trace.get("tail", {})
    order = trace.get("ordering", {})
    tags = row.get("trace_tags", {})
    cuts = [
        event.get("trace_" + k, []) for k in ("active", "offer", "request", "restoring")
    ]
    if any(
        len(cut) != 2 or not all(type(v) is int and v >= 0 for v in cut) for cut in cuts
    ):
        return None
    if any(not a <= b < c <= d for a, b, c, d in zip(*cuts, strict=True)):
        return None
    if (
        row.get("trace_records") is not True
        or trace.get("collisions") != []
        or trace.get("anomalies") != {}
        or order.get("status") != "observed"
        or any(
            order.get(f"same_{k}_inversions") != 0
            for k in ("channel", "control", "feedback")
        )
        or tail.get("window_issues") != 1
        or tail.get("bracketed") is not True
        or type(tail.get("seq")) is not int
        or tail["seq"] < 0
        or tail.get("repairs") != 1
        or tail.get("phases") != ["during"] * 4
        or tail.get("victim_issued_during") is not True
        or tail.get("origin") != [event["slot"], event["epoch"]]
    ):
        return None
    rx, consumed = tail["rx_consumed"]
    sibling, epoch = tail["via"]
    if "candidates" in tail:
        if len(tail["candidates"]) != 1 or tail.get("window_arrivals") != 1:
            return None
        witness = tail["candidates"][0]
        if any(
            witness.get(key) != tail[key]
            for key in ("seq", "tag", "origin", "via", "repairs")
        ):
            return None
    route = f"{sibling}/{epoch}"
    if not (
        all(type(v) is int and v >= 0 for v in (rx, consumed, sibling, epoch))
        and rx < consumed
        and 0 <= sibling < row["lanes"]
        and sibling != event["slot"]
        and row["slot"] == event["slot"]
        and row["ports"][str(event["slot"])] == [event["epoch"], event["port"]]
        and row["ports"][str(sibling)][0] == epoch
        and any(
            tags.get(key) == tail["tag"]
            and info["verified"].get("during", {}).get(route, 0) > 0
            for key, info in trace["flows"].items()
        )
    ):
        return None
    for phase in ("slots_before", "slots_during", "slots_after"):
        if len(event.get(phase, [])) != 2:
            return None
        for side in event[phase]:
            if side.get(str(sibling), [None])[0] != epoch:
                return None
            if (
                phase == "slots_before"
                and side.get(str(event["slot"]), [None])[0] != event["epoch"]
            ):
                return None
    if row["mode"] == "hub":
        buckets = [tags.get(k) for k in ("tcp_0", "tcp_1", "udp")]
        if (
            trace.get("scope") == "direct_ipv4_bucket"
            and len(set(buckets)) == 3
            and all(type(v) is int and 0 < v < 64 for v in buckets)
            and tail["tag"] == tags["udp"]
            and tail.get("expected") == tail.get("observed") == row["udp"]["sent"]
            and tail.get("association") == "unique_hub_udp"
        ):
            return "unique_hub_udp"
    if row["mode"] == "common":
        width = row.get("common_trace_width")
        if (
            trace.get("scope") == "common_channels"
            and row.get("common_channel_markers") == [True, True]
            and width in (1, 2, 4)
            and row.get("common_channels", width) == width
            and (0 <= tail["tag"] < width or tail["tag"] == 1026)
            and tail.get("association") == "unique_common_user"
        ):
            return "unique_common_user"
    return None


def check_tail(row, event, issues, pending, metrics):
    if row.get("sustained_tail") is not True:
        pending.add("quiet tail without a replacement gate")
        return
    target, joins = event.get("dropped_target"), event.get("dropped_syn")
    if (
        type(target) is not int
        or target <= 0
        or type(joins) is not int
        or joins < 0
        or target + joins != event["dropped"]
        or not event["active"] + row["fault_seconds"]
        <= event["remove_begin"]
        <= event["cleared"]
    ):
        issues.append("insufficient sustained quiet-tail cut")
    marker = row.get("tail_probe", {})
    if row.get("tail_drain"):
        drained = row.get("tail_drained", {})
        if (
            not duration(drained.get("at"))
            or drained["at"] >= event["start"]
            or drained.get("received") != row.get("tcp_verified")
        ):
            issues.append("missing pre-cut TCP drainage")
    if (
        type(row.get("tail_seq")) is not int
        or row["tail_seq"] != row["udp"]["sent"] - 1
        or row.get("tail_delivered") is not True
        or marker.get("tcp_sent") != row.get("tcp_verified")
        or not all(duration(marker.get(k)) for k in ("offer", "request", "reply"))
        or not event["active"]
        <= marker["offer"]
        <= marker["request"]
        <= marker["reply"]
        < event["remove_begin"]
    ):
        issues.append("missing quiet marker or delivery outside the cut")
        return
    for k in ("request", "reply"):
        delay = 1000 * (marker[k] - marker["offer"])
        metrics["tail_" + k] = round(delay, 3)
        if delay >= GAP_MS:
            issues.append(f"tail_{k}={delay:g}ms")
    if not tail_association(row, event):
        pending.add("quiet tail without a unique victim-to-sibling record")


def tail_credit(row, issues, pending):
    """Attribute a quiet marker separately from continuous TCP traffic."""
    inactive = {"across_bulk", "across_sparse"} if row.get("tail_drain") else set()
    if issues or pending - inactive or row.get("sustained_tail") is not True:
        return None
    return tail_association(row, row["events"][0])


def assess(row):
    issues, pending, metrics = [], set(), {}
    kind = row["scenario"]
    lanes = row["lanes"]
    total = kind == "all"
    if row.get("stale_rejoin") and not total:
        issues.append("stale rejoin requires a full outage")

    def check(key, value, limit=None, *, strict=False):
        if not duration(value):
            pending.add(key)
            return
        metrics[key] = max(metrics.get(key, 0), value)
        if limit is not None and (value >= limit if strict else value > limit):
            issues.append(f"{key}={value:g}ms")

    def vector(key, values, limit=None, *, strict=False):
        if not isinstance(values, list) or len(values) != 3:
            pending.add(key)
            return
        for stream, value in zip(("bulk", "sparse", "udp"), values):
            check(f"{key}_{stream}", value, limit, strict=strict)

    if not row.get("ok"):
        issues.append(row.get("error") or "attempt failed")
    if row.get("mode") == "common":
        lifecycle = row.get("common_lifecycle")
        if lifecycle is None:
            pending.add("Common terminal events")
        elif len(lifecycle) != 2 or any(
            s.get("ready") != 1 or s.get("terminal") != [] for s in lifecycle
        ):
            issues.append("Common parent unavailable or restarted")
    if any(row.get("disconnects", [])) or row.get("parent_reconnected"):
        issues.append("parent disconnected or replaced")
    gens = row.get("parent_generations")
    if gens is None:
        pending.add("parent generation")
    elif any(g > 1 for g in gens):
        issues.append("multiple parent generations")
    elif gens != [1, 1]:
        pending.add("parent generation")
    if not (len(row.get("tcp_verified", [])) == 2 and all(row["tcp_verified"])):
        issues.append("missing verified TCP payload")
    if kind == "tail" and not row.get("tail_delivered"):
        issues.append("missing final UDP echo")
    udp = row.get("udp", {})
    if not udp.get("sent") or udp.get("sent") != udp.get("received"):
        issues.append("UDP count")
    for field in ("missing", "duplicates", "reordered"):
        for key in (field, "request_" + field):
            if key not in udp:
                pending.add("UDP " + key)
            elif udp[key]:
                issues.append(f"{key}={udp[key]}")
    observer = row.get("observer", {})
    for key in ("loop_max_ms", "udp_send_gap_max_ms", "udp_due_late_max_ms"):
        check(key, observer.get(key))
    if observer.get("udp_intervals_unsent"):
        pending.add("scheduled UDP samples unavailable")
    # Never subtract observer stalls or omit attempts with host delays.
    limit = None if total else GAP_MS
    vector("gap", row.get("max_gap_ms"), limit, strict=True)
    if row.get("trace_extra_flows"):
        extras = row.get("extra_tcp", [])
        if [r.get("index") for r in extras] != [2, 3, 4, 5]:
            issues.append("missing extra TCP observations")
        for r in extras:
            name = f"extra_{r['index']}"
            if (
                r.get("verified_bytes", 0) <= 0
                or len(r.get("reads", [])) != 3
                or not all(n > 0 for n in r["reads"])
            ):
                issues.append(f"{name} missing verified bytes or phase activity")
            for field in (
                "max_gap_ms",
                "across_fault_ms",
                "active_to_delivery_ms",
                "cleared_to_delivery_ms",
            ):
                if not duration(r.get(field)):
                    issues.append(f"{name} missing {field}")
                check(f"{name}_{field}", r.get(field), limit, strict=True)
    if isinstance(row.get("timeline"), dict) and row["timeline"].get("error"):
        issues.append("incomplete timeline")
    events = row.get("events", [])
    check_generations(row, events, issues, pending)
    if len(events) != (3 if kind in ("repeat", "rotate") else 1):
        issues.append("incomplete injections")
    for event in events:
        origin = "server" if row["direction"] == "down" else "client"
        observed = [
            v
            for k in ("suspect", "retired")
            if duration(v := event.get(f"{origin}_{k}_ms"))
        ]
        check(
            "sender_detect", min(observed, default=None), None if total else DETECT_MS
        )
        vector("across", event.get("across_fault_ms"), limit, strict=True)
        if total:
            vector("resume", event.get("cleared_to_delivery_ms"), RESTORE_MS)
            if row.get("bidirectional") and not (
                type(event.get("dropped_reverse")) is int
                and event["dropped_reverse"] > 0
            ):
                issues.append("missing reverse outage")
            check_fresh(row, event, issues, pending)
            verify_returned_lanes(row, event, issues, pending)
            if fresh := event.get("fresh"):
                vector("fresh", fresh.get("resume_ms"), RESTORE_MS)
                vector("post", fresh.get("max_gap_ms"), GAP_MS, strict=True)
        if "replacement_ms" in event:
            check("remap", event["replacement_ms"])
        elif kind in {"rst", "repeat", "rotate"} or row["fault_seconds"] >= 3:
            pending.add("replacement generation")
        if kind in {"blocked", "drop", "all", "tail"}:
            if not all(duration(event.get(key)) for key in ("active", "cleared")):
                issues.append("incomplete fault interval")
                continue
            held = event["cleared"] - event["active"]
            if held - row["fault_seconds"] >= GAP_MS / 1000:
                pending.add("hold overshoot of at least one gap budget")
            if row.get("stale_rejoin"):
                insufficient = not stale_evidence(row, event)
                if not insufficient:
                    vector(
                        "stale_fresh",
                        event["stale"]["fresh_from_release_ms"],
                        RESTORE_MS,
                    )
            else:
                insufficient = held < row["fault_seconds"]
            if (
                insufficient
                or type(event.get("dropped")) is not int
                or event["dropped"] <= 0
            ):
                issues.append("insufficient fault")
            if (kind in {"blocked", "all"} or row.get("sustained_tail")) and event.get(
                "replacement", math.inf
            ) < event["cleared"]:
                issues.append("early replacement")
        if kind == "tail":
            check_tail(row, event, issues, pending, metrics)
        prior = event.get("published_before", {})
        if not all(prior.get(str(i), 0) > 0 for i in range(lanes)):
            pending.add("prior publication on every lane")
        if kind == "blocked" and row["fault_seconds"] >= 3:
            during = event.get("published_during", {})
            if not any(
                during.get(str(i), 0) > 0 for i in range(lanes) if i != event["slot"]
            ):
                issues.append("no sibling progress")
    return issues, pending, metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths", type=Path, nargs="+", help="raw JSON files or arm directories"
    )
    parser.add_argument("--strict", action="store_true")
    parser.add_argument(
        "--require-tail-victim",
        action="store_true",
        help="exit 2 unless each input proves a sustained victim tail",
    )
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    names = set()
    for p in options.paths:
        if p.is_dir():
            found = set(p.glob("*.json"))
            if not found:
                parser.error(f"No JSON files in {p}")
            names.update(found)
        else:
            names.add(p)
    groups = defaultdict(Counter)
    peaks = defaultdict(dict)
    pending = Counter()
    attempted = set()
    attributed = Counter()
    unverified_tails = 0
    failed = 0
    for name in sorted(names):
        try:
            row = json.loads(name.read_bytes())
            scenario = row["scenario"]
            if options.require_tail_victim and scenario != "tail":
                raise ValueError("expected a quiet-tail trial")
            if scenario in ("clean", "loss", "smoke"):
                continue
            if scenario not in EVENTS:
                raise ValueError("unknown scenario")
            group = (
                row["mode"],
                row["lanes"],
                row["direction"],
                ("duplex" if row.get("bidirectional") else "all")
                if scenario == "all"
                else "single",
            )
            issues, missing, metrics = assess(row)
            if scenario == "tail":
                group = (
                    *group[:3],
                    "sustained-tail" if row.get("sustained_tail") else "tuple-tail",
                )
                if association := tail_credit(row, issues, missing):
                    attributed[association] += 1
                elif not issues:
                    unverified_tails += 1
            if row.get("stale_rejoin"):
                group = (*group[:3], "stale-rejoin")
            if row.get("trace_extra_flows"):
                group = (*group[:3], "extra_tcp")
            elif scenario == "blocked":
                attempted.add((*group[:3], row["slot"], row["fault_seconds"]))
            pending.update(missing)
            for key, value in metrics.items():
                peaks[group][key] = max(value, peaks[group].get(key, 0))
        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
            AttributeError,
            IndexError,
        ) as exc:
            print("FAIL", name, str(exc))
            failed += 1
            continue
        groups[group]["attempts"] += 1
        if issues:
            print("FAIL", name, ", ".join(issues))
            failed += 1
            groups[group]["failures"] += 1
        if options.verbose or issues:
            print(name, "gaps", row.get("max_gap_ms"), "observer", row.get("observer"))
    if not groups and not failed:
        parser.error("No fault attempts")
    for group in sorted(groups):
        counts = groups[group]
        print(
            *group,
            f"attempts={counts['attempts']} violations={counts['failures']}",
            "maxima_ms",
            json.dumps(peaks[group], sort_keys=True),
        )
    print(
        f"Gate gap <{GAP_MS} ms, sender exclusion observation <={DETECT_MS} ms, all-lane restore <={RESTORE_MS} ms."
    )
    print(
        f"Failed rows {failed}. Blocked coverage {len(attempted & COVERAGE)}/{len(COVERAGE)} attempted."
    )
    if options.verbose:
        for key in sorted(COVERAGE - attempted):
            print("UNTESTED blocked", *key)
    for key, count in sorted(pending.items()):
        print("UNVERIFIED", key, count, "rows")
    if attributed or unverified_tails:
        print(
            "Sustained victim tails", dict(attributed), "unverified", unverified_tails
        )
    print(
        "UNVERIFIED per-stream clean gap P99, exact scheduler timestamps, authenticated ready to first useful record."
    )
    print(
        "UNVERIFIED general flow-specific lane attribution, strong control, device vs Hub fabric completion."
    )
    print(
        "UNVERIFIED independent writer failure and EOF. Check bidirectional and dropped_reverse for two-way outages."
    )
    return (
        1
        if failed
        else (
            2
            if options.strict or (options.require_tail_victim and unverified_tails)
            else 0
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
