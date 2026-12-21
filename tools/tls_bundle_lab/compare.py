"""Compare verified application goodput for complete, matched TLS workloads."""

import argparse
from collections import defaultdict
import itertools
import json
import math
from pathlib import Path
from statistics import median

MODES = {"common": 1500, "hub": 8192}
LOADS = ("clean", "loss")
DIRECTIONS = ("down", "up")
STREAMS = (1, 4)


def read(path):
    rows = defaultdict(list)
    arms = set()
    binaries = set()
    for name in sorted(path.glob("*.json")):
        try:
            row = json.loads(name.read_bytes())
            if row["scenario"] not in LOADS:
                continue
            arms.add((row["lanes"], row.get("bundle_bbr", False)))
            if "daemon" in row:
                binaries.add((row["daemon"], row.get("ctl")))
            key = (
                row["mode"],
                row["scenario"],
                row["direction"],
                row["streams"],
                row["mtu"],
                row["duration"],
                row["loss"],
                row.get("rate", 0),
            )
            if (
                row["mode"] not in MODES
                or row["direction"] not in DIRECTIONS
                or row["streams"] not in STREAMS
                or row["lanes"] not in (1, 2, 4)
                or row["mtu"] not in (1500, 8192)
                or key[-1] not in (0, 100)
                or not 1 <= row["duration"] <= 30
                or not 0 <= row["loss"] <= 10
            ):
                raise ValueError("invalid workload")
            rows[key].append(row)
        except (ValueError, KeyError, OSError, TypeError) as exc:
            raise SystemExit(f"Invalid attempt in {name} ({exc})") from exc
    if not rows:
        raise SystemExit(f"No speed attempts in {path}")
    if len(arms) > 1 or len(binaries) > 1:
        raise SystemExit(f"Mixed binaries, lane counts or BBR overrides within {path}")
    lanes, bbr = arms.pop()
    print(path, f"lanes={lanes}", "CCA=BBR override" if bbr else "CCA=default")
    return rows


def complete_workloads(keys):
    """Infer test parameters, never infer workload coverage from successful rows."""
    profiles = {k[5:] for k in keys}
    for mode, load, direction, count, profile in itertools.product(
        MODES, LOADS, DIRECTIONS, STREAMS, profiles
    ):
        mtus = {k[4] for k in keys if k[0] == mode and k[5:] == profile}
        for mtu in mtus or {MODES[mode]}:
            yield (mode, load, direction, count, mtu, *profile)


def valid(row):
    counts = row.get("tcp_verified") or []
    return (
        row.get("ok") is True
        and row.get("disconnects") == [0, 0]
        and not row.get("parent_reconnected")
        and len(counts) == row["streams"]
        and all(n > 0 for n in counts)
        and row.get("send_s", 0) >= row["duration"]
        and row.get("mbps", 0) > 0
        and math.isfinite(row["mbps"])
    )


def metric(rows, value):
    values = [value(r) for r in rows]
    return median(values) if values and None not in values else None


def probe_gaps(rows):
    if any("missing" not in r.get("udp", {}) for r in rows):
        return None
    return sum(r["udp"]["missing"] for r in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument(
        "--require-full",
        action="store_true",
        help="require both modes, both directions, clean and positive loss, one and four streams for every rate/duration/loss profile",
    )
    parser.add_argument(
        "--min-duration",
        type=float,
        default=8,
        help="minimum offer seconds per trial (default 8)",
    )
    parser.add_argument(
        "--min-reps",
        type=int,
        default=3,
        help="minimum equal sample count per arm (default 3)",
    )
    opts = parser.parse_args()
    if not 1 <= opts.min_duration <= 30 or opts.min_reps < 3:
        parser.error("--min-duration requires 1..30 and --min-reps requires at least 3")
    old = read(opts.baseline)
    new = read(opts.candidate)
    topologies = {
        row.get("routed_server", False)
        for arm in (old, new)
        for runs in arm.values()
        for row in runs
    }
    if len(topologies) > 1:
        parser.error("compare routed LAN jobs separately from local TUN endpoints")
    channels = {
        row.get("common_channels")
        for arm in (old, new)
        for runs in arm.values()
        for row in runs
        if row["mode"] == "common"
    }
    if len(channels) > 1:
        parser.error("compare explicit Common channel profiles separately")
    keys = set(new) | set(old)
    if opts.require_full:
        keys |= set(complete_workloads(keys))
    status = 0
    print(
        f"Required duration >= {opts.min_duration:g}s and paired repetitions >= {opts.min_reps}"
    )
    print(
        "mode scenario direction streams mtu duration loss% rate_Mbps successful / attempts "
        "| median verified Mbps | median echo P99 ms | missing echoes | throughput ratio | outcome"
    )
    for key in sorted(keys):
        a = [r for r in old[key] if valid(r)]
        b = [r for r in new[key] if valid(r)]
        a_m, b_m = [metric(g, lambda r: r["mbps"]) for g in (a, b)]
        a_p, b_p = [metric(g, lambda r: r.get("udp", {}).get("p99_ms")) for g in (a, b)]
        ratio = b_m / a_m if a_m and b_m else None
        if (
            len(a) != len(b)
            or not b
            or len(a) != len(old[key])
            or len(b) != len(new[key])
        ):
            verdict = "INCOMPLETE"
        elif key[1] == "loss" and key[6] <= 0:
            verdict = "NO_LOSS"
        elif len(a) < opts.min_reps or key[5] < opts.min_duration:
            verdict = "PILOT"
        elif ratio is not None and ratio >= 1:
            verdict = "MEDIAN_OK"
        else:
            verdict = "SLOWER"
        status |= int(verdict != "MEDIAN_OK")
        print(
            " ".join(map(str, key)),
            f"{len(a)}/{len(old[key])}",
            f"{len(b)}/{len(new[key])}",
            "|",
            a_m,
            b_m,
            "|",
            a_p,
            b_p,
            "|",
            probe_gaps(a),
            probe_gaps(b),
            "|",
            round(ratio, 3) if ratio else "-",
            verdict,
        )
    return status


if __name__ == "__main__":
    raise SystemExit(main())
