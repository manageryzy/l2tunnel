"""Join numeric scheduler traces for one parent per isolated run.

python3 -IB tools/tls_bundle_lab/repair_audit.py DIR [DIR ...]

Each directory holds server stderr 0, client stderr 1, and result.json. Use
complete diagnostic logs, including BOND_REC seq payload_len once per original.
Counts cover the whole trace, both directions independently, including setup
and drain. Bytes are bundle payload at dispatch, excluding protocol overhead.

ISSUE and REPAIR mean successful queue admission. RX is the receiver scheduler
processing a frame through Inbox.insert, including already-seen copies. The
first RX in its own log is the only candidate for first observation. Its order
does not establish physical arrival order, sender ACK knowledge, or whether a
repair was necessary. CONSUMED records a complete copy into the reader's
caller buffer. None of these establish native or application delivery.
"""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path


FIELDS = {
    b"BOND_ISSUE": 4,
    b"BOND_REC": 2,
    b"BOND_REPAIR": 3,
    b"BOND_RX": 3,
    b"BOND_CONSUMED": 1,
}
ROUTES = ("original", "repair", "ambiguous", "unmatched")
Route = tuple[int, int]


@dataclass(slots=True)
class Record:
    origin: Route | None = None
    size: int | None = None
    repairs: tuple[Route, ...] = ()
    arrivals: tuple[Route, ...] = ()
    consumed: int = 0

    def classify(self, route):
        # The sender can revisit an earlier slot generation. No attempt
        # number is carried, even if successive repairs use the same route.
        matches = self.repairs.count(route)
        if matches + int(route == self.origin) > 1:
            return "ambiguous"
        if self.origin is None:
            return "unmatched"
        if route == self.origin:
            return "original"
        return "repair" if matches else "unmatched"


def parse(path, sent, received):
    parent_count = 0
    with path.open("rb") as stream:
        for lineno, line in enumerate(stream, 1):
            if not line.startswith(b"BOND_"):
                continue
            if line.startswith(b"BOND_MAP 0 0 "):
                parent_count += 1
                if parent_count > 1:
                    raise ValueError(f"{path.name}: multiple parents")
            tag, *fields = line.split()
            if tag not in FIELDS:
                continue
            if (
                not line.endswith(b"\n")
                or len(fields) != FIELDS[tag]
                or not all(
                    x.isdigit() and len(x) <= 20 and int(x) < 2**64 for x in fields
                )
            ):
                raise ValueError(f"{path.name}:{lineno}: malformed numeric event")
            seq, *args = map(int, fields)
            if seq == 2**64 - 1 or (len(args) >= 2 and args[0] >= 4):
                raise ValueError(f"{path.name}:{lineno}: invalid sequence or slot")
            if tag == b"BOND_RX":
                received[seq].arrivals += (tuple(args),)
            elif tag == b"BOND_CONSUMED":
                if not received[seq].arrivals:
                    raise ValueError(f"sequence {seq} consumed before RX")
                received[seq].consumed += 1
            elif tag == b"BOND_REC":
                if sent[seq].size is not None or not 0 < args[0] <= 32768:
                    raise ValueError(f"duplicate or invalid length for sequence {seq}")
                sent[seq].size = args[0]
            elif tag == b"BOND_ISSUE":
                if sent[seq].origin is not None or args[2] > 1027:
                    raise ValueError(
                        f"duplicate issue or invalid tag for sequence {seq}"
                    )
                sent[seq].origin = tuple(args[:2])
            else:
                if sent[seq].origin is None:
                    raise ValueError(f"repair before issue for sequence {seq}")
                sent[seq].repairs += (tuple(args),)
    return parent_count


def bins(names):
    return {name: dict(count=0, bytes=0, unknown_lengths=0) for name in names}


def add(item, size, n=1):
    if n:
        item["count"] += n
        if size is None:
            item["unknown_lengths"] += n
            item["bytes"] = None
        elif item["bytes"] is not None:
            item["bytes"] += size * n


def summarize(records):
    dispatch = bins(("original", "repair", "repaired_sequences"))
    first = bins((*ROUTES, "no_rx"))
    repaired = bins((*ROUTES, "no_rx"))
    duplicates = bins(ROUTES)
    costs = bins(
        (
            "original_first",
            "repair_first",
            "other_repair",
            "ambiguous",
            "unmatched",
            "no_rx",
        )
    )
    reader = bins(("consumed", "rx_without_consumption", "duplicate_consumption"))
    missing = Counter()
    for rec in records.values():
        size = rec.size if rec.origin is not None else None
        if rec.origin is not None:
            add(dispatch["original"], size)
            if size is None:
                missing["issue_without_length"] += 1
        elif rec.size is not None:
            missing["length_without_issue"] += 1
        if rec.arrivals:
            outcome = rec.classify(rec.arrivals[0])
            add(first[outcome], size)
            for route in rec.arrivals[1:]:
                add(duplicates[rec.classify(route)], size)
            if rec.consumed:
                add(reader["consumed"], size)
                add(reader["duplicate_consumption"], size, rec.consumed - 1)
            else:
                add(reader["rx_without_consumption"], size)
        elif rec.origin is not None:
            outcome = "no_rx"
            add(first[outcome], size)
        else:
            continue
        n = len(rec.repairs)
        if n:
            add(dispatch["repair"], size, n)
            add(dispatch["repaired_sequences"], size)
            add(repaired[outcome], size)
            # These bins partition all repair dispatches, including retries.
            # Credit at most one uniquely matched earliest copy per sequence.
            if outcome == "repair":
                add(costs["repair_first"], size)
                add(costs["other_repair"], size, n - 1)
            elif outcome == "original":
                add(costs["original_first"], size, n)
            else:
                add(costs[outcome], size, n)
    issued = dispatch["original"]["count"]
    if not issued:
        missing["no_issues"] += 1
    elif any(seq >= issued and r.origin is not None for seq, r in records.items()):
        missing["noncontiguous_issues"] += 1
    for name in ("no_rx", "unmatched", "ambiguous"):
        if first[name]["count"]:
            missing["first_" + name] = first[name]["count"]
    if duplicates["unmatched"]["count"]:
        missing["duplicate_unmatched"] = duplicates["unmatched"]["count"]
    if reader["rx_without_consumption"]["count"]:
        missing["rx_without_consumption"] = reader["rx_without_consumption"]["count"]
    return dict(
        dispatch=dispatch,
        first_rx=first,
        repaired_first_rx=repaired,
        repair_dispatch_partition=costs,
        duplicate_rx=duplicates,
        reader=reader,
        missing=missing,
    )


def clocks(path):
    """Local worker diagnostics. All clocks must share one time namespace."""
    marks = {name: defaultdict(list) for name in ("QUEUE", "STAGE", "RX")}
    bases = []
    with path.open("rb") as stream:
        for line in stream:
            if not line.startswith(b"LAB_"):
                continue
            tag, *fields = line.split()
            kind = tag[4:].decode("ascii")
            if kind not in marks and kind != "BASE":
                continue
            if (
                not line.endswith(b"\n")
                or len(fields) != (2 if kind == "BASE" else 4)
                or any(
                    not x.isdigit() or len(x) > 20 or int(x) >= 2**64 for x in fields
                )
            ):
                raise ValueError("invalid clock event")
            if kind == "BASE":
                base, t = map(int, fields)
                if bases and (base < bases[-1][0] or t < bases[-1][1]):
                    raise ValueError("retirement moved backward")
                bases.append((base, t))
            else:
                seq, slot, epoch, t = map(int, fields)
                if slot >= 4 or seq == 2**64 - 1:
                    raise ValueError("invalid timed slot or sequence")
                marks[kind][seq].append(((slot, epoch), t))
    return marks, bases


def timing(records, sender, receiver):
    """Partition bytes at repair dispatch using only unambiguous events.

    Peer first observation cannot establish that the sender was aware of
    receipt. Only a published base above seq proves retirement before stage.
    observed_in_queue means between dispatch attempt and pre-stage markers.
    Neither timestamp establishes actual queue residency.
    """
    tx, bases = sender
    rx, _ = receiver
    result = bins(
        (
            "already_observed",
            "observed_in_queue",
            "not_observed_before_stage",
            "retired_before_stage",
            "retirement_unknown",
            "missing",
            "ambiguous",
        )
    )
    prefix = [base for base, _ in bases]
    for seq, r in records.items():
        if not r.repairs:
            continue
        queue = tx["QUEUE"].get(seq, [])
        observations = rx["RX"].get(seq, [])
        if (
            tuple(key for key, _ in queue) != r.repairs
            or not observations
            or tuple(key for key, _ in observations) != r.arrivals
            or r.origin is None
            or r.size is None
        ):
            add(result["missing"], r.size, len(r.repairs))
            continue
        first = observations[0][1]
        i = bisect_right(prefix, seq)
        for route, issued in queue:
            if r.classify(route) != "repair":
                add(result["ambiguous"], r.size)
                continue
            stages = [t for key, t in tx["STAGE"].get(seq, []) if key == route]
            if len(stages) != 1 or stages[0] < issued:
                add(result["missing"], r.size)
                continue
            staged = stages[0]
            key = (
                "already_observed"
                if first < issued
                else (
                    "observed_in_queue"
                    if first < staged
                    else "not_observed_before_stage"
                )
            )
            add(result[key], r.size)
            if i == len(bases):
                add(result["retirement_unknown"], r.size)
            elif bases[i][1] < staged:
                add(result["retired_before_stage"], r.size)
    return result


def audit(directory):
    result = json.loads((directory / "result.json").read_bytes())
    if result.get("parent_reconnected") or any(
        g > 1 for g in result.get("parent_generations", [])
    ):
        raise ValueError("parent replaced, sequence numbers cannot be joined")
    down, up = defaultdict(Record), defaultdict(Record)
    owners = [parse(directory / "0", down, up), parse(directory / "1", up, down)]
    directions = dict(down=summarize(down), up=summarize(up))
    server, client = (clocks(directory / name) for name in ("0", "1"))
    if any(server[0].values()) or any(client[0].values()) or server[1] or client[1]:
        for side, data, tx, rx in (
            ("down", down, server, client),
            ("up", up, client, server),
        ):
            timed = timing(data, tx, rx)
            directions[side]["timing"] = timed
            for reason in ("missing", "ambiguous", "retirement_unknown"):
                if count := timed[reason]["count"]:
                    directions[side]["missing"]["timing_" + reason] = count
    issues = []
    if result.get("ok") is not True or any(result.get("disconnects", [])):
        issues.append("lab result failed or disconnected")
    if owners != [1, 1] and result.get("parent_generations") != [1, 1]:
        issues.append("missing parent scope")
    if any(d["reader"]["duplicate_consumption"]["count"] for d in directions.values()):
        issues.append("duplicate reader consumption")
    return dict(
        mode=result.get("mode"),
        direction=result.get("direction"),
        lanes=result.get("lanes"),
        issues=issues,
        **directions,
    )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("directories", type=Path, nargs="+")
    parser.add_argument(
        "--strict", action="store_true", help="exit 2 for unresolved observations"
    )
    args = parser.parse_args()
    runs = {}
    failed = missing = False
    for directory in sorted(set(args.directories)):
        try:
            report = audit(directory)
            missing |= any(report[d]["missing"] for d in ("down", "up"))
        except (ValueError, OSError, TypeError, AttributeError) as e:
            report = dict(issues=[str(e)])
        runs[str(directory)] = report
        failed |= bool(report["issues"])
    print(
        json.dumps(
            dict(
                scope="Full-trace scheduler observations, payload bytes only. No ACK, wire, device or application inference.",
                runs=runs,
            ),
            indent=2,
        )
    )
    return 1 if failed else 2 if args.strict and missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
