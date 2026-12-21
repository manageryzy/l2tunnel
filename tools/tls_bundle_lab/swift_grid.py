"""Audit every saved Common Swift witness, including unsuccessful attempts.

Run with python3 -IB tools/tls_bundle_lab/swift_grid.py DIRECTORY
[--offsets 17 149 ...] [--hashes PATH]. Exit 1 for invalid, extra or
missing trials. Exit 2 for unverified trials or missing route coverage.
This checks the normalized receipts. The private per-record digest joins
were verified before log deletion and cannot be recomputed from JSON.
"""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import re
import sys

if __package__:
    from . import swift_witness
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab import swift_witness


OFFSETS = (
    17,
    149,
    377,
    61,
    193,
    317,
    441,
    565,
    689,
    813,
    937,
    9,
    139,
    263,
    387,
    511,
    635,
    759,
    883,
    1007,
)
ROUTES = tuple(
    (width, direction, slot)
    for width in (2, 4)
    for direction in ("down", "up")
    for slot in range(width)
)
DIGEST = re.compile(r"[0-9a-f]{64}")


class _Invalid(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise _Invalid(reason)


def _number(n):
    return type(n) is int and 0 <= n < 1 << 64


def _object(pairs):
    data = dict(pairs)
    _require(len(data) == len(pairs), "duplicate JSON field")
    return data


def _finite(value):
    n = float(value)
    _require(math.isfinite(n), "nonfinite number")
    return n


def _hashes(path):
    values = {}
    for line in path.read_text().splitlines():
        digest, binary = line.split()
        _require(
            DIGEST.fullmatch(digest) and binary not in values, "invalid hash ledger"
        )
        values[binary] = digest
    _require(set(values) == {"l2tunneld", "l2tunnelctl"}, "invalid binary list")
    return values["l2tunneld"], values["l2tunnelctl"]


def _profile(row, key):
    width = key[0]
    _require(
        (row["lanes"], row["direction"], row["slot"], row["trace_offset_ms"]) == key
        and all(_number(row[k]) for k in ("lanes", "slot", "trace_offset_ms")),
        "filename disagrees with trial",
    )
    _require(
        row["swift_witness"] is True
        and row["file_bundle"] is True
        and row["common_outage"] is False
        and row["tail_drain"] is False
        and row["common_repair"] == "template"
        and row["common_trace_width"] == 4
        and row["bundle_bbr"] is False
        and row["cca"] == [["cubic"] * width] * 2
        and row["bidirectional"] is False
        and row["streams"] == 1
        and row["fault_seconds"] == 3
        and row["rate"] == 100
        and row["mtu"] == 1500
        and row["deadlines_us"]
        == {
            "lease": 3600000000,
            "pong": 25000000,
            "liveness": 25000000,
            "record": 25000000,
            "native": 10000000,
        },
        "unexpected trial configuration",
    )
    profile = tuple(row[k] for k in ("daemon", "ctl", "common_descriptor_sha256"))
    _require(all(DIGEST.fullmatch(d) for d in profile), "missing build identity")
    return profile


def _receipt(row, *, bracket=False):
    event = swift_witness._scope(row)
    _require(
        event["active"] >= event["start"] >= 2 + row["trace_offset_ms"] / 1000,
        "injection predates scheduled offset",
    )
    slot = event["slot"]
    resumed = [side[str(slot)][0] for side in event["slots_after"]]
    _require(
        event["dropped_syn"] > 0
        and event["replacement"] >= event["cleared"]
        and len(resumed) == 2
        and resumed[0] == resumed[1] > event["epoch"]
        and all(
            f"BOND_UP {slot} {resumed[0]}" in lines for lines in row["lane_lifecycle"]
        ),
        "missing blocked rejoin or post-cut generation",
    )
    cuts = [
        event["trace_" + name] for name in ("active", "offer", "request", "restoring")
    ]
    _require(
        all(len(c) == 2 and all(map(_number, c)) for c in cuts)
        and all(a <= b < c <= d for a, b, c, d in zip(*cuts, strict=True)),
        "invalid trace window",
    )
    proof = row["swift_proof"]
    if bracket:
        _require(row.get("swift_bracket") is True, "missing device observations")
        device = row["swift_device"]
        _require(
            proof == device
            or proof == {"status": "invalid", "reason": "SW_WRITE after request"},
            "conflicting device and original evidence",
        )
        proof = device
    kind = proof["status"]
    if kind == "invalid" and proof["reason"] in {
        "outside request or out of order",
        "SW_WRITE after request",
    }:
        raise _Invalid(proof["reason"])
    _require(kind in ("proven", "healthy", "unverified"), "invalid or unknown witness")
    if kind == "unverified":
        return kind
    _require(
        all(_number(proof[k]) for k in ("seq", "native", "source", "channel"))
        and proof["channel"] < row["common_trace_width"]
        and all(
            len(proof[k]) == 2 and all(map(_number, proof[k]))
            for k in ("origin", "via")
        ),
        "invalid witness identifiers",
    )
    origin, via = proof["origin"], proof["via"]
    swift_witness._check_routes(row, event, via)
    victim = kind == "proven"
    _require(
        proof["reason"]
        == (
            "victim repaired via original sibling"
            if victim
            else "initial issue on healthy sibling"
        ),
        "contradictory witness reason",
    )
    _require(
        origin == ([event["slot"], event["epoch"]] if victim else via),
        "witness route disagrees with classification",
    )
    trace = row["record_trace"]
    tail = trace["tail"]
    candidates = tail["candidates"]
    _require(
        0 < tail["window_arrivals"] <= tail["window_issues"]
        and 0 <= tail["window_consumed"] <= tail["window_arrivals"]
        and len(candidates) == min(tail["window_issues"], 8),
        "inconsistent marker window",
    )
    seqs = [r["seq"] for r in candidates]
    _require(
        all(map(_number, seqs)) and seqs == sorted(set(seqs)),
        "duplicate or unordered candidate",
    )
    # Consumption may have been logged after the application request.
    # The original verifier required it before restoration regardless.
    route = f"{via[0]}/{via[1]}"
    info = trace["flows"][f"channel_{proof['channel']}"]
    _require(
        info["verified"]["during"].get(route, 0) > 0
        and (not victim or info["migrated"] > 0),
        "no in-cut consumption on the recorded sibling",
    )
    if proof["seq"] in seqs:
        hit = candidates[seqs.index(proof["seq"])]
        _require(
            hit["tag"] == proof["channel"]
            and hit["origin"] == origin
            and hit["via"] == via
            and hit["repairs"] == int(victim),
            "witness disagrees with recorded dispatch",
        )
    else:
        # Only the first eight issues are retained. Require the same sequence
        # and complete migration path from the independent channel summary.
        _require(
            victim
            and tail["window_issues"] > 8
            and proof["seq"] > seqs[-1]
            and info.get("victim_repair")
            == dict(seq=proof["seq"], origin=origin, via=via, phases=["during"] * 4)
            and info["examples"]["during"].get(route) == proof["seq"],
            "witness missing from retained dispatch evidence",
        )
    return kind


def audit(directory, offsets=OFFSETS, hashes=None, *, bracket=False):
    _require(
        offsets
        and len(set(offsets)) == len(offsets)
        and all(_number(n) and n <= 1500 for n in offsets),
        "expected distinct offsets in 0..1500",
    )
    grid = {
        f"common-{w}-{d}-{s}-{offset}.json": (w, d, s, offset)
        for w, d, s in ROUTES
        for offset in offsets
    }
    paths = {p.name: p for p in Path(directory).glob("*.json")}
    missing = sorted(grid.keys() - paths.keys())
    unexpected = sorted(paths.keys() - grid.keys())
    builds = set()
    trials = set()
    counts = Counter(proven=0, healthy=0, unverified=0, invalid=0)
    routes = {f"{w}-{d}-{s}": counts.copy() for w, d, s in ROUTES}
    problems = []
    for name, (width, direction, slot, offset) in grid.items():
        if name not in paths:
            continue
        path = paths[name]
        route = f"{width}-{direction}-{slot}"
        try:
            _require(
                path.is_file()
                and not path.is_symlink()
                and path.stat().st_size <= 2**22,
                "invalid file",
            )
            row = json.loads(
                path.read_text(),
                object_pairs_hook=_object,
                parse_constant=_finite,
                parse_float=_finite,
            )
            build = _profile(row, (width, direction, slot, offset))
            builds.add(build)
            _require(hashes is None or hashes == build[:2], "wrong binaries")
            namespaces = row["namespace_ids"]
            _require(
                len(namespaces) == len(set(namespaces)) == 2
                and all(re.fullmatch(r"net:\[\d+\]", ns) for ns in namespaces),
                "invalid namespace identities",
            )
            trial = (*namespaces, row["events"][0]["port"], row["tail_probe"]["offer"])
            _require(trial not in trials, "duplicate trial")
            trials.add(trial)
            kind = _receipt(row, bracket=bracket)
            reason = "unverified witness"
        except swift_witness._Stop as error:
            _, reason = error.args
            kind = "invalid"
        except (json.JSONDecodeError, UnicodeError):
            kind, reason = "invalid", "malformed JSON"
        except _Invalid as error:
            kind, reason = "invalid", str(error)
        except (
            OSError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
        ):
            kind, reason = "invalid", "malformed receipt"
        if kind in ("unverified", "invalid"):
            problems.append(dict(file=name, status=kind, reason=reason))
        counts[kind] += 1
        routes[route][kind] += 1
    missing_victims = [route for route, tally in routes.items() if not tally["proven"]]
    missing_controls = [
        route for route, tally in routes.items() if not tally["healthy"]
    ]
    if missing or unexpected or counts["invalid"] or len(builds) != 1:
        status = 1
    elif missing_victims or missing_controls or counts["unverified"]:
        status = 2
    else:
        status = 0
    return dict(
        status=status,
        measurement="native attempt and commit" if bracket else "commit before request",
        expected=len(grid),
        files=len(paths),
        counts=counts,
        routes=routes,
        missing_victims=missing_victims,
        missing_controls=missing_controls,
        builds=len(builds),
        missing_files=missing,
        unexpected_files=unexpected,
        problems=problems,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--bracket",
        action="store_true",
        help="audit separate native attempt and commit evidence",
    )
    parser.add_argument("--offsets", nargs="+", type=int, default=OFFSETS)
    parser.add_argument(
        "--hashes", type=Path, help="sha256sum ledger for l2tunneld and l2tunnelctl"
    )
    args = parser.parse_args(argv)
    try:
        report = audit(
            args.directory,
            args.offsets,
            _hashes(args.hashes) if args.hashes else None,
            bracket=args.bracket,
        )
    except (OSError, ValueError):
        parser.error("invalid offset grid or binary hash ledger")
    print(json.dumps(report, indent=2))
    return report["status"]


if __name__ == "__main__":
    sys.exit(main())
