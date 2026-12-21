"""Optional private Common Swift tail proof, independent of the timing heuristic.

All positions are local log offsets. The two directions reuse packet numbers,
so never mix source-side evidence with the return echo. No digests, packet
contents or untrusted diagnostic text leave this module.
"""

from collections import defaultdict
from pathlib import Path
import re
from typing import NamedTuple

from . import analyze_faults, record_trace


# Count fields after the event name. A digest is the last field in SEAL/LINK.
TX = {
    b"SW_PACK": 5,
    b"SW_CUT": 5,
    b"SW_SEAL": 3,
    b"SW_LINK": 2,
    b"BOND_ISSUE": 4,
    b"BOND_REPAIR": 3,
}
RX = {
    b"SW_LEARN": 3,
    b"SW_ACCEPT": 2,
    b"SW_ATTEMPT": 4,
    b"SW_WRITE": 4,
    b"BOND_RX": 3,
    b"BOND_CONSUMED": 1,
}


class _Stop(Exception):
    pass


def _require(ok, reason, status="invalid"):
    if not ok:
        raise _Stop(status, reason)


class _Event(NamedTuple):
    start: int
    end: int
    fields: tuple
    kind: bytes


def _events(path, schema, cut):
    """Keep full-trial records to catch duplicates outside the marker window."""
    size = path.stat().st_size
    _require(size <= 64 * 1024**2, "oversized trace")
    _require(all(type(n) is int for n in cut), "invalid trace offsets")
    active, offer, request, restoring = cut
    _require(
        0 <= active <= offer < request <= restoring <= size, "invalid trace window"
    )
    result = defaultdict(list)
    with path.open("rb") as stream:
        pos = count = 0
        while pos < size:
            line = stream.readline(min(65537, size - pos))
            left, pos = pos, pos + len(line)
            _require(0 < len(line) <= 65536, "truncated or oversized line")
            fields = line.split(None, 1)
            kind = fields[0] if fields else None
            if kind not in schema:
                continue
            count += 1
            _require(count <= 250000 and line.endswith(b"\n"), "incomplete trace")
            args = line[:-1].split(b" ")[1:]
            _require(
                line.startswith(kind + b" ") and len(args) == schema[kind],
                "invalid event width",
            )
            suffix = ()
            if kind in (b"SW_SEAL", b"SW_LINK"):
                digest = args.pop()
                _require(re.fullmatch(rb"[0-9a-f]{64}", digest), "invalid digest")
                suffix = (digest,)
            _require(
                all(re.fullmatch(rb"[0-9]{1,20}", v) for v in args), "invalid number"
            )
            fields = tuple(map(int, args))
            _require(max(fields) < 1 << 64, "overflowing number")
            result[kind].append(_Event(left, pos, fields + suffix, kind))
    return result


def _one(log, kind, match, reason):
    rows = [item for item in log[kind] if match(item.fields)]
    _require(rows, reason, "unverified")
    _require(len(rows) == 1, reason)
    return rows[0]


def _ordered(cut, *items):
    end = cut[1]
    for item in items:
        stage = item.kind.decode("ascii")
        _require(end <= item.start, f"{stage} before offer or out of order")
        _require(item.end <= cut[2], f"{stage} after request")
        end = item.end


def _scope(row):
    _require(
        row["mode"] == "common"
        and row["scenario"] == "tail"
        and row["direction"] in ("up", "down")
        and row["lanes"] in (2, 4)
        and row.get("trace_records") is True
        and row.get("sustained_tail") is True,
        "requires a sustained Common tail",
    )
    _require(
        row["ok"] is True
        and row["parent_generations"] == [1, 1]
        and row["parent_reconnected"] is False
        and row["disconnects"] == [0, 0],
        "trial or parent failure",
    )
    issues, missing, _ = analyze_faults.assess(row)
    _require(not issues, "failed application or isolation gate")
    # The extra byte-level witness is independent of the whole-window count.
    # Preserve the other analyzer gates, including all observed timing failures.
    missing.discard("quiet tail without a unique victim-to-sibling record")
    if row.get("tail_drain"):
        missing -= {"across_bulk", "across_sparse"}
    _require(not missing, "incomplete trial evidence", "unverified")
    width = row["common_trace_width"]
    trace = row["record_trace"]
    order = trace["ordering"]
    _require(
        width in (1, 2, 4)
        and row.get("common_channels", width) == width
        and row["common_channel_markers"] == [True, True]
        and row["trace_tags"] == record_trace.tags("common", [], None, width)
        and trace["scope"] == "common_channels"
        and trace["anomalies"] == {}
        and trace["collisions"] == []
        and order["status"] == "observed"
        and all(
            order[f"same_{k}_inversions"] == 0
            for k in ("channel", "control", "feedback")
        ),
        "ambiguous or unordered trace",
    )
    return row["events"][0]


def _check_routes(row, event, via):
    target = event["slot"], event["epoch"]
    _require(
        row["slot"] == target[0]
        and row["ports"][str(target[0])] == [target[1], event["port"]]
        and via[0] != target[0]
        and 0 <= via[0] < row["lanes"]
        and row["ports"][str(via[0])][0] == via[1],
        "wrong generation or route",
    )
    for slot, generation in (target, via):
        for history in row["lane_lifecycle"]:
            _require(f"BOND_UP {slot} {generation}" in history, "unobserved generation")
        for phase in ("before", "during", "after"):
            if phase == "after" and slot == target[0]:
                continue
            sides = event["slots_" + phase]
            _require(
                len(sides) == 2
                and all(side[str(slot)][0] == generation for side in sides),
                "generation disagreement",
            )


def _evaluate(directory, row, *, bracket):
    event = _scope(row)
    src = int(row["direction"] == "up")
    bounds = [
        event["trace_" + phase] for phase in ("active", "offer", "request", "restoring")
    ]
    _require(all(len(pair) == 2 for pair in bounds), "invalid endpoint offsets")
    cuts = list(zip(*bounds, strict=True))
    tx = _events(directory / str(src), TX, cuts[src])
    rx = _events(directory / str(1 - src), RX, cuts[1 - src])
    marker = row["tail_seq"]
    pack = _one(tx, b"SW_PACK", lambda f: f[2] == marker, "missing or duplicate marker")
    channel, native, _, lo, hi = pack.fields
    _require(
        channel < row["common_trace_width"] and lo + 2 < hi,
        "invalid native interval",
    )
    _one(
        tx,
        b"SW_PACK",
        lambda f: f[0] == channel and (f[1] == native or (f[3] < hi and lo < f[4])),
        "reused native identity or overlapping packed interval",
    )
    # A packed record can cross source boundaries. One source must contain
    # the entire encoded packet including its packed-length prefix.
    spans = [
        e
        for e in tx[b"SW_CUT"]
        if e.fields[0] == channel and e.fields[3] < hi and lo < e.fields[4]
    ]
    _require(len(spans) == 1, "split or ambiguous source", "unverified")
    cut = spans[0]
    _, source, number, start, end = cut.fields
    _require(start <= lo < hi <= end, "partial source", "unverified")
    _one(
        tx,
        b"SW_CUT",
        lambda f: f[:2] == (channel, source) or f[2] == number,
        "duplicate source or number",
    )
    seal = _one(tx, b"SW_SEAL", lambda f: f[1] == number, "ambiguous seal")
    epoch, _, digest = seal.fields
    _require(
        all(e.fields[0] == epoch for e in tx[b"SW_SEAL"] + rx[b"SW_ACCEPT"]),
        "epoch changed",
    )
    _one(tx, b"SW_SEAL", lambda f: f[2] == digest, "repeated seal")
    link = _one(tx, b"SW_LINK", lambda f: f[1] == digest, "missing or duplicate link")
    seq = link.fields[0]

    def selected(f):
        return f[0] == seq

    _one(tx, b"SW_LINK", selected, "reused bundle link")
    issue = _one(tx, b"BOND_ISSUE", selected, "missing or duplicate issue")
    _require(issue.fields[3] == channel, "wrong bundle channel")
    origin = issue.fields[1:3]
    repairs = [e for e in tx[b"BOND_REPAIR"] if selected(e.fields)]
    _ordered(cuts[src], pack, cut, seal, link, issue, *repairs)

    # A repair equation or a Swift retry can reconstruct the same native
    # payload. Only the initial source packet's direct first learn qualifies.
    learn = _one(
        rx, b"SW_LEARN", lambda f: f[:2] == (channel, source), "no unique direct learn"
    )
    _require(learn.fields[2] == number, "Swift retry learned first", "unverified")
    _one(rx, b"SW_LEARN", lambda f: f[2] == number, "reused learned number")
    accept = _one(rx, b"SW_ACCEPT", lambda f: f[1] == number, "no unique accept")
    write = _one(rx, b"SW_WRITE", lambda f: f[3] == marker, "no unique native write")
    _require(
        write.fields == (epoch, channel, native, marker), "native receipt mismatch"
    )
    _one(
        rx, b"SW_WRITE", lambda f: f[1:3] == (channel, native), "duplicate native write"
    )
    arrivals = [e for e in rx[b"BOND_RX"] if selected(e.fields)]
    _require(arrivals, "missing first arrival", "unverified")
    first = arrivals[0]
    via = first.fields[1:]
    if bracket:
        # The application may run between the TUN syscall and the commit
        # log. Bind *both* ends of exactly one attempt. Keep the original
        # commit-before-request check available as an independent result.
        attempt = _one(
            rx,
            b"SW_ATTEMPT",
            lambda f: f[3] == marker or f[:3] == write.fields[:3],
            "missing or repeated native attempt",
        )
        _require(attempt.fields == write.fields, "attempt identity mismatch")
        _ordered(cuts[1 - src], first, learn, accept, attempt)
        _require(
            attempt.end <= write.start and write.end <= cuts[1 - src][3],
            "native commit outside fault or before attempt",
        )
    else:
        _ordered(cuts[1 - src], first, learn, accept, write)
    consumed = _one(rx, b"BOND_CONSUMED", selected, "no unique reader receipt")
    _require(
        first.end <= consumed.start and consumed.end <= cuts[1 - src][3],
        "reader receipt outside cut",
    )
    _check_routes(row, event, via)
    _require(
        all(e.fields[1:] in (origin, via) for e in arrivals), "unauthorized arrival"
    )
    info = row["record_trace"]["flows"][f"channel_{channel}"]
    _require(
        info["verified"]["during"].get(f"{via[0]}/{via[1]}", 0) > 0, "unverified route"
    )
    if origin == (event["slot"], event["epoch"]):
        _require(
            all(
                arrival.fields[1:] != origin or arrival.start >= cuts[1 - src][3]
                for arrival in arrivals
            ),
            "original arrived despite continuing cut",
        )
        _require(
            len(repairs) == 1 and repairs[0].fields[1:] == via,
            "no unique sibling repair",
            "unverified",
        )
        status, reason = "proven", "victim repaired via original sibling"
    else:
        _require(origin == via and not repairs, "ambiguous healthy route", "unverified")
        status, reason = "healthy", "initial issue on healthy sibling"
    return dict(
        status=status,
        reason=reason,
        seq=seq,
        channel=channel,
        native=native,
        source=source,
        origin=list(origin),
        via=list(via),
    )


def evaluate(directory, row, *, bracket=False):
    """Return only a bounded verdict and numeric correlations, never raw trace data."""
    try:
        # As in analyze_faults, use the runner's JSON-shaped receipt.
        return _evaluate(Path(directory), row, bracket=bracket)
    except _Stop as exc:
        status, reason = exc.args
        return dict(status=status, reason=reason)
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        OverflowError,
    ):
        return dict(status="invalid", reason="malformed receipt or trace")
