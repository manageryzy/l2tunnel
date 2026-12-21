"""Audit one quiet UDP datagram across two distinct Hub TLS sessions.

Call evaluate(directory, row) before removing origin.log, hub.log and dest.log.
Use forward_audit.py DIR to replay saved forward_proof evidence. A nonvictim
is a clean delivery which happened to use another slot. Each observed group
(width, leg, slot, duration, MTU) needs at least one verified victim.
Legacy trials without both log snapshots and the start of removal are reported
separately and never count towards hold coverage.

HF_ISSUE/REPAIR are admissions to a writer. HF_RX records successful inbox
insertions, including late copies. Only the first local RX can establish the
delivery route. READ is the handoff to the decoder, OPEN its authenticated
dispatch. The fabric and native-write markers bracket successful handoffs.
Only the application's verified read determines the delivery deadline.
"""

import argparse
from collections import Counter
import json
import math
from pathlib import Path


NODES = ("origin", "hub", "dest")
LIMIT = 128
U64 = 1 << 64
STAGES = {
    "HF_ISSUE",
    "HF_REPAIR",
    "HF_RX",
    "HF_READ",
    "HF_OPEN",
    "HF_INGRESS",
    "HF_FORWARD_TRY",
    "HF_FORWARD",
    "HF_CLIENT_TRY",
    "HF_REFUSED",
    "HF_CLIENT_OK",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def uint(value, limit=U64):
    return type(value) is int and 0 <= value < limit


def capture(directory):
    """Retain only bounded numeric events in their local stderr order."""
    evidence = {}
    for node in NODES:
        events = evidence[node] = []
        with (directory / f"{node}.log").open("rb") as stream:
            for line in stream:
                if b"HF_" not in line and b"BOND_MAP" not in line:
                    continue
                require(line.endswith(b"\n"), "truncated event")
                kind, *args = line.split()
                name = kind.decode("ascii")
                require(name in STAGES or name == "BOND_MAP", "unknown event")
                require(
                    len(args) == (4 if name == "BOND_MAP" else 9)
                    and all(
                        v.isdigit() and len(v) <= 20 and int(v) < U64 for v in args
                    ),
                    "malformed event",
                )
                events.append([name, *map(int, args)])
                require(len(events) <= LIMIT, "too many events")
    return evidence


def event_counts(directory):
    """Capture numeric event boundaries using the same parser as the replay."""
    return {node: len(events) for node, events in capture(directory).items()}


def validate_run(row):
    width, slot, leg = row["lanes"], row["slot"], row["leg"]
    require(
        uint(width) and width in (2, 4) and uint(slot, width) and leg in ("up", "down"),
        "invalid target",
    )
    require(
        all(uint(row[k], 1 << 32) and row[k] for k in ("source_peer", "target_peer"))
        and row["source_peer"] != row["target_peer"],
        "invalid peer ids",
    )
    require(
        uint(row["challenge"])
        and uint(row["marker"])
        and row["marker"]
        and uint(row["cut_port"], 65536)
        and row["cut_port"]
        and uint(row["blocked"])
        and row["blocked"],
        "invalid challenge or missing filter hits",
    )
    require(
        uint(row["deliveries"])
        and row["deliveries"] == 1
        and uint(row["wrong"])
        and row["wrong"] == 0,
        "application delivery count or bytes",
    )
    times = [row[k] for k in ("cut", "sent", "received", "restored")]
    require(
        all(type(t) in (int, float) and math.isfinite(t) and t >= 0 for t in times),
        "missing or invalid timestamps",
    )
    cut, sent, received, restored = times
    require(cut <= sent < received < restored, "outside hold")
    require(received < sent + 0.5, "application deadline")


def initial(slot):
    # Slot zero is the original authenticated parent socket.
    return int(slot != 0)


def decode(row, evidence):
    """Join original ports both ways. A second 0/0 is a new parent."""
    width = row["lanes"]
    require(type(evidence) is dict and set(evidence) == set(NODES), "daemon set")
    clients, hub = Counter(), Counter()
    affected = "origin" if row["leg"] == "up" else "dest"
    packet = None
    events = {}
    for node in NODES:
        rows = evidence[node]
        require(type(rows) is list and len(rows) <= LIMIT, "event count")
        seen, ports = set(), set()
        events[node] = []
        for line in rows:
            require(type(line) is list and line, "event shape")
            kind, *fields = line
            require(all(map(uint, fields)), "event numbers")
            if kind == "BOND_MAP":
                slot, epoch, local, peer = fields
                require(
                    slot < width
                    and epoch >= initial(slot)
                    and 0 < local < 65536
                    and 0 < peer < 65536
                    and (local if node == "hub" else peer) == 11962,
                    "invalid slot mapping",
                )
                if epoch > initial(slot):
                    # Rejoins may be present at drain. Never use them as
                    # evidence for the original assignment or healthy sibling.
                    continue
                require(not events[node], "late original slot or new parent")
                if node == "hub":
                    hub[slot, peer, local] += 1
                else:
                    require(slot not in seen, "duplicate slot or new parent")
                    require(local not in ports, "ambiguous local port")
                    seen.add(slot)
                    ports.add(local)
                    clients[slot, local, peer] += 1
                    if node == affected and slot == row["slot"]:
                        require(local == row["cut_port"], "filter port mismatch")
                continue
            require(kind in STAGES and len(fields) == 9, "unknown event shape")
            marker, challenge, a, b, c, *digest = fields
            require(
                marker == row["marker"] and challenge == row["challenge"],
                "unexpected datagram",
            )
            if packet is None:
                packet = digest
            require(packet == digest, "packet hash mismatch")
            events[node].append((kind, a, b, c))
        if node != "hub":
            require(len(seen) == width, "missing original slot")
    require(clients == hub, "client and Hub slot mappings disagree")
    return events


def check_stages(node, events, row):
    # FORWARD is logged just after the non-blocking enqueue. Its consumer
    # may have logged ISSUE first. Both must follow the known intended TRY.
    names = [e[0] for e in events]
    if node == "hub":
        source, target = row["source_peer"], row["target_peer"]
        for stage, args in (
            ("HF_INGRESS", (source, 0, 0)),
            ("HF_FORWARD_TRY", (source, target, 0)),
            ("HF_FORWARD", (source, target, 0)),
        ):
            require((stage, *args) in events, "wrong or missing fabric peer")
        require(
            names.count("HF_FORWARD") == 1
            and names.index("HF_FORWARD") > names.index("HF_FORWARD_TRY"),
            "fabric handoff order",
        )
        names.remove("HF_FORWARD")
    for kind, *args in events:
        if kind in ("HF_OPEN", "HF_CLIENT_TRY", "HF_CLIENT_OK", "HF_REFUSED"):
            require(args == [0, 0, 0], "unexpected stage arguments")
    # A late copy may appear anywhere after the first RX. check_leg verifies
    # *every* receipt against the dispatch which could have produced it.
    expected = {
        "origin": ["HF_ISSUE"],
        "hub": [
            "HF_RX",
            "HF_READ",
            "HF_OPEN",
            "HF_INGRESS",
            "HF_FORWARD_TRY",
            "HF_ISSUE",
        ],
        "dest": ["HF_RX", "HF_READ", "HF_OPEN", "HF_CLIENT_TRY", "HF_CLIENT_OK"],
    }[node]
    if node == "dest" and row.get("refuse", False):
        expected.insert(expected.index("HF_CLIENT_TRY"), "HF_REFUSED")
    if node != "origin":
        require(names and names[0] == "HF_RX", "receive must precede handoff")
        names = names[:1] + [k for k in names[1:] if k != "HF_RX"]
    if node != "dest" and "HF_REPAIR" in names:
        expected.append("HF_REPAIR")
    require(names == expected, f"{node} handoff count or order")


def check_leg(row, leg, sender, receiver):
    # Sequence numbers are local to each session. The Hub's incoming and
    # outgoing records may legitimately have equal sequence numbers.
    (issue,) = [event[1:] for event in sender if event[0] == "HF_ISSUE"]
    seq, slot, epoch = issue
    require(
        seq < U64 - 1 and slot < row["lanes"] and epoch == initial(slot),
        f"{leg} invalid initial assignment",
    )
    repairs = [event[1:] for event in sender if event[0] == "HF_REPAIR"]
    arrivals = [event[1:] for event in receiver if event[0] == "HF_RX"]
    require(("HF_READ", seq, 0, 0) in receiver, f"{leg} wrong reader sequence")
    result = dict(sequence=seq, assigned=slot, first_rx=arrivals[0][1])
    if leg != row["leg"] or slot != row["slot"]:
        require(not repairs and arrivals == [issue], f"{leg} unhealthy clear path")
        return result
    require(len(repairs) == 1, "missing or ambiguous repair")
    repair = repairs[0]
    via = repair[1]
    require(
        via != slot and via < row["lanes"] and repair == (seq, via, initial(via)),
        "repair must use original sibling",
    )
    require(
        arrivals in ([repair], [repair, issue]),
        "first receipt must be the unique sibling repair",
    )
    return dict(result, repair_slot=via, late_original=len(arrivals) == 2)


def classify(row, evidence):
    """Replay saved evidence, independent of any stored verdict."""
    validate_run(row)
    events = decode(row, evidence)
    for node, records in events.items():
        check_stages(node, records, row)
    up = check_leg(row, "up", events["origin"], events["hub"])
    down = check_leg(row, "down", events["hub"], events["dest"])
    victim = up if row["leg"] == "up" else down
    return dict(
        status="verified" if "repair_slot" in victim else "nonvictim",
        reasons=[],
        delivery_ms=(row["received"] - row["sent"]) * 1000,
        repair_slot=victim.get("repair_slot"),
        up=up,
        down=down,
    )


def validate_hold(row, proof):
    """Require a complete chain within the filter interval on all three logs.

    Replay the original proof first, including its checks on every late RX.
    The event offsets are per-process counts, never cross-host timestamps.
    A matching post-hold join establishes slot registration only.
    """
    evidence = proof["evidence"]
    verdict = classify(row, evidence)
    require(
        {key: value for key, value in proof.items() if key != "hold"}
        == dict(verdict, evidence=evidence),
        "stale forwarding verdict",
    )
    keys = {"cut_offsets", "hold_offsets", "removing"}
    if keys.isdisjoint(row):
        require("hold" not in proof, "missing hold evidence")
        return dict(status="legacy", replacement=None)
    require(keys.issubset(row), "incomplete hold evidence")
    removing = row["removing"]
    require(
        type(removing) in (int, float)
        and math.isfinite(removing)
        and row["sent"] < row["received"] < removing <= row["restored"]
        and row["seconds"] in (0.5, 3, 15)
        and removing - row["cut"] >= row["seconds"],
        "outside measured hold",
    )
    slot = row["slot"]
    generation = initial(slot)
    require(
        uint(row["generation"]) and row["generation"] == generation,
        "wrong filter generation",
    )
    for boundary in (row["cut_offsets"], row["hold_offsets"]):
        require(type(boundary) is dict and set(boundary) == set(NODES), "offset nodes")
    affected, receiver = ("origin", "hub") if row["leg"] == "up" else ("dest", "dest")
    joins = {}
    for node, rows in evidence.items():
        start, end = row["cut_offsets"][node], row["hold_offsets"][node]
        expected = row["lanes"] * (2 if node == "hub" else 1)
        require(
            uint(start)
            and uint(end)
            and expected == start < end <= len(rows)
            and all(e[0] == "BOND_MAP" and e[2] == initial(e[1]) for e in rows[:start]),
            f"{node} missing original slots or bad boundaries",
        )
        for index, event in enumerate(rows[start:], start):
            kind = event[0]
            if kind == "BOND_MAP":
                _, index_slot, epoch, local, remote = event
                require(
                    index >= end
                    and node in (affected, "hub")
                    and node not in joins
                    and index_slot == slot
                    and epoch > generation,
                    "premature or ambiguous replacement",
                )
                port = remote if node == "hub" else local
                joins[node] = [slot, epoch, port]
            else:
                # HF_RX marker challenge sequence slot generation hash[4]
                original = (
                    node == receiver
                    and kind == "HF_RX"
                    and event[4:6] == [slot, generation]
                )
                require(
                    (index >= end) == original,
                    f"{node} original RX during hold or late handoff",
                )
    replacement = joins.get(affected)
    require(
        replacement == joins.get("hub")
        and (replacement is not None or row["seconds"] == 0.5),
        "missing or mismatched replacement",
    )
    if replacement is not None:
        originals = evidence[affected][: row["cut_offsets"][affected]]
        require(
            all(event[3] != replacement[2] for event in originals),
            "replacement reused original client port",
        )
    result = dict(status=verdict["status"], replacement=replacement)
    require(proof.get("hold", result) == result, "stale hold verdict")
    return result


ERRORS = (ValueError, KeyError, TypeError, IndexError, OverflowError, OSError)


def evaluate(directory, row):
    """Collect the three logs while still in the trial's private directory."""
    try:
        return evaluate_evidence(capture(directory), row)
    except ERRORS as error:
        return dict(status="failed", reasons=[str(error)[:100]])


def evaluate_evidence(evidence, row):
    """Evaluate just the quiet marker plus all maps, using offsets in that view."""
    proof = dict(evidence=evidence)
    try:
        proof.update(classify(row, evidence))
        hold = validate_hold(row, proof)
        if hold["status"] != "legacy":
            proof["hold"] = hold
    except ERRORS as error:
        proof.update(status="failed", reasons=[str(error)[:100]])
    return proof


def audit(directory, matrix=None):
    groups = Counter()
    legacy = Counter()
    failures = []
    challenges = set()
    if matrix:
        for lanes in (2, 4):
            for leg in ("up", "down"):
                for slot in range(lanes):
                    for seconds in (3,) if matrix == "refuse" else (0.5, 3, 15):
                        groups[f"{lanes}/{leg}/{slot}/{seconds:g}/1500"] = 0
    hashes = None
    for path in sorted(directory.glob("*.json")):
        try:
            row = json.loads(path.read_text())
            proof = row["forward_proof"]
            hold = validate_hold(row, proof)
            if matrix:
                require(
                    "path_evidence" in row
                    and "hold" in proof
                    and row["refuse"] is (matrix == "refuse")
                    and row["mtu"] == 1500
                    and (matrix != "refuse" or row["seconds"] == 3),
                    "incomplete paths or wrong matrix",
                )
                builds = (row["daemon"], row["ctl"])
                require(
                    all(
                        isinstance(s, str)
                        and len(s) == 64
                        and set(s) <= set("0123456789abcdef")
                        for s in builds
                    ),
                    "invalid build hash",
                )
                if hashes is None:
                    hashes = builds
                require(hashes == builds, "different builds in matrix")
            phase_keys = {
                "path_evidence",
                "paths",
                "cut_full",
                "hold_full",
                "post_full",
                "before_reads",
                "after_reads",
            }
            if not phase_keys.isdisjoint(row):
                require(phase_keys.issubset(row), "incomplete path evidence")
                if __package__:
                    from . import forward_path
                else:
                    import sys

                    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                    from tls_bundle_lab import forward_path
                require(
                    row["paths"] == forward_path.check(row), "path evidence mismatch"
                )
            old = hold["status"] == "legacy"
            require(old or proof.get("hold") == hold, "missing hold verdict")
            # The runner verifies parent continuity and the post-fault
            # roundtrip after evaluate() has captured the quiet interval.
            require(
                row["ok"] is True
                and row["witness"] is True
                and row["stream"] is False
                and row["parent_counts"] == [2, 1, 1]
                and all(map(uint, row["parent_counts"]))
                and uint(row["generation"])
                and row["generation"] == initial(row["slot"])
                and uint(row["warm"])
                and 1 <= row["warm"] <= 12
                and row["marker"] == row["warm"] + 1
                and uint(row["mtu"])
                and row["mtu"] in (1500, 8192)
                and row["seconds"] in (0.5, 3, 15)
                and row["restored"] >= row["cut"] + row["seconds"],
                "incomplete run or mismatched fault settings",
            )
            require(row["challenge"] not in challenges, "duplicate trial challenge")
            challenges.add(row["challenge"])
            group = (
                f"{row['lanes']}/{row['leg']}/{row['slot']}/"
                f"{row['seconds']:g}/{row['mtu']}"
            )
            groups[group] += int(hold["status"] == "verified")
            if old:
                legacy[group] += int(proof["status"] == "verified")
        except ERRORS as error:
            failures.append([path.name, str(error)[:100]])
    print(
        json.dumps(
            dict(verified_per_group=groups, legacy_per_group=legacy, invalid=failures)
        )
    )
    return 1 if failures else 0 if groups and all(groups.values()) else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--matrix",
        choices=["clear", "refuse"],
        help="require every width, leg, slot and duration at MTU 1500 for one build",
    )
    args = parser.parse_args()
    raise SystemExit(audit(args.directory, args.matrix))
