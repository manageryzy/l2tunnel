"""Pre-fault and restored path proofs for isolated Hub hairpin tests."""

from . import forward_audit as audit


def view(events, marker):
    return {
        node: [e for e in rows if e[0] == "BOND_MAP" or e[1] == marker]
        for node, rows in events.items()
    }


def snapshot(directory, row, phase):
    """Capture offsets in both the full log and the quiet packet's view."""
    events = audit.capture(directory)
    row[phase + "_full"] = {node: len(rows) for node, rows in events.items()}
    row[phase + "_offsets"] = {
        node: len(rows) for node, rows in view(events, row["marker"]).items()
    }


def indices(width, phase):
    first = 100 if phase == "before" else 200
    return range(first, first + width + 1)


def path(row, marker, events, replacement):
    """Check one clean application datagram against both TLS legs."""
    packet = audit.decode(dict(row, marker=marker), view(events, marker))
    for node, lines in packet.items():
        audit.check_stages(node, lines, dict(row, refuse=False))
    routes = {}
    for leg, sender, receiver in (("up", "origin", "hub"), ("down", "hub", "dest")):
        (issue,) = [item[1:] for item in packet[sender] if item[0] == "HF_ISSUE"]
        seq, slot, generation = issue
        expected = audit.initial(slot)
        if replacement and leg == row["leg"] and slot == row["slot"]:
            expected = replacement[1]
        audit.require(
            slot < row["lanes"]
            and generation == expected
            and not any(e[0] == "HF_REPAIR" for e in packet[sender])
            and [e[1:] for e in packet[receiver] if e[0] == "HF_RX"] == [issue]
            and ("HF_READ", seq, 0, 0) in packet[receiver],
            f"unconfirmed {leg} probe route",
        )
        routes[leg] = [seq, slot, generation]
    return routes


def check(row):
    """Return actual paths and first observed useful delivery on the restored slot."""
    events = row["path_evidence"]
    width, leg, slot = row["lanes"], row["leg"], row["slot"]
    proof = row["forward_proof"]
    hold = audit.validate_hold(row, proof)
    audit.require(
        hold["status"] != "legacy" and view(events, row["marker"]) == proof["evidence"],
        "tail evidence diverged",
    )
    for node, lines in events.items():
        cut, end, post = (
            row[key][node] for key in ("cut_full", "hold_full", "post_full")
        )
        audit.require(
            all(audit.uint(i) for i in (cut, end, post))
            and cut < end <= post < len(lines),
            "invalid phase offsets",
        )
        for key, i in (("cut_offsets", cut), ("hold_offsets", end)):
            trimmed = view({node: lines[:i]}, row["marker"])[node]
            audit.require(len(trimmed) == row[key][node], "quiet offsets diverged")
        for i, event in enumerate(lines):
            if event[0] == "BOND_MAP":
                audit.require(i < post, "late registration during restored delivery")
                continue
            if i < cut:
                valid = event[1] in indices(width, "before")
            elif i < post:
                valid = event[1] == row["marker"]
            else:
                valid = event[1] in indices(width, "after")
            audit.require(valid, "unexpected marker phase or late duplicate")
    result = {}
    for phase in ("before", "after"):
        expected = list(indices(width, phase))
        readings = row[phase + "_reads"]
        audit.require([r[0] for r in readings] == expected, "probe receipt count/order")
        repair = hold["replacement"] if phase == "after" else None
        paths = []
        previous = 0.0
        for marker, sent, received in readings:
            audit.require(
                previous <= sent < received < sent + 0.5
                and (
                    received < row["cut"]
                    if phase == "before"
                    else sent >= row["restored"]
                ),
                "probe time outside phase",
            )
            previous = received
            paths.append(path(row, marker, events, repair))
        result[phase] = paths
        audit.require(len({p[leg][1] for p in paths}) >= 2, "no sibling traffic")
        hits = [i for i, p in enumerate(paths) if p[leg][1] == slot]
        audit.require(hits, f"{phase} application packet never used selected slot")
        if phase == "after":
            result["useful_ms"] = (readings[hits[0]][2] - row["restored"]) * 1000
    for hop in ("up", "down"):
        sequences = (
            [packet[hop][0] for packet in result["before"]]
            + [proof[hop]["sequence"]]
            + [packet[hop][0] for packet in result["after"]]
        )
        audit.require(
            sequences == sorted(set(sequences)), "reused or reversed record sequence"
        )
    return result
