"""Join optional numeric TLS bundle events without capturing inner packet data."""

from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import pairwise
from typing import NamedTuple
import socket
import zlib

PREFIXES = (b"BOND_ISSUE ", b"BOND_REPAIR ", b"BOND_RX ", b"BOND_CONSUMED ")
SKIP_METRICS = (*PREFIXES, b"SW_")


def offsets(directory):
    return [(directory / str(i)).stat().st_size for i in range(2)]


class Metrics:
    """Keep the frequent fault polling path independent of the trace history."""

    def __init__(self, directory):
        self.directory = directory
        self.positions = [0, 0]
        self.logs = ["", ""]

    def read(self):
        for i in range(2):
            path = self.directory / str(i)
            if not path.exists():
                continue
            with path.open("rb") as stream:
                stream.seek(self.positions[i])
                for line in stream:
                    if not line.endswith(b"\n"):
                        break
                    self.positions[i] += len(line)
                    if not line.startswith(SKIP_METRICS):
                        self.logs[i] += line.decode(errors="replace")
        return self.logs.copy()


def bucket(tcp, a, b):
    """FlowKey::crc32 for untagged direct IPv4, single MUX channel."""
    low, high = sorted(
        socket.inet_aton(ip) + port.to_bytes(2, "big") for ip, port in (a, b)
    )
    raw = (
        b"\x06" + low + high
        if tcp
        else b"L2FK\x01\x00\x01\x11\x04" + low + b"\x04" + high
    )
    return zlib.crc32(raw) % 64


def tags(mode, tx, udp, channels=None):
    classes = {"control": 1024, "fence": 1025}
    if mode == "common":
        if channels:
            return {
                **{f"channel_{i}": i for i in range(channels)},
                "user_barrier": 1026,
                "feedback": 1027,
                **classes,
            }
        return {"user_class": 0, **classes}
    return {
        **{
            f"tcp_{i}": bucket(True, s.getsockname(), s.getpeername())
            for i, s in enumerate(tx)
        },
        "udp": bucket(False, udp.getsockname(), udp.getpeername()),
        **classes,
    }


def events(path, bounds, anomalies):
    """Exclude log lines straddling a transition from strict phase counts."""
    start, before, active, restoring, cleared, end = bounds
    with path.open("rb") as stream:
        pos = 0
        for line in stream:
            left = pos
            pos += len(line)
            if pos > end:
                break
            if not line.startswith(PREFIXES) or not line.endswith(b"\n"):
                continue
            kind, *fields = line.split()
            n = {
                b"BOND_ISSUE": 4,
                b"BOND_REPAIR": 3,
                b"BOND_RX": 3,
                b"BOND_CONSUMED": 1,
            }
            if len(fields) != n[kind] or not all(
                x.isdigit() and len(x) <= 20 for x in fields
            ):
                anomalies["malformed"] += 1
                continue
            phase = "transition"
            if pos <= start:
                phase = "setup"
            elif left >= start and pos <= before:
                phase = "before"
            elif left >= active and pos <= restoring:
                phase = "during"
            elif left >= cleared:
                phase = "after"
            yield kind, tuple(map(int, fields)), phase, left, pos


class Receipt(NamedTuple):
    # RX and consumption ordinals are in the same destination log.
    slot: int
    epoch: int
    rx: int
    consumed: int
    during: bool


def ordering(action, origins, receipts, repairs, names, valid):
    """Count distinct repaired data records passed by a later healthy record."""
    if not valid:
        return dict(status="unverified", reason="ambiguous_trace")
    if "user_class" in names.values():
        return dict(status="unverified", reason="class_only")
    if not receipts:
        return dict(status="unverified", reason="no_matched_receipts")
    if any(b != a + 1 for a, b in pairwise(origins)):
        return dict(status="unverified", reason="noncontiguous_issues")

    target = (action["slot"], action["epoch"])
    snapshots = action.get("slots_before", [])
    routes = [
        {(int(slot), values[0]) for slot, values in side.items()} for side in snapshots
    ]
    stable = routes[0] & routes[1] if len(routes) == 2 else set()

    report = dict(status="observed", matched_records=len(receipts), examples={})
    kinds = ("channel", "control", "feedback")
    for kind in kinds:
        report[f"same_{kind}_inversions"] = 0
    high_water = {}
    # Dict insertion order is the actual consumer order. Count each late
    # earlier record once regardless of how many successors passed it.
    for seq in receipts:
        tag = origins[seq][2]
        if tag in (1025, 1026):
            continue
        kind = "control" if tag == 1024 else "feedback" if tag == 1027 else "channel"
        if high_water.get(tag, -1) > seq:
            key = f"same_{kind}_inversions"
            report[key] += 1
            report["examples"].setdefault(key, [seq, high_water[tag]])
        else:
            high_water[tag] = seq
    if any(report[f"same_{kind}_inversions"] for kind in kinds):
        return dict(report, bypass_unverified="inverted_chain")
    if target not in stable:
        return dict(report, bypass_unverified="missing_precut_generation")

    # Index by contiguous issue range and ordering context. A global fence,
    # User barrier or unidentified domain breaks the witness for every class.
    candidates = defaultdict(lambda: defaultdict(list))
    victims = []
    segment = 0
    for seq, (slot, epoch, tag, phase) in origins.items():
        if tag in (1025, 1026) or tag not in names or phase == "setup":
            segment += 1
            continue
        row = receipts.get(seq)
        if not row or not row.during or row.slot == target[0] or row[:2] not in stable:
            continue
        route = (slot, epoch)
        if route == row[:2] and phase == "during" and not repairs[seq]:
            candidates[segment][tag].append(seq)
        elif (
            tag < 1024
            and route == target
            and phase in ("before", "during")
            and repairs[seq] == 1
        ):
            victims.append((segment, seq, tag))
    report["eligible_victims"] = len(victims)
    if not victims:
        return dict(report, bypass_unverified="no_verified_victim")

    def example(seq, later):
        victim, healthy = receipts[seq], receipts[later]
        return dict(
            victim=seq,
            later=later,
            origin=target,
            repaired_via=victim[:2],
            healthy_via=healthy[:2],
            tags=[origins[seq][2], origins[later][2]],
            victim_rx_consumed=victim[2:4],
            later_rx_consumed=healthy[2:4],
            before_repair_rx=healthy.consumed < victim.rx,
            victim_issue=origins[seq][3],
        )

    hub = "udp" in names.values()
    for kind in kinds:
        report[f"later_{kind}"] = 0
        report[f"before_repair_rx_{kind}"] = 0
    for segment, seq, tag in victims:
        victim = receipts[seq]
        witnesses = {}
        for other, successors in candidates[segment].items():
            if other == tag:
                continue
            kind = (
                "control"
                if other == 1024
                else "feedback"
                if other == 1027
                else "channel"
            )
            # Each healthy context has monotonic consumption by the check above.
            # First RX can reorder, so inspect all successors consumed in time.
            for i in range(bisect_right(successors, seq), len(successors)):
                later = successors[i]
                healthy = receipts[later]
                if healthy.consumed >= victim.consumed:
                    break
                if healthy.rx < victim.rx:
                    # Keep one strict witness for each ordered Hub bucket
                    # pair even if another bucket had an earlier consumer.
                    if hub and kind == "channel" and healthy.consumed < victim.rx:
                        pair = f"{names[tag]}>{names[other]}"
                        if pair not in report.setdefault("hub_passes", {}):
                            report["hub_passes"][pair] = example(seq, later)
                    if (
                        kind not in witnesses
                        or healthy.consumed < receipts[witnesses[kind]].consumed
                    ):
                        witnesses[kind] = later
                    break
        for kind, later in witnesses.items():
            healthy = receipts[later]
            report[f"later_{kind}"] += 1
            early = healthy.consumed < victim.rx
            report[f"before_repair_rx_{kind}"] += early
            first = report["examples"].get(kind)
            if not first or (early and not first["before_repair_rx"]):
                report["examples"][kind] = example(seq, later)
    return report


def hub_witness(info, target, seq, origin, via, phases, repairs, positions):
    """Keep one sequence per route and phase without retaining packet contents."""
    issue, sent, rx, final = phases
    if issue not in ("before", "during", "after"):
        return
    if repairs == 0 and origin == via and issue == sent == rx == final:
        group = issue
    elif (
        repairs == 1
        and origin == target
        and via[0] != target[0]
        and issue in ("before", "during")
        and sent == rx == final == "during"
    ):
        group = "repair_" + issue
    else:
        return
    route = f"{via[0]}/{via[1]}"
    samples = info.setdefault("route_witnesses", {}).setdefault(group, {})
    if route not in samples and len(samples) < 16:
        samples[route] = dict(
            seq=seq,
            origin=origin,
            via=via,
            phases=phases,
            repairs=repairs,
            rx_consumed=positions,
        )


def summarize(directory, src, start, action, labels, tail_count=None):
    """Attribute the first received copy only. Later duplicates earn no credit."""
    anomalies = Counter()
    cuts = [
        start,
        *(
            action["trace_" + key]
            for key in ("before", "active", "restoring", "cleared")
        ),
        offsets(directory),
    ]
    visits = {}
    origins = {}
    repairs = Counter()
    receipts = {}
    received = {}
    consumed = {}
    ambiguous = set()
    offer = action.get("trace_offer")
    request = action.get("trace_request")
    in_window = defaultdict(set)
    for node in (src, 1 - src):
        bounds = [c[node] for c in cuts]
        for rank, (kind, fields, phase, left, pos) in enumerate(
            events(directory / str(node), bounds, anomalies)
        ):
            seq = fields[0]
            bracketed = (
                offer and request and offer[node] <= left and pos <= request[node]
            )
            if node == src and kind in (b"BOND_ISSUE", b"BOND_REPAIR"):
                if bracketed:
                    in_window[seq].add(kind)
                if kind == b"BOND_ISSUE":
                    if seq in origins:
                        anomalies["duplicate_issue"] += 1
                        ambiguous.add(seq)
                    origins[seq] = (*fields[1:], phase)
                else:
                    repairs[seq] += 1
                    if seq not in origins:
                        anomalies["repair_without_issue"] += 1
                visits.setdefault(fields[:3], phase)
            elif node != src and kind == b"BOND_RX":
                if bracketed and seq not in received:
                    in_window[seq].add(kind)
                received.setdefault(seq, (fields, phase, rank))
            elif node != src and kind == b"BOND_CONSUMED":
                if bracketed:
                    in_window[seq].add(kind)
                if seq in consumed:
                    anomalies["duplicate_consumption"] += 1
                    ambiguous.add(seq)
                elif seq not in received:
                    anomalies["consumed_without_prior_rx"] += 1
                    ambiguous.add(seq)
                consumed[seq] = (phase, rank)

    channel_trace = "user_barrier" in labels
    if channel_trace or "user_class" in labels:
        known = set(labels.values())
        unexpected = sum(tag not in known for _, _, tag, _ in origins.values())
        if unexpected:
            anomalies["unrecognized_common_tag"] = unexpected
    collisions = sorted(
        k
        for k, n in Counter(labels.values()).items()
        if n > 1 or k == 0 and "user_class" not in labels and not channel_trace
    )
    reports = {}
    for name in labels:
        reports[name] = {
            "verified": defaultdict(Counter),
            "examples": {},
            "migrated": 0,
        }
    names = {tag: name for name, tag in labels.items() if tag not in collisions}
    # Bracket the final send and verified request in each daemon's log.
    # Common can pack several application packets into a single user record.
    # Never infer a UDP record from channel number or packet count alone.
    tail = {}
    tail_seq = None
    if tail_count and "udp" in names.values():
        seqs = [
            seq
            for seq, (_, _, tag, issue) in origins.items()
            if tag == labels["udp"] and issue != "setup"
        ]
        tail.update(expected=tail_count, observed=len(seqs))
        if len(seqs) == tail_count:
            tail_seq = max(seqs)
    if tail_count and offer and request:
        udp_tag = labels.get("udp")
        candidates = [
            seq
            for seq, (_, _, tag, _) in origins.items()
            if b"BOND_ISSUE" in in_window.get(seq, ())
            # A full fence can also carry user data during a transition.
            and (tag == udp_tag if udp_tag is not None else tag not in (1024, 1027))
        ]
        tail["window_issues"] = len(candidates)
        arrivals = [seq for seq in candidates if b"BOND_RX" in in_window[seq]]
        tail["window_arrivals"] = len(arrivals)
        tail["window_consumed"] = sum(
            b"BOND_CONSUMED" in in_window[seq] for seq in arrivals
        )
        # Bound the retained examples even on busy or inconclusive cuts.
        tail["candidates"] = [
            dict(
                seq=seq,
                tag=origins[seq][2],
                origin=origins[seq][:2],
                via=received[seq][0][1:] if b"BOND_RX" in in_window[seq] else None,
                consumed=b"BOND_CONSUMED" in in_window[seq],
                repairs=repairs[seq],
            )
            for seq in candidates[:8]
        ]
        if channel_trace and len(candidates) == 1:
            tail_seq = candidates[0]
            tail["association"] = "unique_common_user"
        elif tail_seq is not None and candidates == [tail_seq]:
            tail["association"] = "unique_hub_udp"
    for seq, (final, final_rank) in consumed.items():
        if final == "setup" or seq in ambiguous:
            continue
        if seq not in origins or seq not in received:
            anomalies["missing_origin_or_rx"] += 1
            continue
        origin_slot, origin_epoch, tag, issue = origins[seq]
        path, rx, rx_rank = received[seq]
        _, slot, epoch = path
        sent = visits.get(path)
        if sent is None:
            anomalies["unmatched_generation"] += 1
            continue
        if tag not in names or issue == "setup":
            continue
        receipts[seq] = Receipt(
            slot, epoch, rx_rank, final_rank, sent == rx == final == "during"
        )
        info = reports[names[tag]]
        target = action["slot"], action["epoch"]
        victim = (origin_slot, origin_epoch) == target
        if "udp" in labels and not collisions:
            hub_witness(
                info,
                target,
                seq,
                (origin_slot, origin_epoch),
                (slot, epoch),
                (issue, sent, rx, final),
                repairs[seq],
                (rx_rank, final_rank),
            )
        if seq == tail_seq:
            tail.update(
                seq=seq,
                tag=tag,
                repairs=repairs[seq],
                rx_consumed=[rx_rank, final_rank],
                bracketed={b"BOND_ISSUE", b"BOND_REPAIR", b"BOND_RX"}.issubset(
                    in_window[seq]
                ),
                origin=[origin_slot, origin_epoch],
                via=[slot, epoch],
                phases=[issue, sent, rx, final],
                victim_issued_during=victim and issue == "during",
            )
        if (slot, epoch) != (origin_slot, origin_epoch):
            info["migrated"] += 1
            if victim and slot != origin_slot and sent == "during":
                info.setdefault(
                    "victim_repair",
                    dict(
                        seq=seq,
                        origin=[origin_slot, origin_epoch],
                        via=[slot, epoch],
                        phases=[issue, sent, rx, final],
                    ),
                )
        if issue == sent == rx == final and final in ("before", "during", "after"):
            lane = f"{slot}/{epoch}"
            info["verified"][final][lane] += 1
            info["examples"].setdefault(final, {}).setdefault(lane, seq)

    if channel_trace:
        scope = "common_channels"
    elif "user_class" in labels:
        scope = "class"
    else:
        scope = "direct_ipv4_bucket"
    return dict(
        anomalies=anomalies,
        collisions=collisions,
        flows=reports,
        tail=tail,
        unverified=sorted(
            name for name, info in reports.items() if not info["verified"]
        ),
        scope=scope,
        ordering=ordering(
            action, origins, receipts, repairs, names, not anomalies and not collisions
        ),
    )
