"""Offline replay of Hub forwarding before, during and after a lane fault."""

from copy import deepcopy
import unittest

from tools.tls_bundle_lab import forward_audit as audit
from tools.tls_bundle_lab import forward_path
from tools.tls_bundle_lab.test_forward_audit import held_trial, proof, trial


def fixture(leg="down", width=2, slot=0, refuse=False):
    row, logs = held_trial(leg, width, slot)
    row["refuse"] = refuse
    if refuse:
        logs["dest"] = logs["dest"].replace(
            "HF_CLIENT_TRY", "HF_REFUSED 8 91 0 0 0 11 22 33 44\nHF_CLIENT_TRY"
        )
        row["hold_offsets"]["dest"] += 1
    tail = row["forward_proof"] = proof(row, logs)
    events = row["path_evidence"] = deepcopy(tail["evidence"])
    for phase in ("before", "after"):
        readings = row[phase + "_reads"] = []
        start = 1 if phase == "before" else row["restored"]
        for i, marker in enumerate(forward_path.indices(width, phase)):
            sent = start + i / 16
            readings.append([marker, sent, sent + 1 / 32])
            # A clear packet uses the same slot number on two distinct sessions.
            lane = i % width
            _, clean = trial(leg, width, lane)
            for node, text in clean.items():
                packet = []
                for line in text.splitlines():
                    if not line.startswith("HF_") or line.startswith("HF_REPAIR"):
                        continue
                    kind, *args = line.split()
                    e = [kind, *map(int, args)]
                    e[1], e[-1] = marker, marker
                    if kind in ("HF_RX", "HF_READ", "HF_ISSUE"):
                        e[3] = i + (1 if phase == "before" else 8)
                    if kind in ("HF_ISSUE", "HF_RX"):
                        up = node == "origin" or (node == "hub" and kind == "HF_RX")
                        changed = (
                            phase == "after" and lane == slot and up == (leg == "up")
                        )
                        e[4:6] = [lane, 5 if changed else audit.initial(lane)]
                    packet.append(e)
                lines = events[node]
                if phase == "before":
                    at = row.setdefault("cut_full", {}).get(
                        node, row["cut_offsets"][node]
                    )
                    lines[at:at] = packet
                    row["cut_full"][node] = at + len(packet)
                else:
                    row.setdefault("post_full", {}).setdefault(node, len(lines))
                    lines.extend(packet)
    row["hold_full"] = {
        n: row["cut_full"][n] + row["hold_offsets"][n] - row["cut_offsets"][n]
        for n in events
    }
    return row


class ForwardPathTests(unittest.TestCase):
    def test_useful_on_selected_slot_both_legs(self):
        for width in (2, 4):
            for leg in ("up", "down"):
                for slot in range(width):
                    with self.subTest(width=width, leg=leg, slot=slot):
                        paths = forward_path.check(fixture(leg, width, slot))
                        self.assertEqual(
                            paths["before"][slot][leg],
                            [1 + slot, slot, audit.initial(slot)],
                        )
                        self.assertEqual(paths["after"][slot][leg], [8 + slot, slot, 5])
                        self.assertEqual(
                            paths["useful_ms"], (slot / 16 + 1 / 32) * 1000
                        )

    def test_stage_hash(self):
        row = fixture()
        e = next(e for e in row["path_evidence"]["hub"] if e[:2] == ["HF_FORWARD", 101])
        e[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            forward_path.check(row)

    def test_overlapping_or_reused_records(self):
        row = fixture()
        row["after_reads"][1][1] = row["after_reads"][0][1]
        with self.assertRaisesRegex(ValueError, "probe time"):
            forward_path.check(row)
        row = fixture()
        for lines in row["path_evidence"].values():
            for event in lines:
                if event[0] in ("HF_ISSUE", "HF_RX", "HF_READ") and event[1] == 201:
                    event[3] = 8
        with self.assertRaisesRegex(ValueError, "reused"):
            forward_path.check(row)

    def test_misplaced_phase(self):
        row = fixture()
        row["post_full"]["dest"] += 1
        with self.assertRaisesRegex(ValueError, "marker phase"):
            forward_path.check(row)

    def test_matching_stale_generation_at_both_ends(self):
        row = fixture("up")
        for node, kind in (("origin", "HF_ISSUE"), ("hub", "HF_RX")):
            e = next(e for e in row["path_evidence"][node] if e[:2] == [kind, 200])
            e[5] = 0
        with self.assertRaisesRegex(ValueError, "unconfirmed up"):
            forward_path.check(row)

    def test_exactly_one_would_block_for_injected_record(self):
        for copies in (0, 2):
            with self.subTest(copies=copies):
                row = fixture(refuse=True)
                forward_path.check(row)
                for evidence, offsets in (
                    ("path_evidence", "hold_full"),
                    ("forward_proof", "hold_offsets"),
                ):
                    records = (
                        row[evidence]
                        if evidence == "path_evidence"
                        else row[evidence]["evidence"]
                    )
                    lines = records["dest"]
                    at = next(i for i, e in enumerate(lines) if e[0] == "HF_REFUSED")
                    lines[at : at + 1] = [lines[at]] * copies
                    row[offsets]["dest"] += copies - 1
                row["post_full"]["dest"] += copies - 1
                with self.assertRaisesRegex(ValueError, "dest handoff count"):
                    forward_path.check(row)
