"""Reproduce the three forwarding log streams without traffic or daemons."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import forward_audit as audit


def marker(stage, a=0, b=0, c=0):
    return f"HF_{stage} 8 91 {a} {b} {c} 11 22 33 44\n"


def trial(leg="down", width=2, slot=0, miss=False):
    sibling = (slot + 1) % width
    ports = dict(origin=30200, dest=30300)
    row = dict(
        ok=True,
        witness=True,
        stream=False,
        warm=7,
        seconds=0.5,
        mtu=1500,
        parent_counts=[2, 1, 1],
        generation=int(slot != 0),
        lanes=width,
        leg=leg,
        slot=slot,
        cut_port=ports["origin" if leg == "up" else "dest"] + slot,
        source_peer=13,
        target_peer=17,
        marker=8,
        challenge=91,
        cut=2,
        sent=2.125,
        received=2.375,
        restored=3,
        blocked=7,
        deliveries=1,
        wrong=0,
    )
    logs = dict.fromkeys(audit.NODES, "ignored unrelated log\n")
    for node, base in ports.items():
        for i in range(width):
            logs[node] += f"BOND_MAP {i} {int(i != 0)} {base + i} 11962\n"
            logs["hub"] += f"BOND_MAP {i} {int(i != 0)} 11962 {base + i}\n"
    for direction, tx, rx in (("up", "origin", "hub"), ("down", "hub", "dest")):
        # Deliberately collide the two sessions' sequence numbers and slot
        # assignments. A cut on one leg must not imply a cut on the other.
        route = sibling if miss and direction == leg else slot
        logs[tx] += marker("ISSUE", 7, route, int(route != 0))
        if direction == leg and not miss:
            route = sibling
            logs[tx] += marker("REPAIR", 7, route, int(route != 0))
        logs[rx] += marker("RX", 7, route, int(route != 0))
        logs[rx] += marker("READ", 7) + marker("OPEN")
        if rx == "hub":
            logs[rx] += marker("INGRESS", 13)
            logs[rx] += marker("FORWARD_TRY", 13, 17)
            logs[rx] += marker("FORWARD", 13, 17)
        else:
            logs[rx] += marker("CLIENT_TRY") + marker("CLIENT_OK")
    return row, logs


def proof(row, logs):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for node, text in logs.items():
            (directory / f"{node}.log").write_text(text)
        return audit.evaluate(directory, row)


def held_trial(leg="down", width=2, slot=0, seconds=3, miss=False, joined=True):
    row, logs = trial(leg, width, slot, miss)
    row.update(
        seconds=seconds,
        cut_offsets=dict(origin=width, hub=width * 2, dest=width),
        hold_offsets={
            n: s.count("BOND_MAP ") + s.count("HF_") for n, s in logs.items()
        },
        removing=2 + seconds,
        restored=2 + seconds + 0.5,
    )
    if joined:
        client = "origin" if leg == "up" else "dest"
        logs[client] += f"BOND_MAP {slot} 5 33000 11962\n"
        logs["hub"] += f"BOND_MAP {slot} 5 11962 33000\n"
    return row, logs


class ForwardAuditTests(unittest.TestCase):
    def test_both_legs_and_all_slots(self):
        for width in (2, 4):
            for slot in range(width):
                for leg in ("up", "down"):
                    with self.subTest(width=width, slot=slot, leg=leg):
                        result = proof(*trial(leg, width, slot))
                        self.assertEqual(result["status"], "verified", result)
                        self.assertEqual(result["repair_slot"], (slot + 1) % width)
                        self.assertEqual(result["delivery_ms"], 250)
                        self.assertNotIn("ignored", json.dumps(result))

    def test_late_original_and_forward_logging_race(self):
        row, logs = trial()
        forward = marker("FORWARD", 13, 17)
        logs["hub"] = logs["hub"].replace(forward, "") + forward
        logs["dest"] += marker("RX", 7, 0, 0) + "BOND_MAP 0 1 30500 11962\n"
        logs["hub"] += "BOND_MAP 0 1 11962 30500\n"
        result = proof(row, logs)
        self.assertTrue(result["down"]["late_original"])
        self.assertEqual(result["status"], "verified")
        logs["dest"] += marker("CLIENT_OK")
        self.assertEqual(proof(row, logs)["status"], "failed")

    def test_each_stage_is_necessary_and_unique(self):
        row, logs = trial()
        for node, text in logs.items():
            for event in text.splitlines(keepends=True)[1:]:
                for copies in (0, 2):
                    with self.subTest(node=node, event=event, copies=copies):
                        altered = dict(logs)
                        altered[node] = text.replace(event, copies * event)
                        self.assertEqual(proof(row, altered)["status"], "failed")

    def test_identity_custody_route_and_partial_trace(self):
        row, logs = trial()
        for node, old, new in (
            ("origin", "HF_ISSUE 8 91", "HF_ISSUE 8 92"),
            ("origin", "HF_ISSUE 8 91", "HF_ISSUE 9 91"),
            ("origin", "30200", "30888"),
            ("hub", "11 22 33 44", "11 22 33 45"),
            ("hub", "13 17 0", "13 13 0"),
            ("hub", "13 17 0", "17 13 0"),
            ("hub", marker("INGRESS", 13), marker("INGRESS", 15)),
            ("hub", marker("REPAIR", 7, 1, 1), marker("REPAIR", 8, 1, 1)),
            ("hub", marker("REPAIR", 7, 1, 1), marker("REPAIR", 7, 0, 1)),
            ("hub", marker("ISSUE", 7), marker("ISSUE", 7, 0, 1)),
            ("hub", marker("RX", 7), marker("RX", 7, 1, 1)),
            ("dest", marker("READ", 7), marker("READ", 8)),
            ("dest", marker("RX", 7, 1, 1), marker("RX", 7, 1, 2)),
            ("dest", marker("RX", 7, 1, 1), marker("RX", 7) + marker("RX", 7, 1, 1)),
            ("dest", marker("CLIENT_OK"), marker("CLIENT_OK").rstrip()),
            ("dest", marker("CLIENT_OK"), marker("CLIENT_OK", 1 << 64)),
            ("dest", marker("CLIENT_OK"), marker("CLIENT_OK", -1)),
            ("dest", marker("CLIENT_OK"), marker("OTHER")),
        ):
            with self.subTest(node=node, old=old, new=new):
                altered = dict(logs)
                self.assertIn(old, logs[node])
                altered[node] = logs[node].replace(old, new)
                self.assertEqual(proof(row, altered)["status"], "failed")

    def test_cross_leg_repair_wrong_order_or_uncredited_attempt(self):
        row, logs = trial()
        for node, first, second in (
            ("hub", marker("READ", 7), marker("OPEN")),
            ("hub", marker("FORWARD_TRY", 13, 17), marker("FORWARD", 13, 17)),
            ("hub", marker("ISSUE", 7), marker("REPAIR", 7, 1, 1)),
            ("dest", marker("CLIENT_TRY"), marker("CLIENT_OK")),
        ):
            altered = dict(logs)
            self.assertIn(first + second, logs[node])
            altered[node] = logs[node].replace(first + second, second + first)
            self.assertEqual(proof(row, altered)["status"], "failed")
        logs["origin"] += marker("REPAIR", 7, 1, 1)
        self.assertEqual(proof(row, logs)["status"], "failed")

    def test_invalid_or_incomplete_app_and_filter_evidence(self):
        row, logs = trial()
        for k, value in (
            ("leg", "up"),
            ("slot", 1),
            ("slot", False),
            ("cut_port", 30200),
            ("challenge", 92),
            ("source_peer", 17),
            ("target_peer", 13),
            ("wrong", 1),
            ("deliveries", 2),
            ("deliveries", True),
            ("blocked", 0),
            ("cut", 2.5),
            ("received", None),
            ("received", float("nan")),
            ("received", 2.625),
            ("restored", 2.375),
        ):
            with self.subTest(k=k, value=value):
                changed = dict(row, **{k: value})
                self.assertEqual(proof(changed, logs)["status"], "failed")

    def test_replay_excludes_nonvictims_and_detects_stale_verdict(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            directory = Path(tmp)
            self.assertEqual(audit.audit(directory), 2)
            row, logs = held_trial(miss=True)
            row["challenge"] = 92
            logs = {node: log.replace(" 8 91 ", " 8 92 ") for node, log in logs.items()}
            row["forward_proof"] = proof(row, logs)
            self.assertEqual(row["forward_proof"]["status"], "nonvictim")
            (directory / "a.json").write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 2)
            row, logs = held_trial()
            row["forward_proof"] = proof(row, logs)
            path = directory / "b.json"
            path.write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 0)
            row["forward_proof"]["evidence"]["dest"].pop()
            path.write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 1)

    def test_replay_requires_successful_run_and_unique_challenges(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            directory = Path(tmp)
            row, logs = held_trial()
            row["forward_proof"] = proof(row, logs)
            path = directory / "a.json"
            for k, value in (
                ("ok", False),
                ("stream", True),
                ("parent_counts", [3, 2, 1]),
                ("generation", 1),
                ("seconds", 15),
            ):
                with self.subTest(k=k):
                    path.write_text(json.dumps(dict(row, **{k: value})))
                    self.assertEqual(audit.audit(directory), 1)
            path.write_text(json.dumps(row))
            (directory / "b.json").write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 1)

    def test_offsets_holds_and_post_hold_join(self):
        for leg in ("up", "down"):
            for width in (2, 4):
                for seconds in (0.5, 3, 15):
                    with self.subTest(leg=leg, width=width, seconds=seconds):
                        slot = width - 1
                        row, logs = held_trial(leg, width, slot, seconds)
                        receiver = "hub" if leg == "up" else "dest"
                        logs[receiver] += marker("RX", 7, slot, 1)
                        result = proof(row, logs)
                        self.assertEqual(result["status"], "verified", result)
                        self.assertEqual(
                            result["hold"]["replacement"], [slot, 5, 33000]
                        )
                        self.assertEqual(
                            audit.evaluate_evidence(result["evidence"], row), result
                        )
                        self.assertEqual(
                            audit.validate_hold(row, result), result["hold"]
                        )
                        # Move the last original RX into the hold before any
                        # rejoin, keeping the same successful first delivery.
                        logs[receiver] = logs[receiver].replace(
                            marker("RX", 7, slot, 1), ""
                        )
                        lines = logs[receiver].splitlines(keepends=True)
                        lines.insert(-1, marker("RX", 7, slot, 1))
                        logs[receiver] = "".join(lines)
                        row["hold_offsets"][receiver] += 1
                        self.assertEqual(proof(row, logs)["status"], "failed")

    def test_boundaries_require_numeric_complete_snapshots(self):
        for node in audit.NODES:
            for boundary in ("cut_offsets", "hold_offsets"):
                for change in (-1, 1, None, True):
                    row, logs = held_trial()
                    if change is None:
                        del row[boundary][node]
                    elif change is True:
                        row[boundary][node] = True
                    else:
                        row[boundary][node] += change
                    with self.subTest(node=node, boundary=boundary, change=change):
                        self.assertEqual(proof(row, logs)["status"], "failed")
        row, logs = held_trial()
        for key in ("cut_offsets", "hold_offsets", "removing"):
            bad = dict(row)
            del bad[key]
            self.assertEqual(proof(bad, logs)["status"], "failed")
        for removing in (2.25, 2.375, 4.99, 5.6, float("nan")):
            self.assertEqual(
                proof(dict(row, removing=removing), logs)["status"], "failed"
            )

    def test_boundary_count_uses_only_numeric_events(self):
        row, logs = held_trial(seconds=0.5, joined=False)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for node, lines in logs.items():
                (root / f"{node}.log").write_text(lines + "BOND_UP 0 0\n")
            self.assertEqual(audit.event_counts(root), row["hold_offsets"])

    def test_replacement_requires_reciprocal_new_ports_and_generation(self):
        for seconds in (0.5, 3, 15):
            row, logs = held_trial(seconds=seconds, joined=False)
            self.assertEqual(
                proof(row, logs)["status"], "verified" if seconds == 0.5 else "failed"
            )
        for node, original, changed in (
            ("hub", "0 5 11962 33000", "0 6 11962 33000"),
            ("dest", "0 5 33000 11962", "0 5 33001 11962"),
            ("hub", "0 5 11962 33000", "1 5 11962 33000"),
            ("dest", "BOND_MAP 0 5 33000 11962\n", ""),
            ("origin", "ignored", "BOND_MAP 0 5 35000 11962\nignored"),
        ):
            row, logs = held_trial()
            logs[node] = logs[node].replace(original, changed)
            self.assertEqual(proof(row, logs)["status"], "failed")
        row, logs = held_trial()
        reused = {node: text.replace("33000", "30300") for node, text in logs.items()}
        self.assertEqual(proof(row, reused)["status"], "failed")

    def test_legacy_is_replayable_but_not_hold_coverage(self):
        row, logs = trial()
        result = row["forward_proof"] = proof(row, logs)
        self.assertEqual(result["status"], "verified")
        self.assertNotIn("hold", result)
        self.assertEqual(audit.validate_hold(row, result)["status"], "legacy")
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            directory = Path(tmp)
            path = directory / "old.json"
            path.write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 2)
            self.assertEqual(
                list(json.loads(out.getvalue())["legacy_per_group"].values()), [1]
            )
            result["hold"] = dict(status="verified", replacement=None)
            path.write_text(json.dumps(row))
            self.assertEqual(audit.audit(directory), 1)


if __name__ == "__main__":
    unittest.main()
