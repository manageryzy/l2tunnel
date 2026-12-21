"""Offline receipt tests for the Common Swift marker matrix."""

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import swift_grid
from tools.tls_bundle_lab.test_tail import fixture


def trial(base, route, offset, victim, index):
    row = copy.deepcopy(base)
    width, direction, slot = route
    sibling = (slot + 1) % width
    slots = {str(i): [int(i != 0), 500, 500] for i in range(width)}
    ports = {k: [v[0], 20100 + int(k)] for k, v in slots.items()}
    history = [f"BOND_UP {s} {v[0]}" for s, v in slots.items()]
    resumed = copy.deepcopy(slots)
    resumed[str(slot)][0] += 1
    history.append(f"BOND_DOWN {slot} {slots[str(slot)][0]} echo_timeout")
    history.append(f"BOND_UP {slot} {resumed[str(slot)][0]}")
    row.update(
        namespace_ids=[f"net:[{2 * index + i}]" for i in (0, 1)],
        daemon="a" * 64,
        ctl="b" * 64,
        common_descriptor_sha256="c" * 64,
        trace_offset_ms=offset,
        lanes=width,
        direction=direction,
        slot=slot,
        lane_lifecycle=[history, history],
        ports=ports,
        swift_witness=True,
        file_bundle=True,
        common_outage=False,
        tail_drain=False,
        common_repair="template",
        bundle_bbr=False,
        cca=[["cubic"] * width] * 2,
        bidirectional=False,
        rate=100,
        mtu=1500,
        deadlines_us=dict(
            lease=3600000000,
            pong=25000000,
            liveness=25000000,
            record=25000000,
            native=10000000,
        ),
    )
    event = row["events"][0]
    event.update(
        slot=slot,
        epoch=int(slot != 0),
        port=20100 + slot,
        published_before={s: 100 for s in slots},
        published_during={str(sibling): 50},
        slots_before=[slots, slots],
        slots_during=[slots, slots],
        slots_after=[resumed, resumed],
    )
    if direction == "up":
        event["client_suspect_ms"] = event.pop("server_suspect_ms")
    shift = offset / 1000 + 0.1
    for k in ("start", "active", "cleared", "remove_begin", "replacement"):
        event[k] += shift
    for k in ("offer", "request", "reply"):
        row["tail_probe"][k] += shift
    via = [sibling, int(sibling != 0)]
    origin = [slot, event["epoch"]] if victim else via
    row["swift_proof"] = dict(
        status="proven" if victim else "healthy",
        reason="victim repaired via original sibling"
        if victim
        else "initial issue on healthy sibling",
        seq=2,
        channel=1,
        native=3,
        source=4,
        origin=origin,
        via=via,
    )
    trace = row["record_trace"]
    trace["tail"]["candidates"][0].update(origin=origin, via=via, repairs=int(victim))
    key = f"{sibling}/{via[1]}"
    info = trace["flows"]["channel_1"]
    info["verified"]["during"] = {key: 1}
    info["examples"]["during"] = {key: 2}
    info["migrated"] = int(victim)
    if victim:
        info["victim_repair"].update(origin=origin, via=via)
    else:
        del info["victim_repair"]
    return row


class GridTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        base = fixture(self.root, common=True, extra=True)
        self.offsets = [17, 1007]
        for index, route in enumerate(swift_grid.ROUTES):
            for offset in self.offsets:
                row = trial(base, route, offset, offset == 17, index)
                path = self.root / ("common-%d-%s-%d-%d.json" % (*route, offset))
                path.write_text(json.dumps(row))
        self.first = self.root / "common-2-down-0-17.json"

    def check(self, status, offsets=None):
        report = swift_grid.audit(self.root, offsets or self.offsets)
        self.assertEqual(report["status"], status, report)
        return report

    def test_device_audit_is_separate_and_checks_both_witnesses(self):
        def status():
            return swift_grid.audit(self.root, self.offsets, bracket=True)["status"]

        self.assertEqual(status(), 1)
        for p in self.root.glob("*.json"):
            row = json.loads(p.read_text())
            row.update(swift_bracket=True, swift_device=row["swift_proof"])
            p.write_text(json.dumps(row))
        self.assertEqual(status(), 0)
        row = json.loads(self.first.read_text())
        row["swift_proof"] = dict(status="invalid", reason="SW_WRITE after request")
        self.first.write_text(json.dumps(row))
        self.check(1)
        self.assertEqual(status(), 0)
        row["swift_proof"]["reason"] = "wrong generation"
        self.first.write_text(json.dumps(row))
        self.assertEqual(status(), 1)

    def test_complete_grid_and_cli(self):
        self.assertEqual(len(set(swift_grid.OFFSETS)), 20)
        self.assertEqual(
            self.check(0)["counts"],
            dict(proven=12, healthy=12, unverified=0, invalid=0),
        )
        hashes = self.root / "hash"
        hashes.write_text("a" * 64 + "  l2tunneld\n" + "b" * 64 + "  l2tunnelctl\n")
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            result = swift_grid.main(
                [str(self.root), "--offsets", "17", "1007", "--hashes", str(hashes)]
            )
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(stdout.getvalue())["expected"], 24)
        bad = swift_grid.audit(self.root, self.offsets, ("d" * 64, "b" * 64))
        self.assertEqual(bad["counts"]["invalid"], 24)
        for offsets in ([], [17, 17], [-1], [1501]):
            with self.assertRaises(ValueError):
                swift_grid.audit(self.root, offsets)

    def test_outcomes_cannot_substitute_for_one_another(self):
        for offset in self.offsets:
            removed = {
                path: path.read_text() for path in self.root.glob(f"*-{offset}.json")
            }
            for path in removed:
                path.unlink()
            report = self.check(2, [1007 if offset == 17 else 17])
            self.assertEqual(
                len(report["missing_victims" if offset == 17 else "missing_controls"]),
                12,
            )
            for path, text in removed.items():
                path.write_text(text)

    def test_no_skipping_or_relabelling(self):
        original = self.first.read_text()
        (self.root / "extra.json").write_text(original)
        self.first.unlink()
        report = self.check(1)
        self.assertEqual(report["missing_files"], [self.first.name])
        self.assertEqual(report["unexpected_files"], ["extra.json"])
        self.assertEqual(report["files"], report["expected"])
        (self.root / "extra.json").unlink()
        for text in (
            "",
            "{}",
            original.replace('"slot": 0', '"slot": 1'),
            '{"ok": true,' + original[1:],
            '{"x":1e999,' + original[1:],
        ):
            self.first.write_text(text)
            report = self.check(1)
            self.assertEqual(report["counts"]["invalid"], 1)
            self.assertEqual(sum(report["counts"].values()), 24)
        self.first.write_text(original.replace("a" * 64, "d" * 64))
        self.assertEqual(self.check(1)["builds"], 2)

    def test_failed_and_unverified_always_count(self):
        path = self.root / "common-2-down-0-1007.json"
        row = json.loads(path.read_text())
        for kind, code in [("unverified", 2), ("invalid", 1), ("unknown", 1)]:
            row["swift_proof"] = dict(status=kind, reason="unverified")
            path.write_text(json.dumps(row))
            report = self.check(code)
            self.assertEqual(report["problems"][0]["file"], path.name)
            self.assertEqual(sum(report["counts"].values()), 24)

    def test_recheck_generation_dispatch_timing_and_integrity(self):
        original = self.first.read_text()
        for fields in (
            ("ok", False),
            ("trace_offset_ms", 18),
            ("parent_reconnected", True),
            ("tail_probe", "reply", 4),
            ("udp", "received", 1),
            ("swift_proof", "seq", 55),
            ("swift_proof", "via", [1, 7]),
            ("events", 0, "trace_request", [19, 30]),
            ("events", 0, "dropped_target", 0),
            ("events", 0, "slots_after", 1, "0", 0, 0),
            ("events", 0, "slots_during", 1, "1", 0, 7),
            ("record_trace", "tail", "candidates", 0, "repairs", 0),
            ("record_trace", "ordering", "same_channel_inversions", 1),
        ):
            with self.subTest(fields=fields):
                row = json.loads(original)
                target = row
                for field in fields[:-2]:
                    target = target[field]
                target[fields[-2]] = fields[-1]
                self.first.write_text(json.dumps(row))
                self.assertEqual(self.check(1)["counts"]["invalid"], 1)

    def test_truncated_examples_need_exact_independent_chain(self):
        row = json.loads(self.first.read_text())
        trace = row["record_trace"]
        tail = trace["tail"]
        tail.update(
            window_issues=9,
            candidates=[dict(tail["candidates"][1], seq=i) for i in range(2, 10)],
        )
        row["swift_proof"]["seq"] = 10
        info = trace["flows"]["channel_1"]
        info["victim_repair"]["seq"] = 10
        self.first.write_text(json.dumps(row))
        self.check(1)
        info["examples"]["during"]["1/1"] = 10
        self.first.write_text(json.dumps(row))
        self.check(0)
        info["victim_repair"]["phases"][0] = "before"
        self.first.write_text(json.dumps(row))
        self.check(1)
