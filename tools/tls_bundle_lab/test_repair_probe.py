"""Time-bound evidence and private repair trace generator tests."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.tls_bundle_lab import repair_audit, repair_probe
from tools.tls_bundle_lab.private_source import BUNDLE, LAB, ROOT


class RepairTimingTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def audit(self, observed, base=None, stage=100, issued=50):
        sender = (
            "BOND_ISSUE 0 0 0 1\nBOND_REC 0 1000\nBOND_REPAIR 0 1 1\n"
            f"LAB_QUEUE 0 1 1 {issued}\n"
        )
        if stage:
            sender += f"LAB_STAGE 0 1 1 {stage}\n"
        if base is not None:
            sender += f"LAB_BASE 1 {base}\n"
        receiver = f"BOND_RX 0 0 0\nLAB_RX 0 0 0 {observed}\nBOND_CONSUMED 0\n"
        (self.root / "0").write_text(sender)
        (self.root / "1").write_text(receiver)
        (self.root / "result.json").write_text(
            json.dumps(dict(ok=True, parent_generations=[1, 1]))
        )
        return repair_audit.audit(self.root)["down"]

    def test_first_observation_and_retirement_are_separate(self):
        t = self.audit(20, 98)["timing"]
        self.assertEqual(t["already_observed"]["bytes"], 1000)
        self.assertEqual(t["retired_before_stage"]["bytes"], 1000)
        t = self.audit(51, 100)["timing"]
        self.assertEqual(t["observed_in_queue"]["bytes"], 1000)
        self.assertEqual(t["retired_before_stage"]["bytes"], 0)
        t = self.audit(100)["timing"]
        self.assertEqual(t["not_observed_before_stage"]["bytes"], 1000)
        self.assertEqual(t["retired_before_stage"]["bytes"], 0)

    def test_unknown_retirement_is_incomplete(self):
        result = self.audit(12)
        self.assertEqual(result["missing"]["timing_retirement_unknown"], 1)
        self.assertEqual(result["timing"]["retirement_unknown"]["bytes"], 1000)
        self.assertEqual(result["timing"]["already_observed"]["bytes"], 1000)
        self.assertFalse(self.audit(12, 120)["missing"])

    def test_bad_or_absent_stage_is_not_a_saved_copy(self):
        for t in (None, 49):
            result = self.audit(2, 30, stage=t)
            self.assertEqual(result["missing"]["timing_missing"], 1)
            self.assertEqual(result["timing"]["retired_before_stage"]["count"], 0)

    def test_rejects_bad_clock_format_and_backward_base(self):
        p = self.root / "0"
        for s in (
            "LAB_BASE 1 8\nLAB_BASE 0 9\n",
            "LAB_RX 0 4 0 100\n",
            "LAB_QUEUE 0 1 2 -1\n",
            "LAB_STAGE 0 0 0 42",
        ):
            p.write_text(s)
            with self.assertRaises(ValueError):
                repair_audit.clocks(p)

    def test_split_accepts_only_tagged_numeric_events(self):
        p = self.root / "events"
        p.write_text(
            "unrelated output\nTRACE 0 LAB_QUEUE 1 2 3 4\nTRACE 1 BOND_CONSUMED 1\n"
        )
        repair_probe.split(self.root)
        self.assertEqual((self.root / "0").read_text(), "LAB_QUEUE 1 2 3 4\n")
        self.assertEqual((self.root / "1").read_text(), "BOND_CONSUMED 1\n")
        with self.assertRaises(FileExistsError):
            repair_probe.split(self.root)

    def test_real_anchors_remain_unique(self):
        for transform, path, needle in (
            (repair_probe.scheduler, BUNDLE / "scheduler.rs", "BOND_REC {seq}"),
            (repair_probe.wire, BUNDLE / "wire.rs", "LAB_STAGE"),
            (
                repair_probe.runner,
                LAB / "run.py",
                'print("TRACE", index, line, file=sys.stderr)',
            ),
        ):
            src = (ROOT / path).read_text()
            result = transform(src)
            self.assertEqual(
                result.count(needle),
                1,
            )
            with self.assertRaises(ValueError):
                transform(src + src)
            if transform is repair_probe.runner:
                compile(result, "run.py", "exec")
