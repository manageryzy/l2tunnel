"""Offline fixtures for dispatch costs and earliest RX attribution."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.tls_bundle_lab.repair_audit import audit


class RepairAuditTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def run_logs(self, a, b, **result):
        (self.root / "0").write_text(a)
        (self.root / "1").write_text(b)
        (self.root / "result.json").write_text(
            json.dumps(
                {
                    "ok": True,
                    "parent_generations": [1, 1],
                    "disconnects": [0, 0],
                    **result,
                }
            )
        )
        return audit(self.root)

    def test_direction_generation_and_repeated_dispatch_costs(self):
        server = (
            "\nBOND_ISSUE 0 0 0 1\nBOND_REC 0 250\n"
            "BOND_REPAIR 0 1 1\nBOND_REPAIR 0 0 2\n"
            "BOND_RX 0 1 1\nBOND_CONSUMED 0\n"
            "BOND_ISSUE 1 1 1 1027\nBOND_REC 1 20\nBOND_REPAIR 1 0 2\n"
            "BOND_ISSUE 2 1 1 0\nBOND_REC 2 15\n"
        )
        client = (
            "BOND_REC 0 60\nBOND_ISSUE 0 1 1 1024\n"
            "BOND_RX 0 0 2\nBOND_RX 0 1 1\nBOND_CONSUMED 0\nBOND_RX 0 0 0\n"
            "BOND_RX 1 1 1\nBOND_CONSUMED 1\nBOND_RX 1 0 2\n"
            "BOND_RX 2 1 1\nBOND_CONSUMED 2\n"
        )
        run = self.run_logs(server, client)
        self.assertFalse(run["issues"])
        down = run["down"]
        self.assertFalse(down["missing"])
        self.assertEqual(run["up"]["first_rx"]["original"]["bytes"], 60)
        self.assertEqual(down["dispatch"]["original"]["bytes"], 285)
        self.assertEqual(down["dispatch"]["repair"]["bytes"], 520)
        self.assertEqual(down["dispatch"]["repaired_sequences"]["count"], 2)
        self.assertEqual(down["first_rx"]["original"]["bytes"], 35)
        self.assertEqual(down["repaired_first_rx"]["original"]["bytes"], 20)
        self.assertEqual(down["repaired_first_rx"]["repair"]["bytes"], 250)
        self.assertEqual(down["duplicate_rx"]["original"]["bytes"], 250)
        self.assertEqual(down["duplicate_rx"]["repair"]["bytes"], 270)
        costs = down["repair_dispatch_partition"]
        self.assertEqual(costs["original_first"]["bytes"], 20)
        self.assertEqual(costs["repair_first"]["bytes"], 250)
        self.assertEqual(costs["other_repair"]["bytes"], 250)
        self.assertEqual(sum(v["bytes"] for v in costs.values()), 520)
        self.assertEqual(down["reader"]["consumed"]["count"], 3)

    def test_reused_route_has_no_attempt_identity(self):
        for first in ("0 0", "1 1"):
            d = self.run_logs(
                "BOND_ISSUE 0 0 0 1\nBOND_REC 0 10\n"
                "BOND_REPAIR 0 1 1\nBOND_REPAIR 0 0 0\nBOND_REPAIR 0 1 1\n",
                f"BOND_RX 0 {first}\nBOND_CONSUMED 0\n",
            )["down"]
            self.assertEqual(d["first_rx"]["ambiguous"]["count"], 1)
            self.assertEqual(d["repair_dispatch_partition"]["ambiguous"]["bytes"], 30)
            self.assertEqual(d["reader"]["consumed"]["bytes"], 10)
            self.assertEqual(d["repair_dispatch_partition"]["repair_first"]["count"], 0)

    def test_unmatched_first_is_never_replaced_by_late_matching_copy(self):
        d = self.run_logs(
            "BOND_ISSUE 0 0 0 0\nBOND_REC 0 72\nBOND_REPAIR 0 1 3\n"
            "BOND_ISSUE 1 0 0 0\nBOND_REC 1 32\nBOND_REPAIR 1 1 3\n",
            "BOND_RX 0 1 2\nBOND_RX 0 1 3\nBOND_RX 7 0 0\n",
        )["down"]
        self.assertEqual(d["first_rx"]["unmatched"]["count"], 2)
        self.assertEqual(d["first_rx"]["unmatched"]["unknown_lengths"], 1)
        self.assertEqual(d["duplicate_rx"]["repair"]["bytes"], 72)
        self.assertEqual(d["reader"]["rx_without_consumption"]["count"], 2)
        self.assertEqual(d["repair_dispatch_partition"]["unmatched"]["bytes"], 72)
        self.assertEqual(d["repair_dispatch_partition"]["no_rx"]["bytes"], 32)

    def test_missing_lengths_never_read_as_zero(self):
        d = self.run_logs(
            "BOND_ISSUE 0 0 0 1\nBOND_REPAIR 0 1 1\nBOND_ISSUE 1 1 1 3\nBOND_REC 1 30\n",
            "BOND_RX 0 1 1\nBOND_CONSUMED 0\nBOND_RX 1 1 1\nBOND_CONSUMED 1\n",
        )["down"]
        self.assertIsNone(d["dispatch"]["original"]["bytes"])
        self.assertIsNone(d["dispatch"]["repair"]["bytes"])
        self.assertEqual(d["repaired_first_rx"]["repair"]["count"], 1)
        self.assertEqual(d["missing"]["issue_without_length"], 1)

    def test_duplicate_consumption_is_a_failure(self):
        r = self.run_logs(
            "BOND_ISSUE 0 0 0 0\nBOND_REC 0 111\n",
            "BOND_RX 0 0 0\nBOND_CONSUMED 0\nBOND_CONSUMED 0\n",
        )
        self.assertIn("duplicate reader consumption", r["issues"])
        self.assertEqual(r["down"]["reader"]["duplicate_consumption"]["count"], 1)

    def test_malformed_incomplete_and_multiple_parent_traces_fail_closed(self):
        for server in (
            "BOND_ISSUE 0 0 0 1\nBOND_ISSUE 0 0 0 1\n",
            "BOND_REC 0 1\nBOND_REC 0 2\n",
            "BOND_REC 0 32769\n",
            "BOND_REC 0 0\n",
            "BOND_RX 1 4 1\n",
            "BOND_REPAIR 1 0 0\n",
            "BOND_RX 0 1 3",
            "BOND_RX 1 -1 2\n",
            "BOND_MAP 0 0 123 456\nBOND_MAP 0 0 127 458\n",
            "BOND_CONSUMED 0\n",
            f"BOND_ISSUE {2**64} 0 0 0\n",
        ):
            with self.subTest(server=server), self.assertRaises(ValueError):
                self.run_logs(server, "")
        with self.assertRaises(ValueError):
            self.run_logs("", "", parent_generations=[1, 2])
