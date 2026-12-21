"""Counters are sampled per endpoint, per parent and across slot changes."""

import unittest

from tools.tls_bundle_lab.run import repair_sample


class RepairDiagnostics(unittest.TestCase):
    def test_missing_or_malformed_snapshot_is_unknown(self):
        for line in (
            "",
            "BOND_STAT 0 1 2 3 4 5 6",
            "BOND_COPIES 1 2 3 4 5 6 7",
            "BOND_COPIES 1 2 3 4 5 6 7 -1",
            "BOND_COPIES 1 2 3 4 5 6 7 8 9",
            f"BOND_COPIES 1 2 3 4 5 6 7 {1 << 64}",
        ):
            with self.subTest(line=line):
                self.assertIsNone(repair_sample(line))

    def test_take_last_complete_sample_without_adding_overlapping_subsets(self):
        log = (
            "BOND_COPIES 0 0 0 0 0 0 0 0\nBOND_UP 1 8\n"
            "BOND_COPIES 1 2 3 4 5 6 7 8\nBOND_COPIES 1 2"
        )
        self.assertEqual(
            repair_sample(log),
            dict(
                retired=1,
                writer=2,
                silence=3,
                hole=4,
                retry=5,
                beyond_mask=6,
                unflushed=7,
                young=8,
            ),
        )
