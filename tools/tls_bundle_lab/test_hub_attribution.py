"""Single-fault Hub record joins using synthetic daemon logs only."""

import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import hub_attribution as audit
from tools.tls_bundle_lab import record_trace as trace


def fixture(extra_repair=False):
    labels = {"tcp_0": 54, "tcp_1": 32, "udp": 15, "control": 1024, "fence": 1025}
    slots = [{"0": [2], "1": [1]}, {"0": [2], "1": [1]}]
    event = dict(
        slot=0,
        epoch=2,
        port=23456,
        slots_before=slots,
        slots_during=slots,
        slots_after=[{"0": [3], "1": [1]}, {"0": [3], "1": [1]}],
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src, dst = root / "0", root / "1"

        def add(path, text):
            with path.open("a") as f:
                f.write(text)

        def consume(seq, slot, generation):
            add(dst, f"BOND_RX {seq} {slot} {generation}\nBOND_CONSUMED {seq}\n")

        tags = (54, 32, 15)
        for i, tag in enumerate(tags):
            add(
                src, f"BOND_ISSUE {2 * i} 0 2 {tag}\nBOND_ISSUE {2 * i + 1} 1 1 {tag}\n"
            )
            consume(2 * i, 0, 2)
            consume(2 * i + 1, 1, 1)
        event["trace_before"] = event["trace_active"] = trace.offsets(root)
        for i, tag in enumerate(tags):
            seq = 6 + 2 * i
            add(src, f"BOND_ISSUE {seq} 0 2 {tag}\n")
            add(src, f"BOND_ISSUE {seq + 1} 1 1 {tags[(i + 1) % 3]}\n")
            add(src, f"BOND_REPAIR {seq} 1 1\n")
            if extra_repair and i == 0:
                add(src, f"BOND_REPAIR {seq} 1 1\n")
            consume(seq + 1, 1, 1)
            consume(seq, 1, 1)
        event["trace_restoring"] = event["trace_cleared"] = trace.offsets(root)
        for i, tag in enumerate(tags):
            add(src, f"BOND_ISSUE {12 + i} 0 3 {tag}\n")
            consume(12 + i, 0, 3)
        report = trace.summarize(root, 0, (0, 0), event, labels)
    row = dict(
        mode="hub",
        scenario="blocked",
        lanes=2,
        slot=0,
        ports={"0": [2, 23456]},
        events=[event],
        disconnects=[0, 0],
        parent_generations=[1, 1],
        parent_reconnected=False,
        trace_records=True,
        trace_tags=labels,
        record_trace=report,
    )
    return json.loads(json.dumps(row))


class HubAttributionTests(unittest.TestCase):
    def check(self, row):
        missing, issues = set(), []
        result = audit.bucket_evidence(row, issues, missing)
        self.assertFalse(issues)
        return result, missing

    def test_records_cover_direct_sibling_target_repair_and_return(self):
        observed, missing = self.check(fixture())
        self.assertFalse(missing)
        for name in audit.DATA:
            self.assertEqual(observed[name + "/unique_repair_during"], 1)
        for pair in ("tcp_0>tcp_1", "tcp_1>udp", "udp>tcp_0"):
            self.assertEqual(observed["observed passes/" + pair], 1)

    def test_archive_has_only_arrival_counts_and_representative_pair(self):
        row = fixture()
        order = row["record_trace"]["ordering"]
        del order["hub_passes"]
        del order["examples"]["channel"]["victim_issue"]
        for info in row["record_trace"]["flows"].values():
            info.pop("route_witnesses", None)
        observed, missing = self.check(row)
        self.assertIn("cross-bucket reader progress", observed)
        self.assertIn("tcp_0/sample_repaired", observed)
        self.assertIn("tcp_0/receipt_path", observed)
        self.assertIn("tcp_0/direct_before_target", missing)
        self.assertIn("tcp_0/unique_repair_during", missing)
        order["examples"]["channel"]["later_rx_consumed"] = [100, 102]
        self.assertIn("cross-bucket reader progress", self.check(row)[1])

    def test_repeated_repair_loses_unique_credit(self):
        observed, missing = self.check(fixture(extra_repair=True))
        self.assertIn("tcp_0/unique_repair_during", missing)
        self.assertNotIn("observed passes/tcp_0>tcp_1", observed)
        self.assertIn("tcp_0/sample_repaired", observed)

    def test_first_rx_through_repair_cannot_substitute_for_direct(self):
        row = fixture()
        info = row["record_trace"]["flows"]["udp"]
        del info["route_witnesses"]["during"]
        observed, missing = self.check(row)
        self.assertIn("udp/receipt_path", observed)
        self.assertIn("udp/unique_repair_during", observed)
        self.assertIn("udp/direct_stable_sibling", missing)

    def test_generation_must_agree_on_both_ends(self):
        row = fixture()
        event = row["events"][0]
        event["slots_during"][1]["1"] = [2]
        event["slots_after"][0]["0"] = [2]
        observed, missing = self.check(row)
        self.assertNotIn("tcp_0/receipt_path", observed)
        self.assertIn("tcp_0/direct_replacement", missing)
        self.assertIn("cross-bucket reader progress", missing)

    def test_collision_owner_and_inversion(self):
        row = fixture()
        row["trace_tags"]["udp"] = 54
        self.assertFalse(self.check(row)[0])
        row = fixture()
        row["parent_reconnected"] = True
        self.assertFalse(self.check(row)[0])
        row = fixture()
        row["record_trace"]["ordering"]["same_channel_inversions"] = 1
        issues = []
        self.assertFalse(audit.bucket_evidence(row, issues, set()))
        self.assertEqual(issues, ["same-context inversion"])
