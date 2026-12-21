"""Offline quiet-tail attribution from simulated numeric trace files."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.tls_bundle_lab import analyze_faults as audit
from tools.tls_bundle_lab import record_trace, summary, trace_summary
from tools.tls_bundle_lab.test_summary import receipt


def fixture(root, common=False, extra=False):
    row = receipt("tail")
    row.update(
        mode="common" if common else "hub",
        slot=0,
        ports={"0": [0, 20100], "1": [1, 20101]},
        sustained_tail=True,
        tail_seq=1,
        tail_delivered=True,
        trace_records=True,
        tail_probe=dict(offer=2.01, request=2.24, reply=2.27, tcp_sent=[2304, 128]),
        lane_lifecycle=[["BOND_UP 0 0", "BOND_UP 1 1"] for _ in range(2)],
    )
    row["udp"].update(sent=2, received=2)
    slots = {"0": [0, 500, 500], "1": [1, 500, 500]}
    event = row["events"][0]
    event.update(
        port=20100,
        start=1.99,
        slots_before=[slots, slots],
        slots_during=[slots, slots],
        slots_after=[slots, slots],
        dropped_target=3,
        dropped_syn=1,
        remove_begin=5.01,
        cleared=5.03,
    )
    tags = {"tcp_0": 54, "tcp_1": 32, "udp": 15, "control": 1024, "fence": 1025}
    if common:
        row.update(
            common_trace_width=4,
            common_channel_markers=[True, True],
            common_lifecycle=[dict(ready=1, terminal=[]) for _ in range(2)],
        )
        tags = record_trace.tags("common", [], None, 4)
    row["trace_tags"] = tags
    tag = 1 if common else 15
    src, dst = root / "0", root / "1"
    src.write_text(f"BOND_ISSUE 1 0 0 {tag}\n")
    dst.write_text("BOND_RX 1 0 0\nBOND_CONSUMED 1\n")
    for k in ("before", "active", "offer"):
        event["trace_" + k] = record_trace.offsets(root)
    with src.open("a") as f:
        f.write(f"BOND_ISSUE 2 0 0 {tag}\nBOND_REPAIR 2 1 1\n")
        if extra:
            f.write("BOND_ISSUE 3 0 0 2\n")
    with dst.open("a") as f:
        f.write("BOND_RX 2 1 1\nBOND_CONSUMED 2\n")
    for k in ("request", "restoring", "cleared"):
        event["trace_" + k] = record_trace.offsets(root)
    row["record_trace"] = record_trace.summarize(root, 0, [0, 0], event, tags, 2)
    return json.loads(json.dumps(row))


class TailTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def check_row(self, row, expected, association=None):
        path = self.root / "report.json"
        path.write_text(json.dumps(row))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.object(
                sys, "argv", ["audit", "--require-tail-victim", str(path)]
            ):
                self.assertEqual(audit.main(), expected, output.getvalue())
            self.assertEqual(summary.summarize(self.root), int(expected == 1))
        report = trace_summary.summarize([path])
        self.assertEqual(bool(report["failed"]), expected == 1)
        credited = sum(
            item.get("tail_received_via_sibling", 0)
            for item in report["trace_counts"].values()
        )
        self.assertEqual(credited, int(expected == 0))
        if association:
            self.assertIn("TAIL report.json " + association, output.getvalue())
        elif expected == 2:
            self.assertIn("TAIL report.json UNVERIFIED", output.getvalue())

    def test_same_sibling_in_both_directions_and_owners(self):
        for common, name in [(True, "unique_common_user"), (False, "unique_hub_udp")]:
            row = fixture(self.root, common)
            self.check_row(row, 0, name)
            row["direction"] = "up"
            event = row["events"][0]
            event["client_suspect_ms"] = event.pop("server_suspect_ms")
            self.check_row(row, 0, name)

    def test_missing_or_non_unique_chain_does_not_earn_credit(self):
        for key, value in [
            ("origin", [0, 1]),
            ("via", [1, 2]),
            ("repairs", 2),
            ("victim_issued_during", False),
            ("phases", ["during", "during", "after", "after"]),
            ("rx_consumed", [3, 3]),
            ("bracketed", False),
            ("expected", 4),
        ]:
            with self.subTest(key=key):
                row = fixture(self.root)
                row["record_trace"]["tail"][key] = value
                self.check_row(row, 2)
        row = fixture(self.root, common=True, extra=True)
        self.assertEqual(row["record_trace"]["tail"]["window_issues"], 2)
        self.check_row(row, 2)
        row = fixture(self.root)
        row["events"][0]["slots_during"][1]["1"][0] = 2
        self.check_row(row, 2)

    def test_tuple_only_legacy_receipt_is_not_a_sustained_witness(self):
        row = fixture(self.root)
        del row["tail_probe"], row["sustained_tail"]
        self.check_row(row, 2)

    def test_physical_gate_and_application_failures(self):
        for key, value in [
            ("replacement", 3),
            ("dropped_target", 0),
            ("remove_begin", 4.8),
        ]:
            row = fixture(self.root)
            row["events"][0][key] = value
            self.check_row(row, 1)
        for key, value in [
            ("reply", 5.02),
            ("reply", 2.511),
            ("request", 2.28),
            ("offer", 1.98),
            ("tcp_sent", [1234, 128]),
        ]:
            row = fixture(self.root)
            row["tail_probe"][key] = value
            self.check_row(row, 1)

    def test_drained_is_separate_from_tcp_continuity(self):
        row = fixture(self.root, common=True)
        row.update(tail_drain=True, tail_drained=dict(at=1.8, received=[2304, 128]))
        row["events"][0]["across_fault_ms"] = [None, None, 272]
        self.assertEqual(audit.assess(row)[1], {"across_bulk", "across_sparse"})
        self.check_row(row, 0, "unique_common_user")
        row["tail_drained"]["at"] = 2.0
        self.check_row(row, 1)
