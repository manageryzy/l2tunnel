"""Offline extra TCP fault statistics and marker-only coverage."""

import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import analyze_faults, run, trace_summary


class ExtraFlows(unittest.TestCase):
    @staticmethod
    def data():
        values = [0.9, 1.1, 1.4, 1.6, 1.8]
        event = dict(active=1, cleared=1.5)
        return run.extra_tcp_evidence([values] * 7, [1024] * 6, event)

    def test_timing_and_count(self):
        rows = self.data()
        self.assertEqual([r["index"] for r in rows], [2, 3, 4, 5])
        self.assertEqual(rows[0]["reads"], [1, 2, 2])
        self.assertEqual(rows[0]["max_gap_ms"], 300)
        self.assertEqual(rows[0]["across_fault_ms"], 200)
        self.assertEqual(rows[0]["active_to_delivery_ms"], 100)
        self.assertEqual(rows[0]["cleared_to_delivery_ms"], 100)
        with self.assertRaises(RuntimeError):
            run.extra_tcp_evidence([[]] * 6, [0] * 6, dict(active=1, cleared=2))

    def test_extra_gates(self):
        rows = self.data()
        job = dict(scenario="blocked", lanes=4, trace_extra_flows=True, extra_tcp=rows)

        def issues():
            return [s for s in analyze_faults.assess(job)[0] if "extra" in s]

        self.assertFalse(issues())
        rows[0]["max_gap_ms"] = 500
        self.assertTrue(issues())
        rows[0]["max_gap_ms"] = 250
        rows[0]["reads"][1] = 0
        self.assertTrue(issues())
        rows[0]["reads"][1] = 1
        rows[0]["verified_bytes"] = 0
        self.assertTrue(issues())
        rows.clear()
        self.assertTrue(issues())

    def test_marker_alone_never_proves_channel_activity(self):
        row = dict(
            mode="common",
            common_channel_markers=[True, True],
            common_trace_width=4,
            common_channels=4,
            lanes=2,
            parent_generations=[1, 1],
            disconnects=[0, 0],
            parent_reconnected=False,
            trace_extra_flows=True,
            extra_tcp=self.data(),
            ok=True,
            scenario="blocked",
            events=[dict(slot=0, epoch=0)],
            record_trace=dict(
                anomalies={}, collisions=[], scope="common_channels", flows={}
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "row.json"
            p.write_text(json.dumps(row))
            report = trace_summary.summarize([p])
        group = "common/blocked/mux4/extra_tcp"
        self.assertFalse(report["failed"])
        self.assertEqual(
            report["trace_counts"][group + "/rows"]["all_channels_continuous"], 0
        )
        for k in range(4):
            self.assertEqual(report["missing"][f"{group}/channel_{k}"], 1)
