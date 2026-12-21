"""Offline tests for the optional single-fault TLS attribution harness."""

import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import record_trace as trace


class TraceTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.src, self.dst = self.root / "1", self.root / "0"
        self.src.touch()
        self.dst.touch()

    def result(self, before=(0, 0), tags=None, count=None):
        end = trace.offsets(self.root)
        action = dict(
            slot=0,
            epoch=2,
            slots_before=[{0: [2], 1: [1]}, {0: [2], 1: [1]}],
            trace_before=before,
            trace_active=before,
            trace_restoring=end,
            trace_cleared=end,
        )
        result = trace.summarize(
            self.root, 1, [0, 0], action, tags or {"udp": 15}, count
        )
        return json.loads(json.dumps(result))

    def test_direct_ipv4_keys(self):
        a, b = "192.168.219.1", "192.168.219.2"
        self.assertEqual(trace.bucket(True, (a, 5111), (b, 20000)), 54)
        self.assertEqual(trace.bucket(True, (b, 5111), (a, 20000)), 4)
        self.assertEqual(trace.bucket(False, (b, 5112), (a, 5112)), 15)
        self.assertEqual(trace.bucket(False, (a, 5112), (b, 5112)), 15)

    def test_delayed_original_does_not_earn_receipt(self):
        self.src.write_text("BOND_ISSUE 8 0 2 15\n")
        self.dst.write_text("BOND_RX 8 0 2\nBOND_CONSUMED 8\n")
        before = trace.offsets(self.root)
        with self.src.open("a") as f:
            f.write("BOND_ISSUE 9 0 2 15\nBOND_REPAIR 9 1 7\n")
        with self.dst.open("a") as f:
            f.write("BOND_RX 9 1 7\nBOND_CONSUMED 9\nBOND_RX 9 0 2\n")
        result = self.result(before, count=2)
        udp = result["flows"]["udp"]
        self.assertEqual(udp["verified"], {"before": {"0/2": 1}, "during": {"1/7": 1}})
        self.assertEqual(udp["victim_repair"]["seq"], 9)
        self.assertTrue(result["tail"]["victim_issued_during"])
        self.assertNotIn("seq", self.result(before, count=3)["tail"])
        self.assertFalse(result["anomalies"])

    def test_boundaries_and_bucket_collisions(self):
        self.src.write_text("BOND_ISSUE 7 0 2 15\n")
        self.dst.write_text("BOND_RX 7 0 2\nBOND_CONSUMED 7\n")
        self.assertEqual(self.result((0, 2))["unverified"], ["udp"])
        result = self.result(tags={"udp": 15, "tcp_0": 15})
        self.assertEqual(result["collisions"], [15])
        self.assertEqual(result["unverified"], ["tcp_0", "udp"])

    def test_invalid_or_stale_events(self):
        self.src.write_text(
            "BOND_ISSUE 8 0 2 15\nBOND_ISSUE 9 0 2 15\nBOND_ISSUE 10 0 2 15\n"
        )
        self.dst.write_text(
            "BOND_RX bogus\nBOND_RX 8 0 1\nBOND_CONSUMED 8\n"
            "BOND_RX 9 0 2\nBOND_CONSUMED 9\nBOND_CONSUMED 9\n"
            "BOND_CONSUMED 10\nBOND_RX 10 0 2\n"
        )
        result = self.result()
        self.assertEqual(result["unverified"], ["udp"])
        self.assertEqual(
            result["anomalies"],
            dict(
                malformed=1,
                unmatched_generation=1,
                duplicate_consumption=1,
                consumed_without_prior_rx=1,
            ),
        )

    def test_poller_handles_split_lines_and_excludes_raw_events(self):
        poller = trace.Metrics(self.root)
        self.src.write_text("BOND_ISSUE 2 0 1 8\nBOND_UP 1")
        self.assertEqual(poller.read(), ["", ""])
        with self.src.open("a") as f:
            f.write(" 0\nBOND_CONSUMED 9\n")
        self.assertEqual(poller.read(), ["", "BOND_UP 1 0\n"])
        self.assertEqual(poller.read(), ["", "BOND_UP 1 0\n"])

    def test_old_data_zero_has_no_channel_attribution(self):
        self.src.write_text("BOND_ISSUE 1 0 2 0\n")
        self.dst.write_text("BOND_RX 1 0 2\nBOND_CONSUMED 1\n")
        result = self.result(tags=trace.tags("common", [], None))
        self.assertEqual(result["scope"], "class")
        self.assertNotIn("channel_0", result["flows"])
        self.assertEqual(
            result["flows"]["user_class"]["verified"]["during"], {"0/2": 1}
        )

    def test_channels_are_distinct_from_controls_and_user_barriers(self):
        self.src.write_text(
            "BOND_ISSUE 1 0 2 0\nBOND_ISSUE 2 0 2 1\nBOND_REPAIR 2 1 1\n"
            "BOND_ISSUE 3 0 2 1026\nBOND_ISSUE 4 1 1 1024\n"
        )
        self.dst.write_text(
            "BOND_RX 1 0 2\nBOND_CONSUMED 1\nBOND_RX 2 1 1\nBOND_CONSUMED 2\n"
            "BOND_RX 3 0 2\nBOND_CONSUMED 3\nBOND_RX 4 1 1\nBOND_CONSUMED 4\n"
        )
        for width in (2, 4):
            result = self.result(tags=trace.tags("common", [], None, width))
            self.assertEqual(result["scope"], "common_channels")
            self.assertFalse(result["collisions"] or result["anomalies"])
            flows = result["flows"]
            self.assertEqual(flows["channel_0"]["verified"]["during"], {"0/2": 1})
            self.assertEqual(flows["channel_1"]["victim_repair"]["origin"], [0, 2])
            self.assertEqual(flows["user_barrier"]["examples"]["during"], {"0/2": 3})
            self.assertEqual(flows["control"]["examples"]["during"], {"1/1": 4})
            self.assertNotIn("user_class", flows)
            self.assertEqual(
                result["unverified"],
                ["channel_2", "channel_3", "feedback", "fence"]
                if width == 4
                else ["feedback", "fence"],
            )
        self.assertTrue(
            self.result(tags=trace.tags("common", [], None, 1))["anomalies"]
        )

    def test_common_fixture_changes_only_the_four_widths(self):
        from tools.tls_bundle_lab import common_channels as mux

        path = (
            Path(__file__).resolve().parents[2]
            / "clients/android/app/src/main/res/raw/default_common_plan.json"
        )
        _, original = mux.descriptor(path)
        self.assertEqual(mux.width(original), 4)
        for count in (1, 2, 4):
            _, data = mux.descriptor(mux.base(path, self.root / "base.json", count))
            self.assertEqual(mux.width(data), count)
            for start in (64, 288, 692, 916):
                self.assertEqual(int.from_bytes(data[start : start + 8], "big"), count)
                data[start : start + 8] = original[start : start + 8]
            self.assertEqual(data, original)
        original[71] = 2
        with self.assertRaises(ValueError):
            mux.width(original)

    def order(self, source, dest):
        self.src.write_text(source)
        self.dst.write_text(dest)
        return self.result(tags=trace.tags("common", [], None, 2))["ordering"]

    def test_first_rx_and_consumer_order_count_unique_repaired_records(self):
        source = (
            "BOND_ISSUE 12 0 2 0\nBOND_ISSUE 13 1 1 1\nBOND_ISSUE 14 1 1 1\n"
            "BOND_ISSUE 15 1 1 1024\nBOND_ISSUE 16 1 1 1027\nBOND_REPAIR 12 1 1\n"
        )
        dest = (
            "BOND_RX 13 1 1\nBOND_CONSUMED 13\nBOND_RX 14 1 1\nBOND_CONSUMED 14\n"
            "BOND_RX 15 1 1\nBOND_RX 16 1 1\nBOND_RX 12 1 1\nBOND_CONSUMED 15\n"
            "BOND_CONSUMED 16\nBOND_CONSUMED 12\nBOND_RX 12 0 2\n"
        )
        order = self.order(source, dest)
        self.assertEqual(order["eligible_victims"], 1)
        self.assertEqual(order["later_channel"], 1)
        self.assertEqual(order["before_repair_rx_channel"], 1)
        self.assertEqual(order["examples"]["channel"]["later"], 13)
        self.assertEqual(order["later_control"], 1)
        self.assertEqual(order["before_repair_rx_control"], 0)
        self.assertEqual(order["later_feedback"], 1)
        self.assertEqual(order["same_channel_inversions"], 0)

    def test_no_cross_barrier_missing_issue_or_unstable_generations(self):
        dest = "BOND_RX 3 1 1\nBOND_CONSUMED 3\nBOND_RX 1 1 1\nBOND_CONSUMED 1\n"
        for tag in (1025, 1026):
            src = f"BOND_ISSUE 1 0 2 0\nBOND_ISSUE 2 1 1 {tag}\nBOND_ISSUE 3 1 1 1\nBOND_REPAIR 1 1 1\n"
            self.assertEqual(self.order(src, dest)["later_channel"], 0)
        gap = "BOND_ISSUE 1 0 2 0\nBOND_ISSUE 3 1 1 1\nBOND_REPAIR 1 1 1\n"
        self.assertEqual(self.order(gap, dest)["reason"], "noncontiguous_issues")
        src = gap.replace("3 1 1 1", "2 1 3 1")
        dst = dest.replace("3 1 1", "2 1 3").replace("CONSUMED 3", "CONSUMED 2")
        self.assertEqual(self.order(src, dst)["later_channel"], 0)

    def test_repaired_successor_or_late_rx_not_healthy(self):
        src = "BOND_ISSUE 1 0 2 0\nBOND_ISSUE 2 1 1 1\nBOND_REPAIR 1 1 1\n"
        dst = "BOND_RX 1 1 1\nBOND_RX 2 1 1\nBOND_CONSUMED 2\nBOND_CONSUMED 1\n"
        self.assertEqual(self.order(src, dst)["later_channel"], 0)
        early = "BOND_RX 2 1 1\nBOND_CONSUMED 2\nBOND_RX 1 1 1\nBOND_CONSUMED 1\n"
        self.assertEqual(
            self.order(src + "BOND_REPAIR 2 1 1\n", early)["later_channel"], 0
        )
        self.assertEqual(
            self.order(src, early.replace("BOND_RX 2 1 1", "BOND_RX 2 1 2"))["status"],
            "unverified",
        )

    def test_count_same_chain_consumption_inversion_separately(self):
        dst = "BOND_RX 2 1 1\nBOND_CONSUMED 2\nBOND_RX 1 1 1\nBOND_CONSUMED 1\n"
        for tag, kind in [(1, "channel"), (1024, "control"), (1027, "feedback")]:
            src = f"BOND_ISSUE 1 0 2 {tag}\nBOND_ISSUE 2 1 1 {tag}\nBOND_REPAIR 1 1 1\n"
            result = self.order(src, dst)
            self.assertEqual(result[f"same_{kind}_inversions"], 1)
            self.assertEqual(result["bypass_unverified"], "inverted_chain")

    def test_old_summary_and_detected_inversions_are_distinct(self):
        from tools.tls_bundle_lab.trace_summary import summarize

        src = "BOND_ISSUE 1 0 2 1\nBOND_ISSUE 2 1 1 1\nBOND_REPAIR 1 1 1\n"
        dst = "BOND_RX 2 1 1\nBOND_CONSUMED 2\nBOND_RX 1 1 1\nBOND_CONSUMED 1\n"
        order = self.order(src, dst)
        job = dict(
            mode="common",
            lanes=2,
            scenario="blocked",
            ok=True,
            parent_generations=[1, 1],
            parent_reconnected=False,
            disconnects=[0, 0],
            common_trace_width=2,
            common_channel_markers=[True, True],
            events=[dict(slot=0, epoch=2)],
            record_trace=self.result(tags=trace.tags("common", [], None, 2)),
        )
        self.assertEqual(order, job["record_trace"]["ordering"])
        self.dst.write_text(json.dumps(job))
        del job["record_trace"]["ordering"]
        self.src.write_text(json.dumps(job))
        report = summarize([self.src, self.dst])
        key = "common/blocked/mux2/ordering"
        self.assertEqual(report["missing"][key + "/not_recorded"], 1)
        self.assertEqual(report["trace_counts"][key]["same_channel_inversions"], 1)
        self.assertEqual(len(report["failed"]), 1)
