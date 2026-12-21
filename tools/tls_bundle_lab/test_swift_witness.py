"""Offline source, custody and delivery evidence for the private Swift probe."""

import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import analyze_faults, record_trace, swift_witness
from tools.tls_bundle_lab.test_tail import fixture


SEAL = "a3" * 32
OTHER = "4f" * 32
TX = (
    "SW_PACK 1 31 1 100 148\n"
    "SW_CUT 1 67 89 90 148\n"
    f"SW_SEAL 4 89 {SEAL}\n"
    f"SW_LINK 2 {SEAL}\n"
    "BOND_ISSUE 2 0 0 1\n"
    "BOND_REPAIR 2 1 1\n"
    "BOND_ISSUE 3 1 1 1\n"
)
RX = "BOND_RX 2 1 1\nSW_LEARN 1 67 89\nSW_ACCEPT 4 89\nSW_WRITE 4 1 31 1\n"
CONSUMED = "BOND_CONSUMED 2\n"


class SwiftWitnessTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def case(self, tx=TX, rx=RX, consumed=CONSUMED, *, up=False, healthy=False):
        row = fixture(self.root, common=True)
        event = row["events"][0]
        if up:
            row["direction"] = "up"
            event["client_suspect_ms"] = event.pop("server_suspect_ms")
        sender = int(up)
        src, dst = self.root / str(sender), self.root / str(1 - sender)
        # The return echo has a separate sequence and identity namespace.
        src.write_text("BOND_ISSUE 1 0 0 1\nSW_WRITE 4 1 31 1\n")
        dst.write_text("BOND_RX 1 0 0\nBOND_CONSUMED 1\nSW_PACK 1 31 1 100 148\n")
        for key in ("before", "active", "offer"):
            event["trace_" + key] = record_trace.offsets(self.root)
        if healthy:
            tx = tx.replace("BOND_ISSUE 2 0 0", "BOND_ISSUE 2 1 1").replace(
                "BOND_REPAIR 2 1 1\n", ""
            )
        with src.open("a") as out:
            out.write(tx)
        with dst.open("a") as out:
            out.write(rx)
        event["trace_request"] = record_trace.offsets(self.root)
        with dst.open("a") as out:
            out.write(consumed)
        for key in ("restoring", "cleared"):
            event["trace_" + key] = record_trace.offsets(self.root)
        row["record_trace"] = record_trace.summarize(
            self.root, sender, [0, 0], event, row["trace_tags"], 2
        )
        return json.loads(json.dumps(row))

    def check(self, row, status=None):
        before = json.dumps(row)
        result = swift_witness.evaluate(self.root, row)
        self.assertEqual(json.dumps(row), before)
        self.assertNotIn(SEAL, json.dumps(result))
        self.assertNotIn(OTHER, json.dumps(result))
        if status:
            self.assertEqual(result["status"], status, result)
        else:
            self.assertIn(result["status"], {"unverified", "invalid"}, result)
        return result

    def test_unambiguous_record_in_busy_window_and_healthy_control(self):
        for up in (True, False):
            row = self.case(up=up)
            issues, pending, _ = analyze_faults.assess(row)
            self.assertIsNone(analyze_faults.tail_credit(row, issues, pending))
            result = self.check(row, "proven")
            self.assertEqual(
                (result["seq"], result["source"], result["native"]), (2, 67, 31)
            )
            self.assertEqual(result["via"], [1, 1])
            self.check(self.case(up=up, healthy=True), "healthy")

    def test_fec_retry_and_mismatched_native_receipt(self):
        learn = "SW_LEARN 1 67 89\n"
        for rx in (
            RX.replace(learn, ""),  # Already reconstructed via FEC.
            RX.replace(learn, "SW_LEARN 1 67 90\n"),  # Swift retry.
            RX.replace(learn, learn + learn),
            RX.replace(learn, "SW_LEARN 2 67 89\n"),
            RX.replace("ACCEPT 4 89", "ACCEPT 7 89"),
            RX.replace("ACCEPT 4 89", "ACCEPT 4 90"),
            RX.replace("WRITE 4 1 31 1", "WRITE 4 1 33 1"),
            RX.replace("WRITE 4 1 31 1", "WRITE 4 1 31 0"),
            RX + "SW_WRITE 4 1 31 1\n",
            RX.replace(learn, "") + learn,
            RX.replace("BOND_RX 2 1 1\n", "") + "BOND_RX 2 1 1\n",
        ):
            with self.subTest(rx=rx):
                self.check(self.case(rx=rx))

    def test_unknown_split_ambiguous_or_stale_source(self):
        for tx in (
            TX.replace("90 148", "101 148"),
            TX.replace("90 148", "90 147\nSW_CUT 1 68 90 147 160"),
            TX.replace("90 148", "90 148\nSW_CUT 1 68 90 110 160"),
            TX.replace("100 148", "148 148"),
            TX.replace("1 31 1", "1 31 0"),
            TX.replace("1 67 89", "2 67 89"),
            TX + "SW_CUT 1 67 92 300 310\n",
            TX + "SW_PACK 1 31 1 100 148\n",
            TX + "SW_PACK 1 32 2 120 155\n",
            TX + "SW_PACK\t1 31 1 100 148\n",
            TX + f"SW_SEAL 4 94 {SEAL}\n",
            TX + f"SW_LINK 2 {OTHER}\n",
            TX + f"SW_LINK 3 {SEAL}\n",
            TX.replace(SEAL, OTHER, 1),
            TX.replace(SEAL, "garbage", 1),
            TX.replace("0 0 1\n", "0 0 2\n"),
            TX.replace("REPAIR 2 1 1", "REPAIR 2 1 2"),
            TX + "BOND_REPAIR 2 1 1\n",
        ):
            self.check(self.case(tx=tx))

    def test_first_copy_consumption_and_phase_constraints(self):
        self.check(self.case(rx="BOND_RX 2 0 0\n" + RX))
        self.check(self.case(consumed=CONSUMED + CONSUMED))
        self.check(self.case(consumed=""))
        self.check(self.case(consumed=CONSUMED + "BOND_RX 2 0 0\n"))
        row = self.case()
        with (self.root / "1").open("a") as out:
            out.write("BOND_RX 2 0 0\n")
        self.check(row, "proven")
        for key, side, change in (
            ("trace_offer", 0, 1),
            ("trace_request", 1, -1),
            ("trace_restoring", 1, -1),
            ("trace_active", 0, 1),
        ):
            row = self.case()
            row["events"][0][key][side] += change
            self.check(row)

    def test_device_write_can_wake_the_receiver_before_commit_logging(self):
        attempt = "SW_ATTEMPT 4 1 31 1\n"
        commit = "SW_WRITE 4 1 31 1\n"
        before = RX.removesuffix(commit)
        row = self.case(rx=before + attempt, consumed=commit + CONSUMED)
        self.assertEqual(self.check(row, "invalid")["reason"], "SW_WRITE after request")
        self.assertEqual(
            swift_witness.evaluate(self.root, row, bracket=True)["status"], "proven"
        )
        for start, finish in (
            (before, attempt + commit),  # first attempt after receipt
            (before + attempt + attempt, commit),
            (before + attempt.replace("31", "30"), commit),
            (before + attempt, ""),
            (before + attempt, commit + commit),
            (before + commit + attempt, ""),
        ):
            with self.subTest(start=start, finish=finish):
                row = self.case(rx=start, consumed=finish + CONSUMED)
                self.assertNotIn(
                    swift_witness.evaluate(self.root, row, bracket=True)["status"],
                    {"proven", "healthy"},
                )

    def test_control_failures_cannot_be_promoted(self):
        for key, value in (
            ("mode", "hub"),
            ("ok", False),
            ("tail_delivered", False),
            ("tail_seq", 0),
            ("parent_generations", [2, 1]),
            ("common_channel_markers", [True, False]),
            ("disconnects", [1, 0]),
            ("max_gap_ms", [500, 10, 20]),
        ):
            row = self.case()
            row[key] = value
            self.check(row)
        row = self.case()
        row["events"][0]["slots_during"][1]["1"][0] = 3
        self.check(row)
        row = self.case()
        row["tail_probe"]["reply"] = 5.02
        self.check(row)
        row = self.case()
        row["record_trace"]["ordering"]["same_channel_inversions"] = 1
        self.check(row)
        row = self.case()
        row["udp"]["duplicates"] = 1
        self.check(row)
