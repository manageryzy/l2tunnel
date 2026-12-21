"""Offline summary and matrix exit status tests. Never launch the real runner."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tools.tls_bundle_lab import summary


def receipt(scenario="drop", lanes=2):
    event = dict(
        slot=0,
        epoch=0,
        active=2,
        cleared=5,
        dropped=4,
        server_suspect_ms=150,
        replacement=6,
        replacement_ms=4000,
        published_before={str(i): 100 for i in range(lanes)},
        published_during={"1": 50},
        across_fault_ms=[307, 25, 51],
        cleared_to_delivery_ms=[3, 23, 42],
    )
    return dict(
        ok=True,
        scenario=scenario,
        lanes=lanes,
        mode="common",
        streams=1,
        direction="down",
        disconnects=[0, 0],
        parent_generations=[1, 1],
        parent_reconnected=False,
        fault_seconds=3,
        events=[event],
        tcp_verified=[2304, 128],
        queue_peaks=[[1, 12], [1, 12]],
        max_gap_ms=[307, 25, 51],
        mbps=55.0,
        observer=dict(loop_max_ms=1, udp_send_gap_max_ms=51, udp_due_late_max_ms=1),
        udp=dict(
            sent=100,
            received=100,
            missing=0,
            duplicates=0,
            reordered=0,
            request_missing=0,
            request_duplicates=0,
            request_reordered=0,
            p99_ms=63,
        ),
    )


class SummaryTests(unittest.TestCase):
    def summarize(self, *rows):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(output):
            for i, row in enumerate(rows):
                (Path(d) / f"{i}.json").write_text(json.dumps(row))
            status = summary.summarize(Path(d))
        return status, output.getvalue()

    def test_successful_process_with_late_stall_fails_once(self):
        row = receipt()
        row["max_gap_ms"] = [5699.41, 5703.86, 5619.10]
        status, report = self.summarize(row, receipt("blocked", 4))
        self.assertEqual(status, 1)
        self.assertIn("gap_bulk=5699.41ms", report)
        self.assertIn("gap_sparse=5703.86ms", report)
        self.assertIn("ran 2 failures 1", report)

    def test_worker_checks_general_gates_and_reports_base_scope(self):
        row = receipt("worker")
        row["max_gap_ms"][2] = 500
        status, report = self.summarize(row)
        self.assertEqual(status, 1)
        self.assertIn("gap_udp=500ms", report)
        if "worker" not in summary.analyze_faults.EVENTS:
            self.assertIn("worker-specific proof", report)

    def test_all_uses_resume_limit_and_pending_is_explicit(self):
        row = receipt("all")
        row["max_gap_ms"] = [4000] * 3
        row["observer"]["udp_intervals_unsent"] = 1
        status, report = self.summarize(row)
        self.assertEqual(status, 0)
        self.assertIn("UNVERIFIED", report)
        row["events"][0]["cleared_to_delivery_ms"][1] = 3001
        self.assertEqual(self.summarize(row)[0], 1)

    def test_all_checks_fresh_progress_after_initial_recovery(self):
        row = receipt("all")
        row["events"][0]["fresh"] = dict(
            tcp_end_offsets=[2240, 125],
            udp_sequence=90,
            offered_after_clear_s=8.5,
            resume_ms=[50, 75, 40],
            max_gap_ms=[100, 500, 70],
        )
        status, report = self.summarize(row)
        self.assertEqual(status, 1)
        self.assertIn("post_sparse=500ms", report)

    def test_silent_sibling_replacement_fails_even_with_short_gaps(self):
        row = receipt()
        row["lane_lifecycle"] = [
            ["BOND_UP 0 0", "BOND_UP 1 1", "BOND_UP 1 2"],
            ["BOND_UP 0 0", "BOND_UP 1 1"],
        ]
        status, report = self.summarize(row)
        self.assertEqual(status, 1)
        self.assertIn("unexpected replacement 1/2", report)

    def test_speed_smoke_and_unbundled_controls_preserved(self):
        rows = [
            receipt("clean"),
            receipt("loss", 4),
            receipt("smoke"),
            receipt("drop", 1),
        ]
        for row in rows:
            row["max_gap_ms"] = [600, 200, 1100]
            row["parent_generations"] = [0, 0]
        status, report = self.summarize(*rows)
        self.assertEqual(status, 0)
        self.assertIn("common clean down 1 1 55.0 63 600", report)
        self.assertIn("common loss down 1 1 55.0 63 600", report)
        self.assertIn("ran 4 failures 0", report)

    def test_failed_and_incomplete_attempts_never_skip_following_rows(self):
        status, report = self.summarize(
            {}, dict(receipt(), ok=False, error="no EOF"), receipt()
        )
        self.assertEqual(status, 1)
        self.assertIn("no EOF", report)
        self.assertIn("ran 3 failures 2", report)

    def test_matrix_propagates_child_and_summary_status(self):
        # Supply a private script that only prints synthetic JSON, including
        # a successful receipt followed by a failing process exit status.
        with tempfile.TemporaryDirectory() as d:
            lab = Path(d)
            for name in ("matrix.sh", "summary.py", "analyze_faults.py"):
                shutil.copyfile(Path(__file__).with_name(name), lab / name)
            for name in ("l2tunneld", "l2tunnelctl", "run.py"):
                (lab / name).touch()
            (lab / "run.sh").write_text(
                'case " $* " in\n'
                '  *" --scenario drop "*) echo "$DROP"; exit "$CODE";;\n'
                '  *" --scenario clean "*) echo "$CLEAN";;\n'
                "  *) exit 99;;\n"
                "esac\n"
            )
            for i, (jobs, gap, code, expected) in enumerate(
                ((1, 50, 0, 0), (3, 501, 0, 1), (3, 50, 23, 23), (1, 501, 24, 24))
            ):
                row = receipt()
                row["max_gap_ms"][0] = gap
                result = subprocess.run(
                    [
                        "bash",
                        lab / "matrix.sh",
                        lab / str(i),
                        lab,
                        "2",
                        "guard",
                        "common",
                    ],
                    env=dict(
                        os.environ,
                        JOBS=str(jobs),
                        DROP=json.dumps(row),
                        CLEAN=json.dumps(receipt("clean")),
                        CODE=str(code),
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn("ran 2 failures", result.stdout)
