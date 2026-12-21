"""No networking. Exercise the private stale-rejoin rules, witness and deadlines."""

from contextlib import redirect_stderr
import io
import unittest
from unittest.mock import Mock, patch

from tools.tls_bundle_lab import analyze_faults, run, stale_rejoin as stale


SERVER = "198.19.252.2"
CLIENT = "198.19.252.1"
PORT = 11962
ORIGINAL = {0: (0, 30000), 1: (1, 30001)}
PENDING = [30002, 30003]


def sample(client=False):
    rows = []
    for p in PENDING:
        endpoints = [f"{SERVER}:{PORT}", f"{CLIENT}:{p}"]
        stats = "bytes_sent:674 bytes_received:198"
        if client:
            endpoints.reverse()
            stats = "bytes_sent:198 bytes_acked:1"
        rows.append(f"0 0 {' '.join(endpoints)}\t bbr wscale:7,7 {stats}")
    return "\n".join(rows)


class StaleRejoin(unittest.TestCase):
    def test_cli_does_not_modify_other_outages(self):
        for switches, ok in (
            ("--lanes 2 --scenario all --bidirectional", True),
            ("--lanes 4 --scenario all --bidirectional --timeline", True),
            ("--lanes 1 --scenario all --bidirectional", False),
            ("--lanes 2 --scenario all", False),
            ("--lanes 2 --scenario blocked", False),
            ("--lanes 2 --scenario all --bidirectional --lane-snapshots", False),
            ("--lanes 2 --scenario all --bidirectional --fault-seconds 15", False),
            ("--lanes 2 --scenario all --bidirectional --trace-records", False),
        ):
            base = "run.py --mode hub --bin target/release --stale-rejoin"
            with (
                self.subTest(switches=switches),
                patch("sys.argv", [*base.split(), *switches.split()]),
            ):
                if ok:
                    self.assertTrue(run.options().stale_rejoin)
                else:
                    with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        run.options()

    def test_atomic_replacement_keeps_only_the_pending_tuples(self):
        arm = stale.rules("arm", PORT, [30000, 30001])
        release = stale.rules("release", PORT, PENDING)
        cleanup = stale.rules("cleanup", PORT)
        for stage in (arm, release, cleanup):
            self.assertEqual(stage.count("COMMIT"), 1)
            self.assertNotIn("ACCEPT", stage)
            self.assertNotIn("-F INPUT", stage)
        self.assertIn("--tcp-flags SYN NONE -j DROP", arm)
        self.assertIn("--syn -j RETURN", arm)
        self.assertNotIn("SYN", release)
        self.assertEqual(release.count("-j DROP"), 4)
        self.assertEqual(release.count("-D "), 2)
        self.assertEqual(cleanup.count("-X TLS"), 4)
        for invalid in ([1], [1, 1], [1, 65536], ["bad", 2]):
            with self.assertRaises(RuntimeError):
                stale.rules("arm", PORT, invalid)

    def test_counter_proof_requires_hits_per_tuple(self):
        rows = "1 96 DROP tcp -- * * dpt:30002\n3 192 DROP tcp -- * * dpt:30003"
        self.assertEqual(stale.counts(rows, PENDING, "IN", False), ([1, 3], None))
        for malformed in (
            rows.replace("1 96", "0 0"),
            rows.replace("30002", "30003"),
            rows.splitlines()[0],
        ):
            with self.assertRaises(RuntimeError):
                stale.counts(malformed, PENDING, "IN", False)

    def test_only_simultaneous_established_dials_without_reply_count(self):
        tx = stale.sockets(sample(), SERVER, CLIENT, PORT, False)
        rx = stale.sockets(sample(True), CLIENT, SERVER, PORT, True)
        original = [30000, 30001]
        self.assertTrue(stale.awaiting_reply(tx, rx, original))
        self.assertFalse(stale.awaiting_reply(tx, {30002: rx[30002]}, original))
        tx[30002]["bytes_sent"] = 0
        self.assertFalse(stale.awaiting_reply(tx, rx, original))
        tx[30002]["bytes_sent"] = 123
        for field in ("data_segs_in", "bytes_received"):
            with self.assertRaises(RuntimeError):
                stale.awaiting_reply(tx, {**rx, 30002: {field: 1}}, original)
        with self.assertRaises(RuntimeError):
            stale.awaiting_reply(tx, rx, PENDING)
        with self.assertRaises(RuntimeError):
            stale.sockets(sample(), CLIENT, SERVER, PORT, False)

    def test_require_all_retirements_and_first_wave_only(self):
        cmd = Mock(side_effect=[sample(), sample(True)])
        hold = stale.Hold([], {}, cmd, SERVER, CLIENT, PORT, ORIGINAL)
        record = {}
        both = "BOND_DOWN 0 0 echo_timeout\nBOND_DOWN 1 1 read_eof\n"
        hold.release_if_ready([both, both.splitlines()[0]], record, 0, list)
        cmd.assert_not_called()
        with patch.object(hold, "apply") as transition:
            hold.release_if_ready([both, both], record, 0, list)
            transition.assert_called_once_with("release", PENDING)
        self.assertLessEqual(record["remove_begin"], record["cleared"])
        with (
            patch.object(hold, "chain", side_effect=[([2, 2], 5), ([2, 2], 3)]),
            patch.object(hold, "apply") as cleanup,
            self.assertRaisesRegex(RuntimeError, "first dial coverage"),
        ):
            hold.finish(record, "down", {}, [])
        cleanup.assert_called_once_with("cleanup")

    def test_use_release_start_and_all_three_fresh_deliveries(self):
        row = dict(
            remove_begin=1.0,
            cleared=1.125,
            stale={},
            fresh=dict(resume_ms=[99, 2875, 900]),
        )
        stale.deadline(row)
        self.assertEqual(row["stale"]["fresh_from_release_ms"], [224, 3000, 1025])
        for times in ([1, 1, 2875.001], [2876, 2, 3], [2, 4]):
            with self.assertRaises(RuntimeError):
                stale.deadline({**row, "fresh": dict(resume_ms=times)})

    def test_adaptive_hold_needs_independent_evidence(self):
        history = ["BOND_DOWN 0 0 echo_timeout", "BOND_DOWN 1 1 read_eof"]
        row = dict(
            lanes=2,
            scenario="all",
            bidirectional=True,
            fault_seconds=3,
            parent_generations=[1, 1],
            lane_lifecycle=[history, history],
            ports={str(s): pair for s, pair in ORIGINAL.items()},
        )
        evidence = dict(
            original_ports=[30000, 30001],
            pending_ports=PENDING,
            rejoined={"0": [2, 30004], "1": [3, 30005]},
            first_syns=2,
            original_in=[1, 1],
            original_out=[1, 1],
            pending_in=[1, 1],
            pending_out=[1, 1],
            retired=1.5,
            client_wire={str(p): dict(bytes_sent=198) for p in PENDING},
            fresh_from_release_ms=[1100, 1150, 1200],
        )
        event = dict(
            stale=evidence,
            active=0,
            remove_begin=1.75,
            cleared=1.875,
            replacement=2.8,
            during_wire={
                str(p): dict(bytes_sent=674, bytes_received=198) for p in PENDING
            },
            fresh=dict(resume_ms=[975, 1025, 1075]),
        )
        self.assertTrue(analyze_faults.stale_evidence(row, event))
        for invalid in (
            dict(first_syns=3),
            dict(pending_in=[1, 0]),
            dict(pending_ports=[30001, 30002]),
            dict(rejoined={"0": [3, 31235]}),
            dict(fresh_from_release_ms=[975, 1025, 1075]),
        ):
            self.assertFalse(
                analyze_faults.stale_evidence(
                    row, {**event, "stale": evidence | invalid}
                )
            )
