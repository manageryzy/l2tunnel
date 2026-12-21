"""Bounded local recovery evidence for both TLS owners."""

import io
import json
import unittest

from tools.tls_bundle_lab import analyze_faults, recovery, timeline
from tools.tls_bundle_lab.test_summary import receipt


class RecoveryTests(unittest.TestCase):
    def test_outage_limits_are_explicit_and_do_not_mutate_the_source(self):
        plan = dict(
            runtime=dict(
                lifetime=dict(
                    lease_micros=3600000000,
                    ping_interval_micros=1000000,
                    pong_timeout_micros=5000000,
                ),
                streams=dict(
                    liveness=dict(message_lifetime_micros=5000000),
                    transaction=dict(message_lifetime_micros=5000000),
                ),
                native=dict(stall_timeout_micros=10000000),
            )
        )
        tls = dict(
            version=1,
            second=None,
            transport=dict(kind="tls", record_timeout_micros=10000000),
        )
        p, m = recovery.common_outage_plan(plan, tls)
        self.assertEqual(
            p["runtime"]["streams"]["liveness"]["message_lifetime_micros"], 25000000
        )
        self.assertEqual(p["runtime"]["lifetime"]["pong_timeout_micros"], 25000000)
        self.assertEqual(m["transport"]["record_timeout_micros"], 25000000)
        self.assertEqual(tls["transport"]["record_timeout_micros"], 10000000)
        self.assertEqual(plan["runtime"]["lifetime"]["pong_timeout_micros"], 5000000)
        for k in ("native",):
            self.assertEqual(p["runtime"][k], plan["runtime"][k])
        self.assertEqual(
            p["runtime"]["streams"]["transaction"],
            plan["runtime"]["streams"]["transaction"],
        )
        for invalid in (dict(tls, second={}), dict(tls, transport=dict(kind="quic"))):
            with self.assertRaises(ValueError):
                recovery.common_outage_plan(plan, invalid)
        plan["runtime"]["lifetime"]["lease_micros"] = 26000000
        with self.assertRaises(ValueError):
            recovery.common_outage_plan(plan, tls)

    def test_post_clear_progress_requires_new_complete_writes(self):
        sends = [[(0.5, 10), (1.0, 20), (1.1, 30)]]
        reads = [[(1.01, 10), (1.11, 21), (1.2, 30), (1.9, 31)]]

        def observe(replies):
            return recovery.fresh_delivery(
                1,
                sends,
                reads,
                [0.5, 1, 1.125, 1.25],
                replies,
                [1.05, 1.1, 1.2, 1.3],
                2.2,
            )

        r = observe([0, 1, 2, 3])
        self.assertEqual(r["tcp_end_offsets"], [30])
        self.assertEqual(r["udp_sequence"], 2)
        self.assertEqual(r["resume_ms"], [200, 200])
        self.assertEqual(r["max_gap_ms"], [700, 900])
        with self.assertRaisesRegex(ValueError, "probe missing"):
            observe([0, 1, 3, 4])
        reads[0] = reads[0][:2]
        with self.assertRaisesRegex(ValueError, "sustained"):
            observe([0, 1, 2, 3])

    def test_unrelated_generation_exit_fails_with_small_gaps(self):
        d = receipt()
        logs = ["BOND_UP 0 0", "BOND_UP 1 1", "BOND_DOWN 0 0 read_eof", "BOND_UP 0 1"]
        d["lane_lifecycle"] = [logs, logs + ["BOND_DOWN 1 1 echo_timeout"]]
        self.assertTrue(
            any("unexpected exit" in x for x in analyze_faults.assess(d)[0])
        )
        d["lane_lifecycle"] = [logs, logs]
        self.assertFalse(analyze_faults.assess(d)[0])

    def test_replacement_must_agree_and_carry_data(self):
        d = receipt("all")
        d["bidirectional"] = True
        event = d["events"][0]
        event["dropped_reverse"] = 20
        event["slots_before"] = event["slots_during"] = [
            {"0": [0, 128, 512], "1": [1, 512, 128]}
        ] * 2
        event["slots_after"] = [
            {"0": [1, 16, 72], "1": [2, 24, 10]},
            {"0": [1, 72, 16], "1": [2, 10, 24]},
        ]
        self.assertFalse(analyze_faults.assess(d)[0])
        event["slots_after"][0]["0"][0] = 2
        event["slots_after"][1]["1"][1] = 0
        event["dropped_reverse"] = 0
        errors = analyze_faults.assess(d)[0]
        for reason in ("different endpoint", "no bidirectional", "missing reverse"):
            self.assertTrue(any(reason in s for s in errors))

    def test_sanitize_terminal_and_partial_numeric_events(self):
        event = dict(
            event="secure_udp_common_terminal",
            status=dict(terminal="PeerTimeout"),
            secret="redacted",
        )
        r = recovery.common_events(
            '{"event":"secure_udp_common_ready"}\n' + json.dumps(event)
        )
        self.assertEqual(r, dict(ready=1, terminal=["PeerTimeout"]))
        b = io.BytesIO(b"journal\nBOND_UP 1 3\nBOND_DOWN 1")
        self.assertEqual(timeline.markers(b), ["BOND_UP 1 3"])
        offset = b.tell()
        b.seek(0, 2)
        b.write(b" 3 read_eof\n")
        b.seek(offset)
        self.assertEqual(timeline.markers(b), ["BOND_DOWN 1 3 read_eof"])

    def test_socket_counter_is_bound_to_one_inode(self):
        table = [b"0: a b c d e f g h 23 j k 5\n", b"1: a b c d e f g h 9 j k 7\n"]
        self.assertEqual(timeline.socket_drops(table, 9), 7)
        for rows in ([], table[:1], table + table):
            with self.assertRaises(ValueError):
                timeline.socket_drops(rows, 9)
