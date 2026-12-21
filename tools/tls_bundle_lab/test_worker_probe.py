"""Offline fixture checks. No privileged operations or network access."""

import json
from types import SimpleNamespace
import unittest

from tools.tls_bundle_lab import worker_probe as probe


class WorkerProof(unittest.TestCase):
    def case(self, direction="down", mode="blocked"):
        o = SimpleNamespace(direction=direction, injection=mode)
        event = dict(
            slot=0,
            epoch=2,
            armed_ns=1_000_000,
            slots_before=[{0: [2], 1: [7]}, {0: [2], 1: [7]}],
        )
        logs = ["", ""]
        side = probe.fault_side(o)
        logs[side] += f"LAB_INJECT 0 2 97 {mode} 2000000\nBOND_DOWN 0 2 cancelled\n"
        if mode in ("writer", "reader"):
            logs[side] += "isolated TLS worker failure\n"
        if mode == "eof":
            for i in range(2):
                logs[i] = "BOND_MAP 0 0 11962 5678\n" + logs[i]
            logs[side] += "LAB_SHUTDOWN 0 2 97 3000000\n"
            logs[1 - side] += (
                "BOND_DOWN 0 2 read_eof\nLAB_READ_EOF 0 2 5000000\n"
                "LAB_RX 1 7 97 11300000\nLAB_CONSUMED 97 11700000\n"
            )
        logs[int(direction == "up")] += (
            "LAB_REPAIR 1 7 96 4000000\nLAB_TLS_FLUSH 1 7 96 5000000\n"
            "LAB_TLS_FLUSH 1 7 97 9000000\nLAB_REPAIR 1 7 97 9200000\n"
            "LAB_ACCEPT 1 7 97 9500000\n"
        )
        return o, event, logs

    def test_inline_repair_event_can_follow_physical_flush(self):
        for direction in ("up", "down"):
            for mode in ("blocked", "reader", "writer", "eof"):
                result = probe.measure(*self.case(direction, mode))
                self.assertEqual(result["seq"], 97)
                self.assertEqual(result["trigger_to_flush_ms"], 7)
                self.assertEqual(result["trigger_to_accept_ms"], 7.5)
                if mode == "eof":
                    self.assertEqual(result["side"], int(direction == "up"))
                    self.assertEqual(result["trigger_to_shutdown_ms"], 1)
                    self.assertEqual(result["trigger_to_peer_eof_ms"], 3)
                    self.assertEqual(result["trigger_to_peer_rx_ms"], 9.3)
                    self.assertEqual(result["trigger_to_peer_consumed_ms"], 9.7)

    def test_eof_requires_exact_shutdown_peer_repair_and_consumption(self):
        for side, old, new in (
            (0, "SHUTDOWN 0 2 97", "SHUTDOWN 0 2 98"),
            (0, "SHUTDOWN", "TLS_FLUSH"),
            (0, "3000000", "1000000"),
            (0, "LAB_INJECT", "LAB_TLS_FLUSH 0 2 97 3000000\nLAB_INJECT"),
            (0, "LAB_INJECT", "LAB_REPAIR 0 2 97 3000000\nLAB_INJECT"),
            (0, "LAB_INJECT", "isolated TLS worker failure\nLAB_INJECT"),
            (0, "LAB_REPAIR 1 7 97", "LAB_REPAIR 1 7 96"),
            (0, "LAB_ACCEPT 1 7 97", "LAB_ACCEPT 1 8 97"),
            (0, "BOND_MAP", "BOND_MAP 0 0 11962 5680\nBOND_MAP"),
            (1, "BOND_MAP", "MISSING"),
            (1, "BOND_DOWN", "hub_disconnected\nBOND_DOWN"),
            (1, "read_eof", "read_reset"),
            (1, "DOWN 0 2", "DOWN 0 3"),
            (1, "READ_EOF 0 2", "READ_EOF 1 7"),
            (1, "READ_EOF 0 2", "READ_EOF 0 3"),
            (1, "5000000", "1000000"),
            (1, "LAB_RX 1 7", "LAB_RX 1 8"),
            (1, "LAB_RX 1 7", "LAB_RX 0 2 97 11000000\nLAB_RX 1 7"),
            (1, "CONSUMED 97", "CONSUMED 98"),
            (1, "11700000", "10000000"),
            (1, "11700000", "11700000\nLAB_CONSUMED 97 12000000"),
        ):
            with self.subTest(side=side, old=old, new=new):
                o, event, logs = self.case(mode="eof")
                logs[side] = logs[side].replace(old, new)
                with self.assertRaises(ValueError):
                    probe.measure(o, event, logs)

    def test_generated_sources_keep_shutdown_before_payload_and_fail_closed(self):
        def generate(path, transform):
            return transform((probe.ROOT / path).read_text())

        wire = generate(probe.BUNDLE / "wire.rs", probe.wire)
        self.assertLess(
            wire.index("writer.shutdown().await?;"),
            wire.index("writer.write_all(&batch).await?;"),
        )
        self.assertIn("LAB_READ_EOF", wire)
        scheduler = generate(probe.BUNDLE / "scheduler.rs", probe.scheduler)
        self.assertIn("LAB_RX", scheduler)
        self.assertIn("LAB_CONSUMED", scheduler)
        runner = generate(probe.LAB / "run.py", probe.runner)
        compile(runner, "run.py", "exec")
        self.assertIn('"reader", "eof"', runner)
        analyzer = generate(probe.LAB / "analyze_faults.py", probe.analyzer)
        namespace = {"__name__": "offline_worker_analysis"}
        exec(compile(analyzer, "analyze_faults.py", "exec"), namespace)
        o, event, logs = self.case(mode="eof")
        proof = probe.measure(o, event, logs)
        event.update(worker=proof, replacement=0.2, replacement_ms=200)
        row = dict(
            ok=True,
            scenario="worker",
            injection="eof",
            direction="down",
            lanes=2,
            events=[event],
            tcp_verified=[123, 456],
            udp=dict(sent=1, received=1),
            parent_generations=[1, 1],
            disconnects=[0, 0],
            lane_lifecycle=[[], ["BOND_DOWN 0 2 read_eof"]],
        )
        assess = namespace["assess"]
        self.assertEqual(assess(json.loads(json.dumps(row)))[0], [])
        for key, value in (
            ("tcp_verified", [123, 0]),
            ("udp", dict(sent=1, received=0)),
            ("parent_generations", [0, 1]),
            ("lane_lifecycle", [[], ["BOND_DOWN 0 2 read_reset"]]),
        ):
            self.assertTrue(assess(dict(row, **{key: value}))[0])
        del proof["trigger_to_peer_consumed_ms"]
        self.assertTrue(assess(row)[0])

    def test_reject_wrong_generation_duplicate_injection_and_unrelated_receipts(self):
        for old, new in (
            ("LAB_REPAIR 1 7 97", "LAB_REPAIR 1 8 97"),
            ("LAB_ACCEPT 1 7 97", "LAB_ACCEPT 1 7 99"),
            ("LAB_TLS_FLUSH 1 7 97", "LAB_TLS_FLUSH 0 3 97"),
            ("LAB_INJECT", "LAB_INJECT 0 2 97 blocked 2000000\nLAB_INJECT"),
            ("LAB_INJECT", "LAB_REPAIR 0 2 97 1000000\nLAB_INJECT"),
            ("BOND_DOWN", "MISSING"),
            ("LAB_TLS_FLUSH 1 7 97 9000000", "LAB_TLS_FLUSH 1 7 97 1000000"),
        ):
            o, event, logs = self.case()
            logs[0] = logs[0].replace(old, new)
            with self.assertRaises(ValueError):
                probe.measure(o, event, logs)

    def test_receiver_injection_needs_real_sender_confirmation(self):
        o, event, logs = self.case(mode="reader")
        logs[1] += logs[0]
        logs[0] = ""
        with self.assertRaises(ValueError):
            probe.measure(o, event, logs)

    def test_concurrent_user_requires_distinct_healthy_sibling_before_flush(self):
        o, event, logs = self.case()
        logs[0] += (
            "LAB_PASS 1 7 97 99 0 1 4000000\n"
            "LAB_PASS 1 7 97 100 0 1027 5000000\n"
            "LAB_PASS 0 2 97 101 0 2 6000000\n"
            "LAB_PASS 1 6 97 102 0 2 6000000\n"
            "LAB_PASS 1 7 97 103 0 2 9100000\n"
            "LAB_PASS 1 7 97 104 0 0 7000000\n"
            "LAB_PASS 1 7 97 105 0 1024 7000000\n"
        )
        passed = probe.measure(o, event, logs)["concurrent_user"]
        self.assertEqual([item["seq"] for item in passed], [99, 100])

    def test_anchor_must_be_unique(self):
        for src in ("", "xx"):
            with self.assertRaises(ValueError):
                probe.replace(src, "x", "replacement")
