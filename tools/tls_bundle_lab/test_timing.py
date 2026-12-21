"""TCP measurement tests with synthetic monotonic clocks and no network I/O."""

import json
import unittest
from unittest.mock import Mock, patch

from tools.tls_bundle_lab import run


class TimingTests(unittest.TestCase):
    def test_independent_millisecond_rounding_cannot_reproduce_rate(self):
        # Synthetic clock values reproduce the rounding failure in a four-flow
        # transfer. Neither rounded field can reconstruct the missing time.
        total = sum((16_940_340, 36_978_048, 24_124_024, 20_710_904))
        receipt = run.tcp_timing(total, 8_000_470_000, 8_570_941_400)
        row = json.loads(json.dumps(receipt))
        self.assertEqual((row["send_s"], row["drain_s"]), (8.0, 0.57))
        self.assertEqual(row["elapsed_ns"], row["send_ns"] + row["drain_ns"])
        self.assertEqual(row["elapsed_ns"], 8_570_941_400)
        self.assertEqual(row["mbps"], 92.175)
        exact = total * 8 / (row["elapsed_ns"] / 1_000_000_000) / 1_000_000
        old = total * 8e-6 / (row["send_s"] + row["drain_s"])
        self.assertEqual(round(exact, 3), row["mbps"])
        self.assertGreater(abs(old - row["mbps"]), 0.01)

    def test_requires_valid_ticks_and_nonempty_transfer(self):
        for args in (
            (0, 1, 1),
            (1, 0, 1),
            (1, 2, 1),
            (1, 1, None),
            (1, True, 1),
            (1, 1, 1.0),
        ):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                run.tcp_timing(*args)
        self.assertEqual(run.tcp_timing(1, 10, 10)["drain_ns"], 0)

    def test_experiment_counts_tcp_drain_but_excludes_udp_grace(self):
        # A high monotonic origin loses nanoseconds if converted to float
        # before subtraction. TCP EOF occurs after offers stop.
        origin = 10**17
        send = 1_000_000_003
        eof = send + 123_456_789
        ticks = [origin + t for t in (0, 1, send, send + 1, eof, eof + 250_000_000)]
        tx, rx, source, target = (Mock() for _ in range(4))
        tx.send.return_value = 16
        # The first sixteen bytes encode stream 0 at offset 0.
        rx.recv.side_effect = [bytes(16), b""]
        source.recv.side_effect = lambda _: target.send.call_args.args[0]
        target.recv.side_effect = lambda _: source.send.call_args.args[0]
        choices = [
            ([target], [tx], []),
            ([source, rx], [], []),
            ([rx], [], []),
            ([], [], []),
        ]
        argv = (
            "run.py --mode hub --bin unused --lanes 2 --scenario clean "
            "--duration 1 --bundle-tx-bps 1000000"
        )
        receipt = {}
        with (
            patch("sys.argv", argv.split()),
            patch.object(run, "results", receipt),
            patch.object(
                run, "open_flows", return_value=([tx], [rx], [source, target])
            ),
            patch.object(run, "counters", return_value=[0, 0]),
            patch.object(run, "snap", return_value={}),
            patch.object(run, "statlines", return_value=[[], []]),
            patch.object(run, "clock", return_value=origin / 1_000_000_000),
            patch("time.monotonic_ns", side_effect=ticks),
            patch("select.select", side_effect=choices),
        ):
            run.experiment(run.options(), None, None, None, None)
        self.assertEqual(receipt["send_ns"], send)
        self.assertEqual(receipt["elapsed_ns"], eof)
        self.assertEqual(receipt["drain_ns"], eof - send)
        self.assertEqual(receipt["budget_transfer"]["elapsed_us"], eof // 1_000 + 1)
