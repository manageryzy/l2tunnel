"""Unprivileged checks for the shared Hub and Common single-stream benchmark."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

from tools import benchmark_100_10_single_stream as limited
from tools import benchmark_hub_speed as hub
from tools import benchmark_stream as meter
from tools import common_native_netem_seed as netem


PAIR = meter.Pair("server", "client", "198.18.0.1", "198.18.0.2", "127.0.0.1", "127.0.0.2")


def snapshot(n):
    return dict(clock_ticks_per_second=100, monotonic_ns=n, processes=[
        dict(label="server", pid=1, start_ticks=1, user_ticks=50*n, kernel_ticks=25*n),
        dict(label="client", pid=2, start_ticks=3, user_ticks=30*n, kernel_ticks=10*n)])


class StreamTest(unittest.TestCase):
    def test_seed_pair_is_the_common_schedule_and_neither_side_can_be_zero(self):
        self.assertEqual(netem.directional_seeds(31248), {"a": 31248, "b": 31248 ^ 0x9e3779b97f4a7c15})
        for value in (0, -1, 2**64, netem.SEED_XOR, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                netem.directional_seeds(value)

    def test_seed_helper_rejects_wrong_namespace_before_netlink(self):
        with patch.object(netem.socket, "socket") as sock:
            for name, inode, delay in (("hub-bm-cli", 0, 0), ("not-a-lab", 1, 0),
                                       ("hub-bm-srv", 1, 80), ("l2t-test-ea", 1, 35)):
                with patch.object(os, "stat", return_value=MagicMock(st_ino=1)):
                    with self.assertRaises(ValueError):
                        netem.run(name, 1, stream_inode=inode, delay_ms=delay)
            sock.assert_not_called()

    def test_kernel_seed_must_match_readback(self):
        trial = meter.Trial(PAIR, None, {"client": MagicMock(st_ino=12)}, 7, 10, 0)
        for seed, inode in [(7, 13), (8, 12)]:
            with patch.object(meter, "_run", return_value=json.dumps({
                    "namespace": "client", "namespace_inode": inode, "seed": seed})):
                with self.assertRaisesRegex(ValueError, "identity or seed"):
                    trial.reset_loss()

    def test_seeded_measurements_reset_each_stream_and_record_both_boundaries(self):
        trial = meter.Trial(PAIR, None, {}, 7, 10, 0)
        with patch.object(trial, "reset_loss", return_value={"client": 7}) as reset, \
                patch.object(trial, "snapshot", side_effect=[snapshot(n) for n in range(1, 5)]), \
                patch.object(meter.Pair, "measure", side_effect=[{"bytes": 500_000_000}, {"bytes": 1_000_000_000}]):
            up = trial.measure("upload", 1, 1)
            down = trial.measure("download", 2, 1)
        self.assertEqual(reset.call_count, 2)
        self.assertEqual([s[k]["monotonic_ns"] for s in (up, down) for k in ("before", "after")], [1, 2, 3, 4])
        self.assertEqual(up["cpu_seconds_per_gb"]["server"], {"user": 1, "kernel": 0.5})
        self.assertEqual(down["cpu_seconds_per_gb"]["client"], {"user": 0.3, "kernel": 0.1})

    def test_cpu_cost_rejects_replaced_daemons_missing_samples_and_counter_resets(self):
        for key, value in (("pid", 3), ("start_ticks", 2), ("label", "client"),
                           ("user_ticks", 49), ("kernel_ticks", 24)):
            end = snapshot(2)
            end["processes"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                meter.cpu_cost(snapshot(1), end, 10)
        for change in (dict(monotonic_ns=1), dict(clock_ticks_per_second=250), dict(processes=[])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                meter.cpu_cost(snapshot(1), snapshot(2) | change, 10)

    def test_receipts_require_both_counts_and_valid_timing(self):
        self.assertEqual(meter.verify_transfer(125000, {"bytes": 125000, "elapsed_ns": 1000000})["mbps"], 1000)
        for sent, count, elapsed in ((0, 0, 1), (4, 3, 1), (3, 4, 1), (1, 1, 0), (1, 1, -1)):
            with self.subTest(sent=sent, count=count, elapsed=elapsed), self.assertRaises(ValueError):
                meter.verify_transfer(sent, {"bytes": count, "elapsed_ns": elapsed})

    def test_loopback_both_directions(self):
        with patch.object(meter, "ns_cmd", side_effect=lambda ns, *cmd: list(cmd)):
            for direction in ("upload", "download"):
                with socket.create_server(("127.0.0.1", 0)) as sock:
                    port = sock.getsockname()[1]
                sample = PAIR.measure(direction, port, 0.05)
                self.assertGreater(sample["mbps"], 0)
                self.assertGreaterEqual(sample["bytes"], 65536)

    def test_partial_download_cannot_hide_sender_failure(self):
        def commands(ns, *args):
            output = ("print('ready', flush=True); print(100); raise SystemExit(9)"
                      if ns == "server" else """print('{"bytes": 100, "elapsed_ns": 100}')""")
            return [sys.executable, "-c", output]

        with patch.object(meter, "ns_cmd", side_effect=commands):
            with self.assertRaisesRegex(RuntimeError, "server TCP meter exited 9"):
                PAIR.measure("download", 29101, 1)

    def test_download_worker_propagates_reset_after_one_write(self):
        with patch.object(socket, "create_server") as create, redirect_stdout(StringIO()):
            listener = create.return_value.__enter__.return_value
            conn = MagicMock()
            listener.accept.return_value = (conn, None)
            stream = conn.__enter__.return_value
            stream.sendall.side_effect = [None, ConnectionResetError()]
            with self.assertRaises(ConnectionResetError):
                meter._worker("download", "127.0.0.1", 0, 10, True)
            self.assertEqual(stream.sendall.call_count, 2)

    def test_deadline_reaps_listener(self):
        children = []
        popen = subprocess.Popen

        def launch(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        with patch.object(meter, "ns_cmd", return_value=[sys.executable, "-c",
                "import time; print('ready', flush=True); time.sleep(30)"]), \
                patch.object(subprocess, "Popen", side_effect=launch), \
                patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("client", 1)):
            with self.assertRaises(subprocess.TimeoutExpired):
                PAIR.measure("upload", 29102, 1)
        self.assertIsNotNone(children[0].returncode)

    def test_failed_client_never_qualifies_the_rate_target(self):
        trial = MagicMock()
        trial.measure.side_effect = [{"mbps": 90}, RuntimeError("failed")]
        with patch.object(meter.Pair, "ping", return_value=8), patch.object(limited.time, "sleep"):
            row = limited.measure_cell(trial, Path("."), [], [], name="x", topology="hub", layer="tun",
                                       carrier="quic", engine="legacy", fec="off", duration_secs=1,
                                       dl_mbit=100, ul_mbit=10)
        self.assertEqual(row["dl_mbps"], 90)
        self.assertFalse(row["ok"])
        self.assertEqual(row["error"], "failed")

    def test_namespace_collision_never_removes_an_existing_name(self):
        for occupied in ("server", "client"):
            calls = []

            def run(*args):
                calls.append(args)
                if args == ("ip", "netns", "add", occupied):
                    raise FileExistsError(occupied)

            with patch.object(meter, "_run", side_effect=run), patch.object(Path, "stat", return_value=os.stat(".")):
                with self.assertRaises(FileExistsError):
                    with PAIR.network(layer="tun", mtu=1500, loss_pct=0, one_way_delay_ms=0):
                        self.fail("entered occupied lab")
            removed = [cmd[-1] for cmd in calls if cmd[2] == "delete"]
            self.assertEqual(removed, ["server"] if occupied == "client" else [])

    def test_namespace_replacement_is_preserved(self):
        with patch.object(meter, "_run") as run, patch.object(Path, "stat", return_value=os.stat("/")):
            with self.assertRaisesRegex(RuntimeError, "replaced"):
                meter._remove_owned("server", os.stat(__file__))
            run.assert_not_called()

    def test_empty_filters_and_invalid_durations_are_errors(self):
        for module in (hub, limited):
            for args in (["--filter", "unknown-case"], ["--duration", "nan"], ["--duration", "0"]):
                with patch.object(sys, "argv", ["benchmark", *args]), patch.object(os, "geteuid", return_value=0), \
                        patch.object(Path, "is_file", return_value=True), redirect_stderr(StringIO()):
                    with self.assertRaises(SystemExit) as result:
                        module.main()
                self.assertEqual(result.exception.code, 2)
