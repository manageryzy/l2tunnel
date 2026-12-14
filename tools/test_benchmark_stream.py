"""Unprivileged checks for the shared Hub and Common TCP benchmarks."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

from tools import benchmark_100_10_single_stream as limited
from tools import benchmark_hub_speed as hub
from tools import benchmark_protocol_matrix as matrix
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

    def test_four_stream_loopback_records_each_connection_in_both_directions(self):
        with patch.object(meter, "ns_cmd", side_effect=lambda ns, *cmd: list(cmd)):
            for direction in ("upload", "download"):
                with socket.create_server(("127.0.0.1", 0)) as sock:
                    port = sock.getsockname()[1]
                sample = PAIR.measure(direction, port, 0.1, streams=4)
                sent, received = (sample["observations"][k] for k in ("sender", "receiver"))
                self.assertEqual(len({r["port"] for r in sent}), 4)
                self.assertEqual({r["port"]: r["bytes"] for r in sent},
                                 {r["port"]: r["bytes"] for r in received})
                self.assertTrue(all(r["bytes"] > 0 for r in sent))
                self.assertEqual(sample["bytes"], sum(r["bytes"] for r in received))
                self.assertEqual(sample["elapsed_ns"],
                                 max(r["end_ns"] for r in received) - min(r["start_ns"] for r in received))

    def test_reordered_connections_match_individually_and_partial_evidence_survives(self):
        sent = [{"port": 19000+i, "bytes": 100+i, "start_ns": 42, "end_ns": 101} for i in range(4)]
        received = list(reversed(sent))
        self.assertEqual(meter.verify_streams(sent, received, 4)["bytes"], 406)
        for bad in (sent[:-1], sent[:-1] + [sent[0]], sent[1:] + [sent[0] | {"port": 99}],
                    [sent[0] | {"bytes": 101}, sent[1] | {"bytes": 100}, *sent[2:]],
                    [sent[0] | {"end_ns": 42}, *sent[1:]],
                    [sent[0] | {"error": "TimeoutError"}, *sent[1:]]):
            with self.subTest(bad=bad), self.assertRaises(meter.TransferError) as caught:
                meter.verify_streams(sent, bad, 4)
            with patch.object(meter.Pair, "measure", side_effect=caught.exception):
                sample = matrix.measure_tcp_throughput(1, 19000)
            self.assertFalse(sample["ok"])
            self.assertEqual(sample["observations"]["receiver"], bad)
            self.assertNotIn("throughput_mbps", sample)

    def test_matrix_rejects_connect_only_and_missing_capture(self):
        row = dict(connected=True, tcp_tun={"ok": True}, internal_gt_capsule=True,
                   ping_64b={"ok": True}, ping_large_df={"ok": True},
                   outer_wire_within_capsule_mtu=True, tunnel_test_dl_mbps=12)
        self.assertTrue(matrix.cell_passed(row))
        for key in ("connected", "tcp_tun", "ping_64b", "ping_large_df",
                    "outer_wire_within_capsule_mtu", "tunnel_test_dl_mbps"):
            with self.subTest(key=key):
                self.assertFalse(matrix.cell_passed({k: v for k, v in row.items() if k != key}))

    def test_failed_transfer_keeps_original_port_and_fails_report_and_exit(self):
        with TemporaryDirectory() as d, patch.object(matrix, "sh"), patch.object(matrix, "gen_tls_certs"), \
                patch.object(meter.Pair, "network"), patch.object(matrix, "run_cell") as cell, \
                redirect_stdout(StringIO()):
            cell.return_value = dict(case_id="mtu_1500_over_1280", carrier="quic-like", internal_mtu=1500,
                                     capsule_mtu=1280, repair="off", internal_gt_capsule=True, connected=True,
                                     tcp_tun={"ok": False, "err": "deadline"})
            self.assertEqual(matrix.run_all(Path(d), 4, "mtu_1500_over_1280"), 1)
            self.assertEqual(cell.call_count, 1)
            self.assertEqual(cell.call_args.args[-2], 26490)
            receipt = json.loads((Path(d) / "receipt.json").read_text())
            self.assertEqual(receipt["failed"], 1)
            self.assertEqual(receipt["results"][0]["tcp_tun"]["err"], "deadline")
            self.assertIn("| FAIL |", (Path(d) / "RESULTS.md").read_text())

    def test_matrix_separates_terminal_during_measurement_from_teardown(self):
        @contextmanager
        def network(_pair, **kwargs):
            yield None
            (directory / "srv.log").write_text("Common runtime failure: closed during cleanup")

        def run(_trial, case, carrier, mtu, path, repair, _sec, work, *args, **kwargs):
            nonlocal directory
            directory = work / case
            directory.mkdir()
            if failed:
                (directory / "cli.log").write_text("unrelated log\nCommon runtime failure: " + "x"*600)
            return dict(case_id=case, carrier=carrier, internal_mtu=mtu, capsule_mtu=path,
                        repair=repair, internal_gt_capsule=False, connected=True, tcp_tun={"ok": True},
                        ping_64b={"ok": True}, tunnel_test_dl_mbps=1)

        directory = None
        for failed in (False, True):
            with TemporaryDirectory() as d, patch.object(matrix, "sh"), patch.object(matrix, "gen_tls_certs"), \
                    patch.object(meter.Pair, "network", network), patch.object(matrix, "run_cell", run), \
                    redirect_stdout(StringIO()):
                self.assertEqual(matrix.run_all(Path(d), 4, "tcp_tls13_sni_arq"), int(failed))
                row, = json.loads((Path(d) / "receipt.json").read_text())["results"]
                self.assertEqual(set(row["terminal_failures"]), {"cli"} if failed else set())
                if failed:
                    self.assertEqual(len(row["terminal_failures"]["cli"]), 512)

    def test_receiver_deadline_is_shared_across_reads(self):
        stream = MagicMock()
        stream.recv_into.return_value = 13
        row = {"bytes": 0}
        with patch.object(meter.time, "monotonic", side_effect=[10, 12, 15]), self.assertRaises(TimeoutError):
            meter._transfer(stream, "upload", True, 1, 15, None, row)
        self.assertEqual([call.args[0] for call in stream.settimeout.call_args_list], [5, 3])
        self.assertEqual(row["bytes"], 26)

    def test_invalid_counts_fail_before_spawning(self):
        with patch.object(subprocess, "Popen") as launch:
            for count in (0, -1, 5, True, 1.5):
                with self.assertRaises(ValueError):
                    PAIR.measure("upload", 29101, 1, streams=count)
            launch.assert_not_called()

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
            stream.send.side_effect = [32767, ConnectionResetError()]
            stream.getpeername.return_value = ("127.0.0.1", 50101)
            sent = meter._worker("download", "127.0.0.1", 0, 10, True, 1)
            self.assertEqual(sent[0]["bytes"], 32767)
            with self.assertRaisesRegex(meter.TransferError, "ConnectionResetError"):
                meter.verify_streams(sent, [dict(port=50101, bytes=32767, start_ns=1, end_ns=2)], 1)
            self.assertEqual(stream.send.call_count, 2)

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
