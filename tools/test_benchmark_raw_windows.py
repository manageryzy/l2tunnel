"""Unprivileged validation for the isolated RawPacket speed lab."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from . import benchmark_raw_windows as lab


class RawWindowLab(unittest.TestCase):
    def test_cpu_plan_is_singleton_per_daemon_and_excludes_generators(self):
        supplied = {43, 19, 31, 7, 29}
        pins, drivers = lab.cpu_plan(supplied, False)
        self.assertEqual(pins, {lab.PAIR.server: 7, lab.PAIR.client: 19})
        self.assertEqual(drivers, [29, 31, 43])
        shared, drivers = lab.cpu_plan(supplied, True)
        self.assertEqual(shared, {lab.PAIR.server: 7, lab.PAIR.client: 7})
        self.assertEqual(drivers, [19, 29, 31, 43])
        with self.assertRaises(ValueError):
            lab.cpu_plan([3, 4, 5], False)

    def test_affinity_requires_all_threads_and_drops_match_owned_raw_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            for tid in ("1", "2"):
                (proc / "task" / tid).mkdir(parents=True)
            with patch.object(lab.os, "sched_getaffinity", side_effect=[{7}, {7, 8}]):
                with self.assertRaisesRegex(ValueError, "one-CPU"):
                    lab.check_threads(proc, 7)
            with patch.object(lab.os, "sched_getaffinity", side_effect=[{7}, ProcessLookupError()]):
                self.assertEqual(lab.check_threads(proc, 7), 1)
        row = "0: 00000000:0006 00000000:0000 07 00000000:000020FF 00:0 0 0 0 {} 2 0 {}"
        self.assertEqual(lab.raw_sample(["header", row.format(1, 8), row.format(2, 12)], 2),
                         {"rx_queue_bytes": 8447, "drops": 12})
        with self.assertRaises(ValueError):
            lab.raw_sample(["header", row.format(1, 7)], 2)

    def test_dry_run_never_calls_sudo_or_requires_binaries(self):
        out = io.StringIO()
        with patch.object(lab, "binaries", side_effect=AssertionError), \
                patch.object(lab.subprocess, "run", side_effect=AssertionError), redirect_stdout(out):
            self.assertEqual(lab.main(["--mode", "common"]), 0)
        spec = json.loads(out.getvalue())
        self.assertEqual((spec["device_mtu"], spec["path_mtu"]), (1500, 1500))
        self.assertEqual((spec["delay_ms_per_direction"], spec["loss_pct_per_direction"]), (30, 15))
        self.assertEqual(spec["horizon_mib"], 1)

    def test_rolling_upgrade_identifies_each_live_daemon_and_the_client_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            for name in ("l2tunneld", "l2tunnelctl", "old"):
                (folder / name).write_text(name)
            args = lab.parse(["--mode", "hub", "--folder", tmp, "--server-daemon", str(folder / "old")])
            hashes = lab.binaries(args)
            self.assertEqual(len(set(hashes.values())), 3)
            for ns, name in ((lab.PAIR.client, "l2tunneld"), (lab.PAIR.server, "old")):
                daemon, key = lab.daemon_identity(args, ns)
                self.assertEqual((daemon, hashes[key]), (folder / name, lab.digest(folder / name)))
            plain = lab.parse(["--mode", "common", "--folder", tmp])
            self.assertEqual(lab.daemon_identity(plain, lab.PAIR.server),
                             lab.daemon_identity(plain, lab.PAIR.client))
            self.assertEqual(set(lab.binaries(plain)), {"l2tunneld", "l2tunnelctl"})

    def test_invalid_options_and_existing_receipts_fail_before_privilege(self):
        for args in (["--mode", "hub", "--sources", "2048"],
                     ["--mode", "hub", "--adaptive-fec"],
                     ["--mode", "hub", "--training", "--server-daemon", "other"],
                     ["--mode", "common", "--step"],
                     ["--mode", "hub", "--direction", "download", "--step", "--seconds", "5"],
                     ["--mode", "hub", "--direction", "upload", "--step", "--loss", "0"],
                     ["--mode", "common", "--horizon-mib", "6"],
                     ["--mode", "common", "--run"]):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                lab.parse(args)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "existing"
            path.write_text("keep")
            with self.assertRaisesRegex(ValueError, "already exists"):
                lab.main(["--mode", "hub", "--run", "--output", str(path)])
            self.assertEqual(path.read_text(), "keep")

    def test_step_checks_namespace_ownership_before_changing_link(self):
        trial = Mock(egress={"end": dict(interface="rx")}, owned={lab.BRIDGE: 123})
        with patch.object(lab, "read_link"), patch.object(lab.stream, "_run") as run, \
                patch.object(lab.stream, "_check_owned", side_effect=RuntimeError("replaced")) as owned:
            with self.assertRaisesRegex(RuntimeError, "replaced"):
                lab.switch_loss(trial, True, 0, 15)
            owned.assert_called_once_with(lab.BRIDGE, 123)
            run.assert_not_called()

    def test_failure_state_does_not_export_unstructured_output(self):
        cli, srv = Mock(), Mock()
        cli.poll.return_value = None
        srv.poll.return_value = 1
        trial = Mock(children=[(lab.PAIR.client, cli), (lab.PAIR.server, srv)])
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            (tmp / "cli.log").write_text(
                'non-json\n{"event":"up","text":"private"}\n'
                '{"event":"secure_udp_common_terminal","status":{"terminal":"PeerTimeout"}}\n'
                '{"event":"secure_udp_common_terminal","status":{"terminal":"Io(TimedOut)"}}\n'
                '{"event":"secure_udp_common_terminal","status":{"terminal":"private"}}\n')
            (tmp / "srv.log").write_text('{"event":"failed","reason":"bad: private"}\n')
            meters = {"meters": {"entries": [{"path": "swift.sender.ch0.retries", "value": 2},
                                             {"path": "other", "value": 4}]}}
            with patch.object(lab.matrix, "ctl", side_effect=[meters, OSError("private")]):
                state = lab.failure_state(trial, tmp, True)
            self.assertEqual(state["srv"], {"exit": 1, "events": [{"event": "failed"}]})
            self.assertEqual(state["cli"]["swift.sender"], {"swift.sender.ch0.retries": 2})
            self.assertEqual(state["cli"]["flow_control.session_credit"], "OSError")
            self.assertEqual([item.get("stop") for item in state["cli"]["events"]],
                             [None, "PeerTimeout", "Io(TimedOut)", None])
            self.assertNotIn("private", json.dumps(state))

    def test_supervisor_scheduling_gap_never_replaces_worker_failure(self):
        with patch.object(lab.subprocess, "Popen") as factory, \
                patch.object(lab.time, "monotonic_ns", side_effect=[0, 120_000_000, 2_220_000_000, 2_300_000_000]):
            proc = factory.return_value.__enter__.return_value
            proc.returncode = 0
            timeout = lab.subprocess.TimeoutExpired([], .1)
            proc.communicate.side_effect = [timeout, timeout, ('{"ok":false,"phase":"upload"}', "")]
            result = lab.supervise([])
            self.assertFalse(result["ok"])
            self.assertEqual(result["phase"], "upload")
            self.assertEqual(result["supervisor_clock"], dict(requested_ns=100_000_000,
                                                               max_interval_ns=2_100_000_000, end_ns=2_220_000_000))

    def test_netem_readback_requires_uncorrelated_loss_and_delay(self):
        options = {"delay": {"delay": .03}, "limit": lab.QUEUE}
        queue = {"kind": "netem", "handle": "10:", "root": True, "options": options}
        lab.check_netem(queue, 0)
        with self.assertRaises(ValueError):
            lab.check_netem(queue, 15)
        options["loss-random"] = {"loss": .15, "correlation": 0}
        lab.check_netem(queue, 15)
        for change in ({"delay": {"delay": .06}}, {"loss-random": {"loss": .15, "correlation": .1}},
                       {"ecn": True}, {"limit": lab.QUEUE - 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                lab.check_netem({**queue, "options": {**options, **change}}, 15)

    def test_trainer_only_exports_the_two_daemon_counter_files(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            children = [(lab.PAIR.client, Mock(pid=12)), (lab.PAIR.server, Mock(pid=13))]
            for ns, proc in children:
                proc.wait.return_value = 0
                (tmp / f"counter-{proc.pid}.profraw").write_bytes(b"\x81rforpl\xff" + ns.encode())
            trial = Mock(children=children)
            (tmp / "other.profraw").write_text("private")
            profiles = lab.finish_training(tmp, trial)
            self.assertEqual(set(profiles), {lab.PAIR.client, lab.PAIR.server})
            for ns, data in profiles.items():
                self.assertEqual(lab.zlib.decompress(lab.base64.b64decode(data)), b"\x81rforpl\xff" + ns.encode())
            (tmp / "finish").unlink()
            (tmp / "counter-12.profraw").write_text("wrong file")
            with self.assertRaisesRegex(ValueError, "unexpected LLVM"):
                lab.finish_training(tmp, trial)

    def test_goodput_requires_per_stream_eof_counts_and_both_loss_directions(self):
        def sample():
            peers = (lab.PAIR.client, lab.PAIR.server)
            return dict(bytes=300, observations=dict(
                sender=[dict(port=1, bytes=100, start_ns=10, end_ns=100),
                        dict(port=2, bytes=200, start_ns=20, end_ns=200)],
                receiver=[dict(port=2, bytes=200, end_ns=201), dict(port=1, bytes=100, end_ns=2_000_200)],
                devices={peer: dict(mtu=1500) for peer in peers}),
                netem_egress={peer: dict(packets=85, drops=15, limit_packets=lab.QUEUE) for peer in peers})

        run = sample()
        lab.observe(run, 2)
        self.assertEqual(run["drain_ms"], 2)
        self.assertEqual(run["end_to_end_ns"], 2_000_190)
        self.assertEqual(run["netem_egress"][lab.PAIR.client]["observed_drop_pct"], 15)
        run = sample()
        for row in run["observations"]["receiver"]:
            row["bytes"] = 150
        with self.assertRaisesRegex(ValueError, "stream mismatch"):
            lab.observe(run, 2)
        run = sample()
        del run["netem_egress"][lab.PAIR.client]
        with self.assertRaisesRegex(ValueError, "missing netem direction"):
            lab.observe(run, 2)

    def test_hub_requires_the_negotiated_profile_and_single_connection(self):
        profile = dict(device_mtu=1500, path_mtu=1500, compression="None", mode="SwiftFec",
                       rate_budget_bps=0, receive_rate_budget_bps=0, tx_mux_channels=1, rx_mux_channels=1,
                       lane_role="full-duplex", fec_numerator=1, fec_denominator=3)
        ready = json.dumps(dict(event="hub_connected", negotiated=profile)) + "\n"
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "cli.log"
            log.write_text(ready)
            self.assertEqual(lab.negotiated(log.parent, "1/3"), profile)
            with self.assertRaises(ValueError):
                lab.negotiated(log.parent, "1/4")
            log.write_text(ready * 2)
            with self.assertRaises(ValueError):
                lab.negotiated(log.parent, "1/3")
