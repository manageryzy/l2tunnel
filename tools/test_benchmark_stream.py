"""Unprivileged checks for the shared Hub and Common TCP benchmarks."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import socket
import struct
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
    queue = dict(limit_packets=1000, bytes=100*n, packets=2*n, drops=n,
                 overlimits=0, requeues=0, backlog=40-10*n, qlen=4-n)
    return dict(egress={"server": queue}, clock_ticks_per_second=100, monotonic_ns=n, processes=[
        dict(label="server", pid=1, start_ticks=1, user_ticks=50*n, kernel_ticks=25*n),
        dict(label="client", pid=2, start_ticks=3, user_ticks=30*n, kernel_ticks=10*n)])


def device_link(drops=0):
    counts = dict(bytes=4096, packets=4, dropped=0, errors=0)
    return dict(ifname="tun0", ifindex=3, mtu=1400, qdisc="fq_codel", txqlen=500,
                stats64=dict(tx=counts | {"dropped": drops}, rx=counts))


def devices(drops=0):
    return {ns: meter.device_sample([device_link(drops if ns == "client" else 0)], ns, None)
            for ns in ("client", "server")}


class StreamTest(unittest.TestCase):
    def test_device_observations_cover_common_streams_and_recovered_drops(self):
        trial = meter.Trial(PAIR, None, {"client": 1, "server": 2}, None, 0, 0, tun_queue=500)
        reads = [json.dumps([device_link(i)]) for i in (5, 3, 264, 3)]
        sample = dict(bytes=125000, elapsed_ns=1000000000, mbps=1, observations=dict(sender=[], receiver=[]))
        with patch.object(meter, "_check_owned") as owned, patch.object(meter, "_run", side_effect=reads), \
                patch.object(meter.Pair, "measure", return_value=sample) as measure:
            result = matrix.measure_tcp_throughput(trial, 1, 19000)
        measure.assert_called_once_with("upload", 19000, 1, streams=4)
        self.assertEqual(owned.call_count, 4)
        report = result["observations"]["devices"]
        self.assertTrue(result["ok"])
        self.assertEqual(report["client"]["delta"]["tx"]["dropped"], 259)
        self.assertEqual(report["client"]["delta"]["rx"]["dropped"], 0)
        self.assertEqual(report["server"]["delta"]["tx"]["dropped"], 0)
        self.assertEqual(report["server"]["effective_txqueuelen"], 500)

    def test_device_rejects_incomplete_stats_or_wrong_queue(self):
        for change in (dict(ifname="eth0"), dict(ifindex=True), dict(mtu=0), dict(qdisc=None),
                       dict(txqlen=500.0), dict(txqlen=1000), dict(stats64=None), dict(stats64={"tx": {}})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                meter.device_sample([device_link() | change], "client", 500)
        for value in (-1, True, 0.0):
            with self.assertRaises(ValueError):
                meter.device_sample([device_link(value)], "client", None)

    def test_device_changes_fail_measurement_without_losing_stream_counts(self):
        trial = meter.Trial(PAIR, None, {}, None, 0, 0)
        for change in (dict(ifindex=4), dict(txqlen=1000), dict(qdisc="fq"), dict(mtu=1500), {}):
            after = devices()
            after["server"] = meter.device_sample([device_link() | change], "server", None)
            before = devices()
            before["server"] = meter.device_sample([device_link(1 if not change else 0)], "server", None)
            obs = dict(sender=[{"bytes": 999}], receiver=[{"bytes": 999}])
            with self.subTest(change=change), patch.object(trial, "device_snapshot", side_effect=[before, after]), \
                    patch.object(meter.Pair, "measure", return_value={"observations": obs}):
                with self.assertRaisesRegex(meter.TransferError, "device observation") as caught:
                    trial.measure("upload", 19000, 1)
                self.assertEqual(caught.exception.observations["sender"][0]["bytes"], 999)

    def test_transfer_failure_retains_primary_error_and_device_evidence(self):
        trial = meter.Trial(PAIR, None, {}, None, 0, 0)
        for final in (devices(4), OSError("link missing")):
            failure = meter.TransferError("original failure", [{"bytes": 123}], [])
            with patch.object(trial, "device_snapshot", side_effect=[devices(), final]), \
                    patch.object(meter.Pair, "measure", side_effect=failure):
                with self.assertRaisesRegex(meter.TransferError, "original failure") as caught:
                    trial.measure("download", 19000, 1)
            obs = caught.exception.observations
            self.assertEqual(obs["sender"][0]["bytes"], 123)
            if isinstance(final, OSError):
                self.assertEqual(obs["device_error"], "link missing")
            else:
                self.assertEqual(obs["devices"]["client"]["delta"]["tx"]["dropped"], 4)

    def test_queue_limit_validation_precedes_namespace_creation(self):
        with patch.object(meter, "_run") as run:
            for limit, loss, rates in ((999, 10, None), (1000.0, 10, None), (40000, 0, None),
                                       (1000, 10, (100, 10))):
                with self.subTest(limit=limit, loss=loss, rates=rates), self.assertRaisesRegex(
                        ValueError, "queue limit"), PAIR.network(layer="tun", mtu=1500, loss_pct=loss,
                        one_way_delay_ms=0, rates=rates, queue_limit=limit):
                    self.fail("unexpected network")
            run.assert_not_called()

    def test_explicit_queue_limit_checks_seed_and_snapshot(self):
        trial = meter.Trial(PAIR, None, {"client": MagicMock(st_ino=12)}, 7, 10, 35,
                            egress={"client": dict(interface="hveth-c", limit_packets=40000)})
        stale = dict(namespace="client", namespace_inode=12, seed=7, delay_ms=35,
                     loss_percent=10, limit_packets=1000)
        with patch.object(meter, "_run", return_value=json.dumps(stale)) as run:
            with self.assertRaisesRegex(ValueError, "queue limit"):
                trial.reset_loss()
            self.assertEqual(run.call_args.args[-2:], ("--stream-limit", "40000"))
        with patch.object(meter, "_run"), patch.object(meter, "netem_sample", return_value=stale):
            with self.assertRaisesRegex(ValueError, "queue limit"):
                trial.snapshot(trial.egress)

    def test_queue_override_restricted_to_hub_endpoints(self):
        with patch.object(netem.socket, "socket") as sock:
            for name, inode, limit in (("bm100-cli", 1, 1000), ("hub-bm-cli", None, 40000),
                                       ("hub-bm-srv", 1, 1234), ("l2t-test-ea", None, 40000)):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "queue limit"):
                    netem.run(name, 7, stream_inode=inode, stream_limit=limit)
            sock.assert_not_called()

    def test_hub_queue_limit_skips_clean_cases(self):
        with patch.object(os, "geteuid", return_value=0), patch.object(Path, "is_file", return_value=True), \
                redirect_stdout(StringIO()), patch.object(hub, "run_cell", return_value={"name": "mock", "ok": False}) as run, \
                patch.object(sys, "argv", ["benchmark", "--queue-limit", "40000", "--tun-queue", "1000",
                                            "--filter", "l3-quic-v2-"]):
            self.assertEqual(hub.main(), 1)
            self.assertEqual([c.kwargs["queue_limit"] for c in run.call_args_list], [None, 40000, 40000])
            self.assertEqual([c.kwargs["tun_queue"] for c in run.call_args_list], [1000, 1000, 1000])

    def test_directional_loss_validated_before_creating_namespaces(self):
        self.assertEqual(meter.loss_pair(10, 35, 7), (10, 10))
        self.assertEqual(meter.loss_pair((26, 0), 35, 7), (26, 0))
        self.assertEqual(meter.loss_pair((0.5, 2.5), 12, None), (0.5, 2.5))
        with patch.object(meter, "_run") as run:
            for loss in ((26, -1), (101, 2), (2, float("nan")), (26,), (0, 0), (26, 1.5)):
                with self.subTest(loss=loss), self.assertRaises(ValueError), PAIR.network(
                        layer="tun", mtu=1400, loss_pct=loss, one_way_delay_ms=35, seed=7):
                    self.fail("unexpected setup")
            run.assert_not_called()

    def test_directional_seed_uses_egress_loss_and_rejects_swapped_readback(self):
        owned = {"client": MagicMock(st_ino=12), "server": MagicMock(st_ino=13)}
        trial = meter.Trial(PAIR, None, owned, 7, (26, 2), 35)

        def readback(*cmd):
            ns = cmd[3]
            expected = 2 if ns == "client" else 26
            self.assertEqual(int(cmd[cmd.index("--loss-percent") + 1]), expected)
            return json.dumps(dict(namespace=ns, namespace_inode=owned[ns].st_ino,
                                   seed=7 if ns == "client" else 7 ^ netem.SEED_XOR,
                                   loss_percent=28 - expected if swapped else expected, delay_ms=35))

        with patch.object(meter, "_run", side_effect=readback):
            swapped = False
            self.assertEqual(set(trial.reset_loss()), set(owned))
            swapped = True
            with self.assertRaisesRegex(ValueError, "loss or delay"):
                trial.reset_loss()

    def test_missing_direction_is_not_reported_as_measured_zero(self):
        result = dict(dl_mbps=0, dl_pct=0)
        self.assertNotIn("0", limited.format_direction(result, "download", "dl"))
        result["download"] = {"bytes": 1, "elapsed_ns": 1000000000}
        self.assertIn("0.00", limited.format_direction(result, "download", "dl"))

    def test_directional_profile_and_repair_ratio_reach_both_modes(self):
        with TemporaryDirectory() as d, patch.object(os, "geteuid", return_value=0), \
                patch.object(Path, "is_file", return_value=True), redirect_stdout(StringIO()), \
                patch.object(sys, "argv", ["benchmark", "--output", d + "/out.json", "--netem-seed", "7",
                                           "--directional-loss-pct", "26", "2", "--fec", "1/2",
                                           "--filter", "l3-quic-like"]), \
                patch.object(meter.Pair, "network", side_effect=RuntimeError("setup")) as network:
            self.assertEqual(limited.main(), 1)
            doc = json.loads((Path(d) / "out.json").read_text())
        self.assertEqual([call.kwargs["loss_pct"] for call in network.call_args_list], [(26, 2)] * 2)
        self.assertEqual({(row["topology"], row["fec"]) for row in doc["cells"]},
                         {("hub", "1/2"), ("p2p", "1/2")})
        self.assertIsNone(doc["profile"]["loss_pct"])
        self.assertEqual([doc["profile"][k] for k in ("dl_loss_pct", "ul_loss_pct", "netem_seed")], [26, 2, 7])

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

    def test_netem_samples_reject_missing_or_invalid_counters_and_queues(self):
        row = dict(kind="netem", handle="10:", root=True, options={"limit": 1000}, bytes=1,
                   packets=1, drops=0, overlimits=0, requeues=0, backlog=0, qlen=0)
        self.assertEqual(meter.netem_sample(json.dumps([row]))["limit_packets"], 1000)
        for change in (dict(handle="11:"), dict(kind="noqueue"), dict(root=1), dict(options={}),
                       dict(options={"limit": 0}), dict(bytes=-1), dict(qlen=False), dict(drops=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                meter.netem_sample(json.dumps([row | change]))
        for rows in ([], [row, row], [{}], [None], {}):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                meter.netem_sample(json.dumps(rows))

    def test_unseeded_stream_reports_actual_netem_drops_on_configured_interfaces_only(self):
        link = {"server": dict(interface="hveth-s", loss_percent=0)}
        trial = meter.Trial(PAIR, None, {}, None, 0, 35, egress=link)
        with patch.object(trial, "reset_loss") as reset, \
                patch.object(trial, "snapshot", side_effect=[snapshot(1), snapshot(2)]) as read, \
                patch.object(trial, "device_snapshot", return_value=devices()), \
                patch.object(meter.Pair, "measure", return_value={"bytes": 1000, "observations": {}}):
            sample = trial.measure("download", 1, 1)
        reset.assert_not_called()
        self.assertNotIn("netem_seeds", sample)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(sample["netem_egress"], {"server": dict(interface="hveth-s", configured_loss_pct=0,
                         limit_packets=1000, bytes=100, packets=2, drops=1, overlimits=0, requeues=0)})
        self.assertGreater(sample["before"]["egress"]["server"]["qlen"],
                           sample["after"]["egress"]["server"]["qlen"])

    def test_netem_deltas_fail_on_reset_limit_change_or_missing_direction(self):
        start = snapshot(1)["egress"]
        link = {"server": dict(interface="hveth-s", loss_percent=2)}
        for change in (dict(limit_packets=40000), dict(bytes=99), dict(drops=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                meter.netem_deltas(link, start, {"server": start["server"] | change})
        with self.assertRaises(ValueError):
            meter.netem_deltas(link, start, {})

    def test_seeded_measurements_reset_each_stream_and_record_both_boundaries(self):
        trial = meter.Trial(PAIR, None, {}, 7, 10, 0)
        seeds = {"server": dict(interface="hveth-s", loss_percent=10, seed=7)}
        with patch.object(trial, "reset_loss", return_value=seeds) as reset, \
                patch.object(trial, "snapshot", side_effect=[snapshot(n) for n in range(1, 5)]), \
                patch.object(trial, "device_snapshot", return_value=devices()), \
                patch.object(meter.Pair, "measure", side_effect=[
                    {"bytes": 500_000_000, "observations": {}}, {"bytes": 1_000_000_000, "observations": {}}]):
            up = trial.measure("upload", 1, 1)
            down = trial.measure("download", 2, 1)
        self.assertEqual(reset.call_count, 2)
        self.assertEqual(up["netem_seeds"], seeds)
        self.assertEqual(down["netem_egress"]["server"]["configured_loss_pct"], 10)
        self.assertEqual(down["netem_egress"]["server"]["drops"], 1)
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

    def test_transfer_requires_full_sender_duration_and_concurrent_streams(self):
        def flow(port, start, end):
            return dict(port=port, start_ns=start, end_ns=end, bytes=125000)

        for name, sent, received in (
            ("short sender", [flow(101, 1, 1_000_000_000)], [flow(101, 2, 1_500_000_000)]),
            ("serial with slow shutdown", [flow(101, 1, 1_200_000_001), flow(102, 1_000_000_001, 2_000_000_001)],
             [flow(101, 2, 1_000_000_002), flow(102, 1_000_000_002, 2_000_000_002)]),
            ("receive before send", [flow(101, 2, 1_000_000_002)], [flow(101, 1, 1_000_000_003)]),
            ("early EOF", [flow(101, 1, 1_000_000_001)], [flow(101, 2, 1_000_000_000)]),
        ):
            def command(ns, *args):
                script = "print('ready', flush=True);" if ns == "server" else ""
                script += f"print({json.dumps(received if ns == 'server' else sent)!r})"
                return [sys.executable, "-c", script]

            with self.subTest(name=name), patch.object(meter, "ns_cmd", side_effect=command):
                with self.assertRaises(meter.TransferError) as rejected:
                    PAIR.measure("upload", 29101, 1, streams=len(sent))
                self.assertEqual(rejected.exception.observations, {"sender": sent, "receiver": received})

    def test_asymmetric_threshold_uses_exact_byte_and_time_counts(self):
        def sample(count):
            return meter.verify_transfer(count, {"bytes": count, "elapsed_ns": 1_000_000_000})

        for dl, ul, passed in ((6250000, 625000, True), (6249999, 625000, False), (6250000, 624999, False)):
            with self.subTest(dl=dl, ul=ul), patch.object(meter.Pair, "network") as network, \
                    patch.object(meter.time, "sleep"), patch.object(meter.Pair, "ping", return_value=8), \
                    patch.object(limited.setup, "hub_commands", return_value=([], [])):
                trial = network.return_value.__enter__.return_value
                trial.measure.side_effect = [sample(dl), sample(ul)]
                row = limited.run_cell(name="exact", kind="hub", layer="tun", carrier="quic", engine="legacy",
                                       fec="off", duration_secs=1, dl_mbit=100, ul_mbit=10,
                                       loss_pct=10, one_way_delay_ms=35)
                self.assertEqual((row["dl_mbps"], row["ul_mbps"]), (50.0, 5.0))
                self.assertEqual(row["ok"], passed)
                if not passed:
                    self.assertIn("below 50% target", row["error"])

    def test_single_stream_failure_preserves_direction_and_both_observations(self):
        failure = meter.TransferError("partial flow", [{"bytes": 300}], [{"bytes": 250}])
        for module, direction in ((hub, "upload"), (limited, "download")):
            with self.subTest(module=module), patch.object(meter.Pair, "network") as network, \
                    patch.object(meter.time, "sleep"), patch.object(meter.Pair, "ping", return_value=8), \
                    patch.object(module.setup, "hub_commands", return_value=([], [])):
                trial = network.return_value.__enter__.return_value
                trial.measure.side_effect = failure
                options = dict(device_mtu=1500) if module == hub else dict(kind="hub", dl_mbit=100, ul_mbit=10)
                row = module.run_cell(name="reset", layer="tun", carrier="quic", engine="legacy", fec="off",
                                      duration_secs=1, loss_pct=10, one_way_delay_ms=35, **options)
                self.assertFalse(row["ok"])
                self.assertNotIn(direction, row)
                self.assertEqual(row.get("failed_transfer"),
                                 {"direction": direction, "observations": failure.observations})

    def test_receiver_can_observe_eof_before_shutdown_returns(self):
        sent = [dict(port=19001, start_ns=10, end_ns=1_010_000_010, bytes=100)]
        received = [dict(port=19001, start_ns=50010, end_ns=1_000_000_010, bytes=100)]
        sample = meter.verify_streams(sent, received, 1, 1)
        self.assertEqual(sample["elapsed_ns"], 999_950_000)

    def test_mismatched_content_with_equal_byte_counts(self):
        sent = [dict(port=19001, start_ns=10, end_ns=1_010_000_010, bytes=100, sha256="0" * 64)]
        received = [dict(port=19001, start_ns=50010, end_ns=1_020_000_010, bytes=100, sha256="a" * 64)]
        with self.assertRaisesRegex(meter.TransferError, "content mismatch"):
            meter.verify_streams(sent, received, 1, 1, check_content=True)
        del sent[0]["sha256"]
        with self.assertRaisesRegex(meter.TransferError, "content mismatch"):
            meter.verify_streams(sent, received, 1, 1, check_content=True)

    def test_checked_multistream_loopback(self):
        with patch.object(meter, "ns_cmd", side_effect=lambda ns, *cmd: list(cmd)):
            for direction in ("upload", "download"):
                with socket.create_server(("127.0.0.1", 0)) as sock:
                    port = sock.getsockname()[1]
                result = PAIR.measure(direction, port, 0.1, streams=4, check_content=True)
                tx = result["observations"]["sender"]
                self.assertEqual(len({r["sha256"] for r in tx}), 4)
                for sender in tx:
                    info = sender["inner_tcp_final"]
                    self.assertEqual(info["domain"], "application endpoint kernel TCP")
                    self.assertGreaterEqual(info["read_begin_ns"], sender["end_ns"])
                    self.assertNotIn("raw_hex", info)
                for receiver in result["observations"]["receiver"]:
                    self.assertEqual(sum(receiver["rx_per_second"].values()), receiver["bytes"])
                    self.assertGreaterEqual(receiver["max_read_gap_ns"], 0)

    def test_loopback_both_directions(self):
        with patch.object(meter, "ns_cmd", side_effect=lambda ns, *cmd: list(cmd)):
            for direction in ("upload", "download"):
                with socket.create_server(("127.0.0.1", 0)) as sock:
                    port = sock.getsockname()[1]
                sample = PAIR.measure(direction, port, 0.05)
                self.assertGreater(sample["mbps"], 0)
                self.assertGreaterEqual(sample["bytes"], 65536)
                self.assertIn("observations", sample)
                sent, = sample["observations"]["sender"]
                received, = sample["observations"]["receiver"]
                self.assertGreaterEqual(sent["end_ns"] - sent["start_ns"], 50_000_000)
                self.assertEqual(received["end_ns"] - received["start_ns"], sample["elapsed_ns"])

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
        sent = [{"port": 19000+i, "bytes": 100+i, "start_ns": 42, "end_ns": 1_000_000_042} for i in range(4)]
        received = list(reversed(sent))
        self.assertEqual(meter.verify_streams(sent, received, 4, 1)["bytes"], 406)
        for bad in (sent[:-1], sent[:-1] + [sent[0]], sent[1:] + [sent[0] | {"port": 99}],
                    [sent[0] | {"bytes": 101}, sent[1] | {"bytes": 100}, *sent[2:]],
                    [sent[0] | {"end_ns": 42}, *sent[1:]],
                    [sent[0] | {"error": "TimeoutError"}, *sent[1:]]):
            with self.subTest(bad=bad), self.assertRaises(meter.TransferError) as caught:
                meter.verify_streams(sent, bad, 4, 1)
            trial = MagicMock()
            trial.measure.side_effect = caught.exception
            sample = matrix.measure_tcp_throughput(trial, 1, 19000)
            self.assertFalse(sample["ok"])
            self.assertEqual(sample["observations"]["receiver"], bad)
            self.assertNotIn("throughput_mbps", sample)

    def test_download_requires_successful_cli_and_final_matching_report(self):
        speed = dict(kind="speed", state="completed", direction="download", streams=4,
                     duration_ms=3000, elapsed_ms=3250, bytes=145367094, bits_per_second=357773962)
        for key, changes, exit_code, ok in (
            ("success", {}, 0, True),
            ("failed", {"state": "failed", "error": "the download did not end"}, 1, True),
            ("stale progress", {"state": "running"}, 0, True),
            ("cli failure", {}, 1, True),
            ("refusal", {}, 0, False),
            ("wrong direction", {"direction": "upload"}, 0, True),
            ("wrong duration", {"duration_ms": 1000}, 0, True),
            ("wrong streams", {"streams": 3}, 0, True),
            ("bad count", {"bytes": 1}, 0, True),
            ("bad time", {"elapsed_ms": 3000}, 0, True),
        ):
            report = speed | changes
            reply = {"ok": ok, "test": {"test": report}}
            with self.subTest(key=key), TemporaryDirectory() as root, \
                    patch.object(matrix, "wait_connected", return_value=(True, {})), \
                    patch.object(matrix, "measure_ping", return_value={"ok": True}), \
                    patch.object(matrix, "measure_tcp_throughput", return_value={"ok": True}), \
                    patch.object(matrix.setup, "common_plan"), patch.object(matrix.time, "sleep"), \
                    patch.object(subprocess, "run", side_effect=[
                        subprocess.CompletedProcess([], 0, '{"ok":true}', ""),
                        subprocess.CompletedProcess([], exit_code, json.dumps(reply), ""),
                    ]):
                row = matrix.run_cell(MagicMock(), "case", "quic-like", 1500, 1500, "off",
                                      Path(root), Path(root), 26400, 1)
                row["internal_gt_capsule"] = False
                self.assertEqual(matrix.cell_passed(row), key == "success")
                self.assertEqual(row["tunnel_test"], report)
                self.assertEqual(row["tunnel_test_exit"], exit_code)
                if key != "success":
                    self.assertIsNone(row.get("tunnel_test_dl_mbps"))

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
        with TemporaryDirectory() as d, patch.object(matrix.setup, "common_credentials"), \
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

    def test_network_timeout_fails_only_that_case(self):
        failure = subprocess.TimeoutExpired(("ip", "link", "add"), 30)
        with TemporaryDirectory() as d, patch.object(matrix.setup, "common_credentials"), \
                patch.object(meter.Pair, "network", side_effect=[failure, MagicMock()]), \
                patch.object(matrix, "MATRIX", matrix.MATRIX[:2]), patch.object(matrix, "run_cell") as cell, \
                redirect_stdout(StringIO()):
            cell.return_value = dict(connected=True, ping_64b={"ok": True}, tcp_tun={"ok": True},
                                     tunnel_test_dl_mbps=1)
            self.assertEqual(matrix.run_all(Path(d), 1), 1)
            first, second = json.loads((Path(d) / "receipt.json").read_text())["results"]
            self.assertEqual(first["case_id"], matrix.MATRIX[0][0])
            self.assertFalse(first["ok"])
            self.assertIn("timed out", first["error"])
            self.assertTrue(second["ok"])
            self.assertEqual(cell.call_count, 1)
            self.assertEqual(cell.call_args.args[-2], 26410)

    def test_hub_setup_timeout_returns_failure(self):
        with patch.object(meter.Pair, "network", side_effect=subprocess.TimeoutExpired(["ip"], 30)):
            row = hub.run_cell(name="example", layer="tun", carrier="quic", engine="legacy", fec="off",
                               loss_pct=0, one_way_delay_ms=0, device_mtu=1500, duration_secs=1)
        self.assertFalse(row["ok"])
        self.assertEqual(row["name"], "example")
        self.assertIn("timed out", row["error"])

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
            with TemporaryDirectory() as d, patch.object(matrix.setup, "common_credentials"), \
                    patch.object(meter.Pair, "network", network), patch.object(matrix, "run_cell", run), \
                    redirect_stdout(StringIO()):
                self.assertEqual(matrix.run_all(Path(d), 4, "tcp_tls13_sni_arq"), int(failed))
                row, = json.loads((Path(d) / "receipt.json").read_text())["results"]
                self.assertEqual(set(row["terminal_failures"]), {"cli"} if failed else set())
                if failed:
                    self.assertEqual(len(row["terminal_failures"]["cli"]), 512)

    def test_capture_failure_retains_completed_transfer_and_cleanup_failure(self):
        @contextmanager
        def network(_pair, **kwargs):
            yield MagicMock()
            raise RuntimeError("cleanup failed")

        speed = dict(kind="speed", state="completed", direction="download", streams=4, duration_ms=3000,
                     elapsed_ms=3000, bytes=4500000, bits_per_second=12000000)
        with TemporaryDirectory() as d, patch.object(matrix.setup, "common_credentials"), \
                patch.object(matrix.setup, "common_plan"), patch.object(meter.Pair, "network", network), \
                patch.object(matrix, "wait_connected", return_value=(True, {})), \
                patch.object(matrix, "ctl", return_value={"ok": True, "cli_exit": 0, "test": {"test": speed}}), \
                patch.object(matrix, "measure_ping", return_value={"ok": True, "payload_bytes": 1472, "loss_pct": 0}), \
                patch.object(matrix, "measure_tcp_throughput", return_value={"ok": True, "received_bytes": 777}), \
                patch.object(subprocess, "Popen") as process, patch.object(matrix.time, "sleep"), \
                patch.object(matrix, "read_pcap", side_effect=TimeoutError("capture deadline")), redirect_stdout(StringIO()):
            process.return_value.wait.return_value = 0
            self.assertEqual(matrix.run_all(Path(d), 1, "mtu_1500_over_1280"), 1)
            row, = json.loads((Path(d) / "receipt.json").read_text())["results"]
            self.assertFalse(row["ok"])
            self.assertEqual(row["tcp_tun"]["received_bytes"], 777)
            self.assertEqual(row["tunnel_test_dl_mbps"], 12)
            self.assertIn("capture deadline", row["error"])
            self.assertIn("cleanup failed", row["error"])
            self.assertNotIn("outer_wire_within_capsule_mtu", row)

    def test_capture_counts_ip_bytes_and_rejects_incomplete_records(self):
        process = MagicMock()
        process.wait.return_value = 0
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 64, 1)

        def record(size, wire):
            frame = bytes(12) + b"\x08\x00\x45\x00" + size.to_bytes(2, "big") + bytes(46)
            return struct.pack("<IIII", 1, 0, len(frame), wire) + frame

        with TemporaryDirectory() as d:
            p = Path(d) / "outer.pcap"
            valid = header + record(1279, 1293) + record(1280, 1294)
            p.write_bytes(valid)
            self.assertEqual(matrix.capture_limits(process, p, 1280), dict(
                outer_wire_packets_captured=2, outer_wire_max_ip_bytes=1280, outer_wire_within_capsule_mtu=True))
            self.assertFalse(matrix.capture_limits(process, p, 1279)["outer_wire_within_capsule_mtu"])
            with patch.object(matrix.time, "monotonic", side_effect=[0, 1, 10]):
                with self.assertRaises(TimeoutError):
                    matrix.capture_limits(process, p, 1280)
            for bad in (header, valid[:-1], header + record(1280, 1295),
                        valid + struct.pack("<IIII", 1, 0, 0xffffffff, 0xffffffff)):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    matrix.capture_limits(process, p, 1280)

    def test_credential_failure_marks_every_selected_case_without_network(self):
        with TemporaryDirectory() as d, patch.object(matrix.setup, "common_credentials", side_effect=OSError("keys")), \
                patch.object(meter.Pair, "network") as network, redirect_stdout(StringIO()):
            self.assertEqual(matrix.run_all(Path(d), 1), 1)
            doc = json.loads((Path(d) / "receipt.json").read_text())
            self.assertEqual(doc["failed"], len(matrix.MATRIX))
            self.assertEqual([r["case_id"] for r in doc["results"]], [c[0] for c in matrix.MATRIX])
            self.assertTrue(all("keys" in r["error"] for r in doc["results"]))
            network.assert_not_called()

    def test_common_plan_preserves_both_openvpn_profiles(self):
        base = {"runtime": {"control": {"recovery": {"max_retries": 9}}},
                "traffic": {"forward": {}, "reverse": {}}}
        with TemporaryDirectory() as d, patch.object(matrix.setup, "run") as run:
            p = Path(d) / "plan.json"
            for rates in (None, (100, 10)):
                p.write_text(json.dumps(base))
                matrix.setup.common_plan(matrix.CTL, matrix.BASE_PLAN, p, "openvpn-like", 1500, 1480, "1/4", rates=rates)
                self.assertEqual(run.call_args.args[-3:], ("--overhead-bytes", "50", "--force"))
                doc = json.loads(p.read_text())
                self.assertEqual(base["runtime"], doc["runtime"])
                outer = doc["outer_carrier"]
                self.assertEqual(outer["max_record_bytes"], 1451)
                self.assertEqual(outer["packet_slots"], 512 if rates else 64)
                self.assertEqual(outer["control_arq"]["max_retries"], 24 if rates else 9)
                if rates:
                    self.assertEqual(doc["traffic"]["forward"]["rate_bytes_per_second"], 1_250_000)
                    self.assertEqual(doc["traffic"]["reverse"]["rate_bytes_per_second"], 12_500_000)
                else:
                    self.assertEqual(doc["traffic"], base["traffic"])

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
                meter.verify_streams(sent, [dict(port=50101, bytes=32767, start_ns=1, end_ns=2)], 1, 10)
            self.assertEqual(stream.send.call_count, 2)

    def test_listener_reports_exit_and_timeout_separately(self):
        command = [sys.executable, "-c", "import sys; sys.exit('bind failed')"]
        with patch.object(meter, "ns_cmd", return_value=command):
            with self.assertRaisesRegex(RuntimeError, "exit 1.*bind failed"):
                PAIR.measure("upload", 29102, 1)
            with patch.object(meter.select, "select", return_value=([], [], [])):
                with self.assertRaisesRegex(TimeoutError, "5 seconds"):
                    PAIR.measure("upload", 29102, 1)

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
        trial.measure.side_effect = [{"mbps": 90, "bytes": 11250000, "elapsed_ns": 10**9}, RuntimeError("failed")]
        with patch.object(meter.Pair, "network") as network, patch.object(limited.time, "sleep"), \
                patch.object(limited.setup, "hub_commands", return_value=([], [])), \
                patch.object(meter.Pair, "ping", return_value=8):
            network.return_value.__enter__.return_value = trial
            row = limited.run_cell(name="x", kind="hub", layer="tun", carrier="quic", engine="legacy",
                                   fec="off", duration_secs=1, dl_mbit=100, ul_mbit=10,
                                   loss_pct=10, one_way_delay_ms=35)
        self.assertEqual(row["dl_mbps"], 90)
        self.assertFalse(row["ok"])
        self.assertIn("RuntimeError: failed", row["error"])

    def test_asymmetric_setup_timeout_covers_each_case_and_fails_exit(self):
        with TemporaryDirectory() as d, patch.object(os, "geteuid", return_value=0), \
                patch.object(Path, "is_file", return_value=True), redirect_stdout(StringIO()), \
                patch.object(sys, "argv", ["benchmark", "--output", d + "/results.json"]), \
                patch.object(meter.Pair, "network", side_effect=subprocess.TimeoutExpired(["ip"], 30)):
            self.assertEqual(limited.main(), 1)
            doc = json.loads((Path(d) / "results.json").read_text())
        self.assertEqual(doc["failed"], 17)
        self.assertEqual(len({row["name"] for row in doc["cells"]}), 17)
        self.assertTrue(all("timed out" in row["error"] for row in doc["cells"]))
        for kind in ("hub", "p2p"):
            carriers = {r["carrier"] for r in doc["cells"] if r["layer"] == "tun" and r["topology"] == kind}
            self.assertEqual(carriers, set(matrix.setup.OVERHEAD_BYTES))
        self.assertEqual({r["carrier"] for r in doc["cells"] if r["layer"] == "tap"}, {"quic-like", "quic", "tcp"})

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
