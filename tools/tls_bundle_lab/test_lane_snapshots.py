"""Offline v5 lane snapshot checks. No sockets, privileges or binaries."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.tls_bundle_lab import lane_snapshots as lanes


def reply(expected, mux=4, stamp=100):
    return dict(
        version=5,
        ok=True,
        service="abcdef0123456789",
        metrics=dict(
            generation=1,
            sampled_ms=stamp,
            send_channels=mux,
            receive_channels=mux,
            unreported=["lane_counters"],
            lanes=[
                dict(lane=s, carrier="tcp", local=t[0], remote=t[1])
                for s, t in reversed(expected.items())
            ],
        ),
    )


def status(count, stamp):
    return dict(
        version=5,
        ok=True,
        service="1234567890abcdef",
        status=dict(
            phase="connected",
            profile="lab",
            generation=9,
            connected_ms=stamp,
            observation=dict(
                hub=dict(
                    role="hub-server",
                    configured_peers=1,
                    active_peers=1,
                    outer_connections=count,
                )
            ),
        ),
    )


class LaneTests(unittest.TestCase):
    def test_holes_are_not_renumbered_or_filled_with_logical_counters(self):
        active = {1: ("client:4", "server:2")}
        lanes.verify(reply(active), active, 4)
        for replacement in (
            dict(lane=0),
            dict(lane=True),
            dict(local="client:5"),
            dict(remote="server:3"),
            dict(carrier="udp"),
            dict(wire={"sent_bytes": 123}),
        ):
            with self.subTest(replacement=replacement):
                data = reply(active)
                data["metrics"]["lanes"][0].update(replacement)
                with self.assertRaises(RuntimeError):
                    lanes.verify(data, active, 4)

    def test_missing_duplicate_mux_and_stale_series(self):
        active = {0: ("a", "b"), 1: ("c", "b")}
        previous = lanes.verify(reply(active), active, 4)
        for mutate in (
            lambda r: r.update(version=1),
            lambda r: r.update(service="1111111111111111"),
            lambda r: r["metrics"].update(generation=2),
            lambda r: r["metrics"].update(sampled_ms=100),
            lambda r: r["metrics"].update(send_channels=2),
            lambda r: r["metrics"].update(receive_channels=2),
            lambda r: r["metrics"].update(unreported=[]),
            lambda r: r["metrics"]["lanes"].pop(),
            lambda r: r["metrics"]["lanes"][1].update(lane=1),
        ):
            data = reply(active, stamp=200)
            mutate(data)
            with self.assertRaises(RuntimeError):
                lanes.verify(data, active, 4, previous)

    def fixture(self, mode, width=2, slot=0, scenario="blocked", listener=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        args = [
            ["daemon", role, "--control-socket", str(directory / role)]
            for role in ("serve", "connect")
        ]
        if mode == "hub":
            args[1].extend(["--config", str(directory / "lab.json")])
            args[0].extend(["--config", str(directory / "server.json")])
        o = SimpleNamespace(
            lanes=width,
            slot=slot,
            mode=mode,
            scenario=scenario,
            listener_snapshots=listener,
        )
        monitor = lanes.Monitor(
            o,
            directory,
            args,
            "ctl",
            {},
            ["vm"],
            "server",
            "client",
            11962,
            1 if mode == "hub" else 4,
        )
        return monitor, args

    def test_primary_and_other_replacement_in_both_roles(self):
        for mode, width, slot, scenario in (
            ("hub", 2, 0, "blocked"),
            ("common", 4, 2, "blocked"),
            ("hub", 4, 0, "all"),
            ("common", 2, 0, "all"),
        ):
            monitor, args = self.fixture(mode, width, slot, scenario)
            targets = set(range(width)) if scenario == "all" else {slot}
            self.assertEqual(args[0][1], "serve")
            self.assertEqual(args[1][1], "daemon" if mode == "hub" else "connect")
            if mode == "hub":
                document = monitor.documents["client"]
                self.assertEqual(
                    json.loads(document.read_text())["role"], "hub_connect"
                )
                self.assertEqual(Path(args[1][3]).parent, document.parent)
            mapping = {s: (0, 25000 + s) for s in range(width)}
            roles = {"client"} if mode == "hub" else {"client", "server"}
            for stamp, phase in enumerate(("before", "during", "after")):
                if phase == "after":
                    mapping.update({s: (s + 2, 25009 + s) for s in targets})
                actual = {
                    s: ("server:11962", f"client:{port}")
                    for s, (_, port) in mapping.items()
                    if s not in targets or phase != "during"
                }

                def command(argv, label, timeout=2):
                    side = label.split()[0]
                    rows = (
                        actual
                        if side == "server"
                        else {s: t[::-1] for s, t in actual.items()}
                    )
                    if "ss" in argv:
                        self.assertEqual(argv[0] == "vm", side == "client")
                        return "".join(
                            f"0 0 {a} {b}\n" for a, b in rows.values()
                        ).encode()
                    self.assertEqual(argv[1:3], ["stats", "show"])
                    self.assertIn(side, roles)
                    data = reply(rows, monitor.mux, stamp)
                    if mode == "hub" and not rows:
                        data["metrics"]["unreported"] = []
                    return json.dumps(data).encode()

                with patch.object(monitor, "_run", side_effect=command) as cli:
                    monitor.sample(phase, mapping)
                    self.assertEqual(cli.call_count, 2 + len(roles))
                self.assertEqual(monitor.report[phase]["matched_slots"], sorted(actual))
                self.assertEqual(set(monitor.report[phase]["sampled_ms"]), roles)
            report = json.dumps(monitor.report)
            for private in (
                "abcdef01",
                "25009",
                "11962",
                str(monitor.control["client"]),
            ):
                self.assertNotIn(private, report)

    def test_all_requires_explicit_empty_list_and_same_parent(self):
        previous = lanes.verify(reply({0: ("a", "b")}), {0: ("a", "b")}, 4)
        empty = reply({}, stamp=200)
        current = lanes.verify(empty, {}, 4, previous)
        self.assertEqual(current[:2], previous[:2])
        for mutate in (
            lambda r: r["metrics"].pop("lanes"),
            lambda r: r["metrics"].update(lanes=None),
            lambda r: r["metrics"].update(lanes=[{}]),
            lambda r: r["metrics"].update(generation=2),
            lambda r: r["metrics"].update(unreported=[]),
        ):
            data = reply({}, stamp=200)
            mutate(data)
            with self.assertRaises(RuntimeError):
                lanes.verify(data, {}, 4, previous)

    def test_retirement_and_replacement_are_per_socket_on_both_sides(self):
        monitor, _ = self.fixture("hub", scenario="all")
        monitor._slots("before", {0: (0, 123), 1: (3, 456)})
        full = "BOND_DOWN 0 0 read_eof\nBOND_DOWN 1 3 echo_timeout\n"
        self.assertTrue(monitor.retired([full, full]))
        for partial in (
            full.replace("1 3", "1 30"),
            full.replace("DOWN 0", "SUSPECT 0"),
            full.splitlines()[0],
        ):
            self.assertFalse(monitor.retired([partial, full]))
            self.assertFalse(monitor.retired([full, partial]))
        monitor.report["during"] = {}
        for remap in (
            {0: (2, 888), 1: (3, 999)},
            {0: (2, 456), 1: (4, 999)},
            {0: (2, 888)},
        ):
            with self.assertRaises(RuntimeError):
                monitor._slots("after", remap)

    def test_reject_kernel_disagreement_and_reuse(self):
        monitor, _ = self.fixture("hub")
        mapping = {0: (0, 123), 1: (0, 456)}
        with patch.object(
            monitor, "_run", return_value=b"0 0 server:11962 client:456\n"
        ):
            with self.assertRaisesRegex(RuntimeError, "kernel"):
                monitor.sample("before", mapping)
        monitor.report["during"] = {}
        for change in (
            {0: (0, 888)},
            {0: (1, 123)},
            {0: (1, 456)},
            {0: (1, 888), 1: (1, 999)},
        ):
            with self.assertRaises(RuntimeError):
                monitor._slots("after", mapping | change)

    def test_listener_uses_distinct_private_stores_and_checks_zero(self):
        monitor, args = self.fixture("hub", scenario="all", listener=True)
        self.assertEqual([a[1] for a in args], ["daemon", "daemon"])
        self.assertNotEqual(args[0][3], args[1][3])
        self.assertNotEqual(args[0][5], args[1][5])
        self.assertNotEqual(monitor.documents["server"], monitor.documents["client"])
        profile = json.loads(monitor.documents["server"].read_text())
        self.assertEqual(profile["role"], "hub_serve")
        self.assertEqual(Path(profile["options"]["--config"]).name, "server.json")
        mapping = {0: (0, 123), 1: (1, 234)}
        monitor._slots("before", mapping)
        # On full outage both kernels, client and server independently
        # report zero live sockets, with separate services and generations.
        client = reply({}, mux=1)
        client["metrics"]["unreported"] = []
        stale = status(2, 200)
        fresh = status(0, 300)
        with (
            patch.object(
                monitor,
                "_run",
                side_effect=[
                    b"",
                    b"",
                    json.dumps(client),
                    json.dumps(stale),
                    json.dumps(fresh),
                ],
            ) as calls,
            patch.object(lanes.time, "sleep"),
        ):
            monitor.sample("during", mapping)
        self.assertEqual(calls.call_args_list[2].args[0][1:3], ["stats", "show"])
        self.assertEqual(calls.call_args_list[3].args[0][1:3], ["service", "status"])
        self.assertEqual(
            monitor.report["during"]["listener"],
            dict(outer_connections=0, active_peers=1, attempts=2),
        )
        self.assertNotIn(fresh["service"], json.dumps(monitor.report))

    def test_listener_does_not_accept_stale_aggregate_forever(self):
        monitor, _ = self.fixture("hub", listener=True)
        with (
            patch.object(
                monitor, "_reply", side_effect=[status(1, i) for i in range(9)]
            ),
            patch.object(lanes.time, "sleep"),
            self.assertRaisesRegex(RuntimeError, "disagrees"),
        ):
            monitor._listener_sample(2, lanes.time.monotonic() + 0.7)

    def test_listener_rejects_generation_change_or_peer_details(self):
        prior, _, _ = lanes.listener_status(status(2, 100))
        for mutate in (
            lambda r, h: r.update(service="aaaa111122223333"),
            lambda r, h: r["status"].update(generation=10),
            lambda r, h: r["status"].update(profile="other"),
            lambda r, h: h.update(role="hub-client"),
            lambda r, h: h.update(peer_id=125),
            lambda r, h: h.update(rx_mux_channels=2),
            lambda r, h: h.update(configured_peers=2),
            lambda r, h: h.update(outer_connections=False),
            lambda r, h: h.pop("outer_connections"),
        ):
            row = status(1, 200)
            mutate(row, row["status"]["observation"]["hub"])
            with self.assertRaises(RuntimeError):
                lanes.listener_status(row, prior)

    def test_errors_never_export_cli_output(self):
        monitor, _ = self.fixture("hub")
        private = SimpleNamespace(returncode=1, stdout=b"private", stderr=b"private")
        with patch.object(lanes.subprocess, "run", return_value=private):
            with self.assertRaises(RuntimeError) as error:
                monitor._command("client", "stats", "show")
        self.assertNotIn("private", str(error.exception))
