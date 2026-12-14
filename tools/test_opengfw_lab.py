"""Unprivileged unit tests for tools/opengfw_lab.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools import opengfw_lab


class OpenGfwLabTests(unittest.TestCase):
    def test_dry_run_is_default_and_never_invokes_subprocess(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch("subprocess.run", side_effect=AssertionError("dry-run must not run subprocess")),
            mock.patch("subprocess.Popen", side_effect=AssertionError("dry-run must not spawn subprocess")),
            contextlib.redirect_stdout(buf),
        ):
            rc = opengfw_lab.main(["--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["mode"], "dry-run")
        self.assertEqual(doc["opengfw"]["commit"], opengfw_lab.OPENGFW_COMMIT)
        self.assertEqual(doc["topology"]["host_changes"], "none")
        self.assertEqual(doc["total_cells"], len(opengfw_lab.CARRIER_CASES) * len(opengfw_lab.RULESET_SPECS))
        by_id = {c["id"]: c for c in doc["carriers"]}
        for expected in (
            "quic-google",
            "quic-blocked",
            "hub-quic-like",
            "hub-quic-like-drop-sconf",
            "hub-tcp-google",
            "hub-quic-google",
            "hub-quic-blocked",
        ):
            self.assertIn(expected, by_id)
        self.assertEqual(by_id["quic-blocked"]["runtime"], "common")
        self.assertEqual(by_id["quic-blocked"]["sni"], "blocked.example")
        self.assertEqual(by_id["hub-quic-like"]["runtime"], "hub")
        self.assertEqual(by_id["hub-quic-like-drop-sconf"]["drop_s2c_udp_packets"], [2])
        self.assertEqual(by_id["hub-quic-blocked"]["sni"], "blocked.example")

    def test_generate_quic_sni_and_hub_bundles_wire_flags_without_netns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Common genuine QUIC with explicit SNI control (`quic-blocked`).
            seen_cmds: list[list[str]] = []

            def fake_run_common(argv: list[str], *, timeout: float = 30.0) -> str:
                seen_cmds.append(argv)
                if "wizard" in argv:
                    out_dir = Path(argv[argv.index("--output") + 1])
                    for role in ("server", "client"):
                        (out_dir / role).mkdir(parents=True, exist_ok=True)
                        (out_dir / role / "common-plan.json").write_text("{}")
                        (out_dir / role / "profile.json").write_text(
                            json.dumps({"options": {"--carrier": "quic", "--record-profile": "common"}})
                        )
                return ""

            with (
                mock.patch.object(opengfw_lab, "run_cmd", side_effect=fake_run_common),
                mock.patch.object(opengfw_lab, "tune_common_plan_for_carrier"),
            ):
                bundle = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["quic-blocked"],
                    root / "quic-blocked",
                    ctl_bin=Path("/bin/true"),
                )
            self.assertEqual(bundle["runtime"], "common")
            self.assertIn("--sni", bundle["client_argv"])
            sni_idx = bundle["client_argv"].index("--sni")
            self.assertEqual(bundle["client_argv"][sni_idx + 1], "blocked.example")

            # 2) Hub UDP drop-first-S_CONF bundle routes via local fault proxy.
            hub_cmds: list[list[str]] = []
            with mock.patch.object(opengfw_lab, "run_cmd", side_effect=lambda argv, timeout=30.0: hub_cmds.append(argv) or ""):
                hub_drop = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["hub-quic-like-drop-sconf"],
                    root / "hub-drop",
                    ctl_bin=Path("/bin/true"),
                )
                hub_quic = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["hub-quic-blocked"],
                    root / "hub-quic",
                    ctl_bin=Path("/bin/true"),
                )
            self.assertEqual(hub_drop["runtime"], "hub")
            self.assertIsNotNone(hub_drop["udp_fault_proxy"])
            self.assertEqual(hub_drop["udp_fault_proxy"]["drop_s2c"], [2])
            self.assertEqual(hub_drop["udp_fault_proxy"]["listen"], f"{opengfw_lab.SERVER_WAN_IP}:{opengfw_lab.SERVER_PORT}")
            self.assertIn("--udp-bind", hub_cmds[0])
            self.assertIn(f"127.0.0.1:{opengfw_lab.SERVER_PORT + 10}", hub_cmds[0])

            self.assertEqual(hub_quic["runtime"], "hub")
            self.assertIsNone(hub_quic["udp_fault_proxy"])
            self.assertIn("--quic-bind", hub_cmds[2])
            self.assertIn("--sni", hub_cmds[3])
            self.assertEqual(hub_cmds[3][hub_cmds[3].index("--sni") + 1], "blocked.example")

    def test_observe_all_references_every_analyzer(self) -> None:
        obs = opengfw_lab.RULESET_BY_ID["observe-all"]
        rendered = opengfw_lab.render_ruleset_yaml(obs)
        for analyzer in opengfw_lab.ALL_ANALYZERS:
            self.assertIn(f"{analyzer} != nil", rendered)
        self.assertNotIn("action: block", rendered)
        self.assertNotIn("action: drop", rendered)

    def test_config_yaml_disables_local_and_enables_rst(self) -> None:
        cfg = opengfw_lab.render_opengfw_config_yaml(rst=True, workers=2)
        self.assertIn("local: false", cfg)
        self.assertIn("rst: true", cfg)
        self.assertIn("count: 2", cfg)

    def test_selection_and_lab_id_validation(self) -> None:
        picked = opengfw_lab.select_items("tcp-google,quic", opengfw_lab.CARRIER_CASES, opengfw_lab.CARRIER_BY_ID, "carrier")
        self.assertEqual([c.id for c in picked], ["tcp-google", "quic"])
        with self.assertRaises(ValueError):
            opengfw_lab.select_items("nonexistent", opengfw_lab.CARRIER_CASES, opengfw_lab.CARRIER_BY_ID, "carrier")
        self.assertEqual(opengfw_lab.cell_lab_id("ogfw", 7), "ogfw-007")
        with self.assertRaises(ValueError):
            opengfw_lab.validate_lab_prefix("BAD_PREFIX")
        with self.assertRaises(ValueError):
            opengfw_lab.validate_lab_prefix("toolongprefix")

    def test_parse_opengfw_json_logs_tls_fet_and_block(self) -> None:
        sample = "\n".join(
            [
                json.dumps({"level": "info", "msg": "engine started"}),
                json.dumps({"level": "debug", "msg": "worker started", "id": 0}),
                json.dumps({"level": "debug", "msg": "worker stopped", "id": 0}),
                json.dumps({"level": "debug", "msg": "new TCP stream", "id": 101, "src": "192.0.2.2:50000", "dst": "192.0.2.6:24440"}),
                json.dumps(
                    {
                        "level": "debug",
                        "msg": "TCP stream property update",
                        "id": 101,
                        "src": "192.0.2.2:50000",
                        "dst": "192.0.2.6:24440",
                        "props": {
                            "tls": {"req": {"sni": "blocked.example", "alpn": ["h2"]}},
                            "fet": {"ex1": 3.91, "ex5": True, "yes": False},
                        },
                        "close": False,
                    }
                ),
                json.dumps(
                    {
                        "level": "info",
                        "msg": "ruleset log",
                        "name": "block-tls-sni",
                        "id": 101,
                        "src": "192.0.2.2:50000",
                        "dst": "192.0.2.6:24440",
                        "props": {"tls": {"req": {"sni": "blocked.example"}}},
                    }
                ),
                json.dumps(
                    {
                        "level": "info",
                        "msg": "TCP stream action",
                        "id": 101,
                        "src": "192.0.2.2:50000",
                        "dst": "192.0.2.6:24440",
                        "action": "block",
                        "noMatch": False,
                    }
                ),
            ]
        )
        parsed = opengfw_lab.parse_opengfw_log(sample)
        self.assertTrue(parsed["engine_started"])
        self.assertTrue(parsed["blocked_by_opengfw"])
        self.assertEqual(parsed["matched_analyzers"], ["fet", "tls"])
        summary = opengfw_lab.summarize_classification(parsed)
        self.assertIn("tls(sni=blocked.example, alpn=h2)", summary)
        self.assertIn("fet(yes=False, ex5=True", summary)

    def test_parse_opengfw_udp_openvpn_and_unclassified(self) -> None:
        sample = "\n".join(
            [
                json.dumps({"level": "info", "msg": "engine started"}),
                json.dumps({"level": "debug", "msg": "new UDP stream", "id": 202, "src": "192.0.2.2:24440", "dst": "192.0.2.6:24440"}),
                json.dumps(
                    {
                        "level": "debug",
                        "msg": "UDP stream property update",
                        "id": 202,
                        "src": "192.0.2.2:24440",
                        "dst": "192.0.2.6:24440",
                        "props": {"openvpn": {"tx_pkt_cnt": 5, "rx_pkt_cnt": 4}},
                        "close": False,
                    }
                ),
                json.dumps(
                    {
                        "level": "info",
                        "msg": "UDP stream action",
                        "id": 202,
                        "src": "192.0.2.2:24440",
                        "dst": "192.0.2.6:24440",
                        "action": "allow",
                        "noMatch": True,
                    }
                ),
            ]
        )
        parsed = opengfw_lab.parse_opengfw_log(sample)
        self.assertFalse(parsed["blocked_by_opengfw"])
        self.assertEqual(parsed["matched_analyzers"], ["openvpn"])
        self.assertIn("openvpn(tx=5, rx=4)", opengfw_lab.summarize_classification(parsed))

        unclassified = opengfw_lab.parse_opengfw_log(
            json.dumps({"level": "debug", "msg": "new UDP stream", "id": 303, "src": "192.0.2.2:1", "dst": "192.0.2.6:2"})
        )
        self.assertEqual(opengfw_lab.summarize_classification(unclassified), "unclassified (udp)")

        quic_nul = opengfw_lab.parse_opengfw_log(
            json.dumps(
                {
                    "level": "debug",
                    "msg": "UDP stream property update",
                    "id": 404,
                    "src": "192.0.2.2:1",
                    "dst": "192.0.2.6:2",
                    "props": {"quic": {"req": {"alpn": ["l2t-quic-v1\x00\x01"]}}},
                }
            )
        )
        self.assertEqual(
            opengfw_lab.summarize_classification(quic_nul),
            "quic(sni=none, alpn=l2t-quic-v1\\x00\\x01)",
        )

    def test_markdown_report_renders_classification_and_matrix(self) -> None:
        receipt = {
            "opengfw": {"repo": opengfw_lab.OPENGFW_REPO, "commit": opengfw_lab.OPENGFW_COMMIT, "sha256": "abc"},
            "binaries": {"l2tunneld_sha256": "def"},
            "carriers": [{"id": "tcp-google", "carrier": "tcp", "sni": "google.com", "description": "test"}],
            "rulesets": [
                {"id": "observe-all", "description": "obs"},
                {"id": "block-fet", "description": "fet"},
            ],
            "cells": [
                {
                    "carrier_id": "tcp-google",
                    "ruleset_id": "observe-all",
                    "verdict": "SURVIVED",
                    "survived": True,
                    "ping_received": 5,
                    "tcp_bytes": 65536,
                    "opengfw_summary": "tls(sni=google.com); fet(yes=False, ex5=True)",
                    "opengfw": {"streams": [{"proto": "tcp"}], "matched_analyzers": ["fet", "tls"]},
                },
                {
                    "carrier_id": "tcp-google",
                    "ruleset_id": "block-fet",
                    "verdict": "SURVIVED",
                    "survived": True,
                    "ping_received": 5,
                    "tcp_bytes": 65536,
                    "opengfw_summary": "tls(sni=google.com)",
                    "opengfw": {"streams": [{"proto": "tcp"}], "matched_analyzers": ["tls"]},
                },
            ],
        }
        md = opengfw_lab.render_markdown_report(receipt)
        self.assertIn("tls(sni=google.com)", md)
        self.assertIn("**PASS**", md)
        self.assertIn("1/1 (100%)", md)

    def test_matrix_exit_checks_every_cell_including_blocked_errors(self) -> None:
        first = {"verdict": "SURVIVED", "cell_error": ""}
        for verdict, error, expected in (
            ("SURVIVED", "", 0),
            ("BLOCKED", "", 0),
            ("FAILED", "", 1),
            ("BLOCKED", "ping command timed out", 1),
            ("SURVIVED", "cleanup failed", 1),
        ):
            with self.subTest(verdict=verdict, error=error):
                receipt = {"cells": [first, {"verdict": verdict, "cell_error": error}], "active_probes": []}
                with mock.patch.object(opengfw_lab, "run_matrix", return_value=receipt):
                    rc = opengfw_lab.main(["--run-matrix", "--carriers", "quic", "--rulesets", "observe-all,block-quic"])
                self.assertEqual(rc, expected)

    def test_probe_exit_agrees_with_and_without_matrix(self) -> None:
        for probes, expected in (([{"passed": True}], 0), ([{"passed": True}, {"passed": False}], 1), ([], 1)):
            with self.subTest(probes=probes), tempfile.TemporaryDirectory() as tmp:
                args = ["--run-active-probes", "--output-dir", tmp]
                with mock.patch.object(opengfw_lab, "run_active_probes", return_value=probes):
                    self.assertEqual(opengfw_lab.main(args), expected)
                receipt = {"cells": [{"verdict": "SURVIVED", "cell_error": ""}], "active_probes": probes}
                with mock.patch.object(opengfw_lab, "run_matrix", return_value=receipt) as run:
                    rc = opengfw_lab.main([*args, "--run-matrix", "--carriers", "quic", "--rulesets", "observe-all"])
                self.assertTrue(run.call_args.kwargs["include_active_probes"])
                self.assertEqual(rc, expected)

    def test_lab_timeout_takes_priority_over_logged_block(self) -> None:
        for detail in ("ping command timed out", ""):
            with self.subTest(detail=detail), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                action = {"msg": "TCP stream action", "id": 101, "action": "block", "noMatch": False}
                (root / "opengfw.jsonl").write_text(json.dumps(action) + "\n")
                with (
                    mock.patch.object(opengfw_lab.netns_lab, "apply"),
                    mock.patch.object(opengfw_lab.netns_lab, "cleanup") as cleanup,
                    mock.patch.object(opengfw_lab, "run_cmd", side_effect=TimeoutError(detail)),
                ):
                    cell = opengfw_lab.run_single_cell(
                        case=opengfw_lab.CARRIER_BY_ID["tcp-blocked"],
                        ruleset=opengfw_lab.RULESET_BY_ID["block-sni-blocklist"],
                        lab_id="lab-001",
                        cell_dir=root,
                        bundle={},
                        opengfw_bin=root / "unused",
                        daemon_bin=root / "unused",
                        state_dir=root,
                    )
                cleanup.assert_called_once()
                self.assertTrue(cell["opengfw"]["blocked_by_opengfw"])
                self.assertEqual(cell["cell_error"], detail or "TimeoutError")
                self.assertEqual(cell["verdict"], "FAILED")

    def test_incomplete_matrix_fails(self) -> None:
        receipt = {"cells": [{"verdict": "SURVIVED", "cell_error": ""}], "active_probes": []}
        with mock.patch.object(opengfw_lab, "run_matrix", return_value=receipt):
            rc = opengfw_lab.main(["--run-matrix", "--carriers", "quic", "--rulesets", "observe-all,block-quic"])
        self.assertEqual(rc, 1)

    def test_run_matrix_requires_root(self) -> None:
        with mock.patch("os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                opengfw_lab.run_matrix(
                    carriers=[opengfw_lab.CARRIER_BY_ID["tcp-google"]],
                    rulesets=[opengfw_lab.RULESET_BY_ID["observe-all"]],
                    lab_prefix="ogfw",
                    opengfw_bin=Path("/nonexistent/opengfw"),
                    daemon_bin=Path("/nonexistent/l2tunneld"),
                    ctl_bin=Path("/nonexistent/l2tunnelctl"),
                    output_dir=Path("/tmp/unused"),
                    state_dir=Path("/run/l2tunnel-labs"),
                    handshake_timeout=5.0,
                )

    def test_run_active_probes_requires_root(self) -> None:
        with mock.patch("os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                opengfw_lab.run_active_probes(
                    lab_prefix="ogfw",
                    daemon_bin=Path("/nonexistent/l2tunneld"),
                    ctl_bin=Path("/nonexistent/l2tunnelctl"),
                    output_dir=Path("/tmp/unused"),
                    state_dir=Path("/run/l2tunnel-labs"),
                )

    def test_hardened_carriers_and_composite_rules(self) -> None:
        for expected in (
            "tcp-allowed",
            "tcp-no-capsule",
            "hub-tcp-allowed",
            "udp-obfs",
            "hub-udp-obfs",
            "quic-h3-prelude",
            "hub-quic-h3-prelude",
            "quic-prelude-blocked-sni",
            "quic-obfs",
            "hub-quic-obfs",
            "quic-obfs-blocked-sni",
            "https",
            "hub-https",
            "https-fragmented-blocked-sni",
        ):
            self.assertIn(expected, opengfw_lab.CARRIER_BY_ID)
        composite = opengfw_lab.render_ruleset_yaml(opengfw_lab.RULESET_BY_ID["gfw-composite"])
        self.assertIn("google.com", composite)
        self.assertIn("blocked.example", composite)
        self.assertIn("https-decoy-hub", opengfw_lab.ACTIVE_PROBE_SCENARIOS)
        self.assertIn("hub-replay-r2", opengfw_lab.ACTIVE_PROBE_SCENARIOS)

    def test_hardened_bundle_generation_wires_common_and_hub_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def fake_common(argv: list[str], *, timeout: float = 30.0) -> str:
                if "wizard" in argv:
                    out_dir = Path(argv[argv.index("--output") + 1])
                    for role in ("server", "client"):
                        (out_dir / role).mkdir(parents=True, exist_ok=True)
                        (out_dir / role / "common-plan.json").write_text("{}")
                        pol = out_dir / role / "maintained-policy.json"
                        pol.write_text(json.dumps({"version": 1, "transport": {"kind": "tls", "record_timeout_micros": 1000000}}))
                        (out_dir / role / "profile.json").write_text(
                            json.dumps(
                                {
                                    "options": {
                                        "--carrier": argv[argv.index("--carrier") + 1],
                                        "--record-profile": "common",
                                        "--maintained-policy": str(pol),
                                    }
                                }
                            )
                        )
                return ""

            tune_calls: list[tuple[str, int]] = []

            def fake_tune(plan_path: Path, carrier: str, *, ctl_bin: Path, device_mtu: int = 1500, path_mtu: int = 1500) -> None:
                tune_calls.append((carrier, path_mtu))

            with (
                mock.patch.object(opengfw_lab, "run_cmd", side_effect=fake_common),
                mock.patch.object(opengfw_lab, "tune_common_plan_for_carrier", side_effect=fake_tune),
            ):
                b_obfs = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["udp-obfs"],
                    root / "udp-obfs",
                    ctl_bin=Path("/bin/true"),
                )
                b_https = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["https-fragmented-blocked-sni"],
                    root / "https-frag",
                    ctl_bin=Path("/bin/true"),
                )
                b_quic = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["quic-h3-prelude"],
                    root / "quic-h3",
                    ctl_bin=Path("/bin/true"),
                )
                b_tcp = opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["tcp-no-capsule"],
                    root / "tcp-nocap",
                    ctl_bin=Path("/bin/true"),
                )

            self.assertEqual(b_obfs["client_argv"][b_obfs["client_argv"].index("--carrier") + 1], "udp-obfs")
            self.assertIn("--obfs-key", b_obfs["client_argv"])
            self.assertIn(("quic-like", 1492), tune_calls)

            self.assertEqual(b_https["client_argv"][b_https["client_argv"].index("--carrier") + 1], "https")
            self.assertEqual(b_https["client_argv"][b_https["client_argv"].index("--tls-fragment-hello") + 1], "on")
            self.assertEqual(b_https["expected_proto"], "tcp")
            pol_doc = json.loads((root / "https-frag" / "client" / "maintained-policy.json").read_text())
            self.assertEqual(pol_doc["transport"]["kind"], "https")

            self.assertEqual(b_quic["client_argv"][b_quic["client_argv"].index("--quic-disguise") + 1], "h3")
            self.assertEqual(b_quic["client_argv"][b_quic["client_argv"].index("--quic-wire-defense") + 1], "prelude")
            self.assertEqual(b_quic["client_argv"][b_quic["client_argv"].index("--quic-prefer-low-sport") + 1], "on")

            self.assertEqual(b_tcp["server_argv"][b_tcp["server_argv"].index("--tcp-raw-capsule") + 1], "off")

            # Hub v2 hardened bundles patch hub-server.json and client-client.json cleanly.
            hub_cmds: list[list[str]] = []

            def fake_hub(argv: list[str], *, timeout: float = 30.0) -> str:
                hub_cmds.append(argv)
                if "init" in argv:
                    out_dir = Path(argv[argv.index("--output") + 1])
                    out_dir.mkdir(parents=True, exist_ok=True)
                    (out_dir / "hub-server.json").write_text(json.dumps({"version": 1}))
                elif "add-peer" in argv:
                    out_dir = Path(argv[argv.index("--hub-dir") + 1])
                    (out_dir / "client-client.json").write_text(json.dumps({"version": 1}))
                return ""

            with mock.patch.object(opengfw_lab, "run_cmd", side_effect=fake_hub):
                opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["hub-udp-obfs"],
                    root / "hub-obfs",
                    ctl_bin=Path("/bin/true"),
                )
                opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["hub-https"],
                    root / "hub-https",
                    ctl_bin=Path("/bin/true"),
                )
                opengfw_lab.generate_carrier_bundle(
                    opengfw_lab.CARRIER_BY_ID["hub-quic-obfs"],
                    root / "hub-qobfs",
                    ctl_bin=Path("/bin/true"),
                )
            self.assertIn("--udp-obfs-bind", hub_cmds[0])
            self.assertIn("--https-bind", hub_cmds[2])
            obfs_srv = json.loads((root / "hub-obfs" / "hub-server.json").read_text())
            self.assertTrue(obfs_srv["require_m1_timestamp"])
            self.assertEqual(obfs_srv["udp_obfs_key_hex"], opengfw_lab.DEFAULT_TEST_OBFS_KEY_HEX)
            qobfs_cli = json.loads((root / "hub-qobfs" / "client-client.json").read_text())
            self.assertEqual(qobfs_cli["quic_wire_defense"], "obfs")
            self.assertEqual(qobfs_cli["obfs_key_hex"], opengfw_lab.DEFAULT_TEST_OBFS_KEY_HEX)

    def test_markdown_report_renders_active_probes_section(self) -> None:
        receipt = {
            "opengfw": {"repo": opengfw_lab.OPENGFW_REPO, "commit": opengfw_lab.OPENGFW_COMMIT, "sha256": "abc"},
            "binaries": {"l2tunneld_sha256": "def"},
            "carriers": [],
            "rulesets": [],
            "cells": [],
            "active_probes": [
                {
                    "id": "https-decoy-hub",
                    "passed": True,
                    "elapsed_seconds": 1.25,
                    "checks": {"h1_get": {"ok": True}, "h2_get": {"ok": True}},
                    "error": "",
                }
            ],
        }
        md = opengfw_lab.render_markdown_report(receipt)
        self.assertIn("## 4. Active Probing & Replay Resistance", md)
        self.assertIn("`https-decoy-hub`", md)
        self.assertIn("h1_get=ok; h2_get=ok", md)


if __name__ == "__main__":
    unittest.main()
