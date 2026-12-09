"""Unprivileged unit tests for tools/benchmark_lossy_matrix.py."""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from tools import benchmark_lossy_matrix as blm


class BenchmarkLossyMatrixTests(unittest.TestCase):
    def test_full_matrix_covers_all_runtimes_layers_carriers_and_interop(self) -> None:
        cells = blm.build_matrix("full")
        self.assertEqual(len(cells), 304)
        self.assertEqual(len({c.id for c in cells}), 304)

        keys = {
            (c.runtime, c.layer, c.carrier, json.dumps(c.options, sort_keys=True))
            for c in cells
        }
        self.assertEqual(len(keys), 304)

        expected_carriers = {
            "quic-like",
            "media-like",
            "tls-like",
            "stun-like",
            "udp-obfs",
            "openvpn-like",
            "raw-packet",
            "https",
            "tcp",
            "quic",
        }
        for rt in ("hub", "common"):
            for layer in ("tap", "tun"):
                seen = {c.carrier for c in cells if c.runtime == rt and c.layer == layer}
                self.assertEqual(seen, expected_carriers)

        wires = {c.options["wire"] for c in cells if c.carrier == "quic"}
        self.assertEqual(wires, set(blm.QUIC_WIRES))
        alpns = {c.options["alpn"] for c in cells if c.carrier == "quic"}
        self.assertEqual(alpns, set(blm.QUIC_ALPNS))
        capsules = {c.options["capsule"] for c in cells if c.carrier == "tcp"}
        self.assertEqual(capsules, set(blm.TCP_CAPSULES))
        interop = [c for c in cells if "client_wire" in c.options]
        self.assertEqual(len(interop), 6)

    def test_core_matrix_is_smaller_and_covers_every_carrier_bucket(self) -> None:
        full = blm.build_matrix("full")
        core = blm.build_matrix("core")
        self.assertLess(len(core), len(full))
        full_keys = {
            (c.runtime, c.layer, c.carrier, json.dumps(c.options, sort_keys=True))
            for c in full
        }
        for c in core:
            self.assertIn(
                (c.runtime, c.layer, c.carrier, json.dumps(c.options, sort_keys=True)),
                full_keys,
            )
        self.assertEqual(len({(c.runtime, c.layer, c.carrier) for c in core}), 40)

    def test_classify_cell_separates_stream_tls_from_raw_capsule_and_quic(self) -> None:
        self.assertEqual(blm.classify_cell("hub", "https", {"split": False}), "stream_tls")
        self.assertEqual(
            blm.classify_cell("hub", "tcp", {"capsule": "off", "split": False}),
            "stream_tls",
        )
        self.assertEqual(
            blm.classify_cell("hub", "tcp", {"capsule": "auto", "split": True}),
            "stream_tls",
        )
        self.assertEqual(
            blm.classify_cell("hub", "tcp", {"capsule": "auto", "split": False}),
            "hub_datagram",
        )
        self.assertEqual(
            blm.classify_cell("common", "tcp", {"capsule": "on", "split": False}),
            "common_datagram",
        )
        self.assertEqual(blm.classify_cell("common", "quic", {}), "common_quic")
        self.assertEqual(blm.classify_cell("hub", "quic", {}), "hub_quic")
        self.assertEqual(blm.classify_cell("hub", "openvpn-like", {}), "hub_datagram")
        self.assertEqual(blm.classify_cell("common", "openvpn-like", {}), "common_openvpn")

    def test_evaluate_cell_enforces_floors_liveness_and_stream_symmetry(self) -> None:
        floors = dict(blm.DEFAULT_CLASS_FLOORS_MBPS)
        healthy_quic = {
            "authenticated": True,
            "perf_class": "common_quic",
            "forward_mbps": 52.4,
            "reverse_mbps": 49.8,
            "forward_rx": 11000,
            "reverse_rx": 10500,
            "server_exit_pre_stop": None,
            "client_exit_pre_stop": None,
            "error": None,
        }
        ok, reasons = blm.evaluate_cell(healthy_quic, floors, 5)
        self.assertTrue(ok, reasons)

        regressed_quic = dict(healthy_quic, forward_mbps=20.5, reverse_mbps=19.4)
        ok, reasons = blm.evaluate_cell(regressed_quic, floors, 5)
        self.assertFalse(ok)
        self.assertTrue(any("forward_mbps" in r for r in reasons))

        collapsed_stream = {
            "authenticated": True,
            "perf_class": "stream_tls",
            "forward_mbps": 0.31,
            "reverse_mbps": 0.0,
            "forward_rx": 70,
            "reverse_rx": 0,
            "server_exit_pre_stop": None,
            "client_exit_pre_stop": None,
            "error": None,
        }
        ok, reasons = blm.evaluate_cell(collapsed_stream, floors, 5)
        self.assertFalse(ok)
        self.assertTrue(any("reverse_rx" in r for r in reasons))

        crashed = dict(healthy_quic, client_exit_pre_stop=1)
        ok, reasons = blm.evaluate_cell(crashed, floors, 5)
        self.assertFalse(ok)
        self.assertTrue(any("client exited early" in r for r in reasons))

    def test_dry_run_defaults_to_70ms_15pct_and_emits_valid_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = blm.main(["--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertTrue(doc["dry_run"])
        self.assertEqual(doc["profile"], "full")
        self.assertEqual(doc["total_cells"], 304)
        self.assertEqual(doc["rtt_ms"], 70.0)
        self.assertEqual(doc["loss_pct"], 15.0)
        self.assertEqual(doc["rate_mbit"], 100.0)
        self.assertEqual(doc["contract_checks"], 3)

    def test_filter_cells_and_markdown_sanitization(self) -> None:
        cells = blm.filter_cells(
            blm.build_matrix("full"),
            runtime="hub",
            layer="tap",
            carrier="https",
        )
        self.assertEqual(len(cells), 4)
        md = blm.render_markdown(
            {
                "meta": {
                    "profile": "full",
                    "delay_ms": 35.0,
                    "loss_pct": 15.0,
                    "rate_mbit": 100.0,
                    "netem_limit": 3000,
                    "duration_s": 2.0,
                    "drain_s": 0.85,
                    "repair": "1/4",
                    "move_dev_after_login": True,
                    "tcp_congestion_control": "cubic",
                    "workers": 4,
                    "daemon_sha256": "deadbeef",
                    "ctl_sha256": "cafebabe",
                    "floors_mbps": blm.DEFAULT_CLASS_FLOORS_MBPS,
                },
                "summary": {
                    "total_cells": 1,
                    "passed_cells": 0,
                    "failed_cells": 1,
                    "total_contracts": 0,
                    "passed_contracts": 0,
                    "failed_contracts": 0,
                    "wall_seconds": 1.2,
                },
                "contracts": [],
                "cells": [
                    {
                        "id": "cell-001",
                        "runtime": "hub",
                        "layer": "tap",
                        "carrier": "https",
                        "perf_class": "stream_tls",
                        "options": {"split": False},
                        "ok": False,
                        "forward_mbps": 0.0,
                        "reverse_mbps": 0.0,
                        "forward_rx": 0,
                        "reverse_rx": 0,
                        "fail_reasons": ["line1\nline2|pipe"],
                    }
                ],
            }
        )
        self.assertIn("line1 line2/pipe", md)
        self.assertNotIn("line1\nline2", md)


if __name__ == "__main__":
    unittest.main()
