"""Unprivileged unit tests for tools/verify_android_real_ui_e2e.py."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import call, patch

from tools import verify_android_real_ui_e2e as e2e


SAMPLE_UI_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Import Profile" resource-id="dev.l2tunnel.android:id/l2t_import_uri_confirm_btn"
        content-desc="" clickable="true" bounds="[100,200][300,260]" />
  <node index="1" text="Connect" resource-id="l2t_overview_connect_btn"
        content-desc="" clickable="true" bounds="[40,500][440,580]" />
</hierarchy>
"""


class VerifyAndroidRealUiE2eTests(unittest.TestCase):
    def test_expired_listener_reuses_admission_owner_without_replacing_a_live_peer(self) -> None:
        sock = Path("srv.sock")
        for phase in ("failed", "disconnected"):
            reply = {"ok": True, "service": "a", "status": {"phase": phase, "operation": None}}
            with self.subTest(phase=phase), patch.object(e2e, "ctl", return_value=reply) as ctl:
                e2e.rearm_common_listener(sock, "a")
                self.assertEqual(ctl.call_args_list, [
                    call(sock, "service", "status"),
                    call(sock, "service", "connect", "--detach"),
                ])

    def test_watchdog_does_not_interfere_with_setup_recovery_or_service_changes(self) -> None:
        sock = Path("srv.sock")
        failed = {"ok": True, "service": "a", "status": {"phase": "failed"}}
        for reply in (
            {}, {**failed, "ok": False}, {**failed, "service": "b"},
            {**failed, "status": {"phase": "failed", "operation": 8}},
            {**failed, "status": {"phase": "failed", "recovery": {"active": True}}},
            *({**failed, "status": {"phase": phase}} for phase in
              ("preparing", "authenticating", "connected", "applying", "stopping", "closed", "unknown")),
        ):
            with self.subTest(reply=reply), patch.object(e2e, "ctl", return_value=reply) as ctl:
                e2e.rearm_common_listener(sock, "a")
                ctl.assert_called_once_with(sock, "service", "status")

    def test_parse_ui_xml_extracts_resource_ids_and_centers(self) -> None:
        nodes = e2e.parse_ui_xml(SAMPLE_UI_XML)
        self.assertEqual(len(nodes), 2)
        confirm = e2e.find_node_by_tag(nodes, "l2t_import_uri_confirm_btn")
        self.assertIsNotNone(confirm)
        assert confirm is not None
        self.assertEqual((confirm["cx"], confirm["cy"]), (200, 230))

        connect = e2e.find_node_by_tag(nodes, "l2t_overview_connect_btn")
        self.assertIsNotNone(connect)
        assert connect is not None
        self.assertEqual((connect["cx"], connect["cy"]), (240, 540))
        self.assertIsNone(e2e.find_node_by_tag(nodes, "l2t_nonexistent"))

    def test_mtu_needs_explicit_apply_and_effective_observation(self) -> None:
        with (
            patch.object(e2e, "tap_tag", return_value=True) as tap,
            patch.object(e2e, "wait_ui_text", return_value=False) as observed,
        ):
            with self.assertRaisesRegex(AssertionError, "did not confirm"):
                e2e.apply_capsule_mtu("device")
            self.assertEqual(tap.call_args_list, [
                call("device", "l2t_path_mtu_1300", retries=2),
                call("device", "l2t_tuning_apply", retries=2),
            ])
            observed.assert_called_once_with("device", "Internal MTU 1500 B · Path MTU 1300 B", timeout_s=8.0)
            observed.return_value = True
            e2e.apply_capsule_mtu("device")

    def test_missing_control_stops_after_bounded_scroll(self) -> None:
        with (
            patch.object(e2e, "tap_tag", return_value=False),
            patch.object(e2e, "dump_ui_nodes", return_value=e2e.parse_ui_xml(SAMPLE_UI_XML)),
            patch.object(e2e, "adb") as adb,
        ):
            with self.assertRaisesRegex(AssertionError, "unavailable"):
                e2e.tap_connection_control("device", "missing")
            self.assertEqual(adb.call_count, 3)

    def test_cli_parser_supports_hub_flags_with_backwards_compatible_defaults(self) -> None:
        args = e2e.build_arg_parser().parse_args(["--output", "/tmp/out"])
        self.assertFalse(args.include_hub)
        self.assertEqual(args.hub_carrier, "quic-like")
        self.assertIsNone(args.hub_sni)

        hub_args = e2e.build_arg_parser().parse_args([
            "--output", "/tmp/out",
            "--include-hub",
            "--hub-carrier", "quic",
            "--hub-sni", "google.com",
        ])
        self.assertTrue(hub_args.include_hub)
        self.assertEqual(hub_args.hub_carrier, "quic")
        self.assertEqual(hub_args.hub_sni, "google.com")


if __name__ == "__main__":
    unittest.main()
