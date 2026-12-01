"""Unprivileged unit tests for tools/verify_android_real_ui_e2e.py."""

from __future__ import annotations

import unittest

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
