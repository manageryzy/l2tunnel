"""Unit tests for the Linux desktop GUI E2E automation helpers (`tools/verify_linux_real_ui_e2e.py`)."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools import verify_linux_real_ui_e2e as mod


class VerifyLinuxRealUiE2eTest(unittest.TestCase):
    def test_row_button_skips_other_dialogs_and_disabled_controls(self) -> None:
        label = mod.UiNode("Plan", "label", 100, 430, 125, 18)
        target = mod.UiNode("Browse", "push button", 850, 429, 55, 20)
        nodes = [
            mod.UiNode("Browse", "push button", 850, 407, 55, 20),
            mod.UiNode("Browse", "push button", 700, 429, 55, 20, enabled=False),
            mod.UiNode("Browse", "push button", 10, 429, 55, 20),
            mod.UiNode("Browse", "push button", 500, 650, 55, 20),
            label,
        ]
        with self.assertRaises(RuntimeError):
            mod.row_button(nodes, "Plan", "Browse")
        self.assertIs(mod.row_button([*nodes, target], "Plan", "Browse"), target)

    def test_select_node_orders_top_to_bottom_and_filters_enabled_and_y_bounds(self) -> None:
        nodes = [
            mod.UiNode("Cancel", "push button", 900, 300, 60, 20, enabled=True),
            mod.UiNode("Cancel", "push button", 1100, 74, 46, 18, enabled=False),
            mod.UiNode("Cancel", "push button", 400, 96, 56, 18, enabled=True),
            mod.UiNode("Attach", "push button", 340, 96, 54, 18, enabled=True),
        ]
        # Disabled top-bar Cancel skipped when enabled_only=True
        top_enabled = mod.select_node(nodes, name="Cancel", role="push button", enabled_only=True, max_y=140)
        self.assertIsNotNone(top_enabled)
        assert top_enabled is not None
        self.assertEqual((top_enabled.x, top_enabled.y), (400, 96))

        # Second enabled Cancel is at y=300
        second = mod.select_node(nodes, name="Cancel", role="push button", enabled_only=True, index=1)
        self.assertIsNotNone(second)
        assert second is not None
        self.assertEqual(second.y, 300)

        # Zero-sized invisible nodes are ignored
        zero = [mod.UiNode("Hidden", "push button", 10, 10, 0, 0, enabled=True)]
        self.assertIsNone(mod.select_node(zero, name="Hidden"))

    def test_select_node_matches_contains_in_name_or_text(self) -> None:
        nodes = [
            mod.UiNode("", "text", 200, 200, 300, 22, text="l2tunnel://v1/connect?peer=192.0.2.1:24440"),
            mod.UiNode("Active: media-like · 1 live switches", "label", 240, 320, 400, 18),
        ]
        found_text = mod.select_node(nodes, contains="l2tunnel://v1/connect")
        self.assertIsNotNone(found_text)
        found_name = mod.select_node(nodes, contains="Active: media-like", role="label")
        self.assertIsNotNone(found_name)

    def test_resolve_binary_prefers_override_then_preferred_then_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pref = t / "pref"
            fall = t / "fall"
            over = t / "over"
            fall.write_text("x")
            self.assertEqual(mod.resolve_binary(pref, fall, None), fall)
            pref.write_text("y")
            self.assertEqual(mod.resolve_binary(pref, fall, None), pref)
            over.write_text("z")
            self.assertEqual(mod.resolve_binary(pref, fall, str(over)), over)

    def test_render_markdown_report_contains_suites_covers_and_screenshots(self) -> None:
        receipt = {
            "timestamp_utc": "2026-12-01T08:00:00Z",
            "gui_binary": "/tmp/l2tunnel-linux-gui",
            "suite": "all",
            "all_ok": True,
            "suites": {
                "fake_client": {"ok": True, "steps": [{"step": "s1", "ok": True}]},
                "real_tunnel": {
                    "ok": True,
                    "steps": [{"step": "s2", "ok": True}],
                    "covers": {
                        "media-like": {
                            "generation": 1,
                            "ping": {"loss_pct": 0, "avg_ms": 1.23},
                            "http": {"mbps": 245.67},
                        }
                    },
                },
            },
            "screenshots": ["a01_overview_idle.png", "b03_real_overview_connected.png"],
        }
        md = mod.render_markdown_report(receipt)
        self.assertIn("**PASS**", md)
        self.assertIn("`fake_client`", md)
        self.assertIn("`media-like`", md)
        self.assertIn("245.67", md)
        self.assertIn("screenshots/b03_real_overview_connected.png", md)


if __name__ == "__main__":
    unittest.main()
