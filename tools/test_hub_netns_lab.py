"""Unprivileged unit tests for tools/hub_netns_lab.py (dry-run planning & safety bounds)."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
import unittest

from tools import hub_netns_lab


class HubNetnsLabTests(unittest.TestCase):
    def test_rejects_invalid_lab_id_and_scenario(self) -> None:
        with self.assertRaises(ValueError):
            hub_netns_lab.HubLabSpec(lab_id="BAD_ID")
        with self.assertRaises(ValueError):
            hub_netns_lab.HubLabSpec(lab_id="ok", scenario="unknown")

    def test_dry_run_plan_scopes_all_commands_to_owned_namespaces(self) -> None:
        spec = hub_netns_lab.HubLabSpec(lab_id="verify", scenario="all")
        steps = hub_netns_lab.build_plan(spec)
        self.assertGreater(len(steps), 20)
        ns_adds = [s[3] for s in steps if s[:3] == ("ip", "netns", "add")]
        self.assertEqual(len(ns_adds), 14)
        for name in ns_adds:
            self.assertTrue(name.startswith("l2t-hub-verify-"))
        for step in steps:
            if step[:3] == ("ip", "netns", "add"):
                continue
            self.assertEqual(step[0], "ip")
            self.assertEqual(step[1], "-n")
            self.assertTrue(step[2].startswith("l2t-hub-verify-"))

    def test_default_cli_is_dry_run(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hub_netns_lab.main(["--lab-id", "dry", "--scenario", "l2-vxlan"])
        self.assertEqual(rc, 0)
        self.assertIn("ip netns add l2t-hub-dry-l2-hub", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
