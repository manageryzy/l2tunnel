"""Offline profile checks. No daemon, interfaces or privileged commands."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.tls_bundle_lab import forward_config as profiles


class ForwardConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.ctl = self.base / "ctl"
        self.ctl.touch()

    def test_invalid_profile_or_existing_directory_does_not_start_provisioning(self):
        with patch.object(profiles.subprocess, "run") as execute:
            for width, mtu in ((1, 1500), (3, 1500), (2, 1279), (4, 9001)):
                with self.assertRaises(ValueError):
                    profiles.configure(self.base, self.ctl, width, mtu)
            (self.base / "forward-profiles").mkdir()
            with self.assertRaises(FileExistsError):
                profiles.configure(self.base, self.ctl, 2, 1500)
            execute.assert_not_called()

    def test_private_cli_failure_does_not_export_captured_output(self):
        result = subprocess.CompletedProcess(
            [], 1, stdout=b"private", stderr=b"private"
        )
        with patch.object(profiles.subprocess, "run", return_value=result) as execute:
            with self.assertRaisesRegex(RuntimeError, "^hub init failed with code 1$"):
                profiles.configure(self.base, self.ctl, 4, 8192)
        for fd in ("stdin", "stdout", "stderr"):
            self.assertEqual(execute.call_args.kwargs[fd], subprocess.DEVNULL)

    def test_kernel_forwarding_cannot_substitute_for_userspace(self):
        def wrong_mode(cmd, *, cwd, **kwargs):
            if cmd[2] == "init":
                self.assertEqual(cmd[cmd.index("--client-to-client") + 1], "hairpin")
                config = dict(
                    version=2,
                    tcp_bundle_lanes=2,
                    tcp_raw_capsule="off",
                    mode="l3-shared-tun",
                    client_to_client="kernel",
                    tcp_bind="0.0.0.0:11962",
                    host_tuns=[dict(device="tun0", vrf_id=0)],
                    peers=[dict(id=i, member_public_hex=str(i)) for i in (1, 2)],
                )
                (cwd / "hub-server.json").write_text(json.dumps(config))
            return subprocess.CompletedProcess(cmd, 0)

        with patch.object(profiles.subprocess, "run", side_effect=wrong_mode):
            with self.assertRaisesRegex(RuntimeError, "userspace router"):
                profiles.configure(self.base, self.ctl, 2, 1500)
