"""Private Swift trace build contract against the current production sources."""

from pathlib import Path
import unittest

from tools.tls_bundle_lab import swift_probe, swift_witness
from tools.tls_bundle_lab.private_source import ROOT


class SwiftTraceBuildTest(unittest.TestCase):
    def test_observation_points_are_private_and_unique(self):
        generated = []
        for path, transform in swift_probe.TRANSFORMS.items():
            with self.subTest(path=path):
                original = (ROOT / Path(path)).read_text()
                self.assertNotIn("LAB_SWIFT_CHALLENGE", original)
                self.assertNotIn('"SW_', original)
                generated.append(transform(original))
        source = "".join(generated)
        for marker in swift_witness.TX | swift_witness.RX:
            if marker.startswith(b"SW_"):
                self.assertEqual(source.count('"' + marker.decode() + " "), 1, marker)
        self.assertEqual(source.count("LAB_SWIFT_CHALLENGE"), 1)

    def test_moved_anchor_fails_before_copy(self):
        for path, transform in swift_probe.TRANSFORMS.items():
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    transform("")
