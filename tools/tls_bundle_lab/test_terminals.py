"""Terminal report validation and isolated native-window plan bounds."""

import json
from pathlib import Path
import struct
import tempfile
import unittest

from tools.tls_bundle_lab import common_channels as channels, terminals


class TerminalTests(unittest.TestCase):
    @staticmethod
    def line():
        return (
            [4, 0, 8, 4, 78, 0, 0, 2, 50]
            + [0, 0] * 7
            + [1, 21, 1, 19, 1, 20, 1, 18]
            + [0, 0] * 5
        )

    @staticmethod
    def render(row):
        return "BOND_TERMINAL " + " ".join(map(str, row)) + "\n"

    def test_success_is_distinct_from_refusal(self):
        report = terminals.collect("BOND_UP 0 1\n" + self.render(self.line()))
        self.assertEqual(report["native_written"], [1, 21])
        self.assertEqual(report["native_full"], [1, 19])
        self.assertEqual(report["offered"], [4, 78])

    def test_refuse_incomplete_duplicate_negative_and_excess(self):
        row = self.line()
        for invalid in (
            "",
            self.render(row) * 2,
            self.render(row[:-1]),
            self.render([-1] + row[1:]),
            self.render([1 << 64] + row[1:]),
            self.render(row[:5] + [1] + row[6:]),
            self.render(row[:4] + [79] + row[5:]),
        ):
            with self.assertRaises(ValueError):
                terminals.collect(invalid)

    def test_native_window_requires_disabled_policy_and_preserves_every_other_field(
        self,
    ):
        data = bytearray(1272)
        data[: len(channels.HEADER)] = channels.HEADER
        for offset in channels.DIRECTIONS:
            struct.pack_into(">5Q", data, offset, 2, 1, 2, 2, 3)
            struct.pack_into(">Q", data, offset + channels.MUX_OFFSET, 4)
            struct.pack_into(">Q", data, offset + channels.COMMON_BYTES, 4)
            struct.pack_into(">Q", data, offset + 13 * 8, 1500)
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "plan.json"
            p.write_text(
                json.dumps(
                    dict(
                        backend="common_records_v2",
                        catalog=[data.hex()],
                        initial_index=0,
                    )
                )
            )
            channels.enable_delivery(p)
            _, changed = channels.descriptor(p)
            for offset in channels.DIRECTIONS:
                end = offset + channels.COMMON_BYTES
                self.assertEqual(channels.number(changed, end - 104), 1)
                self.assertEqual(channels.number(changed, end - 32), 1500)
                changed[end - 104 : end] = bytes(104)
            self.assertEqual(changed, data)
            with self.assertRaises(ValueError):
                channels.enable_delivery(p)
