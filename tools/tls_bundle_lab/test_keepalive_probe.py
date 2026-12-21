"""Private marker and saved-evidence checks using only synthetic daemon logs."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.tls_bundle_lab import keepalive_probe as ka


PING = """BOND_ISSUE 71 0 0 1024
KA_TX 71 1 3 3000000
BOND_REPAIR 71 1 1
BOND_RX 44 1 1
BOND_CONSUMED 44
KA_RX 2 3 3000000 3210000
"""
PONG = """BOND_RX 71 1 1
KA_RX 1 3 3000000 8899000
BOND_CONSUMED 71
BOND_ISSUE 44 1 1 1024
KA_TX 44 2 3 3000000
"""


def fixture(ping=PING, pong=PONG, up=False, lanes=2, change=None):
    """Flip roles without synchronizing the two session clocks."""
    source = int(up)
    logs = [ping, pong] if not up else [pong, ping]
    end = list(map(len, logs))
    slots = {str(i): [int(i != 0), 50, 50] for i in range(lanes)}
    published = {i: 50 for i in slots}
    lifecycle = [f"BOND_UP {i} {slot[0]}" for i, slot in slots.items()]
    lifecycle += ["BOND_DOWN 0 0 echo_timeout", "BOND_UP 0 1"]
    event = dict(
        trace_before=[0, 0],
        trace_active=[0, 0],
        trace_restoring=end,
        trace_cleared=end,
        slots_before=[slots, slots.copy()],
        slot=0,
        epoch=0,
        published_before=published,
        published_during=published,
        server_suspect_ms=218,
        client_suspect_ms=208,
        across_fault_ms=[271, 162, 81],
        active=2,
        cleared=5.02,
        replacement=5.6,
        replacement_ms=580,
        dropped=50,
    )
    row = dict(
        ok=True,
        mode="hub",
        direction="up" if up else "down",
        file_bundle=True,
        lanes=lanes,
        scenario="blocked",
        slot=0,
        trace_records=True,
        trace_start=[0, 0],
        trace_keepalive=1,
        trace_tags=dict(tcp_0=13, tcp_1=19, udp=5, control=1024, fence=1025),
        parent_generations=[1, 1],
        parent_reconnected=False,
        disconnects=[0, 0],
        events=[event],
        tcp_verified=[True, True],
        lane_lifecycle=[lifecycle, lifecycle],
        fault_seconds=3,
        max_gap_ms=[280, 172, 90],
        udp=dict(
            sent=10,
            received=10,
            duplicates=0,
            request_duplicates=0,
            missing=0,
            request_missing=0,
            reordered=0,
            request_reordered=0,
        ),
        observer=dict(loop_max_ms=1, udp_send_gap_max_ms=52, udp_due_late_max_ms=1),
    )
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for i, text in enumerate(logs):
            (root / str(i)).write_bytes(text.encode())
        row["record_trace"] = ka.record_trace.summarize(
            root, source, row["trace_start"], event, row["trace_tags"]
        )
        if change:
            change(row, event)
        row["keepalive_proof"] = ka.evaluate(root, row)
    return json.loads(json.dumps(row))


class KeepaliveProofTests(unittest.TestCase):
    def test_private_transforms_anchor_once(self):
        generated = []
        for path, transform in ka.TRANSFORMS.items():
            source = (ka.private_source.ROOT / path).read_text()
            result = transform(source)
            if path.endswith(".py"):
                compile(result, path, "exec")
            generated.append(result)
            for broken in ("", source * 2):
                with self.assertRaises(ValueError):
                    transform(broken)
        for marker in ("KA_TX", "KA_RX"):
            self.assertEqual("".join(generated).count(f'"{marker} '), 2)

    def test_both_directions_and_widths_round_trip(self):
        for up in (True, False):
            for width in (2, 4):
                with self.subTest(up=up, lanes=width):
                    row = fixture(up=up, lanes=width)
                    proof = row["keepalive_proof"]
                    self.assertEqual(proof["status"], "verified", proof)
                    self.assertEqual(
                        proof["witnesses"],
                        [
                            dict(
                                serial=3,
                                ping_record=71,
                                pong_record=44,
                                origin=[0, 0],
                                via=[1, 1],
                                reply=[1, 1],
                                rtt_us=210000,
                            )
                        ],
                    )
                    self.assertEqual(len(proof["rows"]), 11)
                    self.assertEqual(
                        ka.classify(row, proof["end"], proof["rows"])["witnesses"],
                        proof["witnesses"],
                    )

    def test_first_delivery_must_be_the_repaired_copy(self):
        direct = PING.replace("71 0 0", "71 1 1").replace("BOND_REPAIR 71 1 1\n", "")
        for ping, pong in [
            (direct, PONG),
            (PING, PONG.replace("71 1 1", "71 0 0")),
            (PING, PONG.replace("71 1 1", "71 1 2")),
            (PING.replace("REPAIR", "REPAIR 71 1 1\nBOND_REPAIR"), PONG),
            (PING, PONG.replace("BOND_RX", "BOND_RX 71 0 0\nBOND_RX")),
        ]:
            with self.subTest(ping=ping, pong=pong):
                self.assertNotEqual(
                    fixture(ping, pong)["keepalive_proof"]["status"], "verified"
                )

    def test_late_original_is_not_a_second_delivery(self):
        late = fixture(PING, PONG + "BOND_RX 71 0 0\n")
        self.assertEqual(late["keepalive_proof"]["status"], "verified")
        for path in ("0 1", "1 1", "2 1"):
            extra = fixture(PING, PONG + f"BOND_RX 71 {path}\n")
            self.assertEqual(extra["keepalive_proof"]["status"], "invalid")

    def test_wrong_identity_deadline_or_ambiguous_handling(self):
        for ping, pong in [
            (PING.replace("1024", "1025"), PONG),
            (PING.replace("3210000", "3500000"), PONG),
            (PING.replace("KA_RX 2 3", "KA_RX 2 4"), PONG),
            (PING.replace("3210000", "2900000"), PONG),
            (PING.replace("BOND_CONSUMED 44\n", ""), PONG),
            (PING, PONG.replace("KA_RX 1 3", "KA_RX 1 5")),
            (PING, PONG.replace("44 2 3 3000000", "44 2 3 3000001")),
            (PING, PONG + "KA_RX 1 3 3000000 8899100\n"),
            (PING, PONG + "KA_TX 99 1 3 4"),
            (PING, PONG + "KA_RX 1 -2 3 4\n"),
            (PING + "KA_TX 71 2 3 3000000\n", PONG),
            ("", ""),
        ]:
            with self.subTest(ping=ping, pong=pong):
                self.assertEqual(
                    fixture(ping, pong)["keepalive_proof"]["status"], "invalid"
                )

    def test_no_credit_for_boundary_or_failed_trial(self):
        for change in [
            lambda r, e: e.update(trace_active=[1, 0]),
            lambda r, e: e.update(trace_restoring=[len(PING) - 1, len(PONG)]),
            lambda r, e: e["slots_before"][1].update({"1": [2]}),
            lambda r, e: r.update(max_gap_ms=[500, 1, 1]),
            lambda r, e: r.update(parent_generations=[1, 2]),
            lambda r, e: r["record_trace"]["ordering"].update(
                same_control_inversions=1
            ),
            lambda r, e: r.update(tcp_verified=[False, True]),
            lambda r, e: r["udp"].update(request_duplicates=1),
            lambda r, e: r.update(ok=False),
        ]:
            with self.subTest(change=change):
                self.assertNotEqual(
                    fixture(change=change)["keepalive_proof"]["status"], "verified"
                )

    def test_replay_rejects_changed_evidence_and_uncovered_groups(self):
        with tempfile.TemporaryDirectory() as directory:

            def audit():
                with patch.object(sys, "argv", ["probe", "--audit", directory]):
                    with contextlib.redirect_stdout(io.StringIO()):
                        return ka.main()

            self.assertEqual(audit(), 2)
            good = fixture()
            path = Path(directory) / "down.json"
            path.write_text(json.dumps(good))
            self.assertEqual(audit(), 0)
            missing = fixture(
                up=True, change=lambda r, e: e.update(trace_active=[0, 1])
            )
            (Path(directory) / "up.json").write_text(json.dumps(missing))
            self.assertEqual(audit(), 2)
            good["keepalive_proof"]["witnesses"][0]["serial"] += 1
            path.write_text(json.dumps(good))
            self.assertEqual(audit(), 1)
