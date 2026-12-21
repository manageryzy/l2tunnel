"""Offline generated-source contracts and numeric TUN witness fixtures."""

import ast
import json
from pathlib import Path
import tempfile
import unittest

from tools.tls_bundle_lab import analyze_faults, device_probe as probe, record_trace
from tools.tls_bundle_lab.private_source import ROOT
from tools.tls_bundle_lab.test_tail import fixture


class PrivateOverlayTest(unittest.TestCase):
    def test_overlay_is_private_and_uses_actual_transmit(self):
        for path, transform in probe.TRANSFORMS.items():
            with self.subTest(path=path):
                original = (ROOT / path).read_text()
                self.assertNotIn("LAB_DEVICE_CHALLENGE", original)
                source = transform(original)
                self.assertNotEqual(source, original)
                if path.name == "run.py":
                    ast.parse(source)
                    self.assertIn('results["hub_device"]', source)
                    self.assertIn('settings["LAB_DEVICE_CHALLENGE"]', source)
                if path.name in ("fabric.rs", "attachment.rs"):
                    name = "SERVER" if path.name == "fabric.rs" else "CLIENT"
                    start = source.index(f'"{name}_TRY"')
                    end = source.index(f'"{name}_OK"')
                    attempt = source[start:end]
                    self.assertIn(".transmit(", attempt)
                    self.assertIn("result.is_ok()", attempt)
                    self.assertIn("PacketLayer::Ip", source)

    def test_anchor_drift_fails_closed(self):
        for transform in (
            probe.fabric,
            probe.attachment,
            probe.reader,
            probe.pipeline,
            probe.scheduler,
            probe.runner,
        ):
            with (
                self.subTest(transform=transform.__name__),
                self.assertRaises(ValueError),
            ):
                transform("")


class HubDeviceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def case(
        self, *, up=False, healthy=False, extra_bucket=False, edit=lambda lines: None
    ):
        row = fixture(self.directory)
        event = row["events"][0]
        if up:
            row["direction"] = "up"
            event["client_suspect_ms"] = event.pop("server_suspect_ms")
        src = int(up)
        sender = self.directory / str(src)
        receiver = self.directory / str(1 - src)
        prefix = "BOND_ISSUE 0 1 1 15\n" if extra_bucket else ""
        consumed = "BOND_RX 0 1 1\nBOND_CONSUMED 0\n" if extra_bucket else ""
        sender.write_text(prefix + "BOND_ISSUE 1 0 0 15\n")
        receiver.write_text(consumed + "BOND_RX 1 0 0\nBOND_CONSUMED 1\n")
        for phase in ("before", "active", "offer"):
            event["trace_" + phase] = record_trace.offsets(self.directory)
        device = "SERVER" if up else "CLIENT"
        digest = "11 22 33 4294967299"
        lines = dict(
            tx=f"HD_TX 1 {src} 2 {digest}\n",
            issue="BOND_ISSUE 2 1 1 15\n" if healthy else "BOND_ISSUE 2 0 0 15\n",
            repair="" if healthy else "BOND_REPAIR 2 1 1\n",
            receive="BOND_RX 2 1 1\n",
            read=f"HD_READ 1 {src} 2 {digest}\n",
            decode=f"HD_OPEN 1 {src} 0 {digest}\n",
            attempt=f"HD_{device}_TRY 1 {src} 0 {digest}\n",
            success=f"HD_{device}_OK 1 {src} 0 {digest}\n",
            consumed="BOND_CONSUMED 2\n",
            late="",
        )
        edit(lines)
        with sender.open("a") as out:
            out.write(lines["tx"] + lines["issue"] + lines["repair"])
        with receiver.open("a") as out:
            for phase in ("receive", "read", "decode", "attempt", "success"):
                out.write(lines[phase])
            out.flush()
            event["trace_request"] = record_trace.offsets(self.directory)
            # Model the asynchronous consumption event after the socket read.
            out.write(lines["consumed"])
            out.flush()
            event["trace_restoring"] = record_trace.offsets(self.directory)
            out.write(lines["late"])
        event["trace_cleared"] = record_trace.offsets(self.directory)
        row["record_trace"] = record_trace.summarize(
            self.directory, src, [0, 0], event, row["trace_tags"], 2
        )
        return json.loads(json.dumps(row))

    def verdict(self, **kw):
        result = probe.evaluate(self.directory, self.case(**kw))
        self.assertNotIn("4294967299", json.dumps(result))
        return result

    def test_both_directions_and_control(self):
        for up, device in ((False, "client_native_tun"), (True, "server_per_peer_tun")):
            with self.subTest(up=up):
                self.assertEqual(
                    self.verdict(up=up),
                    dict(
                        status="proven",
                        marker=1,
                        seq=2,
                        origin=[0, 0],
                        via=[1, 1],
                        device=device,
                    ),
                )
                control = self.verdict(up=up, healthy=True)
                self.assertEqual(control["status"], "healthy", control)

    def test_extra_udp_bucket_issue_outside_window_cannot_earn_credit(self):
        for healthy in (True, False):
            with self.subTest(healthy=healthy):
                row = self.case(healthy=healthy, extra_bucket=True)
                tail = row["record_trace"]["tail"]
                self.assertEqual((tail["expected"], tail["observed"]), (2, 3))
                self.assertEqual(tail["window_issues"], 1)
                self.assertNotIn("association", tail)
                self.assertNotIn("seq", tail)
                self.assertEqual(
                    probe.evaluate(self.directory, row),
                    dict(
                        status="unverified",
                        reason="UDP bucket record count differs from probe count",
                    ),
                )

    def test_reader_alone_cannot_witness_a_write(self):
        for up in (False, True):
            for key in ("tx", "read", "decode", "attempt", "success"):
                with self.subTest(up=up, key=key):
                    row = self.case(up=up, edit=lambda lines: lines.update({key: ""}))
                    self.assertEqual(
                        analyze_faults.tail_association(row, row["events"][0]),
                        "unique_hub_udp",
                    )
                    result = probe.evaluate(self.directory, row)
                    self.assertEqual(result["status"], "unverified", result)

    def test_ambiguous_duplicate_mismatched_and_misordered_traces(self):
        for edit in (
            lambda lines: lines.update(tx=lines["tx"] * 2),
            lambda lines: lines.update(tx=lines["tx"] + lines["success"]),
            lambda lines: lines.update(tx=lines["tx"].replace("1 0 2", "1 1 2")),
            lambda lines: lines.update(attempt=lines["attempt"] * 2),
            lambda lines: lines.update(late=lines["success"]),
            lambda lines: lines.update(
                success=lines["success"].replace("11 22 33", "11 22 34")
            ),
            lambda lines: lines.update(
                success=lines["success"].replace("CLIENT", "SERVER")
            ),
            lambda lines: lines.update(
                success=lines["success"].replace("CLIENT", "SERVER") + lines["success"]
            ),
            lambda lines: lines.update(
                success=lines["attempt"], attempt=lines["success"]
            ),
            lambda lines: lines.update(
                success="", consumed=lines["success"] + lines["consumed"]
            ),
            lambda lines: lines.update(read=lines["read"].replace("1 0 2", "1 0 3")),
            lambda lines: lines.update(read=lines["read"].replace("11 22", "11 ??")),
            lambda lines: lines.update(receive=lines["receive"] + "BOND_RX 2 0 0\n"),
            lambda lines: lines.update(repair=lines["repair"] * 2),
            lambda lines: lines.update(repair="BOND_REPAIR 2 1 2\n"),
            lambda lines: lines.update(consumed=""),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                result = self.verdict(edit=edit)
                self.assertIn(result["status"], ("invalid", "unverified"), result)

    def test_old_integrity_and_generation_checks_remain_mandatory(self):
        for edit in (
            lambda r: r.update(mode="common"),
            lambda r: r.update(routed_server=True),
            lambda r: r.update(ok=False),
            lambda r: r.update(parent_generations=[1, 2]),
            lambda r: r.update(disconnects=[0, 1]),
            lambda r: r["events"][0].update(dropped_target=0),
            lambda r: r["events"][0]["slots_before"][0].update({"1": [2, 20, 20]}),
            lambda r: r["record_trace"]["tail"].update(bracketed=False),
            lambda r: r["record_trace"]["ordering"].update(same_channel_inversions=1),
            lambda r: r["tail_probe"].update(reply=3.5),
            lambda r: r["udp"].update(request_duplicates=1),
            lambda r: r.update(tail_delivered=False),
            lambda r: r.update(tcp_verified=[2323, 128]),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                row = self.case()
                edit(row)
                result = probe.evaluate(self.directory, row)
                self.assertIn(result["status"], ("invalid", "unverified"), result)
