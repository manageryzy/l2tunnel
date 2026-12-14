import unittest

from tools import hub_wan_report as wan


HASH = "a" * 64
BINARIES = {name: HASH for name in ("l2tunneld", "l2tunnelctl")}
READY = {"new": {key: {"sha256": value} for key, value in BINARIES.items()}}


def leg(direction, rate, count=None, seconds=1):
    target = rate * 125_000
    count = target if count is None else count
    sender, receiver = ("a", "b") if direction == "upload" else ("b", "a")
    negotiated = {"mode": "SwiftFec"}
    mbps = count * 8e-6 / seconds
    common = dict(bytes=count, target=target, payload_sha256=HASH, authenticated=True)
    endpoints = {
        sender: {"meter": dict(common, sender=True, sender_bins_bytes=[count],
                               sender_seconds=1, verified_receipt=True)},
        receiver: {"meter": dict(common, sender=False, receiver_bins_bytes=[count],
                                 receiver_seconds=seconds, receiver_mbps=mbps, eof=True)},
    }
    endpoints["a"]["info"] = dict(carrier="quic", negotiated=negotiated)
    case = f"{direction}-{rate}"
    summary = dict(case=case, direction=direction, offered_mbps=rate, target_bytes=target,
                   sender=sender, receiver=receiver, active_carrier="quic", negotiated=negotiated,
                   hub_established=True, receipt_verified=True, receiver_eof=True, errors={},
                   verified_clean=True, meter_authenticated=True, passed=count == target,
                   sender_seconds=1, receiver_seconds=seconds, receiver_mbps=mbps,
                   sender_bytes=count, receiver_bytes=count, sender_sha256=HASH, receiver_sha256=HASH,
                   sender_bins_bytes=[count], receiver_bins_bytes=[count])
    return dict(case=case, direction=direction, endpoints=endpoints, summary=summary)


def receipt(*runs):
    total = sum(r["summary"]["sender_bytes"] for r in runs)
    cleanup = dict.fromkeys(wan.CLEANUP, True)
    cleanup.update(baseline_sha256={"a": HASH, "b": HASH}, after_sha256={"a": HASH, "b": HASH})
    return dict(client="a", peer="b", verified_on_both_hosts=True, cleanup=cleanup,
                sha256=BINARIES.copy(), runs=list(runs), summary=[r["summary"] for r in runs],
                application_bytes_written=total, application_bytes_received=total)


def check(doc, rates=(1,)):
    return wan.report(doc, READY, client="a", peer="b", carriers=["quic"], rates=rates, seconds=1)


def observed_download():
    run = leg("download", 1)
    run["endpoints"]["b"]["meter"]["samples"] = [{"monotonic": 2}, {"monotonic": 3}]
    run["quic_samples"] = [
        dict(monotonic=when, generation=1, lane_id=0,
             quic_transport=dict(sampled_us=i*1000, udp_tx_payload_bytes=125000*i,
                                 sent_quic_packets=100*i, lost_quic_packets=5*i),
             peer_metrics=dict(record_epoch=1, swift_sources=90*i, swift_repairs=6*i, swift_retransmits=i))
        for i, when in [(0, 1.5), (1, 1.9), (1, 2.1), (2, 2.5), (3, 3.1), (4, 3.5)]
    ]
    return run


class HubWanReportTests(unittest.TestCase):
    def test_cost_uses_only_sender_download_window_with_repeated_samples(self):
        up = leg("upload", 1)
        up["quic_samples"] = []
        upload, download = check(receipt(up, observed_download()))
        self.assertNotIn("server_download", upload)
        cost = download["server_download"]
        self.assertEqual(cost["udp_payload_per_application_byte"], 2)
        self.assertEqual(cost["swift_repairs"], 12)
        self.assertEqual(cost["lost_quic_packets"], 10)
        self.assertAlmostEqual(cost["observation_seconds"], 1.2)

    def test_cost_rejects_discontinuous_or_incomplete_observations(self):
        for field, value in [("generation", 2), ("lane_id", 2), ("monotonic", 1),
                             ("peer_metrics.record_epoch", 2), ("quic_transport.sampled_us", 500),
                             ("peer_metrics.swift_sources", 0), ("quic_transport.udp_tx_payload_bytes", -1),
                             ("quic_transport.sent_quic_packets", 110)]:
            run = observed_download()
            node = run["quic_samples"][2]
            *path, name = field.split(".")
            for key in path:
                node = node[key]
            node[name] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(receipt(leg("upload", 1), run))
        for index in (1, 4):
            run = observed_download()
            del run["quic_samples"][index]
            with self.assertRaisesRegex(ValueError, "incomplete"):
                check(receipt(leg("upload", 1), run))

    def test_one_direction_requires_explicit_schedule(self):
        doc = receipt(leg("download", 1))
        with self.assertRaisesRegex(ValueError, "missing scheduled"):
            check(doc)
        args = dict(client="a", peer="b", carriers=["quic"], rates=[1], seconds=1)
        row, = wan.report(doc, READY, directions=["download"], **args)
        self.assertEqual(row["direction"], "download")
        for directions in ([], ["download", "download"], ["unknown"], ["upload"]):
            with self.subTest(directions=directions), self.assertRaises(ValueError):
                wan.report(doc, READY, directions=directions, **args)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            wan.report(receipt(leg("download", 1), leg("upload", 1)), READY, directions=["download"], **args)

    def test_independent_steps_and_verified_partial(self):
        doc = receipt(leg("upload", 1), leg("download", 1, 120_000), leg("upload", 2))
        rows = check(doc, (1, 2))
        self.assertEqual([row["met_rate"] for row in rows], [True, False, True])
        self.assertFalse(rows[1]["full"])
        self.assertAlmostEqual(rows[1]["receiver_mbps"], 0.96)

    def test_long_drain_counts_against_rate(self):
        doc = receipt(leg("upload", 1, seconds=2), leg("download", 1))
        row = check(doc)[0]
        self.assertTrue(row["full"])
        self.assertFalse(row["met_rate"])
        self.assertEqual(row["receiver_mbps"], 0.5)
        self.assertEqual(row["slowest_full_second_mbps"], 0)

    def test_only_complete_receiver_seconds_count_for_minimum(self):
        doc = receipt(leg("upload", 1, seconds=1.1), leg("download", 1, seconds=0.95))
        doc["runs"][0]["endpoints"]["b"]["meter"]["receiver_bins_bytes"] = [120000, 5000]
        doc["summary"][0]["receiver_bins_bytes"] = [120000, 5000]
        up, down = check(doc)
        self.assertAlmostEqual(up["slowest_full_second_mbps"], 0.96)
        self.assertIsNone(down["slowest_full_second_mbps"])

    def test_matching_summary_does_not_mask_different_payloads(self):
        doc = receipt(leg("upload", 1), leg("download", 1))
        doc["runs"][0]["endpoints"]["b"]["meter"]["payload_sha256"] = "b" * 64
        doc["summary"][0]["receiver_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "unconfirmed delivery"):
            check(doc)

    def test_fixed_rate_has_no_advancement_decision(self):
        doc = receipt(leg("upload", 1, 124999), leg("download", 1))
        doc["summary"][0]["advance_eligible"] = None
        self.assertFalse(check(doc)[0]["full"])
        doc = receipt(leg("upload", 1, 124999), leg("download", 1, 124999))
        doc["summary"][0]["advance_eligible"] = None
        with self.assertRaisesRegex(ValueError, "advancement"):
            check(doc, (1, 2))

    def test_missing_repeated_and_out_of_order_steps(self):
        a, b, c = leg("upload", 1), leg("download", 1), leg("upload", 2)
        for runs in [(a, b), (c, b, a), (a, a, b), (leg("upload", 1, seconds=2), b, c)]:
            with self.assertRaises(ValueError):
                check(receipt(*runs), (1, 2))

    def test_endpoint_counters_and_authentication_override_summary(self):
        for host, key, value in [
            ("a", "verified_receipt", False), ("b", "payload_sha256", "b" * 64),
            ("b", "sender", True), ("a", "authenticated", False), ("b", "eof", False),
            ("b", "bytes", 125001), ("b", "receiver_seconds", 0),
            ("a", "sender_bins_bytes", [1]), ("b", "receiver_bins_bytes", [125001, -1]),
            ("b", "receiver_mbps", float("inf")), ("a", "target", True),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                doc = receipt(leg("upload", 1), leg("download", 1))
                doc["runs"][0]["endpoints"][host]["meter"][key] = value
                check(doc)

    def test_wrong_release_or_cleanup_rejected(self):
        for key in ("sha256", "after_sha256", "test_listener_absent", "verified_on_both_hosts"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                doc = receipt(leg("upload", 1), leg("download", 1))
                if key == "sha256":
                    doc[key]["l2tunneld"] = "b" * 64
                elif key == "after_sha256":
                    doc["cleanup"][key]["a"] = "b" * 64
                else:
                    (doc if key in doc else doc["cleanup"])[key] = False
                check(doc)

    def test_inconsistent_summary_or_aggregate_rejected(self):
        for field, value in [("receiver_mbps", 1000), ("active_carrier", "tcp"),
                             ("requested_carrier", "tcp"), ("profile_match", False),
                             ("advance_eligible", False), ("sender", "b"),
                             ("receipt_verified", False), ("passed", False)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                doc = receipt(leg("upload", 1), leg("download", 1))
                doc["summary"][0][field] = value
                check(doc)
        doc = receipt(leg("upload", 1), leg("download", 1))
        doc["application_bytes_received"] -= 1
        with self.assertRaises(ValueError):
            check(doc)
