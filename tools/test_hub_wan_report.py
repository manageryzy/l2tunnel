import unittest

from tools import hub_wan_pacing as pacing, hub_wan_report as wan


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


def recovery_download():
    run = observed_download()
    for sample in run["quic_samples"]:
        i = sample["quic_transport"]["sampled_us"] // 1000
        sample["peer_metrics"]["swift_sources"] = min(i, 1) * 90
        sample["quic_transport"]["swift_recovery"] = dict(
            ack_base=i * 3, feedback_reports=i * 4, head_requests=i * 2,
            head_retry_batches=i, last_requested_head=i * 3 if i else None,
            tail_repairs=i, rto_us=20000 - i, probe_at_us=None if not i else 40000 - i)
    return run


def rotating_legs():
    docs = []
    for i, carrier in enumerate(("tcp", "quic", "quic", "tcp")):
        run = leg("download", 1, count=50_000 if i == 3 else 125_000)
        info = run["endpoints"]["a"]["info"]
        info["carrier"] = carrier
        if carrier == "tcp":
            info["negotiated"]["mode"] = "Direct"
        run["summary"].update(active_carrier=carrier, requested_client_mss=None, drain_seconds=0.25)
        run["endpoints"]["b"]["meter"].update(start_monotonic=i * 2, drain_seconds=0.25)
        docs.append(receipt(run))
    return docs


def compare(docs, **changes):
    options = dict(client="a", peer="b", carriers=["tcp", "quic"], rates=[1],
                   seconds=1, directions=["download"])
    return wan.rotation(iter(docs), READY, **(options | changes))


def paced_transfer(rate=1, count=None, direction="download"):
    run = leg(direction, rate, count=count)
    tx = run["endpoints"][run["summary"]["sender"]]["meter"]
    tx.update(send_calls=(tx["target"] + 4095) // 4096,
              pacing=dict(schedule="remainder_first", helper_sha256=HASH, block_bytes=4096,
                          first_request_bytes=tx["target"] % 4096 or 4096,
                          last_send_start_seconds=1 - 0.03 / rate))
    args = dict(client="a", peer="b", carriers=["quic"], rates=[rate], seconds=1, directions=[direction])
    source = dict(helper_embedded_verbatim=True, schedule="remainder_first", block_bytes=4096,
                  window_seconds=1, helper_sha256=HASH, meter_sha256="b" * 64, worker_sha256="c" * 64)
    doc = dict(receipt(run), meter_provenance=source, meter_verified_on_both_hosts=True)
    return doc, args


def isolated_transfer(rate=1, count=None, direction="download"):
    doc, args = paced_transfer(rate, count, direction)
    run, = doc["runs"]
    baseline = {"a": HASH, "b": HASH}
    cleanup = dict.fromkeys(wan.OWNED_CLEANUP, True)
    cleanup.update(baseline_sha256=baseline, after_sha256=baseline.copy())
    owners = {}
    checks = {}
    for host, ep in run["endpoints"].items():
        owners[host] = dict(leases_distinct=True, ownership_verified=True, unprivileged_exec=True)
        checks[host] = dict(ok=True, dynamic_users_distinct=True, tungetiff_and_fdinfo=True,
                            unprivileged_daemon_tun_stdin=True, unprivileged_meter_namespace=True,
                            no_capabilities=True, dev_tun_visible=True)
        ep.setdefault("info", {}).update(owned_namespace=True, tungetiff_checked=True, nonblocking_checked=True,
                                         hub_unprivileged=True, meter_unprivileged_in_owned_ns=True,
                                         descriptors_released=True)
    checks["a"].update(root_and_service_checked=True, route_device="tun0", route_mtu=1500)
    owners["a"].update(service_route_verified=True, service_route_device="tun0", service_route_mtu=1500)
    doc["meter_provenance"].update(client="a", peer="b", daemon_sha256=HASH, cli_sha256=HASH,
                                    preflight=checks, preflight_cleanup=cleanup.copy())
    route = {"a": dict(service_identity_checked=True, egress_unknown=True, dev="tun0", route_mtu=1500)}
    doc.update(ownership=owners, cleanup=cleanup)
    run.update(ownership=owners, cleanup_verified=True, routes_before=route)
    run["summary"].update(isolation_verified=True, pacing_verified=True, routes_before=route,
                          pacing=run["endpoints"][run["summary"]["sender"]]["meter"]["pacing"])
    return doc, args


def isolated_series(schedule, first_count=None, direction="download"):
    docs = []
    for i, (carrier, rate) in enumerate(schedule):
        doc, args = isolated_transfer(rate, first_count if i == 0 else None, direction)
        run, = doc["runs"]
        ep = run["endpoints"]
        ep["a"]["info"]["carrier"] = carrier
        tx = ep[run["summary"]["sender"]]["meter"]
        rx = ep[run["summary"]["receiver"]]["meter"]
        tx.update(start_monotonic=i * 2, drain_seconds=0.25)
        start = 10 + i * 2
        rx.update(start_monotonic=start, first_byte_monotonic=start + 0.25, eof_monotonic=start + 1.25)
        if carrier == "quic":
            server = ep["b"]["meter"]
            run["quic_samples"] = observed_download()["quic_samples"]
            count = len(run["quic_samples"])
            evidence = dict(observer_same_unprivileged_uid=True, counters_ready_before_meter=True,
                            observer_reaped=True, observer_errors=0, observer_error_classes={},
                            observer_samples=count)
            ep["b"]["info"].update(evidence)
            run["summary"].update(observer_evidence=evidence, quic_sample_count=count,
                                  same_generation_and_lane=True, quic_observed_before_tcp=True,
                                  quic_observed_through_tcp=True)
            server["samples"] = [dict(monotonic=server["start_monotonic"]),
                                 dict(monotonic=server["start_monotonic"] + 1)]
            for sample in run["quic_samples"]:
                sample["monotonic"] += server["start_monotonic"] - 2
                step = sample["quic_transport"]["sampled_us"] // 1000
                sample["quic_transport"].update(udp_rx_payload_bytes=80_000 * step, udp_rx_datagrams=80 * step)
                sample["peer_metrics"].update(swift_recovered=step, swift_duplicates=3 * step)
            if direction == "upload":
                server["samples"][-1]["monotonic"] = rx["eof_monotonic"]
                run["quic_samples"][-2]["monotonic"] += 0.25
        else:
            ep["a"]["info"]["negotiated"]["mode"] = "Direct"
        run["summary"].update(active_carrier=carrier, requested_client_mss=None if carrier == "quic" else 1400,
                              drain_seconds=0.25)
        docs.append(doc)
    return docs, args


def stepped_downloads(first_count=None):
    docs, args = isolated_series([("tcp", 1), ("https", 1), ("https", 2), ("tcp", 2)], first_count)
    for i, doc in enumerate(docs):
        doc["summary"][0]["advance_eligible"] = i > 0 or first_count is None or first_count >= 93_750
    return docs, dict(args, carriers=["tcp", "https"], rates=[1, 2])


class HubWanReverseTests(unittest.TestCase):
    def test_server_observer_requires_matching_identity_coverage_and_cleanup(self):
        for direction in wan.DIRECTIONS:
            for field, value in (("observer_same_unprivileged_uid", False), ("observer_reaped", False),
                                 ("observer_samples", 5), ("observer_errors", 1)):
                docs, args = isolated_series([("tcp", 1), ("quic", 1), ("quic", 1), ("tcp", 1)],
                                             direction=direction)
                docs[1]["runs"][0]["endpoints"]["b"]["info"][field] = value
                args.update(carriers=["tcp", "quic"], reverse_pairs=True)
                with self.subTest(direction=direction, field=field), self.assertRaisesRegex(ValueError, "observer"):
                    wan.rotation(iter(docs), READY, **args)

    def test_paired_upload_uses_client_timing_and_server_receive_counters(self):
        docs, args = isolated_series([("tcp", 1), ("quic", 1), ("quic", 1), ("tcp", 1)],
                                     direction="upload")
        args.update(carriers=["tcp", "quic"], reverse_pairs=True)
        result = wan.rotation(iter(docs), READY, **args)
        row = result["transfers"][1]
        self.assertEqual(row["direction"], "upload")
        self.assertEqual(row["first_payload_ms"], 250)
        self.assertAlmostEqual(row["meter_mbps"], 0.8)
        self.assertNotIn("server_download", row)
        received = row["server_receive"].copy()
        self.assertAlmostEqual(received.pop("observation_seconds"), 1.45)
        self.assertEqual(received, dict(
            udp_rx_payload_bytes=160_000, udp_rx_datagrams=160, swift_recovered=2,
            swift_duplicates=6, received_udp_payload_per_application_byte=1.28))
        docs[2]["runs"][0]["endpoints"]["a"]["meter"]["start_monotonic"] = 3
        with self.assertRaisesRegex(ValueError, "overlapping"):
            wan.rotation(iter(docs), READY, **args)

    def test_upload_requires_receiver_observations_through_eof(self):
        for problem in ("late", "early", "regression", "missing", "direction"):
            docs, args = isolated_series([("tcp", 1), ("quic", 1), ("quic", 1), ("tcp", 1)],
                                         direction="upload")
            args.update(carriers=["tcp", "quic"], reverse_pairs=True)
            run = docs[1]["runs"][0]
            samples = run["endpoints"]["b"]["meter"]["samples"]
            if problem == "late":
                samples[0]["monotonic"] += 0.05
            elif problem == "early":
                samples[-1]["monotonic"] -= 0.05
            elif problem == "regression":
                run["quic_samples"][3]["quic_transport"]["udp_rx_datagrams"] = 0
            elif problem == "missing":
                run["quic_samples"] = []
            else:
                args["directions"] = ["download"]
            with self.subTest(problem=problem), self.assertRaises(ValueError):
                wan.rotation(iter(docs), READY, **args)

    def test_reverse_pair_preserves_positions_and_partial_delivery(self):
        names = ["tcp", "https", "quic"]
        order = names + names[::-1]
        docs, args = isolated_series([(name, 1) for name in order], first_count=50_000)
        args.update(carriers=names, reverse_pairs=True)
        result = wan.rotation(iter(docs), READY, **args)
        self.assertEqual([r["transfers"] for r in result["comparisons"]], [2, 2, 2])
        self.assertEqual([r["full"] for r in result["comparisons"]], [1, 2, 2])
        self.assertEqual([r["carrier"] for r in result["transfers"]], order)
        self.assertEqual([r["position"] for r in result["transfers"]], [1, 2, 3, 1, 2, 3])
        self.assertAlmostEqual(result["transfers"][0]["middle_window"]["mbps"], 0.4)
        for bad in (docs[:-1], docs + docs[-1:], docs[:3] + docs[:3]):
            with self.assertRaises(ValueError):
                wan.rotation(iter(bad), READY, **args)
        tx = docs[3]["runs"][0]["endpoints"]["b"]["meter"]
        tx["start_monotonic"] += 0.25
        with self.assertRaisesRegex(ValueError, "outside sender window"):
            wan.rotation(iter(docs), READY, **args)
        del docs[3]["runs"][0]["quic_samples"]
        with self.assertRaisesRegex(ValueError, "QUIC observations"):
            wan.rotation(iter(docs), READY, **args)

    def test_same_seconds_exclude_initial_burst_and_drain(self):
        rx = dict(receiver_bins_bytes=[250_000] * 6 + [62_500] * 18 + [0] * 9)
        row = dict(full_receiver_seconds=33, offered_mbps=1)
        window = wan.middle_window(rx, row, 30)
        self.assertEqual((window["first_second"], window["last_second"]), (7, 24))
        self.assertAlmostEqual(window["mbps"], 0.5)
        self.assertEqual(window["seconds_below_half_rate"], 0)

    def test_early_eof_is_distinct_from_idle_complete_seconds(self):
        rx = dict(receiver_bins_bytes=[125_000] * 12)
        row = dict(full_receiver_seconds=24, offered_mbps=1)
        window = wan.middle_window(rx, row, 30)
        self.assertAlmostEqual(window["mbps"], 1 / 3)
        self.assertEqual(window["seconds_below_half_rate"], 12)
        row["full_receiver_seconds"] = 23
        early = wan.middle_window(rx, row, 30)
        self.assertIsNone(early["mbps"])
        self.assertIsNone(early["seconds_below_half_rate"])


class HubWanProgressTests(unittest.TestCase):
    def pair(self, direction="upload"):
        docs, args = isolated_series([("tcp", 1), ("https", 1), ("https", 1), ("tcp", 1)], direction=direction)
        args.update(reverse_pairs=True, progress_gaps=True, carriers=["tcp", "https"])
        for doc in docs:
            run, = doc["runs"]
            tx, rx = (run["endpoints"][run["summary"][key]]["meter"] for key in ("sender", "receiver"))
            tx["start_monotonic"] += 1
            run["summary"]["outer"] = {}
            for host, ep in run["endpoints"].items():
                drops = 2 if ep["meter"]["sender"] else 0
                ep["info"].update(initial=dict(tx_dropped=4, rx_dropped=5),
                                  final=dict(tx_dropped=4 + drops, rx_dropped=5))
                run["summary"]["outer"][host] = dict(tun_drop_delta=dict(tx_dropped=drops, rx_dropped=0))
            # Seven bytes of authentication, three retransmitted, five queued.
            tx["samples"] = [
                dict(monotonic=tx["start_monotonic"] + t, phase=phase, application_bytes=n,
                     bytes_sent=n + 10 - queued, bytes_retrans=3, total_retrans=1, notsent_bytes=queued, rtt_us=12345)
                for t, phase, n, queued in [(-0.2, "connect", 0, 0), (-0.1, "auth", 0, 0),
                                          (0.05, "write", 15, 5), (0.10, "write", 15, 5),
                                          (0.15, "write", 15, 5), (0.85, "write", 90_000, 0),
                                          (0.90, "write", 95_000, 0), (0.95, "write", 99_000, 0),
                                          (1.1, "final", 125_000, 0)]]
            # The kernel already has ten payload bytes when the application has read five.
            rx["samples"] = [
                dict(monotonic=rx["first_byte_monotonic"] + t, phase=phase,
                     application_bytes=n, bytes_received=count)
                for t, phase, n, count in [(-0.5, "connect", 0, 0), (-0.3, "auth", 0, 7),
                                          (0.3, "receive", 2, 16), (0.5, "receive", 5, 17),
                                          (0.8, "receive", 90_000, 100_007), (1, "final", 125_000, 125_008)]]
        return docs, args

    def with_outer(self, direction="upload"):
        docs, args = self.pair(direction)
        args["outer_progress"] = True
        for doc in docs:
            run, = doc["runs"]
            sender, receiver = (run["endpoints"][run["summary"][k]] for k in ("sender", "receiver"))
            for ep, offset in ((sender, 1000), (receiver, 80000)):
                m = ep["meter"]
                m["start_epoch"] = offset + m["start_monotonic"]
                for p in m["samples"]:
                    p["epoch"] = offset + p["monotonic"]
            start = sender["meter"]["start_epoch"]
            first = receiver["meter"]["first_byte_epoch"] = 80000 + receiver["meter"]["first_byte_monotonic"]
            sender["outer"] = [dict(epoch=start - 0.2, bytes_acked=1.0)]
            sender["outer"].extend(dict(epoch=start + i / 100, bytes_acked=100001.0) for i in range(2, 100, 4))
            sender["outer"].append(dict(epoch=start + 1.2, bytes_acked=125001.0))
            receiver["outer"] = [dict(epoch=first - 0.5), dict(epoch=first - 0.4, bytes_received=0)]
            receiver["outer"].extend(dict(epoch=first + i / 100, bytes_received=10000 if i < 60 else 34465)
                                     for i in range(0, 101, 5))
            receiver["outer"].append(dict(epoch=first + 1.2, bytes_received=125000))
        return docs, args

    def test_outer_progress_uses_previous_poll_and_strictly_lower_count(self):
        for direction in ("upload", "download"):
            docs, args = self.with_outer(direction)
            for row in wan.rotation(iter(docs), READY, **args)["transfers"]:
                result = row["outer_progress"]
                self.assertEqual(result["final_ack_minus_received_bytes"], 1)
                first, _, middle, _, last = result["windows"]
                self.assertEqual(first["samples"], 5)
                self.assertEqual(first["median_lead_bytes"], 24465)
                # At 0.6 s the count equals the adjusted ACK. The last lower
                # observation at 0.55 s is bounded below by the 0.5 s poll.
                self.assertAlmostEqual(first["median_gap_ms"], 390)
                self.assertEqual(middle["positive_samples"], 2)
                self.assertEqual(last["median_gap_ms"], 0)
                self.assertEqual(last["median_lead_bytes"], 0)

    def test_outer_unbracketed_ack_is_excluded(self):
        docs, args = self.with_outer()
        receiver = docs[0]["runs"][0]["endpoints"]["b"]
        del receiver["outer"][-2]
        result = wan.rotation(iter(docs), READY, **args)["transfers"][0]["outer_progress"]
        self.assertEqual(result["windows"][-1]["unbracketed"], 1)  # sample at 0.98

    def test_outer_checks_clocks_coverage_and_counters(self):
        for case in ("clock", "first", "poll", "counter", "fraction", "missing", "range",
                     "short", "tail", "sparse", "sparse_rx", "uncounted", "final"):
            docs, args = self.with_outer()
            t, r = (docs[0]["runs"][0]["endpoints"][host] for host in ("a", "b"))
            sent, received = t["outer"], r["outer"]
            if case == "clock":
                t["meter"]["samples"][3]["epoch"] += 0.01
            elif case == "first":
                r["meter"]["first_byte_epoch"] -= 1
            elif case == "poll":
                received[3]["epoch"] = received[2]["epoch"]
            elif case == "counter":
                sent[2]["bytes_acked"] -= 1
            elif case == "fraction":
                sent[1]["bytes_acked"] -= 0.5
            elif case == "missing":
                del received[3]["bytes_received"]
            elif case == "range":
                sent[-1]["bytes_acked"] = 2**53
            elif case == "short":
                received[-1]["bytes_received"] -= 1
            elif case == "tail":
                sent[-1]["bytes_acked"] += 65536
            elif case == "sparse":
                del sent[6:10]
            elif case == "sparse_rx":
                del received[6:10]
            elif case == "uncounted":
                del sent[0]
            elif case == "final":
                sent[-1]["epoch"] -= 0.15
            with self.subTest(case=case), self.assertRaises(ValueError):
                wan.rotation(iter(docs), READY, **args)

    def test_outer_progress_is_opt_in(self):
        docs, args = self.with_outer()
        args["outer_progress"] = False
        self.assertNotIn("outer_progress", wan.rotation(iter(docs), READY, **args)["transfers"][0])
        args.update(progress_gaps=False, outer_progress=True)
        with self.assertRaisesRegex(ValueError, "requires inner progress"):
            wan.rotation(iter(docs), READY, **args)

    def test_matching_mark_excludes_queued_bytes_retries_and_unread_data(self):
        for direction in ("upload", "download"):
            docs, args = self.pair(direction)
            for doc in docs:
                run, = doc["runs"]
                rx = run["endpoints"][run["summary"]["receiver"]]["meter"]
                for key in ("first_byte_monotonic", "start_monotonic", "eof_monotonic"):
                    rx[key] += 80000
                for sample in rx["samples"]:
                    sample["monotonic"] += 80000
            for row in wan.rotation(iter(docs), READY, **args)["transfers"]:
                result = row["inner_progress"]
                self.assertEqual(row["tun_drops"]["sender"]["tx_dropped"], 2)
                self.assertEqual(row["tun_drops"]["receiver"]["tx_dropped"], 0)
                self.assertEqual(result["retransmits_after_auth"], 0)
                self.assertEqual(result["retransmitted_bytes_after_auth"], 0)
                self.assertAlmostEqual(result["max_receiver_interval_ms"], 600)
                self.assertAlmostEqual(result["opening"]["median_gap_ms"], 200)
                self.assertEqual(result["opening"]["median_unsent_bytes"], 5)
                self.assertEqual(result["closing"]["median_gap_ms"], 0)
                self.assertEqual(result["closing"]["median_rtt_ms"], 12.345)

    def test_largest_unsent_decrease_separates_new_writes_and_retries(self):
        docs, args = self.pair()
        for doc in docs:
            samples = doc["runs"][0]["endpoints"]["a"]["meter"]["samples"]
            for p in samples[5:]:
                p["bytes_sent"] += 3
                p["bytes_retrans"] += 3
                p["total_retrans"] += 1
        for row in wan.rotation(iter(docs), READY, **args)["transfers"]:
            peak = row["inner_progress"]["largest_unsent_decrease"]
            self.assertAlmostEqual(peak["start_seconds"], 0.15)
            self.assertAlmostEqual(peak["end_seconds"], 0.85)
            self.assertEqual((peak["unsent_before"], peak["unsent_after"], peak["decrease_bytes"]), (5, 0, 5))
            self.assertEqual((peak["written_bytes"], peak["unique_sent_bytes"]), (89985, 89990))
            self.assertEqual((peak["retransmits"], peak["retransmitted_bytes"]), (1, 3))

    def test_equal_decreases_keep_the_earlier_interval(self):
        docs, args = self.pair()
        for doc in docs:
            samples = doc["runs"][0]["endpoints"]["a"]["meter"]["samples"]
            samples[6]["notsent_bytes"] = 5
            samples[6]["bytes_sent"] -= 5
        for row in wan.rotation(iter(docs), READY, **args)["transfers"]:
            peak = row["inner_progress"]["largest_unsent_decrease"]
            self.assertAlmostEqual(peak["start_seconds"], 0.15)

    def test_unsent_decrease_excludes_drain_and_final_samples(self):
        docs, args = self.pair()
        for doc in docs:
            samples = doc["runs"][0]["endpoints"]["a"]["meter"]["samples"]
            for p in samples[5:-1]:
                p["notsent_bytes"] = 10
                p["bytes_sent"] -= 10
            samples.insert(-1, dict(samples[-1], phase="drain", monotonic=samples[-1]["monotonic"] - 0.05))
        for row in wan.rotation(iter(docs), READY, **args)["transfers"]:
            self.assertIsNone(row["inner_progress"]["largest_unsent_decrease"])

    def test_reject_inconsistent_progress(self):
        for host, index, field, value in [
                ("a", 2, "bytes_retrans", 4), ("a", 3, "notsent_bytes", 6), ("a", -1, "bytes_sent", 125_011),
                ("a", 2, "monotonic", 0), ("a", 2, "rtt_us", True), ("a", 2, "phase", "drain"),
                ("b", 2, "phase", "final"), ("b", 2, "bytes_received", 18), ("b", 2, "application_bytes", 12),
                ("b", -1, "bytes_received", 125_007), ("b", -1, "phase", "receive")]:
            docs, args = self.pair()
            docs[0]["runs"][0]["endpoints"][host]["meter"]["samples"][index][field] = value
            with self.subTest(host=host, field=field), self.assertRaises(ValueError):
                wan.rotation(iter(docs), READY, **args)

    def test_device_drops_must_match_raw_counts(self):
        for value in (3, 7, False):
            docs, args = self.pair()
            docs[0]["runs"][0]["endpoints"]["a"]["info"]["final"]["tx_dropped"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                wan.rotation(iter(docs), READY, **args)

    def test_progress_is_opt_in_for_pairs_only(self):
        docs, args = self.pair()
        del docs[0]["runs"][0]["endpoints"]["a"]["meter"]["samples"]
        args["progress_gaps"] = False
        self.assertNotIn("inner_progress", wan.rotation(iter(docs), READY, **args)["transfers"][0])
        args.update(reverse_pairs=False, progress_gaps=True)
        with self.assertRaisesRegex(ValueError, "reverse pairs"):
            wan.rotation(iter(docs), READY, **args)


class HubWanStepTests(unittest.TestCase):
    def test_full_but_slow_may_advance_without_meeting_rate(self):
        docs, args = stepped_downloads()
        run = docs[0]["runs"][0]
        run["endpoints"]["a"]["meter"].update(receiver_seconds=2, receiver_mbps=0.5, eof_monotonic=12.25)
        run["summary"].update(receiver_seconds=2, receiver_mbps=0.5)
        first = wan.rate_steps(iter(docs), READY, **args)["transfers"][0]
        self.assertTrue(first["advance_eligible"])
        self.assertFalse(first["met_rate"])
        for decision in (False, None, 1):
            run["summary"]["advance_eligible"] = decision
            with self.assertRaisesRegex(ValueError, "advancement"):
                wan.rate_steps(iter(docs), READY, **args)

    def test_exact_threshold_continues_and_one_byte_less_stops_only_that_carrier(self):
        docs, args = stepped_downloads(93_750)
        result = wan.rate_steps(iter(docs), READY, **args)
        self.assertEqual(result["stopped_at_mbps"], {})
        first = result["transfers"][0]
        self.assertFalse(first["met_rate"])
        self.assertEqual(first["first_payload_ms"], 250)
        self.assertAlmostEqual(first["meter_mbps"], 0.6)
        docs, args = stepped_downloads(93_749)
        result = wan.rate_steps(iter(docs[:-1]), READY, **args)
        self.assertEqual(result["stopped_at_mbps"], {"tcp": 1})
        self.assertEqual([r["carrier"] for r in result["transfers"]], ["tcp", "https", "https"])
        with self.assertRaises(ValueError):
            wan.rate_steps(iter(docs), READY, **args)

    def test_reject_missing_reordered_retried_or_misconfigured_steps(self):
        docs, args = stepped_downloads()
        for invalid in (docs[:-1], docs[:2] + docs[2:][::-1], docs[:2] + docs[:2]):
            with self.assertRaises(ValueError):
                wan.rate_steps(iter(invalid), READY, **args)
        for changes in (dict(rates=[1, 1]), dict(rates=[2, 1]), dict(directions=["upload"])):
            with self.assertRaises(ValueError):
                wan.rate_steps(iter(docs), READY, **(args | changes))
        docs[-1]["summary"][0]["requested_client_mss"] = 1300
        with self.assertRaisesRegex(ValueError, "carrier profile"):
            wan.rate_steps(iter(docs), READY, **args)

    def test_reject_receiver_clock_mismatch_and_missing_quic_samples(self):
        for field, value in (("start_monotonic", 10.5), ("eof_monotonic", 11.5)):
            docs, args = stepped_downloads()
            docs[0]["runs"][0]["endpoints"]["a"]["meter"][field] = value
            with self.assertRaises(ValueError):
                wan.rate_steps(iter(docs), READY, **args)
        docs, args = stepped_downloads()
        args["carriers"][0] = "quic"
        docs[0]["summary"][0]["active_carrier"] = "quic"
        docs[0]["runs"][0]["endpoints"]["a"]["info"]["carrier"] = "quic"
        with self.assertRaisesRegex(ValueError, "QUIC observations"):
            wan.rate_steps(iter(docs), READY, **args)

    def test_dips_exclude_first_and_partial_seconds_and_include_silent_tail(self):
        rx = dict(start_monotonic=0, first_byte_monotonic=1, eof_monotonic=5.5,
                  receiver_bins_bytes=[10, 62_500, 62_499])
        row = dict(offered_mbps=1, received_bytes=125_009, receiver_seconds=4.5, full_receiver_seconds=4)
        timing = wan.receiver_timing(rx, row)
        self.assertEqual((timing["after_first_seconds"], timing["after_first_below_half_rate"]), (3, 2))
        rx["receiver_bins_bytes"] = [10, 62_500, 62_499, 0, 1]
        self.assertEqual(wan.receiver_timing(rx, row)["after_first_below_half_rate"], 2)


class HubWanIsolationTests(unittest.TestCase):
    def test_route_and_preflight_must_agree_with_actual_service_user(self):
        doc, args = isolated_transfer()
        row, = wan.report(doc, READY, **args)
        self.assertEqual(row["client_route"], dict(device="tun0", mtu=1500, egress_unknown=True))
        for field, change in [("dev", "eth0"), ("route_mtu", 1400), ("egress_unknown", False),
                              ("service_identity_checked", False)]:
            doc, args = isolated_transfer()
            doc["runs"][0]["routes_before"]["a"][field] = change
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "service route"):
                wan.report(doc, READY, **args)

    def test_legacy_cleanup_cannot_replace_isolation_evidence(self):
        doc, args = isolated_transfer()
        del doc["ownership"]
        doc["cleanup"] = receipt(*doc["runs"])["cleanup"]
        with self.assertRaisesRegex(ValueError, "session ownership"):
            wan.report(doc, READY, **args)

    def test_refuse_weak_or_mixed_cleanup_and_failed_setup(self):
        for key in (*wan.OWNED_CLEANUP, "legacy", "preflight", "setup", "meter"):
            doc, args = isolated_transfer()
            if key == "preflight":
                doc["meter_provenance"]["preflight_cleanup"]["units_stopped"] = False
            elif key == "legacy":
                doc["cleanup"].update(dict.fromkeys(wan.CLEANUP, True))
            elif key == "setup":
                doc["summary"][0]["failure_phases"] = {"b": "ready"}
            elif key == "meter":
                doc["summary"][0]["pacing_verified"] = False
            else:
                doc["cleanup"][key] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                wan.report(doc, READY, **args)

    def test_both_hosts_require_unprivileged_processes_and_released_descriptors(self):
        for host in ("a", "b"):
            for field in ("descriptors_released", "hub_unprivileged", "meter_unprivileged_in_owned_ns",
                          "nonblocking_checked", "tungetiff_checked", "owned_namespace"):
                doc, args = isolated_transfer()
                doc["runs"][0]["endpoints"][host]["info"][field] = False
                with self.subTest(field=field, host=host), self.assertRaisesRegex(ValueError, "device or privilege"):
                    wan.report(doc, READY, **args)


def paired_downloads():
    docs = []
    for i, carrier in enumerate(("tcp", "tcp", "https", "https", "https", "https", "tcp", "tcp")):
        mtu = (1375, 1400, 1375, 1400, 1400, 1375, 1400, 1375)[i]
        doc, _ = paced_transfer()
        doc["cleanup"]["control_sockets_removed"] = True
        doc["profile"] = dict(device_mtu=mtu, path_mtu=1400, client_tcp_mss=None, peer_limit_bps=10**8)
        run, = doc["runs"]
        run["routes_before"] = {"a": dict(route_mtu=1200), "b": dict(route_mtu=1500)}
        endpoints = run["endpoints"]
        for ep in endpoints.values():
            ep.setdefault("info", {}).update(initial=dict(mtu=mtu), final=dict(mtu=mtu))
        info = endpoints["a"]["info"]
        info["carrier"] = carrier
        info["negotiated"].update(mode="Direct", device_mtu=mtu, path_mtu=1400, rate_budget_bps=10**8)
        tx = endpoints["b"]["meter"]
        # Change drain and receiver time independently of the order.
        tx.update(start_monotonic=i * 2, drain_seconds=0.1 if mtu == 1375 else 0.25)
        rx = endpoints["a"]["meter"]
        rx.update(receiver_seconds=1 if mtu == 1375 else 1.25, receiver_mbps=1 if mtu == 1375 else 0.8)
        run["summary"].update(active_carrier=carrier, requested_client_mss=None, profile_match=True,
                              routes_before=run["routes_before"], drain_seconds=tx["drain_seconds"],
                              pacing_verified=True, pacing=tx["pacing"], temporary_tun_verified=True,
                              receiver_seconds=rx["receiver_seconds"], receiver_mbps=rx["receiver_mbps"],
                              outer={h: dict(temporary_tun_mtu_before=mtu, temporary_tun_mtu_after=mtu)
                                     for h in endpoints})
        docs.append(doc)
    return docs


def paired_report(docs, **changes):
    args = dict(carriers=["tcp", "https"], rates=[1], seconds=1, directions=["download"], mtus=[1375, 1400])
    return wan.mtu_pairs(iter(docs), READY, client="a", peer="b", **(args | changes))


class HubWanPairTests(unittest.TestCase):
    def test_deltas_are_small_minus_large_in_both_orders(self):
        result = paired_report(paired_downloads())
        self.assertEqual([(p["carrier"], p["round"], p["first_mtu"]) for p in result["pairs"]],
                         [("tcp", 1, 1375), ("https", 1, 1375), ("https", 2, 1400), ("tcp", 2, 1400)])
        for pair in result["pairs"]:
            self.assertAlmostEqual(pair["delta_mbps"], 0.2)
            self.assertAlmostEqual(pair["delta_drain_ms"], -150)

    def test_pair_requires_complete_schedule_and_unique_legs(self):
        docs = paired_downloads()
        for changes in (dict(mtus=[1400, 1375]), dict(mtus=[1400, 1400]), dict(directions=["upload"]),
                        dict(carriers=["tcp", "tcp"]), dict(rates=[1, 2])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                paired_report(docs, **changes)
        for invalid in (docs[:-1], docs + docs[:1], docs[:4] + docs[3:4] + docs[5:], docs[1:] + docs[:1]):
            with self.assertRaises(ValueError):
                paired_report(invalid)

    def test_pair_rejects_null_profile_and_noninteger_sizes(self):
        docs = paired_downloads()
        profile = docs[0]["profile"]
        for value in (None, [], profile | {"device_mtu": 1375.0}, profile | {"path_mtu": 1400.0}):
            docs[0]["profile"] = value
            with self.subTest(profile=value), self.assertRaises(ValueError):
                paired_report(docs)
        docs[0]["profile"] = profile
        docs[0]["runs"][0]["endpoints"]["a"]["info"]["initial"]["mtu"] = 1375.0
        with self.assertRaisesRegex(ValueError, "observed MTU"):
            paired_report(docs)

    def test_pair_requires_pacing_and_control_cleanup(self):
        for flag in ("control_sockets_removed", "pacing_verified"):
            docs = paired_downloads()
            if flag == "control_sockets_removed":
                docs[2]["cleanup"][flag] = False
            else:
                docs[2]["summary"][0][flag] = False
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "paced session"):
                paired_report(docs)

    def test_pair_checks_actual_devices_route_and_profile(self):
        for host in ("a", "b"):
            docs = paired_downloads()
            docs[-1]["runs"][0]["endpoints"][host]["info"]["final"]["mtu"] = 1400
            with self.assertRaisesRegex(ValueError, "temporary TUN MTU"):
                paired_report(docs)
        docs = paired_downloads()
        docs[3]["summary"][0]["routes_before"]["a"]["route_mtu"] = 1300
        with self.assertRaisesRegex(ValueError, "route MTU"):
            paired_report(docs)
        docs = paired_downloads()
        docs[1]["summary"][0]["negotiated"]["compression"] = "different"
        with self.assertRaisesRegex(ValueError, "settings changed"):
            paired_report(docs)
        docs = paired_downloads()
        docs[4]["profile"]["peer_limit_bps"] = 10**7
        with self.assertRaisesRegex(ValueError, "MTU profile"):
            paired_report(docs)


class HubWanPacingTests(unittest.TestCase):
    def test_actual_targets_leave_a_full_last_block(self):
        for target, first in [(7_500_000, 224), (100_000_000, 256), (118_750_000, 2864),
                              (200_000_000, 512), (8192, 4096)]:
            with self.subTest(target=target):
                self.assertEqual(pacing.write_slice(target, 4096), slice(4096 - first, 4096))
                self.assertEqual((target - first) % 4096, 0)
                self.assertEqual(pacing.write_slice(4096, 4096), slice(0, 4096))

    def test_short_writes_and_allowance_preserve_the_unsent_suffix(self):
        block = bytes(range(256)) * 16
        expected = block[-37:] + block * 2
        sent = bytearray()
        for allowance, accepted in [(0, 0), (20, 0), (20, 13), (5000, 24), (4096, 53), (9, 7),
                                    (4096, 4036), (4096, 4096)]:
            payload = block[pacing.write_slice(len(expected) - len(sent), allowance)]
            self.assertLessEqual(len(payload), min(4096, allowance))
            self.assertGreaterEqual(len(payload), accepted)
            sent.extend(payload[:accepted])
        self.assertEqual(sent, expected)
        self.assertEqual(block[pacing.write_slice(0, 4096)], b"")
        for args in ((-1, 1), (1, -1), (1, True), (1.5, 1)):
            with self.assertRaises(ValueError):
                pacing.write_slice(*args)

    def test_pacing_requires_verified_matching_meter_provenance(self):
        doc, args = paced_transfer()
        source = doc["meter_provenance"]
        run, = doc["runs"]
        row, = wan.report(doc, READY, **args)
        self.assertEqual(row["pacing"]["remaining_window_us"], 30_000)
        self.assertEqual(row["pacing"]["meter_sha256"], source["meter_sha256"])
        for changes in (dict(meter_verified_on_both_hosts=False), dict(meter_provenance=None),
                        dict(meter_provenance=source | {"window_seconds": 2}),
                        dict(meter_provenance=source | {"helper_sha256": "d" * 64})):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                wan.report(doc | changes, READY, **args)
        with self.assertRaisesRegex(ValueError, "unverified pacing meter"):
            wan.report(receipt(run), READY, **args)
        with self.assertRaisesRegex(ValueError, "pacing profile changed"):
            wan.report(dict(receipt(leg("download", 1)), meter_provenance=source,
                            meter_verified_on_both_hosts=True), READY, **args)

    def test_first_request_call_count_allowance_and_deadline(self):
        doc, args = paced_transfer()
        tx = doc["runs"][0]["endpoints"]["b"]["meter"]
        for key, value in [("last_send_start_seconds", 1), ("last_send_start_seconds", 0.5),
                           ("first_request_bytes", 4096), ("block_bytes", 4095),
                           ("schedule", "other"), ("helper_sha256", "bad")]:
            with self.subTest(field=key, value=value), self.assertRaises(ValueError):
                wan.sender_pacing(dict(tx, pacing=tx["pacing"] | {key: value}), 125_000, 1)
        tx["send_calls"] = 30
        with self.assertRaisesRegex(ValueError, "inconsistent sender writes"):
            wan.report(doc, READY, **args)

    def test_rotation_rejects_mixed_pacing_evidence(self):
        doc, _ = paced_transfer()
        run, = doc["runs"]
        docs = rotating_legs()
        run["summary"].update(requested_client_mss=None, drain_seconds=0.25)
        run["endpoints"]["b"]["meter"].update(start_monotonic=2, drain_seconds=0.25)
        docs[1] = doc
        with self.assertRaisesRegex(ValueError, "pacing profile changed"):
            compare(docs)


class HubWanReportTests(unittest.TestCase):
    def test_rotation_preserves_verified_partial_and_position(self):
        result = compare(rotating_legs())
        self.assertEqual([(r["round"], r["position"], r["carrier"]) for r in result["transfers"]],
                         [(1, 1, "tcp"), (1, 2, "quic"), (2, 1, "quic"), (2, 2, "tcp")])
        tcp, quic = result["comparisons"]
        self.assertEqual((tcp["full"], tcp["seconds_below_half_rate"], tcp["full_receiver_seconds"]),
                         (1, 1, 2))
        self.assertAlmostEqual(tcp["median_mbps"], 0.7)
        self.assertEqual(quic["full"], 2)

    def test_rotation_rejects_unbalanced_overlapping_and_reordered_runs(self):
        a, b, c, d = rotating_legs()
        for docs in ([a, b, c], [a, b, c, d, a], [a, b, d, c], [a, b, b, d], [a, c, b, d]):
            with self.assertRaises(ValueError):
                compare(docs)
        c["runs"][0]["endpoints"]["b"]["meter"]["start_monotonic"] = 3.1
        with self.assertRaisesRegex(ValueError, "overlapping"):
            compare([a, b, c, d])
        c["runs"][0]["endpoints"]["b"]["meter"]["start_monotonic"] = 1e300
        with self.assertRaisesRegex(ValueError, "sender interval"):
            compare([a, b, c, d])

    def test_rotation_rejects_schedule_or_profile_changes(self):
        for options in (dict(carriers=["tcp", "tcp"]), dict(carriers=["tcp"]), dict(rates=[1, 2]),
                        dict(directions=["upload"]), dict(carriers=list(range(12)))):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "rotation"):
                compare(rotating_legs(), **options)
        for field, value in (("requested_client_mss", 1400), ("negotiated", {"mode": "Legacy"})):
            docs = rotating_legs()
            docs[-1]["summary"][0][field] = value
            if field == "negotiated":
                docs[-1]["runs"][0]["endpoints"]["a"]["info"]["negotiated"] = value
            with self.assertRaisesRegex(ValueError, "profile changed"):
                compare(docs)
        docs = rotating_legs()
        docs[2]["cleanup"]["test_listener_absent"] = False
        with self.assertRaisesRegex(ValueError, "cleanup"):
            compare(docs)
        docs = rotating_legs()
        for field in ("baseline_sha256", "after_sha256"):
            docs[2]["cleanup"][field]["a"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            compare(docs)

    def test_flat_source_span_uses_lane_clock_and_separates_ack_progress(self):
        run = recovery_download()
        _, row = check(receipt(leg("upload", 1), run))
        cost = row["server_download"]
        self.assertEqual(cost["swift_recovery"]["ack_advance"], 6)
        self.assertNotIn("longest_fixed_ack_span", cost)
        span = cost["longest_retry_span"]
        self.assertEqual(span, dict(start_us=1000, end_us=3000, duration_us=2000,
                                    sources=90, repairs=12, retries=2,
                                    swift_recovery=dict(start_ack_base=3, end_ack_base=9,
                                                        feedback_reports=8, head_requests=4,
                                                        head_retry_batches=2, last_requested_head=9,
                                                        tail_repairs=2)))
        for sample in run["quic_samples"]:
            del sample["quic_transport"]["swift_recovery"]
        _, old = check(receipt(leg("upload", 1), run))
        del span["swift_recovery"]
        self.assertEqual(old["server_download"]["longest_retry_span"], span)

    def test_tail_probes_with_no_new_feedback_are_visible_without_retransmissions(self):
        run = recovery_download()
        for sample in run["quic_samples"][1:]:
            sample["peer_metrics"]["swift_retransmits"] = 1
            sample["quic_transport"]["swift_recovery"].update(
                ack_base=4, feedback_reports=4, head_requests=2, head_retry_batches=1, last_requested_head=3)
        _, row = check(receipt(leg("upload", 1), run))
        cost = row["server_download"]
        self.assertNotIn("longest_retry_span", cost)
        span = cost["longest_fixed_ack_span"]
        self.assertEqual(span["duration_us"], 2000)
        self.assertEqual(span["swift_recovery"]["feedback_reports"], 0)
        self.assertEqual(span["swift_recovery"]["tail_repairs"], 2)
        self.assertEqual(span["swift_recovery"]["end_ack_base"], 4)

    def test_recovery_rejects_invalid_counter_and_gauge_transitions(self):
        for index, field, value in [(2, "rto_us", 20000), (3, "ack_base", 2),
                                    (3, "head_requests", 8), (3, "head_retry_batches", 4),
                                    (3, "last_requested_head", None), (3, "last_requested_head", 2),
                                    (3, "tail_repairs", 99), (3, "probe_at_us", True),
                                    (3, "feedback_reports", -1), (3, "rto_us", 0)]:
            run = recovery_download()
            run["quic_samples"][index]["quic_transport"]["swift_recovery"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                check(receipt(leg("upload", 1), run))
        for field in ("swift_recovery", "head_requests"):
            run = recovery_download()
            transport = run["quic_samples"][3]["quic_transport"]
            node = transport if field == "swift_recovery" else transport["swift_recovery"]
            del node[field]
            with self.assertRaises(ValueError):
                check(receipt(leg("upload", 1), run))


    def test_recovery_requires_reports_for_ack_progress_and_counts_only_actual_repairs(self):
        for change in (dict(feedback_reports=4, head_requests=2, head_retry_batches=1,
                            last_requested_head=3), dict(tail_repairs=8),
                       dict(head_requests=2, head_retry_batches=1)):
            run = recovery_download()
            run["quic_samples"][3]["quic_transport"]["swift_recovery"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(receipt(leg("upload", 1), run))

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
        self.assertEqual((row["seconds_below_half_rate"], row["full_receiver_seconds"]), (1, 2))

    def test_half_rate_is_strict_and_includes_the_first_second(self):
        doc = receipt(leg("upload", 1, seconds=2.1), leg("download", 1))
        bins = [62_499, 62_500, 1]
        doc["runs"][0]["endpoints"]["b"]["meter"]["receiver_bins_bytes"] = bins
        doc["summary"][0]["receiver_bins_bytes"] = bins
        row = check(doc)[0]
        self.assertEqual((row["seconds_below_half_rate"], row["full_receiver_seconds"]), (1, 2))

    def test_only_complete_receiver_seconds_count_for_minimum(self):
        doc = receipt(leg("upload", 1, seconds=1.1), leg("download", 1, seconds=0.95))
        doc["runs"][0]["endpoints"]["b"]["meter"]["receiver_bins_bytes"] = [120000, 5000]
        doc["summary"][0]["receiver_bins_bytes"] = [120000, 5000]
        up, down = check(doc)
        self.assertAlmostEqual(up["slowest_full_second_mbps"], 0.96)
        self.assertIsNone(down["slowest_full_second_mbps"])
        self.assertEqual((down["seconds_below_half_rate"], down["full_receiver_seconds"]), (0, 0))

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
