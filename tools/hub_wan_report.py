#!/usr/bin/env python3
"""Check flat, two-endpoint Hub WAN receipts and report receiver goodput offline."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import median

if __package__:
    from . import hub_wan_pacing as pacing
    from . import hub_wan_progress as progress
    from . import native_throughput_analysis as audit
else:
    import hub_wan_pacing as pacing
    import hub_wan_progress as progress
    import native_throughput_analysis as audit


CLEANUP = ("test_units_inactive", "test_listener_absent", "temporary_tun_and_files_removed",
           "main_ipv4_route_digests_unchanged", "link_mtu_and_qdisc_digests_unchanged",
           "production_l2t_jp2_pid_and_activation_unchanged")
OWNED_CLEANUP = ("units_stopped", "temporary_files_and_credentials_removed", "temporary_tun_released",
                 "listener_absent", "links_routes_rules_qdiscs_and_service_baselines_match")
DIRECTIONS = ("upload", "download")
METER_HASHES = ("helper_sha256", "meter_sha256", "worker_sha256")


def check_deployment(doc, ready, client, peer):
    audit.require(client != peer and doc["client"] == client and doc["peer"] == peer,
                  "unexpected endpoints")
    expected = {key: ready["new"][key]["sha256"] for key in ("l2tunneld", "l2tunnelctl")}
    audit.require(doc["verified_on_both_hosts"] is True and doc["sha256"] == expected
                  and all(audit.HEX.fullmatch(h) for h in expected.values()), "release mismatch")
    cleanup = doc["cleanup"]
    if "ownership" in doc or any(k in cleanup for k in OWNED_CLEANUP):
        audit.require(not any(k in cleanup for k in CLEANUP), "mixed cleanup records")
        check_owned_session(doc, client, peer)
    else:
        audit.require(all(cleanup[k] is True for k in CLEANUP), "incomplete cleanup")
    before = cleanup["baseline_sha256"]
    audit.require(set(before) == {client, peer} and before == cleanup["after_sha256"]
                  and all(audit.HEX.fullmatch(h) for h in before.values()), "host state changed")


def check_owned_session(doc, client, peer):
    """Verify isolated inner devices and the unprivileged outer socket identities."""
    source = doc.get("meter_provenance")
    owners = doc.get("ownership")
    audit.require(isinstance(source, dict) and isinstance(owners, dict) and set(owners) == {client, peer}
                  and source["client"] == client and source["peer"] == peer
                  and source["daemon_sha256"] == doc["sha256"]["l2tunneld"]
                  and source["cli_sha256"] == doc["sha256"]["l2tunnelctl"],
                  "unverified isolated deployment")
    before = doc["cleanup"]["baseline_sha256"]
    for record in (source["preflight_cleanup"], doc["cleanup"]):
        audit.require(isinstance(record, dict) and all(record.get(k) is True for k in OWNED_CLEANUP)
                      and record["baseline_sha256"] == record["after_sha256"] == before,
                      "incomplete namespace cleanup")
    run, = doc["runs"]
    summary = run["summary"]
    audit.require(run["cleanup_verified"] is True and run["ownership"] == owners
                  and summary.get("isolation_verified") is True and not summary.get("failure_phases"),
                  "unverified isolated session")
    for host in (client, peer):
        preflight = source["preflight"][host]
        info = run["endpoints"][host]["info"]
        audit.require(all(isinstance(v, dict) for v in (preflight, owners[host], info))
                      and all(preflight.get(k) is True for k in
                              ("ok", "dynamic_users_distinct", "tungetiff_and_fdinfo", "unprivileged_daemon_tun_stdin",
                               "unprivileged_meter_namespace", "no_capabilities", "dev_tun_visible"))
                      and all(owners[host].get(k) is True for k in
                              ("leases_distinct", "ownership_verified", "unprivileged_exec"))
                      and all(info.get(k) is True for k in
                              ("owned_namespace", "tungetiff_checked", "nonblocking_checked", "hub_unprivileged",
                               "meter_unprivileged_in_owned_ns", "descriptors_released")),
                      "incomplete device or privilege checks")
    route = run["routes_before"][client]
    preflight = source["preflight"][client]
    owner = owners[client]
    audit.require(run["routes_before"] == summary["routes_before"]
                  and preflight["root_and_service_checked"] is True and owner["service_route_verified"] is True
                  and route["service_identity_checked"] is True and route["egress_unknown"] is True
                  and isinstance(route["dev"], str) and route["dev"]
                  and route["dev"] == owner["service_route_device"] == preflight["route_device"]
                  and 0 < audit.integer(route["route_mtu"], "route MTU", 65535)
                  and route["route_mtu"] == owner["service_route_mtu"] == preflight["route_mtu"],
                  "inconsistent service route")


def meter(endpoint, summary, role, target):
    data = endpoint["meter"]
    audit.require(data["sender"] is (role == "sender") and data["authenticated"] is True,
                  "incorrect or unauthenticated meter")
    count = audit.integer(data["bytes"], role, target)
    audit.require(count > 0 and audit.integer(data["target"], "meter target") == target
                  and audit.integer(summary[role + "_bytes"], role) == count, "byte count mismatch")
    elapsed = audit.number(data[role + "_seconds"], role)
    audit.require(0 < elapsed <= 3600, "invalid measurement duration")
    audit.same_number(summary[role + "_seconds"], elapsed, role + " time")
    bins = data[role + "_bins_bytes"]
    audit.require(isinstance(bins, list) and 0 < len(bins) <= math.floor(elapsed) + 1
                  and sum(audit.integer(n, "bin", count) for n in bins) == count
                  and bins == summary[role + "_bins_bytes"], "inconsistent per-second counts")
    digest = data["payload_sha256"]
    audit.require(audit.HEX.fullmatch(digest) and digest == summary[role + "_sha256"],
                  "payload digest mismatch")
    return data


SWIFT_COUNTERS = ("ack_base", "feedback_reports", "head_requests", "head_retry_batches", "tail_repairs")


def recovery_sample(transport, counters):
    """Separate monotone Swift counters from gauges that may move in either direction."""
    if "swift_recovery" not in transport:
        return None
    recovery = transport["swift_recovery"]
    gauges = ("rto_us", "probe_at_us", "last_requested_head")
    audit.require(isinstance(recovery, dict) and all(k in recovery for k in SWIFT_COUNTERS + gauges),
                  "incomplete Swift observation")
    values = {k: audit.integer(recovery[k], k, 2**64 - 1) for k in SWIFT_COUNTERS}
    audit.require(values["head_retry_batches"] <= values["head_requests"] <= values["feedback_reports"]
                  and values["ack_base"] <= counters["swift_sources"]
                  and values["tail_repairs"] <= counters["swift_repairs"], "inconsistent Swift counters")
    audit.require(audit.integer(recovery["rto_us"], "Swift retry timeout", 60_000_000) > 0,
                  "zero Swift retry timeout")
    if recovery["probe_at_us"] is not None:
        audit.integer(recovery["probe_at_us"], "Swift probe", 2**64 - 1)
    head = recovery["last_requested_head"]
    audit.require((head is None) == (values["head_requests"] == 0), "missing or unexpected Swift head")
    if head is not None:
        audit.require(audit.integer(head, "Swift head", 2**64 - 1) <= values["ack_base"]
                      and head < counters["swift_sources"], "invalid Swift head")
    return {**values, **{k: recovery[k] for k in gauges}}


def validate_recovery_step(old, new, prior, counters):
    audit.require((new is None) == (old is None), "Swift observation coverage changed")
    if new is None:
        return
    delta = {k: new[k] - old[k] for k in SWIFT_COUNTERS}
    audit.require(min(delta.values()) >= 0, "Swift counter regressed")
    reports = delta["feedback_reports"]
    requests = delta["head_requests"]
    audit.require(delta["head_retry_batches"] <= requests <= reports
                  and (reports or not delta["ack_base"])
                  and delta["tail_repairs"] <= counters["swift_repairs"] - prior["swift_repairs"],
                  "invalid Swift counter progression")
    head = new["last_requested_head"]
    if requests:
        audit.require(head >= old["ack_base"], "requested an already retired Swift head")
    else:
        audit.require(head == old["last_requested_head"], "Swift head changed without request")


def track_recovery(begin, longest, sample, *, fixed_ack):
    """Track flat source counts. With a fixed ACK include probe-only intervals too."""
    _, last, new = sample
    if begin is None:
        return sample, longest
    _, first, old = begin
    if first["swift_sources"] != last["swift_sources"] or (fixed_ack and old["ack_base"] != new["ack_base"]):
        return sample, longest
    retry = last["swift_retransmits"] > first["swift_retransmits"]
    probe = fixed_ack and new["tail_repairs"] > old["tail_repairs"]
    elapsed = last["sampled_us"] - first["sampled_us"]
    if not (retry or probe) or (longest and elapsed <= longest["duration_us"]):
        return begin, longest
    span = dict(start_us=first["sampled_us"], end_us=last["sampled_us"],
                duration_us=elapsed,
                sources=last["swift_sources"], repairs=last["swift_repairs"] - first["swift_repairs"],
                retries=last["swift_retransmits"] - first["swift_retransmits"])
    if new is not None:
        span["swift_recovery"] = dict(
            **{k: new[k] - old[k] for k in SWIFT_COUNTERS if k != "ack_base"},
            start_ack_base=old["ack_base"], end_ack_base=new["ack_base"],
            last_requested_head=new["last_requested_head"])
    return begin, span


def check_owned_observer(run, peer, count):
    """Bind the observer's identity, coverage and cleanup to the server endpoint."""
    summary = run["summary"]
    info = run["endpoints"][peer]["info"]
    evidence = summary.get("observer_evidence")
    audit.require(isinstance(evidence, dict)
                  and all(info.get(k) is True and evidence.get(k) is True for k in
                          ("observer_same_unprivileged_uid", "counters_ready_before_meter", "observer_reaped"))
                  and all(audit.integer(v.get("observer_errors"), "observer errors") == 0
                          and v.get("observer_error_classes") == {}
                          and audit.integer(v.get("observer_samples"), "observer samples") == count
                          for v in (info, evidence))
                  and audit.integer(summary.get("quic_sample_count"), "QUIC sample count") == count
                  and all(summary.get(k) is True for k in
                          ("same_generation_and_lane", "quic_observed_before_tcp", "quic_observed_through_tcp")),
                  "inconsistent QUIC observer evidence")


def server_quic_observations(run, peer, received):
    """Use the server's clock and only the counters for the measured direction."""
    download = run["direction"] == "download"
    if download:
        transport_fields = ("sampled_us", "udp_tx_payload_bytes", "sent_quic_packets", "lost_quic_packets")
        peer_fields = ("swift_sources", "swift_repairs", "swift_retransmits")
    else:
        transport_fields = ("sampled_us", "udp_rx_payload_bytes", "udp_rx_datagrams")
        peer_fields = ("swift_recovered", "swift_duplicates")
    samples = run["quic_samples"]
    tcp = run["endpoints"][peer]["meter"]["samples"]
    audit.require(isinstance(samples, list) and isinstance(tcp, list)
                  and len(samples) >= 2 and len(tcp) >= 2, "missing QUIC observations")
    if "ownership" in run:
        check_owned_observer(run, peer, len(samples))
    start = audit.number(tcp[0]["monotonic"], "TCP start")
    end = audit.number(tcp[-1]["monotonic"], "TCP end")
    audit.require(start < end, "invalid TCP interval")
    # Match the controller's 200 ms observation margin at each end.
    first = last = previous = identity = None
    retry_start = longest_retry = stalled_start = longest_stall = None
    for sample in samples:
        when = audit.number(sample["monotonic"], "observation time")
        transport = sample["quic_transport"]
        metrics = sample["peer_metrics"]
        key = (audit.integer(sample["generation"], "generation"), audit.integer(sample["lane_id"], "lane"),
               audit.integer(metrics["record_epoch"], "epoch"))
        audit.require(identity is None or identity == key, "QUIC lane or record epoch changed")
        identity = key
        counters = {name: audit.integer(transport[name], name, 2**64 - 1) for name in transport_fields}
        for name in peer_fields:
            counters[name] = audit.integer(metrics[name], name, 2**64 - 1)
        recovery = recovery_sample(transport, counters) if download else None
        if previous is not None:
            stamp, prior, old = previous
            validate_recovery_step(old, recovery, prior, counters)
            audit.require(when > stamp and all(counters[k] >= prior[k] for k in counters),
                          "QUIC clock or counter regressed")
            audit.require(counters["sampled_us"] != prior["sampled_us"] or (counters == prior and recovery == old),
                          "inconsistent repeated sample")
        previous = (when, counters, recovery)
        if start - 0.2 <= when <= end + 0.2:
            if first is None:
                first = previous
            last = previous
            if download:
                retry_start, longest_retry = track_recovery(retry_start, longest_retry, last, fixed_ack=False)
            if recovery is not None:
                stalled_start, longest_stall = track_recovery(stalled_start, longest_stall, last, fixed_ack=True)
    audit.require(first and first[0] <= start and last[0] >= end
                  and first[1]["sampled_us"] < last[1]["sampled_us"],
                  "incomplete QUIC counter window")
    delta = {k: last[1][k] - first[1][k] for k in first[1] if k != "sampled_us"}
    if not download:
        audit.require(received > 0 and delta["udp_rx_payload_bytes"] and delta["udp_rx_datagrams"],
                      "missing QUIC receive traffic")
        return dict(delta, observation_seconds=last[0] - first[0],
                    received_udp_payload_per_application_byte=delta["udp_rx_payload_bytes"] / received)
    audit.require(received > 0 and delta["udp_tx_payload_bytes"] and delta["sent_quic_packets"],
                  "missing download traffic")
    if longest_retry is not None:
        delta["longest_retry_span"] = longest_retry
    if longest_stall is not None:
        delta["longest_fixed_ack_span"] = longest_stall
    if first[2] is not None:
        delta["swift_recovery"] = {
            ("ack_advance" if k == "ack_base" else k): last[2][k] - first[2][k] for k in SWIFT_COUNTERS
        }
    return dict(delta, observation_seconds=last[0] - first[0],
                udp_payload_per_application_byte=delta["udp_tx_payload_bytes"] / received)


def sender_pacing(tx, rate, seconds):
    """Check the reported write boundaries without assuming full socket writes."""
    data = tx["pacing"]
    block = pacing.BLOCK_BYTES
    audit.require(isinstance(data, dict) and data.get("schedule") == "remainder_first"
                  and audit.integer(data.get("block_bytes"), "block bytes") == block
                  and isinstance(data.get("helper_sha256"), str) and audit.HEX.fullmatch(data["helper_sha256"]),
                  "invalid sender pacing profile")
    first = audit.integer(data.get("first_request_bytes"), "first request", block)
    initial = pacing.write_slice(tx["target"], block)
    calls = audit.integer(tx["send_calls"], "send calls", tx["bytes"])
    audit.require(first == initial.stop - initial.start and calls > 0
                  and tx["bytes"] <= first + (calls - 1) * block, "inconsistent sender writes")
    last = audit.number(data.get("last_send_start_seconds"), "last send start")
    audit.require(last < seconds and last <= tx["sender_seconds"], "send outside sender window")
    audit.require(tx["bytes"] <= int(last * rate) + block, "sender exceeded pacing allowance")
    return dict(schedule=data["schedule"], helper_sha256=data["helper_sha256"], block_bytes=block,
                first_request_bytes=first, send_calls=calls, last_send_start_seconds=last,
                remaining_window_us=round((seconds - last) * 1_000_000, 3))


def transfer(run, summary, client, peer, seconds):
    direction = run["direction"]
    audit.require(direction in DIRECTIONS and direction == summary["direction"]
                  and run["case"] == summary["case"] and run["summary"] == summary,
                  "run and summary disagree")
    source, dest = (client, peer) if direction == "upload" else (peer, client)
    audit.require((summary["sender"], summary["receiver"]) == (source, dest), "reversed endpoints")
    endpoints = run["endpoints"]
    info = endpoints[client]["info"]
    carrier = summary["active_carrier"]
    negotiated = info["negotiated"]
    audit.require(info["carrier"] == carrier == summary.get("requested_carrier", carrier)
                  and summary.get("profile_match", True) is True and negotiated == summary["negotiated"]
                  and isinstance(negotiated["mode"], str) and negotiated["mode"]
                  and summary["hub_established"] is True,
                  "carrier or negotiation mismatch")
    offered = audit.integer(summary["offered_mbps"], "offered Mbps", 100_000)
    target = offered * seconds * 125_000
    audit.require(offered > 0 and audit.integer(summary["target_bytes"], "target") == target,
                  "offered rate and target disagree")
    audit.require(all(summary[k] is True for k in ("verified_clean", "receipt_verified",
                                                  "receiver_eof", "meter_authenticated"))
                  and not summary["errors"], "unverified transfer")
    tx = meter(endpoints[source], summary, "sender", target)
    rx = meter(endpoints[dest], summary, "receiver", target)
    audit.require(tx["verified_receipt"] is True and rx["eof"] is True
                  and tx["bytes"] == rx["bytes"] and tx["payload_sha256"] == rx["payload_sha256"],
                  "unconfirmed delivery")
    rate = rx["bytes"] * 8e-6 / rx["receiver_seconds"]
    audit.same_number(rx["receiver_mbps"], rate, "receiver Mbps")
    audit.same_number(summary["receiver_mbps"], rate, "summary Mbps")
    full = rx["bytes"] == target
    met = full and rx["bytes"] * 8 >= 900_000 * offered * rx["receiver_seconds"]
    audit.require(summary["passed"] is full, "incorrect target completion")
    # Bins start at first payload. Empty trailing seconds before EOF may be omitted.
    whole = math.floor(rx["receiver_seconds"])
    bins = rx["receiver_bins_bytes"][:whole]
    bins.extend([0] * (whole - len(bins)))
    row = dict(case=run["case"], direction=direction, carrier=carrier, mode=negotiated["mode"],
               offered_mbps=offered, received_bytes=rx["bytes"], target_bytes=target,
               receiver_seconds=rx["receiver_seconds"], receiver_mbps=rate, full=full,
               full_receiver_seconds=whole,
               seconds_below_half_rate=sum(n * 16 < offered * 1_000_000 for n in bins),
               slowest_full_second_mbps=min(bins) * 8e-6 if whole else None,
               met_rate=met)
    if "ownership" in run:
        audit.require(summary.get("pacing_verified") is True and "pacing" in tx
                      and summary["pacing"] == tx["pacing"], "missing isolated pacing evidence")
        route = run["routes_before"][client]
        row["client_route"] = dict(device=route["dev"], mtu=route["route_mtu"], egress_unknown=True)
    if "pacing" in tx:
        row["pacing"] = sender_pacing(tx, offered * 125_000, seconds)
    return row


def report(doc, ready, *, client, peer, carriers, rates, seconds, directions=DIRECTIONS, stepped=False):
    """Require each requested direction through the first missed rate or the final step."""
    check_deployment(doc, ready, client, peer)
    audit.require(0 < audit.integer(seconds, "seconds", 3600) and carriers and rates
                  and len(carriers) == len(set(carriers)) and list(rates) == sorted(set(rates))
                  and all(0 < audit.integer(rate, "Mbps", 100_000) for rate in rates),
                  "invalid carrier or rate schedule")
    audit.require(directions and len(set(directions)) == len(directions)
                  and set(directions).issubset(DIRECTIONS), "invalid direction schedule")
    runs = doc["runs"]
    audit.require(isinstance(runs, list) and 0 < len(runs) <= 128
                  and len(runs) == len(doc["summary"]), "missing or excessive runs")
    pending = {(c, direction): 0 for c in carriers for direction in directions}
    rows = []
    seen = set()
    for run, summary in zip(runs, doc["summary"], strict=True):
        case = run["case"]
        audit.require(isinstance(case, str) and case and case not in seen, "duplicate or empty case")
        seen.add(case)
        audit.require(("ownership" in doc) == ("ownership" in run) == ("isolation_verified" in summary),
                      "inconsistent session ownership")
        row = transfer(run, summary, client, peer, seconds)
        if "quic_samples" in run and (row["direction"] == "download" or run["quic_samples"] != []):
            audit.require(row["carrier"] == "quic", "unexpected QUIC observations")
            field = "server_download" if row["direction"] == "download" else "server_receive"
            row[field] = server_quic_observations(run, peer, row["received_bytes"])
        key = row["carrier"], row["direction"]
        index = pending.pop(key, None)
        audit.require(index is not None and rates[index] == row["offered_mbps"],
                      "unexpected rate, carrier or retry")
        if stepped:
            # Fresh-session steps use a byte safety cutoff independent of goodput.
            eligible = row["received_bytes"] * 4 >= row["target_bytes"] * 3
            audit.require(summary.get("advance_eligible") is eligible, "incorrect step advancement decision")
            row["advance_eligible"] = eligible
        else:
            eligible = row["met_rate"]
            # A fixed-rate comparison has no advancement decision.
            decision = summary.get("advance_eligible", eligible)
            audit.require(decision is eligible or (len(rates) == 1 and decision is None),
                          "incorrect advancement decision")
        if eligible and index + 1 < len(rates):
            pending[key] = index + 1
        rows.append(row)
    audit.require(not pending, "missing scheduled transfers")
    total = sum(row["received_bytes"] for row in rows)
    for field in ("application_bytes_written", "application_bytes_received"):
        audit.require(audit.integer(doc[field], field) == total, "aggregate byte count mismatch")
    verify_meter(doc, rows, seconds)
    return rows


def verify_meter(doc, rows, seconds):
    """Bind the per-transfer sizing evidence to the controller's staged meter."""
    if ("meter_provenance" not in doc and "meter_verified_on_both_hosts" not in doc
            and all("pacing" not in row for row in rows)):
        return
    source = doc.get("meter_provenance")
    audit.require(doc.get("meter_verified_on_both_hosts") is True and isinstance(source, dict)
                  and source.get("helper_embedded_verbatim") is True
                  and audit.integer(source.get("window_seconds"), "meter window") == seconds
                  and all(isinstance(source.get(k), str) and audit.HEX.fullmatch(source[k]) for k in METER_HASHES),
                  "unverified pacing meter")
    for row in rows:
        data = row.get("pacing")
        audit.require(data and all(data[k] == source.get(k) for k in ("helper_sha256", "schedule", "block_bytes")),
                      "sender pacing profile changed")
        data.update(meter_sha256=source["meter_sha256"], worker_sha256=source["worker_sha256"])


def transfer_meter(doc, role):
    endpoint = doc["summary"][0][role]
    return doc["runs"][0]["endpoints"][endpoint]["meter"]


def transfer_series(documents, ready, schedule, *, client, peer, seconds, directions, stepped=False):
    """Verify a sequence of fresh sessions on one sender clock and host baseline."""
    meters = set()
    baseline = None
    end = 0
    for (carrier, rate), doc in zip(schedule, documents, strict=True):
        row, = report(doc, ready, client=client, peer=peer, carriers=[carrier], rates=[rate],
                      seconds=seconds, directions=directions, stepped=stepped)
        current = doc["cleanup"]["baseline_sha256"], row.get("client_route")
        audit.require(baseline is None or current == baseline, "host baseline changed or service route changed")
        baseline = current
        meters.add(tuple(row.get("pacing", {}).get(k) for k in METER_HASHES))
        audit.require(len(meters) == 1, "sender pacing profile changed")
        summary = doc["summary"][0]
        tx = transfer_meter(doc, "sender")
        start = audit.number(tx["start_monotonic"], "sender start")
        drain = audit.number(tx["drain_seconds"], "sender drain")
        audit.same_number(summary["drain_seconds"], drain, "sender drain")
        audit.require(start >= end, "overlapping or reordered transfers")
        end = start + tx["sender_seconds"] + drain
        audit.require(math.isfinite(end) and end > start, "invalid sender interval")
        yield row, doc, dict(sender_seconds=tx["sender_seconds"], drain_seconds=drain)


def cyclic_downloads(carriers, rates, stopped):
    """Rotate the first carrier at each rate, omitting only previously stopped carriers."""
    for i, rate in enumerate(rates):
        for j in range(len(carriers)):
            carrier = carriers[(i + j) % len(carriers)]
            if carrier not in stopped:
                yield carrier, rate


def fixed_profiles(series):
    """Require the same negotiated profile and requested MSS on each repeat."""
    profiles = {}
    for row, doc, timing in series:
        summary = doc["summary"][0]
        profile = (summary["negotiated"], summary["requested_client_mss"])
        audit.require(profiles.setdefault(row["carrier"], profile) == profile, "carrier profile changed")
        yield row, doc, timing


def receiver_timing(rx, row):
    """Include the authenticated receiver's initial wait, using only its own clock."""
    start, first, end = (audit.number(rx[key], key) for key in
                         ("start_monotonic", "first_byte_monotonic", "eof_monotonic"))
    audit.require(start <= first < end, "invalid receiver clock order")
    audit.same_number(end - first, row["receiver_seconds"], "first byte to EOF")
    bins = rx["receiver_bins_bytes"][1:row["full_receiver_seconds"]]
    eligible = max(0, row["full_receiver_seconds"] - 1)
    dips = eligible - sum(n * 16 >= row["offered_mbps"] * 1_000_000 for n in bins)
    return dict(first_payload_ms=(first - start) * 1000, meter_seconds=end - start,
                meter_mbps=row["received_bytes"] * 8e-6 / (end - start),
                after_first_seconds=eligible, after_first_below_half_rate=dips)


def timed_transfer(row, doc):
    download = row["direction"] == "download"
    field = "server_download" if download else "server_receive"
    audit.require("pacing" in row and (row["carrier"] != "quic" or field in row),
                  "missing pacing or QUIC observations")
    endpoints = doc["runs"][0]["endpoints"]
    rx = transfer_meter(doc, "receiver")
    timing = receiver_timing(rx, row)
    if row["carrier"] == "quic":
        # The server observes its own meter. Client and server clocks are independent.
        server = endpoints[doc["peer"]]["meter"]
        samples = server["samples"]
        start = server["start_monotonic"]
        end = start + server["sender_seconds"] if download else server["eof_monotonic"]
        role = "sender" if download else "receiver"
        audit.require(samples[0]["monotonic"] <= start and samples[-1]["monotonic"] >= end,
                      f"QUIC observations outside {role} window")
    return rx, timing


def middle_window(rx, row, seconds):
    """Use the same receiver seconds for both orders, without moving the end into drain."""
    trim = seconds // 5
    stop = seconds - trim
    size = stop - trim
    result = dict(first_second=trim + 1, last_second=stop, mbps=None, seconds_below_half_rate=None)
    if row["full_receiver_seconds"] >= stop:
        bins = rx["receiver_bins_bytes"][trim:stop]
        # Omitted trailing complete seconds are idle. An early EOF is not an idle tail.
        good = sum(n * 16 >= row["offered_mbps"] * 1_000_000 for n in bins)
        result.update(mbps=sum(bins) * 8e-6 / size, seconds_below_half_rate=size - good)
    return result


def rate_steps(documents, ready, *, client, peer, carriers, rates, seconds, directions):
    """Check serial download steps. Stop a carrier below 75% byte completion."""
    audit.require(len(carriers) >= 2 and len(set(carriers)) == len(carriers)
                  and len(rates) >= 2 and len(carriers) * len(rates) <= audit.MAX_CASES
                  and all(audit.integer(rate, "Mbps", 100_000) > 0 for rate in rates)
                  and list(rates) == sorted(set(rates)) and list(directions) == ["download"],
                  "expected distinct carriers, increasing rates and download only")
    stopped = {}
    rows = []
    schedule = cyclic_downloads(carriers, rates, stopped)
    series = transfer_series(documents, ready, schedule, client=client, peer=peer,
                             seconds=seconds, directions=directions, stepped=True)
    for row, doc, timing in fixed_profiles(series):
        carrier = row["carrier"]
        _, receiver = timed_transfer(row, doc)
        rows.append(dict(row, **timing, **receiver))
        if not row["advance_eligible"]:
            stopped[carrier] = row["offered_mbps"]
    return dict(client=client, peer=peer, rates=rates, planned_sender_seconds=seconds,
                stopped_at_mbps=stopped, transfers=rows)


def rotation(documents, ready, *, client, peer, carriers, rates, seconds, directions,
             reverse_pairs=False, progress_gaps=False, outer_progress=False):
    """Check cyclic rounds or a forward and reverse pair on one route."""
    n = len(carriers)
    audit.require(not progress_gaps or reverse_pairs, "progress gaps require reverse pairs")
    audit.require(not outer_progress or progress_gaps, "outer progress requires inner progress")
    rounds = 2 if reverse_pairs else n
    audit.require(n >= 2 and n * rounds <= audit.MAX_CASES and len(set(carriers)) == n
                  and len(rates) == 1 and (list(directions) == ["download"]
                                           or reverse_pairs and list(directions) == ["upload"]),
                  "rotation requires distinct carriers, one rate and downloads or paired uploads")
    rows = []
    if reverse_pairs:
        schedule = ((c, rates[0]) for c in [*carriers, *reversed(carriers)])
    else:
        schedule = cyclic_downloads(carriers, [rates[0]] * n, set())
    series = transfer_series(documents, ready, schedule, client=client, peer=peer,
                             seconds=seconds, directions=directions)
    for index, (row, doc, timing) in enumerate(fixed_profiles(series)):
        if reverse_pairs:
            rx, receiver = timed_transfer(row, doc)
            timing.update(receiver, middle_window=middle_window(rx, row, seconds))
            if progress_gaps:
                tx = transfer_meter(doc, "sender")
                timing["inner_progress"] = progress.inner_progress(tx, rx, seconds)
                run = doc["runs"][0]
                timing["tun_drops"] = progress.device_drops(run)
                if outer_progress and row["carrier"] in ("tcp", "https"):
                    audit.require(row["mode"] == "Direct", "outer TCP progress requires Direct")
                    timing["outer_progress"] = progress.outer_progress(run, seconds)
        i, j = divmod(index, n)
        rows.append(dict(row, round=i + 1, position=j + 1, **timing))

    comparisons = []
    for carrier in carriers:
        legs = [r for r in rows if r["carrier"] == carrier]
        speeds = [r["receiver_mbps"] for r in legs]
        comparisons.append(dict(
            carrier=carrier, mode=legs[0]["mode"], transfers=len(legs), full=sum(r["full"] for r in legs),
            minimum_mbps=min(speeds), median_mbps=median(speeds), maximum_mbps=max(speeds),
            seconds_below_half_rate=sum(r["seconds_below_half_rate"] for r in legs),
            full_receiver_seconds=sum(r["full_receiver_seconds"] for r in legs)))
    return dict(client=client, peer=peer, offered_mbps=rates[0], planned_sender_seconds=seconds,
                comparisons=comparisons, transfers=rows)


def direct_profile(doc, mtu, peer):
    """Check the actual TUN sizes, returning the other settings for equality checks."""
    run, = doc["runs"]
    s = run["summary"]
    audit.require(isinstance(doc.get("profile"), dict) and isinstance(s.get("negotiated"), dict),
                  "missing Direct profile")
    configured = doc["profile"].copy()
    negotiated = s["negotiated"].copy()
    for settings in (configured, negotiated):
        audit.require(audit.integer(settings.pop("device_mtu"), "device MTU", 65535) == mtu
                      and audit.integer(settings["path_mtu"], "path MTU", 65535) > 0,
                      "unexpected Direct MTU profile")
    audit.require(configured["path_mtu"] == negotiated["path_mtu"]
                  and configured["peer_limit_bps"] == negotiated["rate_budget_bps"]
                  and configured["client_tcp_mss"] == s["requested_client_mss"]
                  and negotiated["mode"] == "Direct" and s["profile_match"] is True
                  and s["temporary_tun_verified"] is True, "unexpected Direct MTU profile")
    meter = run["endpoints"][peer]["meter"]
    audit.require(s.get("pacing_verified") is True and "pacing" in meter and s["pacing"] == meter["pacing"]
                  and doc["cleanup"]["control_sockets_removed"] is True, "missing paced session evidence")
    routes = run["routes_before"]
    audit.require(isinstance(routes, dict) and routes == s["routes_before"]
                  and set(routes) == {doc["client"], peer},
                  "inconsistent route observations")
    for host in routes:
        info = run["endpoints"][host]["info"]
        outer = s["outer"][host]
        sizes = (info["initial"]["mtu"], info["final"]["mtu"],
                 outer["temporary_tun_mtu_before"], outer["temporary_tun_mtu_after"])
        audit.require(all(audit.integer(size, "observed MTU", 65535) == mtu for size in sizes),
                      "temporary TUN MTU changed")
    return configured, negotiated


def mtu_pairs(documents, ready, *, client, peer, carriers, rates, seconds, directions, mtus):
    """Pair adjacent Direct downloads, reversing both carrier and MTU order on round two."""
    audit.require(0 < len(carriers) == len(set(carriers)) <= audit.MAX_CASES // 4
                  and len(rates) == 1 and list(directions) == ["download"]
                  and len(mtus) == 2 and all(audit.integer(m, "MTU", 65535) for m in mtus)
                  and mtus[0] < mtus[1], "expected unique carriers, one download rate and two increasing MTUs")
    schedule = [(c, m) for c in carriers for m in mtus]
    schedule += schedule[::-1]
    series = transfer_series(documents, ready, ((c, rates[0]) for c, _ in schedule),
                             client=client, peer=peer, seconds=seconds, directions=directions)
    profiles = {}
    route_mtus = None
    rows = []
    pairs = []
    for i, (row, doc, timing) in enumerate(series):
        carrier, mtu = schedule[i]
        profile = direct_profile(doc, mtu, peer)
        audit.require(profiles.setdefault(carrier, profile) == profile, "Direct settings changed between legs")
        routes = {host: audit.integer(v["route_mtu"], "route MTU", 65535)
                  for host, v in doc["runs"][0]["routes_before"].items()}
        audit.require(all(routes.values()) and (route_mtus is None or routes == route_mtus), "route MTU changed")
        route_mtus = routes
        round_number = 1 + i // (2 * len(carriers))
        rows.append(dict(row, round=round_number, device_mtu=mtu, **timing))
        if i % 2:
            small, large = sorted(rows[-2:], key=lambda r: r["device_mtu"])
            pairs.append(dict(carrier=carrier, round=round_number, first_mtu=rows[-2]["device_mtu"],
                              delta_mbps=small["receiver_mbps"] - large["receiver_mbps"],
                              delta_drain_ms=1000 * (small["drain_seconds"] - large["drain_seconds"])))
    return dict(client=client, peer=peer, offered_mbps=rates[0], planned_sender_seconds=seconds,
                route_mtus=route_mtus, device_mtus=mtus, pairs=pairs, transfers=rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, nargs="+")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--mtu-pairs", nargs=2, type=int, metavar=("SMALL", "LARGE"),
                      help="Direct downloads at each MTU per carrier, then repeat in reverse order")
    mode.add_argument("--rotation", action="store_true",
                      help="One download receipt per leg in order, rotating the first carrier each round")
    mode.add_argument("--reverse-pairs", action="store_true",
                      help="Paced transfers in one direction in carrier order, then reverse order")
    mode.add_argument("--rate-steps", action="store_true",
                      help="Rotate carriers at each download rate, stopping each below 75%% of target bytes")
    parser.add_argument("--progress-gaps", action="store_true",
                        help="Compare inner TCP progress in the first and last fifth of each paired transfer")
    parser.add_argument("--outer-progress", action="store_true",
                        help="With --progress-gaps, compare Direct TCP/TLS and HTTPS socket counters")
    parser.add_argument("--ready", required=True, type=Path, help="Independent deployment hash manifest")
    parser.add_argument("--client", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--carriers", nargs="+", required=True)
    parser.add_argument("--rates", nargs="+", type=int, required=True, help="Increasing integer Mbps steps")
    parser.add_argument("--seconds", type=int, required=True, help="Sender window per transfer")
    parser.add_argument("--directions", nargs="+", choices=DIRECTIONS, default=DIRECTIONS,
                        help="Require only the listed directions (default both)")
    args = vars(parser.parse_args(argv))
    inputs = audit.Inputs()
    try:
        paths = args.pop("receipt")
        ready = inputs.json(args.pop("ready"))
        mtus = args.pop("mtu_pairs")
        rotate = args.pop("rotation")
        reverse = args.pop("reverse_pairs")
        gaps = args.pop("progress_gaps")
        outer = args.pop("outer_progress")
        audit.require(not outer or gaps, "--outer-progress requires --progress-gaps")
        audit.require(not gaps or reverse, "--progress-gaps requires --reverse-pairs")
        if args.pop("rate_steps"):
            rows = rate_steps((inputs.json(path) for path in paths), ready, **args)
        elif mtus:
            audit.require(len(paths) == 4 * len(args["carriers"]), "expected two MTU pairs per carrier")
            rows = mtu_pairs((inputs.json(path) for path in paths), ready, mtus=mtus, **args)
        elif rotate or reverse:
            n = len(args["carriers"])
            audit.require(len(paths) == n * (2 if reverse else n), "expected one complete rotation")
            rows = rotation((inputs.json(path) for path in paths), ready, reverse_pairs=reverse,
                            progress_gaps=gaps, outer_progress=outer, **args)
        else:
            audit.require(len(paths) == 1, "multiple receipts require a comparison mode")
            rows = report(inputs.json(paths[0]), ready, **args)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        parser.error(f"invalid WAN evidence: {exc}")
    print(json.dumps(rows, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
