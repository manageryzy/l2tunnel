#!/usr/bin/env python3
"""Check flat, two-endpoint Hub WAN receipts and report receiver goodput offline."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

if __package__:
    from . import native_throughput_analysis as audit
else:
    import native_throughput_analysis as audit


CLEANUP = ("test_units_inactive", "test_listener_absent", "temporary_tun_and_files_removed",
           "main_ipv4_route_digests_unchanged", "link_mtu_and_qdisc_digests_unchanged",
           "production_l2t_jp2_pid_and_activation_unchanged")
DIRECTIONS = ("upload", "download")


def check_deployment(doc, ready, client, peer):
    audit.require(client != peer and doc["client"] == client and doc["peer"] == peer,
                  "unexpected endpoints")
    expected = {key: ready["new"][key]["sha256"] for key in ("l2tunneld", "l2tunnelctl")}
    audit.require(doc["verified_on_both_hosts"] is True and doc["sha256"] == expected
                  and all(audit.HEX.fullmatch(h) for h in expected.values()), "release mismatch")
    cleanup = doc["cleanup"]
    audit.require(all(cleanup[k] is True for k in CLEANUP), "incomplete cleanup")
    before = cleanup["baseline_sha256"]
    audit.require(set(before) == {client, peer} and before == cleanup["after_sha256"]
                  and all(audit.HEX.fullmatch(h) for h in before.values()), "host state changed")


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
    bins = rx["receiver_bins_bytes"]
    low = min(bins[:whole]) if whole and len(bins) >= whole else 0
    return dict(case=run["case"], direction=direction, carrier=carrier, mode=negotiated["mode"],
                offered_mbps=offered, received_bytes=rx["bytes"], target_bytes=target,
                receiver_seconds=rx["receiver_seconds"], receiver_mbps=rate, full=full,
                slowest_full_second_mbps=low * 8e-6 if whole else None,
                met_rate=met)


def report(doc, ready, *, client, peer, carriers, rates, seconds):
    """Require each requested direction through the first missed rate or the final step."""
    check_deployment(doc, ready, client, peer)
    audit.require(0 < audit.integer(seconds, "seconds", 3600) and carriers and rates
                  and len(carriers) == len(set(carriers)) and list(rates) == sorted(set(rates))
                  and all(0 < audit.integer(rate, "Mbps", 100_000) for rate in rates),
                  "invalid carrier or rate schedule")
    runs = doc["runs"]
    audit.require(isinstance(runs, list) and 0 < len(runs) <= 128
                  and len(runs) == len(doc["summary"]), "missing or excessive runs")
    pending = {(c, direction): 0 for c in carriers for direction in DIRECTIONS}
    rows = []
    seen = set()
    for run, summary in zip(runs, doc["summary"], strict=True):
        case = run["case"]
        audit.require(isinstance(case, str) and case and case not in seen, "duplicate or empty case")
        seen.add(case)
        row = transfer(run, summary, client, peer, seconds)
        key = row["carrier"], row["direction"]
        index = pending.pop(key, None)
        audit.require(index is not None and rates[index] == row["offered_mbps"],
                      "unexpected rate, carrier or retry")
        # A fixed-rate comparison has no advancement decision.
        decision = summary.get("advance_eligible", row["met_rate"])
        audit.require(decision is row["met_rate"] or (len(rates) == 1 and decision is None),
                      "incorrect advancement decision")
        if row["met_rate"] and index + 1 < len(rates):
            pending[key] = index + 1
        rows.append(row)
    audit.require(not pending, "missing scheduled transfers")
    total = sum(row["received_bytes"] for row in rows)
    for field in ("application_bytes_written", "application_bytes_received"):
        audit.require(audit.integer(doc[field], field) == total, "aggregate byte count mismatch")
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--ready", required=True, type=Path, help="Independent deployment hash manifest")
    parser.add_argument("--client", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--carriers", nargs="+", required=True)
    parser.add_argument("--rates", nargs="+", type=int, required=True, help="Increasing integer Mbps steps")
    parser.add_argument("--seconds", type=int, required=True, help="Sender window per transfer")
    args = vars(parser.parse_args(argv))
    inputs = audit.Inputs()
    try:
        rows = report(inputs.json(args.pop("receipt")), inputs.json(args.pop("ready")), **args)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        parser.error(f"invalid WAN evidence: {exc}")
    print(json.dumps(rows, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
