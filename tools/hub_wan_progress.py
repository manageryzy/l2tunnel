"""Compare TCP_INFO byte progress on the two independent inner socket clocks."""
from bisect import bisect_left
from itertools import pairwise
from statistics import median

if __package__:
    from . import native_throughput_analysis as audit
else:
    import native_throughput_analysis as audit


def device_drops(run):
    """Report TUN counters separately from the TCP byte and retry counters."""
    summary = run["summary"]
    result = {}
    for role in ("sender", "receiver"):
        name = summary[role]
        info = run["endpoints"][name]["info"]
        totals = summary["outer"][name]["tun_drop_delta"]
        result[role] = {}
        for key in ("tx_dropped", "rx_dropped"):
            delta = audit.integer(info["final"][key], key) - audit.integer(info["initial"][key], key)
            audit.require(delta == audit.integer(totals[key], key), "inconsistent TUN drop count")
            result[role][key] = delta
    return result


def samples(meter, fields):
    data = meter["samples"]
    audit.require(isinstance(data, list) and len(data) >= 4
                  and data[0]["phase"] == "connect" and data[1]["phase"] == "auth"
                  and data[1]["application_bytes"] == 0 and data[-1]["phase"] == "final"
                  and data[-1]["application_bytes"] == meter["bytes"], "incomplete TCP_INFO trace")
    last = None
    for sample in data:
        stamp = audit.number(sample["monotonic"], "TCP_INFO clock")
        for key in ("application_bytes", *fields):
            value = audit.integer(sample[key], key)
            audit.require(last is None or value >= last[key], "TCP_INFO counter regressed")
        audit.require(last is None or stamp > last["monotonic"], "TCP_INFO clock regressed")
        last = sample
    return data


def largest_unsent_decrease(writes, start):
    """Find the largest net release between adjacent validated write samples."""
    # These observations bracket a change. They do not time individual packets.
    best = None
    for a, b in pairwise(writes):
        decrease = a["notsent_bytes"] - b["notsent_bytes"]
        if decrease <= 0 or (best is not None and decrease <= best["decrease_bytes"]):
            continue
        written = b["application_bytes"] - a["application_bytes"]
        best = dict(start_seconds=a["monotonic"] - start, end_seconds=b["monotonic"] - start,
                    unsent_before=a["notsent_bytes"], unsent_after=b["notsent_bytes"],
                    decrease_bytes=decrease, written_bytes=written, unique_sent_bytes=written + decrease,
                    retransmits=b["total_retrans"] - a["total_retrans"],
                    retransmitted_bytes=b["bytes_retrans"] - a["bytes_retrans"])
    return best


def inner_progress(tx, rx, seconds):
    """Report observed gaps after removing the initial wait. Never subtract host timestamps."""
    sent = samples(tx, ("bytes_sent", "bytes_retrans", "total_retrans"))
    received = samples(rx, ("bytes_received",))
    start, first = tx["start_monotonic"], rx["first_byte_monotonic"]
    end = start + tx["sender_seconds"]
    audit.require(sent[1]["monotonic"] <= start < end <= sent[-1]["monotonic"]
                  and received[1]["monotonic"] <= first < rx["eof_monotonic"] <= received[-1]["monotonic"],
                  "TCP_INFO samples outside transfer")
    # Exclude authentication and retransmitted bytes. The receiver can already
    # have unread payload in its kernel queue at authentication. FIN adds one.
    prefix = sent[1]["bytes_sent"] - sent[1]["bytes_retrans"]
    total = prefix + tx["bytes"]
    audit.require(prefix >= 0 and sent[-1]["bytes_sent"] - sent[-1]["bytes_retrans"] == total
                  and received[-1]["bytes_received"] == total + 1, "inconsistent TCP_INFO totals")
    audit.require(all(p["phase"] == "receive" and rx["start_monotonic"] <= p["monotonic"] <= rx["eof_monotonic"]
                      for p in received[2:-1]), "invalid TCP receive phase")
    counts = [p["bytes_received"] for p in received]
    for p in received[1:]:
        audit.require(p["bytes_received"] >= prefix + p["application_bytes"], "receiver ahead of TCP_INFO")

    points = []
    writes = []
    previous = prefix
    for p in sent[2:-1]:
        elapsed = p["monotonic"] - start
        mark = p["bytes_sent"] - p["bytes_retrans"]
        audit.require(previous <= mark <= prefix + p["application_bytes"], "invalid unique TCP bytes")
        previous = mark
        writing = p["phase"] == "write" and start <= p["monotonic"] <= end
        draining = p["phase"] == "drain" and p["monotonic"] >= end
        audit.require(writing or draining, "invalid TCP sender phase")
        if draining or elapsed >= seconds:
            continue
        unsent = audit.integer(p["notsent_bytes"], "unsent bytes")
        rtt = audit.integer(p["rtt_us"], "inner RTT")
        audit.require(rtt and mark + unsent == prefix + p["application_bytes"], "invalid TCP write sample")
        writes.append(p)
        # A receiver sample strictly below the mark shows the stream was
        # still behind then. Never interpolate to the first sample above it.
        index = bisect_left(counts, mark)
        behind = received[index - 1]["monotonic"] - first - elapsed if index else 0
        points.append((elapsed, max(0, behind) * 1000, rtt / 1000, unsent))

    def window(begin, end):
        group = [p for p in points if begin <= p[0] < end]
        audit.require(len(group) >= 3, "sparse TCP write window")
        return dict(samples=len(group), median_gap_ms=median(p[1] for p in group),
                    median_rtt_ms=median(p[2] for p in group), median_unsent_bytes=median(p[3] for p in group))

    interval = max(b["monotonic"] - a["monotonic"] for a, b in zip(received[1:], received[2:]))
    return dict(window_seconds=seconds / 5, max_receiver_interval_ms=interval * 1000,
                retransmits_after_auth=sent[-1]["total_retrans"] - sent[1]["total_retrans"],
                retransmitted_bytes_after_auth=sent[-1]["bytes_retrans"] - sent[1]["bytes_retrans"],
                largest_unsent_decrease=largest_unsent_decrease(writes, start),
                opening=window(0, seconds / 5), closing=window(4 * seconds / 5, seconds))
