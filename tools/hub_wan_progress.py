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


# ss reports the two absolute socket byte counts as integer-valued JSON floats.
# Leave room for setup/teardown differences and the two local clock checks.
OUTER_ALLOWANCE = 64 * 1024
CLOCK_TOLERANCE = 0.005


def outer_samples(endpoint, counter):
    """Validate one serial ss trace on its own meter clock."""
    meter = endpoint["meter"]
    start = audit.number(meter["start_epoch"], "meter epoch")
    base = audit.number(meter["start_monotonic"], "meter clock")

    def check_clock(epoch, monotonic):
        elapsed = audit.number(epoch, "sample epoch") - start
        local = audit.number(monotonic, "sample clock") - base
        audit.require(abs(elapsed - local) <= CLOCK_TOLERANCE, "outer meter clock disagreement")

    # inner_progress already checked the monotonic sample sequence and bytes.
    for p in meter["samples"]:
        check_clock(p["epoch"], p["monotonic"])
    origin = start
    if counter == "bytes_received":
        origin = meter["first_byte_epoch"]
        check_clock(origin, meter["first_byte_monotonic"])

    trace = []
    last = None
    for p in endpoint["outer"]:
        epoch = audit.number(p["epoch"], "outer poll epoch")
        audit.require(last is None or epoch > last, "outer poll clock regressed")
        last = epoch
        # Initial listener readiness may precede the first connection.
        if counter not in p and epoch < start and not trace:
            continue
        value = audit.number(p.get(counter), counter)
        audit.require(value < 2**53 and value == int(value), "inexact outer TCP byte count")
        audit.require(not trace or value >= trace[-1][1], "outer TCP counter regressed")
        # Compare on a common microsecond grid. Epoch subtraction can put
        # equal polling boundaries on opposite sides of a floating point ULP.
        trace.append((round((epoch - origin) * 1_000_000), int(value)))
    audit.require(len(trace) >= 2 and trace[0][0] < round((start - origin) * 1_000_000)
                  and last >= meter["samples"][-1]["epoch"],
                  "outer trace does not bracket transfer")
    audit.require(trace[-1][1] - trace[0][1] >= meter["bytes"], "outer trace shorter than payload")
    return trace


def outer_progress(run, seconds):
    """Compare Direct socket observations after discounting startup and polling uncertainty."""
    summary = run["summary"]
    sent = outer_samples(run["endpoints"][summary["sender"]], "bytes_acked")
    received = outer_samples(run["endpoints"][summary["receiver"]], "bytes_received")
    tail = sent[-1][1] - received[-1][1]
    audit.require(abs(tail) <= OUTER_ALLOWANCE, "outer TCP totals disagree")
    # Each timestamp is taken after the poll. The previous poll's completion
    # is a conservative lower time bound on the next kernel observation.
    lower = [t for t, _ in received[:-1]]
    counts = [n for _, n in received[1:]]
    windows = [[] for _ in range(5)]
    missed = [0] * len(windows)
    duration = round(seconds * 1_000_000)
    margin = round(2 * CLOCK_TOLERANCE * 1_000_000)
    for elapsed, ack in sent:
        if not 0 <= elapsed < duration:
            continue
        slot = elapsed * len(windows) // duration
        cutoff = elapsed + margin
        first = bisect_left(lower, cutoff)
        if first == len(lower):
            missed[slot] += 1
            continue
        mark = ack - OUTER_ALLOWANCE
        # The earliest eligible receive count gives the byte difference.
        # The last strictly lower count gives the observed delay for that ACK.
        last = bisect_left(counts, mark) - 1
        gap = lower[last] - cutoff if last >= first else 0
        windows[slot].append((max(0, mark - counts[first]), gap / 1000))

    results = []
    for slot, (group, skipped) in enumerate(zip(windows, missed)):
        start = slot * duration // len(windows)
        stop = (slot + 1) * duration // len(windows)
        polls = bisect_left(lower, stop) - bisect_left(lower, start)
        audit.require(min(len(group), polls) >= 3, "sparse outer TCP window")
        results.append(dict(samples=len(group), unbracketed=skipped, receiver_intervals=polls,
                            positive_samples=sum(n > 0 for n, _ in group),
                            median_lead_bytes=median(n for n, _ in group),
                            median_gap_ms=median(ms for _, ms in group)))
    return dict(window_seconds=seconds / len(windows), allowance_bytes=OUTER_ALLOWANCE,
                clock_margin_ms=margin / 1000, final_ack_minus_received_bytes=tail,
                windows=results)
