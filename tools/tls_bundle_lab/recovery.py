"""Application recovery measurements for complete TLS bundle outages."""

# Continue offering traffic after recovery beyond the previously observed
# 5.6–6.3 second secondary stalls. Never subtract observer or command delays.
FOLLOW_SECONDS = 8


def fresh_delivery(cleared, sends, reads, udp_sent, replies, udp_times, traffic_end):
    """Match a complete post-clear TCP write and a new UDP probe to reads.

    Write timestamps precede the syscall. A write already in flight at
    restoration cannot satisfy the test. Receipts are byte offsets on the
    original TCP sockets. The caller also checks complete hashes and EOF.
    """
    offsets = []
    delivered = []
    later = []
    for writes, received in zip(sends, reads, strict=True):
        mark = next((end for t, end in writes if t > cleared), None)
        if mark is None:
            raise ValueError("no fresh TCP write after restoration")
        offsets.append(mark)
        later.append([t for t, offset in received if offset >= mark])
    probe = next((i for i, t in enumerate(udp_sent) if t > cleared), None)
    if probe is None:
        raise ValueError("no fresh UDP probe after restoration")
    echoed = list(zip(replies, udp_times, strict=True))
    if not any(i == probe for i, _ in echoed):
        raise ValueError("first fresh UDP probe missing")
    later.append([t for i, t in echoed if i >= probe])
    gaps = []
    for times in later:
        if len(times) < 2 or times[0] <= cleared:
            raise ValueError("missing sustained post-clear traffic")
        delivered.append(round(1000 * (times[0] - cleared), 3))
        # Include long silence from the last read through the final offer.
        gap = max(b - a for a, b in zip(times, times[1:]))
        gaps.append(round(1000 * max(gap, traffic_end - times[-1]), 3))
    return dict(
        tcp_end_offsets=offsets,
        udp_sequence=probe,
        resume_ms=delivered,
        max_gap_ms=gaps,
        offered_after_clear_s=round(traffic_end - cleared, 6),
    )


def common_outage_plan(plan, maintained):
    """Set explicit peer-agreed deadlines on a *new* full-duplex TLS plan.

    Long outages can exhaust an outstanding liveness ticket, the challenge
    itself or the carrier operation independently. Leave established clocks,
    native custody, leases, other streams and retry policy untouched.
    """
    from copy import deepcopy

    plan = deepcopy(plan)
    maintained = deepcopy(maintained)
    runtime = plan["runtime"]
    life = runtime["lifetime"]
    stream = runtime["streams"]["liveness"]
    tls = maintained["transport"]
    us = 25_000_000
    if (
        maintained["version"] != 1
        or maintained["second"] is not None
        or tls["kind"] != "tls"
        or life["lease_micros"] <= us + life["ping_interval_micros"]
    ):
        raise ValueError("incompatible Common TLS recovery plan")
    for section, key in (
        (life, "pong_timeout_micros"),
        (stream, "message_lifetime_micros"),
        (tls, "record_timeout_micros"),
    ):
        if type(section[key]) is not int or not 0 < section[key] <= us:
            raise ValueError("unsupported existing deadline")
        section[key] = us
    return plan, maintained


def common_events(journal):
    """Extract only allowlisted Common lifecycle values, never journal data."""
    import json

    reasons = (
        "PeerTimeout",
        "NativeStall",
        "LeaseExpired",
        "PolicyTimeout",
        "Cancelled",
        "CounterExhausted",
        "Protocol",
        "TimedOut",
    )
    ready = 0
    terminal = []
    for line in journal.splitlines():
        if "secure_udp_common_" not in line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if row.get("event") == "secure_udp_common_ready":
            ready += 1
        if row.get("event") == "secure_udp_common_terminal":
            # A process with a control socket may outlive the session.
            values = (
                str(row.get("status", {}).get("terminal")),
                str(row.get("outcome")),
            )
            terminal.append(
                next((r for r in reasons if any(r in v for v in values)), "other")
            )
    return dict(ready=ready, terminal=terminal)
