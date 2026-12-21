"""Final local accounting for an isolated, single-peer, direct Hub bundle."""

OUTCOMES = (
    "ingress_packets",
    "ingress_bytes",
    "inbox_full",
    "inbox_closed",
    "stale",
    "cancelled",
    "policy_drop",
    "native_written",
    "native_full",
    "native_error",
    "native_missing",
    "forward_accepted",
    "forward_full",
    "forward_bytes",
    "forward_closed",
    "forward_missing",
)


def collect(log):
    lines = [
        line.split()[1:]
        for line in log.splitlines()
        if line.startswith("BOND_TERMINAL ")
    ]
    if len(lines) != 1:
        raise ValueError("expected one final Hub terminal report")
    fields = ("offered", "pending", "peak", *OUTCOMES)
    row = lines[0]
    if len(row) != 3 + 2 * len(fields) or any(
        not v.isascii() or not v.isdecimal() or len(v) > 20 or int(v) >= 1 << 64
        for v in row
    ):
        raise ValueError("invalid Hub terminal report")
    numbers = list(map(int, row))
    result = dict(zip(("peer", "lane", "generation"), numbers[:3], strict=True))
    for i, key in enumerate(fields):
        result[key] = numbers[3 + i * 2 : 5 + i * 2]
    if result["pending"] != [0, 0] or any(
        sum(result[k][i] for k in OUTCOMES) != result["offered"][i]
        or result["peak"][i] > result["offered"][i]
        for i in (0, 1)
    ):
        raise ValueError("Hub terminal debt does not reconcile")
    return result
