"""Optional per-direction bundle budgets for isolated two-daemon trials.

The two records arrays use the same numeric field order and independent
session clocks. Pending is instantaneous. Burst and peak are byte bounds.
Throttled counts reservation refusals, including repeated attempts.
Released records refunds, never a discount against completed payments.
"""

import argparse
import re


FIELDS = (
    "bps",
    "burst",
    "elapsed_us",
    "pending",
    "paid",
    "uncertain",
    "data",
    "repair",
    "control",
    "pulse",
    "throttled",
    "released",
    "peak",
)
NODES = ("server", "client")
MAX_SAMPLES = 1024  # 140 s runner deadline at four samples per second.
SCALE = 8_000_000  # bps * microseconds / scale gives bytes.
PERIOD_US = 250_000


def add_options(parser):
    # Keep nonparticipants' argument namespace and saved JSON unchanged.
    parser.add_argument(
        "--bundle-tx-bps",
        type=int,
        default=argparse.SUPPRESS,
        help="aggregate sender budget in bits/s across 2 or 4 physical TLS lanes",
    )
    parser.add_argument(
        "--bundle-reverse-bps",
        type=int,
        default=argparse.SUPPRESS,
        help="opposite TLS sender budget in bits/s, defaults to --bundle-tx-bps",
    )


def validate_options(parser, options):
    if not hasattr(options, "bundle_tx_bps"):
        if hasattr(options, "bundle_reverse_bps"):
            parser.error("--bundle-reverse-bps requires --bundle-tx-bps")
        return
    if options.lanes not in (2, 4):
        parser.error("--bundle-tx-bps requires 2 or 4 lanes")
    if not hasattr(options, "bundle_reverse_bps"):
        options.bundle_reverse_bps = options.bundle_tx_bps
    for rate in (options.bundle_tx_bps, options.bundle_reverse_bps):
        if not 1_000_000 <= rate <= 10_000_000_000:
            parser.error("bundle budgets must be between 1000000 and 10000000000 bps")


def expected(options, index):
    if index == int(options.direction == "up"):
        return options.bundle_tx_bps
    return options.bundle_reverse_bps


def environment(options, index, settings):
    if not hasattr(options, "bundle_tx_bps"):
        return settings
    return dict(settings, LAB_BUNDLE_TX_BPS=str(expected(options, index)))


def expected_burst(bps):
    """Match bundle/budget.rs Limit::new, including all four reserved slots."""
    return 2 * max(bps // 2000, 32768 + 51) + 4 * (1024 + 2048)


def validate_samples(samples, expected_bps):
    """Validate a single parent. No counter delta spans a re-established parent."""
    last = None
    floor = 0
    for i, values in enumerate(samples):
        if len(values) != len(FIELDS) or not all(
            type(v) is int and 0 <= v < 1 << 64 for v in values
        ):
            raise ValueError(f"sample {i}: invalid u64 fields")
        now = dict(zip(FIELDS, values, strict=True))
        bps, burst, elapsed = now["bps"], now["burst"], now["elapsed_us"]
        if bps != expected_bps:
            raise ValueError(f"sample {i}: rate mismatch")
        if not burst or not now["pending"] <= now["peak"] <= burst:
            raise ValueError(f"sample {i}: pending or peak exceeds budget")
        if now["paid"] != sum(now[k] for k in ("data", "repair", "control", "pulse")):
            raise ValueError(f"sample {i}: payment classes disagree")
        if last is not None:
            delta_us = elapsed - last["elapsed_us"]
            if delta_us <= 0 or burst != last["burst"]:
                raise ValueError(
                    f"sample {i}: elapsed time or burst changed unexpectedly"
                )
            if any(now[k] < last[k] for k in FIELDS if k != "pending"):
                raise ValueError(f"sample {i}: counter regression")
        # Test against time zero and *every* prior sample in one pass. The
        # lowest spent - generated is the tightest possible interval start.
        # End pending still occupies credit. Start pending cannot increase
        # the allowance because it may settle anywhere inside the interval.
        # For integer n, n <= ceil(x) iff n - 1 < x. Keep the single us of
        # timestamp quantization at the end rather than adding it per tick.
        spent = now["paid"] + now["uncertain"]
        required = (spent + now["pending"] - burst - 1) * SCALE
        if required >= floor + bps * (elapsed + 1):
            kind = "interval" if floor < 0 else "cumulative"
            raise ValueError(f"sample {i}: {kind} budget exceeded")
        floor = min(floor, spent * SCALE - bps * elapsed)
        last = now


def validate_coverage(options, log, samples):
    """Reject visibly missing ticks and samples ending before the workload."""
    # The scheduler reports BOND_COPIES immediately before BOND_BUDGET.
    # This also detects an omitted final row when the two diverge.
    ticks = len(re.findall(r"(?m)^BOND_COPIES ", log))
    if ticks and ticks != len(samples):
        raise ValueError("incomplete budget ticks")
    previous = 0
    for values in samples:
        elapsed = values[2]
        if elapsed - previous >= 2 * PERIOD_US:
            raise ValueError("missing budget interval")
        previous = elapsed
    # Use only a known lower bound. The timer starts before application
    # traffic. Clean/loss has a fixed offer and faults start after 2 seconds.
    scenario = options.scenario
    if scenario == "smoke":
        return
    if scenario in ("clean", "loss"):
        seconds = options.duration
    else:
        seconds = 2
        if scenario in ("blocked", "drop", "all", "tail"):
            seconds += options.fault_seconds
    if previous + 2 * PERIOD_US <= int(seconds * 1_000_000):
        raise ValueError("truncated budget coverage")


def collect(options, logs, setup_ok):
    """Preserve complete valid numeric rows even if the trial must fail."""
    errors = []
    result = dict(
        fields=list(FIELDS),
        sender=NODES[int(options.direction == "up")],
        errors=errors,
    )
    for index, (node, log) in enumerate(zip(NODES, logs, strict=True)):
        rate = expected(options, index)
        samples = []
        for line in log.splitlines(keepends=True):
            if "BOND_BUDGET" not in line:
                continue
            fields = line.split()
            if (
                not line.endswith("\n")
                or not line.startswith("BOND_BUDGET ")
                or len(fields) != len(FIELDS) + 1
                or any(
                    not v.isascii()
                    or not v.isdigit()
                    or len(v) > 20
                    or int(v) >= 1 << 64
                    for v in fields[1:]
                )
            ):
                errors.append(f"{node}: malformed numeric marker")
                break
            if len(samples) == MAX_SAMPLES:
                errors.append(f"{node}: too many samples")
                break
            samples.append(list(map(int, fields[1:])))
        parents = len(re.findall(r"(?m)^BOND_MAP 0 0 ", log))
        rates = {sample[0] for sample in samples}
        result[node] = dict(
            expected_bps=rate,
            effective_bps=next(iter(rates)) if len(rates) == 1 else None,
            parents=parents,
            samples=samples,
        )
        if parents > 1 or (parents != 1 and (setup_ok or samples)):
            errors.append(f"{node}: ambiguous parent count")
            continue
        if not samples and setup_ok:
            errors.append(f"{node}: missing budget samples")
        try:
            if any(values[1] != expected_burst(rate) for values in samples):
                raise ValueError("unexpected bundle burst")
            validate_samples(samples, rate)
            if setup_ok and samples:
                validate_coverage(options, log, samples)
        except ValueError as error:
            errors.append(f"{node}: {error}")
    result["status"] = (
        "failed" if errors else "verified" if setup_ok else "setup_failed"
    )
    return result


def verify_traffic(report, tcp_bytes, elapsed_us):
    """Cross-check both time series against a completed incompressible transfer."""
    for node in NODES:
        side = report[node]
        samples = side["samples"]
        last = dict(zip(FIELDS, samples[-1], strict=True)) if samples else {}
        side["exercised"] = bool(last.get("throttled"))
        if len(samples) < 2 or last["elapsed_us"] < elapsed_us or not last["paid"]:
            report["errors"].append(f"{node}: no evidence through drain")
        elif node == report["sender"]:
            if last["paid"] + last["uncertain"] < tcp_bytes:
                report["errors"].append(f"{node}: insufficient physical bytes")
            if tcp_bytes > last["burst"] + (
                (last["bps"] * elapsed_us + SCALE - 1) // SCALE
            ):
                report["errors"].append(f"{node}: goodput exceeded budget")
    if report["errors"]:
        report["status"] = "failed"
