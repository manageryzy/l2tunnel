#!/usr/bin/env python3
"""Isolated Linux netns single-stream TCP benchmark at 100/10 Mbps, 70 ms RTT, 10% per-direction loss.

Evaluates seven Hub v2 and Common P2P carriers on L3 TUN and three Hub carriers on L2 TAP
against the target threshold: >= 50% of link speed limits on a SINGLE TCP stream:
  - 100 Mbps downlink (server -> client): >= 50.0 Mbps
  -  10 Mbps uplink   (client -> server): >=  5.0 Mbps
  -  70 ms nominal RTT (35 ms each way) + 10% independent Bernoulli loss per direction.

Runs strictly inside ephemeral owned namespaces (`bm100-srv` <-> `bm100-cli`).
Never modifies host routes, interfaces, sysctls, or firewalls.
"""
from __future__ import annotations

import argparse
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import time

if __package__:
    from . import benchmark_setup as setup, benchmark_stream as stream
else:
    import benchmark_setup as setup
    import benchmark_stream as stream

ROOT = Path(__file__).resolve().parent.parent
DAEMON = ROOT / "target/release/l2tunneld"
CTL = ROOT / "target/release/l2tunnelctl"
BASE_PLAN = ROOT / "clients/android/app/src/main/res/raw/default_common_plan.json"

SRV_NS = "bm100-srv"
CLI_NS = "bm100-cli"
SRV_OUTER = "198.18.30.1"
CLI_OUTER = "198.18.30.2"
SRV_INNER = "10.243.0.1"
CLI_INNER = "10.243.0.2"
RAW_MARK = 0x12AA0077


PAIR = stream.Pair(SRV_NS, CLI_NS, SRV_OUTER, CLI_OUTER, SRV_INNER, CLI_INNER)


def run_cell(
    *,
    kind: str,
    name: str,
    layer: str,
    carrier: str,
    fec: str,
    duration_secs: float,
    dl_mbit: float,
    ul_mbit: float,
    loss_pct: float | tuple[float, float],
    one_way_delay_ms: float,
    engine: str = "common-swift",
    netem_seed: int | None = None,
) -> dict:
    result = {
        "name": name, "topology": kind, "layer": layer, "carrier": carrier,
        "engine": engine, "fec": fec, "duration_secs": duration_secs, "avg_ping_ms": None,
        "dl_mbps": 0.0, "ul_mbps": 0.0, "dl_pct": 0.0, "ul_pct": 0.0, "ok": False, "error": "",
    }
    rates = (dl_mbit, ul_mbit)
    with setup.record_failure(result, "setup or cleanup"), \
            tempfile.TemporaryDirectory(prefix=f"l2t-bm100-{name}-") as directory, PAIR.network(
        layer=layer, mtu=1500, loss_pct=loss_pct, one_way_delay_ms=one_way_delay_ms, rates=rates, seed=netem_seed,
    ) as trial:
        tmp = Path(directory)
        if kind == "hub":
            srv_args, cli_args = setup.hub_commands(
                CTL, DAEMON, PAIR, tmp, carrier=carrier, layer=layer, engine=engine, fec=fec, device_mtu=1500,
                port=24700, tcp_raw_capsule=True, raw_mark=RAW_MARK,
            )
        elif kind == "p2p":
            sec = tmp / "sec"
            setup.common_credentials(CTL, sec)
            setup.common_plan(CTL, BASE_PLAN, tmp / "plan.json", carrier, 1500, 1480, fec, rates=rates)
            srv_args, cli_args = setup.common_commands(
                DAEMON, PAIR, tmp, sec, carrier=carrier, layer=layer, device_mtu=1500, path_mtu=1480,
                port=24800, tcp_raw_capsule=True,
            )
        else:
            raise ValueError(f"unsupported topology {kind}")
        trial.start_pair(tmp, srv_args, cli_args, delay=0.35)
        with setup.record_failure(result, "measurement"):
            result["avg_ping_ms"] = PAIR.ping(wait=20, interval=0.15)
            misses = []
            for direction, key, port, rate in (
                ("download", "dl", 29101, dl_mbit), ("upload", "ul", 29102, ul_mbit),
            ):
                if direction == "upload":
                    time.sleep(0.3)
                result[key + "_mbps"] = setup.measure_direction(result, trial, direction, port, duration_secs)
                sample = result[direction]
                # Bytes * 8000 / nanoseconds is Mbit/s. Round only for display.
                share = Fraction(sample["bytes"] * 8000, sample["elapsed_ns"]) / Fraction(str(rate))
                result[key + "_pct"] = float(round(100 * share, 1))
                if share < 0.5:
                    misses.append(direction)
            result["ok"] = not misses
            if misses:
                result["error"] = "below 50% target on " + " and ".join(misses)
    return result


def format_direction(result: dict, direction: str, key: str) -> str:
    if direction not in result:
        return f"{'-':>9} {'-':>6}"
    return f"{result[key + '_mbps']:>9.2f} {result[key + '_pct']:>5.1f}%"


def main() -> int:
    parser = argparse.ArgumentParser(description="100/10 Mbps 70ms 10% single-stream TCP benchmark across all carriers")
    parser.add_argument("--duration", type=float, default=6.0, help="Seconds per TCP direction (default 6.0)")
    parser.add_argument("--filter", type=str, default="", help="Substring filter for cell names")
    parser.add_argument("--dl-mbit", type=float, default=100.0)
    parser.add_argument("--ul-mbit", type=float, default=10.0)
    loss = parser.add_mutually_exclusive_group()
    loss.add_argument("--loss-pct", type=float, default=10.0, help="Symmetric loss percentage (default 10)")
    loss.add_argument("--directional-loss-pct", type=float, nargs=2, metavar=("DOWN", "UP"),
                      help="Independent server and client egress loss percentages")
    parser.add_argument("--fec", choices=("1/4", "1/2"), default="1/4", help="Swift repair ratio (default 1/4)")
    parser.add_argument("--delay-ms", type=float, default=35.0, help="One-way delay ms (35ms = 70ms RTT)")
    parser.add_argument("--netem-seed", type=stream.netem.parse_seed,
                        help="Reset verified directional kernel seeds before each stream in lossy cases")
    parser.add_argument("--output", type=Path, help="Optional JSON receipt output path")
    args = parser.parse_args()
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be positive and finite")

    if any(not math.isfinite(x) or x <= 0 for x in (args.dl_mbit, args.ul_mbit)):
        parser.error("link rates must be positive and finite")
    loss_pct = tuple(args.directional_loss_pct) if args.directional_loss_pct else args.loss_pct
    try:
        down_loss, up_loss = stream.loss_pair(loss_pct, args.delay_ms, args.netem_seed)
    except ValueError as error:
        parser.error(str(error))
    if not DAEMON.is_file() or not CTL.is_file():
        print("Build release binaries first: cargo build --release --bin l2tunneld --bin l2tunnelctl", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("Run with sudo for isolated netns creation.", file=sys.stderr)
        return 2

    tun = ("quic-like", "media-like", "tls-like", "openvpn-like", "raw-packet", "quic", "tcp")
    tap = ("quic-like", "quic", "tcp")
    cells = [
        dict(kind=kind, name=f"{kind}-{level}-{carrier}", layer=layer, carrier=carrier,
             engine="swift-fec" if kind == "hub" else "common-swift", fec=args.fec)
        for kind, level, layer, carriers in (
            ("hub", "l3", "tun", tun), ("hub", "l2", "tap", tap), ("p2p", "l3", "tun", tun),
        )
        for carrier in carriers
    ]
    if args.filter:
        cells = [c for c in cells if args.filter in c["name"]]
        if not cells:
            parser.error("--filter matched no benchmark cases")

    print(
        f"Profile: {args.dl_mbit:.0f}/{args.ul_mbit:.0f} Mbps | {args.delay_ms*2:.0f} ms RTT | "
        f"{down_loss:g}/{up_loss:g}% loss down/up | FEC {args.fec} | Single TCP stream (target >= {args.dl_mbit*0.5:.1f} / {args.ul_mbit*0.5:.1f} Mbps)"
    )
    print(f"{'Cell':<22} {'Layer':<5} {'Carrier':<13} {'RTTms':>7} {'DL Mbps':>9} {'DL%':>6} {'UL Mbps':>9} {'UL%':>6}  Status")
    print("-" * 92)

    results = []
    for spec in cells:
        res = run_cell(**spec, duration_secs=args.duration, dl_mbit=args.dl_mbit, ul_mbit=args.ul_mbit,
                       loss_pct=loss_pct, one_way_delay_ms=args.delay_ms, netem_seed=args.netem_seed)
        results.append(res)
        rtt_s = f"{res['avg_ping_ms']:.1f}" if res.get("avg_ping_ms") is not None else "-"
        status = "PASS" if res["ok"] else f"FAIL ({res.get('error', '')[:45]})"
        print(
            f"{res['name']:<22} {res['layer']:<5} {res['carrier']:<13} {rtt_s:>7} "
            f"{format_direction(res, 'download', 'dl')} {format_direction(res, 'upload', 'ul')}  {status}",
            flush=True,
        )

    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    print("-" * 92)
    print(f"Summary: {passed}/{len(results)} passed ({failed} failed)")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({
            "profile": {
                "dl_mbit": args.dl_mbit,
                "ul_mbit": args.ul_mbit,
                "rtt_ms": args.delay_ms * 2.0,
                "loss_pct": down_loss if down_loss == up_loss else None,
                "dl_loss_pct": down_loss,
                "ul_loss_pct": up_loss,
                "fec": args.fec,
                "netem_seed": args.netem_seed,
                "streams": 1,
                "duration_secs": args.duration,
            },
            "passed": passed,
            "failed": failed,
            "cells": results,
        }, indent=2) + "\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
