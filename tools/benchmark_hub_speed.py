#!/usr/bin/env python3
"""Reproducible isolated-netns Hub v2 vs Legacy v0.3.0 speed & RTT benchmark harness.

Reproduces the production v0.3.0 test conditions (clean LAN, 10% per-direction
Bernoulli loss on L3 TUN & L2 TAP, 70 ms WAN + 10% loss, and 9000 B jumbo MTU)
strictly inside ephemeral owned Linux network namespaces (`hub-bm-srv` <-> `hub-bm-cli`).
Never modifies host routes, bridges, qdiscs, or firewalls.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import benchmark_stream as stream
else:
    import benchmark_stream as stream

ROOT = Path(__file__).resolve().parent.parent
DAEMON = ROOT / "target/release/l2tunneld"
CTL = ROOT / "target/release/l2tunnelctl"

SRV_NS = "hub-bm-srv"
CLI_NS = "hub-bm-cli"
SRV_OUTER = "198.18.20.1"
CLI_OUTER = "198.18.20.2"
SRV_INNER = "10.242.0.1"
CLI_INNER = "10.242.0.2"


PAIR = stream.Pair(SRV_NS, CLI_NS, SRV_OUTER, CLI_OUTER, SRV_INNER, CLI_INNER)


def sh(*args: str, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"cmd failed ({res.returncode}): {' '.join(args)}\n"
            f"stderr={res.stderr}\nstdout={res.stdout}"
        )
    return res


def run_cell(
    *,
    name: str,
    layer: str,
    carrier: str,
    engine: str,
    fec: str | None,
    loss_pct: float,
    one_way_delay_ms: float,
    device_mtu: int,
    duration_secs: float,
    netem_seed: int | None = None,
) -> dict:
    port = 24600
    with tempfile.TemporaryDirectory(prefix=f"l2t-hub-bm-{name}-") as directory, PAIR.network(
        layer=layer, mtu=device_mtu, loss_pct=loss_pct, one_way_delay_ms=one_way_delay_ms, seed=netem_seed,
    ) as trial:
        tmp = Path(directory)
        mode = "l2-switch" if layer == "tap" else "l3-shared-tun"
        init_cmd = [
            str(CTL), "hub", "init",
            "--mode", mode,
            "--output", str(tmp),
        ]
        if layer == "tap":
            init_cmd.extend(["--domain", "1::tun0"])
        else:
            init_cmd.extend(["--host-tun", "0:tun0"])

        if carrier in ("quic-like", "media-like", "tls-like", "openvpn-like"):
            init_cmd.extend(["--udp-bind", f"{SRV_OUTER}:{port}"])
        elif carrier == "tcp":
            init_cmd.extend(["--tcp-bind", f"{SRV_OUTER}:{port}"])
        elif carrier == "quic":
            init_cmd.extend(["--quic-bind", f"{SRV_OUTER}:{port}"])
        else:
            raise ValueError(f"unsupported carrier {carrier}")
        sh(*init_cmd)

        peer_cmd = [
            str(CTL), "hub", "add-peer",
            "--hub-dir", str(tmp),
            "--name", "bench",
            "--carrier", carrier,
            "--remote", f"{SRV_OUTER}:{port}",
            "--device", "tun0",
        ]
        if layer == "tap":
            peer_cmd.extend(["--domain-id", "1"])
        else:
            peer_cmd.extend(["--allowed-ips", f"{CLI_INNER}/32", "--assigned-ipv4", CLI_INNER])
        sh(*peer_cmd)

        # Tune client & server configs for this cell.
        srv_cfg_path = tmp / "hub-server.json"
        srv_cfg = json.loads(srv_cfg_path.read_text())
        if layer == "tap" and srv_cfg.get("domains"):
            srv_cfg["domains"][0]["max_frame_bytes"] = max(device_mtu + 18, 1518)
        srv_cfg_path.write_text(json.dumps(srv_cfg, indent=2))

        cli_cfg_path = tmp / "client-bench.json"
        cli_cfg = json.loads(cli_cfg_path.read_text())
        cli_cfg["engine"] = engine
        if fec is not None:
            cli_cfg["fec"] = fec
        cli_cfg["device_mtu"] = device_mtu
        cli_cfg["path_mtu"] = 1400
        cli_cfg_path.write_text(json.dumps(cli_cfg, indent=2))

        trial.start(SRV_NS, [str(DAEMON), "hub-serve", "--config", str(srv_cfg_path)], tmp / "srv.log")
        time.sleep(0.3)
        trial.start(CLI_NS, [str(DAEMON), "hub-connect", "--config", str(cli_cfg_path)], tmp / "cli.log")
        row = {
            "name": name, "layer": layer, "carrier": carrier, "engine": engine,
            "fec": fec or "auto", "loss_pct": loss_pct, "rtt_injected_ms": one_way_delay_ms * 2,
            "device_mtu": device_mtu, "duration_secs": duration_secs, "ok": False,
        }
        try:
            row["avg_ping_ms"] = PAIR.ping(wait=12, interval=0.1)
            for direction, meter_port in (("upload", 29001), ("download", 29002)):
                sample = trial.measure(direction, meter_port, duration_secs)
                row[direction] = sample
                row[direction + "_mbps"] = sample["mbps"]
            row["ok"] = row["upload_mbps"] > 0 and row["download_mbps"] > 0
            if not row["ok"]:
                row["error"] = "zero TCP goodput"
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            row["error"] = str(exc)
        return row


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated netns Hub v2 vs Legacy v0.3.0 speed benchmark")
    parser.add_argument("--duration", type=float, default=5.0, help="Seconds per TCP direction (default 5.0)")
    parser.add_argument("--filter", type=str, default="", help="Substring filter for cell names")
    parser.add_argument("--netem-seed", type=stream.netem.parse_seed,
                        help="Reset verified directional kernel seeds before each stream in lossy cases")
    parser.add_argument("--output", type=Path, help="Optional JSON receipt output path")
    args = parser.parse_args()
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be positive and finite")

    if not DAEMON.is_file() or not CTL.is_file():
        print("Build release binaries first: cargo build --release --bin l2tunneld --bin l2tunnelctl", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("Run with sudo for isolated netns creation.", file=sys.stderr)
        return 2

    cells = [
        # 1. Clean LAN baseline comparison (v0.3.0 legacy stream vs Hub v2 across carriers)
        dict(name="l3-quic-legacy-clean", layer="tun", carrier="quic", engine="legacy", fec="off", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-quic-v2-clean", layer="tun", carrier="quic", engine="swift-fec", fec="1/8", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l2-quic-legacy-clean", layer="tap", carrier="quic", engine="legacy", fec="off", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l2-quic-v2-clean", layer="tap", carrier="quic", engine="swift-fec", fec="1/8", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-quic-like-v2-clean", layer="tun", carrier="quic-like", engine="swift-fec", fec="1/8", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-openvpn-like-v2-clean", layer="tun", carrier="openvpn-like", engine="swift-fec", fec="1/8", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-tcp-v2-clean", layer="tun", carrier="tcp", engine="direct", fec="off", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=1500),
        # 2. Exact production report impairment: 10% per-direction UDP loss (L3 TUN & L2 TAP)
        dict(name="l3-quic-legacy-10pct-loss", layer="tun", carrier="quic", engine="legacy", fec="off", loss_pct=10.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-quic-v2-10pct-loss", layer="tun", carrier="quic", engine="swift-fec", fec="1/4", loss_pct=10.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l2-quic-legacy-10pct-loss", layer="tap", carrier="quic", engine="legacy", fec="off", loss_pct=10.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l2-quic-v2-10pct-loss", layer="tap", carrier="quic", engine="swift-fec", fec="1/4", loss_pct=10.0, one_way_delay_ms=0.0, device_mtu=1500),
        dict(name="l3-quic-like-v2-10pct-loss", layer="tun", carrier="quic-like", engine="swift-fec", fec="1/4", loss_pct=10.0, one_way_delay_ms=0.0, device_mtu=1500),
        # 3. High-BDP WAN: 70ms RTT + 10% per-direction loss
        dict(name="l3-quic-legacy-70ms-10pct", layer="tun", carrier="quic", engine="legacy", fec="off", loss_pct=10.0, one_way_delay_ms=35.0, device_mtu=1500),
        dict(name="l3-quic-v2-70ms-10pct", layer="tun", carrier="quic", engine="swift-fec", fec="1/4", loss_pct=10.0, one_way_delay_ms=35.0, device_mtu=1500),
        dict(name="l3-quic-like-70ms-10pct", layer="tun", carrier="quic-like", engine="swift-fec", fec="1/4", loss_pct=10.0, one_way_delay_ms=35.0, device_mtu=1500),
        # 4. Jumbo 9000 B inner MTU over 1400 B outer path MTU
        dict(name="l3-quic-like-jumbo-9000", layer="tun", carrier="quic-like", engine="swift-fec", fec="1/8", loss_pct=0.0, one_way_delay_ms=0.0, device_mtu=9000),
    ]

    if args.filter:
        cells = [c for c in cells if args.filter in c["name"]]
        if not cells:
            parser.error("--filter matched no benchmark cases")
    if args.netem_seed is not None and not any(cell["loss_pct"] for cell in cells):
        parser.error("--netem-seed requires at least one lossy case")
    results = []
    print(f"{'Cell':<28} {'Layer':<5} {'Carrier':<13} {'Engine':<10} {'Loss%':<6} {'RTTms':<7} {'UL Mbps':>9} {'DL Mbps':>9} {'OK'}")
    print("-" * 100)
    for spec in cells:
        res = run_cell(duration_secs=args.duration, netem_seed=args.netem_seed if spec["loss_pct"] else None, **spec)
        results.append(res)
        if res.get("ok"):
            rtt_s = f"{res['avg_ping_ms']:.2f}" if res.get("avg_ping_ms") is not None else "-"
            print(
                f"{res['name']:<28} {res['layer']:<5} {res['carrier']:<13} {res['engine']:<10} "
                f"{res['loss_pct']:<6.1f} {rtt_s:<7} {res['upload_mbps']:>9.2f} {res['download_mbps']:>9.2f} PASS"
            )
        else:
            print(f"{res['name']:<28} FAILED: {res.get('error')}")

    failed = [r for r in results if not r.get("ok")]
    summary = {"cells": results, "passed": len(results) - len(failed), "failed": len(failed)}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
