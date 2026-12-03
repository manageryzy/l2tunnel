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
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
DAEMON = ROOT / "target/release/l2tunneld"
CTL = ROOT / "target/release/l2tunnelctl"

SRV_NS = "hub-bm-srv"
CLI_NS = "hub-bm-cli"
SRV_OUTER = "198.18.20.1"
CLI_OUTER = "198.18.20.2"
SRV_INNER = "10.242.0.1"
CLI_INNER = "10.242.0.2"


def sh(*args: str, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"cmd failed ({res.returncode}): {' '.join(args)}\n"
            f"stderr={res.stderr}\nstdout={res.stdout}"
        )
    return res


def cleanup_namespaces() -> None:
    for ns in (SRV_NS, CLI_NS):
        sh("ip", "netns", "delete", ns, check=False)


def setup_namespaces(loss_pct: float = 0.0, one_way_delay_ms: float = 0.0, layer: str = "tun", mtu: int = 1500) -> None:
    cleanup_namespaces()
    sh("ip", "netns", "add", SRV_NS)
    sh("ip", "netns", "add", CLI_NS)
    sh("ip", "link", "add", "hveth-s", "type", "veth", "peer", "name", "hveth-c")
    sh("ip", "link", "set", "hveth-s", "netns", SRV_NS)
    sh("ip", "link", "set", "hveth-c", "netns", CLI_NS)

    dev_mode = "tap" if layer == "tap" else "tun"
    for ns, veth, outer_ip, inner_ip in (
        (SRV_NS, "hveth-s", SRV_OUTER, SRV_INNER),
        (CLI_NS, "hveth-c", CLI_OUTER, CLI_INNER),
    ):
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
        sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"{outer_ip}/24", "dev", veth)
        sh("ip", "netns", "exec", ns, "ip", "link", "set", veth, "mtu", "1500", "up")
        sh("ip", "netns", "exec", ns, "ip", "tuntap", "add", "dev", "tun0", "mode", dev_mode)
        sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"{inner_ip}/24", "dev", "tun0")
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "tun0", "mtu", str(mtu), "up")
        if loss_pct > 0.0 or one_way_delay_ms > 0.0:
            qdisc = ["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", veth, "root", "netem"]
            if one_way_delay_ms > 0.0:
                qdisc.extend(["delay", f"{one_way_delay_ms:.1f}ms"])
            if loss_pct > 0.0:
                qdisc.extend(["loss", f"{loss_pct:.2f}%"])
            sh(*qdisc)


def write_meter_script(path: Path) -> None:
    path.write_text(
        "import socket, sys, time\n"
        "mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
        "dur = float(sys.argv[4])\n"
        "if mode == 'srv_rx':\n"
        "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "    s.bind((host, port)); s.listen(1); s.settimeout(dur + 15)\n"
        "    c, _ = s.accept(); c.settimeout(dur + 10)\n"
        "    t0 = None; total = 0\n"
        "    while True:\n"
        "        d = c.recv(65536)\n"
        "        if not d: break\n"
        "        if t0 is None: t0 = time.monotonic()\n"
        "        total += len(d)\n"
        "    elapsed = max(time.monotonic() - (t0 or time.monotonic()), 1e-6)\n"
        "    c.close(); s.close()\n"
        "    print(f'{total * 8.0 / elapsed / 1e6:.2f}')\n"
        "elif mode == 'cli_tx':\n"
        "    c = socket.create_connection((host, port), timeout=10)\n"
        "    buf = b'A' * 65536\n"
        "    end = time.monotonic() + dur\n"
        "    while time.monotonic() < end:\n"
        "        c.sendall(buf)\n"
        "    c.shutdown(socket.SHUT_WR); c.close()\n"
        "elif mode == 'srv_tx':\n"
        "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "    s.bind((host, port)); s.listen(1); s.settimeout(dur + 15)\n"
        "    c, _ = s.accept(); c.settimeout(dur + 10)\n"
        "    buf = b'B' * 65536\n"
        "    end = time.monotonic() + dur\n"
        "    while time.monotonic() < end:\n"
        "        try: c.sendall(buf)\n"
        "        except OSError: break\n"
        "    try: c.shutdown(socket.SHUT_WR)\n"
        "    except OSError: pass\n"
        "    c.close(); s.close()\n"
        "elif mode == 'cli_rx':\n"
        "    c = socket.create_connection((host, port), timeout=10)\n"
        "    c.settimeout(dur + 10)\n"
        "    t0 = None; total = 0\n"
        "    while True:\n"
        "        d = c.recv(65536)\n"
        "        if not d: break\n"
        "        if t0 is None: t0 = time.monotonic()\n"
        "        total += len(d)\n"
        "    elapsed = max(time.monotonic() - (t0 or time.monotonic()), 1e-6)\n"
        "    c.close()\n"
        "    print(f'{total * 8.0 / elapsed / 1e6:.2f}')\n"
    )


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
) -> dict:
    port = 24600
    tmp = Path(tempfile.mkdtemp(prefix=f"l2t-hub-bm-{name}-"))
    meter = tmp / "meter.py"
    write_meter_script(meter)
    srv_proc = None
    cli_proc = None
    try:
        setup_namespaces(loss_pct=loss_pct, one_way_delay_ms=one_way_delay_ms, layer=layer, mtu=device_mtu)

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

        srv_log = (tmp / "srv.log").open("w")
        cli_log = (tmp / "cli.log").open("w")
        srv_proc = subprocess.Popen(
            ["ip", "netns", "exec", SRV_NS, str(DAEMON), "hub-serve", "--config", str(srv_cfg_path)],
            stdout=srv_log,
            stderr=subprocess.STDOUT,
        )
        time.sleep(0.3)
        cli_proc = subprocess.Popen(
            ["ip", "netns", "exec", CLI_NS, str(DAEMON), "hub-connect", "--config", str(cli_cfg_path)],
            stdout=cli_log,
            stderr=subprocess.STDOUT,
        )

        # Wait for tunnel ping readiness.
        ready = False
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            r = subprocess.run(
                ["ip", "netns", "exec", CLI_NS, "ping", "-n", "-c", "1", "-W", "1", SRV_INNER],
                capture_output=True,
                text=True,
            )
            if r.returncode == 0:
                ready = True
                break
            time.sleep(0.2)
        if not ready:
            return {
                "name": name,
                "ok": False,
                "error": f"tunnel not ready; cli_log={(tmp / 'cli.log').read_text(errors='replace')[-400:]}",
            }

        # 5-probe ICMP ping RTT
        ping_r = subprocess.run(
            ["ip", "netns", "exec", CLI_NS, "ping", "-n", "-c", "5", "-i", "0.1", "-W", "2", SRV_INNER],
            capture_output=True,
            text=True,
        )
        m_rtt = re.search(r"min/avg/max/mdev = [\d.]+/([\d.]+)/", ping_r.stdout)
        avg_rtt_ms = float(m_rtt.group(1)) if m_rtt else None

        # Upload TCP goodput
        rx_p = subprocess.Popen(
            ["ip", "netns", "exec", SRV_NS, sys.executable, str(meter), "srv_rx", SRV_INNER, "29001", str(duration_secs)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.2)
        tx_r = subprocess.run(
            ["ip", "netns", "exec", CLI_NS, sys.executable, str(meter), "cli_tx", SRV_INNER, "29001", str(duration_secs)],
            capture_output=True,
            text=True,
            timeout=duration_secs + 15,
        )
        ul_out, _ = rx_p.communicate(timeout=15)
        upload_mbps = float(ul_out.strip()) if ul_out.strip() else 0.0

        # Download TCP goodput
        tx_p = subprocess.Popen(
            ["ip", "netns", "exec", SRV_NS, sys.executable, str(meter), "srv_tx", SRV_INNER, "29002", str(duration_secs)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.2)
        dl_r = subprocess.run(
            ["ip", "netns", "exec", CLI_NS, sys.executable, str(meter), "cli_rx", SRV_INNER, "29002", str(duration_secs)],
            capture_output=True,
            text=True,
            timeout=duration_secs + 15,
        )
        try:
            tx_p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            tx_p.kill()
            tx_p.communicate()
        download_mbps = float(dl_r.stdout.strip()) if dl_r.stdout.strip() else 0.0

        ok = tx_r.returncode == 0 and dl_r.returncode == 0 and upload_mbps > 0 and download_mbps > 0
        out = {
            "name": name,
            "ok": ok,
            "layer": layer,
            "carrier": carrier,
            "engine": engine,
            "fec": fec or "auto",
            "loss_pct": loss_pct,
            "rtt_injected_ms": one_way_delay_ms * 2.0,
            "device_mtu": device_mtu,
            "avg_ping_ms": avg_rtt_ms,
            "upload_mbps": upload_mbps,
            "download_mbps": download_mbps,
        }
        if not ok:
            out["error"] = (
                f"tx_rc={tx_r.returncode} dl_rc={dl_r.returncode} "
                f"ul={upload_mbps} dl={download_mbps} "
                f"tx_err={tx_r.stderr.strip()[-200:]} dl_err={dl_r.stderr.strip()[-200:]} "
                f"srv_log={(tmp / 'srv.log').read_text(errors='replace')[-200:]} "
                f"cli_log={(tmp / 'cli.log').read_text(errors='replace')[-200:]}"
            )
        return out
    finally:
        for p in (cli_proc, srv_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        cleanup_namespaces()


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated netns Hub v2 vs Legacy v0.3.0 speed benchmark")
    parser.add_argument("--duration", type=float, default=5.0, help="Seconds per TCP direction (default 5.0)")
    parser.add_argument("--filter", type=str, default="", help="Substring filter for cell names")
    parser.add_argument("--output", type=Path, help="Optional JSON receipt output path")
    args = parser.parse_args()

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
    results = []
    print(f"{'Cell':<28} {'Layer':<5} {'Carrier':<13} {'Engine':<10} {'Loss%':<6} {'RTTms':<7} {'UL Mbps':>9} {'DL Mbps':>9} {'OK'}")
    print("-" * 100)
    for spec in cells:
        res = run_cell(duration_secs=args.duration, **spec)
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
