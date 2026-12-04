#!/usr/bin/env python3
"""Isolated Linux netns single-stream TCP benchmark at 100/10 Mbps, 70 ms RTT, 10% per-direction loss.

Evaluates ALL runnable Hub v2 carriers (L3 TUN + L2 TAP) and P2P Common carriers (L3 TUN)
against the target threshold: >= 50% of link speed limits on a SINGLE TCP stream:
  - 100 Mbps downlink (server -> client): >= 50.0 Mbps
  -  10 Mbps uplink   (client -> server): >=  5.0 Mbps
  -  70 ms nominal RTT (35 ms each way) + 10% independent Bernoulli loss per direction.

Runs strictly inside ephemeral owned namespaces (`bm100-srv` <-> `bm100-cli`).
Never modifies host routes, interfaces, sysctls, or firewalls.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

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


def sh(*args: str, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess:
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"cmd failed ({res.returncode}): {' '.join(args)}\nstderr={res.stderr}\nstdout={res.stdout}"
        )
    return res


def ns_cmd(ns: str, *args: str) -> list[str]:
    return ["ip", "netns", "exec", ns, *args]


def cleanup_namespaces() -> None:
    for ns in (SRV_NS, CLI_NS):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)


def setup_namespaces(
    *,
    layer: str,
    dl_mbit: float = 100.0,
    ul_mbit: float = 10.0,
    one_way_delay_ms: float = 35.0,
    loss_pct: float = 10.0,
    mtu: int = 1500,
) -> None:
    cleanup_namespaces()
    sh("ip", "netns", "add", SRV_NS)
    sh("ip", "netns", "add", CLI_NS)
    sh("ip", "link", "add", "hveth-s", "type", "veth", "peer", "name", "hveth-c")
    sh("ip", "link", "set", "hveth-s", "netns", SRV_NS)
    sh("ip", "link", "set", "hveth-c", "netns", CLI_NS)

    dev_mode = "tap" if layer == "tap" else "tun"
    for ns, veth, outer_ip, inner_ip, rate_mbit in (
        (SRV_NS, "hveth-s", SRV_OUTER, SRV_INNER, dl_mbit),
        (CLI_NS, "hveth-c", CLI_OUTER, CLI_INNER, ul_mbit),
    ):
        sh(*ns_cmd(ns, "ip", "link", "set", "lo", "up"))
        sh(*ns_cmd(ns, "ip", "addr", "add", f"{outer_ip}/24", "dev", veth))
        sh(*ns_cmd(ns, "ip", "link", "set", veth, "mtu", "1500", "txqueuelen", "10000", "up"))
        sh(*ns_cmd(ns, "ip", "tuntap", "add", "dev", "tun0", "mode", dev_mode))
        sh(*ns_cmd(ns, "ip", "addr", "add", f"{inner_ip}/24", "dev", "tun0"))
        sh(*ns_cmd(ns, "ip", "link", "set", "tun0", "mtu", str(mtu), "txqueuelen", "4000", "up"))
        qdisc = [
            *ns_cmd(ns, "tc", "qdisc", "add", "dev", veth, "root", "netem"),
            "delay", f"{one_way_delay_ms:.1f}ms",
            "rate", f"{rate_mbit:.1f}mbit",
            "limit", "40000",
        ]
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
        "    s.bind((host, port)); s.listen(1); s.settimeout(dur + 20)\n"
        "    c, _ = s.accept(); c.settimeout(dur + 15)\n"
        "    t0 = None; total = 0\n"
        "    while True:\n"
        "        d = c.recv(65536)\n"
        "        if not d: break\n"
        "        if t0 is None: t0 = time.monotonic()\n"
        "        total += len(d)\n"
        "    elapsed = max(time.monotonic() - (t0 or time.monotonic()), 1e-6)\n"
        "    c.close(); s.close()\n"
        "    print(f'{total * 8.0 / elapsed / 1e6:.2f}', flush=True)\n"
        "elif mode == 'cli_tx':\n"
        "    c = socket.create_connection((host, port), timeout=15)\n"
        "    c.settimeout(dur + 15)\n"
        "    buf = b'A' * 65536\n"
        "    end = time.monotonic() + dur\n"
        "    while time.monotonic() < end:\n"
        "        c.sendall(buf)\n"
        "    c.shutdown(socket.SHUT_WR); c.close()\n"
        "elif mode == 'srv_tx':\n"
        "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "    s.bind((host, port)); s.listen(1); s.settimeout(dur + 20)\n"
        "    c, _ = s.accept(); c.settimeout(dur + 15)\n"
        "    buf = b'B' * 65536\n"
        "    end = time.monotonic() + dur\n"
        "    while time.monotonic() < end:\n"
        "        try: c.sendall(buf)\n"
        "        except OSError: break\n"
        "    try: c.shutdown(socket.SHUT_WR)\n"
        "    except OSError: pass\n"
        "    c.close(); s.close()\n"
        "elif mode == 'cli_rx':\n"
        "    c = socket.create_connection((host, port), timeout=15)\n"
        "    c.settimeout(dur + 15)\n"
        "    t0 = None; total = 0\n"
        "    while True:\n"
        "        d = c.recv(65536)\n"
        "        if not d: break\n"
        "        if t0 is None: t0 = time.monotonic()\n"
        "        total += len(d)\n"
        "    elapsed = max(time.monotonic() - (t0 or time.monotonic()), 1e-6)\n"
        "    c.close()\n"
        "    print(f'{total * 8.0 / elapsed / 1e6:.2f}', flush=True)\n"
    )


def gen_tls_certs(sec: Path) -> None:
    sh(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", str(sec / "server.key.pem"), "-out", str(sec / "server.crt.pem"),
        "-days", "1", "-subj", "/CN=l2tunnel.local",
        "-addext", "subjectAltName=DNS:l2tunnel.local",
        "-addext", "basicConstraints=critical,CA:FALSE",
    )
    sh("openssl", "x509", "-in", str(sec / "server.crt.pem"), "-outform", "DER", "-out", str(sec / "server.crt"))
    sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(sec / "server.key.pem"), "-outform", "DER", "-out", str(sec / "server.key"))
    for p in sec.iterdir():
        os.chmod(p, 0o600)


def measure_ping_and_streams(meter: Path, duration_secs: float) -> tuple[float | None, float, float, str]:
    # Wait for tunnel readiness via ICMP ping.
    ready = False
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        r = subprocess.run(
            ns_cmd(CLI_NS, "ping", "-n", "-c", "1", "-W", "2", SRV_INNER),
            capture_output=True,
            text=True,
        )
        if r.returncode == 0:
            ready = True
            break
        time.sleep(0.25)
    if not ready:
        return None, 0.0, 0.0, "tunnel not ready (ping failed)"

    ping_r = subprocess.run(
        ns_cmd(CLI_NS, "ping", "-n", "-c", "5", "-i", "0.15", "-W", "2", SRV_INNER),
        capture_output=True,
        text=True,
    )
    m_rtt = re.search(r"min/avg/max/mdev = [\d.]+/([\d.]+)/", ping_r.stdout)
    avg_rtt = float(m_rtt.group(1)) if m_rtt else None

    # 1. Downlink single TCP stream (100 Mbps link limit: server -> client)
    tx_p = subprocess.Popen(
        ns_cmd(SRV_NS, sys.executable, str(meter), "srv_tx", SRV_INNER, "29101", str(duration_secs)),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(0.25)
    dl_err = ""
    try:
        dl_r = subprocess.run(
            ns_cmd(CLI_NS, sys.executable, str(meter), "cli_rx", SRV_INNER, "29101", str(duration_secs)),
            capture_output=True, text=True, timeout=duration_secs + 25,
        )
        dl_mbps = float(dl_r.stdout.strip()) if dl_r.stdout.strip() else 0.0
        if dl_r.returncode != 0:
            dl_err = dl_r.stderr.strip()[-180:]
    except subprocess.TimeoutExpired:
        dl_mbps = 0.0
        dl_err = "dl timeout"
    try:
        tx_p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        tx_p.kill()
        tx_p.communicate()

    time.sleep(0.3)

    # 2. Uplink single TCP stream (10 Mbps link limit: client -> server)
    rx_p = subprocess.Popen(
        ns_cmd(SRV_NS, sys.executable, str(meter), "srv_rx", SRV_INNER, "29102", str(duration_secs)),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(0.25)
    ul_err = ""
    try:
        tx_r = subprocess.run(
            ns_cmd(CLI_NS, sys.executable, str(meter), "cli_tx", SRV_INNER, "29102", str(duration_secs)),
            capture_output=True, text=True, timeout=duration_secs + 25,
        )
        if tx_r.returncode != 0:
            ul_err = tx_r.stderr.strip()[-180:]
    except subprocess.TimeoutExpired:
        ul_err = "ul timeout"
    try:
        ul_out, _ = rx_p.communicate(timeout=15)
        ul_mbps = float(ul_out.strip()) if ul_out.strip() else 0.0
    except subprocess.TimeoutExpired:
        rx_p.kill()
        rx_p.communicate()
        ul_mbps = 0.0
        ul_err = ul_err or "ul rx timeout"

    err = "; ".join(x for x in (dl_err, ul_err) if x)
    return avg_rtt, dl_mbps, ul_mbps, err


def run_hub_cell(
    *,
    name: str,
    layer: str,
    carrier: str,
    engine: str,
    fec: str,
    duration_secs: float,
    dl_mbit: float,
    ul_mbit: float,
    loss_pct: float,
    one_way_delay_ms: float,
) -> dict:
    srv_proc = cli_proc = None
    with tempfile.TemporaryDirectory(prefix=f"l2t-bm100-{name}-") as td:
        tmp = Path(td)
        meter = tmp / "meter.py"
        write_meter_script(meter)
        try:
            setup_namespaces(
                layer=layer,
                dl_mbit=dl_mbit,
                ul_mbit=ul_mbit,
                one_way_delay_ms=one_way_delay_ms,
                loss_pct=loss_pct,
                mtu=1500,
            )
            port = 24700
            mode = "l2-switch" if layer == "tap" else "l3-shared-tun"
            init_cmd = [str(CTL), "hub", "init", "--mode", mode, "--output", str(tmp)]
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
            elif carrier == "raw-packet":
                init_cmd.extend(["--raw-bind", f"{SRV_OUTER}:{port}"])
                for ns, local_ip, peer_ip, pflag in (
                    (CLI_NS, CLI_OUTER, SRV_OUTER, "--dport"),
                    (SRV_NS, SRV_OUTER, CLI_OUTER, "--sport"),
                ):
                    sh(
                        *ns_cmd(
                            ns, "iptables", "-I", "OUTPUT", "1",
                            "-p", "tcp", "-s", local_ip, "-d", peer_ip,
                            pflag, str(port), "--tcp-flags", "RST", "RST",
                            "-m", "mark", "!", "--mark", hex(RAW_MARK), "-j", "DROP",
                        )
                    )
            else:
                raise ValueError(f"unsupported hub carrier {carrier}")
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

            srv_cfg_path = tmp / "hub-server.json"
            srv_cfg = json.loads(srv_cfg_path.read_text())
            if carrier == "raw-packet":
                srv_cfg["raw_mark"] = RAW_MARK
            if carrier == "tcp":
                srv_cfg["tcp_raw_capsule"] = "on"
            srv_cfg_path.write_text(json.dumps(srv_cfg, indent=2))

            cli_cfg_path = tmp / "client-bench.json"
            cli_cfg = json.loads(cli_cfg_path.read_text())
            cli_cfg["engine"] = engine
            cli_cfg["fec"] = fec
            cli_cfg["device_mtu"] = 1500
            cli_cfg["path_mtu"] = 1400
            if carrier == "raw-packet":
                cli_cfg["raw_mark"] = RAW_MARK
            if carrier == "tcp":
                cli_cfg["tcp_raw_capsule"] = "on"
            cli_cfg_path.write_text(json.dumps(cli_cfg, indent=2))

            srv_log = (tmp / "srv.log").open("w")
            cli_log = (tmp / "cli.log").open("w")
            srv_proc = subprocess.Popen(
                ns_cmd(SRV_NS, str(DAEMON), "hub-serve", "--config", str(srv_cfg_path)),
                stdout=srv_log, stderr=subprocess.STDOUT,
            )
            time.sleep(0.35)
            cli_proc = subprocess.Popen(
                ns_cmd(CLI_NS, str(DAEMON), "hub-connect", "--config", str(cli_cfg_path)),
                stdout=cli_log, stderr=subprocess.STDOUT,
            )

            avg_rtt, dl_mbps, ul_mbps, err = measure_ping_and_streams(meter, duration_secs)
            dl_pass = dl_mbps >= dl_mbit * 0.5
            ul_pass = ul_mbps >= ul_mbit * 0.5
            res = {
                "name": name,
                "topology": "hub",
                "layer": layer,
                "carrier": carrier,
                "engine": engine,
                "fec": fec,
                "avg_ping_ms": avg_rtt,
                "dl_mbps": dl_mbps,
                "ul_mbps": ul_mbps,
                "dl_pct": round(100.0 * dl_mbps / dl_mbit, 1),
                "ul_pct": round(100.0 * ul_mbps / ul_mbit, 1),
                "ok": dl_pass and ul_pass,
                "error": err,
            }
            if not res["ok"] and not err:
                res["error"] = f"below 50% target (DL={dl_mbps:.2f}/{dl_mbit*0.5:.1f}, UL={ul_mbps:.2f}/{ul_mbit*0.5:.1f})"
            return res
        finally:
            for p in (cli_proc, srv_proc):
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()
            cleanup_namespaces()


def build_openvpn_plan(base_plan_path: Path, out_path: Path, path_mtu: int) -> None:
    doc = json.loads(base_plan_path.read_text())
    control_arq = dict(doc["runtime"]["control"]["recovery"])
    control_arq["max_retries"] = max(int(control_arq.get("max_retries", 8)), 24)
    control_arq["initial_rto_micros"] = 100_000
    doc["outer_carrier"] = {
        "version": 1,
        "backend": "openvpn_wire_common",
        "max_record_bytes": path_mtu - 29,
        "control_arq": control_arq,
        "handshake_timeout_micros": 15_000_000,
        "lifetime_micros": 600_000_000,
        "packet_slots": 512,
        "stream_bytes": 131_072,
        "poll_interval_micros": 250,
        "work_limit": 256,
        "wire_budget": {
            "interval_micros": 1000,
            "packets": 512,
            "ip_bytes": 768_000,
            "reserved_control_packets": 16,
            "reserved_control_bytes": 16_384,
            "maximum_control_packets": 128,
        },
    }
    out_path.write_text(json.dumps(doc, indent=2) + "\n")


def run_p2p_cell(
    *,
    name: str,
    layer: str,
    carrier: str,
    fec: str,
    duration_secs: float,
    dl_mbit: float,
    ul_mbit: float,
    loss_pct: float,
    one_way_delay_ms: float,
) -> dict:
    srv_proc = cli_proc = None
    with tempfile.TemporaryDirectory(prefix=f"l2t-bm100-{name}-") as td:
        tmp = Path(td)
        sec = tmp / "sec"
        sec.mkdir(mode=0o700)
        meter = tmp / "meter.py"
        write_meter_script(meter)
        try:
            setup_namespaces(
                layer=layer,
                dl_mbit=dl_mbit,
                ul_mbit=ul_mbit,
                one_way_delay_ms=one_way_delay_ms,
                loss_pct=loss_pct,
                mtu=1500,
            )
            # Generate Common credentials.
            sh(str(CTL), "key", "generate", "--private", str(sec / "member.pk8"), "--public", str(sec / "member.pub"))
            sh(str(CTL), "key", "generate-noise", "--private", str(sec / "noise-srv.key"), "--public", str(sec / "noise-srv.pub"))
            sh(str(CTL), "key", "generate-noise", "--private", str(sec / "noise-cli.key"), "--public", str(sec / "noise-cli.pub"))
            sh(str(CTL), "key", "generate-secret", "--output", str(sec / "admission.key"))
            sh(str(CTL), "key", "generate-secret", "--output", str(sec / "cookie.key"))
            for p in sec.iterdir():
                os.chmod(p, 0o600)
            gen_tls_certs(sec)

            path_mtu = 1480
            overhead_map = {
                "quic-like": 49, "media-like": 49, "tls-like": 49,
                "openvpn-like": 50, "raw-packet": 66, "tcp": 91, "quic": 177,
            }
            tuned = tmp / "tuned.json"
            plan_path = tmp / "plan.json"
            sh(
                str(CTL), "plan", "tune",
                "--input", str(BASE_PLAN),
                "--output", str(tuned),
                "--device-mtu", "1500",
                "--path-mtu", str(path_mtu),
                "--repair", fec,
                "--overhead-bytes", str(overhead_map[carrier]),
                "--force",
            )
            # Tune Common plan wire rates for 100/10 asymmetric link (forward=client->server 10M, reverse=server->client 100M).
            pdoc = json.loads(tuned.read_text())
            for k, rate_bps in (("forward", int(ul_mbit * 1_000_000)), ("reverse", int(dl_mbit * 1_000_000))):
                if k in pdoc.get("traffic", {}):
                    pdoc["traffic"][k]["rate_bytes_per_second"] = max(rate_bps // 8, 125_000)
            tuned.write_text(json.dumps(pdoc, indent=2) + "\n")
            if carrier == "openvpn-like":
                build_openvpn_plan(tuned, plan_path, path_mtu)
            else:
                shutil.copyfile(tuned, plan_path)

            port = 24800
            srv_sock = tmp / "srv.sock"
            cli_sock = tmp / "cli.sock"
            common_args = [
                "--record-profile", "common",
                "--common-transaction-plan", str(plan_path),
                "--duplex", "full",
                "--compression", "off",
                "--layer", layer,
                "--max-packet", "1500",
                "--max-path-mtu", str(path_mtu),
                "--noise-profile", "ik",
                "--session-admission-key-file", str(sec / "admission.key"),
            ]
            srv_args = [
                str(DAEMON), "serve", *common_args,
                "--carrier", carrier,
                "--device", "tun0",
                "--control-socket", str(srv_sock),
                "--noise-private-key-file", str(sec / "noise-srv.key"),
                "--noise-peer-key-file", str(sec / "noise-cli.pub"),
                "--session-cookie-key-file", str(sec / "cookie.key"),
                "--allow-key", str(sec / "member.pub"),
            ]
            cli_args = [
                str(DAEMON), "connect", *common_args,
                "--carrier", carrier,
                "--device", "tun0",
                "--control-socket", str(cli_sock),
                "--noise-private-key-file", str(sec / "noise-cli.key"),
                "--noise-peer-key-file", str(sec / "noise-srv.pub"),
                "--identity", str(sec / "member.pk8"),
            ]

            if carrier in ("quic-like", "media-like", "tls-like"):
                srv_args += ["--udp-bind", f"{SRV_OUTER}:{port}", "--udp-peer", f"{CLI_OUTER}:{port}"]
                cli_args += ["--udp-bind", f"{CLI_OUTER}:{port}", "--udp-peer", f"{SRV_OUTER}:{port}"]
            elif carrier == "openvpn-like":
                srv_args += [
                    "--udp-cover", "quic-like",
                    "--udp-bind", f"{SRV_OUTER}:{port}", "--udp-peer", f"{CLI_OUTER}:{port}",
                    "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
                ]
                cli_args += [
                    "--udp-cover", "quic-like",
                    "--udp-bind", f"{CLI_OUTER}:{port}", "--udp-peer", f"{SRV_OUTER}:{port}",
                    "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
                ]
            elif carrier in ("tcp", "quic"):
                mpol = tmp / "maintained.json"
                if carrier == "tcp":
                    mpol.write_text(json.dumps({
                        "version": 1,
                        "first": {"client": f"{CLI_OUTER}:{port + 1}", "server": f"{SRV_OUTER}:{port}"},
                        "second": None,
                        "geometry": {
                            "path_mtu": path_mtu,
                            "max_record_bytes": path_mtu - 70,
                            "max_bootstrap_bytes": path_mtu - 70,
                            "charged_overhead_bytes": 70,
                            "bootstrap_overhead_bytes": 70,
                            "framing_bytes": 5,
                        },
                        "transport": {"kind": "tls", "record_timeout_micros": 5_000_000},
                    }))
                    srv_args += ["--tcp-raw-capsule", "on"]
                    cli_args += ["--tcp-raw-capsule", "on"]
                    cover_arg = "tls-like"
                else:
                    mpol.write_text(json.dumps({
                        "version": 1,
                        "first": {"client": f"{CLI_OUTER}:{port + 1}", "server": f"{SRV_OUTER}:{port}"},
                        "second": None,
                        "geometry": {
                            "path_mtu": path_mtu,
                            "max_record_bytes": path_mtu - 156,
                            "max_bootstrap_bytes": path_mtu - 204,
                            "charged_overhead_bytes": 156,
                            "bootstrap_overhead_bytes": 204,
                            "framing_bytes": 0,
                        },
                        "transport": {
                            "kind": "quic",
                            "application_id": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                            "queued_datagrams": 128,
                            "control_window_bytes": 131072,
                            "idle_timeout_micros": 30_000_000,
                            "io_timeout_micros": 5_000_000,
                        },
                    }))
                    cover_arg = "quic-like"
                srv_args += [
                    "--udp-cover", cover_arg, "--maintained-policy", str(mpol),
                    "--listen", f"{SRV_OUTER}:{port}",
                    "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
                ]
                cli_args += [
                    "--udp-cover", cover_arg, "--maintained-policy", str(mpol),
                    "--remote", f"{SRV_OUTER}:{port}",
                    "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
                ]
                if carrier == "tcp":
                    cli_args += ["--sni", "cdn.example.net"]
            elif carrier == "raw-packet":
                for ns, lip, lport, pip, pport in (
                    (SRV_NS, SRV_OUTER, port, CLI_OUTER, port + 1),
                    (CLI_NS, CLI_OUTER, port + 1, SRV_OUTER, port),
                ):
                    sh(
                        *ns_cmd(
                            ns, "iptables", "-I", "OUTPUT", "1",
                            "-p", "tcp", "-s", lip, "--sport", str(lport),
                            "-d", pip, "--dport", str(pport),
                            "--tcp-flags", "RST", "RST",
                            "-m", "mark", "!", "--mark", hex(77), "-j", "DROP",
                        )
                    )
                pkt_cfg = {
                    "mtu": path_mtu, "protection": "aead", "queue_packets": 64,
                    "horizon_bytes": 1_048_576, "minimum_transfer_bytes": 65536,
                    "bytes_per_second": 125_000_000, "packets_per_second": 200_000,
                    "burst_bytes": 1_048_576, "burst_packets": 1024,
                    "max_key_packets": 268_435_456, "max_key_bytes": 1_099_511_627_776,
                }
                rpol_srv = tmp / "raw_srv.json"
                rpol_cli = tmp / "raw_cli.json"
                rpol_srv.write_text(json.dumps({
                    "version": 1, "profile": "raw-common-carrier-v1",
                    "forward": {"local": f"{SRV_OUTER}:{port}", "peer": f"{CLI_OUTER}:{port + 1}"},
                    "reverse": None, "packet": pkt_cfg,
                }))
                rpol_cli.write_text(json.dumps({
                    "version": 1, "profile": "raw-common-carrier-v1",
                    "forward": {"local": f"{CLI_OUTER}:{port + 1}", "peer": f"{SRV_OUTER}:{port}"},
                    "reverse": None, "packet": pkt_cfg,
                }))
                srv_args += [
                    "--udp-cover", "tls-like", "--raw-mark", "77", "--raw-policy", str(rpol_srv),
                    "--listen", f"{SRV_OUTER}:{port}",
                    "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
                ]
                cli_args += [
                    "--udp-cover", "tls-like", "--raw-mark", "77", "--raw-policy", str(rpol_cli),
                    "--remote", f"{SRV_OUTER}:{port}",
                    "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
                ]

            srv_log = (tmp / "srv.log").open("w")
            cli_log = (tmp / "cli.log").open("w")
            srv_proc = subprocess.Popen(ns_cmd(SRV_NS, *srv_args), stdout=srv_log, stderr=subprocess.STDOUT)
            time.sleep(0.35)
            cli_proc = subprocess.Popen(ns_cmd(CLI_NS, *cli_args), stdout=cli_log, stderr=subprocess.STDOUT)

            avg_rtt, dl_mbps, ul_mbps, err = measure_ping_and_streams(meter, duration_secs)
            dl_pass = dl_mbps >= dl_mbit * 0.5
            ul_pass = ul_mbps >= ul_mbit * 0.5
            res = {
                "name": name,
                "topology": "p2p",
                "layer": layer,
                "carrier": carrier,
                "engine": "common-swift",
                "fec": fec,
                "avg_ping_ms": avg_rtt,
                "dl_mbps": dl_mbps,
                "ul_mbps": ul_mbps,
                "dl_pct": round(100.0 * dl_mbps / dl_mbit, 1),
                "ul_pct": round(100.0 * ul_mbps / ul_mbit, 1),
                "ok": dl_pass and ul_pass,
                "error": err,
            }
            if not res["ok"] and not err:
                res["error"] = f"below 50% target (DL={dl_mbps:.2f}/{dl_mbit*0.5:.1f}, UL={ul_mbps:.2f}/{ul_mbit*0.5:.1f})"
            return res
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
    parser = argparse.ArgumentParser(description="100/10 Mbps 70ms 10% single-stream TCP benchmark across all carriers")
    parser.add_argument("--duration", type=float, default=6.0, help="Seconds per TCP direction (default 6.0)")
    parser.add_argument("--filter", type=str, default="", help="Substring filter for cell names")
    parser.add_argument("--dl-mbit", type=float, default=100.0)
    parser.add_argument("--ul-mbit", type=float, default=10.0)
    parser.add_argument("--loss-pct", type=float, default=10.0)
    parser.add_argument("--delay-ms", type=float, default=35.0, help="One-way delay ms (35ms = 70ms RTT)")
    parser.add_argument("--output", type=Path, help="Optional JSON receipt output path")
    args = parser.parse_args()

    if not DAEMON.is_file() or not CTL.is_file():
        print("Build release binaries first: cargo build --release --bin l2tunneld --bin l2tunnelctl", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("Run with sudo for isolated netns creation.", file=sys.stderr)
        return 2

    cells = [
        # Hub v2 L3 TUN (all 7 carriers)
        dict(kind="hub", name="hub-l3-quic-like", layer="tun", carrier="quic-like", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-media-like", layer="tun", carrier="media-like", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-tls-like", layer="tun", carrier="tls-like", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-openvpn-like", layer="tun", carrier="openvpn-like", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-raw-packet", layer="tun", carrier="raw-packet", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-quic", layer="tun", carrier="quic", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l3-tcp", layer="tun", carrier="tcp", engine="swift-fec", fec="1/4"),
        # Hub v2 L2 TAP
        dict(kind="hub", name="hub-l2-quic-like", layer="tap", carrier="quic-like", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l2-quic", layer="tap", carrier="quic", engine="swift-fec", fec="1/4"),
        dict(kind="hub", name="hub-l2-tcp", layer="tap", carrier="tcp", engine="swift-fec", fec="1/4"),
        # P2P Common L3 TUN (all 7 carriers)
        dict(kind="p2p", name="p2p-l3-quic-like", layer="tun", carrier="quic-like", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-media-like", layer="tun", carrier="media-like", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-tls-like", layer="tun", carrier="tls-like", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-openvpn-like", layer="tun", carrier="openvpn-like", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-raw-packet", layer="tun", carrier="raw-packet", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-quic", layer="tun", carrier="quic", fec="1/4"),
        dict(kind="p2p", name="p2p-l3-tcp", layer="tun", carrier="tcp", fec="1/4"),
    ]
    if args.filter:
        cells = [c for c in cells if args.filter in c["name"]]

    print(
        f"Profile: {args.dl_mbit:.0f}/{args.ul_mbit:.0f} Mbps | {args.delay_ms*2:.0f} ms RTT | "
        f"{args.loss_pct:.0f}% loss/dir | Single TCP stream (target >= {args.dl_mbit*0.5:.1f} / {args.ul_mbit*0.5:.1f} Mbps)"
    )
    print(f"{'Cell':<22} {'Layer':<5} {'Carrier':<13} {'RTTms':>7} {'DL Mbps':>9} {'DL%':>6} {'UL Mbps':>9} {'UL%':>6}  Status")
    print("-" * 92)

    results = []
    for spec in cells:
        kind = spec["kind"]
        kw = {k: v for k, v in spec.items() if k != "kind"}
        kw.update(
            duration_secs=args.duration,
            dl_mbit=args.dl_mbit,
            ul_mbit=args.ul_mbit,
            loss_pct=args.loss_pct,
            one_way_delay_ms=args.delay_ms,
        )
        res = run_hub_cell(**kw) if kind == "hub" else run_p2p_cell(**kw)
        results.append(res)
        rtt_s = f"{res['avg_ping_ms']:.1f}" if res.get("avg_ping_ms") is not None else "-"
        status = "PASS" if res["ok"] else f"FAIL ({res.get('error', '')[:45]})"
        print(
            f"{res['name']:<22} {res['layer']:<5} {res['carrier']:<13} {rtt_s:>7} "
            f"{res['dl_mbps']:>9.2f} {res['dl_pct']:>5.1f}% {res['ul_mbps']:>9.2f} {res['ul_pct']:>5.1f}%  {status}",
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
                "loss_pct": args.loss_pct,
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
