#!/usr/bin/env python3
"""Pre-release isolated-netns carrier matrix regression at 70 ms RTT / 15% loss.

Dry-run by default: pass ``--run`` (requires root or ``CAP_NET_ADMIN``) to
execute inside strictly ephemeral anonymous ``unshare -n`` network namespaces.
No named ``/var/run/netns`` entries are created, and host routes, bridges,
qdiscs, interfaces, and firewall tables are never modified.

Covers all runnable Hub v2 and Common carrier combinations across both TAP and
TUN device layers (full Cartesian expansion of QUIC wire modes, ALPN profiles,
low source-port preference, SNI, TCP capsule modes, TLS ClientHello splitting,
HTTPS splitting, raw-packet options, OpenVPN-like options, and direct UDP
covers, plus cross-mode QUIC ``stun-auto`` server interoperability cells), and
runs focused protocol-contract checks (Hub ``raw-packet`` behind strict stateful
conntrack NAT, Hub ``openvpn-like`` standard 14 B / 26 B / 22 B handshake, and
Common TAP transient ``EIO`` link/netns resilience).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from queue import SimpleQueue
import secrets
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DAEMON = ROOT / "target/release/l2tunneld"
DEFAULT_CTL = ROOT / "target/release/l2tunnelctl"
DEFAULT_OUTPUT = ROOT / "work/bench-lossy-matrix"

SRV_OUTER = "192.0.2.1"
CLI_OUTER = "192.0.2.2"
SRV_INNER = "198.19.212.1"
CLI_INNER = "198.19.212.2"
SERVER_PORT = 44760
CLIENT_RAW_PORT = 44761
RAW_MARK = 77
METER_PORT = 19789
METER_PAYLOAD_BYTES = 1150
SERVER_NAME = "bench.example"
HTTPS_PATH = "/test"

QUIC_WIRES = ("standard", "prelude", "obfs", "stun-prelude", "stun", "stun-auto")
QUIC_ALPNS = ("legacy", "h3")
TCP_CAPSULES = ("off", "auto", "on")
DIRECT_UDP_CARRIERS = ("quic-like", "media-like", "tls-like", "stun-like", "udp-obfs")

# Conservative per-class minimum bidirectional goodput floors (Mbps) for
# 100 Mbps / 70 ms RTT / 15% independent per-direction random egress loss
# with 100 Mbps offered paced 1150 B UDP frames over 2.0 s per direction.
# Under 15% per-direction random loss (27.75% round-trip drop rate), single
# kernel TCP streams running CUBIC/Reno are mathematically bounded near sub-Mbps
# rates, so ``stream_tls`` asserts live symmetric packet delivery + non-zero
# floor while datagram/QUIC classes enforce high-throughput recovery floors.
DEFAULT_CLASS_FLOORS_MBPS: dict[str, float] = {
    "hub_datagram": 30.0,
    "hub_quic": 30.0,
    "common_datagram": 30.0,
    "common_quic": 25.0,
    "common_openvpn": 20.0,
    "stream_tls": 0.02,
}
DEFAULT_STREAM_MIN_PACKETS = 5


@dataclass(frozen=True)
class MatrixCell:
    index: int
    id: str
    runtime: str
    layer: str
    carrier: str
    options: dict[str, Any]
    perf_class: str

    def to_plan_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "id": self.id,
            "runtime": self.runtime,
            "layer": self.layer,
            "carrier": self.carrier,
            "options": self.options,
            "perf_class": self.perf_class,
        }


def classify_cell(runtime: str, carrier: str, options: dict[str, Any]) -> str:
    if carrier == "https":
        return "stream_tls"
    if carrier == "tcp":
        if options.get("capsule") == "off" or bool(options.get("split")):
            return "stream_tls"
        return f"{runtime}_datagram"
    if carrier == "quic":
        return f"{runtime}_quic"
    if carrier == "openvpn-like":
        return "hub_datagram" if runtime == "hub" else "common_openvpn"
    return f"{runtime}_datagram"


def build_matrix(profile: str = "full") -> list[MatrixCell]:
    if profile not in ("full", "core"):
        raise ValueError(f"unsupported profile: {profile!r} (expected 'full' or 'core')")

    raw_rows: list[tuple[str, str, str, dict[str, Any]]] = []
    for runtime in ("hub", "common"):
        for layer in ("tap", "tun"):
            for carrier in DIRECT_UDP_CARRIERS:
                raw_rows.append((runtime, layer, carrier, {}))

            if runtime == "hub":
                raw_rows.append((runtime, layer, "openvpn-like", {}))
            else:
                sni_vals = (False, True) if profile == "full" else (True,)
                for sni in sni_vals:
                    raw_rows.append((runtime, layer, "openvpn-like", {"sni": sni}))

            if runtime == "hub":
                sni_vals = (False, True) if profile == "full" else (True,)
                for cover in (False, True):
                    for sni in sni_vals:
                        raw_rows.append(
                            (runtime, layer, "raw-packet", {"cover": cover, "sni": sni})
                        )
            else:
                sni_vals = (False, True) if profile == "full" else (True,)
                for prot in ("aead", "integrity"):
                    for sni in sni_vals:
                        raw_rows.append(
                            (
                                runtime,
                                layer,
                                "raw-packet",
                                {"protection": prot, "sni": sni},
                            )
                        )

            sni_vals = (False, True) if profile == "full" else (True,)
            for split in (False, True):
                for sni in sni_vals:
                    raw_rows.append(
                        (runtime, layer, "https", {"split": split, "sni": sni})
                    )

            for capsule in TCP_CAPSULES:
                for split in (False, True):
                    for sni in sni_vals:
                        raw_rows.append(
                            (
                                runtime,
                                layer,
                                "tcp",
                                {"capsule": capsule, "split": split, "sni": sni},
                            )
                        )

            low_vals = (False, True) if profile == "full" else (False,)
            for wire in QUIC_WIRES:
                for alpn in QUIC_ALPNS:
                    for low in low_vals:
                        for sni in sni_vals:
                            raw_rows.append(
                                (
                                    runtime,
                                    layer,
                                    "quic",
                                    {
                                        "wire": wire,
                                        "alpn": alpn,
                                        "low": low,
                                        "sni": sni,
                                    },
                                )
                            )

    # Cross-mode QUIC stun-auto server interoperability cells.
    interop_specs: list[tuple[str, str, str]] = [
        ("hub", "tap", "standard"),
        ("hub", "tap", "stun"),
        ("hub", "tun", "standard"),
        ("hub", "tun", "stun"),
        ("common", "tun", "standard"),
        ("common", "tun", "stun"),
    ]
    for runtime, layer, client_wire in interop_specs:
        raw_rows.append(
            (
                runtime,
                layer,
                "quic",
                {
                    "wire": "stun-auto",
                    "client_wire": client_wire,
                    "alpn": "legacy",
                    "low": False,
                    "sni": True,
                },
            )
        )

    cells: list[MatrixCell] = []
    for idx, (runtime, layer, carrier, opts) in enumerate(raw_rows, start=1):
        cells.append(
            MatrixCell(
                index=idx,
                id=f"cell-{idx:03d}",
                runtime=runtime,
                layer=layer,
                carrier=carrier,
                options=opts,
                perf_class=classify_cell(runtime, carrier, opts),
            )
        )
    return cells


def filter_cells(
    cells: list[MatrixCell],
    *,
    runtime: str | None = None,
    layer: str | None = None,
    carrier: str | None = None,
    substr: str | None = None,
) -> list[MatrixCell]:
    out = []
    for cell in cells:
        if runtime and cell.runtime != runtime:
            continue
        if layer and cell.layer != layer:
            continue
        if carrier and cell.carrier != carrier:
            continue
        if substr:
            blob = f"{cell.id} {cell.runtime} {cell.layer} {cell.carrier} {json.dumps(cell.options, sort_keys=True)}"
            if substr not in blob:
                continue
        out.append(cell)
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    args: list[str],
    *,
    timeout: float = 20.0,
    check: bool = True,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(args)}\n"
            f"stderr={proc.stderr.strip()[-400:]}\n"
            f"stdout={proc.stdout.strip()[-300:]}"
        )
    return proc


METER_SCRIPT = r"""
import json, os, socket, struct, sys, time
from pathlib import Path

mode, local_ip, peer_ip, port_s, work_dir, tag_hex, span_s, rate_mbps_s, nbytes_s = sys.argv[1:]
port = int(port_s)
span = float(span_s)
rate_mbps = float(rate_mbps_s)
nbytes = int(nbytes_s)
tag = bytes.fromhex(tag_hex)
work = Path(work_dir)

def write_rx(obj):
    out = work / "rx.json"
    tmp = work / "rx.json.tmp"
    tmp.write_text(json.dumps(obj))
    tmp.replace(out)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if mode == "rx":
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.bind((local_ip, port))
    sock.settimeout(0.10)
    seen = set()
    duplicates = 0
    first = None
    last = None
    next_flush = 0.0
    write_rx({"packets": 0, "bytes": 0, "duplicates": 0, "first_last_s": 0.0})
    (work / "rx.ready").touch()
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            if seen:
                write_rx({
                    "packets": len(seen),
                    "bytes": len(seen) * nbytes,
                    "duplicates": duplicates,
                    "first_last_s": round(last - first, 5),
                })
            if (work / "rx.stop").exists():
                break
            continue
        if addr[0] != peer_ip or len(data) != nbytes or data[:len(tag)] != tag:
            continue
        seq = struct.unpack_from("!I", data, len(tag))[0]
        if seq in seen:
            duplicates += 1
        else:
            seen.add(seq)
        now = time.monotonic()
        if first is None:
            first = now
        last = now
        if len(seen) == 1 or now >= next_flush:
            write_rx({
                "packets": len(seen),
                "bytes": len(seen) * nbytes,
                "duplicates": duplicates,
                "first_last_s": round(last - first, 5),
            })
            next_flush = now + 0.05
    write_rx({
        "packets": len(seen),
        "bytes": len(seen) * nbytes,
        "duplicates": duplicates,
        "first_last_s": round((last - first) if (first is not None and last is not None) else 0.0, 5),
    })
elif mode == "tx":
    sock.bind((local_ip, 0))
    sock.setblocking(False)
    pkt = bytearray(os.urandom(nbytes))
    pkt[:len(tag)] = tag
    count = max(1, int(span * rate_mbps * 1e6 / (8.0 * nbytes)))
    start = time.monotonic()
    sent = 0
    errors = 0
    for seq in range(count):
        if seq % 8 == 0:
            target = start + (seq * span / count)
            now = time.monotonic()
            if target > now:
                time.sleep(target - now)
            if time.monotonic() - start >= span:
                break
        struct.pack_into("!I", pkt, len(tag), seq)
        try:
            sock.sendto(pkt, (peer_ip, port))
            sent += 1
        except OSError:
            errors += 1
    elapsed = max(time.monotonic() - start, 1e-6)
    print(json.dumps({"packets": sent, "bytes": sent * nbytes, "errors": errors, "elapsed_s": round(elapsed, 5)}))
else:
    raise SystemExit(f"unknown mode: {mode}")
"""


def _stop_proc(proc: subprocess.Popen[Any] | None, sig: int = signal.SIGTERM) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(sig)
        proc.wait(timeout=2.5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass


def _spawn_netns(deadline_s: int = 120) -> subprocess.Popen[bytes]:
    parent_ns = os.readlink("/proc/self/ns/net")
    proc = subprocess.Popen(
        ["unshare", "-n", "sleep", str(deadline_s)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(600):
        try:
            if os.readlink(f"/proc/{proc.pid}/ns/net") != parent_ns:
                return proc
        except FileNotFoundError:
            pass
        time.sleep(0.01)
    _stop_proc(proc)
    raise RuntimeError("timed out waiting for unshare -n namespace creation")


def _nsenter(proc: subprocess.Popen[bytes], *args: str) -> list[str]:
    return ["nsenter", "-t", str(proc.pid), "-n", "--", *args]


def _setup_veth_endpoint(
    ns: subprocess.Popen[bytes],
    dev_name: str,
    ip_cidr: str,
    delay_ms: float,
    loss_pct: float,
    rate_mbit: float,
    netem_limit: int,
    mtu: int = 1500,
    local_mac: str | None = None,
    peer_ip: str | None = None,
    peer_mac: str | None = None,
) -> None:
    run_cmd(["ip", "link", "set", dev_name, "netns", str(ns.pid)])
    run_cmd(_nsenter(ns, "ip", "link", "set", dev_name, "name", "eth0"))
    if local_mac:
        run_cmd(_nsenter(ns, "ip", "link", "set", "eth0", "address", local_mac))
    run_cmd(_nsenter(ns, "ip", "addr", "add", ip_cidr, "dev", "eth0"))
    run_cmd(_nsenter(ns, "ip", "link", "set", "lo", "up"))
    run_cmd(_nsenter(ns, "ip", "link", "set", "eth0", "mtu", str(mtu), "up"))
    if peer_ip and peer_mac:
        # Install permanent L2 neighbor mapping so netem models remote WAN IP
        # packet loss instead of unphysical local-hop ARP resolution failures.
        run_cmd(
            _nsenter(
                ns, "ip", "neigh", "replace", peer_ip, "lladdr", peer_mac, "nud", "permanent", "dev", "eth0"
            )
        )
    run_cmd(
        _nsenter(ns, "ethtool", "-K", "eth0", "gro", "off", "gso", "off", "tso", "off"),
        check=False,
    )
    if delay_ms > 0.0 or loss_pct > 0.0 or rate_mbit > 0.0:
        tc_cmd = _nsenter(ns, "tc", "qdisc", "add", "dev", "eth0", "root", "netem", "limit", str(netem_limit))
        if delay_ms > 0.0:
            tc_cmd.extend(["delay", f"{delay_ms:g}ms"])
        if loss_pct > 0.0:
            tc_cmd.extend(["loss", "random", f"{loss_pct:g}%"])
        if rate_mbit > 0.0:
            tc_cmd.extend(["rate", f"{rate_mbit:g}mbit"])
        run_cmd(tc_cmd)


def _prepare_hub_bundle(
    cell: MatrixCell,
    work: Path,
    ctl_bin: Path,
    dev_name: str,
    obfs_key: str,
    srv_ip: str = SRV_OUTER,
    port: int = SERVER_PORT,
) -> tuple[list[str], list[str]]:
    bdir = work / "bundle"
    bdir.mkdir(parents=True, exist_ok=True)
    mode = "l2-switch" if cell.layer == "tap" else "l3-shared-tun"
    init_cmd = [str(ctl_bin), "hub", "init", "--mode", mode, "--output", str(bdir)]
    if cell.layer == "tap":
        init_cmd.extend(["--domain", f"1::{dev_name}"])
    else:
        init_cmd.extend(["--host-tun", f"0:{dev_name}"])

    if cell.carrier in ("quic-like", "media-like", "tls-like", "stun-like", "openvpn-like"):
        init_cmd.extend(["--udp-bind", f"{srv_ip}:{port}"])
    elif cell.carrier == "udp-obfs":
        init_cmd.extend(["--udp-obfs-bind", f"{srv_ip}:{port}"])
    elif cell.carrier == "tcp":
        init_cmd.extend(["--tcp-bind", f"{srv_ip}:{port}"])
    elif cell.carrier == "https":
        init_cmd.extend(["--https-bind", f"{srv_ip}:{port}"])
    elif cell.carrier == "quic":
        init_cmd.extend(["--quic-bind", f"{srv_ip}:{port}"])
    elif cell.carrier == "raw-packet":
        init_cmd.extend(["--raw-bind", f"{srv_ip}:{port}"])
    else:
        raise ValueError(f"unsupported hub carrier: {cell.carrier}")
    init_cmd.append("--json")
    run_cmd(init_cmd, timeout=25.0)

    peer_cmd = [
        str(ctl_bin),
        "hub",
        "add-peer",
        "--hub-dir",
        str(bdir),
        "--name",
        "bench",
        "--carrier",
        cell.carrier,
        "--remote",
        f"{srv_ip}:{port}",
        "--device",
        dev_name,
    ]
    if cell.layer == "tap":
        peer_cmd.extend(["--domain-id", "1"])
    else:
        peer_cmd.extend(["--allowed-ips", f"{CLI_INNER}/32", "--assigned-ipv4", CLI_INNER])
    peer_cmd.append("--json")
    run_cmd(peer_cmd, timeout=25.0)

    srv_path = bdir / "hub-server.json"
    cli_path = bdir / "client-bench.json"
    srv_cfg = json.loads(srv_path.read_text())
    cli_cfg = json.loads(cli_path.read_text())
    opts = cell.options

    if cell.carrier == "udp-obfs":
        srv_cfg["udp_obfs_key_hex"] = obfs_key
        cli_cfg["obfs_key_hex"] = obfs_key
    elif cell.carrier == "raw-packet":
        srv_cfg["raw_mark"] = RAW_MARK
        cli_cfg["raw_mark"] = RAW_MARK
        cover = bool(opts.get("cover", False))
        srv_cfg["raw_tls_like_cover"] = cover
        cli_cfg["raw_tls_like_cover"] = cover
    elif cell.carrier == "https":
        srv_cfg["https_authority"] = SERVER_NAME
        srv_cfg["https_path"] = HTTPS_PATH
        cli_cfg["https_authority"] = SERVER_NAME
        cli_cfg["https_path"] = HTTPS_PATH
        cli_cfg["tls_fragment_hello"] = bool(opts.get("split", False))
    elif cell.carrier == "tcp":
        capsule = str(opts.get("capsule", "off"))
        srv_cfg["tcp_raw_capsule"] = capsule
        cli_cfg["tcp_raw_capsule"] = capsule
        cli_cfg["tls_fragment_hello"] = bool(opts.get("split", False))
    elif cell.carrier == "quic":
        wire = str(opts.get("wire", "standard"))
        client_wire = str(opts.get("client_wire", "stun-prelude" if wire == "stun-auto" else wire))
        alpn = str(opts.get("alpn", "legacy"))
        srv_cfg["quic_wire_defense"] = wire
        cli_cfg["quic_wire_defense"] = client_wire
        srv_cfg["quic_disguise"] = alpn
        cli_cfg["quic_disguise"] = alpn
        cli_cfg["quic_prefer_low_sport"] = bool(opts.get("low", False))
        if alpn == "h3":
            srv_cfg["https_authority"] = SERVER_NAME
            srv_cfg["https_path"] = HTTPS_PATH
            cli_cfg["https_authority"] = SERVER_NAME
            cli_cfg["https_path"] = HTTPS_PATH
        if wire == "obfs" or client_wire == "obfs":
            srv_cfg["quic_obfs_key_hex"] = obfs_key
            cli_cfg["obfs_key_hex"] = obfs_key

    if "sni" in opts:
        if opts["sni"]:
            cli_cfg["sni"] = cli_cfg.get("server_name") or SERVER_NAME
        else:
            cli_cfg.pop("sni", None)

    srv_cfg["handshake_timeout_secs"] = 30
    cli_cfg["handshake_timeout_secs"] = 30
    srv_path.write_text(json.dumps(srv_cfg, indent=2) + "\n")
    cli_path.write_text(json.dumps(cli_cfg, indent=2) + "\n")
    return (
        ["hub-serve", "--config", str(srv_path)],
        ["hub-connect", "--config", str(cli_path)],
    )


def _prepare_common_bundle(
    cell: MatrixCell,
    work: Path,
    ctl_bin: Path,
    dev_name: str,
    obfs_key: str,
    repair: str,
) -> tuple[list[str], list[str], Path, Path]:
    bdir = work / "bundle"
    bdir.mkdir(parents=True, exist_ok=True)
    wizard_carrier = "quic-like" if cell.carrier == "udp-obfs" else cell.carrier
    wiz_cmd = [
        str(ctl_bin),
        "wizard",
        "init",
        "--output",
        str(bdir),
        "--server",
        f"{SRV_OUTER}:{SERVER_PORT}",
        "--carrier",
        wizard_carrier,
        "--layer",
        cell.layer,
        "--look-like",
        SERVER_NAME,
        "--path-mtu",
        "1500",
        "--device-mtu",
        "1400",
        "--offline",
        "--json",
    ]
    if cell.carrier in ("raw-packet", "tcp", "https", "quic"):
        wiz_cmd.extend(["--client-bind", f"{CLI_OUTER}:{CLIENT_RAW_PORT}"])
    run_cmd(wiz_cmd, timeout=25.0)

    overhead_map = {
        "quic-like": 49,
        "media-like": 49,
        "tls-like": 49,
        "stun-like": 85,
        "udp-obfs": 57,
        "openvpn-like": 50,
        "raw-packet": 66,
        "tcp": 91,
        "https": 96,
        "quic": 193,
    }
    if repair and repair != "default":
        for sub in ("server", "client"):
            plan_path = bdir / sub / "common-plan.json"
            if plan_path.is_file():
                orig_doc = json.loads(plan_path.read_text())
                outer_carrier = orig_doc.get("outer_carrier")
                tuned = bdir / sub / "common-plan-tuned.json"
                run_cmd(
                    [
                        str(ctl_bin),
                        "plan",
                        "tune",
                        "--input",
                        str(plan_path),
                        "--output",
                        str(tuned),
                        "--device-mtu",
                        "1400",
                        "--path-mtu",
                        "1500",
                        "--repair",
                        repair,
                        "--overhead-bytes",
                        str(overhead_map[cell.carrier]),
                        "--force",
                    ],
                    timeout=15.0,
                )
                tuned_doc = json.loads(tuned.read_text())
                if cell.carrier == "openvpn-like":
                    ovpn_arq = dict(tuned_doc["runtime"]["control"]["recovery"])
                    ovpn_arq["initial_rto_micros"] = 250_000
                    ovpn_arq["maximum_rto_micros"] = 1_000_000
                    ovpn_arq["max_retries"] = 24
                    tuned_doc["outer_carrier"] = outer_carrier or {
                        "version": 1,
                        "backend": "openvpn_wire_common",
                        "max_record_bytes": 1500 - 29,
                        "control_arq": ovpn_arq,
                        "handshake_timeout_micros": 25_000_000,
                        "lifetime_micros": 600_000_000,
                        "packet_slots": 64,
                        "stream_bytes": 131_072,
                        "poll_interval_micros": 1000,
                        "work_limit": 64,
                        "wire_budget": {
                            "interval_micros": 1000,
                            "packets": 512,
                            "ip_bytes": 768_000,
                            "reserved_control_packets": 16,
                            "reserved_control_bytes": 16_384,
                            "maximum_control_packets": 128,
                        },
                    }
                elif outer_carrier is not None:
                    tuned_doc["outer_carrier"] = outer_carrier
                plan_path.write_text(json.dumps(tuned_doc, indent=2) + "\n")
                tuned.unlink(missing_ok=True)
    elif cell.carrier == "openvpn-like":
        for sub in ("server", "client"):
            plan_path = bdir / sub / "common-plan.json"
            doc = json.loads(plan_path.read_text())
            if not doc.get("outer_carrier"):
                ovpn_arq = dict(doc["runtime"]["control"]["recovery"])
                ovpn_arq["initial_rto_micros"] = 250_000
                ovpn_arq["maximum_rto_micros"] = 1_000_000
                ovpn_arq["max_retries"] = 24
                doc["outer_carrier"] = {
                    "version": 1,
                    "backend": "openvpn_wire_common",
                    "max_record_bytes": 1500 - 29,
                    "control_arq": ovpn_arq,
                    "handshake_timeout_micros": 25_000_000,
                    "lifetime_micros": 600_000_000,
                    "packet_slots": 64,
                    "stream_bytes": 131_072,
                    "poll_interval_micros": 1000,
                    "work_limit": 64,
                    "wire_budget": {
                        "interval_micros": 1000,
                        "packets": 512,
                        "ip_bytes": 768_000,
                        "reserved_control_packets": 16,
                        "reserved_control_bytes": 16_384,
                        "maximum_control_packets": 128,
                    },
                }
                plan_path.write_text(json.dumps(doc, indent=2) + "\n")

    if cell.carrier in ("tcp", "https"):
        for sub in ("server", "client"):
            mpol = bdir / sub / "maintained-policy.json"
            if mpol.is_file():
                mdoc = json.loads(mpol.read_text())
                if isinstance(mdoc.get("transport"), dict):
                    mdoc["transport"]["record_timeout_micros"] = 10_000_000
                mpol.write_text(json.dumps(mdoc, indent=2) + "\n")
    elif cell.carrier == "quic":
        for sub in ("server", "client"):
            mpol = bdir / sub / "maintained-policy.json"
            if mpol.is_file():
                mdoc = json.loads(mpol.read_text())
                if isinstance(mdoc.get("transport"), dict):
                    mdoc["transport"]["io_timeout_micros"] = 10_000_000
                    mdoc["transport"]["queued_datagrams"] = max(
                        128, int(mdoc["transport"].get("queued_datagrams", 64))
                    )
                mpol.write_text(json.dumps(mdoc, indent=2) + "\n")

    srv_prof = json.loads((bdir / "server" / "profile.json").read_text())
    cli_prof = json.loads((bdir / "client" / "profile.json").read_text())
    srv_opts: dict[str, str] = dict(srv_prof["options"])
    cli_opts: dict[str, str] = dict(cli_prof["options"])
    srv_sock = work / "srv.sock"
    cli_sock = work / "cli.sock"
    srv_opts["--device"] = dev_name
    cli_opts["--device"] = dev_name
    srv_opts["--control-socket"] = str(srv_sock)
    cli_opts["--control-socket"] = str(cli_sock)

    opts = cell.options
    if cell.carrier in ("quic-like", "media-like", "tls-like", "stun-like", "udp-obfs", "openvpn-like"):
        cli_opts["--udp-bind"] = f"{CLI_OUTER}:{SERVER_PORT}"
        srv_opts["--udp-peer"] = f"{CLI_OUTER}:{SERVER_PORT}"

    if cell.carrier == "udp-obfs":
        srv_opts["--carrier"] = "udp-obfs"
        cli_opts["--carrier"] = "udp-obfs"
        srv_opts["--obfs-key"] = obfs_key
        cli_opts["--obfs-key"] = obfs_key
    elif cell.carrier == "raw-packet":
        prot = str(opts.get("protection", "aead"))
        for role_opts in (srv_opts, cli_opts):
            role_opts["--raw-mark"] = str(RAW_MARK)
            rpol = Path(role_opts["--raw-policy"])
            rdoc = json.loads(rpol.read_text())
            rdoc["packet"]["protection"] = prot
            rpol.write_text(json.dumps(rdoc, indent=2) + "\n")
    elif cell.carrier == "https":
        srv_opts["--https-authority"] = SERVER_NAME
        cli_opts["--https-authority"] = SERVER_NAME
        srv_opts["--https-path"] = HTTPS_PATH
        cli_opts["--https-path"] = HTTPS_PATH
        if opts.get("split"):
            cli_opts["--tls-fragment-hello"] = "on"
        else:
            cli_opts.pop("--tls-fragment-hello", None)
    elif cell.carrier == "tcp":
        capsule = str(opts.get("capsule", "off"))
        srv_opts["--tcp-raw-capsule"] = capsule
        cli_opts["--tcp-raw-capsule"] = capsule
        if opts.get("split"):
            cli_opts["--tls-fragment-hello"] = "on"
        else:
            cli_opts.pop("--tls-fragment-hello", None)
    elif cell.carrier == "quic":
        wire = str(opts.get("wire", "standard"))
        client_wire = str(opts.get("client_wire", "stun-prelude" if wire == "stun-auto" else wire))
        alpn = str(opts.get("alpn", "legacy"))
        srv_opts["--quic-wire-defense"] = wire
        cli_opts["--quic-wire-defense"] = client_wire
        srv_opts["--quic-disguise"] = alpn
        cli_opts["--quic-disguise"] = alpn
        if opts.get("low"):
            cli_opts["--quic-prefer-low-sport"] = "on"
        else:
            cli_opts.pop("--quic-prefer-low-sport", None)
        if alpn == "h3":
            srv_opts["--https-authority"] = SERVER_NAME
            cli_opts["--https-authority"] = SERVER_NAME
            srv_opts["--https-path"] = HTTPS_PATH
            cli_opts["--https-path"] = HTTPS_PATH
        if wire == "obfs" or client_wire == "obfs":
            srv_opts["--obfs-key"] = obfs_key
            cli_opts["--obfs-key"] = obfs_key

    if "sni" in opts:
        if opts["sni"]:
            cli_opts["--sni"] = cli_opts.get("--server-name") or SERVER_NAME
        else:
            cli_opts.pop("--sni", None)

    srv_argv = ["serve"]
    for k, v in srv_opts.items():
        srv_argv.extend([k, str(v)])
    cli_argv = ["connect"]
    for k, v in cli_opts.items():
        cli_argv.extend([k, str(v)])
    return srv_argv, cli_argv, srv_sock, cli_sock


def _install_raw_rst_drop(
    ns: subprocess.Popen[bytes],
    *,
    local_ip: str,
    peer_ip: str,
    local_port: int | None,
    peer_port: int | None,
) -> None:
    cmd = _nsenter(
        ns,
        "iptables",
        "-w",
        "2",
        "-I",
        "OUTPUT",
        "1",
        "-p",
        "tcp",
        "-s",
        local_ip,
    )
    if local_port is not None:
        cmd.extend(["--sport", str(local_port)])
    cmd.extend(["-d", peer_ip])
    if peer_port is not None:
        cmd.extend(["--dport", str(peer_port)])
    cmd.extend(
        [
            "--tcp-flags",
            "RST",
            "RST",
            "-m",
            "mark",
            "!",
            "--mark",
            hex(RAW_MARK),
            "-j",
            "DROP",
        ]
    )
    run_cmd(cmd)


def _create_inner_dev(ns: subprocess.Popen[bytes], dev_name: str, layer: str, mtu: int = 1400) -> None:
    run_cmd(_nsenter(ns, "ip", "tuntap", "add", "dev", dev_name, "mode", layer))
    run_cmd(_nsenter(ns, "ip", "link", "set", dev_name, "mtu", str(mtu), "up"))


def _attach_inner_dev_to_app_ns(
    host_ns: subprocess.Popen[bytes],
    app_ns: subprocess.Popen[bytes],
    dev_name: str,
    layer: str,
    local_ip: str,
    peer_ip: str,
    is_server: bool,
    mtu: int = 1400,
) -> None:
    run_cmd(_nsenter(app_ns, "ip", "link", "set", "lo", "up"))
    run_cmd(_nsenter(host_ns, "ip", "link", "set", dev_name, "netns", str(app_ns.pid)))
    if layer == "tap":
        local_mac = "02:21:12:00:00:01" if is_server else "02:21:12:00:00:02"
        peer_mac = "02:21:12:00:00:02" if is_server else "02:21:12:00:00:01"
        run_cmd(_nsenter(app_ns, "ip", "link", "set", dev_name, "address", local_mac))
    run_cmd(_nsenter(app_ns, "ip", "addr", "add", f"{local_ip}/30", "dev", dev_name))
    run_cmd(_nsenter(app_ns, "ip", "link", "set", dev_name, "mtu", str(mtu), "up"))
    if layer == "tap":
        peer_mac = "02:21:12:00:00:02" if is_server else "02:21:12:00:00:01"
        run_cmd(
            _nsenter(
                app_ns,
                "ip",
                "neigh",
                "replace",
                peer_ip,
                "lladdr",
                peer_mac,
                "nud",
                "permanent",
                "dev",
                dev_name,
            )
        )


def _compute_mbps(rx_bytes: int, send_s: float, rx_span_s: float) -> float:
    denom = max(send_s, rx_span_s, 1e-6)
    return round((rx_bytes * 8.0) / (denom * 1e6), 3)


def _run_cell_inside_isolated_netns(spec: dict[str, Any]) -> dict[str, Any]:
    """Executed inside a fresh private ``unshare -n`` subprocess per cell."""
    cell = MatrixCell(
        index=spec["index"],
        id=spec["id"],
        runtime=spec["runtime"],
        layer=spec["layer"],
        carrier=spec["carrier"],
        options=spec["options"],
        perf_class=spec["perf_class"],
    )
    daemon_bin = Path(spec["daemon"])
    ctl_bin = Path(spec["ctl"])
    delay_ms = float(spec["delay_ms"])
    loss_pct = float(spec["loss_pct"])
    rate_mbit = float(spec["rate_mbit"])
    duration_s = float(spec["duration_s"])
    drain_s = float(spec["drain_s"])
    login_timeout_s = float(spec["login_timeout_s"])
    repair = str(spec["repair"])
    move_dev_after_login = bool(spec["move_dev_after_login"])
    netem_limit = int(spec["netem_limit"])

    t_start = time.monotonic()
    res: dict[str, Any] = {
        **cell.to_plan_dict(),
        "authenticated": False,
        "login_s": None,
        "forward_mbps": 0.0,
        "reverse_mbps": 0.0,
        "forward_sent": 0,
        "forward_rx": 0,
        "forward_dups": 0,
        "forward_missing_pct": 100.0,
        "reverse_sent": 0,
        "reverse_rx": 0,
        "reverse_dups": 0,
        "reverse_missing_pct": 100.0,
        "server_exit_pre_stop": None,
        "client_exit_pre_stop": None,
        "error": None,
    }

    procs: list[subprocess.Popen[Any]] = []
    ns_procs: list[subprocess.Popen[bytes]] = []
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"l2t-lossy-{cell.id}-"))
    try:
        dev_name = f"mx{secrets.token_hex(3)}"
        obfs_key = secrets.token_hex(32)
        tag = secrets.token_hex(8)
        meter_path = tmp_dir / "meter.py"
        meter_path.write_text(METER_SCRIPT)

        ns_srv = _spawn_netns(150)
        ns_cli = _spawn_netns(150)
        ns_app_srv = _spawn_netns(150)
        ns_app_cli = _spawn_netns(150)
        ns_procs.extend([ns_srv, ns_cli, ns_app_srv, ns_app_cli])

        run_cmd(["ip", "link", "add", "vs0", "type", "veth", "peer", "name", "vc0"])
        _setup_veth_endpoint(
            ns_srv,
            "vs0",
            f"{SRV_OUTER}/30",
            delay_ms,
            loss_pct,
            rate_mbit,
            netem_limit,
            local_mac="02:42:c0:00:02:01",
            peer_ip=CLI_OUTER,
            peer_mac="02:42:c0:00:02:02",
        )
        _setup_veth_endpoint(
            ns_cli,
            "vc0",
            f"{CLI_OUTER}/30",
            delay_ms,
            loss_pct,
            rate_mbit,
            netem_limit,
            local_mac="02:42:c0:00:02:02",
            peer_ip=SRV_OUTER,
            peer_mac="02:42:c0:00:02:01",
        )

        _create_inner_dev(ns_srv, dev_name, cell.layer)
        _create_inner_dev(ns_cli, dev_name, cell.layer)

        if cell.carrier == "raw-packet":
            if cell.runtime == "common":
                _install_raw_rst_drop(
                    ns_srv,
                    local_ip=SRV_OUTER,
                    peer_ip=CLI_OUTER,
                    local_port=SERVER_PORT,
                    peer_port=CLIENT_RAW_PORT,
                )
                _install_raw_rst_drop(
                    ns_cli,
                    local_ip=CLI_OUTER,
                    peer_ip=SRV_OUTER,
                    local_port=CLIENT_RAW_PORT,
                    peer_port=SERVER_PORT,
                )
            else:
                _install_raw_rst_drop(
                    ns_srv,
                    local_ip=SRV_OUTER,
                    peer_ip=CLI_OUTER,
                    local_port=SERVER_PORT,
                    peer_port=None,
                )
                _install_raw_rst_drop(
                    ns_cli,
                    local_ip=CLI_OUTER,
                    peer_ip=SRV_OUTER,
                    local_port=None,
                    peer_port=SERVER_PORT,
                )

        srv_sock: Path | None = None
        cli_sock: Path | None = None
        if cell.runtime == "hub":
            srv_argv, cli_argv = _prepare_hub_bundle(cell, tmp_dir, ctl_bin, dev_name, obfs_key)
        else:
            srv_argv, cli_argv, srv_sock, cli_sock = _prepare_common_bundle(
                cell, tmp_dir, ctl_bin, dev_name, obfs_key, repair
            )

        if not move_dev_after_login:
            # Attach directly inside endpoint namespaces instead of post-login netns move.
            for ns_ep, ip_ep, peer_ep, is_srv in (
                (ns_srv, SRV_INNER, CLI_INNER, True),
                (ns_cli, CLI_INNER, SRV_INNER, False),
            ):
                if cell.layer == "tap":
                    mac = "02:21:12:00:00:01" if is_srv else "02:21:12:00:00:02"
                    run_cmd(_nsenter(ns_ep, "ip", "link", "set", dev_name, "down"))
                    run_cmd(_nsenter(ns_ep, "ip", "link", "set", dev_name, "address", mac))
                run_cmd(_nsenter(ns_ep, "ip", "addr", "add", f"{ip_ep}/30", "dev", dev_name))
                run_cmd(_nsenter(ns_ep, "ip", "link", "set", dev_name, "up"))
                if cell.layer == "tap":
                    pmac = "02:21:12:00:00:02" if is_srv else "02:21:12:00:00:01"
                    run_cmd(
                        _nsenter(
                            ns_ep, "ip", "neigh", "replace", peer_ep, "lladdr", pmac, "nud", "permanent", "dev", dev_name
                        )
                    )

        srv_log_path = tmp_dir / "srv.log"
        cli_log_path = tmp_dir / "cli.log"
        srv_log = srv_log_path.open("w")
        cli_log = cli_log_path.open("w")
        srv_proc = subprocess.Popen(
            _nsenter(ns_srv, str(daemon_bin), *srv_argv),
            cwd=str(tmp_dir),
            stdin=subprocess.DEVNULL,
            stdout=srv_log,
            stderr=subprocess.STDOUT,
        )
        procs.append(srv_proc)
        # Wait until the server process is actually ready/bound before launching client
        # so parallel worker startup does not race initial handshake retries.
        srv_wait_end = time.monotonic() + 5.0
        while time.monotonic() < srv_wait_end and srv_proc.poll() is None:
            if cell.runtime == "hub":
                if '"hub_ready"' in srv_log_path.read_text(errors="replace"):
                    break
            elif srv_sock is not None and srv_sock.exists():
                time.sleep(0.05)
                break
            time.sleep(0.04)
        cli_proc = subprocess.Popen(
            _nsenter(ns_cli, str(daemon_bin), *cli_argv),
            cwd=str(tmp_dir),
            stdin=subprocess.DEVNULL,
            stdout=cli_log,
            stderr=subprocess.STDOUT,
        )
        procs.append(cli_proc)

        # Wait for authentication.
        t_login = time.monotonic()
        authenticated = False
        while time.monotonic() - t_login < login_timeout_s:
            if cli_proc.poll() is not None or srv_proc.poll() is not None:
                break
            if cell.runtime == "hub":
                if '"hub_connected"' in cli_log_path.read_text(errors="replace"):
                    authenticated = True
                    break
            else:
                if cli_sock and cli_sock.exists():
                    st = subprocess.run(
                        [str(ctl_bin), "service", "status", "--json", "--control-socket", str(cli_sock)],
                        capture_output=True,
                        text=True,
                        timeout=5.0,
                    )
                    if st.returncode == 0 and st.stdout.strip():
                        try:
                            phase = json.loads(st.stdout.strip().splitlines()[-1]).get("status", {}).get("phase")
                            if phase == "connected":
                                authenticated = True
                                break
                            if phase == "failed":
                                break
                        except ValueError:
                            pass
            time.sleep(0.12)

        res["authenticated"] = authenticated
        res["login_s"] = round(time.monotonic() - t_login, 3)

        if not authenticated:
            res["server_exit_pre_stop"] = srv_proc.poll()
            res["client_exit_pre_stop"] = cli_proc.poll()
            s_tail = srv_log_path.read_text(errors="replace").strip()[-350:]
            c_tail = cli_log_path.read_text(errors="replace").strip()[-600:]
            res["error"] = f"auth_failed (srv={srv_proc.poll()}, cli={cli_proc.poll()}) cli=[{c_tail}] srv=[{s_tail}]"
            return res

        if move_dev_after_login:
            # Exercises live TAP/TUN transient EIO tolerance across netns/MAC transitions.
            _attach_inner_dev_to_app_ns(ns_srv, ns_app_srv, dev_name, cell.layer, SRV_INNER, CLI_INNER, True)
            _attach_inner_dev_to_app_ns(ns_cli, ns_app_cli, dev_name, cell.layer, CLI_INNER, SRV_INNER, False)
            tx_ns_srv, tx_ns_cli = ns_app_srv, ns_app_cli
        else:
            tx_ns_srv, tx_ns_cli = ns_srv, ns_cli

        if cell.carrier == "tcp" and cell.perf_class != "stream_tls":
            # Allow optional TCP raw-capsule arming probes to settle before timing.
            run_cmd(
                _nsenter(tx_ns_cli, "ping", "-n", "-c", "3", "-i", "0.2", "-W", "1", SRV_INNER),
                check=False,
                timeout=6.0,
            )

        eff_duration_s = max(duration_s, 3.0) if cell.perf_class == "stream_tls" else duration_s

        # Run sequential forward (client -> server) and reverse (server -> client) bursts.
        for direction, rx_ns, tx_ns, rx_ip, tx_ip in (
            ("forward", tx_ns_srv, tx_ns_cli, SRV_INNER, CLI_INNER),
            ("reverse", tx_ns_cli, tx_ns_srv, CLI_INNER, SRV_INNER),
        ):
            mdir = tmp_dir / f"meter-{direction}"
            mdir.mkdir(parents=True, exist_ok=True)
            rx_proc = subprocess.Popen(
                _nsenter(
                    rx_ns,
                    sys.executable,
                    str(meter_path),
                    "rx",
                    rx_ip,
                    tx_ip,
                    str(METER_PORT),
                    str(mdir),
                    tag,
                    str(eff_duration_s),
                    str(rate_mbit),
                    str(METER_PAYLOAD_BYTES),
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(rx_proc)
            for _ in range(80):
                if (mdir / "rx.ready").is_file():
                    break
                time.sleep(0.02)
            if not (mdir / "rx.ready").is_file():
                raise RuntimeError(f"{direction} meter rx failed to bind")

            tx_out = run_cmd(
                _nsenter(
                    tx_ns,
                    sys.executable,
                    str(meter_path),
                    "tx",
                    tx_ip,
                    rx_ip,
                    str(METER_PORT),
                    str(mdir),
                    tag,
                    str(eff_duration_s),
                    str(rate_mbit),
                    str(METER_PAYLOAD_BYTES),
                ),
                timeout=eff_duration_s + 15.0,
            )
            tx_stat = json.loads(tx_out.stdout.strip().splitlines()[-1])
            time.sleep(drain_s)
            (mdir / "rx.stop").touch()
            try:
                rx_proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                _stop_proc(rx_proc)
            rx_stat = json.loads((mdir / "rx.json").read_text())

            sent = int(tx_stat["packets"])
            got = int(rx_stat["packets"])
            dups = int(rx_stat["duplicates"])
            miss_pct = round(100.0 * max(0, sent - got) / max(1, sent), 2)
            mbps = _compute_mbps(int(rx_stat["bytes"]), float(tx_stat["elapsed_s"]), float(rx_stat["first_last_s"]))
            res[f"{direction}_sent"] = sent
            res[f"{direction}_rx"] = got
            res[f"{direction}_dups"] = dups
            res[f"{direction}_missing_pct"] = miss_pct
            res[f"{direction}_mbps"] = mbps

        res["server_exit_pre_stop"] = srv_proc.poll()
        res["client_exit_pre_stop"] = cli_proc.poll()
        if res["server_exit_pre_stop"] is not None or res["client_exit_pre_stop"] is not None:
            s_tail = srv_log_path.read_text(errors="replace").strip()[-220:]
            c_tail = cli_log_path.read_text(errors="replace").strip()[-220:]
            res["error"] = (
                f"daemon_exited (srv={res['server_exit_pre_stop']}, cli={res['client_exit_pre_stop']}) "
                f"cli=[{c_tail}] srv=[{s_tail}]"
            )
    except Exception as exc:
        res["error"] = str(exc)[:400]
    finally:
        for p in reversed(procs):
            _stop_proc(p)
        for p in reversed(ns_procs):
            _stop_proc(p)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        res["elapsed_s"] = round(time.monotonic() - t_start, 3)
    return res


def _parse_pcap_packets(pcap_path: Path) -> list[bytes]:
    raw = pcap_path.read_bytes()
    if len(raw) < 24:
        return []
    magic = raw[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    off = 24
    out: list[bytes] = []
    while off + 16 <= len(raw):
        _ts_s, _ts_u, caplen, _origlen = struct.unpack_from(endian + "IIII", raw, off)
        off += 16
        if off + caplen > len(raw):
            break
        out.append(raw[off : off + caplen])
        off += caplen
    return out


def _extract_ipv4(frame: bytes) -> bytes | None:
    if len(frame) < 34:
        return None
    if struct.unpack_from("!H", frame, 12)[0] != 0x0800:
        return None
    ip = frame[14:]
    if (ip[0] >> 4) != 4:
        return None
    return ip


def _parse_tcp_wscale(tcp: bytes) -> int | None:
    if len(tcp) < 20:
        return None
    doff = (tcp[12] >> 4) * 4
    if doff < 20 or doff > len(tcp):
        return None
    opts = tcp[20:doff]
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2:
            break
        olen = opts[i + 1]
        if kind == 3 and olen == 3 and i + 2 < len(opts):
            return opts[i + 2]
        i += olen
    return None


def _run_contract_checks_inside_netns(daemon_bin: Path, ctl_bin: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    # 1. Hub raw-packet behind strict stateful Linux conntrack NAT.
    t0 = time.monotonic()
    nat_res: dict[str, Any] = {"name": "hub_raw_packet_stateful_conntrack_nat", "ok": False}
    procs: list[subprocess.Popen[Any]] = []
    ns_procs: list[subprocess.Popen[bytes]] = []
    tmp = Path(tempfile.mkdtemp(prefix="l2t-contract-nat-"))
    try:
        ns_cli = _spawn_netns(90)
        ns_nat = _spawn_netns(90)
        ns_srv = _spawn_netns(90)
        ns_procs.extend([ns_cli, ns_nat, ns_srv])

        run_cmd(["ip", "link", "add", "vc", "type", "veth", "peer", "name", "vnc"])
        run_cmd(["ip", "link", "add", "vns", "type", "veth", "peer", "name", "vs"])
        run_cmd(["ip", "link", "set", "vc", "netns", str(ns_cli.pid)])
        run_cmd(["ip", "link", "set", "vnc", "netns", str(ns_nat.pid)])
        run_cmd(["ip", "link", "set", "vns", "netns", str(ns_nat.pid)])
        run_cmd(["ip", "link", "set", "vs", "netns", str(ns_srv.pid)])

        for ns in (ns_cli, ns_nat, ns_srv):
            run_cmd(_nsenter(ns, "ip", "link", "set", "lo", "up"))
        run_cmd(_nsenter(ns_cli, "ip", "addr", "add", "192.0.2.2/30", "dev", "vc"))
        run_cmd(_nsenter(ns_cli, "ip", "link", "set", "vc", "up"))
        run_cmd(_nsenter(ns_cli, "ip", "route", "add", "default", "via", "192.0.2.1"))

        run_cmd(_nsenter(ns_nat, "ip", "addr", "add", "192.0.2.1/30", "dev", "vnc"))
        run_cmd(_nsenter(ns_nat, "ip", "addr", "add", "198.51.100.1/30", "dev", "vns"))
        run_cmd(_nsenter(ns_nat, "ip", "link", "set", "vnc", "up"))
        run_cmd(_nsenter(ns_nat, "ip", "link", "set", "vns", "up"))
        run_cmd(_nsenter(ns_nat, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"))
        run_cmd(_nsenter(ns_nat, "sysctl", "-q", "-w", "net.netfilter.nf_conntrack_tcp_be_liberal=0"), check=False)
        run_cmd(_nsenter(ns_nat, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "vns", "-j", "MASQUERADE"))
        run_cmd(_nsenter(ns_nat, "iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"))
        run_cmd(_nsenter(ns_nat, "iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"))
        run_cmd(_nsenter(ns_nat, "iptables", "-A", "FORWARD", "-i", "vnc", "-o", "vns", "-j", "ACCEPT"))
        run_cmd(_nsenter(ns_nat, "iptables", "-P", "FORWARD", "DROP"))

        run_cmd(_nsenter(ns_srv, "ip", "addr", "add", "198.51.100.2/30", "dev", "vs"))
        run_cmd(_nsenter(ns_srv, "ip", "link", "set", "vs", "up"))
        run_cmd(_nsenter(ns_srv, "ip", "route", "add", "default", "via", "198.51.100.1"))

        _install_raw_rst_drop(ns_cli, local_ip="192.0.2.2", peer_ip="198.51.100.2", local_port=None, peer_port=SERVER_PORT)
        _install_raw_rst_drop(ns_srv, local_ip="198.51.100.2", peer_ip="198.51.100.1", local_port=SERVER_PORT, peer_port=None)

        for ns, lip in ((ns_srv, SRV_INNER), (ns_cli, CLI_INNER)):
            run_cmd(_nsenter(ns, "ip", "tuntap", "add", "dev", "tun0", "mode", "tun"))
            run_cmd(_nsenter(ns, "ip", "addr", "add", f"{lip}/30", "dev", "tun0"))
            run_cmd(_nsenter(ns, "ip", "link", "set", "tun0", "mtu", "1400", "up"))

        pcap = tmp / "nat.pcap"
        cap_log = (tmp / "cap.log").open("w")
        cap = subprocess.Popen(
            _nsenter(ns_srv, "tcpdump", "--immediate-mode", "-p", "-i", "vs", "-nn", "-U", "-s", "128", "-w", str(pcap), f"tcp port {SERVER_PORT}"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=cap_log,
        )
        procs.append(cap)
        for _ in range(40):
            if "listening on" in (tmp / "cap.log").read_text(errors="replace"):
                break
            time.sleep(0.025)

        dummy_cell = MatrixCell(0, "contract-nat", "hub", "tun", "raw-packet", {"cover": True, "sni": True}, "hub_datagram")
        srv_argv, cli_argv = _prepare_hub_bundle(dummy_cell, tmp, ctl_bin, "tun0", secrets.token_hex(32), srv_ip="198.51.100.2")
        s_log = (tmp / "srv.log").open("w")
        c_log = (tmp / "cli.log").open("w")
        sp = subprocess.Popen(_nsenter(ns_srv, str(daemon_bin), *srv_argv), stdout=s_log, stderr=subprocess.STDOUT)
        procs.append(sp)
        time.sleep(0.15)
        cp = subprocess.Popen(_nsenter(ns_cli, str(daemon_bin), *cli_argv), stdout=c_log, stderr=subprocess.STDOUT)
        procs.append(cp)

        logged = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and cp.poll() is None and sp.poll() is None:
            if '"hub_connected"' in (tmp / "cli.log").read_text(errors="replace"):
                logged = True
                break
            time.sleep(0.1)
        if not logged:
            raise RuntimeError(f"nat raw-packet login failed: {(tmp / 'cli.log').read_text(errors='replace')[-240:]}")

        # Unidirectional >2 MB burst (client -> server) across strict conntrack NAT.
        meter = tmp / "meter.py"
        meter.write_text(METER_SCRIPT)
        mdir = tmp / "m"
        mdir.mkdir()
        tag = secrets.token_hex(8)
        rx_p = subprocess.Popen(
            _nsenter(ns_srv, sys.executable, str(meter), "rx", SRV_INNER, CLI_INNER, str(METER_PORT), str(mdir), tag, "1.5", "40", "1150"),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procs.append(rx_p)
        for _ in range(60):
            if (mdir / "rx.ready").is_file():
                break
            time.sleep(0.02)
        run_cmd(
            _nsenter(ns_cli, sys.executable, str(meter), "tx", CLI_INNER, SRV_INNER, str(METER_PORT), str(mdir), tag, "1.5", "40", "1150"),
            timeout=15.0,
        )
        time.sleep(0.5)
        (mdir / "rx.stop").touch()
        rx_p.wait(timeout=2.0)
        rx_stat = json.loads((mdir / "rx.json").read_text())

        inv = run_cmd(_nsenter(ns_nat, "iptables", "-L", "FORWARD", "-v", "-n"), check=False).stdout
        _stop_proc(cap, signal.SIGINT)
        time.sleep(0.1)

        syn_wscale = None
        synack_wscale = None
        bare_acks = 0
        for frame in _parse_pcap_packets(pcap):
            ip = _extract_ipv4(frame)
            if not ip or ip[9] != 6:
                continue
            ihl = (ip[0] & 0x0F) * 4
            tot_len = struct.unpack_from("!H", ip, 2)[0]
            tcp = ip[ihl:]
            if len(tcp) < 20:
                continue
            flags = tcp[13]
            if (flags & 0x12) == 0x02 and syn_wscale is None:
                syn_wscale = _parse_tcp_wscale(tcp)
            elif (flags & 0x12) == 0x12 and synack_wscale is None:
                synack_wscale = _parse_tcp_wscale(tcp)
            elif flags == 0x10 and ihl == 20 and (tcp[12] >> 4) == 5 and tot_len == 40:
                bare_acks += 1

        rx_bytes = int(rx_stat["bytes"])
        ok = (
            syn_wscale is not None
            and syn_wscale >= 5
            and synack_wscale is not None
            and synack_wscale >= 5
            and bare_acks >= 10
            and rx_bytes >= 1_500_000
        )
        nat_res.update(
            ok=ok,
            syn_wscale=syn_wscale,
            synack_wscale=synack_wscale,
            bare_acks=bare_acks,
            delivered_bytes=rx_bytes,
            invalid_rule_line=next((ln.strip() for ln in inv.splitlines() if "INVALID" in ln), ""),
        )
    except Exception as exc:
        nat_res["error"] = str(exc)[:300]
    finally:
        for p in reversed(procs):
            _stop_proc(p)
        for p in reversed(ns_procs):
            _stop_proc(p)
        shutil.rmtree(tmp, ignore_errors=True)
        nat_res["elapsed_s"] = round(time.monotonic() - t0, 3)
    results.append(nat_res)

    # 2. Hub openvpn-like standard 14 B empty 0x38 -> 26 B empty 0x40 -> 22 B 0x28 ACK_V1 handshake.
    t0 = time.monotonic()
    ovpn_res: dict[str, Any] = {"name": "hub_openvpn_like_standard_handshake", "ok": False}
    procs = []
    ns_procs = []
    tmp = Path(tempfile.mkdtemp(prefix="l2t-contract-ovpn-"))
    try:
        ns_srv = _spawn_netns(60)
        ns_cli = _spawn_netns(60)
        ns_procs.extend([ns_srv, ns_cli])
        run_cmd(["ip", "link", "add", "vs1", "type", "veth", "peer", "name", "vc1"])
        _setup_veth_endpoint(ns_srv, "vs1", f"{SRV_OUTER}/30", 5.0, 0.0, 100.0, 1000)
        _setup_veth_endpoint(ns_cli, "vc1", f"{CLI_OUTER}/30", 5.0, 0.0, 100.0, 1000)
        for ns, lip in ((ns_srv, SRV_INNER), (ns_cli, CLI_INNER)):
            run_cmd(_nsenter(ns, "ip", "tuntap", "add", "dev", "tun0", "mode", "tun"))
            run_cmd(_nsenter(ns, "ip", "addr", "add", f"{lip}/30", "dev", "tun0"))
            run_cmd(_nsenter(ns, "ip", "link", "set", "tun0", "mtu", "1400", "up"))

        pcap = tmp / "ovpn.pcap"
        cap_log = (tmp / "cap.log").open("w")
        cap = subprocess.Popen(
            _nsenter(ns_srv, "tcpdump", "--immediate-mode", "-p", "-i", "eth0", "-nn", "-U", "-s", "0", "-c", "16", "-w", str(pcap), f"udp port {SERVER_PORT}"),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=cap_log,
        )
        procs.append(cap)
        for _ in range(40):
            if "listening on" in (tmp / "cap.log").read_text(errors="replace"):
                break
            time.sleep(0.025)

        dummy_cell = MatrixCell(0, "contract-ovpn", "hub", "tun", "openvpn-like", {}, "hub_datagram")
        srv_argv, cli_argv = _prepare_hub_bundle(dummy_cell, tmp, ctl_bin, "tun0", secrets.token_hex(32))
        s_log = (tmp / "srv.log").open("w")
        c_log = (tmp / "cli.log").open("w")
        sp = subprocess.Popen(_nsenter(ns_srv, str(daemon_bin), *srv_argv), stdout=s_log, stderr=subprocess.STDOUT)
        procs.append(sp)
        time.sleep(0.15)
        cp = subprocess.Popen(_nsenter(ns_cli, str(daemon_bin), *cli_argv), stdout=c_log, stderr=subprocess.STDOUT)
        procs.append(cp)

        logged = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and cp.poll() is None and sp.poll() is None:
            if '"hub_connected"' in (tmp / "cli.log").read_text(errors="replace"):
                logged = True
                break
            time.sleep(0.05)
        ping_ok = logged and run_cmd(_nsenter(ns_cli, "ping", "-n", "-c", "2", "-W", "2", SRV_INNER), check=False).returncode == 0
        _stop_proc(cap, signal.SIGINT)
        time.sleep(0.1)

        seq: list[tuple[str, str, int]] = []
        for frame in _parse_pcap_packets(pcap):
            ip = _extract_ipv4(frame)
            if not ip or ip[9] != 17:
                continue
            ihl = (ip[0] & 0x0F) * 4
            src = socket.inet_ntoa(ip[12:16])
            udp = ip[ihl:]
            if len(udp) < 9:
                continue
            ulen = struct.unpack_from("!H", udp, 4)[0] - 8
            op = udp[8]
            seq.append(("c2s" if src == CLI_OUTER else "s2c", f"0x{op:02x}", ulen))

        ok = (
            ping_ok
            and len(seq) >= 4
            and seq[0] == ("c2s", "0x38", 14)
            and seq[1] == ("s2c", "0x40", 26)
            and ("c2s", "0x28", 22) in seq[2:5]
            and any(d == "c2s" and op == "0x20" and ln > 22 for d, op, ln in seq[2:6])
        )
        ovpn_res.update(ok=ok, authenticated=logged, ping_ok=ping_ok, first_packets=seq[:8])
    except Exception as exc:
        ovpn_res["error"] = str(exc)[:300]
    finally:
        for p in reversed(procs):
            _stop_proc(p)
        for p in reversed(ns_procs):
            _stop_proc(p)
        shutil.rmtree(tmp, ignore_errors=True)
        ovpn_res["elapsed_s"] = round(time.monotonic() - t0, 3)
    results.append(ovpn_res)

    # 3. Common TAP transient EIO resilience across link down/MAC-change/up/netns transitions.
    t0 = time.monotonic()
    eio_res: dict[str, Any] = {"name": "common_tap_transient_eio_resilience", "ok": False}
    procs = []
    ns_procs = []
    tmp = Path(tempfile.mkdtemp(prefix="l2t-contract-eio-"))
    try:
        ns_srv = _spawn_netns(60)
        ns_cli = _spawn_netns(60)
        ns_app = _spawn_netns(60)
        ns_procs.extend([ns_srv, ns_cli, ns_app])
        run_cmd(["ip", "link", "add", "vs2", "type", "veth", "peer", "name", "vc2"])
        _setup_veth_endpoint(ns_srv, "vs2", f"{SRV_OUTER}/30", 5.0, 0.0, 100.0, 1000)
        _setup_veth_endpoint(ns_cli, "vc2", f"{CLI_OUTER}/30", 5.0, 0.0, 100.0, 1000)
        _create_inner_dev(ns_srv, "tap0", "tap")
        _create_inner_dev(ns_cli, "tap0", "tap")
        run_cmd(_nsenter(ns_srv, "ip", "addr", "add", f"{SRV_INNER}/30", "dev", "tap0"))

        dummy_cell = MatrixCell(0, "contract-eio", "common", "tap", "quic-like", {}, "common_datagram")
        srv_argv, cli_argv, _ss, cli_sock = _prepare_common_bundle(dummy_cell, tmp, ctl_bin, "tap0", secrets.token_hex(32), "1/4")
        s_log = (tmp / "srv.log").open("w")
        c_log = (tmp / "cli.log").open("w")
        sp = subprocess.Popen(_nsenter(ns_srv, str(daemon_bin), *srv_argv), stdout=s_log, stderr=subprocess.STDOUT)
        procs.append(sp)
        time.sleep(0.15)
        cp = subprocess.Popen(_nsenter(ns_cli, str(daemon_bin), *cli_argv), stdout=c_log, stderr=subprocess.STDOUT)
        procs.append(cp)

        logged = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and cp.poll() is None and sp.poll() is None:
            if cli_sock.exists():
                st = subprocess.run([str(ctl_bin), "service", "status", "--json", "--control-socket", str(cli_sock)], capture_output=True, text=True, timeout=5.0)
                if st.returncode == 0 and '"connected"' in st.stdout:
                    logged = True
                    break
            time.sleep(0.1)
        if not logged:
            raise RuntimeError("common tap login failed")

        # Induce multiple rapid down/MAC-change/up cycles while server sends frames (triggers EIO writes/reads on /dev/net/tun).
        run_cmd(_nsenter(ns_srv, "ip", "neigh", "replace", CLI_INNER, "lladdr", "02:21:12:00:00:99", "nud", "permanent", "dev", "tap0"))
        flood = subprocess.Popen(
            _nsenter(ns_srv, "ping", "-n", "-i", "0.02", "-c", "30", "-w", "2", CLI_INNER),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procs.append(flood)
        for mac_tail in ("11", "22", "99"):
            run_cmd(_nsenter(ns_cli, "ip", "link", "set", "tap0", "down"))
            time.sleep(0.08)
            run_cmd(_nsenter(ns_cli, "ip", "link", "set", "tap0", "address", f"02:21:12:00:00:{mac_tail}"))
            run_cmd(_nsenter(ns_cli, "ip", "link", "set", "tap0", "up"))
            time.sleep(0.05)
        run_cmd(_nsenter(ns_app, "ip", "link", "set", "lo", "up"))
        run_cmd(_nsenter(ns_cli, "ip", "link", "set", "tap0", "netns", str(ns_app.pid)))
        run_cmd(_nsenter(ns_app, "ip", "addr", "add", f"{CLI_INNER}/30", "dev", "tap0"))
        run_cmd(_nsenter(ns_app, "ip", "link", "set", "tap0", "up"))
        flood.wait(timeout=5.0)

        ping_after = run_cmd(_nsenter(ns_app, "ping", "-n", "-c", "3", "-W", "2", SRV_INNER), check=False).returncode == 0
        alive = sp.poll() is None and cp.poll() is None
        eio_res.update(ok=(alive and ping_after), alive=alive, ping_after=ping_after)
    except Exception as exc:
        eio_res["error"] = str(exc)[:300]
    finally:
        for p in reversed(procs):
            _stop_proc(p)
        for p in reversed(ns_procs):
            _stop_proc(p)
        shutil.rmtree(tmp, ignore_errors=True)
        eio_res["elapsed_s"] = round(time.monotonic() - t0, 3)
    results.append(eio_res)

    return results


def evaluate_cell(
    result: dict[str, Any],
    floors: dict[str, float],
    stream_min_packets: int,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if result.get("error"):
        reasons.append(str(result["error"]))
    if not result.get("authenticated"):
        reasons.append("not authenticated")
    if result.get("server_exit_pre_stop") is not None:
        reasons.append(f"server exited early ({result['server_exit_pre_stop']})")
    if result.get("client_exit_pre_stop") is not None:
        reasons.append(f"client exited early ({result['client_exit_pre_stop']})")
    pclass = str(result.get("perf_class", ""))
    floor = float(floors.get(pclass, 0.05))
    fwd = float(result.get("forward_mbps", 0.0))
    rev = float(result.get("reverse_mbps", 0.0))
    fwd_rx = int(result.get("forward_rx", 0))
    rev_rx = int(result.get("reverse_rx", 0))
    if pclass == "stream_tls":
        if fwd_rx < stream_min_packets:
            reasons.append(f"forward_rx {fwd_rx} < {stream_min_packets}")
        if rev_rx < stream_min_packets:
            reasons.append(f"reverse_rx {rev_rx} < {stream_min_packets}")
    if fwd < floor:
        reasons.append(f"forward_mbps {fwd:.3f} < floor {floor:.3f}")
    if rev < floor:
        reasons.append(f"reverse_mbps {rev:.3f} < floor {floor:.3f}")
    return (len(reasons) == 0), reasons


def _invoke_isolated_cell(spec: dict[str, Any], timeout_s: float) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "unshare",
            "-n",
            sys.executable,
            str(Path(__file__).resolve()),
            "--internal-run-cell",
        ],
        input=json.dumps(spec),
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            **{k: spec[k] for k in ("index", "id", "runtime", "layer", "carrier", "options", "perf_class")},
            "authenticated": False,
            "forward_mbps": 0.0,
            "reverse_mbps": 0.0,
            "forward_sent": 0,
            "forward_rx": 0,
            "reverse_sent": 0,
            "reverse_rx": 0,
            "error": f"worker_rc={proc.returncode}: {proc.stderr.strip()[-300:]}",
        }
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _pin_cell(cpu: int) -> None:
    """Narrow this isolated worker's mask before starting any of its children."""
    if cpu not in os.sched_getaffinity(0):
        raise ValueError("cell CPU outside caller's affinity")
    os.sched_setaffinity(0, {cpu})
    if os.sched_getaffinity(0) != {cpu}:
        raise RuntimeError("could not pin the cell to one CPU")


def _attempt_summary(row: dict[str, Any]) -> dict[str, Any]:
    """Preserve the reason and the measurements, without exporting raw child logs."""
    fields = ("attempts", "cpu", "authenticated", "login_s", "elapsed_s",
              "forward_mbps", "reverse_mbps", "forward_rx", "reverse_rx",
              "server_exit_pre_stop", "client_exit_pre_stop")
    result = {k: row[k] for k in fields if k in row}
    result["worker_error"] = bool(row.get("error"))
    result["fail_reasons"] = [s for s in row["fail_reasons"] if s != row.get("error")]
    return result


def render_markdown(report: dict[str, Any]) -> str:
    meta = report["meta"]
    summary = report["summary"]
    lines = [
        "# Isolated Lossy Carrier Matrix Regression",
        "",
        f"- **Profile:** `{meta['profile']}` ({summary['total_cells']} cells)",
        f"- **Link impairment:** `{meta['rate_mbit']:g} Mbps`, `{meta['delay_ms']:g} ms` one-way (`{meta['delay_ms'] * 2:g} ms` RTT), `{meta['loss_pct']:g}%` independent random egress loss per direction, `netem limit {meta['netem_limit']}`",
        f"- **Burst duration:** `{meta['duration_s']:g} s` per direction (+ `{meta['drain_s']:g} s` drain), offered `{meta['rate_mbit']:g} Mbps`, `{METER_PAYLOAD_BYTES} B` UDP payload",
        f"- **Common plan repair:** `{meta['repair']}` | **Post-login netns move:** `{meta['move_dev_after_login']}`",
        f"- **Host TCP congestion control:** `{meta.get('tcp_congestion_control', 'unknown')}` | **Workers:** `{meta['workers']}` | **Wall time:** `{summary['wall_seconds']:.1f} s`",
        f"- **Single CPU per isolated worker:** `{meta.get('pin_workers', False)}`",
        f"- **Release binaries:** `l2tunneld` SHA-256 `{meta['daemon_sha256']}`, `l2tunnelctl` SHA-256 `{meta['ctl_sha256']}`",
        f"- **Verdict:** `{summary['passed_cells']}/{summary['total_cells']}` matrix cells PASS (`{summary.get('first_pass_cells', summary['passed_cells'])}/{summary['total_cells']}` on first attempt), `{summary['failed_cells']}` FAIL, `{summary['passed_contracts']}/{summary['total_contracts']}` contract checks PASS",
        "",
        "## Per-Class Floors (Mbps)",
        "",
        "| Class | Min Fwd/Rev Mbps |",
        "| --- | ---: |",
    ]
    for cls, floor in sorted(meta["floors_mbps"].items()):
        lines.append(f"| `{cls}` | {floor:.2f} |")

    if report.get("contracts"):
        lines.extend(
            [
                "",
                "## Protocol Contract Checks",
                "",
                "| Check | Result | Details | Elapsed (s) |",
                "| --- | --- | --- | ---: |",
            ]
        )
        for c in report["contracts"]:
            status = "PASS" if c.get("ok") else "FAIL"
            detail_items = {
                k: v for k, v in c.items() if k not in ("name", "ok", "elapsed_s")
            }
            lines.append(
                f"| `{c['name']}` | **{status}** | `{json.dumps(detail_items, separators=(',', ':'))}` | {c.get('elapsed_s', 0):.2f} |"
            )

    lines.extend(
        [
            "",
            "## Grouped Matrix Summary",
            "",
            "| Runtime | Layer | Carrier | Class | Pass / Total | Fwd min / med / max (Mbps) | Rev min / med / max (Mbps) |",
            "| --- | --- | --- | --- | ---: | --- | --- |",
        ]
    )
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for row in report["cells"]:
        key = (row["runtime"], row["layer"], row["carrier"], row["perf_class"])
        groups.setdefault(key, []).append(row)
    for (rt, layer, carrier, pclass), rows in sorted(groups.items()):
        passed = sum(1 for r in rows if r["ok"])
        fwds = [float(r["forward_mbps"]) for r in rows]
        revs = [float(r["reverse_mbps"]) for r in rows]
        lines.append(
            f"| `{rt}` | `{layer}` | `{carrier}` | `{pclass}` | {passed}/{len(rows)} | "
            f"{min(fwds):.2f} / {statistics.median(fwds):.2f} / {max(fwds):.2f} | "
            f"{min(revs):.2f} / {statistics.median(revs):.2f} / {max(revs):.2f} |"
        )

    retried = [(r, a) for r in report["cells"] for a in r.get("prior_attempts", [])]
    if retried:
        lines.extend([
            "", "## Earlier Failed Attempts", "",
            "| ID | Attempt | Runtime | Layer | Carrier | Fwd / Rev Mbps | Reasons |",
            "| --- | ---: | --- | --- | --- | ---: | --- |",
        ])
        for r, a in retried:
            reasons = (["worker error"] if a["worker_error"] else []) + a["fail_reasons"]
            lines.append(
                f"| `{r['id']}` | {a['attempts']} | `{r['runtime']}` | `{r['layer']}` | `{r['carrier']}` | "
                f"{a['forward_mbps']:.3f} / {a['reverse_mbps']:.3f} | {', '.join(reasons)} |"
            )
    failed = [r for r in report["cells"] if not r["ok"]]
    if failed:
        lines.extend(
            [
                "",
                "## Failed Cells",
                "",
                "| ID | Runtime | Layer | Carrier | Options | Fwd / Rev Mbps | Fwd / Rev Pkts | Reasons |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in failed:
            lines.append(
                f"| `{r['id']}` | `{r['runtime']}` | `{r['layer']}` | `{r['carrier']}` | "
                f"`{json.dumps(r['options'], separators=(',', ':'), sort_keys=True)}` | "
                f"{r['forward_mbps']:.3f} / {r['reverse_mbps']:.3f} | "
                f"{r['forward_rx']} / {r['reverse_rx']} | "
                f"{'; '.join(r.get('fail_reasons', [])).replace(chr(10), ' ').replace('|', '/')} |"
            )
    lines.append("")
    return "\n".join(lines)


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    cols = [
        "index",
        "id",
        "runtime",
        "layer",
        "carrier",
        "perf_class",
        "options",
        "ok",
        "authenticated",
        "login_s",
        "forward_sent",
        "forward_rx",
        "forward_dups",
        "forward_missing_pct",
        "forward_mbps",
        "reverse_sent",
        "reverse_rx",
        "reverse_dups",
        "reverse_missing_pct",
        "reverse_mbps",
        "server_exit_pre_stop",
        "client_exit_pre_stop",
        "attempts",
        "elapsed_s",
        "fail_reasons",
        "cpu",
    ]
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            out = {k: r.get(k) for k in cols}
            out["options"] = json.dumps(r.get("options", {}), separators=(",", ":"), sort_keys=True)
            out["fail_reasons"] = "; ".join(r.get("fail_reasons", []))
            w.writerow(out)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true", help="Execute privileged isolated-netns matrix (dry-run without this flag).")
    ap.add_argument("--profile", choices=("full", "core"), default="full", help="Matrix expansion profile (default: full).")
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output directory for results.json, results.csv, RESULTS.md.")
    ap.add_argument("--daemon", type=Path, default=DEFAULT_DAEMON, help="Path to l2tunneld release binary.")
    ap.add_argument("--ctl", type=Path, default=DEFAULT_CTL, help="Path to l2tunnelctl release binary.")
    ap.add_argument("--delay-ms", type=float, default=35.0, help="One-way netem delay in ms (default: 35.0 => 70 ms RTT).")
    ap.add_argument("--loss-pct", type=float, default=15.0, help="Independent per-direction random egress loss %% (default: 15.0).")
    ap.add_argument("--rate-mbit", type=float, default=100.0, help="Per-direction netem rate & offered burst rate in Mbps (default: 100.0).")
    ap.add_argument("--netem-limit", type=int, default=3000, help="netem queue limit in packets (default: 3000).")
    ap.add_argument("--duration", type=float, default=2.0, help="Offered burst duration in seconds per direction (default: 2.0).")
    ap.add_argument("--drain", type=float, default=0.85, help="Receiver drain wait in seconds after sender stops (default: 0.85).")
    ap.add_argument("--login-timeout", type=float, default=32.0, help="Session authentication wait timeout in seconds (default: 32.0).")
    ap.add_argument("--repair", default="1/4", help="Common plan repair setting ('default' keeps wizard bundle plan; default: '1/4').")
    ap.add_argument("--workers", type=int, default=max(1, min(8, (os.cpu_count() or 2) // 4)), help="Parallel isolated-netns workers.")
    ap.add_argument("--pin-workers", action="store_true",
                    help="Give each isolated cell one distinct logical CPU, including both daemons and generators.")
    ap.add_argument("--retries", type=int, default=0, help="Optional retry count for failed cells (default: 0).")
    ap.add_argument("--skip-contract-checks", action="store_true", help="Skip the 3 focused protocol-contract checks.")
    ap.add_argument("--no-move-dev", action="store_true", help="Skip post-login netns move of inner TAP/TUN devices.")
    ap.add_argument("--floors-json", type=Path, default=None, help="Optional JSON mapping perf_class -> min Mbps floor.")
    ap.add_argument("--stream-min-packets", type=int, default=DEFAULT_STREAM_MIN_PACKETS, help="Min delivered packets per direction for stream_tls.")
    ap.add_argument("--runtime", choices=("hub", "common"), default=None, help="Filter cells by runtime.")
    ap.add_argument("--layer", choices=("tap", "tun"), default=None, help="Filter cells by device layer.")
    ap.add_argument("--carrier", default=None, help="Filter cells by carrier name.")
    ap.add_argument("--filter", dest="substr", default=None, help="Substring filter over cell description.")
    ap.add_argument("--json", action="store_true", help="Print JSON summary on dry-run.")
    ap.add_argument("--internal-run-cell", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--internal-run-contracts", action="store_true", help=argparse.SUPPRESS)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.internal_run_cell:
        spec = json.loads(sys.stdin.read())
        if "cpu" in spec:
            _pin_cell(spec["cpu"])
        result = _run_cell_inside_isolated_netns(spec)
        if "cpu" in spec:
            result["cpu"] = spec["cpu"]
        print(json.dumps(result, separators=(",", ":")), flush=True)
        return 0
    if args.internal_run_contracts:
        if args.pin_workers:
            _pin_cell(min(os.sched_getaffinity(0)))
        out = _run_contract_checks_inside_netns(args.daemon, args.ctl)
        print(json.dumps(out, separators=(",", ":")), flush=True)
        return 0

    floors = dict(DEFAULT_CLASS_FLOORS_MBPS)
    if args.floors_json:
        floors.update({str(k): float(v) for k, v in json.loads(args.floors_json.read_text()).items()})

    cells = filter_cells(
        build_matrix(args.profile),
        runtime=args.runtime,
        layer=args.layer,
        carrier=args.carrier,
        substr=args.substr,
    )
    if not args.run:
        payload = {
            "dry_run": True,
            "profile": args.profile,
            "total_cells": len(cells),
            "delay_ms": args.delay_ms,
            "rtt_ms": args.delay_ms * 2.0,
            "loss_pct": args.loss_pct,
            "rate_mbit": args.rate_mbit,
            "repair": args.repair,
            "contract_checks": 0 if args.skip_contract_checks else 3,
            "pin_workers": args.pin_workers,
            "floors_mbps": floors,
            "cells": [c.to_plan_dict() for c in cells],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Dry-run: profile={args.profile} cells={len(cells)} "
                f"rtt={args.delay_ms * 2:g}ms loss={args.loss_pct:g}% rate={args.rate_mbit:g}Mbps "
                f"repair={args.repair} contracts={0 if args.skip_contract_checks else 3}"
            )
            print("Pass --run with CAP_NET_ADMIN / sudo to execute inside isolated unshare -n namespaces.")
        return 0

    if os.geteuid() != 0:
        print("error: --run requires root / CAP_NET_ADMIN (re-run with sudo)", file=sys.stderr)
        return 2
    for tool in ("unshare", "nsenter", "ip", "tc", "iptables", "tcpdump"):
        if not shutil.which(tool):
            print(f"error: required system tool not found: {tool}", file=sys.stderr)
            return 2
    for bin_path in (args.daemon, args.ctl):
        if not bin_path.is_file():
            print(f"error: binary not found: {bin_path} (build release first)", file=sys.stderr)
            return 2

    cpus: SimpleQueue[int] = SimpleQueue()
    if args.pin_workers:
        available = sorted(os.sched_getaffinity(0))
        if not 1 <= args.workers <= len(available):
            print("error: --pin-workers needs one allowed CPU per worker", file=sys.stderr)
            return 2
        for cpu in available[:args.workers]:
            cpus.put(cpu)
    args.output.mkdir(parents=True, exist_ok=True)
    wall_start = time.monotonic()

    tcp_cc_path = Path("/proc/sys/net/ipv4/tcp_congestion_control")
    tcp_cc = tcp_cc_path.read_text().strip() if tcp_cc_path.is_file() else "unknown"

    contracts: list[dict[str, Any]] = []
    if not args.skip_contract_checks:
        print("[contracts] running 3 focused isolated-netns protocol checks...", flush=True)
        cp = subprocess.run(
            [
                "unshare",
                "-n",
                sys.executable,
                str(Path(__file__).resolve()),
                "--internal-run-contracts",
                *(["--pin-workers"] if args.pin_workers else []),
                "--daemon",
                str(args.daemon),
                "--ctl",
                str(args.ctl),
            ],
            capture_output=True,
            text=True,
            timeout=180.0,
        )
        if cp.returncode != 0 or not cp.stdout.strip():
            contracts = [{"name": "contract_runner", "ok": False, "error": cp.stderr.strip()[-300:]}]
        else:
            contracts = json.loads(cp.stdout.strip().splitlines()[-1])
        for c in contracts:
            print(f"  [{'PASS' if c.get('ok') else 'FAIL'}] {c['name']} ({c.get('elapsed_s', 0):.2f}s)", flush=True)

    print(
        f"[matrix] running {len(cells)} cells (workers={args.workers}, "
        f"rtt={args.delay_ms * 2:g}ms, loss={args.loss_pct:g}%, rate={args.rate_mbit:g}Mbps, "
        f"duration={args.duration:g}s/dir, repair={args.repair})...",
        flush=True,
    )

    def run_with_retries(cell: MatrixCell, cpu: int | None) -> dict[str, Any]:
        spec = {
            **cell.to_plan_dict(),
            "daemon": str(args.daemon.resolve()),
            "ctl": str(args.ctl.resolve()),
            "delay_ms": args.delay_ms,
            "loss_pct": args.loss_pct,
            "rate_mbit": args.rate_mbit,
            "netem_limit": args.netem_limit,
            "duration_s": args.duration,
            "drain_s": args.drain,
            "login_timeout_s": args.login_timeout,
            "repair": args.repair,
            "move_dev_after_login": not args.no_move_dev,
        }
        if cpu is not None:
            spec["cpu"] = cpu
        cell_timeout = args.login_timeout + 2.0 * (args.duration + args.drain) + 40.0
        last_res: dict[str, Any] = {}
        prior: list[dict[str, Any]] = []
        for attempt in range(1, args.retries + 2):
            if last_res:
                prior.append(_attempt_summary(last_res))
            try:
                r = _invoke_isolated_cell(spec, cell_timeout)
            except subprocess.TimeoutExpired:
                r = {
                    **cell.to_plan_dict(),
                    "authenticated": False,
                    "forward_mbps": 0.0,
                    "reverse_mbps": 0.0,
                    "forward_sent": 0,
                    "forward_rx": 0,
                    "reverse_sent": 0,
                    "reverse_rx": 0,
                    "error": f"cell_timeout>{cell_timeout:.0f}s",
                }
            ok, reasons = evaluate_cell(r, floors, args.stream_min_packets)
            r["ok"] = ok
            r["fail_reasons"] = reasons
            r["attempts"] = attempt
            last_res = r
            if ok:
                break
        if prior:
            last_res["prior_attempts"] = prior
        return last_res

    def run_cell(cell: MatrixCell) -> dict[str, Any]:
        cpu = cpus.get_nowait() if args.pin_workers else None
        try:
            return run_with_retries(cell, cpu)
        finally:
            if cpu is not None:
                cpus.put(cpu)

    results: list[dict[str, Any]] = []
    done = 0
    failed_count = 0
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [pool.submit(run_cell, cell) for cell in cells]
        for fut in as_completed(futs):
            r = fut.result()
            results.append(r)
            done += 1
            if not r["ok"]:
                failed_count += 1
                print(
                    f"  [FAIL {done}/{len(cells)}] {r['id']} {r['runtime']}/{r['layer']}/{r['carrier']} "
                    f"{json.dumps(r['options'], separators=(',', ':'), sort_keys=True)} "
                    f"fwd={r['forward_mbps']:.2f}({r['forward_rx']}) rev={r['reverse_mbps']:.2f}({r['reverse_rx']}) "
                    f"reasons={r['fail_reasons']}",
                    flush=True,
                )
            elif done % 25 == 0 or done == len(cells):
                print(
                    f"  [progress {done}/{len(cells)}] failed={failed_count} "
                    f"last={r['runtime']}/{r['layer']}/{r['carrier']} fwd={r['forward_mbps']:.1f} rev={r['reverse_mbps']:.1f} Mbps",
                    flush=True,
                )

    results.sort(key=lambda r: int(r["index"]))
    wall_s = time.monotonic() - wall_start
    passed_cells = sum(1 for r in results if r["ok"])
    first_pass_cells = sum(1 for r in results if r["ok"] and int(r.get("attempts", 1)) == 1)
    passed_contracts = sum(1 for c in contracts if c.get("ok"))

    report = {
        "meta": {
            "profile": args.profile,
            "delay_ms": args.delay_ms,
            "rtt_ms": args.delay_ms * 2.0,
            "loss_pct": args.loss_pct,
            "rate_mbit": args.rate_mbit,
            "netem_limit": args.netem_limit,
            "duration_s": args.duration,
            "drain_s": args.drain,
            "login_timeout_s": args.login_timeout,
            "repair": args.repair,
            "move_dev_after_login": not args.no_move_dev,
            "workers": args.workers,
            "pin_workers": args.pin_workers,
            "retries": args.retries,
            "tcp_congestion_control": tcp_cc,
            "daemon": str(args.daemon),
            "daemon_sha256": sha256_file(args.daemon),
            "ctl": str(args.ctl),
            "ctl_sha256": sha256_file(args.ctl),
            "floors_mbps": floors,
            "stream_min_packets": args.stream_min_packets,
        },
        "summary": {
            "total_cells": len(results),
            "passed_cells": passed_cells,
            "first_pass_cells": first_pass_cells,
            "failed_cells": len(results) - passed_cells,
            "total_contracts": len(contracts),
            "passed_contracts": passed_contracts,
            "failed_contracts": len(contracts) - passed_contracts,
            "wall_seconds": round(wall_s, 2),
        },
        "contracts": contracts,
        "cells": results,
    }

    (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    _write_csv(args.output / "results.csv", results)
    (args.output / "RESULTS.md").write_text(render_markdown(report))
    print(
        f"[done] matrix {passed_cells}/{len(results)} PASS, contracts {passed_contracts}/{len(contracts)} PASS "
        f"in {wall_s:.1f}s -> {args.output / 'RESULTS.md'}",
        flush=True,
    )
    return 0 if (passed_cells == len(results) and passed_contracts == len(contracts)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
