#!/usr/bin/env python3
"""Plan or run an isolated Linux netns multi-client hub verification lab.

Dry-run by default: only prints the deterministic namespace plan without
mutating host networking. Pass `--apply` (with CAP_NET_ADMIN / sudo) to run
all real-kernel multi-client scenarios inside newly created `l2t-hub-*`
namespaces and clean up every owned namespace and process on exit.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ("all", "l2-vxlan", "l2-ring-and-mcast", "l3-shared-tun", "l3-per-peer-tun")


@dataclass(frozen=True)
class HubLabSpec:
    lab_id: str = "demo"
    scenario: str = "all"

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,15}", self.lab_id):
            raise ValueError("lab_id must match [a-z][a-z0-9-]{0,15}")
        if self.scenario not in SCENARIOS:
            raise ValueError(f"scenario must be one of {SCENARIOS}")

    def namespaces_for(self, tag: str, roles: tuple[str, ...]) -> dict[str, str]:
        return {role: f"l2t-hub-{self.lab_id}-{tag}-{role}" for role in roles}


def build_plan(spec: HubLabSpec) -> list[tuple[str, ...]]:
    """Return deterministic argv plan for owned namespaces without running anything."""
    steps: list[tuple[str, ...]] = []
    if spec.scenario in {"all", "l2-vxlan"}:
        ns = spec.namespaces_for("l2", ("hub", "alice", "bob", "carol", "dave", "ext"))
        for name in ns.values():
            steps.append(("ip", "netns", "add", name))
        steps.append(("ip", "-n", ns["hub"], "link", "add", "brwan", "type", "bridge"))
        steps.append(("ip", "-n", ns["hub"], "address", "add", "10.220.0.1/24", "dev", "brwan"))
        steps.append(("ip", "-n", ns["hub"], "link", "set", "brwan", "up"))
        for idx, role in enumerate(("alice", "bob", "carol", "dave", "ext"), start=10):
            veth_h = f"vh-{role[:3]}"
            steps.append(("ip", "-n", ns[role], "link", "add", "wan0", "type", "veth", "peer", "name", veth_h, "netns", ns["hub"]))
            steps.append(("ip", "-n", ns["hub"], "link", "set", veth_h, "master", "brwan", "up"))
            steps.append(("ip", "-n", ns[role], "address", "add", f"10.220.0.{idx}/24", "dev", "wan0"))
            steps.append(("ip", "-n", ns[role], "link", "set", "wan0", "up"))
    if spec.scenario in {"all", "l2-ring-and-mcast"}:
        ns = spec.namespaces_for("ring", ("hub", "site", "carol"))
        for name in ns.values():
            steps.append(("ip", "netns", "add", name))
        steps.append(("ip", "-n", ns["hub"], "link", "add", "br-stp", "type", "bridge", "stp_state", "1"))
        steps.append(("ip", "-n", ns["site"], "link", "add", "br-stp", "type", "bridge", "stp_state", "1"))
    if spec.scenario in {"all", "l3-shared-tun"}:
        ns = spec.namespaces_for("l3", ("hub", "alice", "bob"))
        for name in ns.values():
            steps.append(("ip", "netns", "add", name))
        steps.append(("ip", "-n", ns["hub"], "tuntap", "add", "dev", "tun0", "mode", "tun"))
    if spec.scenario in {"all", "l3-per-peer-tun"}:
        ns = spec.namespaces_for("l3p", ("hub", "branch1"))
        for name in ns.values():
            steps.append(("ip", "netns", "add", name))
        steps.append(("ip", "-n", ns["hub"], "tuntap", "add", "dev", "tun-b1", "mode", "tun"))
    return steps


def _run(argv: tuple[str, ...] | list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=check, capture_output=True, text=True)


def _wait_json_line(proc: subprocess.Popen[str], timeout_s: float = 12.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    assert proc.stdout is not None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line:
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"process exited early ({proc.returncode}): {err}")
        time.sleep(0.05)
    raise TimeoutError("timed out waiting for JSON readiness line")


def _query_hub(l2tunnelctl: Path, sock: Path, verb: str = "status") -> dict[str, Any]:
    res = _run([str(l2tunnelctl), "hub", verb, "--control-socket", str(sock), "--json"])
    return json.loads(res.stdout)


def _cleanup_netns(names: list[str], procs: list[subprocess.Popen[str]]) -> None:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2.0)
    for name in reversed(names):
        subprocess.run(["ip", "netns", "delete", name], capture_output=True, text=True)


def run_l2_vxlan_scenario(
    spec: HubLabSpec, l2tunneld: Path, l2tunnelctl: Path, work_dir: Path
) -> dict[str, Any]:
    """Mixed 4-carrier L2/VXLAN hub (`quic-like`, `tcp --sni google.com`, genuine `quic`, `tls-like`)
    + server-forced multi-VNI + real Linux kernel VXLAN VTEP interop + BPDU Guard & nested VXLAN guard."""
    ns = spec.namespaces_for("l2", ("hub", "alice", "bob", "carol", "dave", "ext"))
    created: list[str] = []
    procs: list[subprocess.Popen[str]] = []
    bundle = work_dir / "l2-vxlan"
    bundle.mkdir(parents=True, exist_ok=True)
    ctrl_sock = bundle / "hub.sock"
    try:
        for name in ns.values():
            _run(["ip", "netns", "add", name])
            created.append(name)
            _run(["ip", "-n", name, "link", "set", "lo", "up"])
        _run(["ip", "-n", ns["hub"], "link", "add", "brwan", "type", "bridge"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.220.0.1/24", "dev", "brwan"])
        _run(["ip", "-n", ns["hub"], "link", "set", "brwan", "up"])

        for idx, role in enumerate(("alice", "bob", "carol", "dave", "ext"), start=10):
            veth_h = f"vh-{role[:3]}"
            _run(["ip", "-n", ns[role], "link", "add", "wan0", "type", "veth", "peer", "name", veth_h, "netns", ns["hub"]])
            _run(["ip", "-n", ns["hub"], "link", "set", veth_h, "master", "brwan", "up"])
            _run(["ip", "-n", ns[role], "address", "add", f"10.220.0.{idx}/24", "dev", "wan0"])
            _run(["ip", "-n", ns[role], "link", "set", "wan0", "up"])
            if role != "ext":
                _run(["ip", "-n", ns[role], "tuntap", "add", "dev", "tap0", "mode", "tap"])
                _run(["ip", "-n", ns[role], "address", "add", f"10.230.10.{idx}/24", "dev", "tap0"])
                _run(["ip", "-n", ns[role], "link", "set", "tap0", "up"])

        # Real Linux kernel VXLAN VTEPs in `ext` (10.220.0.14): VNI 10010 (10.230.10.99) & VNI 20020 (10.230.10.98).
        _run([
            "ip", "-n", ns["ext"], "link", "add", "vxlan10010", "type", "vxlan",
            "id", "10010", "local", "10.220.0.14", "remote", "10.220.0.1", "dstport", "4789", "dev", "wan0",
        ])
        _run(["ip", "-n", ns["ext"], "address", "add", "10.230.10.99/24", "dev", "vxlan10010"])
        _run(["ip", "-n", ns["ext"], "link", "set", "vxlan10010", "up"])

        _run([
            "ip", "-n", ns["ext"], "link", "add", "vxlan20020", "type", "vxlan",
            "id", "20020", "local", "10.220.0.14", "remote", "10.220.0.1", "dstport", "4789", "dev", "wan0",
        ])
        _run(["ip", "-n", ns["ext"], "address", "add", "10.230.20.98/24", "dev", "vxlan20020"])
        _run(["ip", "-n", ns["ext"], "link", "set", "vxlan20020", "up"])

        # Provision 4 mixed-carrier peers + external kernel VTEPs using real l2tunnelctl.
        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l2-vxlan",
            "--output", str(bundle),
            "--udp-bind", "10.220.0.1:4433",
            "--tcp-bind", "10.220.0.1:8443",
            "--quic-bind", "10.220.0.1:8444",
            "--vxlan-bind", "10.220.0.1:4789",
            "--domain", "10:10010,20:20020",
            "--ext-vtep", "10:101:10.220.0.14:4789,20:202:10.220.0.14:4789",
            "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle), "--name", "alice",
            "--carrier", "quic-like", "--remote", "10.220.0.1:4433",
            "--device", "tap0", "--domain-id", "10", "--forced-vni", "10010", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle), "--name", "bob",
            "--carrier", "tcp", "--sni", "google.com", "--remote", "10.220.0.1:8443",
            "--device", "tap0", "--domain-id", "10", "--forced-vni", "10010", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle), "--name", "carol",
            "--carrier", "tls-like", "--remote", "10.220.0.1:4433",
            "--device", "tap0", "--domain-id", "20", "--forced-vni", "20020", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle), "--name", "dave",
            "--carrier", "quic", "--remote", "10.220.0.1:8444",
            "--device", "tap0", "--domain-id", "10", "--forced-vni", "10010", "--json",
        ])

        srv = subprocess.Popen(
            [
                "ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve",
                "--config", str(bundle / "hub-server.json"),
                "--control-socket", str(ctrl_sock),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv)
        srv_ready = _wait_json_line(srv)

        clients_debug: dict[str, Any] = {}
        for role in ("alice", "bob", "carol", "dave"):
            p = subprocess.Popen(
                ["ip", "netns", "exec", ns[role], str(l2tunneld), "hub-connect", "--config", str(bundle / f"client-{role}.json")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            procs.append(p)
            clients_debug[role] = _wait_json_line(p)

        assert clients_debug["alice"]["forced_vni"] == 10010
        assert clients_debug["bob"]["forced_vni"] == 10010
        assert clients_debug["dave"]["forced_vni"] == 10010
        assert clients_debug["carol"]["forced_vni"] == 20020

        # 1. Mixed-carrier pings inside forced VNI 10010:
        #    alice (quic-like) -> bob (tcp+sni), alice -> dave (genuine quic), alice -> ext (real kernel vxlan10010)!
        ping_ab = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.230.10.11"], check=False)
        ping_ad = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.230.10.13"], check=False)
        ping_ext10 = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.230.10.99"], check=False)
        # 2. Cross-VNI isolation: alice (VNI 10010) -> carol (VNI 20020, overlapping 10.230.10.12) MUST FAIL!
        ping_ac = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "2", "-i", "0.2", "-W", "1", "10.230.10.12"], check=False)

        if ping_ab.returncode != 0:
            st = _query_hub(l2tunnelctl, ctrl_sock, "status")
            raise RuntimeError(f"alice(quic-like)->bob(tcp) VNI 10010 ping failed: {ping_ab.stdout}\n{ping_ab.stderr}\nstatus={json.dumps(st)}")
        if ping_ad.returncode != 0:
            raise RuntimeError(f"alice(quic-like)->dave(quic) VNI 10010 ping failed: {ping_ad.stdout}\n{ping_ad.stderr}")
        if ping_ext10.returncode != 0:
            raise RuntimeError(f"alice->kernel vxlan10010 ping failed: {ping_ext10.stdout}\n{ping_ext10.stderr}")
        if ping_ac.returncode == 0:
            raise RuntimeError("cross-VNI isolation breach: alice reached carol across VNI 10010/20020!")

        # 3. Inject forged IEEE 802.1D BPDU & forged nested VXLAN UDP/4789 packet from alice -> verify BpduGuard & recursive guard!
        inject_code = (
            "import socket, struct; "
            "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); "
            "s.bind(('tap0', 0)); "
            "src = b'\\x02\\xaa\\x00\\x00\\x00\\x01'; "
            "bpdu = b'\\x01\\x80\\xc2\\x00\\x00\\x00' + src + b'\\x00\\x26' + b'\\x00' * 38; "
            "s.send(bpdu); "
            "ip_udp = bytearray(36); ip_udp[0]=0x45; ip_udp[2:4]=struct.pack('!H', 36); ip_udp[9]=17; "
            "ip_udp[12:16]=socket.inet_aton('10.230.10.10'); ip_udp[16:20]=socket.inet_aton('10.230.10.11'); "
            "ip_udp[22:24]=struct.pack('!H', 4789); "
            "nested = b'\\xff'*6 + src + b'\\x08\\x00' + bytes(ip_udp); "
            "s.send(nested)"
        )
        _run(["ip", "netns", "exec", ns["alice"], sys.executable, "-c", inject_code])
        time.sleep(0.25)

        status = _query_hub(l2tunnelctl, ctrl_sock, "status")
        l2_stats = status["l2"]
        if l2_stats["bpdu_guard_drops"] < 1:
            raise RuntimeError(f"expected bpdu_guard_drops >= 1, got {l2_stats}")
        if l2_stats["recursive_vxlan_drops"] < 1:
            raise RuntimeError(f"expected recursive_vxlan_drops >= 1, got {l2_stats}")
        if len(status["active_sessions"]) != 4:
            raise RuntimeError(f"expected 4 active sessions, got {len(status['active_sessions'])}: {status['active_sessions']}")

        return {
            "scenario": "l2-vxlan",
            "status": "PASS",
            "server_ready": srv_ready,
            "clients_debug_info": clients_debug,
            "alice_to_bob_tcp_ping_rc": ping_ab.returncode,
            "alice_to_dave_quic_ping_rc": ping_ad.returncode,
            "alice_to_kernel_vxlan10010_ping_rc": ping_ext10.returncode,
            "alice_to_carol_vni20020_isolated_rc": ping_ac.returncode,
            "live_l2_stats": l2_stats,
            "live_fdb_entries": len(status["fdb"]),
        }
    finally:
        _cleanup_netns(created, procs)


def run_l2_ring_and_mcast_scenario(
    spec: HubLabSpec, l2tunneld: Path, l2tunnelctl: Path, work_dir: Path
) -> dict[str, Any]:
    """Part A: Real 2-tunnel L2 ring via `l2-per-peer-tap` + Linux kernel STP blocking + live failover.
    Part B: Real IPv4 multicast + broadcast + un-STP'd 2-tunnel L2 ring suppression in `l2-vxlan`."""
    ns = spec.namespaces_for("ring", ("hub", "site", "carol"))
    created: list[str] = []
    procs: list[subprocess.Popen[str]] = []
    bundle_stp = work_dir / "l2-ring-stp"
    bundle_stp.mkdir(parents=True, exist_ok=True)
    bundle_mcast = work_dir / "l2-mcast-ring"
    bundle_mcast.mkdir(parents=True, exist_ok=True)
    ctrl_mc = bundle_mcast / "hub-mc.sock"
    try:
        for name in ns.values():
            _run(["ip", "netns", "add", name])
            created.append(name)
            _run(["ip", "-n", name, "link", "set", "lo", "up"])

        _run(["ip", "-n", ns["hub"], "link", "add", "brwan", "type", "bridge"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.222.0.1/24", "dev", "brwan"])
        _run(["ip", "-n", ns["hub"], "link", "set", "brwan", "up"])
        for idx, role in enumerate(("site", "carol"), start=10):
            veth_h = f"vh-{role[:3]}"
            _run(["ip", "-n", ns[role], "link", "add", "wan0", "type", "veth", "peer", "name", veth_h, "netns", ns["hub"]])
            _run(["ip", "-n", ns["hub"], "link", "set", veth_h, "master", "brwan", "up"])
            _run(["ip", "-n", ns[role], "address", "add", f"10.222.0.{idx}/24", "dev", "wan0"])
            _run(["ip", "-n", ns[role], "link", "set", "wan0", "up"])

        # --- Part A: Real 2-tunnel redundant L2 ring (`l2-per-peer-tap` + Linux kernel STP + live failover) ---
        _run(["ip", "-n", ns["hub"], "link", "add", "br-stp", "type", "bridge", "stp_state", "1", "forward_delay", "200", "hello_time", "100", "max_age", "600", "ageing_time", "200"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.232.0.1/24", "dev", "br-stp"])
        _run(["ip", "-n", ns["hub"], "link", "set", "br-stp", "up"])

        _run(["ip", "-n", ns["site"], "link", "add", "br-stp", "type", "bridge", "stp_state", "1", "forward_delay", "200", "hello_time", "100", "max_age", "600", "ageing_time", "200"])
        _run(["ip", "-n", ns["site"], "address", "add", "10.232.0.2/24", "dev", "br-stp"])
        _run(["ip", "-n", ns["site"], "link", "set", "br-stp", "up"])

        for tap in ("tap-a", "tap-b"):
            _run(["ip", "-n", ns["hub"], "tuntap", "add", "dev", tap, "mode", "tap"])
            _run(["ip", "-n", ns["hub"], "link", "set", tap, "master", "br-stp", "up"])
            _run(["ip", "-n", ns["site"], "tuntap", "add", "dev", tap, "mode", "tap"])
            _run(["ip", "-n", ns["site"], "link", "set", tap, "master", "br-stp", "up"])

        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l2-per-peer-tap",
            "--output", str(bundle_stp),
            "--udp-bind", "10.222.0.1:4440",
            "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_stp), "--name", "link-a",
            "--carrier", "quic-like", "--remote", "10.222.0.1:4440",
            "--device", "tap-a", "--per-peer-device", "tap-a", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_stp), "--name", "link-b",
            "--carrier", "tls-like", "--remote", "10.222.0.1:4440",
            "--device", "tap-b", "--per-peer-device", "tap-b", "--json",
        ])

        srv_stp = subprocess.Popen(
            ["ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve", "--config", str(bundle_stp / "hub-server.json")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv_stp)
        _wait_json_line(srv_stp)

        link_procs: dict[str, subprocess.Popen[str]] = {}
        for cname in ("link-a", "link-b"):
            p = subprocess.Popen(
                ["ip", "netns", "exec", ns["site"], str(l2tunneld), "hub-connect", "--config", str(bundle_stp / f"client-{cname}.json")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            procs.append(p)
            link_procs[cname] = p
            _wait_json_line(p)

        port_states: dict[str, str] = {}
        stp_blocked_found = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            port_states = {}
            for role in ("hub", "site"):
                for tap in ("tap-a", "tap-b"):
                    res = _run(["ip", "netns", "exec", ns[role], "cat", f"/sys/class/net/{tap}/brport/state"], check=False)
                    port_states[f"{role}:{tap}"] = res.stdout.strip()
            if "4" in port_states.values() and list(port_states.values()).count("3") >= 2:
                stp_blocked_found = True
                break
            time.sleep(0.25)

        if not stp_blocked_found:
            raise RuntimeError(f"kernel STP did not converge/block redundant ring port: {port_states}")

        ping_stp = _run(["ip", "netns", "exec", ns["site"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.232.0.1"], check=False)
        if ping_stp.returncode != 0:
            raise RuntimeError(f"ping across STP-broken 2-tunnel L2 ring failed: {ping_stp.stdout}\n{ping_stp.stderr}")

        # Kill the forwarding primary tunnel and verify Linux kernel STP fails over to the backup link!
        kill_target = "link-a" if (port_states.get("hub:tap-a") == "3" and port_states.get("site:tap-a") == "3") else "link-b"
        kill_tap = "tap-a" if kill_target == "link-a" else "tap-b"
        link_procs[kill_target].terminate()
        link_procs[kill_target].wait(timeout=3.0)
        _run(["ip", "-n", ns["site"], "link", "set", kill_tap, "down"])

        failover_ok = False
        fo_deadline = time.monotonic() + 20.0
        while time.monotonic() < fo_deadline:
            fo_ping = _run(["ip", "netns", "exec", ns["site"], "ping", "-c", "2", "-i", "0.2", "-W", "1", "10.232.0.1"], check=False)
            if fo_ping.returncode == 0:
                failover_ok = True
                break
            time.sleep(0.5)
        if not failover_ok:
            fo_states = {}
            for role in ("hub", "site"):
                for tap in ("tap-a", "tap-b"):
                    r = _run(["ip", "netns", "exec", ns[role], "cat", f"/sys/class/net/{tap}/brport/state"], check=False)
                    fo_states[f"{role}:{tap}"] = r.stdout.strip()
            raise RuntimeError(f"kernel STP failed to fail over after killing {kill_target}: before={port_states} after={fo_states}")

        # --- Part B: Real-kernel IPv4 Multicast (239.10.20.30) + Broadcast + Userspace L2 Ring Suppression ---
        _run(["ip", "-n", ns["site"], "link", "add", "br-loop", "type", "bridge", "stp_state", "0"])
        _run(["ip", "-n", ns["site"], "address", "add", "10.233.0.10/24", "dev", "br-loop"])
        _run(["ip", "-n", ns["site"], "link", "set", "br-loop", "up"])
        for t in ("t-loop1", "t-loop2"):
            _run(["ip", "-n", ns["site"], "tuntap", "add", "dev", t, "mode", "tap"])
            _run(["ip", "-n", ns["site"], "link", "set", t, "master", "br-loop", "up"])
        _run(["ip", "-n", ns["carol"], "tuntap", "add", "dev", "tap-c", "mode", "tap"])
        _run(["ip", "-n", ns["carol"], "address", "add", "10.233.0.20/24", "dev", "tap-c"])
        _run(["ip", "-n", ns["carol"], "link", "set", "tap-c", "up"])
        _run(["ip", "-n", ns["carol"], "route", "add", "224.0.0.0/4", "dev", "tap-c"])
        _run(["ip", "-n", ns["site"], "route", "add", "224.0.0.0/4", "dev", "br-loop"])

        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l2-vxlan",
            "--output", str(bundle_mcast),
            "--udp-bind", "10.222.0.1:4441",
            "--domain", "10:10010",
            "--json",
        ])
        for pname, dev in (("loop1", "t-loop1"), ("loop2", "t-loop2"), ("carol", "tap-c")):
            _run([
                str(l2tunnelctl), "hub", "add-peer",
                "--hub-dir", str(bundle_mcast), "--name", pname,
                "--carrier", "quic-like", "--remote", "10.222.0.1:4441",
                "--device", dev, "--domain-id", "10", "--forced-vni", "10010", "--json",
            ])

        srv_mc = subprocess.Popen(
            [
                "ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve",
                "--config", str(bundle_mcast / "hub-server.json"),
                "--control-socket", str(ctrl_mc),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv_mc)
        _wait_json_line(srv_mc)

        for role, pname in (("site", "loop1"), ("site", "loop2"), ("carol", "carol")):
            p = subprocess.Popen(
                ["ip", "netns", "exec", ns[role], str(l2tunneld), "hub-connect", "--config", str(bundle_mcast / f"client-{pname}.json")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            procs.append(p)
            _wait_json_line(p)

        mcast_rx_code = (
            "import socket, struct; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('', 5555)); "
            "mreq = struct.pack('4s4s', socket.inet_aton('239.10.20.30'), socket.inet_aton('10.233.0.20')); "
            "s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq); "
            "s.settimeout(4.0); "
            "data, addr = s.recvfrom(1024); "
            "print(data.decode(), addr[0])"
        )
        rx_proc = subprocess.Popen(
            ["ip", "netns", "exec", ns["carol"], sys.executable, "-c", mcast_rx_code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(0.3)
        mcast_tx_code = "\n".join([
            "import socket, time",
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)",
            "s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('10.233.0.10'))",
            "for i in range(4):",
            "    s.sendto(b'l2-mcast-ok', ('239.10.20.30', 5555))",
            "    time.sleep(0.15)",
        ])
        _run(["ip", "netns", "exec", ns["site"], sys.executable, "-c", mcast_tx_code])
        rx_out, rx_err = rx_proc.communicate(timeout=5.0)
        if rx_proc.returncode != 0 or "l2-mcast-ok" not in rx_out:
            raise RuntimeError(f"L2 multicast failed under hub ring: rc={rx_proc.returncode} out={rx_out!r} err={rx_err!r}")

        ping_loop = _run(["ip", "netns", "exec", ns["carol"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.233.0.10"], check=False)
        if ping_loop.returncode != 0:
            raise RuntimeError(f"ping carol->site failed after ring suppression: {ping_loop.stdout}\n{ping_loop.stderr}")

        mc_status = _query_hub(l2tunnelctl, ctrl_mc, "status")
        mc_l2 = mc_status["l2"]
        if mc_l2["multicast_deliveries"] < 1:
            raise RuntimeError(f"expected multicast_deliveries >= 1, got {mc_l2}")
        if mc_l2["loop_drops"] < 1:
            raise RuntimeError(f"expected userspace ring loop_drops >= 1, got {mc_l2}")

        return {
            "scenario": "l2-ring-and-mcast",
            "status": "PASS",
            "stp_port_states": port_states,
            "stp_ring_ping_rc": ping_stp.returncode,
            "stp_killed_link": kill_target,
            "stp_failover_ok": failover_ok,
            "ipv4_mcast_received": rx_out.strip(),
            "post_userspace_ring_ping_rc": ping_loop.returncode,
            "userspace_ring_l2_stats": mc_l2,
        }
    finally:
        _cleanup_netns(created, procs)


def run_l3_shared_tun_scenario(
    spec: HubLabSpec, l2tunneld: Path, l2tunnelctl: Path, work_dir: Path
) -> dict[str, Any]:
    """Verify `l3-shared-tun`:
    1. Default `client_to_client=disabled` blocks alice->bob while both reach hub; strict RPF drops spoofed src IP.
    2. Explicit `client_to_client=hairpin` allows alice<->bob directly."""
    ns = spec.namespaces_for("l3", ("hub", "alice", "bob"))
    created: list[str] = []
    procs: list[subprocess.Popen[str]] = []
    bundle_dis = work_dir / "l3-disabled"
    bundle_dis.mkdir(parents=True, exist_ok=True)
    bundle_hp = work_dir / "l3-hairpin"
    bundle_hp.mkdir(parents=True, exist_ok=True)
    ctrl_dis = bundle_dis / "hub.sock"
    ctrl_hp = bundle_hp / "hub.sock"
    try:
        for name in ns.values():
            _run(["ip", "netns", "add", name])
            created.append(name)
            _run(["ip", "-n", name, "link", "set", "lo", "up"])
        _run(["ip", "-n", ns["hub"], "link", "add", "brwan", "type", "bridge"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.221.0.1/24", "dev", "brwan"])
        _run(["ip", "-n", ns["hub"], "link", "set", "brwan", "up"])
        _run(["ip", "-n", ns["hub"], "tuntap", "add", "dev", "tun0", "mode", "tun"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.231.0.1/24", "dev", "tun0"])
        _run(["ip", "-n", ns["hub"], "link", "set", "tun0", "up"])
        for idx, role in enumerate(("alice", "bob"), start=10):
            veth_h = f"vh-{role[:3]}"
            _run(["ip", "-n", ns[role], "link", "add", "wan0", "type", "veth", "peer", "name", veth_h, "netns", ns["hub"]])
            _run(["ip", "-n", ns["hub"], "link", "set", veth_h, "master", "brwan", "up"])
            _run(["ip", "-n", ns[role], "address", "add", f"10.221.0.{idx}/24", "dev", "wan0"])
            _run(["ip", "-n", ns[role], "link", "set", "wan0", "up"])
            _run(["ip", "-n", ns[role], "tuntap", "add", "dev", "tun0", "mode", "tun"])
            _run(["ip", "-n", ns[role], "address", "add", f"10.231.0.{idx}/24", "dev", "tun0"])
            _run(["ip", "-n", ns[role], "link", "set", "tun0", "up"])

        # --- Subtest A: default client_to_client = disabled + strict RPF anti-spoofing ---
        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l3-shared-tun", "--output", str(bundle_dis),
            "--udp-bind", "10.221.0.1:4434", "--host-tun", "0:tun0", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_dis), "--name", "alice",
            "--carrier", "media-like", "--remote", "10.221.0.1:4434",
            "--device", "tun0", "--allowed-ips", "10.231.0.10/32", "--assigned-ipv4", "10.231.0.10", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_dis), "--name", "bob",
            "--carrier", "quic-like", "--remote", "10.221.0.1:4434",
            "--device", "tun0", "--allowed-ips", "10.231.0.11/32", "--assigned-ipv4", "10.231.0.11", "--json",
        ])

        srv = subprocess.Popen(
            [
                "ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve",
                "--config", str(bundle_dis / "hub-server.json"),
                "--control-socket", str(ctrl_dis),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv)
        srv_ready = _wait_json_line(srv)
        assert srv_ready["client_to_client"] == "disabled"

        sub_procs: list[subprocess.Popen[str]] = [srv]
        clients_debug: dict[str, Any] = {}
        for role in ("alice", "bob"):
            p = subprocess.Popen(
                ["ip", "netns", "exec", ns[role], str(l2tunneld), "hub-connect", "--config", str(bundle_dis / f"client-{role}.json")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            procs.append(p)
            sub_procs.append(p)
            clients_debug[role] = _wait_json_line(p)

        ping_a_hub = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.231.0.1"], check=False)
        ping_b_hub = _run(["ip", "netns", "exec", ns["bob"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.231.0.1"], check=False)
        ping_c2c = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "2", "-i", "0.2", "-W", "1", "10.231.0.11"], check=False)
        if ping_a_hub.returncode != 0 or ping_b_hub.returncode != 0:
            raise RuntimeError(f"L3 hub ping failed: alice={ping_a_hub.returncode} bob={ping_b_hub.returncode}")
        if ping_c2c.returncode == 0:
            raise RuntimeError("L3 default disabled client-to-client breach: alice reached bob!")

        # Inject a spoofed-source IPv4 packet from alice claiming Bob's IP (10.231.0.11 -> 10.231.0.1)!
        spoof_code = (
            "import socket, struct; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW); "
            "s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1); "
            "pkt = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28, 1, 0, 64, 1, 0, "
            "socket.inet_aton('10.231.0.11'), socket.inet_aton('10.231.0.1')) + b'\\x08\\x00\\xf7\\xff\\x00\\x01\\x00\\x01'; "
            "s.sendto(pkt, ('10.231.0.1', 0))"
        )
        _run(["ip", "netns", "exec", ns["alice"], sys.executable, "-c", spoof_code])
        time.sleep(0.25)

        st_dis = _query_hub(l2tunnelctl, ctrl_dis, "status")["l3"]
        if st_dis["dropped_client_to_client"] < 1:
            raise RuntimeError(f"expected dropped_client_to_client >= 1, got {st_dis}")
        if st_dis["dropped_spoofed_source"] < 1:
            raise RuntimeError(f"expected dropped_spoofed_source >= 1, got {st_dis}")

        for p in sub_procs:
            p.terminate()
            p.wait(timeout=3.0)

        # --- Subtest B: explicit client_to_client = hairpin allows alice <-> bob ---
        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l3-shared-tun", "--client-to-client", "hairpin",
            "--output", str(bundle_hp), "--udp-bind", "10.221.0.1:4435", "--host-tun", "0:tun0", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_hp), "--name", "alice",
            "--carrier", "quic-like", "--remote", "10.221.0.1:4435",
            "--device", "tun0", "--allowed-ips", "10.231.0.10/32", "--assigned-ipv4", "10.231.0.10", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle_hp), "--name", "bob",
            "--carrier", "tls-like", "--remote", "10.221.0.1:4435",
            "--device", "tun0", "--allowed-ips", "10.231.0.11/32", "--assigned-ipv4", "10.231.0.11", "--json",
        ])

        srv_hp = subprocess.Popen(
            [
                "ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve",
                "--config", str(bundle_hp / "hub-server.json"),
                "--control-socket", str(ctrl_hp),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv_hp)
        _wait_json_line(srv_hp)
        for role in ("alice", "bob"):
            p = subprocess.Popen(
                ["ip", "netns", "exec", ns[role], str(l2tunneld), "hub-connect", "--config", str(bundle_hp / f"client-{role}.json")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            procs.append(p)
            _wait_json_line(p)

        ping_hp = _run(["ip", "netns", "exec", ns["alice"], "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.231.0.11"], check=False)
        if ping_hp.returncode != 0:
            raise RuntimeError(f"L3 hairpin alice->bob ping failed: {ping_hp.stdout}\n{ping_hp.stderr}")
        st_hp = _query_hub(l2tunnelctl, ctrl_hp, "status")["l3"]
        if st_hp["routed_hairpin"] < 1:
            raise RuntimeError(f"expected routed_hairpin >= 1, got {st_hp}")

        return {
            "scenario": "l3-shared-tun",
            "status": "PASS",
            "server_ready": srv_ready,
            "clients_debug_info": clients_debug,
            "alice_to_hub_ping_rc": ping_a_hub.returncode,
            "bob_to_hub_ping_rc": ping_b_hub.returncode,
            "alice_to_bob_disabled_c2c_rc": ping_c2c.returncode,
            "disabled_l3_stats": st_dis,
            "hairpin_alice_to_bob_ping_rc": ping_hp.returncode,
            "hairpin_l3_stats": st_hp,
        }
    finally:
        _cleanup_netns(created, procs)


def run_l3_per_peer_tun_scenario(
    spec: HubLabSpec, l2tunneld: Path, l2tunnelctl: Path, work_dir: Path
) -> dict[str, Any]:
    """Verify `l3-per-peer-tun` (FRR / BIRD dynamic routing mode):
    real OSPF Hello (proto 89, 224.0.0.5, TTL=1) & BGP GTSM (TCP/179, TTL=255)
    arrive intact on the server's dedicated per-peer P2P TUN with exact TTL preservation."""
    ns = spec.namespaces_for("l3p", ("hub", "branch1"))
    created: list[str] = []
    procs: list[subprocess.Popen[str]] = []
    bundle = work_dir / "l3-per-peer-tun"
    bundle.mkdir(parents=True, exist_ok=True)
    ctrl_sock = bundle / "hub.sock"
    try:
        for name in ns.values():
            _run(["ip", "netns", "add", name])
            created.append(name)
            _run(["ip", "-n", name, "link", "set", "lo", "up"])
        _run(["ip", "-n", ns["branch1"], "link", "add", "wan0", "type", "veth", "peer", "name", "wan0", "netns", ns["hub"]])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.223.0.1/24", "dev", "wan0"])
        _run(["ip", "-n", ns["hub"], "link", "set", "wan0", "up"])
        _run(["ip", "-n", ns["branch1"], "address", "add", "10.223.0.10/24", "dev", "wan0"])
        _run(["ip", "-n", ns["branch1"], "link", "set", "wan0", "up"])

        # Per-peer P2P TUN on both hub and branch1 (`10.240.1.1/30` <-> `10.240.1.2/30`).
        _run(["ip", "-n", ns["hub"], "tuntap", "add", "dev", "tun-b1", "mode", "tun"])
        _run(["ip", "-n", ns["hub"], "address", "add", "10.240.1.1/30", "dev", "tun-b1"])
        _run(["ip", "-n", ns["hub"], "link", "set", "tun-b1", "up"])
        _run(["ip", "-n", ns["hub"], "route", "add", "224.0.0.0/24", "dev", "tun-b1"])

        _run(["ip", "-n", ns["branch1"], "tuntap", "add", "dev", "tun-b1", "mode", "tun"])
        _run(["ip", "-n", ns["branch1"], "address", "add", "10.240.1.2/30", "dev", "tun-b1"])
        _run(["ip", "-n", ns["branch1"], "link", "set", "tun-b1", "up"])
        _run(["ip", "-n", ns["branch1"], "route", "add", "224.0.0.0/24", "dev", "tun-b1"])

        _run([
            str(l2tunnelctl), "hub", "init",
            "--mode", "l3-per-peer-tun", "--output", str(bundle),
            "--udp-bind", "10.223.0.1:4442", "--json",
        ])
        _run([
            str(l2tunnelctl), "hub", "add-peer",
            "--hub-dir", str(bundle), "--name", "branch1",
            "--carrier", "quic-like", "--remote", "10.223.0.1:4442",
            "--device", "tun-b1", "--per-peer-device", "tun-b1",
            "--allowed-ips", "10.240.1.0/30", "--assigned-ipv4", "10.240.1.2",
            "--routing-link-local", "--json",
        ])

        srv = subprocess.Popen(
            [
                "ip", "netns", "exec", ns["hub"], str(l2tunneld), "hub-serve",
                "--config", str(bundle / "hub-server.json"),
                "--control-socket", str(ctrl_sock),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(srv)
        _wait_json_line(srv)

        cli = subprocess.Popen(
            ["ip", "netns", "exec", ns["branch1"], str(l2tunneld), "hub-connect", "--config", str(bundle / "client-branch1.json")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        procs.append(cli)
        cli_debug = _wait_json_line(cli)

        # Start AF_PACKET sniffer on hub:tun-b1 to verify exact TTL=1 OSPF Hello & TTL=255 BGP packet arrival!
        rx_code = "\n".join([
            "import socket, json",
            "s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))",
            "s.bind(('tun-b1', 0))",
            "s.settimeout(4.0)",
            "seen = {}",
            "while len(seen) < 2:",
            "    pkt, _ = s.recvfrom(2048)",
            "    if len(pkt) < 24:",
            "        continue",
            "    proto = pkt[9]",
            "    ttl = pkt[8]",
            "    if proto == 89:",
            "        seen['ospf_ttl'] = ttl",
            "    elif proto == 6 and int.from_bytes(pkt[22:24], 'big') == 179:",
            "        seen['bgp_ttl'] = ttl",
            "print(json.dumps(seen))",
        ])
        sniffer = subprocess.Popen(
            ["ip", "netns", "exec", ns["hub"], sys.executable, "-c", rx_code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(0.25)

        tx_code = (
            "import socket, struct; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW); "
            "s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1); "
            "ospf = struct.pack('!BBHHHBBH4s4s', 0x45, 0xc0, 44, 1, 0, 1, 89, 0, "
            "socket.inet_aton('10.240.1.2'), socket.inet_aton('224.0.0.5')) + b'\\x02\\x01' + b'\\x00'*22; "
            "s.sendto(ospf, ('224.0.0.5', 0)); "
            "bgp = struct.pack('!BBHHHBBH4s4s', 0x45, 0xc0, 40, 2, 0, 255, 6, 0, "
            "socket.inet_aton('10.240.1.2'), socket.inet_aton('10.240.1.1')) + struct.pack('!HH', 50179, 179) + b'\\x00'*16; "
            "s.sendto(bgp, ('10.240.1.1', 0))"
        )
        _run(["ip", "netns", "exec", ns["branch1"], sys.executable, "-c", tx_code])
        sniff_out, sniff_err = sniffer.communicate(timeout=5.0)
        if sniffer.returncode != 0:
            raise RuntimeError(f"per-peer TUN OSPF/BGP capture failed: {sniff_err}")
        captured = json.loads(sniff_out.strip())
        if captured.get("ospf_ttl") != 1 or captured.get("bgp_ttl") != 255:
            raise RuntimeError(f"unexpected routing packet TTLs: {captured}")

        status = _query_hub(l2tunnelctl, ctrl_sock, "status")
        if status["routing_control_packets"] < 2:
            raise RuntimeError(f"expected routing_control_packets >= 2, got {status['routing_control_packets']}")

        return {
            "scenario": "l3-per-peer-tun",
            "status": "PASS",
            "client_debug_info": cli_debug,
            "captured_routing_packets": captured,
            "routing_control_packets": status["routing_control_packets"],
        }
    finally:
        _cleanup_netns(created, procs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-client hub Linux netns lab (dry-run by default)")
    parser.add_argument("--lab-id", default="demo", help="Short namespace identifier ([a-z][a-z0-9-]{0,15})")
    parser.add_argument("--scenario", default="all", choices=SCENARIOS)
    parser.add_argument("--apply", action="store_true", help="Execute inside isolated ephemeral Linux netns")
    parser.add_argument("--l2tunneld", type=Path, default=ROOT / "target/debug/l2tunneld")
    parser.add_argument("--l2tunnelctl", type=Path, default=ROOT / "target/debug/l2tunnelctl")
    parser.add_argument("--receipt", type=Path, default=None, help="Optional JSON receipt output path")
    args = parser.parse_args(argv)

    spec = HubLabSpec(lab_id=args.lab_id, scenario=args.scenario)
    plan = build_plan(spec)
    if not args.apply:
        for step in plan:
            print(" ".join(step))
        return 0

    if os.geteuid() != 0:
        print("hub_netns_lab --apply requires root/CAP_NET_ADMIN for ip netns", file=sys.stderr)
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix=f"l2t-hub-lab-{spec.lab_id}-"))
    results: list[dict[str, Any]] = []
    try:
        if spec.scenario in {"all", "l2-vxlan"}:
            results.append(run_l2_vxlan_scenario(spec, args.l2tunneld, args.l2tunnelctl, work_dir))
        if spec.scenario in {"all", "l2-ring-and-mcast"}:
            results.append(run_l2_ring_and_mcast_scenario(spec, args.l2tunneld, args.l2tunnelctl, work_dir))
        if spec.scenario in {"all", "l3-shared-tun"}:
            results.append(run_l3_shared_tun_scenario(spec, args.l2tunneld, args.l2tunnelctl, work_dir))
        if spec.scenario in {"all", "l3-per-peer-tun"}:
            results.append(run_l3_per_peer_tun_scenario(spec, args.l2tunneld, args.l2tunnelctl, work_dir))
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    report = {
        "lab_id": spec.lab_id,
        "scenario": spec.scenario,
        "results": results,
    }
    encoded = json.dumps(report, indent=2)
    print(encoded)
    if args.receipt is not None:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(encoded + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
