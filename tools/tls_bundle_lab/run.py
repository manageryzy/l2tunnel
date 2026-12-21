"""Private local Common and Hub TLS acceptance. Run through run.sh."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import benchmark_setup as setup  # noqa: E402
from tls_bundle_lab import (  # noqa: E402
    budget,
    common_channels,
    lane_snapshots,
    record_trace,
    recovery,
    routed,
    stale_rejoin,
    swift_witness,
    timeline,
    terminals,
)

PORT = 11962
SERVER = "198.19.252.2"
CLIENT = "198.19.252.1"
IP = ["192.168.219.1", "192.168.219.2"]
VM = []
SERVER_APP = []
trace_logs = None
clock = time.monotonic
probe_cookie = os.urandom(8)
results = {}
env = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "TOKIO_WORKER_THREADS": "2",
}


def require(ok, err):
    if not ok:
        raise RuntimeError(err)


def cmd(x, check=True):
    r = sp.run(x, capture_output=True, text=True, timeout=12, env=env)
    if check and r.returncode:
        raise RuntimeError(f"{x[0]} {x[1]} code={r.returncode} {r.stderr[:150]}")
    return r.stdout


def stop(p):
    if p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(timeout=2)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def wizard_pair(o, d, daemon, ctl):
    """Run both generated profiles with only private device/socket overrides."""
    base = d / "wizard"
    cmd(
        [
            str(ctl),
            "wizard",
            "init",
            "--offline",
            "--carrier",
            "tcp",
            "--server",
            f"{SERVER}:{PORT}",
            "--output",
            str(base),
            "--bundle-lanes",
            str(o.lanes),
            "--device-mtu",
            str(o.mtu),
            "--path-mtu",
            "1500",
            "--tun-server",
            IP[0] + "/30",
            "--tun-client",
            IP[1] + "/30",
            "--layer",
            "tun",
        ]
    )
    pair = []
    for folder, role in (("server", "serve"), ("client", "connect")):
        generated = base / folder
        options = json.loads((generated / "profile.json").read_text())["options"]
        policy = json.loads(Path(options["--maintained-policy"]).read_text())
        plan_path = Path(options["--common-transaction-plan"])
        if o.native_window:
            common_channels.enable_delivery(plan_path)
        runtime = json.loads(plan_path.read_text())["runtime"]
        require(
            policy["version"] == 2
            and policy["transport"]["kind"] == "tls_bundle"
            and policy["transport"]["lanes"] == o.lanes,
            "missing Common bundle policy",
        )
        limits = dict(
            lease=runtime["lifetime"]["lease_micros"],
            pong=runtime["lifetime"]["pong_timeout_micros"],
            liveness=runtime["streams"]["liveness"]["message_lifetime_micros"],
            record=policy["transport"]["record_timeout_micros"],
            native=runtime["native"]["stall_timeout_micros"],
        )
        require(
            all(limits[k] == 25000000 for k in ("pong", "liveness", "record")),
            "wizard recovery deadlines",
        )
        require(
            results.setdefault("deadlines_us", limits) == limits,
            "Common deadlines differ",
        )
        if not pair:
            (d / "plan.json").write_bytes(plan_path.read_bytes())
        else:
            require(
                plan_path.read_bytes() == (d / "plan.json").read_bytes(),
                "Common wizard plans differ",
            )
        options["--device"] = "tun0"
        options["--control-socket"] = str(d / (role + ".sock"))
        pair.append([str(daemon), role, *[v for kv in options.items() for v in kv]])
    if o.native_window:
        results["native_window_inspected"] = common_channels.inspect_delivery(
            d / "plan.json", pair, cmd
        )
    return pair


def prepare(o, d, daemon, ctl):
    if o.mode == "hub":

        def hub(*args):
            cmd([str(ctl), "hub", *args, "--json"])

        hub(
            "init",
            "--mode",
            "l3-per-peer-tun",
            "--output",
            str(d),
            "--tcp-bind",
            f"{SERVER}:{PORT}",
            *(["--bundle-lanes", str(o.lanes)] if o.file_bundle else []),
        )
        hub(
            "add-peer",
            "--hub-dir",
            str(d),
            "--name",
            "lab",
            "--carrier",
            "tcp",
            "--remote",
            f"{SERVER}:{PORT}",
            "--device",
            "tun0",
            "--per-peer-device",
            "tun0",
            "--allowed-ips",
            IP[1] + "/32",
            "--assigned-ipv4",
            IP[1],
        )
        args = []
        for i, (role, file) in enumerate(
            [("serve", "hub-server.json"), ("connect", "client-lab.json")]
        ):
            path = d / file
            profile = json.loads(path.read_text())
            if o.file_bundle:
                require(
                    profile["version"] == 2
                    and profile["tcp_bundle_lanes"] == o.lanes
                    and profile["tcp_raw_capsule"] == "off",
                    "Hub peer bundle selection missing",
                )
            profile.update(tcp_raw_capsule="off")
            if i:
                profile.update(
                    engine="direct",
                    protection="outer-only",
                    device_mtu=o.mtu,
                    path_mtu=1400,
                    fec=None,
                    tx_mux_channels=1,
                    rx_mux_channels=1,
                    rate_budget_bps=0,
                    auto_reconnect=False,
                    keepalive_secs=o.trace_keepalive or 15,
                    idle_timeout_secs=90,
                )
            else:
                profile.update(
                    max_device_mtu=o.mtu, max_sessions=1, default_rate_budget_bps=0
                )
            path.write_text(json.dumps(profile))
            args.append(
                [
                    str(daemon),
                    "hub-" + role,
                    "--config",
                    str(path),
                    "--control-socket",
                    str(d / f"sock{i}"),
                ]
            )
        return args
    if o.file_bundle:
        return wizard_pair(o, d, daemon, ctl)
    setup.common_credentials(ctl, d / "sec")
    base = ROOT / "clients/android/app/src/main/res/raw/default_common_plan.json"
    if o.common_channels:
        base = common_channels.base(base, d / "width.json", o.common_channels)
    setup.common_plan(
        ctl,
        base,
        d / "plan.json",
        "tcp",
        o.mtu,
        1500,
        o.common_repair,
    )
    args = setup.common_commands(
        daemon,
        SimpleNamespace(server_outer=SERVER, client_outer=CLIENT),
        d,
        d / "sec",
        carrier="tcp",
        layer="tun",
        device_mtu=o.mtu,
        path_mtu=1500,
        port=PORT,
        tcp_raw_capsule=False,
    )
    path = d / "maintained.json"
    policy = json.loads(path.read_text())
    policy["first"]["client"] = "0.0.0.0:0"
    policy["transport"]["record_timeout_micros"] = 10_000_000
    plan_file = d / "plan.json"
    plan = json.loads(plan_file.read_text())
    if o.common_outage:
        plan, policy = recovery.common_outage_plan(plan, policy)
        plan_file.write_text(json.dumps(plan))
    runtime = plan["runtime"]
    results["deadlines_us"] = dict(
        lease=runtime["lifetime"]["lease_micros"],
        pong=runtime["lifetime"]["pong_timeout_micros"],
        liveness=runtime["streams"]["liveness"]["message_lifetime_micros"],
        record=policy["transport"]["record_timeout_micros"],
        native=runtime["native"]["stall_timeout_micros"],
    )
    path.write_text(json.dumps(policy))
    for a in args:
        a.extend(["--tcp-raw-capsule", "off"])
    if o.common_channels:
        results["common_profile"] = common_channels.inspect(
            d / "plan.json", args, o.common_channels, cmd
        )
    return args


def proc_logs(d):
    if trace_logs is not None:
        return trace_logs.read()
    return [
        (d / str(i)).read_text(errors="replace") if (d / str(i)).exists() else ""
        for i in range(2)
    ]


def mappings(d):
    return {
        int(slot): (int(epoch), int(port))
        for slot, epoch, port in re.findall(
            r"BOND_MAP (\d+) (\d+) 11962 (\d+)", proc_logs(d)[0]
        )
    }


def setup_pair(o, d, stack):
    require(
        os.getpid() == 1
        and os.geteuid() == 0
        and {name for _, name in socket.if_nameindex()} == {"lo"},
        "run with run.sh in disposable namespaces",
    )
    sibling = sp.Popen(["unshare", "-n", "sleep", "155"])
    stack.callback(stop, sibling)
    # Namespace creation can wait on other local network setup work. This
    # initial wait precedes handshake, traffic and all fault measurements.
    for _ in range(500):
        ids = [os.readlink(f"/proc/{pid}/ns/net") for pid in [1, sibling.pid]]
        if ids[0] != ids[1]:
            break
        time.sleep(0.01)
    require(ids[0] != ids[1], "second namespace missing")
    results.update(namespace_ids=ids)
    VM.extend(["nsenter", "-t", str(sibling.pid), "-n"])
    cmd("ip link add hk type veth peer name vm".split())
    cmd(f"ip link set vm netns {sibling.pid}".split())
    # Single aggregate outer veth per direction, before peer INPUT erasure.
    shape = f"limit 1000 rate {o.rate}mbit" if o.rate else "limit 12000"
    for i, (pre, dev, outer) in enumerate([([], "hk", SERVER), (VM, "vm", CLIENT)]):
        for x in [
            "ip link set lo up",
            f"ip addr add {outer}/30 dev {dev}",
            f"ip link set dev {dev} up",
            f"ethtool -K {dev} tso off gso off gro off",
            f"tc qdisc add dev {dev} root netem delay 30ms {shape}",
            "ip tuntap add dev tun0 mode tun",
            f"ip addr add {IP[i]}/30 dev tun0",
            f"ip link set tun0 mtu {o.mtu} up",
        ]:
            cmd(pre + x.split())
    if o.routed_server:
        SERVER_APP.extend(routed.setup(stack, VM, ids, IP[1], cmd, stop))
    daemon = o.bin / "l2tunneld"
    ctl = o.ctl or o.bin / "l2tunnelctl"
    results.update(daemon=digest(daemon), ctl=digest(ctl))
    args = prepare(o, d, daemon, ctl)
    monitor = None
    if o.lane_snapshots:
        mux = (
            common_channels.width(common_channels.descriptor(d / "plan.json")[1])
            if o.mode == "common"
            else 1
        )
        monitor = lane_snapshots.Monitor(
            o, d, args, ctl, env, VM, SERVER, CLIENT, PORT, mux
        )
        results["lane_checks"] = monitor.report
    if o.mode == "common":
        plan = json.loads((d / "plan.json").read_text())
        descriptor = bytes.fromhex(plan["catalog"][plan["initial_index"]])
        results["common_descriptor_sha256"] = hashlib.sha256(descriptor).hexdigest()
        if o.file_bundle:
            results["common_repair"] = "template"
    settings = env.copy()
    if o.lanes > 1:
        settings["LAB_BOND_METRICS"] = "1"
        if not o.file_bundle:
            settings["LAB_BUNDLE_LANES"] = str(o.lanes)
    if o.stream_direct:
        settings["LAB_STREAM_DIRECT"] = "1"
        if o.stream_direct == 9000:
            settings["LAB_STREAM_DIRECT_JUMBO"] = "1"
    if o.trace_records:
        global trace_logs
        trace_logs = record_trace.Metrics(d)
        settings["LAB_BOND_RECORD_TRACE"] = "1"
        if o.swift_witness:
            settings["LAB_SWIFT_CHALLENGE"] = str(int.from_bytes(probe_cookie, "big"))
    if o.bundle_bbr:
        require(o.lanes > 1, "--bundle-bbr is only for bundles")
        settings["LAB_BUNDLE_BBR"] = "1"
    pair = []
    for i, (pre, a) in enumerate(zip([[], VM], args)):
        log = stack.enter_context((d / str(i)).open("w"))
        # Keep numeric stderr events independent of concurrent stdout
        # service journal writes. Both streams still count for disconnects.
        journal = (
            stack.enter_context((d / f"journal-{i}").open("w")) if o.lanes > 1 else log
        )
        settings = budget.environment(o, i, settings)
        p = sp.Popen(pre + a, env=settings, stdout=journal, stderr=log)
        stack.callback(stop, p)
        pair.append(p)
        if monitor and o.mode == "hub" and (i == 1 or o.listener_snapshots):
            monitor.connect_hub_service(("server", "client")[i])
        if i == 0:
            time.sleep(0.4)
    for _ in range(17):
        if any(p.poll() is not None for p in pair):
            raise RuntimeError("premature daemon exit")
        if ping() and (o.lanes == 1 or len(mappings(d)) == o.lanes):
            break
        time.sleep(0.12)
    else:
        raise RuntimeError("inner ping or lane count failed")
    for p in pair:
        require(
            digest(Path("/proc") / str(p.pid) / "exe") == results["daemon"],
            "running daemon hash mismatch",
        )
    if o.stream_direct:
        marker = f"BOND_STREAM_DIRECT {o.stream_direct}"
        confirmed = [marker in log.splitlines() for log in proc_logs(d)]
        results["stream_direct_confirmed"] = confirmed
        require(all(confirmed), "missing Hub whole-frame capability marker")
    results["ports"] = mappings(d)
    results["cca"] = [
        [
            v
            for v in re.findall(
                r"\b(cubic|reno|bbr) ",
                cmd(pre + f"ss -HntiO state established {which} = :{PORT}".split()),
            )
        ]
        for pre, which in (([], "sport"), (VM, "dport"))
    ]
    if o.bundle_bbr:
        require(
            all(r.count("bbr") == o.lanes for r in results["cca"]),
            "BBR readback mismatch",
        )
    return pair, monitor


def ping():
    return (
        sp.run(
            VM + ["ping", "-n", "-q", "-c1", "-W1", IP[0]],
            timeout=2,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        ).returncode
        == 0
    )


def options():
    a = argparse.ArgumentParser()
    a.add_argument("--bin", type=Path, required=True)
    a.add_argument("--ctl", type=Path)
    a.add_argument("--bundle-bbr", action="store_true")
    budget.add_options(a)
    a.add_argument(
        "--stale-rejoin",
        action="store_true",
        help="hold only the first simultaneous replacement dials after a full cut",
    )
    a.add_argument(
        "--lane-snapshots",
        action="store_true",
        help="verify physical slots and logical MUX via v5 during a sustained block",
    )
    a.add_argument(
        "--listener-snapshots",
        action="store_true",
        help="also check the aggregate Hub listener socket count via a private v5 service",
    )
    a.add_argument("--mode", choices=["common", "hub"], required=True)
    a.add_argument("--lanes", type=int, choices=[1, 2, 4], required=True)
    a.add_argument(
        "--scenario",
        choices=[
            "smoke",
            "clean",
            "loss",
            "drop",
            "rst",
            "repeat",
            "rotate",
            "all",
            "blocked",
            "tail",
        ],
        default="smoke",
    )
    a.add_argument(
        "--rate",
        type=int,
        choices=[0, 100],
        default=0,
        help="shared Mbps per direction, 0 unshaped",
    )
    a.add_argument("--duration", type=float, default=8)
    a.add_argument("--fault-seconds", type=float, default=3)
    a.add_argument("--streams", type=int, choices=[1, 4], default=1)
    a.add_argument("--direction", choices=["up", "down"], default="down")
    a.add_argument("--loss", type=float, default=1)
    a.add_argument("--slot", type=int, default=0)
    a.add_argument("--mtu", type=int, choices=[1500, 8192])
    a.add_argument("--detail", action="store_true")
    a.add_argument(
        "--routed-server",
        action="store_true",
        help="place the inner server endpoint behind a 1500-byte LAN",
    )
    a.add_argument(
        "--stream-direct",
        type=int,
        choices=[1500, 9000],
        help="request whole frames up to the local and negotiated Hub MTU limits",
    )
    a.add_argument("--common-channels", type=int, choices=[1, 2, 4])
    a.add_argument("--trace-records", action="store_true")
    a.add_argument(
        "--swift-bracket",
        action="store_true",
        help="also verify the device attempt before the request and commit before restoration",
    )
    a.add_argument(
        "--swift-witness",
        action="store_true",
        help="join synthetic Common UDP probe events from an instrumented private build",
    )
    a.add_argument(
        "--sustained-tail",
        action="store_true",
        help="also suppress replacement joins while sending the final UDP probe",
    )
    a.add_argument(
        "--tail-drain",
        action="store_true",
        help="finish TCP offers 300 ms before a sustained tail to isolate its User record",
    )
    a.add_argument(
        "--trace-extra-flows",
        action="store_true",
        help="add four verified sparse TCP connections to a Common blocked trace",
    )
    a.add_argument("--trace-offset-ms", type=int, default=0)
    a.add_argument("--trace-keepalive", type=int, choices=[1, 2, 15])
    a.add_argument(
        "--cpu", action="store_true", help="sample daemon CPU through TCP EOF"
    )
    a.add_argument("--bidirectional", action="store_true")
    a.add_argument(
        "--timeline",
        action="store_true",
        help="sample thread scheduling and lifecycle in a fault run",
    )
    a.add_argument(
        "--probe-rcvbuf",
        type=int,
        choices=[212992],
        help="request a larger application probe socket buffer on Linux",
    )
    a.add_argument(
        "--common-outage",
        action="store_true",
        help="use paired 25 s liveness and TLS deadlines on the new Common bundle",
    )
    a.add_argument(
        "--file-bundle",
        action="store_true",
        help="use generated two/four-lane configurations without the lab width environment variable",
    )
    a.add_argument(
        "--common-repair",
        choices=["off", "1/4"],
        default="off",
        help="Swift ratio for a benchmark plan, use 1/4 to match the Common wizard control",
    )
    a.add_argument(
        "--native-window",
        action="store_true",
        help="enable exact Swift native receipts in the isolated Common wizard pair",
    )
    a.add_argument(
        "--hub-terminals",
        action="store_true",
        help="audit server local terminal counts after a clean Hub shutdown",
    )
    o = a.parse_args()
    if o.hub_terminals and (o.mode != "hub" or not o.file_bundle or o.lane_snapshots):
        a.error("--hub-terminals requires standalone Hub --file-bundle endpoints")
    if o.native_window and (not o.file_bundle or o.mode != "common"):
        a.error("--native-window requires a Common --file-bundle pair")
    budget.validate_options(a, o)
    if o.stale_rejoin and (
        o.scenario != "all"
        or not o.bidirectional
        or o.lanes < 2
        or o.fault_seconds != 3
        or o.lane_snapshots
        or o.trace_records
    ):
        a.error(
            "--stale-rejoin requires 2 or 4 lanes, --scenario all --bidirectional, "
            "the default 3 s activation ceiling, no lane snapshots or record tracing"
        )
    if o.listener_snapshots and (o.mode != "hub" or not o.lane_snapshots):
        a.error("--listener-snapshots requires --mode hub --lane-snapshots")
    if o.lane_snapshots and (
        o.lanes < 2
        or o.fault_seconds < 3
        or not (o.scenario == "blocked" or o.scenario == "all" and o.bidirectional)
    ):
        a.error(
            "--lane-snapshots requires 2 or 4 lanes and >= 3 s of "
            "--scenario blocked or --scenario all --bidirectional"
        )
    if o.common_repair != "off" and (
        o.mode != "common" or o.file_bundle or o.common_channels
    ):
        a.error(
            "--common-repair is for Common benchmark plans without channel overrides"
        )
    if o.file_bundle and (o.lanes == 1 or o.common_outage or o.common_channels):
        a.error("--file-bundle requires 2 or 4 lanes and no Common plan overrides")
    if o.common_outage and (o.mode != "common" or o.lanes < 2):
        a.error("--common-outage requires a Common TLS bundle")
    if o.sustained_tail and (
        o.scenario != "tail" or not o.trace_records or o.fault_seconds < 0.5
    ):
        a.error(
            "--sustained-tail requires --scenario tail --trace-records and a hold of at least 0.5 s"
        )
    if o.tail_drain and not o.sustained_tail:
        a.error("--tail-drain requires --sustained-tail")
    if o.swift_bracket and not o.swift_witness:
        a.error("--swift-bracket requires --swift-witness")
    if o.swift_witness and (o.mode != "common" or not o.sustained_tail):
        a.error("--swift-witness requires --mode common --sustained-tail")
    if o.probe_rcvbuf and o.scenario != "all":
        a.error("--probe-rcvbuf is a complete-outage diagnostic")
    if o.timeline and (
        o.scenario in ("smoke", "clean", "loss") or o.lanes < 2 or o.trace_records
    ):
        a.error("--timeline requires a bundled fault without --trace-records")
    if o.stream_direct and (o.mode != "hub" or o.lanes == 1):
        a.error("--stream-direct requires a two- or four-connection Hub bundle")
    if o.common_channels and o.mode != "common":
        a.error("--common-channels requires --mode common")
    if o.routed_server and o.scenario == "smoke":
        a.error("--routed-server requires a measured workload")
    if o.cpu and o.scenario == "smoke":
        a.error("--cpu requires a measured workload")
    if o.trace_records and (
        o.lanes == 1 or o.scenario not in ("blocked", "drop", "rst", "all", "tail")
    ):
        a.error("--trace-records requires a bundled single-fault run")
    if o.trace_extra_flows and (
        o.mode != "common"
        or not o.trace_records
        or o.scenario != "blocked"
        or o.fault_seconds < 0.5
    ):
        a.error(
            "--trace-extra-flows requires a Common blocked record trace lasting at least 0.5 s"
        )
    max_offset = 1500 if o.swift_witness else 999
    if o.trace_offset_ms and (
        not o.trace_records or not 0 <= o.trace_offset_ms <= max_offset
    ):
        a.error(
            f"--trace-offset-ms requires --trace-records and a value in 0..{max_offset}"
        )
    if o.trace_keepalive and (o.mode != "hub" or not o.trace_records):
        a.error("--trace-keepalive requires --mode hub --trace-records")
    if o.bidirectional and o.scenario != "all":
        a.error("--bidirectional requires --scenario all")
    o.bin = o.bin.resolve()
    if o.ctl:
        o.ctl = o.ctl.resolve()
    if not o.mtu:
        o.mtu = 8192 if o.mode == "hub" else 1500
    require(
        0 <= o.slot < o.lanes
        and 0 <= o.fault_seconds <= 15
        and 1 <= o.duration <= 30
        and 0 <= o.loss <= 10,
        "invalid bounds",
    )
    return o


def vm_socket(stack, side, kind=socket.SOCK_STREAM):
    # Sockets stay in their creation namespace, including after setns returns.
    endpoint = VM if side else SERVER_APP
    if not endpoint:
        return stack.enter_context(socket.socket(socket.AF_INET, kind))
    with (
        open("/proc/1/ns/net", "rb") as hk,
        open(f"/proc/{endpoint[2]}/ns/net", "rb") as vm,
    ):
        os.setns(vm.fileno(), os.CLONE_NEWNET)
        try:
            return stack.enter_context(socket.socket(socket.AF_INET, kind))
        finally:
            os.setns(hk.fileno(), os.CLONE_NEWNET)


def open_flows(o, stack, count):
    src = int(o.direction == "up")
    hosts = (routed.APP, IP[1]) if o.routed_server else IP
    server = vm_socket(stack, src)
    server.bind((hosts[src], 5111))
    server.listen(10)
    server.settimeout(6)
    tx = []
    rx = []
    for _ in range(count):
        dst = vm_socket(stack, 1 - src)
        if o.trace_records and o.mode == "hub":
            # Stable distinct CRC buckets in either direction, in private netns.
            dst.bind((hosts[1 - src], 20000 + len(tx)))
        dst.settimeout(6)
        dst.connect(server.getsockname())
        s = stack.enter_context(server.accept()[0])
        for x in (s, dst):
            x.setblocking(False)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, 32768)
        tx.append(s)
        rx.append(dst)
    udp = [vm_socket(stack, i, socket.SOCK_DGRAM) for i in (src, 1 - src)]
    for x, i in zip(udp, (src, 1 - src)):
        if o.probe_rcvbuf:
            x.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, o.probe_rcvbuf)
        x.bind((hosts[i], 5112))
        x.setblocking(False)
    for x, y in zip(udp, reversed(udp)):
        x.connect(y.getsockname())
    return tx, rx, udp


def repair_sample(log):
    names = "retired writer silence hole retry beyond_mask unflushed young".split()
    for line in reversed(log.splitlines()):
        if re.fullmatch(r"BOND_COPIES(?: [0-9]{1,20}){8}", line):
            values = list(map(int, line.split()[1:]))
            if all(v < 1 << 64 for v in values):
                return dict(zip(names, values, strict=True))
    return None


def statlines(d):
    logs = proc_logs(d)
    return [
        [
            list(map(int, ln.split()[1:]))
            for ln in log.splitlines()
            if re.fullmatch(r"BOND_STAT(?: \d+){7}", ln)
        ]
        for log in logs
    ]


def checkpoint(d):
    return [{r[0]: r[1:4] for r in rows} for rows in statlines(d)]


def snap():
    out = {}
    for ln in cmd(f"ss -HntiO sport = :{PORT}".split()).splitlines():
        port = int(ln.split()[4].split(":")[-1])
        out[port] = {
            k: int(v)
            for k, v in re.findall(
                r"\b(bytes_acked|bytes_received|bytes_retrans|bytes_sent|cwnd|notsent|backoff):(\d+)",
                ln,
            )
        }
    return out


def counters():
    return [
        json.loads(cmd(pre + ["ip", "-s", "-j", "link", "show", dev]))[0]["stats64"][
            "tx"
        ]["bytes"]
        for pre, dev in [([], "hk"), (VM, "vm")]
    ]


def fault(o, d, start, done, actions, errors, tail, monitor, stale):
    try:
        if done.wait(max(0, start + 2 + o.trace_offset_ms / 1000 - clock())):
            return
        reps = 3 if o.scenario in ("repeat", "rotate") else 1
        for trial in range(reps):
            slot = (o.slot + trial) % o.lanes if o.scenario == "rotate" else o.slot
            mapping = mappings(d)
            if monitor:
                monitor.check_initial(mapping)
            z = snap()
            if o.lanes == 1:
                mapping = {0: (0, next(iter(z)))}
            epoch, port = mapping[slot]
            require(port in z and len(z) == o.lanes, "missing preexisting socket")
            pre, dev, match, target = (
                (VM, "vm", f"--sport {PORT}", f"--dport {port}")
                if o.direction == "down"
                else ([], "hk", f"--dport {PORT}", f"--sport {port}")
            )

            def rule(ext):
                return f"INPUT -i {dev} -p tcp {match} {ext} -j DROP".split()

            rules = [rule(target)]
            if o.scenario == "all":
                rules = [rule("")]
                if o.bidirectional:
                    reverse = "--dport" if o.direction == "down" else "--sport"
                    rules.append(
                        f"OUTPUT -o {dev} -p tcp {reverse} {PORT} -j DROP".split()
                    )
            if o.scenario == "blocked" or o.sustained_tail:
                rules.insert(0, rule("--tcp-flags SYN SYN"))
            stats = statlines(d)[int(o.direction == "up")]
            published = {r[0]: r[2] for r in stats}
            record = dict(
                slot=slot, port=port, epoch=epoch, before=published, before_wire=z
            )
            record["slots_before"] = checkpoint(d)
            actions.append(record)
            offsets = [len(log) for log in proc_logs(d)]
            if o.trace_records:
                record["trace_before"] = record_trace.offsets(d)
            record["start"] = clock() - start
            if o.tail_drain:
                require("tail_drained" in results, "TCP did not drain before injection")
            if o.scenario in ("rst", "repeat", "rotate"):
                cmd(f"ss -K sport = :{PORT} dport = :{port}".split())
                rules = []
            elif stale:
                require(mapping == stale.mapping, "slot replaced before full cut")
                stale.arm(record)
            else:
                for r in rules:
                    cmd(pre + ["iptables", "-I", *r])
            record["active"] = clock() - start
            if o.trace_records:
                record["trace_active"] = record_trace.offsets(d)
            if o.scenario == "tail":
                tail.set()
            until = clock() + (o.fault_seconds if rules else 0)
            map0 = mapping
            while True:
                lines = [log[off:] for log, off in zip(proc_logs(d), offsets)]
                now = clock() - start
                for label, phase in (("suspect", "SUSPECT"), ("retired", "DOWN")):
                    for side, log in zip(("server", "client"), lines):
                        key = f"{side}_{label}"
                        if key not in record and re.search(
                            rf"BOND_{phase} {slot} {epoch}(?: |\n|$)", log
                        ):
                            record[key] = now
                if "detect" not in record and any(
                    re.search(rf"BOND_(?:SUSPECT|DOWN) {slot} {epoch}(?: |\n|$)", line)
                    for line in lines
                ):
                    record["detect"] = now
                if "replacement" not in record and o.lanes > 1:
                    mm = mappings(d)
                    if all(
                        mm.get(j, (-1, 0))[0] > map0[j][0]
                        for j in (range(o.lanes) if o.scenario == "all" else [slot])
                    ):
                        record["replacement"] = clock() - start
                if (
                    monitor
                    and "during" not in monitor.report
                    and clock() >= until - 0.75
                    and monitor.retired(lines)
                ):
                    monitor.sample("during", mappings(d), start)
                    require(clock() < until, "lane snapshot missed block window")
                if stale and "cleared" not in record:
                    stale.release_if_ready(lines, record, start, lambda: checkpoint(d))
                    require(
                        clock() < until, "missed first simultaneous rejoin attempts"
                    )
                if clock() >= until and "cleared" not in record:
                    require(not stale, "incomplete stale injection")
                    if monitor:
                        require(
                            "during" in monitor.report, "missing retired lane sample"
                        )
                    record["restore_begin"] = clock() - start
                    record["during_wire"] = snap()
                    record["wire_sampled"] = clock() - start
                    record["slots_during"] = checkpoint(d)
                    record["slots_sampled"] = clock() - start
                    if rules:
                        hits = cmd(pre + ["iptables", "-nvxL", "INPUT"]).splitlines()[
                            2:
                        ]
                        record["dropped"] = sum(
                            int(line.split()[0]) for line in hits if "DROP" in line
                        )
                        if o.sustained_tail:
                            # Both rules use -I in this fresh private namespace.
                            # The last insertion (original tuple) is listed first.
                            counts = [
                                int(line.split()[0]) for line in hits if "DROP" in line
                            ]
                            require(len(counts) == 2, "missing quiet-tail rules")
                            record["dropped_target"], record["dropped_syn"] = counts
                    if o.bidirectional:
                        hits = cmd(pre + ["iptables", "-nvxL", "OUTPUT"]).splitlines()
                        record["dropped_reverse"] = sum(
                            int(line.split()[0]) for line in hits[2:] if "DROP" in line
                        )
                        require(
                            record["dropped_reverse"] and record["dropped"],
                            "both directions must have dropped traffic",
                        )
                    if o.trace_records:
                        record["trace_restoring"] = record_trace.offsets(d)
                    record["remove_begin"] = clock() - start
                    for r in rules:
                        cmd(pre + ["iptables", "-D", *r])
                    record["cleared"] = clock() - start
                    if o.trace_records:
                        record["trace_cleared"] = record_trace.offsets(d)
                if "cleared" in record:
                    if "replacement" in record or now - record["cleared"] > (
                        8 if o.scenario == "all" else 5
                    ):
                        break
                if done.wait(0.015):
                    return
            # Flush one active 250 ms slot-statistics interval before the next event.
            if trial + 1 < reps:
                time.sleep(1.25)
                record["slots_after"] = checkpoint(d)
                record["wire_after"] = snap()
    except Exception as e:
        errors.append(str(e))


def percentiles(e):
    return {
        f"p{p}_ms": round(sorted(e)[max(0, (len(e) * p + 99) // 100 - 1)] * 1000, 2)
        if e
        else None
        for p in (50, 95, 99)
    }


def cpu_sample(pair):
    """Read thread-group CPU time and PID start ticks, excluding children."""
    before = clock()
    readings = []
    for daemon in pair:
        # The comm field may itself include spaces and closing parentheses.
        stat = Path(f"/proc/{daemon.pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
        # Fields 22, 14 and 15, relative to field 3 (state).
        readings.append((int(stat[19]), int(stat[11]), int(stat[12])))
    return before, clock(), readings


def cpu_delta(first, last):
    hz = os.sysconf("SC_CLK_TCK")
    result = dict(
        ticks_per_s=hz,
        min_elapsed_s=last[0] - first[1],
        max_elapsed_s=last[1] - first[0],
    )
    for name, a, b in zip(("server", "client"), first[2], last[2], strict=True):
        require(
            a[0] == b[0] and b[1] >= a[1] and b[2] >= a[2], "daemon CPU discontinuity"
        )
        user, system = b[1] - a[1], b[2] - a[2]
        result[name] = dict(
            user_ticks=user, system_ticks=system, cpu_s=(user + system) / hz
        )
    return result


def extra_tcp_evidence(traffic, verified, event):
    """Additional connections are numbered after the two original TCP sockets."""
    require(len(traffic) == 7 and len(verified) == 6, "extra flow count")
    rows = []
    active, cleared = event["active"], event["cleared"]
    for i in range(2, 6):
        values = traffic[i]
        before = [t for t in values if t <= active]
        during = [t for t in values if active < t <= cleared]
        after = [t for t in values if t > cleared]
        following = during or after
        rows.append(
            dict(
                index=i,
                verified_bytes=verified[i],
                reads=[len(before), len(during), len(after)],
                max_gap_ms=round(
                    1000 * max((b - a for a, b in zip(values, values[1:])), default=0),
                    2,
                ),
                across_fault_ms=round(1000 * (following[0] - before[-1]), 2)
                if before and following
                else None,
                active_to_delivery_ms=round(1000 * (following[0] - active), 2)
                if following
                else None,
                cleared_to_delivery_ms=round(1000 * (after[0] - cleared), 2)
                if after
                else None,
            )
        )
    return rows


def tcp_timing(verified_bytes, send_ns, elapsed_ns):
    """Measure through the last observed TCP EOF, excluding the UDP grace period."""
    require(
        all(type(n) is int and n > 0 for n in (verified_bytes, send_ns, elapsed_ns))
        and send_ns <= elapsed_ns,
        "invalid TCP measurement",
    )
    drain_ns = elapsed_ns - send_ns
    return dict(
        send_ns=send_ns,
        drain_ns=drain_ns,
        elapsed_ns=elapsed_ns,
        # Retain the rounded fields for display only. Reconstructing elapsed
        # time from their sum can introduce up to one millisecond of error.
        send_s=round(send_ns / 1_000_000_000, 3),
        drain_s=round(drain_ns / 1_000_000_000, 3),
        mbps=round(verified_bytes * 8_000 / elapsed_ns, 3),
    )


def experiment(o, d, stack, pair, monitor):
    import select

    speed = o.scenario in ("clean", "loss")
    count = o.streams if speed else (6 if o.trace_extra_flows else 2)
    tx, rx, u = open_flows(o, stack, count)
    if o.scenario == "all" and o.lanes > 1:
        src = int(o.direction == "up")

        def udp_snapshot():
            return [
                timeline.udp_stats(sock, pre[2] if pre else 1)
                for sock, pre in zip(
                    u, ((SERVER_APP, VM)[i] for i in (src, 1 - src)), strict=True
                )
            ]

        results["udp_sockets"] = dict(before=udp_snapshot())

        def final_counters():
            results["udp_sockets"]["after"] = udp_snapshot()

        stack.callback(final_counters)
    if o.scenario == "loss":
        # Independent single direction data loss after all application flows open.
        pre, dev, match = (
            (VM, "vm", f"--sport {PORT}")
            if o.direction == "down"
            else ([], "hk", f"--dport {PORT}")
        )
        cmd(
            pre
            + f"iptables -I INPUT -i {dev} -p tcp {match} -m length --length 53:65535 -m statistic --mode random --probability {o.loss / 100:.8f} -j DROP".split()
        )
    if o.routed_server:
        mss = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) for s in tx]
        results["lan"] = dict(mtu=1500, sender_mss=mss)
        require(all(0 < value <= 1460 for value in mss), "oversized routed TCP MSS")
        lan0 = routed.snapshot(SERVER_APP, cmd)
    if monitor:
        monitor.sample("before", mappings(d))
    wire0 = counters()
    z0 = snap()
    if o.trace_records:
        channels = None
        if o.mode == "common":
            markers = [
                "BOND_COMMON_CHANNELS 1" in log.splitlines() for log in proc_logs(d)
            ]
            results["common_channel_markers"] = markers
            require(markers[0] == markers[1], "inconsistent Common channel markers")
            if all(markers):
                channels = common_channels.width(
                    common_channels.descriptor(d / "plan.json")[1]
                )
                results["common_trace_width"] = channels
        results["trace_tags"] = record_trace.tags(o.mode, tx, u[0], channels)
        results["trace_start"] = record_trace.offsets(d)
    if o.cpu:
        cpu_start = cpu_sample(pair)
    start_ns = time.monotonic_ns()
    start = start_ns / 1_000_000_000
    complete_outage = o.scenario == "all" and o.lanes > 1
    stale = (
        stale_rejoin.Hold(VM, env, cmd, SERVER, CLIENT, PORT, results["ports"])
        if o.stale_rejoin
        else None
    )
    writes = [[] for _ in tx]
    reads = [[] for _ in rx]
    next_udp = 0
    actions = []
    if not speed:
        results["events"] = actions
        results["slots_start"] = checkpoint(d)
    errors = []
    done = threading.Event()
    tail = threading.Event()
    if not speed:
        worker = threading.Thread(
            target=fault,
            args=(o, d, start, done, actions, errors, tail, monitor, stale),
            daemon=True,
        )
        worker.start()
        stack.callback(done.set)
    sent = [0] * count
    got = [0] * count
    next_tx = [0.0] * count
    hs = [hashlib.sha256() for _ in tx]
    hr = [hashlib.sha256() for _ in tx]
    reading = rx.copy()
    traffic = [[] for i in range(count + 1)]
    packets = []
    replies = []
    seen = set()
    duplicates = 0
    probe_rtts = []
    body = [
        bytearray(os.urandom(131072 if speed else (256 if i else 16384)))
        for i in range(count)
    ]
    challenge = probe_cookie if o.swift_witness else os.urandom(8)
    requests = set()
    highest = -1
    highest_req = -1
    req_duplicates = 0
    req_reordered = 0
    reordered = 0
    ending = None
    send_ns = elapsed_ns = None
    tail_sent = False
    stop_tcp = 1.7 + o.trace_offset_ms / 1000 if o.tail_drain else None
    end_at = o.duration if speed else 75
    observer = results["observer"] = dict(
        loop_max_ms=0.0,
        udp_send_gap_max_ms=None,
        udp_due_late_max_ms=0.0,
        udp_intervals_unsent=0,
    )
    if o.timeline:
        report = results["timeline"] = {}
        watcher = timeline.Timeline(
            pair,
            d,
            start,
            report,
            lambda: [*sent, *got, len(packets), len(seen)],
        )
        watcher.thread.start()
        stack.callback(watcher.finish)
    previous = 0.0
    last_udp = None
    while True:
        tick_ns = time.monotonic_ns() - start_ns
        now = tick_ns / 1_000_000_000
        if (now - previous) * 1000 > observer["loop_max_ms"]:
            observer["loop_max_ms"] = round((now - previous) * 1000, 3)
            observer["loop_gap_end_s"] = round(now, 6)
        previous = now
        if errors:
            raise RuntimeError(errors[0])
        if not speed and not worker.is_alive():
            follow = recovery.FOLLOW_SECONDS if complete_outage else 1.35
            end_at = min(end_at, now + follow)
        if ending is None and now >= end_at:
            send_ns = tick_ns
            ending = now
            if not tail_sent and next_udp < end_at:
                observer["udp_intervals_unsent"] += 1 + int((end_at - next_udp) / 0.05)
                observer["udp_due_late_max_ms"] = max(
                    observer["udp_due_late_max_ms"], round(1000 * (now - next_udp), 3)
                )
            for x in tx:
                x.shutdown(socket.SHUT_WR)
        if not reading and elapsed_ns is None:
            elapsed_ns = tick_ns
            if o.cpu:
                results["daemon_cpu"] = cpu_delta(cpu_start, cpu_sample(pair))
        if elapsed_ns is not None and tick_ns - elapsed_ns >= 250_000_000:
            break
        require(now <= end_at + 15, "no EOF during drain")
        silent = tail.is_set()
        if now >= next_udp and ending is None and (not silent or not tail_sent):
            pkt = challenge + len(packets).to_bytes(8, "big")
            if silent:
                tail_sent = True
                results["tail_seq"] = len(packets)
                if o.sustained_tail:
                    actions[0]["trace_offer"] = record_trace.offsets(d)
                    results["tail_probe"] = dict(
                        offer=clock() - start, tcp_sent=sent.copy()
                    )
            u[0].send(pkt)
            sent_at = clock() - start
            if last_udp is not None:
                interval = 1000 * (sent_at - last_udp)
                if interval > (observer["udp_send_gap_max_ms"] or 0.0):
                    observer["udp_send_gap_max_ms"] = round(interval, 3)
                    observer["udp_gap_end_s"] = round(sent_at, 6)
            late = max(0.0, sent_at - next_udp)
            observer["udp_due_late_max_ms"] = max(
                observer["udp_due_late_max_ms"], round(1000 * late, 3)
            )
            observer["udp_intervals_unsent"] += int(late / 0.05)
            last_udp = sent_at
            packets.append(now)
            next_udp = now + 0.05
        draining = stop_tcp is not None and now >= stop_tcp
        if draining and "tail_drained" not in results and got == sent and all(got):
            results["tail_drained"] = dict(at=now, received=got.copy())
        ready = [
            x
            for i, x in enumerate(tx)
            if ending is None and not silent and not draining and now >= next_tx[i]
        ]
        rr, ww, _ = select.select(
            [*reading, *u], ready, [], 0.001 if not speed else 0.003
        )
        for x in rr:
            if x in u:
                data = x.recv(64)
                require(
                    len(data) == 16 and data[:8] == challenge, "UDP payload mismatch"
                )
                seq = int.from_bytes(data[8:], "big")
                require(seq < len(packets), "UDP probe corruption")
                if x == u[1]:
                    if (
                        o.sustained_tail
                        and seq == results.get("tail_seq")
                        and seq not in requests
                    ):
                        results["tail_probe"]["request"] = clock() - start
                        actions[0]["trace_request"] = record_trace.offsets(d)
                    if seq in requests:
                        req_duplicates += 1
                    elif seq < highest_req:
                        req_reordered += 1
                    highest_req = max(highest_req, seq)
                    requests.add(seq)
                    x.send(data)
                    continue
                if seq in seen:
                    duplicates += 1
                    continue
                if seq < highest:
                    reordered += 1
                highest = max(highest, seq)
                seen.add(seq)
                t = clock() - start
                replies.append(seq)
                traffic[-1].append(t)
                probe_rtts.append(t - packets[seq])
                if seq == results.get("tail_seq"):
                    results["tail_rtt_ms"] = round(1000 * (t - packets[seq]), 3)
                    if o.sustained_tail:
                        results["tail_probe"]["reply"] = t
            else:
                i = rx.index(x)
                data = x.recv(262144)
                if not data:
                    reading.remove(x)
                    continue
                hr[i].update(data)
                got[i] += len(data)
                traffic[i].append(clock() - start)
                if complete_outage:
                    reads[i].append((traffic[i][-1], got[i]))
        for x in ww:
            i = tx.index(x)
            buf = body[i]
            buf[:16] = i.to_bytes(8, "big") + sent[i].to_bytes(8, "big")
            try:
                n = x.send(buf)
            except BlockingIOError:
                continue
            hs[i].update(memoryview(buf)[:n])
            sent[i] += n
            if complete_outage and n:
                writes[i].append((now, sent[i]))
            if not speed:
                next_tx[i] = now + (0.008 if not i else 0.025)
    z1 = snap()
    wire1 = counters()
    if o.routed_server:
        results["lan"]["delta"] = routed.delta(lan0, routed.snapshot(SERVER_APP, cmd))
    if o.trace_records and actions and "trace_cleared" in actions[0]:
        results["record_trace"] = record_trace.summarize(
            d,
            int(o.direction == "up"),
            results["trace_start"],
            actions[0],
            results["trace_tags"],
            len(packets) if tail_sent else None,
        )
    require(
        got == sent
        and all(got)
        and [x.digest() for x in hs] == [x.digest() for x in hr],
        "TCP integrity",
    )
    require(traffic[-1], "no UDP replies")
    timing = tcp_timing(sum(got), send_ns, elapsed_ns)
    if hasattr(o, "bundle_tx_bps"):
        results["budget_transfer"] = dict(
            tcp_bytes=sum(got), elapsed_us=elapsed_ns // 1_000 + 1
        )
    # All six TCP sockets have already passed byte counts and SHA-256.
    # Preserve the original bulk, sparse and UDP arrays in the JSON.
    if o.trace_extra_flows:
        require(len(actions) == 1, "missing extra-flow injection")
        results["extra_tcp"] = extra_tcp_evidence(traffic, got, actions[0])
        results["aggregate_tcp_mbps"] = timing["mbps"]
        got = got[:2]
        timing = tcp_timing(sum(got), send_ns, elapsed_ns)
        traffic = [*traffic[:2], traffic[-1]]
    results.update(
        tcp_verified=got,
        **timing,
        max_gap_ms=[
            round(max([b - a for a, b in zip(t, t[1:])], default=0) * 1000, 2)
            for t in traffic
        ],
        udp=dict(
            sent=len(packets),
            received=len(seen),
            duplicates=duplicates,
            reordered=reordered,
            missing=len(packets) - len(seen),
            request_missing=len(packets) - len(requests),
            request_duplicates=req_duplicates,
            request_reordered=req_reordered,
            missing_ids=sorted(set(range(len(packets))) - seen)[:32],
            **percentiles(probe_rtts),
        ),
        wire_bytes=[b - a for a, b in zip(wire0, wire1)],
        wire_start=z0,
        wire_end=z1,
        events=actions,
    )
    if "tail_seq" in results:
        results["tail_delivered"] = results["tail_seq"] in seen
    if complete_outage:
        require(
            len(actions) == 1 and "cleared" in actions[0], "incomplete all-slot fault"
        )
        actions[0]["fresh"] = recovery.fresh_delivery(
            actions[0]["cleared"], writes, reads, packets, replies, traffic[-1], ending
        )
        if stale:
            stale.finish(actions[0], o.direction, mappings(d), proc_logs(d))
    stats = statlines(d)
    results["stats"] = [{r[0]: r[1:] for r in rows} for rows in stats]
    results["queue_peaks"] = [
        [max((r[k] for r in rows), default=0) for k in (4, 5)] for rows in stats
    ]
    for record in actions:
        if "slots_after" not in record:
            record["slots_after"] = checkpoint(d)
            record["wire_after"] = z1
        sender = int(o.direction == "up")
        prior = (
            results["slots_start"]
            if record is actions[0]
            else actions[actions.index(record) - 1]["slots_before"]
        )

        def delta(before, after):
            return {
                k: v[1]
                - (
                    before[sender][k][1]
                    if k in before[sender] and before[sender][k][0] == v[0]
                    else 0
                )
                for k, v in after[sender].items()
            }

        record["published_before"] = delta(prior, record["slots_before"])
        record["published_during"] = delta(
            record["slots_before"], record["slots_during"]
        )
        record["published_after"] = delta(record["slots_during"], record["slots_after"])
        for key in (
            "detect",
            "replacement",
            "server_suspect",
            "client_suspect",
            "server_retired",
            "client_retired",
        ):
            if key in record:
                record[key + "_ms"] = round(1000 * (record[key] - record["active"]), 2)
        for label in ("active", "cleared"):
            at = record[label]
            record[label + "_to_delivery_ms"] = [
                round((first - at) * 1000, 2)
                if (first := next((x for x in stream if x > at), None)) is not None
                else None
                for stream in traffic
            ]
        at = record["active"]
        record["across_fault_ms"] = [
            round((first - last) * 1000, 2)
            if (last := next((x for x in reversed(stream) if x <= at), None))
            is not None
            and (first := next((x for x in stream if x > at), None)) is not None
            else None
            for stream in traffic
        ]
        require(not record.get("dropped") == 0, "ineffective block")
        if o.lanes > 1:
            require(
                all(record["published_before"].get(j, 0) > 0 for j in range(o.lanes)),
                "missing pre-fault per-slot payload",
            )
            if (
                o.scenario in ("rst", "repeat", "rotate")
                or o.fault_seconds >= 3
                and o.scenario in ("blocked", "all", "drop")
            ):
                require("replacement" in record, "no observed replacement")
    if monitor:
        require(len(actions) == 1 and "cleared" in actions[0], "missing lane block")
        monitor.sample("after", mappings(d), start)
    if o.trace_extra_flows:
        require(
            all(all(r["reads"]) for r in results["extra_tcp"]),
            "extra TCP missing pre-fault, during-fault or post-fault reads",
        )
    if o.scenario == "tail":
        require(results.get("tail_delivered"), "tail did not arrive")
    if not speed:
        require(not duplicates and not req_duplicates, "duplicate UDP probe")
        require(not reordered and not req_reordered, "reordered UDP probe")
        require(len(packets) == len(seen) == len(requests), "missing UDP probe")
    if not speed:
        require(len(actions) > 0 and not worker.is_alive(), "fault did not finish")
    if stale:
        stale_rejoin.deadline(actions[0])
    if o.detail:
        results["trace"] = [
            line
            for s in proc_logs(d)
            for line in s.splitlines()
            if re.fullmatch(
                r"BOND_(?:UP|DOWN|MAP|STAT|SUSPECT) [0-9 ]+(?:[A-Za-z_()]+)?", line
            )
        ]


def main():
    o = options()
    results.update(
        {
            k: v
            for k, v in vars(o).items()
            if k not in ("bin", "ctl", "cpu", "routed_server")
            and (k not in ("common_channels", "stream_direct") or v is not None)
            and (
                k
                not in (
                    "trace_extra_flows",
                    "lane_snapshots",
                    "listener_snapshots",
                    "stale_rejoin",
                )
                or v
            )
        }
    )
    if o.routed_server:
        results["routed_server"] = True
    os.umask(0o077)

    def deadline(*_):
        raise TimeoutError("trial deadline")

    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, deadline)
    signal.alarm(140)
    with (
        tempfile.TemporaryDirectory(prefix="bundle-") as tmp,
        contextlib.ExitStack() as stack,
    ):
        d = Path(tmp)
        os.chdir(d)
        setup_ok = False
        try:
            pair, monitor = setup_pair(o, d, stack)
            setup_ok = True
            if o.scenario != "smoke":
                experiment(o, d, stack, pair, monitor)
            elif hasattr(o, "bundle_tx_bps"):
                # A smoke trial can finish before the first 250 ms sample.
                until = clock() + 1
                while clock() < until:
                    if all("BOND_BUDGET " in log for log in proc_logs(d)):
                        break
                    time.sleep(0.025)
            require(
                all(p.poll() is None for p in pair) and ping(),
                "inner link did not recover",
            )
            results["ok"] = True
        finally:
            logs = proc_logs(d)
            if o.lanes > 1:
                for i in range(2):
                    path = d / f"journal-{i}"
                    if path.exists():
                        logs[i] += "\n" + path.read_text(errors="replace")
            if hasattr(o, "bundle_tx_bps"):
                results["budget"] = budget.collect(o, logs, setup_ok)
                if "budget_transfer" in results:
                    budget.verify_traffic(
                        results["budget"], **results["budget_transfer"]
                    )
                if results["budget"]["status"] != "verified":
                    results.update(ok=False, error="bundle budget validation failed")
            if o.mode == "common" and o.lanes > 1:
                lifecycle = [recovery.common_events(log) for log in logs]
                results["common_lifecycle"] = lifecycle
                if any(side["terminal"] or side["ready"] != 1 for side in lifecycle):
                    results.update(
                        ok=False, error="Common parent unavailable or restarted"
                    )
            results["disconnects"] = [s.count("hub_disconnected") for s in logs]
            results["parent_generations"] = [
                len(re.findall(r"(?m)^BOND_MAP 0 0 ", log)) for log in logs
            ]
            results["parent_reconnected"] = any(
                n > 1 for n in results["parent_generations"]
            )
            if results["parent_reconnected"] or any(results["disconnects"]):
                results.update(ok=False, error="parent tunnel disconnected or replaced")
            # Keep the latest per-parent cumulative payload counters. Older
            # builds have no marker and must not be mistaken for zero repairs.
            results["repair_bytes"] = [repair_sample(log) for log in logs]
            results["lane_lifecycle"] = [
                [
                    line
                    for line in log.splitlines()
                    if re.fullmatch(
                        r"BOND_(?:UP|DOWN|SUSPECT) [0-9 ]+(?:[A-Za-z_()]+)?", line
                    )
                ]
                for log in logs
            ]
            if o.swift_witness and results.get("ok"):
                # Evaluate before private trace deletion. Never export the
                # cookie, encrypted packet digests, or journal content.
                receipt = json.loads(json.dumps(results))
                results["swift_proof"] = swift_witness.evaluate(d, receipt)
                if o.swift_bracket:
                    results["swift_device"] = swift_witness.evaluate(
                        d, receipt, bracket=True
                    )
            if o.hub_terminals and results.get("ok"):
                # Snapshot lifecycle and wire counters before deliberately
                # shutting down. Wait for both endpoints before reading totals.
                for proc in reversed(pair):
                    stop(proc)
                require(all(p.returncode == 0 for p in pair), "unclean Hub shutdown")
                summary = terminals.collect(proc_logs(d)[0])
                results["hub_terminals"] = summary
                require(
                    summary["native_written"][0] > 0, "no successful native handoff"
                )
            if not results.get("ok"):
                results["errors"] = [
                    [
                        re.sub(r"[A-Za-z0-9+/=]{28,}", "...", line[:280])
                        for line in s.splitlines()
                        if not line.startswith("{")
                        and any(
                            k in line.lower()
                            for k in [
                                "error",
                                "failed",
                                "invalid",
                                "unsupported",
                                "refused",
                                "usage",
                                "cannot",
                                "unknown",
                                "expected",
                                "cli:",
                                "l2tunnel",
                            ]
                        )
                    ][-4:]
                    for s in logs
                ]


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        results.update(ok=False, error=f"{type(e).__name__} {str(e)[:300]}")
    print(json.dumps(results, separators=(",", ":")))
    sys.exit(0 if results["ok"] else 1)
