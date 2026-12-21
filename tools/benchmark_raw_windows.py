#!/usr/bin/env python3
"""Single-session Common and Hub RawPacket goodput lab. Dry run unless --run.

The supervisor creates one private PID/mount/network tree per invocation.
The worker puts both endpoints, optional WAN bridge, keys and interface policy
inside that tree. Only the supervisor writes the requested observation file.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from threading import Event
import time
import zlib

if __package__:
    from . import benchmark_protocol_matrix as matrix, benchmark_setup as setup, benchmark_stream as stream
    from .benchmark_100_10_single_stream import PAIR, RAW_MARK
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import benchmark_protocol_matrix as matrix
    import benchmark_setup as setup
    import benchmark_stream as stream
    from benchmark_100_10_single_stream import PAIR, RAW_MARK

ROOT = Path(__file__).resolve().parents[1]
MTU = 1500
QUEUE = 40_000
BRIDGE = "bm100-wire"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def binaries(args):
    result = {name: digest(args.folder / name) for name in ("l2tunneld", "l2tunnelctl")}
    if args.server_daemon:
        result["server_l2tunneld"] = digest(args.server_daemon)
    return result


def daemon_identity(args, ns):
    if ns == PAIR.server and args.server_daemon:
        return args.server_daemon, "server_l2tunneld"
    return args.folder / "l2tunneld", "l2tunneld"


def ns_ids():
    return {k: Path("/proc/self/ns", k).stat().st_ino for k in ("pid", "mnt", "net")}


def named():
    return {name: path.stat().st_ino for name in (PAIR.client, PAIR.server, BRIDGE)
            if (path := Path("/run/netns", name)).exists()}


def private_tree(parent):
    require(os.geteuid() == 0 and os.getpid() == 1 and parent.keys() == ns_ids().keys()
            and all(parent[k] != v for k, v in ns_ids().items())
            and Path("/proc/1/ns/pid").samefile("/proc/self/ns/pid"), "missing private namespace")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split(" - ")[0].split()
        if fields[4] in ("/", "/run", "/tmp"):
            require(not any(tag.startswith("shared:") for tag in fields[6:]), "shared mount")
    os.umask(0o077)
    for path in ("/run", "/tmp"):
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0700,size=128M,nosuid,nodev", "tmpfs", path],
                       check=True, timeout=10)
    os.environ.update(TMPDIR="/run", HOME="/run", PYTHONDONTWRITEBYTECODE="1")
    tempfile.tempdir = "/run"
    Path("/run/netns").mkdir()


def live_raw(trial, args, expected):
    """Match protocol-6 raw socket inodes, live binary and owned network namespace."""
    evidence = {}
    for ns, child in trial.children:
        proc = Path("/proc", str(child.pid))
        daemon, key = daemon_identity(args, ns)
        require(child.poll() is None and (proc / "exe").samefile(daemon)
                and digest(proc / "exe") == expected[key]
                and os.path.samestat(trial.owned[ns], (proc / "ns/net").stat()),
                "daemon executable, PID or namespace mismatch")
        table = (proc / "net/raw").read_text().splitlines()
        raw = {r[9] for r in map(str.split, table[1:]) if r[1].endswith(":0006")}
        owned = set()
        for fd in (proc / "fd").iterdir():
            try:
                match = re.fullmatch(r"socket:\[([0-9]+)\]", os.readlink(fd))
            except FileNotFoundError:
                continue
            if match and match[1] in raw:
                owned.add(int(match[1]))
        require(len(owned) == 1, "expected one daemon-owned raw TCP socket per endpoint")
        evidence[ns] = dict(pid=child.pid, net=trial.owned[ns].st_ino, raw_tcp=sorted(owned))
    require(set(evidence) == {PAIR.client, PAIR.server}, "missing endpoint")
    return evidence


def cpu_plan(available, shared):
    """Reserve one logical CPU per daemon before exec, excluding the drivers."""
    cpus = sorted(available)
    count = 1 if shared else 2
    require(len(cpus) >= count + 2, "need dedicated daemon and traffic-generator CPUs")
    return {PAIR.server: cpus[0], PAIR.client: cpus[count - 1]}, cpus[count:]


def one_core_commands(commands, shared, report):
    pins, drivers = cpu_plan(os.sched_getaffinity(0), shared)
    os.sched_setaffinity(0, drivers)
    report.update(daemon_cpus=pins, driver_cpus=drivers)
    return [["/usr/bin/taskset", "-c", str(pins[ns]), *cmd]
            for ns, cmd in zip((PAIR.server, PAIR.client), commands, strict=True)]


def check_threads(proc, cpu):
    found = 0
    for task in (proc / "task").iterdir():
        try:
            allowed = os.sched_getaffinity(int(task.name))
        except ProcessLookupError:
            continue  # a short-lived thread exited during enumeration
        require(allowed == {cpu}, "daemon thread outside its one-CPU limit")
        found += 1
    require(found > 0, "missing daemon threads")
    return found


def raw_sample(rows, inode):
    matches = [r for r in map(str.split, rows[1:]) if r[1].endswith(":0006") and r[9] == str(inode)]
    require(len(matches) == 1, "owned raw socket disappeared or became ambiguous")
    row = matches[0]
    return dict(rx_queue_bytes=int(row[4].split(":")[1], 16), drops=int(row[-1]))


@contextmanager
def watch_daemons(report, direction):
    """Sample every live thread and the exact same owned sockets, including under load."""
    done = Event()
    data = report.setdefault("daemon_samples", {})[direction] = []

    def read():
        sample = {"monotonic_ns": time.monotonic_ns()}
        for ns, sock in report["sockets"].items():
            proc = Path("/proc", str(sock["pid"]))
            threads = check_threads(proc, report["daemon_cpus"][ns])
            rows = (proc / "net/raw").read_text().splitlines()
            sample[ns] = dict(threads=threads, **raw_sample(rows, sock["raw_tcp"][0]))
            if data:
                require(sample[ns]["drops"] >= data[-1][ns]["drops"], "raw socket drops regressed")
        data.append(sample)

    def monitor():
        while not done.wait(.5):
            read()

    read()
    with ThreadPoolExecutor(max_workers=1) as pool:
        check = pool.submit(monitor)
        try:
            yield
        finally:
            done.set()
            check.result()
    read()
    require(len(data) >= 3, "missing in-transfer affinity check")


def configure(args, tmp):
    ctl, daemon = args.folder / "l2tunnelctl", args.folder / "l2tunneld"
    if args.mode == "common":
        matrix.CTL = ctl
        setup.common_credentials(ctl, tmp / "sec")
        plan = tmp / "plan.json"
        setup.common_plan(ctl, matrix.BASE_PLAN, plan, "raw-packet", MTU, MTU, args.fec,
                          swift_sources=args.sources)
        document = json.loads(plan.read_text())
        if args.adaptive_fec:
            document["runtime"]["swift_adaptive_fec"] = True
        credit = document["runtime"]["credit"]
        if args.credit_kib:
            credit.update(floor_bytes=args.credit_kib * 1024, floor_datagrams=args.credit_kib)
        if args.period_us:
            credit["period_micros"] = args.period_us
        plan.write_text(json.dumps(document))
        commands = setup.common_commands(daemon, PAIR, tmp, tmp / "sec", carrier="raw-packet",
                                         layer="tun", device_mtu=MTU, path_mtu=MTU, port=26450,
                                         tcp_raw_capsule=False)
        for side in ("raw_srv", "raw_cli"):
            path = tmp / (side + ".json")
            config = json.loads(path.read_text())
            config["packet"]["horizon_bytes"] = args.horizon_mib << 20
            path.write_text(json.dumps(config))
        return commands
    engine = "swift-arq" if args.fec == "off" else "swift-fec"
    commands = setup.hub_commands(ctl, daemon, PAIR, tmp, carrier="raw-packet", layer="tun",
                                  engine=engine, fec=args.fec, device_mtu=MTU, port=24700,
                                  tcp_raw_capsule=False, raw_mark=RAW_MARK, per_peer_tun=True)
    server, client = tmp / "hub-server.json", tmp / "client-bench.json"
    s, c = json.loads(server.read_text()), json.loads(client.read_text())
    require(s["raw_bind"] == c["remote"] == f"{PAIR.server_outer}:24700"
            and c["carrier"] == "raw-packet" and not s.get("tcp_bind"), "unexpected Hub profile")
    s.update(max_path_mtu=MTU)
    c.update(path_mtu=MTU, compression="none", tx_mux_channels=1, rx_mux_channels=1)
    server.write_text(json.dumps(s))
    client.write_text(json.dumps(c))
    commands[0].extend(["--control-socket", str(tmp / "hub.sock")])
    return commands


def negotiated(tmp, fec):
    events = []
    for line in (tmp / "cli.log").read_text(errors="replace").splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("event") in ("hub_connected", "hub_disconnected"):
            events.append(message)
    require(len(events) == 1 and events[0]["event"] == "hub_connected", "missing or changed Hub session")
    profile = events[0]["negotiated"]
    checks = dict(device_mtu=MTU, path_mtu=MTU, compression="None",
                  mode="SwiftArq" if fec == "off" else "SwiftFec",
                  rate_budget_bps=0, receive_rate_budget_bps=0, tx_mux_channels=1, rx_mux_channels=1,
                  lane_role="full-duplex")
    if fec != "off":
        numerator, denominator = map(int, fec.split("/"))
        checks.update(fec_numerator=numerator, fec_denominator=denominator)
    require(all(profile.get(k) == v for k, v in checks.items()), "Hub negotiation mismatch")
    return profile


def steer(ns, dev, cpu):
    """Set steering only on a freshly created, verified, private lab interface."""
    code = """
import os, sys
from pathlib import Path
ns, dev, cpu = sys.argv[1:]
if not os.path.samefile('/proc/self/ns/net', '/run/netns/' + ns):
    raise RuntimeError('wrong steering namespace')
root = Path('/sys/class/net')
expected = {'bm100-wire': {'lo', 'br0', 'rs', 'rc'}, 'bm100-srv': {'lo', 'tun0', 'hveth-s'},
            'bm100-cli': {'lo', 'tun0', 'hveth-c'}}
if {item.name for item in root.iterdir()} != expected[ns] or dev not in ('rs', 'rc', 'tun0'):
    raise RuntimeError('unexpected namespace devices')
path = root / dev / 'queues/rx-0/rps_cpus'
def read():
    return int(path.read_text().strip().replace(',', ''), 16)
if read() != 0:
    raise RuntimeError('expected a fresh queue')
group, bit = divmod(int(cpu), 32)
path.write_text(format(1 << bit, 'x') + ',00000000' * group + chr(10))
if read() != 1 << int(cpu):
    raise RuntimeError('steering readback failed')
"""
    stream._run(*stream.ns_cmd(ns, sys.executable, "-IBc", code, ns, dev, str(cpu)))


class BridgeTrial(stream.Trial):
    """Associate each direction with the post-bridge egress that imposes its loss."""

    def snapshot(self, egress):
        snapshot = super().snapshot({})
        for ns, spec in egress.items():
            raw = stream._run(*stream.ns_cmd(BRIDGE, "tc", "-s", "-j", "qdisc", "show",
                                              "dev", spec["interface"]))
            snapshot["egress"][ns] = stream.netem_sample(raw)
        return snapshot


def network(args, stack, report):
    if args.link == "pair":
        return stack.enter_context(PAIR.network(layer="tun", mtu=MTU, loss_pct=args.loss,
                                                one_way_delay_ms=30, queue_limit=QUEUE,
                                                tun_queue=1000, inner_prefix=30))
    # Model a separate WAN link. Move the cost of loss and delay off the
    # endpoint event loops. Pin only our own processes and new RX queues.
    cpus = sorted(os.sched_getaffinity(0))
    require(len(cpus) >= 8, "the separate-link lab needs at least eight allowed CPUs")
    report.update(link_cpus=cpus[:4], endpoint_cpus=cpus[4:])
    os.sched_setaffinity(0, cpus[4:])
    run = stream._run
    owned = {}
    for ns in (PAIR.server, PAIR.client, BRIDGE):
        run("ip", "netns", "add", ns)
        owned[ns] = (Path("/run/netns") / ns).stat()
        stack.callback(stream._remove_owned, ns, owned[ns])
        run("ip", "-n", ns, "link", "set", "lo", "up")
    ip = ["ip", "-n", BRIDGE]
    run(*ip, "link", "add", "br0", "type", "bridge")
    run(*ip, "link", "set", "br0", "up")
    egress = {}
    for ns, suffix, outer, inner, tx in (
        (PAIR.server, "s", PAIR.server_outer, PAIR.server_inner, "rc"),
        (PAIR.client, "c", PAIR.client_outer, PAIR.client_inner, "rs"),
    ):
        wire, dev = "r" + suffix, "hveth-" + suffix
        run(*ip, "link", "add", wire, "type", "veth", "peer", "name", dev, "netns", ns)
        run(*ip, "link", "set", wire, "master", "br0")
        run(*ip, "link", "set", wire, "mtu", str(MTU), "up")
        end = ["ip", "-n", ns]
        run(*end, "link", "set", dev, "mtu", str(MTU), "up")
        run(*end, "addr", "add", outer + "/24", "dev", dev)
        run(*end, "tuntap", "add", "dev", "tun0", "mode", "tun")
        run(*end, "addr", "add", inner + "/30", "dev", "tun0")
        run(*end, "link", "set", "tun0", "mtu", str(MTU), "txqueuelen", "1000", "up")
        egress[ns] = dict(interface=tx, loss_percent=args.loss, limit_packets=QUEUE)
    for i, dev in enumerate(("rs", "rc")):
        run(*stream.ns_cmd(BRIDGE, "tc", "qdisc", "add", "dev", dev, "root", "handle", "10:",
                           "netem", "delay", "30ms", "limit", str(QUEUE), "loss", f"{args.loss}%"))
        steer(BRIDGE, dev, cpus[i])
        steer((PAIR.server, PAIR.client)[i], "tun0", cpus[i + 2])
    return BridgeTrial(PAIR, stack, owned, None, args.loss, 30, egress=egress, tun_queue=1000)


def check_netem(queue, loss):
    opts = queue["options"]
    delay, random = opts["delay"], opts.get("loss-random", {})
    require(queue["kind"] == "netem" and queue["handle"] == "10:" and queue["root"]
            and opts["limit"] == QUEUE and not opts.get("ecn") and not opts.get("gap")
            and abs(delay["delay"] - 0.03) < 1e-6 and not delay.get("jitter")
            and not delay.get("correlation") and not random.get("correlation")
            and abs(random.get("loss", 0) - loss / 100) < 1e-6, "unexpected netem settings")


def read_link(trial, separate, loss):
    rows = {}
    for ns, dev in ((PAIR.server, "hveth-s"), (PAIR.client, "hveth-c")):
        info, = json.loads(stream._run("ip", "-n", ns, "-j", "-s", "link", "show", "dev", dev))
        require(info["mtu"] == MTU and info["qdisc"] == ("noqueue" if separate else "netem"),
                "unexpected outer MTU or queue")
        rows[ns] = {k: info[k] for k in ("mtu", "ifindex", "qdisc", "stats64")}
        raw = stream._run(*stream.ns_cmd(BRIDGE if separate else ns, "tc", "-j", "qdisc", "show",
                                           "dev", trial.egress[ns]["interface"]))
        queue, = json.loads(raw)
        check_netem(queue, loss)
        rows[ns]["netem"] = queue["options"]
    return rows


def observe(sample, streams):
    observations = sample["observations"]
    require(len(observations["devices"]) == 2 and all(
        dev["mtu"] == MTU for dev in observations["devices"].values()), "TUN MTU changed")
    tx, rx = observations["sender"], observations["receiver"]
    sent = {row["port"]: row["bytes"] for row in tx}
    received = {row["port"]: row["bytes"] for row in rx}
    require(len(sent) == len(tx) == len(rx) == streams and sent == received and
            min(sent.values()) > 0 and sum(sent.values()) == sample["bytes"], "TCP stream mismatch")
    eof = max(r["end_ns"] for r in rx)
    sample["drain_ms"] = (eof - max(r["end_ns"] for r in tx)) / 1e6
    # Keep the original receiver rate for comparisons with older labs.
    # Use the more conservative first send through last EOF for the target.
    elapsed = eof - min(r["start_ns"] for r in tx)
    require(elapsed > 0, "invalid elapsed time")
    sample.update(end_to_end_ns=elapsed, end_to_end_mbps=round(sample["bytes"] * 8000 / elapsed, 2))
    require(set(sample["netem_egress"]) == {PAIR.server, PAIR.client}, "missing netem direction")
    for row in sample["netem_egress"].values():
        attempted = row["packets"] + row["drops"]
        require(row["limit_packets"] == QUEUE and attempted > 0, "missing netem evidence")
        row["observed_drop_pct"] = 100 * row["drops"] / attempted


def failure_state(trial, tmp, common):
    """Best-effort local counters, with no unstructured service output."""
    state = {}
    for ns, child in trial.children:
        side = "srv" if ns == PAIR.server else "cli"
        row = state[side] = {"exit": child.poll()}
        try:
            with (tmp / (side + ".log")).open("rb") as log:
                log.seek(max(0, os.fstat(log.fileno()).st_size - 131072))
                events = []
                for line in log:
                    try:
                        data = json.loads(line)
                    except (ValueError, UnicodeError):
                        continue
                    if isinstance(data, dict):
                        labels = {k: v for k, v in data.items() if k in ("event", "reason")
                                  and isinstance(v, str) and re.fullmatch("[a-z][a-z0-9_]{1,48}", v)}
                        if data.get("event") == "secure_udp_common_terminal":
                            status = data.get("status")
                            stop = status.get("terminal") if isinstance(status, dict) else None
                            if stop in ("Cancelled", "ProxyRetired", "LeaseExpired", "PeerTimeout",
                                        "NativeStall", "PolicyTimeout", "Protocol", "CounterExhausted"):
                                labels["stop"] = stop
                            elif isinstance(stop, str) and re.fullmatch(r"Io\([A-Za-z]{1,32}\)", stop):
                                labels["stop"] = stop
                        if labels:
                            events.append(labels)
                row["events"] = events[-8:]
        except OSError:
            pass
        if common and row["exit"] is None:
            for group in ("swift.sender", "flow_control.session_credit"):
                try:
                    result = matrix.ctl(tmp / (side + ".sock"), "meters", "read", group)
                    entries = result.get("meters", {}).get("entries", [])
                    row[group] = {item["path"]: item["value"] for item in entries
                                  if item["path"].startswith(group + ".") and type(item["value"]) is int}
                except (OSError, ValueError, AttributeError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    row[group] = type(exc).__name__
    return state


def switch_loss(trial, separate, old, new):
    """Replace only the loss probability on this trial's own two netem queues."""
    read_link(trial, separate, old)
    for peer, settings in trial.egress.items():
        ns = BRIDGE if separate else peer
        stream._check_owned(ns, trial.owned[ns])
        stream._run(*stream.ns_cmd(ns, "tc", "qdisc", "change", "dev", settings["interface"],
                                   "root", "handle", "10:", "netem", "delay", "30ms",
                                   "limit", str(QUEUE), "loss", f"{new}%"))
    read_link(trial, separate, new)


def swift_state(args, tmp):
    if args.mode == "hub":
        status = json.loads(subprocess.check_output(
            [args.folder / "l2tunnelctl", "hub", "status", "--control-socket",
             tmp / "hub.sock", "--json"], timeout=5))
        require(len(status["active_sessions"]) == 1, "unexpected number of Hub sessions")
        return {"srv_swift": status["active_sessions"][0].get("swift_fec")}
    result = {}
    for side in ("cli", "srv"):
        reply = matrix.ctl(tmp / (side + ".sock"), "meters", "read", "swift.sender")
        require(reply.get("ok") is True and reply.get("cli_exit") == 0, "Swift readback failed")
        result[side + "_swift"] = reply
    return result


def measure_step(args, tmp, trial):
    """Keep the same inner TCP connections through clean, lossy and clean phases."""
    cancelled, start = Event(), time.monotonic()

    def change():
        changes = []
        for index, (old, new) in enumerate(((0, args.loss), (args.loss, 0)), start=1):
            if cancelled.wait(max(0, start + args.seconds * index / 3 - time.monotonic())):
                break
            event = swift_state(args, tmp)
            event.update(before=trial.snapshot(trial.egress), from_pct=old, to_pct=new)
            switch_loss(trial, args.link == "bridge", old, new)
            event["after"] = trial.snapshot(trial.egress)
            changes.append(event)
        return changes

    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(change)
        try:
            sample = trial.measure(args.direction, 29001, args.seconds, streams=args.streams,
                                   check_content=True)
        finally:
            cancelled.set()
        changes = job.result()
    require(len(changes) == 2, "incomplete loss schedule")
    first, last = changes
    obs = sample["observations"]
    require(all(row["start_ns"] < first["before"]["monotonic_ns"]
                and row["end_ns"] > last["after"]["monotonic_ns"]
                for side in ("sender", "receiver") for row in obs[side]),
            "each TCP connection must span both changes")
    for delta in sample["netem_egress"].values():
        delta["configured_loss_pct"] = None
    sample["loss_changes"] = changes
    sample["loss_phases"] = []
    for before, after, loss in ((sample["before"], first["before"], 0),
                                (first["after"], last["before"], args.loss),
                                (last["after"], sample["after"], 0)):
        egress = {k: dict(v, loss_percent=loss) for k, v in trial.egress.items()}
        delta = stream.netem_deltas(egress, before["egress"], after["egress"])
        sample["loss_phases"].append(dict(start_ns=before["monotonic_ns"], end_ns=after["monotonic_ns"],
                                          loss_pct=loss, netem_egress=delta))
    return sample


def finish_training(tmp, trial):
    """Only the lab example has an exit marker. Return counters, never the private workspace."""
    (tmp / "finish").touch(exist_ok=False)
    profiles = {}
    for ns, child in trial.children:
        require(child.wait(timeout=10) == 0, "training example did not exit normally")
        path = tmp / f"counter-{child.pid}.profraw"
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 32 << 20,
                "missing or oversized training profile")
        data = path.read_bytes()
        require(data.startswith(b"\x81rforpl\xff"), "unexpected LLVM profile format")
        profiles[ns] = base64.b64encode(zlib.compress(data, 1)).decode("ascii")
    require(set(profiles) == {PAIR.client, PAIR.server}, "expected both training profiles")
    return profiles


def run_trial(args, report):
    from contextlib import ExitStack

    with tempfile.TemporaryDirectory(dir="/run") as temp, ExitStack() as stack:
        tmp = Path(temp)
        link = argparse.Namespace(**vars(args))
        if args.step:
            link.loss = 0
        trial = network(link, stack, report)
        report["link_before"] = read_link(trial, args.link == "bridge", link.loss)
        report["phase"] = "setup"
        commands = configure(args, tmp)
        # Use the client CLI for plan generation and control on both ends.
        # Only the daemon changes for mixed-version interoperability tests.
        if args.server_daemon:
            require(commands[0][0] == str(args.folder / "l2tunneld"), "unexpected server command")
            commands[0][0] = str(args.server_daemon)
        commands = one_core_commands(commands, args.shared_core, report)
        start = time.monotonic()
        env = None
        if args.training:
            env = dict(os.environ, L2T_RAW_TRAINING_STOP=str(tmp / "finish"),
                       LLVM_PROFILE_FILE=str(tmp / "counter-%p.profraw"))
        trial.start_pair(tmp, *commands, delay=0.3, env=env)
        try:
            if args.mode == "common":
                sock = tmp / "cli.sock"
                connected, _ = matrix.wait_connected(sock, timeout_s=36)
                require(connected, "Common setup timeout")
                budget = matrix.ctl(sock, "tune", "budget", "--symmetric", "1000")
                require(budget.get("cli_exit") == 0 and budget.get("ok") is True, "budget negotiation failed")
                time.sleep(.2)
            else:
                report["ping_ms"] = PAIR.ping(wait=36, interval=.1)
                report["negotiated"] = negotiated(tmp, args.fec)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            report["setup_s"] = time.monotonic() - start
            report["failure_state"] = failure_state(trial, tmp, args.mode == "common")
            raise
        report["setup_s"] = time.monotonic() - start
        expected = report["binary_sha256"]
        report["sockets"] = live_raw(trial, args, expected)
        directions = ("upload", "download") if args.direction == "both" else (args.direction,)
        for index, direction in enumerate(directions):
            report["phase"] = direction
            try:
                with watch_daemons(report, direction):
                    if args.step:
                        sample = measure_step(args, tmp, trial)
                    else:
                        sample = trial.measure(direction, 29001 + index, args.seconds, streams=args.streams,
                                               check_content=True)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                if isinstance(error, stream.TransferError):
                    report["failed_observations"] = error.observations
                report["failure_state"] = failure_state(trial, tmp, args.mode == "common")
                raise
            report[direction] = sample
            ticks = report["daemon_samples"][direction]
            sample["raw_socket_drops"] = {ns: ticks[-1][ns]["drops"] - ticks[0][ns]["drops"]
                                          for ns in report["sockets"]}
            observe(sample, args.streams)
            start_ns = min(r["start_ns"] for r in sample["observations"]["sender"])
            end_ns = max(r["end_ns"] for r in sample["observations"]["receiver"])
            require(any(start_ns < tick["monotonic_ns"] < end_ns for tick in ticks),
                    "no affinity check overlapped the content transfer")
            require(live_raw(trial, args, expected) == report["sockets"], "raw socket replaced")
            if args.mode == "hub":
                require(negotiated(tmp, args.fec) == report["negotiated"], "Hub profile changed")
            sample.update(swift_state(args, tmp))
        report["link_after"] = read_link(trial, args.link == "bridge", link.loss)
        if args.training:
            report["phase"] = "training"
            report["_profiles"] = finish_training(tmp, trial)
        report["phase"] = "cleanup"


def worker(args):
    result = {"ok": False, "phase": "isolation"}
    try:
        private_tree(json.loads(args.worker))
        if args.training:
            # Discard one-shot CLI counters inside the private mount.
            os.environ["LLVM_PROFILE_FILE"] = "/run/control-%m.profraw"
        result.update(isolated=ns_ids(), binary_sha256=binaries(args))
        try:
            run_trial(args, result)
        finally:
            while True:
                try:
                    if os.waitpid(-1, os.WNOHANG)[0] == 0:
                        break
                except ChildProcessError:
                    break
            result["leftover_names"] = sorted(p.name for p in Path("/run/netns").iterdir())
            result["leftover_pids"] = sorted(int(p.name) for p in Path("/proc").iterdir()
                                              if p.name.isdigit() and p.name != "1")
            result["clean"] = not (result["leftover_names"] or result["leftover_pids"])
        result["ok"] = result["clean"]
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        # Do not copy daemon logs or config file contents out of the private mount.
        result["error"] = type(exc).__name__
        if type(exc) is ValueError:
            result["detail"] = str(exc)[:256]
    print(json.dumps(result, allow_nan=False))


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("common", "hub"), required=True)
    p.add_argument("--link", choices=("pair", "bridge"), default="pair",
                   help="pair has netem on the endpoints, bridge uses separate queues and RX CPUs")
    p.add_argument("--loss", choices=(0, 1, 15), type=int, default=15)
    p.add_argument("--seconds", type=int, choices=range(3, 46), default=12, metavar="3..45")
    p.add_argument("--streams", type=int, choices=(1, 4), default=4)
    p.add_argument("--shared-core", action="store_true",
                   help="pin both daemons to one logical CPU instead of one each")
    p.add_argument("--direction", choices=("both", "upload", "download"), default="both")
    p.add_argument("--fec", choices=("off", "1/8", "1/4", "1/3", "7/20", "3/8", "1/2"), default="1/3")
    p.add_argument("--step", action="store_true",
                   help="change loss from zero to --loss then back to zero during one transfer")
    p.add_argument("--adaptive-fec", action="store_true", help="enable Common repair adaptation")
    p.add_argument("--sources", type=int, choices=(512, 1024, 2048))
    p.add_argument("--horizon-mib", type=int, choices=range(1, 6))
    p.add_argument("--credit-kib", type=int, choices=(128, 1024, 2048, 4096))
    p.add_argument("--period-us", type=int, choices=(2000, 5000))
    p.add_argument("--folder", type=Path, default=ROOT / "target/release")
    p.add_argument("--server-daemon", type=Path,
                   help="use this l2tunneld executable on the server only, keeping the client CLI")
    p.add_argument("--training", action="store_true",
                   help="collect Linux x86-64 LLVM counters from the raw_pgo example, never a speed result")
    p.add_argument("--run", action="store_true")
    p.add_argument("--output", type=Path)
    p.add_argument("--worker", help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if args.step and (args.seconds < 12 or not args.loss or args.direction == "both"):
        p.error("--step needs one direction, nonzero loss and at least 12 seconds")
    if args.mode == "hub" and any((args.sources, args.horizon_mib, args.credit_kib,
                                   args.period_us, args.adaptive_fec)):
        p.error("the Common plan controls are inapplicable to Hub")
    if args.mode == "common" and args.horizon_mib is None:
        args.horizon_mib = 1
    if args.run and args.output is None:
        p.error("--run requires a fresh --output path")
    args.folder = args.folder.resolve()
    if args.server_daemon:
        if args.training:
            p.error("training requires the same instrumented binary on both endpoints")
        args.server_daemon = args.server_daemon.resolve()
    return args


def supervise(command):
    # Keep a clock outside the lab. A long pause here is a warning about
    # host scheduling, never permission to discard or retime a failed run.
    longest = 0
    end = last = time.monotonic_ns()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        while True:
            try:
                output, _ = proc.communicate(timeout=.1)
                break
            except subprocess.TimeoutExpired:
                pass
            finally:
                now = time.monotonic_ns()
                if now - last > longest:
                    longest, end = now - last, now
                last = now
    result = dict(ok=False, supervisor_exit=proc.returncode) if proc.returncode else json.loads(output)
    result["supervisor_clock"] = dict(requested_ns=100_000_000, max_interval_ns=longest, end_ns=end)
    return result


def main(argv):
    args = parse(argv)
    if args.worker:
        worker(args)
        return 0
    public = {k: v for k, v in vars(args).items()
              if k not in ("worker", "output", "run", "folder", "server_daemon")}
    public["server_override"] = args.server_daemon is not None
    public.update(carrier="raw-packet", device_mtu=MTU, path_mtu=MTU, content_check="sha256",
                  cpus_per_daemon=1,
                  delay_ms_per_direction=30, loss_pct_per_direction=[0, args.loss, 0] if args.step else args.loss,
                  queue_limit=QUEUE,
                  budget_mbps=1000 if args.mode == "common" else 0, rate_limit=None)
    if not args.run:
        print(json.dumps(public, indent=2))
        return 0
    require(not args.output.exists(), "output already exists")
    profiles = {ns: args.output.with_suffix(f".{ns}.profraw") for ns in (PAIR.server, PAIR.client)}
    if args.training:
        require(not any(p.exists() for p in profiles.values()), "training output already exists")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    expected, names = binaries(args), named()
    script = Path(__file__).resolve()
    command = ([] if os.geteuid() == 0 else ["sudo", "-n"]) + [
        "timeout", "-k", "3s", "250s", "unshare", "--net", "--mount", "--pid", "--fork",
        "--kill-child", "--mount-proc", "--propagation", "private",
        "/usr/bin/python3", "-IB", str(script), *argv, "--worker", json.dumps(ns_ids())]
    result = supervise(command)
    sources = [script, Path(matrix.__file__), Path(setup.__file__), Path(stream.__file__),
               Path(stream.throughput_probe.__file__), ROOT / "tools/benchmark_100_10_single_stream.py",
               matrix.BASE_PLAN]
    result.update(public, expected_sha256=expected, host_names_unchanged=names == named(),
                  source_sha256={str(s.relative_to(ROOT)): digest(s) for s in sources})
    result["ok"] &= (result["host_names_unchanged"] and result.get("binary_sha256") == expected
                     and binaries(args) == expected)
    # Only the unprivileged supervisor writes to the caller's filesystem.
    data = result.pop("_profiles", {})
    if args.training and result["ok"]:
        require(data.keys() == profiles.keys(), "incomplete training profiles")
        for ns, path in profiles.items():
            with path.open("xb") as file:
                file.write(zlib.decompress(base64.b64decode(data[ns], validate=True)))
        result["training_sha256"] = {path.name: digest(path) for path in profiles.values()}
    with args.output.open("x") as output:
        json.dump(result, output, allow_nan=False, indent=2)
        output.write("\n")
    print(args.output, result["ok"], {d: result[d].get("end_to_end_mbps")
                                      for d in ("upload", "download") if d in result},
          result.get("phase"), result.get("error", ""), result.get("detail", ""))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
