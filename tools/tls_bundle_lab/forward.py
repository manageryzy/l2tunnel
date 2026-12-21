"""Exercise two real Hub TLS sessions in three disposable netns via forward.sh."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
from time import monotonic, sleep

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab import forward_audit, forward_config, forward_path, run
else:
    from . import forward_audit, forward_config, forward_path, run

INNER = ("192.168.219.1", "192.168.219.2", "192.168.219.3")
NODES = ("hub", "origin", "dest")
require = run.require


def add_node(stack, ids):
    child = sp.Popen(["unshare", "-n", "sleep", "85"])
    stack.callback(run.stop, child)
    for _ in range(500):
        ns = os.readlink(f"/proc/{child.pid}/ns/net")
        if ns not in ids:
            ids.append(ns)
            return ["nsenter", "-t", str(child.pid), "-n"]
        sleep(0.01)
    raise RuntimeError("client namespace missing")


def network(stack, row):
    # Require a fresh network and PID namespace before invoking ip or setns.
    require(
        os.getpid() == 1
        and os.geteuid() == 0
        and {name for _, name in socket.if_nameindex()} == {"lo"},
        "start through forward.sh",
    )
    ids = row["namespace_ids"] = [os.readlink("/proc/1/ns/net")]
    prefixes = [[], add_node(stack, ids), add_node(stack, ids)]
    for i, pre in enumerate(prefixes):
        for line in (
            "ip link set lo up",
            "ip tuntap add dev tun0 mode tun",
            f"ip address add {INNER[i]}/29 dev tun0",
            f"ip link set tun0 mtu {row['mtu']} up",
        ):
            run.cmd(pre + line.split())
        if not i:
            continue
        run.cmd(f"ip link add hub{i} type veth peer name edge".split())
        run.cmd(f"ip link set edge netns {pre[2]}".split())
        for cmd, dev, host in (([], f"hub{i}", 2), (pre, "edge", 1)):
            for line in (
                f"ip addr add 198.19.{250 + i}.{host}/30 dev {dev}",
                f"ip link set {dev} up",
                f"ethtool -K {dev} tso off gso off gro off",
                f"tc qdisc add dev {dev} root netem delay 30ms limit 1000 rate 100mbit",
            ):
                run.cmd(cmd + line.split())
    # Userspace hairpin is the only path between the two inner addresses.
    require(
        Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "0",
        "kernel routing enabled",
    )
    return prefixes


def log(directory, node):
    return (directory / f"{node}.log").read_text(errors="replace")


def slots(directory, node):
    return {
        int(i): (int(gen), int(port))
        for i, gen, port in re.findall(
            r"(?m)^BOND_MAP (\d+) (\d+) (\d+) 11962$", log(directory, node)
        )
    }


def start(stack, row, directory, binaries, prefixes):
    ctl, daemon = (binaries / name for name in ("l2tunnelctl", "l2tunneld"))
    row.update(ctl=run.digest(ctl), daemon=run.digest(daemon))
    profiles = forward_config.configure(directory, ctl, row["lanes"], row["mtu"])
    members = {p["name"]: p["id"] for p in json.loads(profiles[0].read_text())["peers"]}
    row.update(source_peer=members["origin"], target_peer=members["dest"])
    env = dict(run.env, LAB_BOND_METRICS="1")
    if row["witness"]:
        env.update(
            LAB_FORWARD_CHALLENGE=str(row["challenge"]),
            LAB_FORWARD_SOURCE=INNER[1],
            LAB_FORWARD_DEST=INNER[2],
        )
    if row["refuse"]:
        env["LAB_FORWARD_REFUSE"] = str(row["marker"])
    jobs = []
    for i, (role, pre, config) in enumerate(zip(NODES, prefixes, profiles)):
        command = [
            daemon,
            "hub-connect" if i else "hub-serve",
            "--config",
            config,
            "--control-socket",
            directory / f"sock{i}",
        ]
        out = stack.enter_context((directory / f"{role}.journal").open("w"))
        err = stack.enter_context((directory / f"{role}.log").open("w"))
        job = sp.Popen(pre + command, env=env, stdout=out, stderr=err)
        stack.callback(run.stop, job)
        jobs.append(job)
        if not i:
            sleep(0.4)
    for _ in range(100):
        for name, proc in zip(NODES, jobs):
            require(proc.poll() is None, f"{name} exited during connection")
        if all(len(slots(directory, node)) == row["lanes"] for node in NODES[1:]):
            break
        sleep(0.08)
    else:
        raise RuntimeError("incomplete initial lane set")
    return jobs


def endpoints(stack, prefixes, port, kind):
    socks = []
    for i in (1, 2):
        with (
            open("/proc/1/ns/net", "rb") as home,
            open(f"/proc/{prefixes[i][2]}/ns/net", "rb") as child,
        ):
            os.setns(child.fileno(), os.CLONE_NEWNET)
            try:
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)
        sock.settimeout(3)
        sock.bind((INNER[i], port))
        socks.append(sock)
    left, right = socks
    if kind == socket.SOCK_STREAM:
        right.listen(1)
        left.connect(right.getsockname())
        right = stack.enter_context(right.accept()[0])
        left.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        left.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, 32768)
    else:
        left.connect(right.getsockname())
        right.connect(left.getsockname())
    return left, right


def warmed(left, right, count):
    for idx in range(count):
        packet = b"pre" + idx.to_bytes(4, "big")
        left.sendall(packet)
        require(right.recv(128) == packet, "bad warmup")
        right.sendall(packet)
        require(left.recv(128) == packet, "bad reverse warmup")


class Cut:
    def __init__(self, directory, prefixes, row):
        self.row = row
        self.dir = directory
        self.up = row["leg"] == "up"
        self.node = "origin" if self.up else "dest"
        self.pre = [] if self.up else prefixes[2]
        self.base = monotonic()

    def now(self):
        return monotonic() - self.base

    def install(self):
        row = self.row
        mapping = slots(self.dir, self.node)
        require(
            {k: v[0] for k, v in mapping.items()}
            == {k: int(k != 0) for k in range(row["lanes"])},
            "slot replaced before cut",
        )
        gen, port = mapping[row["slot"]]
        row.update(cut_port=port, generation=gen)
        base = (
            "-i hub1 -p tcp --dport 11962"
            if self.up
            else "-i edge -p tcp --sport 11962"
        )
        # Block every new connection for this leg as well as the original
        # victim. The other client's link and healthy tuples remain intact.
        match = "--sport" if self.up else "--dport"
        self.rules = [
            f"INPUT {base} --tcp-flags SYN SYN -j DROP".split(),
            f"INPUT {base} {match} {port} -j DROP".split(),
        ]
        for rule in self.rules:
            run.cmd(self.pre + ["iptables", "-I", *rule])
        row["cut"] = self.now()
        if row["witness"]:
            forward_path.snapshot(self.dir, row, "cut")

    def remove(self):
        lines = run.cmd(self.pre + "iptables -nvxL INPUT".split()).splitlines()
        matches = [int(line.split()[0]) for line in lines if " DROP " in line]
        require(len(matches) == 2, "unexpected rule count")
        if self.row["witness"]:
            forward_path.snapshot(self.dir, self.row, "hold")
        self.row["removing"] = self.now()
        for rule in reversed(self.rules):
            run.cmd(self.pre + ["iptables", "-D", *rule])
        self.row.update(blocked=matches[0], blocked_syn=matches[1], restored=self.now())


def path_packets(cut, left, right, phase):
    row = cut.row
    times = row[phase + "_reads"] = []
    for idx in forward_path.indices(row["lanes"], phase):
        packet = row["challenge"].to_bytes(8, "big") + idx.to_bytes(8, "big")
        sent = cut.now()
        left.sendall(packet)
        require(right.recv(128) == packet, "unexpected application probe")
        times.append([idx, sent, cut.now()])


def quiet_tail(cut, left, right):
    row = cut.row
    marker = row["challenge"].to_bytes(8, "big") + row["marker"].to_bytes(8, "big")
    if row["witness"]:
        path_packets(cut, left, right, "before")
        sleep(0.1)
    cut.install()
    row.update(sent=cut.now(), deliveries=0, received=None, wrong=0)
    left.sendall(marker)
    while True:
        now = cut.now()
        if "restored" not in row and now >= row["cut"] + row["seconds"]:
            cut.remove()
        if "restored" in row and now >= row["restored"] + (
            1.8 if row["witness"] else 3
        ):
            break
        if select.select([right], [], [], 0.005)[0]:
            data = right.recv(128)
            if data == marker:
                row["deliveries"] += 1
                if row["received"] is None:
                    row["received"] = cut.now()
            else:
                row["wrong"] += 1
    if row["witness"]:
        row["post_full"] = forward_audit.event_counts(cut.dir)
        path_packets(cut, left, right, "after")
        sleep(0.15)
        events = row["path_evidence"] = forward_audit.capture(cut.dir)
        row["forward_proof"] = forward_audit.evaluate_evidence(
            forward_path.view(events, row["marker"]), row
        )
    require(row["deliveries"] == 1 and not row["wrong"], "quiet tail integrity")
    require(
        row["received"] < min(row["removing"], row["sent"] + 0.5),
        "quiet tail missed its deadline",
    )
    if row["witness"]:
        require(
            row["forward_proof"]["status"] in ("verified", "nonvictim"),
            "incomplete forwarding evidence",
        )
        try:
            row["paths"] = forward_path.check(row)
        except forward_audit.ERRORS as exc:
            raise RuntimeError(f"route validation: {exc}") from exc


def stream(cut, left, right, tx, rx):
    """One persistent TCP transfer and 20 Hz numbered UDP on the same route."""
    row = cut.row
    for sock in (left, right, tx, rx):
        sock.setblocking(False)
    sent, received = hashlib.sha256(), hashlib.sha256()
    # Random stream blocks and UDP indices carry independent ordering checks.
    payload = memoryview(b"")
    total = got = probes = 0
    arrival = []
    sparse = []
    origin = cut.now()
    next_probe = origin
    end = None
    overhead = 0.0
    last = origin
    while True:
        now = cut.now()
        overhead = max(overhead, now - last)
        last = now
        if "cut" not in row and now >= origin + 1.5:
            require(
                len(arrival) >= 10 and len(sparse) >= 10, "insufficient stream warmup"
            )
            cut.install()
        if (
            "cut" in row
            and "restored" not in row
            and now >= row["cut"] + row["seconds"]
        ):
            cut.remove()
            end = row["restored"] + 3
        sending = end is None or now < end
        if sending and now >= next_probe:
            left.sendall(probes.to_bytes(8, "big"))
            probes += 1
            next_probe = now + 0.05
        if sending and not payload and total < (now - origin) * 1_000_000:
            payload = memoryview(os.urandom(8192))
        reads, writes, _ = select.select(
            [right, rx], [tx] if payload else [], [], 0.002
        )
        if tx in writes:
            n = tx.send(payload)
            sent.update(payload[:n])
            total += n
            payload = payload[n:]
        if rx in reads:
            chunk = rx.recv(65536)
            require(chunk, "existing TCP reached EOF")
            received.update(chunk)
            got += len(chunk)
            arrival.append(cut.now())
        if right in reads:
            require(
                right.recv(128) == len(sparse).to_bytes(8, "big"),
                "UDP loss, reordering or duplicate",
            )
            sparse.append(cut.now())
        if (
            end
            and now > end + 0.3
            and not payload
            and total == got
            and len(sparse) == probes
        ):
            break
        require(end is None or now < end + 3, "traffic failed to drain")
    row.update(
        sent_bytes=total,
        received_bytes=got,
        sent_sha256=sent.hexdigest(),
        received_sha256=received.hexdigest(),
        probes=probes,
        probe_rx=len(sparse),
        loop_ms=overhead * 1000,
    )
    require(total == got and sent.digest() == received.digest(), "TCP data mismatch")
    for name, times in (("tcp", arrival), ("udp", sparse)):
        pairs = list(zip(times, times[1:]))
        row[name + "_gap_ms"] = max(b - a for a, b in pairs) * 1000
        row[name + "_cut_ms"] = next(
            (b - a) * 1000 for a, b in pairs if a < row["cut"] <= b
        )
        require(
            any(row["cut"] < t < row["removing"] for t in times),
            "no progress during cut",
        )
    require(max(row["tcp_gap_ms"], row["udp_gap_ms"]) < 500, "inter-delivery gap")


def process_trial(o, row, stack, directory):
    prefixes = network(stack, row)
    jobs = start(stack, row, directory, o.bin, prefixes)
    left, right = endpoints(stack, prefixes, 5112, socket.SOCK_DGRAM)
    warmed(left, right, o.warm)
    sleep(0.15)
    cut = Cut(directory, prefixes, row)
    if o.stream:
        tx, rx = endpoints(stack, prefixes, 5111, socket.SOCK_STREAM)
        stream(cut, left, right, tx, rx)
    else:
        quiet_tail(cut, left, right)
    require(row["blocked"] > 0, "selected outer tuple never matched")
    require(all(job.poll() is None for job in jobs), "unexpected daemon exit")
    row["parent_counts"] = counts = []
    for role in NODES:
        events = log(directory, role)
        journal = (directory / f"{role}.journal").read_text(errors="replace")
        counts.append(len(re.findall(r"(?m)^BOND_MAP 0 0 ", events)))
        require("hub_disconnected" not in events + journal, f"{role} disconnected")
    require(counts == [2, 1, 1], "unexpected parent generation")
    require(
        slots(directory, cut.node)[o.slot][0] > row["generation"]
        or row["seconds"] == 0.5,
        "missing rejoin",
    )
    # The first datagram after a quiet tail is sent only after the duplicate
    # observation period and the per-record proof have both ended.
    left.settimeout(2)
    right.settimeout(2)
    warmed(left, right, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--lanes", type=int, required=True, choices=[2, 4])
    parser.add_argument("--leg", required=True, choices=["up", "down"])
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--seconds", type=float, choices=[0.5, 3, 15], default=3)
    parser.add_argument("--warm", type=int, choices=range(1, 13), default=4)
    parser.add_argument("--mtu", type=int, choices=[1500, 8192], default=1500)
    g = parser.add_mutually_exclusive_group()
    g.add_argument("--stream", action="store_true")
    g.add_argument("--witness", action="store_true")
    parser.add_argument(
        "--refuse",
        action="store_true",
        help="private witness only, refuse the challenge once before native write",
    )
    o = parser.parse_args()
    if o.refuse and not o.witness:
        parser.error("--refuse needs --witness")
    if not 0 <= o.slot < o.lanes:
        parser.error("slot outside negotiated width")
    o.bin = o.bin.resolve(strict=True)
    row = {k: v for k, v in vars(o).items() if k != "bin"}
    row.update(
        challenge=int.from_bytes(os.urandom(8), "big"), marker=o.warm + 1, ok=False
    )
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="fwd-") as tmp, ExitStack() as stack:
        directory = Path(tmp)
        os.chdir(directory)
        try:
            process_trial(o, row, stack, directory)
            row["ok"] = True
        except (RuntimeError, OSError, sp.SubprocessError, ValueError) as exc:
            # Never include profile contents, daemon logs or private keys.
            row["error"] = (
                str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            )
    print(json.dumps(row))
    return 0 if row["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
