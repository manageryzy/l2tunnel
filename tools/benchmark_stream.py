"""Single TCP stream measurement for the isolated Hub and Common Linux labs."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import time


if __package__:
    from . import common_native_netem_seed as netem
else:
    import common_native_netem_seed as netem


def ns_cmd(namespace: str, *args: str) -> list[str]:
    return ["ip", "netns", "exec", namespace, *args]


def _run(*args: str) -> str:
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, timeout=30).stdout


def _remove_owned(name: str, original: os.stat_result) -> None:
    path = Path("/run/netns") / name
    if not os.path.samestat(original, path.stat()):
        raise RuntimeError(f"namespace {name} was replaced during the benchmark")
    _run("ip", "netns", "delete", name)


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@dataclass(frozen=True)
class Pair:
    server: str
    client: str
    server_outer: str
    client_outer: str
    server_inner: str
    client_inner: str

    @contextmanager
    def network(self, *, layer: str, mtu: int, loss_pct: float, one_way_delay_ms: float,
                rates: tuple[float, float] | None = None, seed: int | None = None):
        """Create both veth ends inside owned namespaces. Never pre-delete a name."""
        if seed is not None:
            netem.directional_seeds(seed)
            if one_way_delay_ms not in (0, 35) or not 0 < loss_pct <= 100 or int(loss_pct) != loss_pct:
                raise ValueError("seeded labs require integer loss and zero or 35 ms one-way delay")
        with ExitStack() as stack:
            owned = {}
            for name in (self.server, self.client):
                _run("ip", "netns", "add", name)
                owned[name] = (Path("/run/netns") / name).stat()
                stack.callback(_remove_owned, name, owned[name])
            _run("ip", "-n", self.server, "link", "add", "hveth-s", "type", "veth",
                 "peer", "name", "hveth-c", "netns", self.client)
            for index, (ns, dev, outer, inner) in enumerate((
                (self.server, "hveth-s", self.server_outer, self.server_inner),
                (self.client, "hveth-c", self.client_outer, self.client_inner),
            )):
                ip = ("ip", "-n", ns)
                _run(*ip, "link", "set", "lo", "up")
                if seed is not None:
                    # Keep outer IPv6 discovery and ARP out of the seeded stream.
                    _run(*ip, "link", "set", dev, "addrgenmode", "none")
                    peer, peer_dev, remote = ((self.client, "hveth-c", self.client_outer)
                                              if index == 0 else (self.server, "hveth-s", self.server_outer))
                    link, = json.loads(_run("ip", "-n", peer, "-j", "link", "show", "dev", peer_dev))
                    _run(*ip, "neigh", "add", remote, "lladdr", link["address"], "dev", dev, "nud", "permanent")
                _run(*ip, "addr", "add", f"{outer}/24", "dev", dev)
                _run(*ip, "link", "set", dev, "mtu", "1500",
                     *(["txqueuelen", "10000"] if rates else []), "up")
                _run(*ip, "tuntap", "add", "dev", "tun0", "mode", layer)
                _run(*ip, "addr", "add", f"{inner}/24", "dev", "tun0")
                _run(*ip, "link", "set", "tun0", "mtu", str(mtu),
                     *(["txqueuelen", "4000"] if rates else []), "up")
                if rates or loss_pct or one_way_delay_ms:
                    options = []
                    if one_way_delay_ms:
                        options.extend(["delay", f"{one_way_delay_ms:.1f}ms"])
                    if rates:
                        options.extend(["rate", f"{rates[index]:.1f}mbit", "limit", "40000"])
                    if loss_pct:
                        options.extend(["loss", f"{loss_pct:.2f}%"])
                    _run(*ns_cmd(ns, "tc", "qdisc", "add", "dev", dev, "root", "handle", "10:", "netem", *options))
            trial = Trial(self, stack, owned, seed, loss_pct, one_way_delay_ms)
            if seed is not None:
                trial.reset_loss()
            yield trial

    def ping(self, *, wait: float, interval: float) -> float | None:
        cmd = ns_cmd(self.client, "ping", "-n")
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if subprocess.run([*cmd, "-c", "1", "-W", "1", self.server_inner],
                              capture_output=True, timeout=4).returncode == 0:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("tunnel not ready (ping failed)")
        result = subprocess.run([*cmd, "-c", "5", "-i", str(interval), "-W", "2", self.server_inner],
                                capture_output=True, text=True, timeout=10)
        match = re.search(r"min/avg/max/mdev = [\d.]+/([\d.]+)/", result.stdout)
        return float(match.group(1)) if match else None

    def measure(self, direction: str, port: int, duration: float) -> dict:
        """One listener and one connector. Both must finish the same byte stream."""
        if direction not in ("upload", "download") or not math.isfinite(duration) or duration <= 0:
            raise ValueError("invalid direction or duration")
        worker = (sys.executable, str(Path(__file__).resolve()), direction, self.server_inner,
                  str(port), str(duration))
        with ExitStack() as stack:
            server = stack.enter_context(subprocess.Popen(
                ns_cmd(self.server, *worker, "server"), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True))
            stack.callback(stop, server)
            if not select.select([server.stdout], [], [], 5)[0] or server.stdout.readline() != "ready\n":
                raise RuntimeError("TCP meter failed to listen")
            client = subprocess.run(ns_cmd(self.client, *worker, "client"),
                                    capture_output=True, text=True, timeout=duration + 25)
            if client.returncode:
                raise RuntimeError(f"client TCP meter exited {client.returncode}: {client.stderr[-240:]}")
            output, error = server.communicate(timeout=15)
            if server.returncode:
                raise RuntimeError(f"server TCP meter exited {server.returncode}: {error[-240:]}")
            tx, rx = (client.stdout, output) if direction == "upload" else (output, client.stdout)
            return verify_transfer(json.loads(tx), json.loads(rx))


class Trial:
    """Own the two daemons and record seeded phase boundaries on the same pair."""

    def __init__(self, pair, stack, owned, seed, loss_pct, delay_ms):
        self.pair, self.stack, self.owned = pair, stack, owned
        self.seed, self.loss_pct, self.delay_ms = seed, loss_pct, delay_ms
        self.children = []

    def start(self, namespace: str, args: list[str], log: Path) -> None:
        with log.open("w") as output:
            process = subprocess.Popen(ns_cmd(namespace, *args), stdout=output, stderr=subprocess.STDOUT)
        self.stack.callback(stop, process)
        self.children.append((namespace, process))

    def reset_loss(self) -> dict:
        """Read back the kernel RNG state before each stream, independently of setup traffic."""
        helper = Path(__file__).resolve().with_name("common_native_netem_seed.py")
        seeds = {}
        schedule = netem.directional_seeds(self.seed)
        for ns, seed in ((self.pair.client, schedule["a"]), (self.pair.server, schedule["b"])):
            inode = self.owned[ns].st_ino
            record = json.loads(_run(*ns_cmd(ns, sys.executable, str(helper), ns, str(seed),
                                            "--stream-inode", str(inode), "--loss-percent", str(int(self.loss_pct)),
                                            "--delay-ms", str(int(self.delay_ms)))))
            if (record["namespace"], record["namespace_inode"], record["seed"]) != (ns, inode, seed):
                raise ValueError("netem identity or seed mismatch")
            seeds[ns] = record
        return seeds

    def snapshot(self, seeds: dict) -> dict:
        if __package__:
            from .common_native_observe import cpu_snapshot
        else:
            from common_native_observe import cpu_snapshot

        queues = {}
        for ns, record in seeds.items():
            raw = _run(*ns_cmd(ns, "tc", "-s", "-j", "qdisc", "show", "dev", record["interface"]))
            row, = json.loads(raw)
            if (row.get("kind"), row.get("handle"), row.get("root")) != ("netem", "10:", True):
                raise ValueError("unexpected stream qdisc")
            queues[ns] = {k: row[k] for k in ("bytes", "packets", "drops", "overlimits", "requeues", "backlog", "qlen")}
        cpu = cpu_snapshot(self.children)
        if len(cpu["processes"]) != 2:
            raise RuntimeError("missing benchmark daemon")
        return {"processes": cpu["processes"], "clock_ticks_per_second": cpu["clock_ticks_per_second"],
                "monotonic_ns": cpu["end_ns"], "egress": queues}

    def measure(self, direction, port, duration):
        if self.seed is None:
            return self.pair.measure(direction, port, duration)
        seeds = self.reset_loss()
        before = self.snapshot(seeds)
        sample = self.pair.measure(direction, port, duration)
        after = self.snapshot(seeds)
        sample.update(netem_seeds=seeds, before=before, after=after,
                      cpu_seconds_per_gb=cpu_cost(before, after, sample["bytes"]))
        return sample


def cpu_cost(before: dict, after: dict, count: int) -> dict:
    """Both daemon lifetimes must span the same transfer, including setup and drain."""
    ticks = before["clock_ticks_per_second"]
    if (ticks <= 0 or after["clock_ticks_per_second"] != ticks or count <= 0
            or after["monotonic_ns"] <= before["monotonic_ns"]):
        raise ValueError("invalid CPU observation interval or units")
    costs = {}
    for start, end in zip(before["processes"], after["processes"], strict=True):
        label = start["label"]
        if (label in costs or any(start[k] != end[k] for k in ("label", "pid", "start_ticks"))):
            raise ValueError("benchmark daemon identity changed")
        user = end["user_ticks"] - start["user_ticks"]
        kernel = end["kernel_ticks"] - start["kernel_ticks"]
        if user < 0 or kernel < 0:
            raise ValueError("benchmark CPU counter regressed")
        costs[label] = {"user": user * 1e9 / (ticks * count), "kernel": kernel * 1e9 / (ticks * count)}
    if len(costs) != 2 or len({p["pid"] for p in before["processes"]}) != 2:
        raise ValueError("expected two distinct benchmark daemons")
    return costs


def verify_transfer(sent: int, received: dict) -> dict:
    count, elapsed = received["bytes"], received["elapsed_ns"]
    if type(sent) is not int or type(count) is not int or sent <= 0 or sent != count:
        raise ValueError(f"TCP byte count mismatch or empty transfer: sent {sent}, received {count}")
    if type(elapsed) is not int or elapsed <= 0:
        raise ValueError("invalid TCP measurement interval")
    return {"bytes": count, "elapsed_ns": elapsed, "mbps": round(count * 8000 / elapsed, 2)}


def _worker(direction: str, host: str, port: int, duration: float, server: bool):
    with ExitStack() as stack:
        if server:
            listener = stack.enter_context(socket.create_server((host, port), backlog=1))
            listener.settimeout(15)
            print("ready", flush=True)
            connection, _ = listener.accept()
        else:
            connection = socket.create_connection((host, port), timeout=15)
        stream = stack.enter_context(connection)
        stream.settimeout(duration + 15)
        total = 0
        if server == (direction == "download"):
            payload = (b"B" if server else b"A") * 65536
            deadline = time.monotonic() + duration
            while time.monotonic() < deadline:
                stream.sendall(payload)
                total += len(payload)
            stream.shutdown(socket.SHUT_WR)
            return total
        start_ns = None
        while data := stream.recv(65536):
            if start_ns is None:
                start_ns = time.monotonic_ns()
            total += len(data)
        return {"bytes": total, "elapsed_ns": time.monotonic_ns() - start_ns if start_ns else 0}


if __name__ == "__main__":
    _, direction, host, port, duration, role = sys.argv
    print(json.dumps(_worker(direction, host, int(port), float(duration), role == "server")))
