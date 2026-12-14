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
                rates: tuple[float, float] | None = None):
        """Create both veth ends inside owned namespaces. Never pre-delete a name."""
        with ExitStack() as stack:
            for name in (self.server, self.client):
                _run("ip", "netns", "add", name)
                stack.callback(_remove_owned, name, (Path("/run/netns") / name).stat())
            _run("ip", "-n", self.server, "link", "add", "hveth-s", "type", "veth",
                 "peer", "name", "hveth-c", "netns", self.client)
            for index, (ns, dev, outer, inner) in enumerate((
                (self.server, "hveth-s", self.server_outer, self.server_inner),
                (self.client, "hveth-c", self.client_outer, self.client_inner),
            )):
                ip = ("ip", "-n", ns)
                _run(*ip, "link", "set", "lo", "up")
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
                    _run(*ns_cmd(ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", *options))
            yield stack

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


def start(stack: ExitStack, namespace: str, args: list[str], log: Path) -> subprocess.Popen:
    with log.open("w") as output:
        process = subprocess.Popen(ns_cmd(namespace, *args), stdout=output, stderr=subprocess.STDOUT)
    stack.callback(stop, process)
    return process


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
