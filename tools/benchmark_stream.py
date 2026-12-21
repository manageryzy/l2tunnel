"""TCP stream measurements for the isolated Hub and Common Linux labs."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import threading
import time


if __package__:
    from . import common_native_netem_seed as netem, throughput_probe
else:
    import common_native_netem_seed as netem
    import throughput_probe


def loss_pair(loss_pct: float | tuple[float, float], delay_ms: float, seed: int | None) -> tuple[float, float]:
    """Return server and client egress loss, in the same order as link rates."""
    losses = loss_pct if isinstance(loss_pct, tuple) else (loss_pct, loss_pct)
    if len(losses) != 2 or any(not 0 <= value <= 100 for value in losses):
        raise ValueError("loss must be between 0 and 100 percent in both directions")
    if not math.isfinite(delay_ms) or delay_ms < 0:
        raise ValueError("delay must be finite and nonnegative")
    if seed is not None:
        netem.directional_seeds(seed)
        if delay_ms not in (0, 35) or not any(losses) or any(int(value) != value for value in losses):
            raise ValueError("seeded labs require integer percentages, loss on at least one link and 0 or 35 ms delay")
    return losses


def ns_cmd(namespace: str, *args: str) -> list[str]:
    return ["ip", "netns", "exec", namespace, *args]


def _run(*args: str) -> str:
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, timeout=30).stdout


def _check_owned(name: str, original: os.stat_result) -> None:
    path = Path("/run/netns") / name
    if not os.path.samestat(original, path.stat()):
        raise RuntimeError(f"namespace {name} was replaced during the benchmark")


def _remove_owned(name: str, original: os.stat_result) -> None:
    _check_owned(name, original)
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
    def network(self, *, layer: str, mtu: int, loss_pct: float | tuple[float, float],
                one_way_delay_ms: float,
                rates: tuple[float, float] | None = None, seed: int | None = None,
                inner_prefix: int = 24, tun_queue: int | None = None, queue_limit: int | None = None):
        """Create both veth ends inside owned namespaces. Never pre-delete a name."""
        losses = loss_pair(loss_pct, one_way_delay_ms, seed)
        if queue_limit is not None and (
            type(queue_limit) is not int or queue_limit not in (1000, 40000) or rates is not None
            or not (one_way_delay_ms or any(losses))
        ):
            raise ValueError("queue limit requires an impaired, unshaped link and 1000 or 40000 packets")
        with ExitStack() as stack:
            owned = {}
            for name in (self.server, self.client):
                _run("ip", "netns", "add", name)
                owned[name] = (Path("/run/netns") / name).stat()
                stack.callback(_remove_owned, name, owned[name])
            _run("ip", "-n", self.server, "link", "add", "hveth-s", "type", "veth",
                 "peer", "name", "hveth-c", "netns", self.client)
            egress = {}
            if rates and tun_queue is None:
                tun_queue = 4000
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
                _run(*ip, "addr", "add", f"{inner}/{inner_prefix}", "dev", "tun0")
                _run(*ip, "link", "set", "tun0", "mtu", str(mtu),
                     *(["txqueuelen", str(tun_queue)] if tun_queue is not None else []), "up")
                loss = losses[index]
                if rates or loss or one_way_delay_ms or seed is not None:
                    options = []
                    if one_way_delay_ms:
                        options.extend(["delay", f"{one_way_delay_ms:.1f}ms"])
                    if rates:
                        options.extend(["rate", f"{rates[index]:.1f}mbit", "limit", "40000"])
                    elif queue_limit is not None:
                        options.extend(["limit", str(queue_limit)])
                    if loss:
                        options.extend(["loss", f"{loss:.2f}%"])
                    _run(*ns_cmd(ns, "tc", "qdisc", "add", "dev", dev, "root", "handle", "10:", "netem", *options))
                    egress[ns] = {"interface": dev, "loss_percent": loss}
                    if queue_limit is not None:
                        egress[ns]["limit_packets"] = queue_limit
            trial = Trial(self, stack, owned, seed, loss_pct, one_way_delay_ms, egress=egress,
                          tun_queue=tun_queue)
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

    def measure(self, direction: str, port: int, duration: float, *, streams: int = 1,
                check_content: bool = False) -> dict:
        """Wait for a ready listener, then verify every flow at both endpoints."""
        _validate(direction, duration, streams)
        worker = (sys.executable, str(Path(__file__).resolve()), direction, self.server_inner,
                  str(port), str(duration), str(streams))
        if check_content:
            worker += ("--check-content",)
        with ExitStack() as stack:
            server = stack.enter_context(subprocess.Popen(
                ns_cmd(self.server, *worker, "server"), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True))
            stack.callback(stop, server)
            if not select.select([server.stdout], [], [], 5)[0]:
                raise TimeoutError("TCP meter listener was not ready within 5 seconds")
            # The worker flushes one short ready line. Never block on a partial line.
            if os.read(server.stdout.fileno(), 6) != b"ready\n":
                stop(server)
                _, error = server.communicate(timeout=3)
                raise RuntimeError(f"TCP meter listener failed (exit {server.returncode}): {error[-240:]}")
            # Bound setup, traffic and drain together for both children.
            deadline = time.monotonic() + duration + 32
            client = subprocess.run(ns_cmd(self.client, *worker, "client"),
                                    capture_output=True, text=True, timeout=_remaining(deadline))
            if client.returncode:
                raise RuntimeError(f"client TCP meter exited {client.returncode}: {client.stderr[-240:]}")
            output, error = server.communicate(timeout=_remaining(deadline))
            if server.returncode:
                raise RuntimeError(f"server TCP meter exited {server.returncode}: {error[-240:]}")
            tx, rx = (client.stdout, output) if direction == "upload" else (output, client.stdout)
            return verify_streams(json.loads(tx), json.loads(rx), streams, duration, check_content=check_content)


class Trial:
    """Own the two daemons and record netem phase boundaries on the same pair."""

    def __init__(self, pair, stack, owned, seed, loss_pct, delay_ms, *, egress=None, tun_queue=None):
        self.pair, self.stack, self.owned = pair, stack, owned
        self.seed, self.delay_ms = seed, delay_ms
        self.download_loss, self.upload_loss = loss_pair(loss_pct, delay_ms, seed)
        self.egress = egress or {}
        self.tun_queue = tun_queue
        self.children = []

    def start(self, namespace: str, args: list[str], log: Path, *, env=None) -> None:
        with log.open("w") as output:
            process = subprocess.Popen(ns_cmd(namespace, *args), stdout=output, stderr=subprocess.STDOUT, env=env)
        self.stack.callback(stop, process)
        self.children.append((namespace, process))

    def start_pair(self, directory: Path, server_args: list[str], client_args: list[str], *,
                   delay: float, env=None) -> None:
        self.start(self.pair.server, server_args, directory / "srv.log", env=env)
        time.sleep(delay)
        self.start(self.pair.client, client_args, directory / "cli.log", env=env)

    def reset_loss(self) -> dict:
        """Read back the kernel RNG state before each stream, independently of setup traffic."""
        helper = Path(__file__).resolve().with_name("common_native_netem_seed.py")
        seeds = {}
        schedule = netem.directional_seeds(self.seed)
        for ns, seed, loss in ((self.pair.client, schedule["a"], self.upload_loss),
                               (self.pair.server, schedule["b"], self.download_loss)):
            inode = self.owned[ns].st_ino
            limit = self.egress.get(ns, {}).get("limit_packets")
            extra = ["--stream-limit", str(limit)] if limit is not None else []
            record = json.loads(_run(*ns_cmd(ns, sys.executable, str(helper), ns, str(seed),
                                            "--stream-inode", str(inode), "--loss-percent", str(int(loss)),
                                            "--delay-ms", str(int(self.delay_ms)), *extra)))
            if (record["namespace"], record["namespace_inode"], record["seed"]) != (ns, inode, seed):
                raise ValueError("netem identity or seed mismatch")
            if (record["loss_percent"], record["delay_ms"]) != (loss, self.delay_ms):
                raise ValueError("netem loss or delay mismatch")
            if limit is not None and record.get("limit_packets") != limit:
                raise ValueError("netem queue limit mismatch")
            seeds[ns] = record
        return seeds

    def snapshot(self, egress: dict) -> dict:
        if __package__:
            from .common_native_observe import cpu_snapshot
        else:
            from common_native_observe import cpu_snapshot

        queues = {}
        for ns, record in egress.items():
            raw = _run(*ns_cmd(ns, "tc", "-s", "-j", "qdisc", "show", "dev", record["interface"]))
            queues[ns] = netem_sample(raw)
            if "limit_packets" in record and queues[ns]["limit_packets"] != record["limit_packets"]:
                raise ValueError("netem queue limit mismatch")
        cpu = cpu_snapshot(self.children)
        if len(cpu["processes"]) != 2:
            raise RuntimeError("missing benchmark daemon")
        return {"processes": cpu["processes"], "clock_ticks_per_second": cpu["clock_ticks_per_second"],
                "monotonic_ns": cpu["end_ns"], "egress": queues}

    def device_snapshot(self):
        """Read both owned inner devices outside the timed stream and netem observations."""
        if __package__:
            from .native_throughput_analysis import strict_json
        else:
            from native_throughput_analysis import strict_json
        result = {}
        for role, ns in (("client", self.pair.client), ("server", self.pair.server)):
            _check_owned(ns, self.owned[ns])
            raw = _run("ip", "-n", ns, "-j", "-s", "link", "show", "dev", "tun0")
            result[role] = device_sample(strict_json(raw), ns, self.tun_queue)
        return result

    def finish_devices(self, devices, observations):
        try:
            observations["devices"] = device_deltas(devices, self.device_snapshot())
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            observations["device_error"] = str(error)[:512]

    def measure(self, direction, port, duration, streams=1, *, check_content=False):
        _validate(direction, duration, streams)
        devices = self.device_snapshot()
        seeds = self.reset_loss() if self.seed is not None else {}
        egress = seeds or self.egress
        if egress:
            before = self.snapshot(egress)
        try:
            kwargs = {"check_content": True} if check_content else {}
            sample = self.pair.measure(direction, port, duration, streams=streams, **kwargs)
        except TransferError as error:
            # Preserve the meter failure even when the final link read fails too.
            self.finish_devices(devices, error.observations)
            raise
        if egress:
            after = self.snapshot(egress)
            sample.update(before=before, after=after, cpu_seconds_per_gb=cpu_cost(before, after, sample["bytes"]),
                          netem_egress=netem_deltas(egress, before["egress"], after["egress"]))
        if seeds:
            sample["netem_seeds"] = seeds
        observations = sample["observations"]
        self.finish_devices(devices, observations)
        if "device_error" in observations:
            raise TransferError("device observation failed: " + observations["device_error"],
                                observations["sender"], observations["receiver"])
        return sample


def device_sample(links, namespace, requested):
    if __package__:
        from . import common_native_observe as observe
    else:
        import common_native_observe as observe
    link = observe.tun_link(links)
    if (any(type(link.get(k)) is not int or link[k] <= 0 for k in ("ifindex", "mtu"))
            or not isinstance(link.get("qdisc"), str) or not link["qdisc"]):
        raise ValueError("invalid tun0 identity or configuration")
    if requested is not None and link["txqlen"] != requested:
        raise ValueError("unexpected tun0 transmit queue length")
    config = dict(namespace=namespace, interface="tun0", ifindex=link["ifindex"], mtu=link["mtu"],
                  qdisc=link["qdisc"], requested_txqueuelen=requested, effective_txqueuelen=link["txqlen"])
    counters = {}
    for side in ("tx", "rx"):
        values = observe.device_counters(link, side)
        counters[side] = {k: values[k] for k in observe.DEVICE_COUNTERS}
    return config, counters


def device_deltas(before, after):
    """A TUN/TAP drop may be hidden by a successful inner TCP retransmission."""
    result = {}
    for role in ("client", "server"):
        config, start = before[role]
        final, end = after[role]
        if config != final:
            raise ValueError(f"{role} tun0 identity or configuration changed")
        delta = {}
        for side in ("tx", "rx"):
            delta[side] = {k: end[side][k] - v for k, v in start[side].items()}
            if min(delta[side].values()) < 0:
                raise ValueError(f"{role} tun0 counter regressed")
        result[role] = dict(config, before=start, after=end, delta=delta)
    return result


NETEM_COUNTERS = ("bytes", "packets", "drops", "overlimits", "requeues")


def netem_sample(raw: str) -> dict:
    """Read the one root we installed. Queue length and backlog are gauges."""
    rows = json.loads(raw)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("expected one stream qdisc")
    row = rows[0]
    if row.get("kind") != "netem" or row.get("handle") != "10:" or row.get("root") is not True:
        raise ValueError("unexpected stream qdisc")
    options = row.get("options")
    limit = options.get("limit") if isinstance(options, dict) else None
    result = {k: row.get(k) for k in (*NETEM_COUNTERS, "backlog", "qlen")}
    if type(limit) is not int or limit <= 0 or any(type(n) is not int or n < 0 for n in result.values()):
        raise ValueError("invalid stream qdisc limit or counters")
    return dict(result, limit_packets=limit)


def netem_deltas(egress: dict, before: dict, after: dict) -> dict:
    """netem combines random loss and queue drops. Never subtract an expected percentage."""
    if before.keys() != egress.keys() or after.keys() != egress.keys():
        raise ValueError("stream qdisc coverage changed")
    results = {}
    for ns, record in egress.items():
        start, end = before[ns], after[ns]
        delta = {k: end[k] - start[k] for k in NETEM_COUNTERS}
        if start["limit_packets"] != end["limit_packets"] or min(delta.values()) < 0:
            raise ValueError("stream qdisc limit changed or counter regressed")
        results[ns] = dict(delta, interface=record["interface"], limit_packets=end["limit_packets"],
                           configured_loss_pct=record["loss_percent"])
    return results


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


def _validate(direction, duration, streams):
    if direction not in ("upload", "download") or not math.isfinite(duration) or duration <= 0:
        raise ValueError("invalid direction or duration")
    if type(streams) is not int or not 1 <= streams <= 4:
        raise ValueError("expected one to four TCP streams")


class TransferError(ValueError):
    """Preserve endpoint observations without publishing a rate for a failed run."""

    def __init__(self, message, sent, received):
        super().__init__(message)
        self.observations = {"sender": sent, "receiver": received}


def verify_streams(sent: list, received: list, streams: int, duration: float, *,
                   check_content: bool = False) -> dict:
    """Match each flow by client TCP port, independent of accept order."""
    try:
        requested_ns = math.ceil(duration * 1_000_000_000)
        tx = {r["port"]: r for r in sent}
        rx = {r["port"]: r for r in received}
        if not (len(tx) == len(rx) == len(sent) == len(received) == streams and tx.keys() == rx.keys()):
            raise ValueError("missing, repeated or unmatched TCP streams")
        for port, source in tx.items():
            sink = rx[port]
            if type(port) is not int or type(sink["port"]) is not int or not 1 <= port <= 65535:
                raise ValueError("invalid TCP client port")
            for role, row in (("sender", source), ("receiver", sink)):
                if row.get("error"):
                    raise ValueError(f"TCP {role} port {port} failed: {row['error']}")
                if type(row["start_ns"]) is not int or type(row["end_ns"]) is not int or row["start_ns"] <= 0:
                    raise ValueError("invalid TCP stream timestamp")
                if row["end_ns"] <= row["start_ns"]:
                    raise ValueError("invalid TCP stream interval")
            # The Linux workers share CLOCK_MONOTONIC across network namespaces.
            # EOF may arrive before the sender returns from shutdown, but cannot
            # precede the end of the requested sending interval.
            due = source["start_ns"] + requested_ns
            if source["end_ns"] < due:
                raise ValueError(f"TCP sender port {port} stopped before the requested duration")
            if sink["start_ns"] < source["start_ns"] or sink["end_ns"] < due:
                raise ValueError(f"TCP receiver port {port} timing contradicts the sender")
            if check_content and (not re.fullmatch("[0-9a-f]{64}", source.get("sha256", ""))
                                  or source["sha256"] != sink.get("sha256")):
                raise ValueError(f"TCP stream content mismatch at port {port}")
            verify_transfer(source["bytes"], {"bytes": sink["bytes"],
                                             "elapsed_ns": sink["end_ns"] - sink["start_ns"]})
        # A blocked send or slow shutdown cannot make serial send windows overlap.
        if max(r["start_ns"] for r in sent) - min(r["start_ns"] for r in sent) >= requested_ns:
            raise ValueError("TCP senders did not run concurrently")
        # Keep the original receiver interval including the slowest drain.
        elapsed = max(r["end_ns"] for r in received) - min(r["start_ns"] for r in received)
        result = verify_transfer(sum(r["bytes"] for r in sent),
                                 {"bytes": sum(r["bytes"] for r in received), "elapsed_ns": elapsed})
        result["observations"] = {"sender": sent, "receiver": received}
        return result
    except (KeyError, TypeError, ValueError) as error:
        raise TransferError(str(error), sent, received) from error


def _transfer(stream, direction, server, duration, deadline, barrier, row, check_content=False):
    digest = hashlib.sha256() if check_content else None
    if server == (direction == "download"):
        chunk = 131072 if barrier else 65536
        payload = bytearray(os.urandom(chunk)) if check_content else (b"B" if server else b"A") * chunk
        if barrier:
            stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            barrier.wait(timeout=_remaining(deadline))
        row["start_ns"] = time.monotonic_ns()
        end_ns = row["start_ns"] + math.ceil(duration * 1_000_000_000)
        while time.monotonic_ns() < end_ns:
            stream.settimeout(_remaining(deadline))
            if digest is not None:
                # Distinguish writes even if a whole block is duplicated or reordered.
                payload[:8] = row["bytes"].to_bytes(8, "big")
            size = stream.send(payload)
            if digest is not None:
                digest.update(memoryview(payload)[:size])
            if not size:
                raise ConnectionError("TCP sender made no progress")
            row["bytes"] += size
        stream.shutdown(socket.SHUT_WR)
    else:
        buf = bytearray(262144 if barrier else 65536)
        if check_content:
            row["rx_per_second"] = {}
            row["max_read_gap_ns"] = 0
            last = None
        while True:
            stream.settimeout(_remaining(deadline))
            size = stream.recv_into(buf)
            if not size:
                break
            if digest is not None:
                received = time.monotonic_ns()
                bucket = received // 1_000_000_000
                counts = row["rx_per_second"]
                counts[bucket] = counts.get(bucket, 0) + size
                if last is not None:
                    row["max_read_gap_ns"] = max(row["max_read_gap_ns"], received - last)
                last = received
                digest.update(memoryview(buf)[:size])
            if not row["bytes"]:
                row["start_ns"] = received if check_content else time.monotonic_ns()
            row["bytes"] += size
    row["end_ns"] = time.monotonic_ns()
    if digest is not None:
        row["sha256"] = digest.hexdigest()


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("TCP transfer deadline expired")
    return left


def _worker(direction, host, port, duration, server, streams, check_content=False):
    _validate(direction, duration, streams)
    with ExitStack() as stack:
        if server:
            listener = stack.enter_context(socket.create_server((host, port), backlog=streams))
            print("ready", flush=True)
        setup = time.monotonic() + 15
        sockets = []
        for _ in range(streams):
            if server:
                listener.settimeout(_remaining(setup))
                connection, _ = listener.accept()
            else:
                connection = socket.create_connection((host, port), timeout=_remaining(setup))
            sockets.append(stack.enter_context(connection))

        # Every connection exists before any sender starts. A blocked stream
        # cannot extend another stream's deadline.
        deadline = time.monotonic() + duration + 15
        barrier = threading.Barrier(streams) if streams > 1 else None

        def transfer(stream):
            peer = stream.getpeername() if server else stream.getsockname()
            row = {"port": peer[1], "bytes": 0}
            try:
                _transfer(stream, direction, server, duration, deadline, barrier, row, check_content)
            except (OSError, threading.BrokenBarrierError) as error:
                if barrier:
                    barrier.abort()
                row["end_ns"] = time.monotonic_ns()
                row["error"] = f"{type(error).__name__}: {error}"
            if check_content:
                # Snapshot after timing, even on timeout. This is the inner
                # application's socket, never the tunnel flight or credit.
                try:
                    info = throughput_probe.tcp_info(stream)
                    del info["raw_hex"]
                    row["inner_tcp_final"] = info
                except (AttributeError, OSError) as exc:
                    row["inner_tcp_error"] = type(exc).__name__
            return row

        if streams == 1:
            return [transfer(sockets[0])]
        with ThreadPoolExecutor(max_workers=streams) as pool:
            return list(pool.map(transfer, sockets))


if __name__ == "__main__":
    _, direction, host, port, duration, streams, *flags, role = sys.argv
    if flags not in ([], ["--check-content"]):
        raise ValueError("unexpected TCP meter flags")
    print(json.dumps(_worker(direction, host, int(port), float(duration), role == "server",
                             int(streams), check_content=bool(flags))))
