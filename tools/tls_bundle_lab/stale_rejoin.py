"""Trap the first simultaneous replacement dials inside the private VM namespace."""

import os
import re
import subprocess
import time


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def rules(stage, port, ports=()):
    """One filter-table commit per transition. Only touch our named chains."""
    require(stage in ("arm", "release", "cleanup"), "unknown stale-rejoin stage")
    require(type(port) is int and 0 < port <= 65535, "invalid listener")
    if stage != "cleanup":
        require(
            len(ports) in (2, 4)
            and len(set(ports)) == len(ports)
            and all(type(p) is int and 0 < p <= 65535 for p in ports),
            "invalid stale-rejoin tuples",
        )
    batch = ["*filter"]
    if stage != "cleanup":
        label = "OLD" if stage == "arm" else "HOLD"
        batch.extend(f":TLS{label}{side} - [0:0]" for side in ("IN", "OUT"))
    for side, match, field in (
        ("IN", f"INPUT -i vm -p tcp --sport {port}", "dport"),
        ("OUT", f"OUTPUT -o vm -p tcp --dport {port}", "sport"),
    ):
        if stage != "arm":
            previous = "OLD" if stage == "release" else "HOLD"
            batch.append(f"-D {match} -j TLS{previous}{side}")
        if stage == "cleanup":
            for label in ("OLD", "HOLD"):
                batch.extend([f"-F TLS{label}{side}", f"-X TLS{label}{side}"])
            continue
        chain = f"TLS{label}{side}"
        batch.append(f"-I {match} -j {chain}")
        batch.extend(f"-A {chain} -p tcp --{field} {p} -j DROP" for p in ports)
    if stage == "arm":
        # Allow new TCP handshakes, but withhold all server payload. Count
        # new SYNs independently, including any retransmitted or missed dial.
        batch.extend(
            [
                "-A TLSOLDIN -p tcp --tcp-flags SYN NONE -j DROP",
                "-A TLSOLDOUT -p tcp --syn -j RETURN",
            ]
        )
    return "\n".join([*batch, "COMMIT", ""])


def sockets(text, local, remote, port, client):
    """Read numeric TCP_INFO counters for the two isolated endpoints only."""
    rows = {}
    for line in text.splitlines():
        names = re.findall(r"(\d+\.\d+\.\d+\.\d+):(\d+)", line)
        require(len(names) == 2, "unrecognized established TCP row")
        (here, a), (there, b) = names
        require(
            (here, there) == (local, remote) and int(b if client else a) == port,
            "unexpected TCP endpoint",
        )
        peer = int(a if client else b)
        require(peer not in rows, "duplicate dial tuple")
        rows[peer] = {
            k: int(v)
            for k, v in re.findall(
                r"\b(bytes_sent|bytes_received|bytes_retrans|bytes_acked|data_segs_in|data_segs_out|cwnd|notsent):(\d+)",
                line,
            )
        }
    return rows


def awaiting_reply(server, client, original):
    """The first TCP dials reached TLS, before any server application reply."""
    width = len(original)
    for side in (server, client):
        require(
            not set(side).intersection(original), "original tuple still established"
        )
        require(len(side) <= width, "too many first attempts")
    if len(server) != width or server.keys() != client.keys():
        return False
    for p, tx in server.items():
        rx = client[p]
        require(
            rx.get("bytes_received", 0) == 0
            and rx.get("data_segs_in", 0) == 0
            and tx.get("bytes_acked", 0) <= 1,  # SYN can consume one sequence number.
            "pending socket received a server response",
        )
        if (
            min(
                tx.get("bytes_received", 0),
                tx.get("bytes_sent", 0),
                rx.get("bytes_sent", 0),
            )
            <= 0
        ):
            return False
    return True


def counts(table, ports, side, original):
    """Check the ordered, private chain entries and require a hit per tuple."""
    rows = [
        line.split()
        for line in table.splitlines()
        if line.strip() and line.split()[0].isdigit()
    ]
    require(len(rows) == len(ports) + int(original), "wrong number of stale rules")
    tag = "dpt" if side == "IN" else "spt"
    hits = []
    for p, row in zip(ports, rows):
        require(
            row[2] == "DROP" and f"{tag}:{p}" in row and int(row[0]) > 0,
            "untested stale tuple",
        )
        hits.append(int(row[0]))
    if not original:
        return hits, None
    last = rows[-1]
    require(
        last[2] == ("RETURN" if side == "OUT" else "DROP"), "missing first-dial rule"
    )
    return hits, int(last[0])


class Hold:
    def __init__(self, vm, env, cmd, server, client, port, mapping):
        self.vm = vm
        self.env = env
        self.cmd = cmd
        self.server = server
        self.client = client
        self.port = port
        self.mapping = mapping.copy()
        self.original = [mapping[i][1] for i in range(len(mapping))]
        self.pending = []
        self.report = dict(original_ports=self.original)

    def apply(self, stage, ports=()):
        require(
            os.getpid() == 1
            and self.vm[:2] == ["nsenter", "-t"]
            and self.vm[3:] == ["-n"]
            and self.vm[2].isdigit()
            and os.readlink("/proc/1/ns/net")
            != os.readlink(f"/proc/{self.vm[2]}/ns/net"),
            "private PID and network namespaces required",
        )
        result = subprocess.run(
            self.vm + ["iptables-restore", "--noflush"],
            input=rules(stage, self.port, ports),
            text=True,
            env=self.env,
            capture_output=True,
            timeout=2,
        )
        require(result.returncode == 0, f"stale-rejoin {stage} failed")

    def arm(self, record):
        record["stale"] = self.report
        self.apply("arm", self.original)

    def release_if_ready(self, lines, record, start, checkpoint):
        if not all(
            re.search(rf"(?m)^BOND_DOWN {slot} {epoch} ", log)
            for slot, (epoch, _) in self.mapping.items()
            for log in lines
        ):
            return
        self.report.setdefault("retired", time.monotonic() - start)
        require(
            not any("BOND_MAP " in log for log in lines), "early authenticated rejoin"
        )
        server = sockets(
            self.cmd(f"ss -HntiO state established sport = :{self.port}".split()),
            self.server,
            self.client,
            self.port,
            False,
        )
        if len(server) < len(self.original):
            return
        client = sockets(
            self.cmd(
                self.vm + f"ss -HntiO state established dport = :{self.port}".split()
            ),
            self.client,
            self.server,
            self.port,
            True,
        )
        if not awaiting_reply(server, client, self.original):
            return
        self.pending = sorted(client)
        self.report.update(pending_ports=self.pending, client_wire=client)
        record["restore_begin"] = record["wire_sampled"] = time.monotonic() - start
        record["during_wire"] = server
        record["slots_during"] = checkpoint()
        record["slots_sampled"] = time.monotonic() - start
        record["remove_begin"] = time.monotonic() - start
        self.apply("release", self.pending)
        record["cleared"] = time.monotonic() - start

    def chain(self, name, ports, side):
        table = self.cmd(self.vm + ["iptables", "-nvxL", f"TLS{name}{side}"])
        return counts(table, ports, side, name == "OLD")

    def finish(self, record, direction, mapping, logs):
        try:
            incoming, gated = self.chain("OLD", self.original, "IN")
            outgoing, syns = self.chain("OLD", self.original, "OUT")
            self.report.update(
                original_in=incoming,
                original_out=outgoing,
                first_syns=syns,
                withheld=gated,
            )
            # The first server flight may still be crossing netem at the
            # atomic handoff. It then counts against its exact pending tuple.
            require(syns == len(self.pending), "incomplete first dial coverage")
            self.report["pending_in"], _ = self.chain("HOLD", self.pending, "IN")
            self.report["pending_out"], _ = self.chain("HOLD", self.pending, "OUT")
            down, up = sum(incoming), sum(outgoing)
            record["dropped"], record["dropped_reverse"] = (
                (down, up) if direction == "down" else (up, down)
            )
            require(self.mapping.keys() == mapping.keys(), "missing fresh rejoin slot")
            forbidden = set(self.original + self.pending)
            for slot, (epoch, port) in mapping.items():
                require(
                    epoch >= self.mapping[slot][0] + 2 and port not in forbidden,
                    "failed or original dial survived",
                )
                require(
                    f"BOND_MAP {slot} {epoch} {self.port} {port}\n" in logs[0]
                    and f"BOND_MAP {slot} {epoch} {port} {self.port}\n" in logs[1],
                    "unconfirmed fresh tuple",
                )
            self.report["rejoined"] = mapping
        finally:
            self.apply("cleanup")


def deadline(record):
    # Writes and probes must start after the rules were committed. Charge
    # the deadline from before the transaction, including command overhead.
    fresh = record["fresh"]["resume_ms"]
    extra = 1000 * (record["cleared"] - record["remove_begin"])
    elapsed = [v + extra for v in fresh]
    record["stale"]["fresh_from_release_ms"] = elapsed
    require(
        len(elapsed) == 3 and extra >= 0 and all(0 < v <= 3000 for v in elapsed),
        "stale-rejoin fresh delivery exceeded three seconds",
    )
