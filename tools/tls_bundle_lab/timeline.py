"""Bounded local observations for the two owned Linux daemon children."""

from pathlib import Path
import re
import threading
import time

# No process names, addresses, command lines, packet contents or journal text.
MARKER = re.compile(
    rb"BOND_(?:(?:UP|SUSPECT) \d+ \d+|DOWN \d+ \d+ [a-z_]+|STAT(?: \d+){7})"
)
INTERVAL = 0.025
MAX_ROWS = 6000


def counters(tasks):
    """Cumulative per-thread runtime and runnable delay, in microseconds."""
    rows = []
    for task in tasks.iterdir():
        if len(rows) >= 64:
            raise ValueError("thread limit")
        try:
            stat = (task / "stat").read_bytes().rsplit(b") ", 1)[1].split()
            runtime, delay, slices = map(int, (task / "schedstat").read_bytes().split())
        except (ProcessLookupError, FileNotFoundError):
            continue
        rows.append(
            [
                int(task.name),
                int(stat[19]),
                stat[0].decode("ascii"),
                runtime // 1000,
                delay // 1000,
                slices,
            ]
        )
    return rows


def markers(stream):
    """Leave a partial line for the next pass, with a finite read budget."""
    data = stream.read(65536)
    head, _, rest = data.rpartition(b"\n")
    if len(rest) == 65536:
        raise ValueError("oversized diagnostic line")
    if rest:
        stream.seek(-len(rest), 1)
    return [v.decode("ascii") for v in head.splitlines() if MARKER.fullmatch(v)]


class Timeline:
    def __init__(self, pair, directory, start, report, progress):
        self.threads = [Path("/proc") / str(p.pid) / "task" for p in pair]
        self.paths = [directory / str(i) for i in range(2)]
        self.start = start
        self.progress = progress
        self.report = report
        self.report.update(
            origin_ns=round(start * 1e9),
            period_ms=round(INTERVAL * 1000),
            rows=[],
        )
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def elapsed(self):
        return round(1000 * (time.monotonic() - self.start), 3)

    def run(self):
        rows = self.report["rows"]
        try:
            with self.paths[0].open("rb") as a, self.paths[1].open("rb") as b:
                while len(rows) < MAX_ROWS:
                    now = self.elapsed()
                    progress = self.progress()
                    tasks = [counters(path) for path in self.threads]
                    events = [markers(a), markers(b)]
                    rows.append([now, self.elapsed(), progress, tasks, events])
                    if self.done.wait(INTERVAL):
                        return
                self.report["error"] = "sample limit"
        except Exception as exc:
            self.report["error"] = type(exc).__name__

    def finish(self):
        self.done.set()
        self.thread.join(1)
        if self.thread.is_alive():
            self.report["error"] = "observer did not stop"
        if not self.report["rows"]:
            self.report["error"] = "empty timeline"


def udp_stats(sock, pid):
    """Read only the matching socket in its owned namespace."""
    import os
    import socket

    inode = os.fstat(sock.fileno()).st_ino
    with Path(f"/proc/{pid}/net/udp").open("rb") as table:
        drops = socket_drops(table, inode)
    return dict(
        drops=drops, rcvbuf=sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    )


def socket_drops(table, inode):
    rows = [
        r
        for row in table
        if len(r := row.split()) >= 13 and r[9] == str(inode).encode()
    ]
    if len(rows) != 1 or not rows[0][-1].isdigit():
        raise ValueError("unavailable UDP socket drop counter")
    return int(rows[0][-1])
