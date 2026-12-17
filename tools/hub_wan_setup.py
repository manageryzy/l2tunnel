"""Bounded server-side setup observations for isolated, single-peer paired Hub trials."""

import json
import socket
import time


MAX_REPLY = 65536
MAX_TRANSITIONS = 32
ROLES = ("uplink", "downlink")


def _sessions(reply):
    """Validate the daemon's peers response before discarding sensitive fields."""
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ValueError("invalid peers reply")
    lanes = reply.get("active_sessions")
    if not isinstance(lanes, list) or len(lanes) > 2:
        raise ValueError("invalid paired session count")
    result = {}
    for lane in lanes:
        if not isinstance(lane, dict):
            raise ValueError("invalid session")
        peer, index, generation = (lane.get(k) for k in ("peer_id", "lane_id", "generation"))
        # Match ActiveSession's HubPeerId (u32), lane index and u64 generation.
        # JSON booleans are not identifiers even though bool subclasses int.
        if type(peer) is not int or not 0 <= peer < 2**32:
            raise ValueError("invalid peer id")
        if type(generation) is not int or not 0 <= generation < 2**64:
            raise ValueError("invalid session generation")
        if type(index) is not int or not 0 <= index < len(ROLES):
            raise ValueError("invalid lane id")
        if lane.get("lane_role") != "paired-" + ROLES[index]:
            raise ValueError("unexpected lane role")
        if index in result or any(p != peer for p, _ in result.values()):
            raise ValueError("expected distinct lanes from one peer")
        result[index] = (peer, generation)
    return result


def _read(path, deadline):
    # A slow stream must not get a fresh timeout for each chunk.
    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(remaining())
        sock.connect(str(path))
        sock.settimeout(remaining())
        sock.sendall(b'{"cmd":"peers"}\n')
        data = bytearray()
        while len(data) < MAX_REPLY:
            sock.settimeout(remaining())
            chunk = sock.recv(min(4096, MAX_REPLY - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                return _sessions(json.loads(data.decode("utf-8")))
        raise ValueError("missing or oversized peers response")


class LaneTrace:
    """Use one instance per fresh test server, starting before the client launches."""

    def __init__(self):
        self._start = time.monotonic()
        self._last = None
        self._lanes = None
        self._changes = []
        self._skipped = 0
        self._samples = self._errors = self._peak = 0
        self._max_gap = 0.0

    def poll(self, path, deadline):
        """Sample with at most 50 ms of the caller's remaining monotonic budget."""
        end = min(deadline, time.monotonic() + 0.05)
        try:
            lanes = _read(path, end)
            now = time.monotonic()
            if now >= end:
                raise TimeoutError
        except (OSError, ValueError, RecursionError):
            self._errors += 1
            return False
        self._max_gap = max(self._max_gap, now - (self._last if self._last is not None else self._start))
        self._last = now
        self._samples += 1
        self._peak = max(self._peak, len(lanes))
        if lanes != self._lanes:
            changed = self._lanes is not None and any(
                i in self._lanes and self._lanes[i] != key for i, key in lanes.items()
            )
            self._lanes = lanes
            if len(self._changes) == MAX_TRANSITIONS:
                # Keep initial history and the most recent state even during churn.
                self._changes.pop()
                self._skipped += 1
            self._changes.append(dict(elapsed_ms=round((now - self._start) * 1000, 3),
                                      roles=sorted(ROLES[i] for i in lanes),
                                      paired=len(lanes) == 2, replaced=changed))
        return True

    def summary(self):
        """Return only aggregate timings and roles, even if all reads failed."""
        end = time.monotonic()
        last = self._last if self._last is not None else self._start
        return dict(transitions=[dict(t, roles=t["roles"].copy()) for t in self._changes],
                    poll_errors=self._errors, samples=self._samples,
                    max_active_lanes=self._peak if self._samples else None,
                    skipped_transitions=self._skipped,
                    elapsed_ms=round((end - self._start) * 1000, 3),
                    last_sample_ms=round((last - self._start) * 1000, 3) if self._samples else None,
                    max_poll_gap_ms=round(max(self._max_gap, end - last) * 1000, 3))
