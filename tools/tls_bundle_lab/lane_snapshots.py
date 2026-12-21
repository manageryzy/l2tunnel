"""Check v5 physical lane reports against the authenticated map and Linux TCP."""

import json
from pathlib import Path
import re
import subprocess
import time


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def _series(reply, payload, clock, previous):
    """Return an internal continuity token. Never include it in a receipt."""
    require(
        isinstance(reply, dict)
        and reply.get("version") == 5
        and reply.get("ok") is True
        and isinstance(reply.get("service"), str)
        and re.fullmatch("[0-9a-f]{16}", reply["service"])
        and isinstance(reply.get(payload), dict),
        f"missing v5 {payload} reply",
    )
    generation = reply[payload].get("generation")
    stamp = reply[payload].get(clock)
    require(
        type(generation) is int
        and generation >= 0
        and type(stamp) is int
        and stamp >= 0,
        "invalid v5 series",
    )
    token = (reply["service"], generation, stamp)
    if previous is not None:
        require(
            token[:2] == previous[:2] and stamp > previous[2],
            "replaced or stale v5 series",
        )
    return token


def verify(reply, expected, mux, previous=None, *, hub_client=False):
    token = _series(reply, "metrics", "sampled_ms", previous)
    metrics = reply["metrics"]
    for key in ("send_channels", "receive_channels"):
        require(
            type(metrics.get(key)) is int and metrics[key] == mux, "MUX width changed"
        )
    lanes = metrics.get("lanes")
    require(
        isinstance(lanes, list) and len(lanes) == len(expected),
        "wrong physical lane count",
    )
    # Hub has no physical rows to disclaim during a total outage. Common
    # continues reporting the profile's missing per-lane counters.
    require(
        isinstance(metrics.get("unreported"), list)
        and ("lane_counters" in metrics["unreported"])
        == (bool(lanes) or not hub_client),
        "incorrect v5 lane counter disclaimer",
    )
    seen = set()
    for lane in lanes:
        require(isinstance(lane, dict), "invalid v5 lane")
        slot = lane.get("lane")
        require(
            type(slot) is int and slot in expected and slot not in seen,
            "unknown or duplicate physical slot",
        )
        seen.add(slot)
        require(
            lane.get("carrier") == "tcp"
            and (lane.get("local"), lane.get("remote")) == expected[slot],
            "physical tuple mismatch",
        )
        require("wire" not in lane, "aggregate counters attributed to physical lane")
    return token


def listener_status(reply, previous=None):
    """Extract only an aggregate count and the logical peer total."""
    token = _series(reply, "status", "connected_ms", previous)
    status = reply["status"]
    observation = status.get("observation")
    require(
        status.get("phase") == "connected"
        and status.get("profile") == "lab"
        and isinstance(observation, dict)
        and isinstance(observation.get("hub"), dict),
        "missing active private Hub listener",
    )
    hub = observation["hub"]
    require(
        hub.get("role") == "hub-server"
        and type(hub.get("configured_peers")) is int
        and hub["configured_peers"] == 1
        and type(hub.get("active_peers")) is int
        and hub["active_peers"] in (0, 1)
        and type(hub.get("outer_connections")) is int
        and 0 <= hub["outer_connections"] <= 255,
        "invalid listener counts",
    )
    require(
        not hub.keys()
        & {
            "peer_name",
            "peer_id",
            "assigned_ipv4",
            "assigned_ipv6",
            "forced_vni",
            "domain_id",
            "vrf_id",
            "tx_mux_channels",
            "rx_mux_channels",
            "mux_mapping",
            "record_epoch",
            "lanes",
        },
        "unexpected per-peer listener state",
    )
    return token, hub["active_peers"], hub["outer_connections"]


class Monitor:
    """An isolated fault trial. Only an opted-in listener gets a status query."""

    def __init__(self, o, d, args, ctl, env, vm, server, client, port, mux):
        self.ctl = str(ctl)
        self.env = env
        self.vm = vm
        self.port = port
        self.server = f"{server}:{port}"
        self.client = client
        self.width = o.lanes
        self.targets = set(range(o.lanes)) if o.scenario == "all" else {o.slot}
        self.hub_client = o.mode == "hub"
        self.listener = o.listener_snapshots
        self.listener_series = None
        self.documents = {}
        self.mux = mux
        self.control = {}
        self.previous = {}
        self.initial = {}
        self.report = {}
        for index, (side, argv) in enumerate(
            zip(("server", "client"), args, strict=True)
        ):
            if self.hub_client and side == "server" and not self.listener:
                continue
            path = Path(argv[argv.index("--control-socket") + 1])
            require(path.parent == d, "expected private v5 socket")
            self.control[side] = path
            if not self.hub_client:
                continue
            # The direct Hub commands only offer the Hub status socket.
            # Each opted-in service gets its own store and no default profile.
            cfg = Path(argv[argv.index("--config") + 1])
            require(cfg.parent == d, "expected private Hub configuration")
            role = "hub_serve" if side == "server" else "hub_connect"
            state = d / f"lane-state-{side}"
            state.mkdir(mode=0o700)
            self.documents[side] = d / f"lane-profile-{side}.json"
            self.documents[side].write_text(
                json.dumps(dict(version=1, role=role, options={"--config": str(cfg)}))
            )
            args[index] = [
                argv[0],
                "daemon",
                "--state-dir",
                str(state),
                "--control-socket",
                str(path),
            ]

    def _run(self, argv, label, timeout=2):
        # Never export private CLI output (including parse errors or stderr).
        try:
            result = subprocess.run(
                argv, env=self.env, capture_output=True, timeout=timeout
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RuntimeError(f"{label} unavailable") from None
        require(result.returncode == 0, f"{label} failed ({result.returncode})")
        return result.stdout

    def _command(self, side, *args, timeout=2):
        return self._run(
            [self.ctl, *args, "--control-socket", str(self.control[side]), "--json"],
            f"{side} {args[0]} {args[1]}",
            timeout,
        )

    def connect_hub_service(self, side):
        for _ in range(100):
            if self.control[side].is_socket():
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("private Hub service unavailable")
        self._command(
            side,
            "profile",
            "import",
            "lab",
            "--file",
            str(self.documents[side]),
            timeout=10,
        )
        self._command(
            side,
            "service",
            "connect",
            "--profile",
            "lab",
            "--watch",
            "8",
            timeout=10,
        )

    def _reply(self, side, group, action, timeout=2):
        raw = self._command(side, group, action, timeout=timeout)
        try:
            return json.loads(raw)
        except (UnicodeError, ValueError):
            raise RuntimeError("invalid v5 CLI response") from None

    def _listener_sample(self, expected, deadline):
        # The listener publishes a cached aggregate every 500 ms. Poll for
        # one refresh without extending the block or accepting stale state.
        for attempt in range(1, 10):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            reply = self._reply("server", "service", "status", remaining)
            self.listener_series, peers, count = listener_status(
                reply, self.listener_series
            )
            if count == expected and peers == 1 and time.monotonic() <= deadline:
                return dict(
                    outer_connections=count, active_peers=peers, attempts=attempt
                )
            if attempt < 9:
                time.sleep(min(0.075, max(0, deadline - time.monotonic())))
        raise RuntimeError("listener count disagrees with kernel sockets")

    def _kernel(self, side, tuples):
        prefix, field = ([], "sport") if side == "server" else (self.vm, "dport")
        raw = self._run(
            prefix + f"ss -Hnt state established {field} = :{self.port}".split(),
            f"{side} TCP sample",
        )
        observed = [
            tuple(line.split()[-2:]) for line in raw.decode("ascii").splitlines()
        ]
        require(
            sorted(observed) == sorted(tuples.values()),
            f"{side} kernel sockets differ from authenticated map",
        )

    def check_initial(self, mapping):
        require(mapping == self.initial, "lane changed before fault")

    def retired(self, logs):
        """Require both original workers to exit for every selected slot."""
        return len(logs) == 2 and all(
            re.search(rf"(?m)^BOND_DOWN {slot} {self.initial[slot][0]} ", log)
            for slot in self.targets
            for log in logs
        )

    def _slots(self, phase, mapping):
        require(set(mapping) == set(range(self.width)), "incomplete authenticated map")
        require(
            len({port for _, port in mapping.values()}) == self.width,
            "duplicate physical tuple",
        )
        if phase == "before":
            self.initial = mapping.copy()
        elif phase == "during":
            self.check_initial(mapping)
            return {
                slot: info for slot, info in mapping.items() if slot not in self.targets
            }
        else:
            require("during" in self.report, "missing retired slot sample")
            old_ports = {port for _, port in self.initial.values()}
            for slot, (epoch, port) in mapping.items():
                if slot in self.targets:
                    require(
                        epoch > self.initial[slot][0] and port not in old_ports,
                        "no fresh slot tuple",
                    )
                else:
                    require(
                        self.initial[slot] == (epoch, port), "healthy lane replaced"
                    )
        return mapping

    def sample(self, phase, mapping, start=None):
        begin = time.monotonic()
        slots = self._slots(phase, mapping)
        tuples = {
            slot: (self.server, f"{self.client}:{port}")
            for slot, (_, port) in slots.items()
        }
        endpoints = {
            "server": tuples,
            "client": {s: t[::-1] for s, t in tuples.items()},
        }
        for side, expected in endpoints.items():
            self._kernel(side, expected)
        samples = {}
        for side in self.control:
            if self.listener and side == "server":
                continue
            reply = self._reply(side, "stats", "show")
            self.previous[side] = verify(
                reply,
                endpoints[side],
                self.mux,
                self.previous.get(side),
                hub_client=self.hub_client,
            )
            samples[side] = self.previous[side][2]
        listener = None
        if self.listener:
            listener = self._listener_sample(len(slots), begin + 0.70)
        self.report[phase] = dict(
            matched_slots=sorted(slots),
            epochs={s: epoch for s, (epoch, _) in slots.items()},
            mux_per_direction=self.mux,
            sampled_ms=samples,
            elapsed_ms=round((time.monotonic() - begin) * 1000, 2),
        )
        if listener is not None:
            self.report[phase]["listener"] = listener
        if start is not None:
            self.report[phase]["trial_s"] = round(begin - start, 6)
