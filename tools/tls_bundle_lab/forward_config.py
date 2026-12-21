"""Private Hub profiles for two TLS clients on one userspace L3 router."""

import json
from pathlib import Path
import subprocess


_PEERS = (
    ("origin", "198.19.251.2:11962", "192.168.219.2"),
    ("dest", "198.19.252.2:11962", "192.168.219.3"),
)
_BIND = "0.0.0.0:11962"


def configure(
    directory: Path, ctl: Path, lanes: int, mtu: int
) -> tuple[Path, Path, Path]:
    """Return server, origin and destination profiles under a fresh private directory.

    The caller owns the temporary directory and creates tun0 with .1, .2 and
    .3 on a common /29 or wider subnet in three separate namespaces. The two
    /32 peer routes terminate in the fabric before reaching the host TUN.
    """
    if lanes not in (2, 4) or not 1280 <= mtu <= 9000:
        raise ValueError("expected 2 or 4 TLS lanes and Hub device MTU 1280..9000")
    ctl = ctl.resolve(strict=True)
    base = directory.resolve() / "forward-profiles"
    base.mkdir(mode=0o700)

    def hub(verb, *args):
        # Provisioning handles identity material. Keep all CLI output private.
        result = subprocess.run(
            [ctl, "hub", verb, *args, "--json"],
            cwd=base,
            env={"HOME": str(base), "PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=12,
        )
        if result.returncode:
            raise RuntimeError(f"hub {verb} failed with code {result.returncode}")

    hub(
        "init",
        "--mode",
        "l3-shared-tun",
        "--client-to-client",
        "hairpin",
        "--host-tun",
        "0:tun0",
        "--tcp-bind",
        _BIND,
        "--bundle-lanes",
        str(lanes),
        "--output",
        base,
    )
    for name, remote, ip in _PEERS:
        hub(
            "add-peer",
            "--hub-dir",
            base,
            "--name",
            name,
            "--carrier",
            "tcp",
            "--remote",
            remote,
            "--device",
            "tun0",
            "--allowed-ips",
            f"{ip}/32",
            "--assigned-ipv4",
            ip,
            "--vrf-id",
            "0",
        )

    def profile(path):
        data = json.loads(path.read_text())
        if (
            data["version"] != 2
            or data["tcp_bundle_lanes"] != lanes
            or data["tcp_raw_capsule"] != "off"
        ):
            raise RuntimeError("missing Hub TLS bundle selection")
        return data

    server = base / "hub-server.json"
    config = profile(server)
    peers = config["peers"]
    if (
        config["mode"] != "l3-shared-tun"
        or config["client_to_client"] != "hairpin"
        or config["tcp_bind"] != _BIND
        or config["host_tuns"] != [{"device": "tun0", "vrf_id": 0}]
        or len(peers) != 2
        or len({p["id"] for p in peers if 0 < p["id"] < 2**32}) != 2
        or len({p["member_public_hex"] for p in peers}) != 2
    ):
        raise RuntimeError("expected two distinct Hub peers on the userspace router")
    config.update(max_sessions=2, max_device_mtu=mtu, default_rate_budget_bps=0)
    server.write_text(json.dumps(config))
    hub("validate", "--config", server)

    clients = []
    for name, remote, ip in _PEERS:
        peer = next((p for p in peers if p["name"] == name), None)
        path = base / f"client-{name}.json"
        data = profile(path)
        if (
            not peer
            or peer["l3"]["allowed_ips"] != [f"{ip}/32"]
            or peer["l3"]["assigned_ipv4"] != ip
            or peer["l3"]["vrf_id"] != 0
            or data["carrier"] != "tcp"
            or data["remote"] != remote
            or data["layer"] != "tun"
            or data["device"] != "tun0"
        ):
            raise RuntimeError(f"unexpected Hub routing or transport for {name}")
        data.update(
            engine="direct",
            protection="outer-only",
            compression="none",
            fec=None,
            device_mtu=mtu,
            path_mtu=1400,
            tx_mux_channels=1,
            rx_mux_channels=1,
            rate_budget_bps=0,
            auto_reconnect=False,
            keepalive_secs=15,
            idle_timeout_secs=90,
        )
        path.write_text(json.dumps(data))
        hub("validate", "--config", path)
        clients.append(path)
    return server, clients[0], clients[1]
