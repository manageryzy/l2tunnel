"""Optional private LAN behind the disposable server router."""

import json
import os
import socket
import subprocess
import time

APP = "192.168.218.2"
GATEWAY = "192.168.218.1"
ROUTER_DEV = "lablan"
APP_DEV = "labapp"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def setup(stack, vm, ids, client_ip, cmd, stop):
    """Called after the PID 1 guard and creation of the two test TUNs."""
    check(
        os.getpid() == 1
        and os.geteuid() == 0
        and {name for _, name in socket.if_nameindex()} == {"lo", "hk", "tun0"}
        and ids == [os.readlink(f"/proc/{pid}/ns/net") for pid in (1, vm[2])]
        and len(set(ids)) == 2,
        "routed server requires the owned lab namespaces",
    )
    app = subprocess.Popen(["unshare", "-n", "sleep", "155"])
    stack.callback(stop, app)
    for _ in range(500):
        ns = os.readlink(f"/proc/{app.pid}/ns/net")
        if ns not in ids:
            break
        time.sleep(0.01)
    check(ns not in ids, "third netns missing")
    ids.append(ns)
    prefix = ["nsenter", "-t", str(app.pid), "-n"]
    check(
        [v["ifname"] for v in json.loads(cmd(prefix + ["ip", "-j", "link"]))] == ["lo"],
        "third netns already has links",
    )
    cmd(f"ip link add {ROUTER_DEV} type veth peer name {APP_DEV}".split())
    cmd(f"ip link set {APP_DEV} netns {app.pid}".split())
    cmd(prefix + "ip link set lo up".split())
    for pre, dev, addr in [([], ROUTER_DEV, GATEWAY), (prefix, APP_DEV, APP)]:
        cmd(pre + f"ip addr add {addr}/30 dev {dev}".split())
        cmd(pre + f"ip link set dev {dev} mtu 1500 up".split())
        cmd(pre + f"ethtool -K {dev} tso off gso off gro off".split())
        features = cmd(pre + ["ethtool", "-k", dev])
        for name in (
            "tcp-segmentation-offload",
            "generic-segmentation-offload",
            "generic-receive-offload",
        ):
            check(f"{name}: off" in features, f"{dev} {name} still enabled")
    cmd(prefix + f"ip route add {client_ip}/32 via {GATEWAY} dev {APP_DEV}".split())
    cmd(vm + f"ip route add {APP}/32 dev tun0 src {client_ip}".split())
    # Only the router-facing LAN port and this lab's server TUN forward IPv4.
    for dev in (ROUTER_DEV, "tun0"):
        key = f"net.ipv4.conf.{dev}.forwarding"
        cmd(["sysctl", "-qw", key + "=1"])
        check(cmd(["sysctl", "-n", key]).strip() == "1", "forwarding readback")
    check(
        cmd(["sysctl", "-n", "net.ipv4.conf.hk.forwarding"]).strip() == "0",
        "unexpected forwarding on outer link",
    )
    return prefix


def snapshot(app, cmd):
    stats = {}
    for pre, dev in [([], ROUTER_DEV), (app, APP_DEV)]:
        link = json.loads(cmd(pre + f"ip -j -s link show dev {dev}".split()))[0]
        check(link["mtu"] == 1500, "unexpected LAN MTU")
        stats[dev] = {
            f"{direction}_{key}": link["stats64"][direction][key]
            for direction in ("rx", "tx")
            for key in ("bytes", "packets", "dropped", "errors")
        }
    return stats


def delta(before, after):
    counters = {
        dev: {k: v - before[dev][k] for k, v in stats.items()}
        for dev, stats in after.items()
    }
    for stats in counters.values():
        check(
            min(stats.values()) >= 0 and stats["tx_packets"] and stats["rx_packets"],
            "missing bidirectional LAN counters",
        )
    return counters
