"""Shared setup and failure reporting for the isolated Common and Hub speed labs."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess

if __package__:
    from . import benchmark_stream as stream
else:
    import benchmark_stream as stream


@contextmanager
def record_failure(row: dict, phase: str):
    """Keep a failed observation, including any earlier measurement or cleanup error."""
    try:
        yield
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        message = f"{phase}: {type(exc).__name__}: {str(exc)[:512]}"
        row["error"] = f"{row['error']} / {message}" if row.get("error") else message
        row["ok"] = False


def measure_direction(row: dict, trial: stream.Trial, direction: str, port: int, duration: float) -> float:
    """Retain endpoint observations even when the transfer cannot publish a rate."""
    try:
        sample = trial.measure(direction, port, duration)
    except stream.TransferError as exc:
        row["failed_transfer"] = {"direction": direction, "observations": exc.observations}
        raise
    row[direction] = sample
    return sample["mbps"]


def run(*args: str) -> None:
    # Never copy stdout from key generation into a receipt.
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, timeout=30)


def common_credentials(ctl: Path, sec: Path) -> None:
    sec.mkdir(mode=0o700)
    run(str(ctl), "key", "generate", "--private", str(sec / "member.pk8"), "--public", str(sec / "member.pub"))
    for side in ("cli", "srv"):
        run(str(ctl), "key", "generate-noise", "--private", str(sec / f"noise-{side}.key"),
            "--public", str(sec / f"noise-{side}.pub"))
    for name in ("admission", "cookie"):
        run(str(ctl), "key", "generate-secret", "--output", str(sec / f"{name}.key"))
    run(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", str(sec / "server.key.pem"), "-out", str(sec / "server.crt.pem"),
        "-days", "1", "-subj", "/CN=l2tunnel.local",
        "-addext", "subjectAltName=DNS:l2tunnel.local",
        "-addext", "basicConstraints=critical,CA:FALSE",
    )
    run("openssl", "x509", "-in", str(sec / "server.crt.pem"), "-outform", "DER", "-out", str(sec / "server.crt"))
    run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(sec / "server.key.pem"),
        "-outform", "DER", "-out", str(sec / "server.key"))
    for path in sec.iterdir():
        os.chmod(path, 0o600)


OVERHEAD_BYTES = {
    "quic-like": 49, "media-like": 49, "tls-like": 49, "openvpn-like": 50,
    "raw-packet": 66, "tcp": 91, "quic": 177,
}


def common_plan(ctl: Path, base: Path, path: Path, carrier: str, device_mtu: int, path_mtu: int,
                repair: str, *, rates: tuple[float, float] | None = None) -> None:
    """Tune a fresh Common plan. Only the asymmetric lab supplies (download, upload) Mbps."""
    run(str(ctl), "plan", "tune", "--input", str(base), "--output", str(path),
        "--device-mtu", str(device_mtu), "--path-mtu", str(path_mtu), "--repair", repair,
        "--overhead-bytes", str(OVERHEAD_BYTES[carrier]), "--force")
    if rates is None and carrier != "openvpn-like":
        return
    doc = json.loads(path.read_text())
    if rates is not None:
        download, upload = rates
        for direction, mbps in (("forward", upload), ("reverse", download)):
            if direction in doc.get("traffic", {}):
                doc["traffic"][direction]["rate_bytes_per_second"] = max(int(mbps * 1_000_000) // 8, 125_000)
    if carrier == "openvpn-like":
        doc["outer_carrier"] = _openvpn(doc["runtime"]["control"]["recovery"], path_mtu, rates is not None)
    path.write_text(json.dumps(doc, indent=2) + "\n")


def _openvpn(recovery: dict, path_mtu: int, asymmetric: bool) -> dict:
    control = dict(recovery)
    if asymmetric:
        control["max_retries"] = max(int(control.get("max_retries", 8)), 24)
        control["initial_rto_micros"] = 100_000
    return {
        "version": 1,
        "backend": "openvpn_wire_common",
        "max_record_bytes": path_mtu - 29,
        "control_arq": control,
        "handshake_timeout_micros": 15_000_000 if asymmetric else 10_000_000,
        "lifetime_micros": 600_000_000,
        "packet_slots": 512 if asymmetric else 64,
        "stream_bytes": 131_072,
        "poll_interval_micros": 250 if asymmetric else 1000,
        "work_limit": 256 if asymmetric else 64,
        "wire_budget": {
            "interval_micros": 1000,
            "packets": 512,
            "ip_bytes": 768_000,
            "reserved_control_packets": 16,
            "reserved_control_bytes": 16_384,
            "maximum_control_packets": 128,
        },
    }


def common_commands(daemon: Path, pair: stream.Pair, cdir: Path, sec: Path, *, carrier: str, layer: str,
                    device_mtu: int, path_mtu: int, port: int, tcp_raw_capsule: bool) -> tuple[list[str], list[str]]:
    """Prepare both sides after tuning the plan inside the current private lab."""
    plan_path = cdir / "plan.json"
    srv_sock = cdir / "srv.sock"
    cli_sock = cdir / "cli.sock"
    common_args = [
        "--record-profile", "common",
        "--common-transaction-plan", str(plan_path),
        "--duplex", "full",
        "--compression", "off",
        "--layer", layer,
        "--max-packet", str(device_mtu),
        "--max-path-mtu", str(path_mtu),
        "--noise-profile", "ik",
        "--session-admission-key-file", str(sec / "admission.key"),
    ]
    srv_args = [
        str(daemon), "serve", *common_args,
        "--carrier", carrier,
        "--device", "tun0",
        "--control-socket", str(srv_sock),
        "--noise-private-key-file", str(sec / "noise-srv.key"),
        "--noise-peer-key-file", str(sec / "noise-cli.pub"),
        "--session-cookie-key-file", str(sec / "cookie.key"),
        "--allow-key", str(sec / "member.pub"),
    ]
    cli_args = [
        str(daemon), "connect", *common_args,
        "--carrier", carrier,
        "--device", "tun0",
        "--control-socket", str(cli_sock),
        "--noise-private-key-file", str(sec / "noise-cli.key"),
        "--noise-peer-key-file", str(sec / "noise-srv.pub"),
        "--identity", str(sec / "member.pk8"),
    ]

    if carrier in ("quic-like", "media-like", "tls-like"):
        srv_args += ["--udp-bind", f"{pair.server_outer}:{port}", "--udp-peer", f"{pair.client_outer}:{port}"]
        cli_args += ["--udp-bind", f"{pair.client_outer}:{port}", "--udp-peer", f"{pair.server_outer}:{port}"]
    elif carrier == "openvpn-like":
        srv_args += [
            "--udp-cover", "quic-like",
            "--udp-bind", f"{pair.server_outer}:{port}", "--udp-peer", f"{pair.client_outer}:{port}",
            "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
        ]
        cli_args += [
            "--udp-cover", "quic-like",
            "--udp-bind", f"{pair.client_outer}:{port}", "--udp-peer", f"{pair.server_outer}:{port}",
            "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
        ]
    elif carrier in ("tcp", "quic"):
        mpol = cdir / "maintained.json"
        if carrier == "tcp":
            mpol.write_text(json.dumps({
                "version": 1,
                "first": {"client": f"{pair.client_outer}:{port + 1}", "server": f"{pair.server_outer}:{port}"},
                "second": None,
                "geometry": {
                    "path_mtu": path_mtu,
                    "max_record_bytes": path_mtu - 70,
                    "max_bootstrap_bytes": path_mtu - 70,
                    "charged_overhead_bytes": 70,
                    "bootstrap_overhead_bytes": 70,
                    "framing_bytes": 5,
                },
                "transport": {"kind": "tls", "record_timeout_micros": 5_000_000},
            }))
            if tcp_raw_capsule:
                srv_args += ["--tcp-raw-capsule", "on"]
                cli_args += ["--tcp-raw-capsule", "on"]
            cover_arg = "tls-like"
        else:
            mpol.write_text(json.dumps({
                "version": 1,
                "first": {"client": f"{pair.client_outer}:{port + 1}", "server": f"{pair.server_outer}:{port}"},
                "second": None,
                "geometry": {
                    "path_mtu": path_mtu,
                    "max_record_bytes": path_mtu - 156,
                    "max_bootstrap_bytes": path_mtu - 204,
                    "charged_overhead_bytes": 156,
                    "bootstrap_overhead_bytes": 204,
                    "framing_bytes": 0,
                },
                "transport": {
                    "kind": "quic",
                    "application_id": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                    "queued_datagrams": 128,
                    "control_window_bytes": 131072,
                    "idle_timeout_micros": 30_000_000,
                    "io_timeout_micros": 5_000_000,
                },
            }))
            cover_arg = "quic-like"
        srv_args += [
            "--udp-cover", cover_arg,
            "--maintained-policy", str(mpol),
            "--listen", f"{pair.server_outer}:{port}",
            "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
        ]
        cli_args += [
            "--udp-cover", cover_arg,
            "--maintained-policy", str(mpol),
            "--remote", f"{pair.server_outer}:{port}",
            "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
        ]
        if carrier == "tcp":
            cli_args += ["--sni", "cdn.example.net"]
    elif carrier == "raw-packet":
        # Restrict the rule to the exact pair of endpoints in the two private namespaces.
        for ns, lip, lport, pip, pport in [
            (pair.server, pair.server_outer, port, pair.client_outer, port + 1),
            (pair.client, pair.client_outer, port + 1, pair.server_outer, port),
        ]:
            run(
                *stream.ns_cmd(
                    ns, "iptables", "-I", "OUTPUT", "1",
                    "-p", "tcp", "-s", lip, "--sport", str(lport),
                    "-d", pip, "--dport", str(pport),
                    "--tcp-flags", "RST", "RST",
                    "-m", "mark", "!", "--mark", hex(77),
                    "-j", "DROP",
                )
            )
        pkt_cfg = {
            "mtu": path_mtu,
            "protection": "aead",
            "queue_packets": 64,
            "horizon_bytes": 1_048_576,
            "minimum_transfer_bytes": 65536,
            "bytes_per_second": 125_000_000,
            "packets_per_second": 200_000,
            "burst_bytes": 1_048_576,
            "burst_packets": 1024,
            "max_key_packets": 268_435_456,
            "max_key_bytes": 1_099_511_627_776,
        }
        rpol_srv = cdir / "raw_srv.json"
        rpol_cli = cdir / "raw_cli.json"
        rpol_srv.write_text(json.dumps({
            "version": 1,
            "profile": "raw-common-carrier-v1",
            "forward": {"local": f"{pair.server_outer}:{port}", "peer": f"{pair.client_outer}:{port + 1}"},
            "reverse": None,
            "packet": pkt_cfg,
        }))
        rpol_cli.write_text(json.dumps({
            "version": 1,
            "profile": "raw-common-carrier-v1",
            "forward": {"local": f"{pair.client_outer}:{port + 1}", "peer": f"{pair.server_outer}:{port}"},
            "reverse": None,
            "packet": pkt_cfg,
        }))
        srv_args += [
            "--udp-cover", "tls-like",
            "--raw-policy", str(rpol_srv), "--raw-mark", "77",
            "--listen", f"{pair.server_outer}:{port}",
            "--cert", str(sec / "server.crt"), "--key", str(sec / "server.key"),
        ]
        cli_args += [
            "--udp-cover", "tls-like",
            "--raw-policy", str(rpol_cli), "--raw-mark", "77",
            "--remote", f"{pair.server_outer}:{port}",
            "--ca", str(sec / "server.crt"), "--server-name", "l2tunnel.local",
        ]
    else:
        raise ValueError(f"unsupported Common carrier {carrier}")
    return srv_args, cli_args


def hub_commands(ctl: Path, daemon: Path, pair: stream.Pair, tmp: Path, *, carrier: str, layer: str,
                 engine: str, fec: str | None, device_mtu: int, port: int, tcp_raw_capsule: bool,
                 raw_mark: int | None = None, size_tap_frames: bool = False) -> tuple[list[str], list[str]]:
    """Provision the same peer for both Hub speed labs with their explicit transport choices."""
    mode = "l2-switch" if layer == "tap" else "l3-shared-tun"
    init_cmd = [str(ctl), "hub", "init", "--mode", mode, "--output", str(tmp)]
    if layer == "tap":
        init_cmd.extend(["--domain", "1::tun0"])
    else:
        init_cmd.extend(["--host-tun", "0:tun0"])

    if carrier in ("quic-like", "media-like", "tls-like", "openvpn-like"):
        init_cmd.extend(["--udp-bind", f"{pair.server_outer}:{port}"])
    elif carrier == "tcp":
        init_cmd.extend(["--tcp-bind", f"{pair.server_outer}:{port}"])
    elif carrier == "quic":
        init_cmd.extend(["--quic-bind", f"{pair.server_outer}:{port}"])
    elif carrier == "raw-packet" and raw_mark is not None:
        init_cmd.extend(["--raw-bind", f"{pair.server_outer}:{port}"])
        for ns, local_ip, peer_ip, pflag in (
            (pair.client, pair.client_outer, pair.server_outer, "--dport"),
            (pair.server, pair.server_outer, pair.client_outer, "--sport"),
        ):
            run(
                *stream.ns_cmd(
                    ns, "iptables", "-I", "OUTPUT", "1",
                    "-p", "tcp", "-s", local_ip, "-d", peer_ip,
                    pflag, str(port), "--tcp-flags", "RST", "RST",
                    "-m", "mark", "!", "--mark", hex(raw_mark), "-j", "DROP",
                )
            )
    else:
        raise ValueError(f"unsupported hub carrier {carrier}")
    run(*init_cmd)

    peer_cmd = [
        str(ctl), "hub", "add-peer",
        "--hub-dir", str(tmp),
        "--name", "bench",
        "--carrier", carrier,
        "--remote", f"{pair.server_outer}:{port}",
        "--device", "tun0",
    ]
    if layer == "tap":
        peer_cmd.extend(["--domain-id", "1"])
    else:
        peer_cmd.extend(["--allowed-ips", f"{pair.client_inner}/32", "--assigned-ipv4", pair.client_inner])
    run(*peer_cmd)

    srv_path = tmp / "hub-server.json"
    cli_path = tmp / "client-bench.json"
    server = json.loads(srv_path.read_text())
    client = json.loads(cli_path.read_text())
    if size_tap_frames and layer == "tap" and server.get("domains"):
        server["domains"][0]["max_frame_bytes"] = max(device_mtu + 18, 1518)
    client.update(engine=engine, device_mtu=device_mtu, path_mtu=1400)
    if fec is not None:
        client["fec"] = fec
    if carrier == "raw-packet":
        server["raw_mark"] = client["raw_mark"] = raw_mark
    if carrier == "tcp" and tcp_raw_capsule:
        server["tcp_raw_capsule"] = client["tcp_raw_capsule"] = "on"
    srv_path.write_text(json.dumps(server, indent=2))
    cli_path.write_text(json.dumps(client, indent=2))
    return ([str(daemon), "hub-serve", "--config", str(srv_path)],
            [str(daemon), "hub-connect", "--config", str(cli_path)])
