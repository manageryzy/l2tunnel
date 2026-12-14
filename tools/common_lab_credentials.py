"""Temporary TLS, member, admission and Noise keys for isolated Common labs."""
import os
from pathlib import Path


def generate(ctl: Path, sec: Path, run) -> None:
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
