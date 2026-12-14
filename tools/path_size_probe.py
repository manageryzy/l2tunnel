"""Bounded two-host Linux IPv4 size check for an authorized path.

Read a fresh shared 32-byte secret as one hex line on stdin. Only use a
candidate MSS for a separate TCP comparison. UDP and TCP can take different
paths. This diagnostic never edits a profile or opens a tunnel.
"""
from __future__ import annotations

import argparse
import errno
import hmac
import ipaddress
import json
import os
import socket
import sys
import time

# Linux uapi/linux/in.h. Older Python builds do not export these constants.
IP_MTU_DISCOVER = getattr(socket, "IP_MTU_DISCOVER", 10)
IP_PMTUDISC_DO = getattr(socket, "IP_PMTUDISC_DO", 2)
IP_MTU = getattr(socket, "IP_MTU", 14)
SIZES = (1200, 1280, 1400, 1440, 1476, 1492, 1500)
ROUNDS = 8
SCHEDULE = SIZES * ROUNDS
UDP_HEADERS = 28
TCP_HEADERS = 40
TAG = 32
INTERVAL = 0.05
TAIL = 1.5
REQUEST = b"l2tunnel/size-check/request/v1\0"
REPLY = b"l2tunnel/size-check/reply/v1\0"


def address(value: str) -> str:
    ip = ipaddress.IPv4Address(value)
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or int(ip) >> 24 == 0:
        raise ValueError("expected a unicast IPv4 address")
    return str(ip)


def signed(key: bytes, domain: bytes, body: bytes) -> bytes:
    return body + hmac.digest(key, domain + body, "sha256")


def valid(key: bytes, domain: bytes, packet: bytes) -> bool:
    if not packet or packet[0] >= len(SCHEDULE) or len(packet) + UDP_HEADERS != SCHEDULE[packet[0]]:
        return False
    return hmac.compare_digest(packet[-TAG:], hmac.digest(key, domain + packet[:-TAG], "sha256"))


def send(sock, packet, peer, rejected):
    try:
        return sock.sendto(packet, peer) == len(packet)
    except OSError as error:
        if error.errno != errno.EMSGSIZE:
            raise
        rejected.add(packet[0])
        return False


def receive(sock, remaining):
    sock.settimeout(remaining)
    try:
        # One extra byte ensures an oversized datagram cannot be a valid prefix.
        return sock.recvfrom(max(SIZES) - UDP_HEADERS + 1)
    except TimeoutError:
        return b"", None


def serve(sock, key, peer_ip, deadline):
    """Pin the first authenticated source port and reply once per index."""
    remote = None
    seen, replied, rejected = set(), set(), set()
    while len(seen) < len(SCHEDULE) and (remaining := deadline - time.monotonic()) > 0:
        packet, peer = receive(sock, remaining)
        if not peer or peer[0] != peer_ip or (remote and peer != remote):
            continue
        if not valid(key, REQUEST, packet) or packet[0] in seen:
            continue
        if remote is None:
            remote = peer
            deadline = min(deadline, time.monotonic() + INTERVAL * len(SCHEDULE) + TAIL)
        seen.add(packet[0])
        if send(sock, signed(key, REPLY, packet[:-TAG]), peer, rejected):
            replied.add(packet[0])
    return dict(received=sorted(seen), replied=sorted(replied), emsgsize=sorted(rejected))


def summarize(sent, echoed, rejected, before, after):
    rows = []
    candidate = None
    for size in SIZES:
        ids = {i for i, mtu in enumerate(SCHEDULE) if mtu == size}
        hits = len(ids & echoed)
        rows.append(dict(ip_bytes=size, sent=len(ids & sent), echoed=hits, emsgsize=len(ids & rejected)))
        if hits >= 2 and size <= after:
            candidate = size - TCP_HEADERS
    return dict(route_mtu_before=before, route_mtu_after=after, sizes=rows,
                sent=sorted(sent), echoed=sorted(echoed), emsgsize=sorted(rejected),
                candidate_tcp_mss=candidate)


def measure(sock, key, peer):
    sock.connect(peer)
    before = sock.getsockopt(socket.IPPROTO_IP, IP_MTU)
    sent, echoed, rejected = {}, set(), set()
    start = time.monotonic()
    deadline = start + INTERVAL * len(SCHEDULE) + TAIL
    receive_emsgsize = 0
    index = 0
    next_send = start
    while (now := time.monotonic()) < deadline:
        if index < len(SCHEDULE) and now >= next_send:
            length = SCHEDULE[index] - UDP_HEADERS - TAG
            body = bytes([index]) + os.urandom(length - 1)
            if send(sock, signed(key, REQUEST, body), peer, rejected):
                sent[index] = body
            index += 1
            next_send = now + INTERVAL
            continue
        wait_until = min(next_send, deadline) if index < len(SCHEDULE) else deadline
        try:
            packet, source = receive(sock, wait_until - now)
        except OSError as error:
            # Linux can report a previous datagram's PMTU error on recvfrom.
            # No sequence is known. Keep this separate from rejected sends.
            if error.errno != errno.EMSGSIZE:
                raise
            receive_emsgsize += 1
            continue
        if source == peer and valid(key, REPLY, packet) and sent.get(packet[0]) == packet[:-TAG]:
            echoed.add(packet[0])
    if index != len(SCHEDULE):
        raise TimeoutError("incomplete probe schedule")
    after = sock.getsockopt(socket.IPPROTO_IP, IP_MTU)
    result = summarize(set(sent), echoed, rejected, before, after)
    result["receive_emsgsize"] = receive_emsgsize
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("serve", "measure"))
    parser.add_argument("--bind", required=True, type=address, help="Local unicast IPv4 address")
    parser.add_argument("--peer", required=True, type=address, help="Authorized peer IPv4 address as seen here")
    parser.add_argument("--port", required=True, type=int, help="UDP server port (1024 through 65535)")
    args = parser.parse_args()
    if sys.platform != "linux" or not 1024 <= args.port <= 65535:
        parser.error("requires Linux and a nonprivileged UDP server port")
    try:
        key = bytes.fromhex(sys.stdin.readline(66).strip())
    except ValueError:
        key = b""
    if len(key) != 32:
        parser.error("provide one fresh 32-byte secret as 64 hexadecimal digits on stdin")
    server = args.role == "serve"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        sock.bind((args.bind, args.port if server else 0))
        if server:
            print("ready", file=sys.stderr, flush=True)
            result = serve(sock, key, args.peer, time.monotonic() + 20)
        else:
            result = measure(sock, key, (args.peer, args.port))
    print(json.dumps(result))
    return 0 if (result["replied"] if server else result["candidate_tcp_mss"]) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as error:
        # Preserve an actionable error without logging addresses or key input.
        print(json.dumps(dict(error=type(error).__name__, errno=error.errno)), file=sys.stderr)
        raise SystemExit(2) from None
