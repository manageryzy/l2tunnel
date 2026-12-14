#!/usr/bin/env python3
"""Dedicated fixed-credit TUN proxy qualification; dry run unless --apply is explicit."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

try:
    from . import netns_lab
except ImportError:
    import netns_lab


def common_lab():
    """Keep non-proxy frozen workers independent of the proxy plan and keys."""
    if __package__:
        from . import proxy_common_lab
    else:
        import proxy_common_lab
    return proxy_common_lab


ROOT = Path(__file__).resolve().parents[1]
CAPTURE_LIMIT = 32 * 1024 * 1024
LOG_LIMIT = RECEIPT_LIMIT = 4 * 1024 * 1024
# Reserve two escaped error strings plus RPC timing and socket cleanup.
ERROR_JSON_LIMIT = 8192
CASE_RESULT_RESERVE = 2 * ERROR_JSON_LIMIT + 8192
PACKET_LIMIT = 8192
MAX_CAPTURE_PACKET_LIMIT = 32768
REPLY_LIMIT = 8192
PAYLOAD_LENGTHS = (65537, 32771)
BOUNDS = {'case': 300, 'command': 15, 'startup': 40, 'transfer': 30, 'ping': 5,
          'rpc': 2, 'drain_observation': 127, 'runtime_drain': 120, 'local_grace': 5,
          'probe_inactivity': 5, 'namespace_cleanup': 30}


class EvidenceBound(ValueError):
    """A finite evidence allocation was reached. The case cannot pass."""


class CaptureBound(EvidenceBound):
    """A finite capture allocation was reached; this cannot qualify evidence."""


def validated_packet_limit(value: int) -> int:
    if type(value) is not int or not 2 <= value <= MAX_CAPTURE_PACKET_LIMIT:
        raise ValueError('capture packet limit must be integer 2..32768')
    return value


def validated_capture_limits(value: dict[str, int] | None = None) -> dict[str, int]:
    surfaces = ('a_native', 'b_native', 'a_wan', 'b_wan')
    if value is None:
        return {key: PACKET_LIMIT for key in surfaces}
    if type(value) is not dict or set(value) != set(surfaces):
        raise ValueError('capture limit map requires exactly four surfaces')
    return {key: validated_packet_limit(value[key]) for key in surfaces}


class Unsupported(RuntimeError):
    """An observation cannot establish the frozen supported profile."""


def strict_json(raw: bytes | str):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError(f'duplicate JSON field: {key}')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs)


def remaining(deadline: float, cap: float) -> float:
    value = min(deadline - time.monotonic(), cap)
    if value <= 0:
        raise TimeoutError('original stage/case deadline exhausted')
    return value


def command(argv: list[str], deadline: float, cap: float = 15) -> str:
    result = subprocess.run(argv, capture_output=True, text=True,
                            timeout=remaining(deadline, cap), check=False)
    if len(result.stdout) + len(result.stderr) > LOG_LIMIT:
        raise RuntimeError('command output exceeds fixed log bound')
    if result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}): {argv!r}\n{result.stdout}{result.stderr}')
    return result.stdout


def bounded_lab(operation, spec, directory, deadline):
    """Preserve the authoritative journal while bounding its command runner locally."""
    original = netns_lab.run
    def bounded(argv):
        result = subprocess.run(argv, check=True, capture_output=True, text=True,
                                timeout=remaining(deadline, BOUNDS['command']))
        if len(result.stdout) + len(result.stderr) > LOG_LIMIT:
            raise RuntimeError('namespace command output exceeds fixed bound')
        return result
    netns_lab.run = bounded
    try:
        operation(spec, directory)
    finally:
        netns_lab.run = original


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def source_hashes(root: Path = ROOT) -> dict[str, str]:
    """Hash build inputs and vendor provenance, excluding generated caches/targets."""
    sources = {root / 'Cargo.toml', root / 'Cargo.lock', root / 'tools/proxy_native_smoke.py',
               root / 'tools/test_proxy_native_smoke.py', root / 'tools/netns_lab.py',
               root / 'tools/common_lab_credentials.py', root / 'tools/proxy_common_lab.py',
               root / 'tools/proxy_common_plan.json'}
    for name in ('.cargo/config.toml', 'rust-toolchain.toml'):
        path = root / name
        if path.is_file(): sources.add(path)
    for name in ('crates', 'apps', 'third_party'):
        sources.update(path for path in (root / name).rglob('*') if path.is_file()
                       and not {'__pycache__', '.git'}.intersection(path.relative_to(root).parts))
    return {str(path.relative_to(root)): file_hash(path) for path in sorted(sources)}


def verified_build_receipt(path: Path, binary: Path) -> dict:
    """Verify recorded build consistency, without attributing later cwd edits to it."""
    if path.stat().st_size > RECEIPT_LIMIT:
        raise ValueError('build receipt exceeds fixed bound')
    value = strict_json(path.read_bytes())
    if (not isinstance(value, dict) or value.get('status') != 'passed'
            or value.get('exit_code') != 0 or value.get('source_stable_during_build') is not True
            or value.get('changed_during_build') != []):
        raise ValueError('successful source-stable build receipt required')
    before, after = value.get('source_sha256_before'), value.get('source_sha256_after')
    if (not isinstance(before, dict) or not before or before != after
            or any(not isinstance(name, str) or Path(name).is_absolute() or '..' in Path(name).parts
                   or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                   for name, digest in before.items())
            or value.get('binary_sha256') != file_hash(binary)):
        raise ValueError('build source maps or immutable binary hash mismatch')
    return value


def receipt_error(error: Exception) -> str:
    """Keep the existing character cap and also bound the escaped JSON size."""
    text = str(error)[:4096]
    while len(json.dumps(text)) > ERROR_JSON_LIMIT:
        text = text[:len(text) // 2]
    return text


class Receipt:
    """Exclusive initial publication and bounded atomic updates, including failures."""
    def __init__(self, path: Path, value: dict):
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
        self.path, self.value = path, {}
        self.update(**value)

    def update(self, *, stage_evidence=False, **fields):
        value = {**self.value, **fields}
        encoded = (json.dumps(value, separators=(',', ':'), sort_keys=True) + '\n').encode()
        limit = RECEIPT_LIMIT - CASE_RESULT_RESERVE if stage_evidence else RECEIPT_LIMIT
        if len(encoded) > limit:
            raise EvidenceBound(f'receipt exceeds fixed bound ({len(encoded)} > {limit} bytes)')
        with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix='.receipt-', delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(encoded)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
                if self.value:
                    os.replace(temporary, self.path)
                else:
                    os.link(temporary, self.path)
            finally:
                temporary.unlink(missing_ok=True)
        self.value = strict_json(encoded)


def policy() -> dict:
    return {'version': 1, 'channels': 16, 'time_wait_reset': 'maintained', 'routes': [
        {'source': source, 'destination': destination, 'ports': {'first': 24451, 'last': 24451}}
        for source, destination in [('198.19.0.1/32', '198.19.0.2/32'),
                                    ('fd42:12:19::1/128', 'fd42:12:19::2/128')]]}


def case_plan(lab_id: str, duplex: str) -> dict:
    if duplex not in ('full', 'half'):
        raise ValueError('explicit full or half duplex required')
    spec = netns_lab.LabSpec(lab_id + ('-f' if duplex == 'full' else '-h'))
    flows = []
    for stage, port, reverse, offset in [('owned', 24451, False, 0),
                                         ('denied', 24452, False, 10),
                                         ('reverse', 24451, True, 20)]:
        for family in (4, 6):
            a, b = (('198.19.0.1', '198.19.0.2') if family == 4
                    else ('fd42:12:19::1', 'fd42:12:19::2'))
            flows.append({'stage': stage, 'family': family, 'client_side': 'b' if reverse else 'a',
                          'server_side': 'a' if reverse else 'b', 'source': b if reverse else a,
                          'destination': a if reverse else b, 'source_port': 32000 + offset + family,
                          'destination_port': port, 'split': stage == 'owned'})
    return {'case': f'tun-{duplex}-clean', 'lab_id': spec.lab_id, 'namespaces': spec.namespaces,
            'duplex': duplex, 'lanes': 1 if duplex == 'full' else 2, 'bounds_seconds': BOUNDS,
            'initial_topology_commands': netns_lab.plan_document(spec)['commands'],
            'clean_override': {'one_way_delay_ms': 0, 'loss_percent': 0, 'mtu': 1500},
            'policy': policy(), 'flows': flows,
            'profile': ['--traffic', 'proxy', '--carrier', 'tcp', '--layer', 'tun', '--device', 'tun0',
                        '--record-profile', 'common', '--proxy-close', 'retained',
                        '--udp-cover', 'tls-like', '--noise-profile', 'ik', '--compression', 'off', '--max-packet', '1600',
                        '--duplex', duplex],
            'qualification': 'clean', 'tls': common_lab().tls_policy(duplex),
            'capture_packet_limits': validated_capture_limits(),
            'acceptance': 'exact split IPv4/IPv6 TCP, transparent ICMP/denial/reverse, native FIN, peer closure, cleanup'}


STATUS_FIELDS = {'phase', 'flows', 'active', 'stopped', 'retired', 'queued_bytes', 'queued_records',
                 'transparent_admitted_bytes', 'transparent_admitted_packets', 'native_confirmed_packets'}
CLOSE_FIELDS = {'local_user_records', 'peer_user_records', 'local_transparent_packets',
                'native_confirmed_packets', 'clean_flows', 'stopped_flows', 'tls_lanes_closed'}


def integers(value: dict, fields: set[str]):
    if any(type(value.get(key)) is not int or not 0 <= value[key] < 2**64 for key in fields):
        raise ValueError('missing or invalid bounded integer counter')


def validate_proxy_snapshot(response: dict, digest: str | None = None, phase: str | None = None,
                            allow_starting: bool = False) -> dict:
    if (not isinstance(response, dict) or set(response) != {'version', 'ok', 'code', 'state'}
            or response['version'] != 1 or type(response['version']) is not int
            or response['ok'] is not True or not isinstance(response['code'], str)
            or len(response['code']) > 64):
        raise ValueError('invalid local response envelope')
    state = response['state']
    if (not isinstance(state, dict) or set(state) != {'epoch', 'phase', 'compression', 'proxy'}
            or type(state['epoch']) is not int or state['epoch'] != 1 or state['compression'] != 'off'):
        raise ValueError('response is not the exact immutable proxy profile')
    proxy = state['proxy']
    if (not isinstance(proxy, dict) or set(proxy) - {'common'} != {'digest', 'drain_accepted', 'runtime', 'terminal'}
            or ('common' in proxy and not isinstance(proxy['common'], dict))
            or type(proxy['drain_accepted']) is not bool
            or not isinstance(proxy['digest'], str) or not re.fullmatch('[0-9a-f]{64}', proxy['digest'])
            or digest is not None and proxy['digest'] != digest):
        raise ValueError('proxy profile digest or fields mismatch')
    runtime = proxy['runtime']
    if runtime is None and allow_starting and state['phase'] == 'Starting' and proxy['terminal'] is None:
        return proxy
    if not isinstance(runtime, dict) or set(runtime) != STATUS_FIELDS:
        raise ValueError('actual runtime snapshot required')
    integers(runtime, STATUS_FIELDS - {'phase'})
    if runtime['phase'] not in ('Starting', 'Forwarding', 'Quiescing', 'Closing', 'Closed', 'Failed'):
        raise ValueError('unknown runtime phase')
    if state['phase'] != runtime['phase'] or phase is not None and runtime['phase'] != phase:
        raise ValueError('runtime phase mismatch')
    terminal = proxy['terminal']
    if terminal is not None:
        if not isinstance(terminal, dict):
            raise ValueError('invalid terminal result')
        if terminal.get('outcome') == 'closed' and set(terminal) == {'outcome', 'report'}:
            if not isinstance(terminal['report'], dict) or set(terminal['report']) != CLOSE_FIELDS:
                raise ValueError('invalid final report')
            integers(terminal['report'], CLOSE_FIELDS)
        elif (terminal.get('outcome') == 'failed' and set(terminal) == {'outcome', 'error'}
              and isinstance(terminal['error'], str) and len(terminal['error']) <= 256):
            pass
        else:
            raise ValueError('unknown or oversized terminal outcome')
    return proxy


def verify_peer_closures(peers: dict[str, dict], lanes: int, expected_owners: int = 2, *,
                         session=None) -> dict:
    if set(peers) != {'a', 'b'} or lanes not in (1, 2):
        raise ValueError('two exact peer completions required')
    reports = {}
    digest = None
    for side, response in peers.items():
        observed = validate_proxy_snapshot(response, digest, 'Closed')
        digest = observed['digest']
        if observed['terminal'] is None or observed['terminal']['outcome'] != 'closed':
            raise ValueError('acceptance/status is not terminal closure')
        report = observed['terminal']['report']
        # The Common driver owns TLS. Only the old frame actor counted its
        # TLS lanes in this field. Common lanes are verified on both peers.
        if session is None:
            if 'common' in observed:
                raise ValueError('Common closure needs the original authenticated session')
        else:
            plan, offline, identity = session
            if (lanes != plan['lanes'] or common_lab().authenticated_identity(observed, plan, side, offline) != identity):
                raise ValueError('Common terminal identity differs from startup')
        if (report['tls_lanes_closed'] != (0 if session else lanes)
                or report['clean_flows'] != expected_owners
                or report['stopped_flows'] != 0 or observed['runtime']['flows'] != expected_owners
                or observed['runtime']['active'] != 0 or observed['runtime']['stopped'] != 0
                or observed['runtime']['queued_records'] != 0 or observed['runtime']['queued_bytes'] != 0):
            raise ValueError('proxy owners or original TLS lanes did not drain cleanly')
        reports[side] = report
    for a, b in ((reports['a'], reports['b']), (reports['b'], reports['a'])):
        if (a['local_user_records'] != b['peer_user_records']
                or a['local_transparent_packets'] != b['native_confirmed_packets']):
            raise ValueError('cross-peer exact native/user fences disagree')
    return reports


class RpcTimeout(TimeoutError):
    """One failed local exchange, without paths or request and reply contents."""

    def __init__(self, details: dict):
        self.details = details
        super().__init__(f"local {details['action']} timed out during {details['phase']}")


def rpc(path: Path, action: str, deadline: float, *, side=None, poll=None) -> dict:
    start = time.monotonic()
    cpu = time.thread_time()
    end = min(deadline, start + BOUNDS['rpc'])
    phase, since, received = 'setup', start, 0

    def budget(next_phase: str) -> float:
        # Charge time to the operation just completed, even if it succeeded
        # after the deadline. Never submit a drain after an expired connect.
        nonlocal phase, since
        now = time.monotonic()
        if now >= end:
            raise TimeoutError('local RPC deadline exhausted')
        if next_phase != phase:
            phase, since = next_phase, now
        return end - now

    def receive(stream, name, length):
        nonlocal received
        result = bytearray()
        while len(result) < length:
            stream.settimeout(budget(name))
            chunk = stream.recv(length - len(result))
            received += len(chunk)
            if not chunk:
                raise ValueError('truncated local response')
            result.extend(chunk)
        return bytes(result)

    try:
        payload = json.dumps({'version': 1, 'action': {'command': action}}, separators=(',', ':')).encode()
        request = struct.pack('!I', len(payload)) + payload
        budget('socket')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(budget('connect'))
            stream.connect(str(path))
            stream.settimeout(budget('send'))
            stream.sendall(request)
            length, = struct.unpack('!I', receive(stream, 'reply_length', 4))
            if not 0 < length <= REPLY_LIMIT:
                raise ValueError('local reply exceeds fixed bound')
            body = receive(stream, 'reply_body', length)
            budget('decode')
            result = strict_json(body)
            budget('close')
        budget('done')
        return result
    except TimeoutError as error:
        now = time.monotonic()
        raise RpcTimeout(dict(action=action, side=side, drain_poll=poll, phase=phase,
                              start_monotonic=start, deadline_monotonic=end,
                              limit='stage_or_case' if end == deadline else 'rpc',
                              elapsed_seconds=now - start, phase_seconds=now - since,
                              thread_cpu_seconds=time.thread_time() - cpu,
                              reply_bytes=received)) from error


def payload(length: int, seed: int) -> bytes:
    return bytes((i * 73 + seed) & 255 for i in range(length))


def probe_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description='Internal finite kernel TCP probe')
    parser.add_argument('role', choices=['listen', 'connect'])
    parser.add_argument('source', type=ipaddress.ip_address)
    parser.add_argument('destination', type=ipaddress.ip_address)
    parser.add_argument('source_port', type=int)
    parser.add_argument('destination_port', type=int)
    args = parser.parse_args(argv)
    if args.source.version != args.destination.version or not all(0 < p <= 65535 for p in (args.source_port, args.destination_port)):
        raise ValueError('invalid probe tuple')
    family = socket.AF_INET if args.source.version == 4 else socket.AF_INET6
    end = time.monotonic() + BOUNDS['transfer']
    source, destination = (str(args.source), args.source_port), (str(args.destination), args.destination_port)
    listener = None
    if args.role == 'listen':
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(destination)
        listener.listen(1)
        listener.settimeout(remaining(end, BOUNDS['transfer']))
        print('Listening', flush=True)
        stream, _ = listener.accept()
        outgoing, expected = payload(PAYLOAD_LENGTHS[1], 29), payload(PAYLOAD_LENGTHS[0], 11)
    else:
        stream = socket.socket(family, socket.SOCK_STREAM)
        stream.bind(source)
        stream.settimeout(remaining(end, BOUNDS['transfer']))
        stream.connect(destination)
        outgoing, expected = payload(PAYLOAD_LENGTHS[0], 11), payload(PAYLOAD_LENGTHS[1], 29)
    errors = []
    def send():
        try:
            for offset in range(0, len(outgoing), 4096):
                stream.settimeout(remaining(end, BOUNDS['probe_inactivity']))
                stream.sendall(outgoing[offset:offset + 4096])
            stream.shutdown(socket.SHUT_WR)
        except Exception as error:
            errors.append(error)
    worker = threading.Thread(target=send, daemon=True)
    worker.start()
    received = bytearray()
    try:
        while True:
            stream.settimeout(remaining(end, BOUNDS['probe_inactivity']))
            chunk = stream.recv(min(4096, len(expected) + 1 - len(received)))
            if not chunk:
                break
            received.extend(chunk)
            if len(received) > len(expected):
                raise ValueError('native probe received excess bytes')
        worker.join(remaining(end, BOUNDS['probe_inactivity']))
        if worker.is_alive() or errors or received != expected:
            raise RuntimeError(f'native probe send/read/EOF failed: {errors!r}')
        print(json.dumps({'role': args.role, 'source': list(source), 'destination': list(destination),
                          'sent_bytes': len(outgoing), 'received_bytes': len(received),
                          'sent_sha256': hashlib.sha256(outgoing).hexdigest(),
                          'received_sha256': hashlib.sha256(received).hexdigest(), 'eof': True}), flush=True)
    finally:
        stream.close()
        if listener is not None:
            listener.close()
    return 0


def verify_probe(result: dict, flow: dict, role: str) -> None:
    if (set(result) != {'role', 'source', 'destination', 'sent_bytes', 'received_bytes',
                       'sent_sha256', 'received_sha256', 'eof'} or result['role'] != role
            or result['source'] != [flow['source'], flow['source_port']]
            or result['destination'] != [flow['destination'], flow['destination_port']]
            or result['eof'] is not True):
        raise ValueError('native probe identity/EOF mismatch')
    integers(result, {'sent_bytes', 'received_bytes'})
    first, second = payload(PAYLOAD_LENGTHS[0], 11), payload(PAYLOAD_LENGTHS[1], 29)
    sent, received = (first, second) if role == 'connect' else (second, first)
    if (result['sent_bytes'] != len(sent) or result['received_bytes'] != len(received)
            or result['sent_sha256'] != hashlib.sha256(sent).hexdigest()
            or result['received_sha256'] != hashlib.sha256(received).hexdigest()):
        raise ValueError('native probe byte/hash mismatch')


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


@dataclass(frozen=True)
class Packet:
    source: str
    destination: str
    protocol: int
    source_port: int
    destination_port: int
    sequence: int
    flags: int
    raw: bytes


def decode_ip(raw: bytes) -> Packet:
    if not raw:
        raise ValueError('empty IP packet')
    version = raw[0] >> 4
    if version == 4:
        if len(raw) < 20:
            raise ValueError('truncated IPv4')
        size, fragment = struct.unpack('!HH', raw[2:4] + raw[6:8])
        header = (raw[0] & 15) * 4
        if header != 20 or fragment & 0x3fff:
            raise Unsupported('IP options/fragment capture not supported by clean gate')
        if size < header or size > len(raw) or checksum(raw[:header]):
            raise ValueError('IPv4 size/header checksum')
        source, destination = raw[12:16], raw[16:20]
        protocol, body = raw[9], raw[header:size]
        pseudo = source + destination + bytes([0, protocol]) + struct.pack('!H', len(body))
    elif version == 6:
        if len(raw) < 40:
            raise ValueError('truncated IPv6')
        size = 40 + struct.unpack('!H', raw[4:6])[0]
        if size <= 40 or size > len(raw):
            raise ValueError('IPv6 size')
        source, destination, protocol = raw[8:24], raw[24:40], raw[6]
        body = raw[40:size]
        pseudo = source + destination + struct.pack('!I', len(body)) + bytes([0, 0, 0, protocol])
    else:
        raise Unsupported('unknown IP version')
    if size > 1500:
        raise ValueError('whole IP packet exceeds frozen MTU')
    sport = dport = seq = flags = 0
    if protocol == 6:
        if len(body) < 20 or not 20 <= (body[12] >> 4) * 4 <= len(body) or checksum(pseudo + body):
            raise ValueError('TCP length/checksum')
        sport, dport, seq = struct.unpack('!HHI', body[:8])
        flags = body[13]
    elif protocol in (1, 58):
        if len(body) < 8 or checksum(body if protocol == 1 else pseudo + body):
            raise ValueError('ICMP length/checksum')
    else:
        raise Unsupported('unexpected native IP protocol/extension')
    return Packet(str(ipaddress.ip_address(source)), str(ipaddress.ip_address(destination)),
                  protocol, sport, dport, seq, flags, raw[:size])


def read_pcap(path: Path, packet_limit: int = PACKET_LIMIT) -> list[Packet]:
    packet_limit = validated_packet_limit(packet_limit)
    if path.stat().st_size > CAPTURE_LIMIT:
        raise CaptureBound('capture file exceeds fixed bound')
    data = path.read_bytes()
    magic = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
             b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
    if len(data) < 24 or data[:4] not in magic:
        raise Unsupported('unsupported/truncated capture format')
    endian = magic[data[:4]]
    major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHIIII', data[4:24])
    if (major, minor) != (2, 4) or snaplen < 1500 or linktype not in (1, 101, 113, 276):
        raise Unsupported('unsupported capture link/version/snapshot')
    packets, cursor, count = [], 24, 0
    while cursor < len(data):
        if len(data) - cursor < 16:
            raise ValueError('truncated capture record header')
        _, _, captured, original = struct.unpack(endian + 'IIII', data[cursor:cursor + 16])
        cursor += 16
        if captured != original or captured > 65535 + 20 or captured > len(data) - cursor:
            raise ValueError('truncated/oversized capture record')
        frame = data[cursor:cursor + captured]
        cursor += captured
        count += 1
        if count >= packet_limit:
            raise CaptureBound('capture packet cap exhausted')
        offset, ether = 0, None
        if linktype == 1:
            offset = 14
            if len(frame) < offset: raise ValueError('truncated Ethernet')
            ether = int.from_bytes(frame[12:14], 'big')
        elif linktype == 113:
            offset = 16
            if len(frame) < offset: raise ValueError('truncated SLL')
            ether = int.from_bytes(frame[14:16], 'big')
        elif linktype == 276:
            offset = 20
            if len(frame) < offset: raise ValueError('truncated SLL2')
            ether = int.from_bytes(frame[:2], 'big')
        if ether == 0x806:
            continue
        if ether not in (None, 0x800, 0x86dd):
            raise Unsupported('unknown captured link protocol')
        packet = decode_ip(frame[offset:])
        # Only Ethernet minimum-frame padding may follow the declared IP bytes.
        # Raw TUN captures must be exact; extra capture bytes cannot hide an MTU breach.
        trailing = len(frame) - offset - len(packet.raw)
        if trailing and (linktype == 101 or len(frame) - offset > 46):
            raise ValueError('unexpected bytes beyond declared IP packet')
        packets.append(packet)
    if not packets:
        raise ValueError('empty IP capture')
    return packets


def audit_native_captures(paths: dict[str, Path], flows: list[dict], lanes: int,
                          packet_limits: dict[str, int] | None = None) -> dict:
    if set(paths) != {'a_native', 'b_native', 'a_wan', 'b_wan'}:
        raise ValueError('four complete capture surfaces required')
    limits = validated_capture_limits(packet_limits)
    captures = {name: read_pcap(path, limits[name]) for name, path in paths.items()}
    evidence = []
    for flow in flows:
        def selected(p, reverse=False):
            first = (flow['source'], flow['source_port'])
            second = (flow['destination'], flow['destination_port'])
            if reverse: first, second = second, first
            return p.protocol == 6 and (p.source, p.source_port) == first and (p.destination, p.destination_port) == second
        initial, initial_ack = {}, {}
        for side in ('a', 'b'):
            packets = captures[f'{side}_native']
            initial[side] = [p for p in packets if selected(p) and p.flags & 0x12 == 2]
            initial_ack[side] = [p for p in packets if selected(p, True) and p.flags & 0x12 == 0x12]
            if (not initial[side] or not initial_ack[side]
                    or any(not any(selected(p, reverse) and p.flags & 1 for p in packets) for reverse in (False, True))):
                raise ValueError('missing complete native handshake/bidirectional FIN')
            if any((selected(p) or selected(p, True)) and p.flags & 4 for p in packets):
                raise ValueError('reset observed in clean native TCP gate')
        seqs = {side: sorted({p.sequence for p in initial[side]}) for side in ('a', 'b')}
        acknowledgers = {side: sorted({p.sequence for p in initial_ack[side]}) for side in ('a', 'b')}
        if flow['split']:
            if seqs['a'] == seqs['b'] and acknowledgers['a'] == acknowledgers['b']:
                raise ValueError('transparent handshake cannot prove independent proxy legs')
        elif not {p.raw for p in initial['a']}.intersection(p.raw for p in initial['b']):
            raise ValueError('bypass did not preserve an exact original SYN')
        evidence.append({'flow': flow, 'syn_sequences': seqs, 'synack_sequences': acknowledgers,
                         'both_fin': True, 'reset': False})
    carriers = {}
    for side in ('a', 'b'):
        packets = captures[f'{side}_wan']
        if any(p.source.startswith(('198.19.', 'fd42:12:19:')) or p.destination.startswith(('198.19.', 'fd42:12:19:')) for p in packets):
            raise ValueError('native tuple escaped directly to wan0')
        pairs = {(p.source, p.source_port, p.destination, p.destination_port) for p in packets
                 if p.protocol == 6 and p.flags & 0x12 == 2}
        if lanes not in (1, 2) or pairs != set(common_lab().LANES[:lanes]):
            raise ValueError('underlay does not contain exactly the original authenticated lanes')
        carriers[side] = sorted(pairs)
    if carriers['a'] != carriers['b']:
        raise ValueError('underlay carrier tuples disagree across captures')
    return {'flows': evidence, 'carriers': carriers,
            'packet_counts': {name: len(value) for name, value in captures.items()},
            'maximum_whole_ip_bytes': {name: max(map(lambda p: len(p.raw), value)) for name, value in captures.items()}}


def capture_counts(text: str, packet_limit: int = PACKET_LIMIT) -> dict:
    packet_limit = validated_packet_limit(packet_limit)
    result = {}
    for field in ('captured', 'received by filter', 'dropped by kernel'):
        matches = re.findall(rf'^(\d+) packets {field}$', text, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError('missing/duplicate complete capture counters')
        result[field] = int(matches[0])
    if result['captured'] >= packet_limit:
        raise CaptureBound('capture packet cap exhausted')
    if result['captured'] <= 0 or result['dropped by kernel']:
        raise ValueError('empty/exhausted/lossy capture')
    return result


def limited_child(maximum: int):
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (maximum, maximum))
    return limit


def stop(process: subprocess.Popen, interrupt=False):
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGINT if interrupt else signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def launch(argv: list[str], log: Path, cap=LOG_LIMIT) -> subprocess.Popen:
    with log.open('xb') as stream:
        return subprocess.Popen(argv, stdout=stream, stderr=subprocess.STDOUT,
                                preexec_fn=limited_child(cap))


def wait_log(process: subprocess.Popen, path: Path, marker: str, deadline: float):
    while marker not in read_log(path):
        if process.poll() is not None:
            raise RuntimeError(f'child exited before {marker}: {path.read_text()}')
        time.sleep(min(0.05, remaining(deadline, 0.05)))


def read_log(path: Path) -> str:
    if path.stat().st_size > LOG_LIMIT:
        raise ValueError('log exceeds fixed bound')
    return path.read_text()


def start_capture(argv: list[str], path: Path, deadline: float):
    process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               preexec_fn=limited_child(CAPTURE_LIMIT))
    initial = bytearray()
    try:
        while b'listening on' not in initial:
            if process.stderr is None or process.poll() is not None:
                raise RuntimeError('capture exited before readiness')
            ready, _, _ = select.select([process.stderr], [], [], remaining(deadline, 5))
            if not ready:
                raise TimeoutError('capture readiness deadline')
            part = os.read(process.stderr.fileno(), 4096)
            if not part:
                raise RuntimeError('capture stderr closed before readiness')
            initial.extend(part)
            if len(initial) > LOG_LIMIT:
                raise ValueError('capture diagnostics bound')
        path.write_bytes(initial)
        return process
    except Exception:
        stop(process)
        path.write_bytes(initial[:LOG_LIMIT])
        raise


def finish_capture(process: subprocess.Popen, path: Path,
                   packet_limit: int = PACKET_LIMIT) -> dict:
    packet_limit = validated_packet_limit(packet_limit)
    stop(process, interrupt=True)
    if process.stderr is None:
        raise RuntimeError('capture diagnostics pipe missing')
    tail = process.stderr.read(LOG_LIMIT + 1)
    process.stderr.close()
    prior = path.read_bytes()
    if len(prior) + len(tail) > LOG_LIMIT:
        raise ValueError('capture diagnostic bound')
    path.write_bytes(prior + tail)
    return capture_counts(read_log(path), packet_limit)


def offloads(namespace: str, interface: str, deadline: float) -> dict:
    prefix = ['ip', 'netns', 'exec', namespace, 'ethtool']
    names = {'tx-checksumming': 'tx', 'tcp-segmentation-offload': 'tso',
             'generic-segmentation-offload': 'gso', 'generic-receive-offload': 'gro'}
    before = command([*prefix, '-k', interface], deadline)
    changes = []
    for feature, option in names.items():
        found = re.search(rf'^{feature}: (on|off)(.*)$', before, re.MULTILINE)
        if found is None:
            raise Unsupported(f'offload evidence missing: {interface}/{feature}')
        if found[1] == 'on':
            if '[fixed]' in found[2]:
                raise Unsupported(f'cannot disable observed offload: {interface}/{feature}')
            changes += [option, 'off']
    if changes:
        command([*prefix, '-K', interface, *changes], deadline)
    after = command([*prefix, '-k', interface], deadline)
    if any(not re.search(rf'^{feature}: off(?: |$)', after, re.MULTILINE) for feature in names):
        raise Unsupported('owned path offloads remain enabled')
    return {'before': before, 'after': after}


def disable_underlay_ipv6(namespaces: dict, deadline: float) -> dict:
    """Suppress unrelated MLD only on the four owned IPv4 underlay interfaces."""
    evidence = {}
    for role, interface in [('endpoint_a', 'wan0'), ('endpoint_b', 'wan0'), ('router', 'a0'), ('router', 'b0')]:
        prefix = ['ip', 'netns', 'exec', namespaces[role], 'sysctl']
        key = f'net.ipv6.conf.{interface}.disable_ipv6'
        before = command([*prefix, '-n', key], deadline).strip()
        if before not in ('0', '1'):
            raise Unsupported('missing original underlay IPv6 state')
        command([*prefix, '-q', '-w', key + '=1'], deadline)
        after = command([*prefix, '-n', key], deadline).strip()
        if after != '1':
            raise Unsupported('owned IPv4 underlay IPv6 remains active')
        evidence[f'{role}/{interface}'] = {'before': int(before), 'after': int(after)}
    return evidence


def forwarding_pair(values, validate):
    """An unpublished control socket is not a runtime sample."""
    if set(values) != {'a', 'b'}:
        raise ValueError('two startup replies required')
    active = {}
    for side, value in values.items():
        if value == {'version': 1, 'ok': True, 'code': 'ok', 'state': None}:
            continue
        proxy = validate(value, allow_starting=True)
        if proxy['terminal'] is not None:
            raise ValueError(f'{side} failed before forwarding')
        if proxy['runtime'] and proxy['runtime']['phase'] == 'Forwarding':
            active[side] = proxy
    return active if len(active) == 2 else None


def cleanup_owned_sockets(owners: dict[Path, tuple[int, int]], processes: list) -> list[str]:
    """Remove only sockets inside unchanged private directories after all children exit."""
    if any(process.poll() is None for process in processes):
        raise RuntimeError('cannot remove private sockets while an owned child remains live')
    removed = []
    for path, identity in owners.items():
        # Open the exact retained parent without following a substituted symlink.
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.fstat(descriptor)
            if (parent.st_dev, parent.st_ino) != identity or stat.S_IMODE(parent.st_mode) != 0o700:
                raise RuntimeError('private socket directory identity changed')
            try:
                value = os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISSOCK(value.st_mode):
                raise RuntimeError('owned socket path was replaced with a non-socket')
            os.unlink(path.name, dir_fd=descriptor)
            removed.append(str(path))
        finally:
            os.close(descriptor)
    return removed


def run_case(plan: dict, binary: Path, harness: Path, output: Path, secrets: Path, state_dir: Path,
             measured=None) -> dict:
    start = time.monotonic()
    end = start + BOUNDS['case']
    common = common_lab()
    validate = measured.validate_proxy_snapshot if measured else validate_proxy_snapshot
    close = measured.verify_peer_closures if measured else verify_peer_closures
    pressure = plan['qualification'] == 'pressure'
    packet_limits = measured.capture_packet_limits(plan['qualification']) if measured else validated_capture_limits()
    if plan.get('capture_packet_limits') != packet_limits:
        raise ValueError('capture allocation differs from explicit profile')
    spec = netns_lab.LabSpec(plan['lab_id'])
    ns = spec.namespaces
    case_dir = output / plan['case']
    case_dir.mkdir()
    receipt = Receipt(case_dir / 'receipt.json', {'status': 'running', 'plan': plan, 'stage': 'setup', 'cleanup': 'pending'})
    processes, captures, capture_paths, sockets, samples, events = [], {}, {}, {}, [], []
    socket_owners = {}
    created = False
    def nsrun(side, *argv): return ['ip', 'netns', 'exec', ns[f'endpoint_{side}'], *argv]
    def stage(name, **fields):
        if len(events) >= 32:
            raise EvidenceBound('stage evidence bound exhausted')
        events.append({'stage': name, 'elapsed_seconds': time.monotonic() - start,
                       'details': strict_json(json.dumps(fields))})
        receipt.update(stage_evidence=True, stage=name, elapsed_seconds=time.monotonic() - start,
                       events=events, status_samples=samples)
    def snapshots(deadline):
        if len(samples) >= 512:
            raise TimeoutError('fixed status sample budget exhausted')
        before = time.monotonic_ns()
        result = {side: rpc(path, 'status', deadline, side=side) for side, path in sockets.items()}
        # The local socket opens before service publication. Only authenticated
        # forwarding samples belong to the measured feedback interval.
        if identity is None:
            return result
        for side, value in result.items():
            check_identity(side, validate(value, digest))
        samples.append({'elapsed_seconds': time.monotonic() - start, 'peers': result,
                        'poll_begin_monotonic_ns': before, 'poll_end_monotonic_ns': time.monotonic_ns()})
        return result
    identity = None

    def check_identity(side, proxy):
        if proxy['runtime']['phase'] == 'Failed':
            raise ValueError(f"{side} Common proxy failed during {receipt.value['stage']}: {proxy['terminal']}")
        if common.authenticated_identity(proxy, plan, side, offline) != identity:
            raise ValueError('original Common authentication or lane identity changed')

    failure = None
    try:
        offline = common.inspect_roles(plan, case_dir, secrets / 'keys', binary,
                                       lambda args: command(args, end), strict_json)
        stage('offline', inspection=offline)
        bounded_lab(netns_lab.apply, spec, state_dir, end)
        created = True
        underlay_ipv6 = disable_underlay_ipv6(ns, end)
        features, ecn = {}, {}
        for side in ('a', 'b'):
            endpoint = ns[f'endpoint_{side}']
            command(nsrun(side, 'tc', 'qdisc', 'change', 'dev', 'wan0', 'parent', '1:10', 'handle', '10:',
                          'netem', 'limit', '1000', 'delay', '0ms', 'loss', '0%'), end)
            command(['ip', '-n', endpoint, 'tuntap', 'add', 'dev', 'tun0', 'mode', 'tun'], end)
            command(['ip', '-n', endpoint, 'link', 'set', 'tun0', 'mtu', '1500', 'up'], end)
            number = 1 if side == 'a' else 2
            command(['ip', '-n', endpoint, 'address', 'add', f'198.19.0.{number}/24', 'dev', 'tun0'], end)
            command(['ip', '-n', endpoint, '-6', 'address', 'add', f'fd42:12:19::{number}/64', 'dev', 'tun0', 'nodad'], end)
            ecn[side] = command(nsrun(side, 'sysctl', 'net.ipv4.tcp_ecn'), end)
            command(nsrun(side, 'sysctl', '-q', '-w', 'net.ipv4.tcp_ecn=0'), end)
            for interface in ('wan0', 'tun0'):
                features[f'{side}-{interface}'] = offloads(endpoint, interface, end)
            private = secrets / f'{plan["duplex"]}-{side}'
            private.mkdir(mode=0o700)
            sockets[side] = private / 'proxy.sock'
            owner = private.stat()
            socket_owners[sockets[side]] = (owner.st_dev, owner.st_ino)
        for interface in ('a0', 'b0'):
            features[f'router-{interface}'] = offloads(ns['router'], interface, end)
        stage('capture_start', offloads=features, original_owned_ecn=ecn, underlay_ipv6=underlay_ipv6,
              qdiscs={side: command(nsrun(side, 'tc', '-s', 'qdisc', 'show', 'dev', 'wan0'), end) for side in ('a', 'b')})
        for side in ('a', 'b'):
            for label, interface in [('native', 'tun0'), ('wan', 'wan0')]:
                key = f'{side}_{label}'
                path, log = case_dir / f'{key}.pcap', case_dir / f'{key}-capture.log'
                process = start_capture(nsrun(side, 'tcpdump', '-U', '-n', '-i', interface, '-s', '0', '-c', str(packet_limits[key]), '-w', str(path)), log, min(end, time.monotonic() + 5))
                captures[key], capture_paths[key] = (process, log), path
                processes.append(process)
        stage('authenticate')
        daemons = {}
        for side in ('b', 'a'):
            log = case_dir / f'{side}-daemon.log'
            args = common.arguments(plan, case_dir, secrets / 'keys', side, False)
            process = launch(nsrun(side, str(binary), *args, '--control-socket', str(sockets[side])), log)
            processes.append(process)
            daemons[side] = (process, log)
            if side == 'b':
                listen_end = min(end, time.monotonic() + 5)
                while ':18443' not in command(nsrun(side, 'ss', '-Hltn'), listen_end):
                    if process.poll() is not None: raise RuntimeError(log.read_text())
                    time.sleep(min(0.05, remaining(listen_end, 0.05)))
        ready_end, digest = min(end, time.monotonic() + BOUNDS['startup']), None
        while True:
            if any(p.poll() is not None for p, _ in daemons.values()):
                raise RuntimeError('daemon exited during authentication/startup')
            try:
                values = snapshots(ready_end)
                current = forwarding_pair(values, validate)
                if current:
                    digest = current['a']['digest']
                    identity = common.authenticated_identity(current['a'], plan, 'a', offline)
                    for side, value in values.items():
                        state = validate(value, digest, 'Forwarding')
                        check_identity(side, state)
                        if (state['runtime']['flows'] != 0 or state['terminal'] is not None
                                or (measured and state['measured']['capabilities']['lanes'] != plan['duplex'])):
                            raise ValueError('startup owns traffic or has wrong physical lane policy')
                    break
            except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
                pass
            time.sleep(min(0.1, remaining(ready_end, 0.1)))
        stage('transparent_icmp', digest=digest, authenticated_identity=identity, startup_status=values,
              established={side: command(nsrun(side, 'ss', '-Htn', 'state', 'established'), end) for side in ('a', 'b')})
        pings = []
        for side, peer in [('a', '2'), ('b', '1')]:
            for family, address in [(4, f'198.19.0.{peer}'), (6, f'fd42:12:19::{peer}')]:
                for _ in range(3):
                    result = command(nsrun(side, 'ping', f'-{family}', '-c', '1', '-W', '2', '-s', '64', address), end, BOUNDS['ping'])
                    match = re.search(r'(\d+) packets transmitted, (\d+) received,.*?([0-9.]+)% packet loss', result)
                    if match is None or (int(match[1]), int(match[2]), float(match[3])) != (1, 1, 0.0): raise ValueError('inexact ICMP outcome')
                    pings.append({'side': side, 'family': family, 'stdout': result})
        baseline = snapshots(end)
        for value in baseline.values():
            state = validate(value, digest, 'Forwarding')['runtime']
            if state['flows'] != 0 or state['transparent_admitted_packets'] < 6 or state['native_confirmed_packets'] < 6: raise ValueError('ICMP bypass accounting')
        stage('tcp_owned', icmp=pings, icmp_status=baseline)
        transfers = []
        for purpose in ('owned', 'denied', 'reverse'):
            stage('tcp_' + purpose)
            before = {side: validate(value, digest)['runtime'] for side, value in snapshots(end).items()}
            batch = []
            transfer_end = min(end, time.monotonic() + BOUNDS['transfer'])
            probe = 'pressure-probe' if pressure and purpose == 'owned' else 'probe'
            for flow in [f for f in plan['flows'] if f['stage'] == purpose]:
                args = [flow['source'], flow['destination'], str(flow['source_port']), str(flow['destination_port'])]
                log = case_dir / f'{purpose}-{flow["family"]}-listen.log'
                server = launch(nsrun(flow['server_side'], sys.executable, str(harness), probe, 'listen', *args), log)
                processes.append(server)
                wait_log(server, log, 'Listening', transfer_end)
                client_log = case_dir / f'{purpose}-{flow["family"]}-connect.log'
                client = launch(nsrun(flow['client_side'], sys.executable, str(harness), probe, 'connect', *args), client_log)
                processes.append(client)
                batch.extend([(server, log, flow, 'listen'), (client, client_log, flow, 'connect')])
            # Poll while workloads are live; a post-transfer snapshot cannot prove demand.
            while measured and any(process.poll() is None for process, *_ in batch):
                values = snapshots(transfer_end)
                for value in values.values(): validate(value, digest, 'Forwarding')
                time.sleep(min(measured.POLL_SECONDS, remaining(transfer_end, measured.POLL_SECONDS)))
            for process, log, flow, role in batch:
                if process.wait(timeout=remaining(transfer_end, BOUNDS['transfer'])):
                    raise RuntimeError(f'kernel TCP probe failed: {log.read_text()}')
                result = strict_json(read_log(log).splitlines()[-1])
                if measured:
                    measured.verify_probe(result, flow, role, pressure and purpose == 'owned')
                else:
                    verify_probe(result, flow, role)
                transfers.append(result)
            after = snapshots(end)
            for side, value in after.items():
                state = validate(value, digest, 'Forwarding')['runtime']
                if state['flows'] != 2 or state['stopped'] != 0: raise ValueError('split owners missing or failed')
                if purpose != 'owned' and state['transparent_admitted_packets'] <= before[side]['transparent_admitted_packets']:
                    raise ValueError('bypass did not advance ordinary transparent counters')
            stage(purpose + '_complete', transfers=transfers, latest_status=after)
        if measured:
            feedback = measured.measurement_evidence(samples, pressure, transfers)
            concurrency = (measured.verify_concurrent_probes(transfers, plan['flows']) if pressure
                           else {'scope': 'clean exact-byte completion only'})
            stage('measured_feedback', measurement_evidence=feedback, concurrent_equal_policy=concurrency)
        drain_end = min(end, time.monotonic() + BOUNDS['drain_observation'])
        stage('drain', drain_original_monotonic=time.monotonic())
        accepted = {side: rpc(path, 'drain_proxy', drain_end, side=side) for side, path in sockets.items()}
        for side, value in accepted.items():
            check_identity(side, validate(value, digest))
            if not value['ok'] or value['code'] not in ('accepted', 'already_accepted'): raise ValueError('drain submission refused')
        stage('drain', drain_acceptance=accepted)
        terminal, phases = {}, {}
        polls = 0
        while len(terminal) < 2:
            polls += 1
            if polls > 1_280:
                raise TimeoutError('retained drain poll limit exhausted')
            for side, path in sockets.items():
                if side in terminal: continue
                value = rpc(path, 'status', drain_end, side=side, poll=polls)
                state = validate(value, digest)
                check_identity(side, state)
                # Validate every response. Retain phase changes and terminal
                # reports instead of duplicating lane evidence for 120 seconds.
                phase = state['runtime']['phase']
                if phases.get(side) != phase:
                    if len(samples) >= 512:
                        raise TimeoutError('fixed status sample budget exhausted')
                    phases[side] = phase
                    samples.append({'elapsed_seconds': time.monotonic() - start, 'peers': {side: value}})
                if state['terminal'] is not None:
                    terminal[side] = value
            time.sleep(min(0.1, remaining(drain_end, 0.1)))
        reports = close(terminal, plan['lanes'], session=(plan, offline, identity))
        for process, log in daemons.values():
            if process.wait(timeout=remaining(drain_end, BOUNDS['drain_observation'])):
                raise RuntimeError(f'daemon failed after terminal observation: {log.read_text()}')
        stage('capture_audit', terminal=terminal, close_reports=reports, drain_polls=polls)
        counts = {}
        for key, (process, log) in captures.items():
            counts[key] = finish_capture(process, log, packet_limits[key])
        audit = audit_native_captures(capture_paths, plan['flows'], plan['lanes'], packet_limits)
        windows = (measured.audit_windows(capture_paths, [f for f in plan['flows'] if f['split']],
                                          pressure, transfers, packet_limits) if measured else [])
        stage('completed', capture_counts=counts, capture_audit=audit, native_windows=windows,
              capture_sha256={name: file_hash(path) for name, path in capture_paths.items()})
    except Exception as error:
        failure = error
        status = ('bound_exhausted' if isinstance(error, (TimeoutError, subprocess.TimeoutExpired, EvidenceBound)) else
                  'unsupported' if isinstance(error, Unsupported) else 'tool_failure' if isinstance(error, OSError) else 'failed')
        extra = {'rpc_timeout': error.details} if isinstance(error, RpcTimeout) else {}
        receipt.update(status=status, error=receipt_error(error), **extra)
    finally:
        child_errors = []
        for process in reversed(processes):
            try:
                stop(process)
            except Exception as error:
                child_errors.append(str(error)[:256])
        for key, (process, log) in captures.items():
            if process.stderr is not None and not process.stderr.closed:
                try:
                    finish_capture(process, log, packet_limits[key])
                except Exception:
                    pass  # Failed evidence remains in its log; the case cannot pass.
        try:
            if created:
                bounded_lab(netns_lab.cleanup, spec, state_dir, time.monotonic() + BOUNDS['namespace_cleanup'])
            if child_errors:
                raise RuntimeError(f'owned child cleanup failed: {child_errors}')
            if any((netns_lab.NETNS_DIRECTORY / name).exists() for name in ns.values()):
                raise RuntimeError('owned namespaces remain after cleanup')
            removed_sockets = cleanup_owned_sockets(socket_owners, processes)
            receipt.update(cleanup='passed', removed_owned_sockets=removed_sockets,
                           status='passed' if failure is None else receipt.value['status'],
                           elapsed_seconds=time.monotonic() - start)
        except Exception as error:
            failure = error
            receipt.update(cleanup='failed', status='failed', cleanup_error=receipt_error(error))
    if failure is not None:
        raise RuntimeError(f'{plan["case"]} failed; inspect {receipt.path}') from failure
    return receipt.value


def helper_files(measured=None) -> dict[str, Path]:
    common = common_lab()
    files = [Path(__file__), Path(netns_lab.__file__), Path(common.__file__),
             Path(common.credentials.__file__), common.FIXTURE]
    if measured:
        files.append(Path(measured.__file__))
    return {'tools/' + path.name: path for path in files}


def verify_copied_helpers(build: dict, output: Path, loaded: bool = False, measured=None) -> dict[str, str]:
    """Require copied helpers from the exact binary build, before namespace setup."""
    names = helper_files(measured)
    result = {}
    for name, module_path in names.items():
        copied = output / Path(name).name
        expected = build.get('source_sha256_after', {}).get(name)
        if (copied.is_symlink() or not copied.is_file() or not isinstance(expected, str)
                or file_hash(copied) != expected
                or loaded and module_path.resolve() != copied.resolve()):
            raise ValueError('executed copied helper differs from exact build source: ' + name)
        result[name] = expected
    return result



def main(argv: list[str] | None = None, measured=None) -> int:
    suite = measured or sys.modules[__name__]
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == 'probe':
        return probe_main(argv[1:])
    if measured and argv and argv[0] == 'pressure-probe':
        return measured.pressure_probe_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab-id', default='pmproxy' if measured else 'proxy')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/release/l2tunneld')
    parser.add_argument('--build-receipt', type=Path, help='required for apply: original source-stable binary build receipt')
    parser.add_argument('--state-dir', type=Path, default=Path('/run/l2tunnel-labs'))
    profiles = ['clean', 'pressure'] if measured else ['clean']
    parser.add_argument('--only-case', choices=[f'tun-{d}-{p}' for d in ('full', 'half') for p in profiles])
    parser.add_argument('--profile', choices=profiles, default='clean')
    parser.add_argument('--frozen-worker', help=argparse.SUPPRESS)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args(argv)
    plans = [measured.case_plan(args.lab_id, mode, args.profile) if measured else case_plan(args.lab_id, mode)
             for mode in ('full', 'half')
             if args.only_case is None or args.only_case == f'tun-{mode}-{args.profile}']
    if not plans: raise ValueError('--only-case must agree with --profile')
    if not args.apply:
        print(json.dumps({'status': 'dry_run', 'cases': plans, 'output': str(args.output),
                          'binary': str(args.binary), 'build_receipt': str(args.build_receipt) if args.build_receipt else None,
                          'mutations': 'none'}, indent=2))
        return 0
    if sys.platform != 'linux': raise Unsupported('native harness requires Linux')
    netns_lab.require_root()
    for tool in ('ip', 'tc', 'sysctl', 'ethtool', 'tcpdump', 'ss', 'ping', 'openssl'):
        if shutil.which(tool) is None: raise FileNotFoundError(f'required tool missing: {tool}')
    if args.build_receipt is None:
        raise ValueError('--build-receipt is required for apply')
    build = verified_build_receipt(args.build_receipt, args.binary)
    if not args.frozen_worker:
        args.output.mkdir(mode=0o755)
    output = args.output.resolve()
    binary, harness = output / 'l2tunnel-native', output / Path(suite.__file__).name
    if not args.frozen_worker:
        shutil.copyfile(args.binary, binary)
        binary.chmod(0o755)
        for path in helper_files(measured).values():
            shutil.copyfile(path, output / path.name)
        shutil.copyfile(args.build_receipt, output / 'build-receipt.json')
        verify_copied_helpers(build, output, measured=measured)
        (output / 'launch-sources.json').write_text(json.dumps(suite.source_hashes(), sort_keys=True) + '\n')
        identity = output.stat()
        arguments = [sys.executable, str(harness), '--lab-id', args.lab_id, '--output', str(output),
            '--binary', str(binary), '--build-receipt', str(output / 'build-receipt.json'),
            '--state-dir', str(args.state_dir.resolve()), '--profile', args.profile,
            '--frozen-worker', f'{identity.st_dev}:{identity.st_ino}', '--apply']
        if args.only_case: arguments.extend(['--only-case', args.only_case])
        # Replace this process before any namespace mutation. All actual lab,
        # probe and cleanup code then executes from these exact copied helpers.
        os.execve(sys.executable, arguments, {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
        raise RuntimeError('immutable worker exec unexpectedly returned')
    identity = output.stat()
    expected_files = {'l2tunnel-native', 'build-receipt.json', 'launch-sources.json'}
    expected_files.update(path.name for path in helper_files(measured).values())
    if (args.frozen_worker != f'{identity.st_dev}:{identity.st_ino}' or args.output.is_symlink()
            or identity.st_uid != os.geteuid() or identity.st_mode & 0o022
            or args.binary.resolve() != binary or args.build_receipt.resolve() != output / 'build-receipt.json'
            or {p.name for p in output.iterdir()} != expected_files):
        raise ValueError('fresh exclusive copied-worker directory identity/layout required')
    helper_hashes = verify_copied_helpers(build, output, loaded=True, measured=measured)
    if verified_build_receipt(output / 'build-receipt.json', binary) != build:
        raise ValueError('build receipt changed during immutable copy')
    if (output / 'launch-sources.json').stat().st_size > RECEIPT_LIMIT:
        raise ValueError('launch source map exceeds receipt bound')
    launch_sources = strict_json((output / 'launch-sources.json').read_bytes())
    if not isinstance(launch_sources, dict) or any(launch_sources.get(k) != v for k, v in helper_hashes.items()):
        raise ValueError('launch helper source map differs from exact build')
    (output / 'policy.json').write_text(json.dumps(suite.policy(), indent=2) + '\n')
    receipt = Receipt(output / 'receipt.json', {'status': 'running', 'scope': f"native Common {plans[0]['profile'][1]} TUN {args.profile} finite acceptance",
        'binary_sha256': file_hash(binary), 'harness_sha256': file_hash(harness), 'helper_sha256': file_hash(output / 'proxy_native_smoke.py'),
        'ownership_helper_sha256': file_hash(output / 'netns_lab.py'),
        'execution': 'copied_helpers_exact_build_sources', 'executed_helper_sha256': helper_hashes,
        'policy_sha256': file_hash(output / 'policy.json'),
        'build_receipt_sha256': file_hash(output / 'build-receipt.json'),
        'binary_build_source_sha256': build['source_sha256_after'],
        'source_observed_at_launch_sha256': launch_sources,
        'cases': [], 'cleanup': 'pending'})
    cases = []
    try:
        with tempfile.TemporaryDirectory(prefix='l2t-proxy-secrets-') as directory:
            secrets = Path(directory)
            deadline = time.monotonic() + 30
            def generate(*args):
                # Keep key-generation output out of the receipt even on failure.
                subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=remaining(deadline, 15))
            common_lab().credentials.generate(binary, secrets / 'keys', generate)
            for plan in plans:
                verify_copied_helpers(build, output, loaded=True, measured=measured)
                case = run_case(plan, binary, harness, output, secrets, args.state_dir, measured)
                verify_copied_helpers(build, output, loaded=True, measured=measured)
                cases.append({'case': plan['case'], 'status': case['status'], 'cleanup': case['cleanup']})
                receipt.update(cases=cases)
        verified_build_receipt(output / 'build-receipt.json', binary)
        receipt.update(status='passed', cleanup='passed', executed_helpers_unchanged=True)
    except Exception as error:
        receipt.update(status='failed', error=receipt_error(error), cleanup='inspect_case_receipt')
        raise
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
