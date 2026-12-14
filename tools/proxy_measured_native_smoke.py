#!/usr/bin/env python3
"""Finite measured TUN proxy acceptance; dry run unless --apply is explicit."""
from __future__ import annotations
import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys
import threading
import time

try:
    from . import proxy_native_smoke as fixed
except ImportError:
    import proxy_native_smoke as fixed

ROOT = Path(__file__).resolve().parents[1]
BOUNDS = dict(fixed.BOUNDS)
BOUNDS['pressure_pause'] = 2
PRESSURE_BYTES = 786433
POLL_SECONDS = 0.02
CLOCK_DRIFT_NS = 5_000_000
CLOCK_BRACKET_NS = 1_000_000


def policy() -> dict:
    """Complete required measured schema, with no hidden measured defaults."""
    return {
        'version': 1, 'profile': 'measured-relay-v1', 'fixed': fixed.policy(),
        'allocation': {'target': {
            'initial': {'bytes': 32768, 'records': 32},
            'minimum': {'bytes': 2048, 'records': 1},
            'session_cap': {'bytes': 1048576, 'records': 1024},
            'per_flow_cap': {'bytes': 65536, 'records': 64},
            'policy_cap': {'bytes': 1048576, 'records': 1024},
            'queue_allowance_bytes': 65536, 'queue_delay_target_micros': 5000,
            'many_flow_step': {'bytes': 2048, 'records': 1},
            'few_flow_threshold': 4, 'max_flows': 16,
            'bootstrap_rtt_micros': 1000, 'recovery_rtts': 2,
        }, 'minimum_per_flow': {'bytes': 2048, 'records': 1}},
        'ownership': {'pending_ttl_micros': 20000, 'probe_interval_micros': 10000,
            'probe_timeout_micros': 30000, 'handoff_timeout_micros': 50000,
            'emission_interval_micros': 10000, 'max_records_per_interval': 8},
        'observation': {'report_interval_micros': 10000, 'sample_ttl_micros': 40000,
            'demand_idle_micros': 20000, 'rate_interval_micros': 10000, 'rate_bins': 4},
        'service': {'report_work_per_turn': 4, 'admission_work_per_turn': 4,
            'callback_work_per_turn': 4, 'plan_interval_micros': 10000,
            'status_interval_micros': 10000},
    }


def capture_packet_limits(profile: str) -> dict[str, int]:
    if profile not in ('clean', 'pressure'):
        raise ValueError('explicit clean or pressure capture allocation required')
    wan = 32768 if profile == 'pressure' else fixed.PACKET_LIMIT
    return fixed.validated_capture_limits({'a_native': fixed.PACKET_LIMIT, 'b_native': fixed.PACKET_LIMIT,
                                           'a_wan': wan, 'b_wan': wan})


def case_plan(lab_id: str, duplex: str, profile: str = 'clean') -> dict:
    if profile not in ('clean', 'pressure'):
        raise ValueError('explicit clean or pressure acceptance profile required')
    plan = fixed.case_plan(lab_id, duplex)
    plan['case'] = f'tun-{duplex}-{profile}'
    plan['qualification'] = profile
    plan['capture_packet_limits'] = capture_packet_limits(profile)
    plan['policy'] = policy()
    plan['profile'][1] = 'proxy-measured'
    plan['bounds_seconds'] = dict(BOUNDS)
    plan['pressure_probe'] = {'bytes_each_direction': PRESSURE_BYTES,
                              'read_pause_seconds': BOUNDS['pressure_pause'],
                              'application_receive_buffer': 8192,
                              'application_send_buffer': 8192,
                              'concurrent_flows': 2, 'dscp_weights': [1, 1]}
    plan['acceptance'] = ('exact IPv4/IPv6 split and transparent traffic, FIN/EOF, measured ACK/service feedback, '
                          'original TLS drain and owned cleanup')
    if profile == 'pressure':
        plan['acceptance'] += ('; actual zero-window then reopening and ACK progress on both maintained '
                               'native legs per family; few-flow target growth; two equal-policy concurrent flows')
    plan['not_qualified'] = ['native cwnd/RTT', 'weighted fairness', 'throughput superiority',
                             'many-flow or impaired operation', 'other carriers or platforms']
    return plan


CAPABILITY_FIELDS = {'requested', 'effective', 'lanes', 'requested_carrier', 'effective_carrier',
    'requested_udp_cover', 'effective_udp_cover', 'measured_relay_targets', 'exact_tcp_rwnd_control',
    'native_tcp_rtt', 'native_tcp_cwnd', 'native_window_qualified', 'hot_reload', 'flow_paging'}
AGGREGATE_FIELDS = {'at_micros', 'authoritative_at_micros', 'revision', 'active_flows',
    'demanding_flows', 'unknown_flows', 'grant_exhausted', 'in_flight_bytes', 'in_flight_records',
    'ack_rate', 'service_latency', 'applied', 'pending', 'admitted', 'queued', 'awaiting_callback',
    'admitted_by_kind', 'admitted_framed_bytes', 'queue_delay_micros', 'receiver_pressure',
    'carrier_pressure', 'quiescing', 'failed'}
AGGREGATE_BOOLS = {'grant_exhausted', 'receiver_pressure', 'carrier_pressure', 'quiescing', 'failed'}


def validate_proxy_snapshot(response: dict, digest: str | None = None, phase: str | None = None,
                            allow_starting: bool = False) -> dict:
    """Validate the exact measured DTO, then reuse the unchanged fixed base validator."""
    if len(json.dumps(response, separators=(',', ':')).encode()) > fixed.REPLY_LIMIT:
        raise ValueError('measured reply exceeds unchanged local cap')
    if not isinstance(response, dict) or not isinstance(response.get('state'), dict):
        raise ValueError('measured response envelope/state required')
    value = copy.deepcopy(response)
    proxy = value['state'].get('proxy')
    if not isinstance(proxy, dict): raise ValueError('measured proxy object required')
    measured = proxy.pop('measured', None)
    observed = fixed.validate_proxy_snapshot(value, digest, phase, allow_starting)
    if not isinstance(measured, dict) or set(measured) != {'capabilities', 'aggregate'}:
        raise ValueError('explicit measured capabilities and aggregate required')
    caps, aggregate = measured['capabilities'], measured['aggregate']
    if not isinstance(caps, dict) or set(caps) != CAPABILITY_FIELDS:
        raise ValueError('invalid measured capability fields')
    effective = observed['runtime'] is not None
    carrier, cover = ('common_tls', 'tls_like') if 'common' in observed else ('tcp_tls', 'not_applicable')
    expected = {'requested': 'measured-relay-v1', 'effective': 'measured-relay-v1' if effective else None,
        'lanes': caps.get('lanes'), 'requested_carrier': carrier,
        'effective_carrier': carrier if effective else None,
        'requested_udp_cover': cover, 'effective_udp_cover': cover if effective else None,
        'measured_relay_targets': True, 'exact_tcp_rwnd_control': False, 'native_tcp_rtt': False,
        'native_tcp_cwnd': False, 'native_window_qualified': False, 'hot_reload': False, 'flow_paging': False}
    if (caps != expected or caps['lanes'] not in ('full', 'half')
            or any(type(caps[k]) is not bool for k in expected if type(expected[k]) is bool)):
        raise ValueError('unexpected effective measured profile or unsupported capability claim')
    if aggregate is None:
        if effective: raise ValueError('actual runtime is missing its actual measured aggregate')
    else:
        if not effective or not isinstance(aggregate, dict) or set(aggregate) != AGGREGATE_FIELDS:
            raise ValueError('invalid measured aggregate')
        fixed.integers(aggregate, AGGREGATE_FIELDS - AGGREGATE_BOOLS - {'ack_rate', 'service_latency', 'applied', 'admitted_by_kind'})
        if any(type(aggregate[k]) is not bool for k in AGGREGATE_BOOLS):
            raise ValueError('invalid measured aggregate boolean')
        if (not isinstance(aggregate['admitted_by_kind'], list) or len(aggregate['admitted_by_kind']) != 3
                or any(type(n) is not int or not 0 <= n < 2**64 for n in aggregate['admitted_by_kind'])):
            raise ValueError('invalid measurement kind counters')
        rate = aggregate['ack_rate']
        if rate is not None:
            fields = {'bytes', 'elapsed_micros', 'bytes_per_second', 'bins', 'latest_at_micros'}
            if not isinstance(rate, dict) or set(rate) != fields:
                raise ValueError('invalid ACK-rate fields')
            fixed.integers(rate, fields - {'bytes'})
            if type(rate['bytes']) is not int or not 0 <= rate['bytes'] < 2**128 or rate['bins'] > 255:
                raise ValueError('invalid original-byte ACK rate')
        latency = aggregate['service_latency']
        if latency is not None:
            fields = {'smoothed_micros', 'admitted_at_micros', 'reply_at_micros', 'fresh'}
            if not isinstance(latency, dict) or set(latency) != fields or type(latency['fresh']) is not bool:
                raise ValueError('invalid service latency')
            fixed.integers(latency, fields - {'fresh'})
        applied = aggregate['applied']
        if applied is not None:
            fields = {'revision', 'phase', 'candidate_bytes', 'candidate_records', 'reserved_bytes', 'reserved_records'}
            if not isinstance(applied, dict) or set(applied) != fields or applied['phase'] not in (
                    'idle', 'bootstrap', 'probing', 'steady', 'backpressure', 'recovering'):
                raise ValueError('invalid applied relay targets')
            fixed.integers(applied, fields - {'phase'})
    observed['measured'] = measured
    return observed


def verify_peer_closures(peers: dict, lanes: int, expected_owners: int = 2, *, session=None) -> dict:
    base = copy.deepcopy(peers)
    for side, value in peers.items():
        measured = validate_proxy_snapshot(value)['measured']
        if measured['capabilities']['lanes'] != ('full' if lanes == 1 else 'half'):
            raise ValueError('measured lane policy mismatch')
        base[side]['state']['proxy'].pop('measured')
    return fixed.verify_peer_closures(base, lanes, expected_owners, session=session)


def source_hashes(root: Path = ROOT) -> dict[str, str]:
    result = fixed.source_hashes(root)
    for name in ('tools/proxy_measured_native_smoke.py', 'tools/test_proxy_measured_native_smoke.py'):
        result[name] = fixed.file_hash(root / name)
    return result


def clock_anchor() -> dict:
    """Bracket the realtime clock read in the same host monotonic clock domain."""
    before = time.monotonic_ns()
    realtime = time.time_ns()
    after = time.monotonic_ns()
    return {'before_mono_ns': before, 'realtime_ns': realtime, 'after_mono_ns': after}


def release_clock(probe: dict) -> dict:
    """Bound capture-realtime mapping; unstable clocks cannot qualify causality."""
    value = probe.get('clock')
    if not isinstance(value, dict) or set(value) != {'start', 'release', 'end', 'began_mono_ns', 'read_begin_mono_ns'}:
        raise ValueError('bounded probe capture-clock anchors required')
    offsets = []
    for name in ('start', 'release', 'end'):
        anchor = value[name]
        if not isinstance(anchor, dict) or set(anchor) != {'before_mono_ns', 'realtime_ns', 'after_mono_ns'}:
            raise ValueError('invalid clock anchor')
        fixed.integers(anchor, set(anchor))
        if not 0 <= anchor['after_mono_ns'] - anchor['before_mono_ns'] <= CLOCK_BRACKET_NS:
            raise ValueError('probe clock anchor uncertainty exceeds bound')
        offsets.append((anchor['realtime_ns'] - anchor['after_mono_ns'],
                        anchor['realtime_ns'] - anchor['before_mono_ns']))
    low, high = min(a for a, _ in offsets), max(b for _, b in offsets)
    if high - low > CLOCK_DRIFT_NS:
        raise ValueError('realtime/monotonic clock drift exceeds causal-proof bound')
    fixed.integers(value, {'began_mono_ns', 'read_begin_mono_ns'})
    if (not value['start']['after_mono_ns'] <= value['began_mono_ns']
            <= value['release']['before_mono_ns'] <= value['release']['after_mono_ns']
            <= value['read_begin_mono_ns'] <= value['end']['before_mono_ns']
            or value['read_begin_mono_ns'] - value['began_mono_ns'] < BOUNDS['pressure_pause'] * 1_000_000_000):
        raise ValueError('original reader pause or clock ordering invalid')
    return {'pause_begin_realtime_latest_ns': value['began_mono_ns'] + high,
            'release_realtime_earliest_ns': value['read_begin_mono_ns'] + low,
            'release_realtime_latest_ns': value['read_begin_mono_ns'] + high,
            'mapping_uncertainty_ns': high - low, 'clock_drift_bound_ns': CLOCK_DRIFT_NS}


def pressure_probe_main(argv: list[str]) -> int:
    """Finite ordinary kernel endpoint with deliberately bounded application pressure."""
    parser = argparse.ArgumentParser(description='Internal measured native pressure probe')
    parser.add_argument('role', choices=['listen', 'connect'])
    parser.add_argument('source', type=ipaddress.ip_address)
    parser.add_argument('destination', type=ipaddress.ip_address)
    parser.add_argument('source_port', type=int)
    parser.add_argument('destination_port', type=int)
    args = parser.parse_args(argv)
    if args.source.version != args.destination.version or not all(0 < p <= 65535 for p in (args.source_port, args.destination_port)):
        raise ValueError('invalid pressure probe tuple')
    end = time.monotonic() + BOUNDS['transfer']
    family = socket.AF_INET if args.source.version == 4 else socket.AF_INET6
    source, destination = (str(args.source), args.source_port), (str(args.destination), args.destination_port)
    listener = None
    stream = socket.socket(family, socket.SOCK_STREAM)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
    stream.settimeout(fixed.remaining(end, BOUNDS['transfer']))
    if args.role == 'listen':
        listener = stream
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(destination)
        listener.listen(1)
        print('Listening', flush=True)
        stream, _ = listener.accept()
    else:
        stream.bind(source)
        stream.connect(destination)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
    stream.settimeout(fixed.remaining(end, BOUNDS['probe_inactivity']))
    outgoing = fixed.payload(PRESSURE_BYTES, 29 if args.role == 'listen' else 11)
    expected = fixed.payload(PRESSURE_BYTES, 11 if args.role == 'listen' else 29)
    start_clock = clock_anchor()
    began_ns = time.monotonic_ns()
    began, timing, errors = began_ns / 1_000_000_000, {}, []
    def send():
        try:
            timing['send_begin'] = time.monotonic()
            for offset in range(0, len(outgoing), 4096):
                fixed.remaining(end, BOUNDS['probe_inactivity'])
                stream.sendall(outgoing[offset:offset + 4096])
            stream.shutdown(socket.SHUT_WR)
            timing['send_complete'] = time.monotonic()
        except Exception as error:
            errors.append(str(error))
    worker = threading.Thread(target=send, daemon=True)
    worker.start()
    received = bytearray()
    try:
        time.sleep(min(BOUNDS['pressure_pause'], fixed.remaining(end, BOUNDS['pressure_pause'])))
        release_anchor = clock_anchor()
        read_begin_ns = time.monotonic_ns()
        timing['read_begin'] = read_begin_ns / 1_000_000_000
        while True:
            stream.settimeout(fixed.remaining(end, BOUNDS['probe_inactivity']))
            chunk = stream.recv(min(4096, len(expected) + 1 - len(received)))
            if not chunk: break
            received.extend(chunk)
            if len(received) > len(expected): raise ValueError('pressure probe received excess bytes')
            # Keep actual demand observable after release without altering kernel TCP policy.
            time.sleep(min(0.002, fixed.remaining(end, 0.002)))
        worker.join(fixed.remaining(end, BOUNDS['probe_inactivity']))
        if worker.is_alive() or errors or received != expected:
            raise RuntimeError(f'pressure send/read/EOF failed: {errors!r}')
        print(json.dumps({'role': args.role, 'source': list(source), 'destination': list(destination),
            'sent_bytes': len(outgoing), 'received_bytes': len(received),
            'sent_sha256': hashlib.sha256(outgoing).hexdigest(),
            'received_sha256': hashlib.sha256(received).hexdigest(), 'eof': True,
            'timing': {'began': began, **timing, 'ended': time.monotonic()},
            'clock': {'start': start_clock, 'release': release_anchor, 'end': clock_anchor(),
                      'began_mono_ns': began_ns, 'read_begin_mono_ns': read_begin_ns},
            'effective_receive_buffer': stream.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
            'effective_send_buffer': stream.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)}), flush=True)
    finally:
        stream.close()
        worker.join(1)
        if listener is not None: listener.close()
    return 0


def verify_probe(result: dict, flow: dict, role: str, pressure: bool = False) -> None:
    if not pressure:
        fixed.verify_probe(result, flow, role)
        return
    fields = {'role', 'source', 'destination', 'sent_bytes', 'received_bytes', 'sent_sha256',
              'received_sha256', 'eof', 'timing', 'clock', 'effective_receive_buffer', 'effective_send_buffer'}
    if (not isinstance(result, dict) or set(result) != fields or result['role'] != role
            or result['source'] != [flow['source'], flow['source_port']]
            or result['destination'] != [flow['destination'], flow['destination_port']]
            or result['eof'] is not True):
        raise ValueError('pressure probe identity or EOF mismatch')
    fixed.integers(result, {'sent_bytes', 'received_bytes', 'effective_receive_buffer', 'effective_send_buffer'})
    sent = fixed.payload(PRESSURE_BYTES, 11 if role == 'connect' else 29)
    received = fixed.payload(PRESSURE_BYTES, 29 if role == 'connect' else 11)
    if (result['sent_bytes'] != PRESSURE_BYTES or result['received_bytes'] != PRESSURE_BYTES
            or result['sent_sha256'] != hashlib.sha256(sent).hexdigest()
            or result['received_sha256'] != hashlib.sha256(received).hexdigest()):
        raise ValueError('pressure payload length/hash mismatch')
    timing = result['timing']
    if (not isinstance(timing, dict) or set(timing) != {'began', 'send_begin', 'send_complete', 'read_begin', 'ended'}
            or any(type(t) not in (int, float) or not 0 < t < 1e15 for t in timing.values())
            or not timing['began'] <= timing['send_begin'] <= timing['send_complete'] <= timing['ended']
            or not timing['began'] + BOUNDS['pressure_pause'] <= timing['read_begin'] <= timing['ended']
            or timing['send_complete'] < timing['read_begin']
            or timing['ended'] - timing['began'] > BOUNDS['transfer']):
        raise ValueError('pressure pause, blocked send or original deadline not established')
    release_clock(result)


def verify_concurrent_probes(transfers: list[dict], flows: list[dict]) -> dict:
    intervals = []
    for flow in [f for f in flows if f['split']]:
        roles = []
        for role in ('connect', 'listen'):
            candidates = [r for r in transfers if r.get('role') == role
                and r.get('source') == [flow['source'], flow['source_port']]
                and r.get('destination') == [flow['destination'], flow['destination_port']]]
            if len(candidates) != 1: raise ValueError('one exact result per pressure flow/role required')
            result = candidates[0]
            verify_probe(result, flow, role, True)
            roles.append(result['timing'])
        intervals.append((max(t['send_begin'] for t in roles), min(t['send_complete'] for t in roles)))
    overlap = min(b for _, b in intervals) - max(a for a, _ in intervals)
    if len(intervals) < 2 or overlap <= 0:
        raise ValueError('two concurrent equal-policy demanding native flows not established')
    return {'concurrent_flows': len(intervals), 'overlap_seconds': overlap,
            'bytes_each_direction_each_flow': PRESSURE_BYTES, 'weights': [1] * len(intervals),
            'scope': 'finite equal-policy concurrent progress and exact completion; no fairness ratio'}


def _measurement_rows(samples: list[dict], interval: tuple[int, int] | None) -> dict:
    """Validate the recorded sequence once. Drain transitions are never feedback."""
    rows = {side: [] for side in ('a', 'b')}
    previous_end = 0
    draining = False
    for sample in samples:
        peers = sample.get('peers') if isinstance(sample, dict) else None
        if not isinstance(peers, dict) or not peers or not peers.keys() <= rows.keys():
            raise ValueError('invalid measured peer sample')
        if len(peers) == 1:
            # The shared runner retains single-peer transitions after both drain
            # submissions. Quiescing can still carry newer admission counters.
            state = validate_proxy_snapshot(next(iter(peers.values())))
            if (not state['drain_accepted'] or 'poll_begin_monotonic_ns' in sample
                    or 'poll_end_monotonic_ns' in sample):
                raise ValueError('expected an untimed accepted drain transition')
            draining = True
            continue
        begin, end = sample.get('poll_begin_monotonic_ns'), sample.get('poll_end_monotonic_ns')
        if (draining or type(begin) is not int or type(end) is not int
                or not previous_end <= begin <= end):
            raise ValueError('expected ordered paired polls before drain')
        previous_end = end
        paused = interval is not None and interval[0] < begin and end < interval[1]
        for side, value in peers.items():
            state = validate_proxy_snapshot(value, phase='Forwarding')
            if state['drain_accepted'] or state['terminal'] is not None:
                raise ValueError('drain or terminal result in a transfer poll')
            rows[side].append((state['measured']['aggregate'], paused))
    return rows


def measurement_evidence(samples: list[dict], pressure: bool = False,
                         transfers: list[dict] | None = None) -> dict:
    result = {}
    initial = policy()['allocation']['target']['initial']['bytes']
    interval = None
    if pressure:
        probes = [r for r in transfers or [] if 'clock' in r]
        if len(probes) != 4: raise ValueError('two pressure flows and both readers required')
        for probe in probes: release_clock(probe)
        interval = (max(r['clock']['began_mono_ns'] for r in probes),
                    min(r['clock']['read_begin_mono_ns'] for r in probes))
        if interval[1] <= interval[0]: raise ValueError('pressure reader pauses do not overlap')
    for side, observations in _measurement_rows(samples, interval).items():
        rows = [row for row, _ in observations]
        qualified = [r for r in rows if r['ack_rate'] is not None and r['ack_rate']['bytes'] > 0
                     and r['ack_rate']['bins'] > 0 and r['service_latency'] is not None
                     and r['service_latency']['fresh'] and r['service_latency']['smoothed_micros'] > 0]
        if not qualified or not all(max(r['admitted_by_kind'][i] for r in rows) > 0 for i in range(3)):
            raise ValueError(f'peer {side} requires actual ACK bins, authenticated echo and all measurement kinds')
        growth = [r for r in qualified if r['demanding_flows'] > 0 and r['applied'] is not None
                  and r['applied']['candidate_bytes'] > initial]
        paused = [row for row, in_pause in observations if in_pause]
        context = paused if pressure else rows
        two = [r for r in context if r['demanding_flows'] >= 2]
        # A later authoritative observation than the first in-pause sample
        # excludes a frozen status value carried over from startup.
        observed_pressure = [r for r in context if (r['receiver_pressure'] or r['carrier_pressure'])
                             and (not pressure or r['authoritative_at_micros'] > paused[0]['authoritative_at_micros'])]
        if pressure:
            missing = [name for name, matches in (('few-flow growth', growth), ('two-flow demand', two),
                                                   ('local pressure', observed_pressure)) if not matches]
            if missing:
                raise ValueError(f"peer {side} missing {', '.join(missing)}")
        result[side] = {'qualified_samples': len(qualified), 'growth_samples': len(growth),
            'two_demand_samples': len(two), 'pressure_samples': len(observed_pressure),
            'maximum_candidate_bytes': max((r['applied']['candidate_bytes'] for r in rows if r['applied']), default=0),
            'maximum_original_ack_bytes': max(r['ack_rate']['bytes'] for r in qualified),
            'maximum_admitted_by_kind': [max(r['admitted_by_kind'][i] for r in rows) for i in range(3)],
            'pressure_context': {'overlapping_reader_pause_monotonic_ns': interval,
                                 'actual_in_pause_samples': len(paused)},
            'native_tcp_rtt_cwnd': 'unavailable; echo measures tunnel service latency'}
    return result


def tcp_window(packet) -> dict:
    """Decode advertised receive window and the exact SYN scaling offer, never cwnd."""
    raw = packet.raw
    offset = (raw[0] & 15) * 4 if raw[0] >> 4 == 4 else 40
    if packet.protocol != 6 or len(raw) < offset + 20:
        raise ValueError('TCP window needs a validated complete TCP packet')
    tcp = raw[offset:]
    header = (tcp[12] >> 4) * 4
    if not 20 <= header <= len(tcp): raise ValueError('TCP option header length')
    cursor, scale, options = 20, None, []
    while cursor < header:
        kind = tcp[cursor]
        if kind == 0: break
        if kind == 1:
            cursor += 1
            continue
        if cursor + 2 > header or not 2 <= tcp[cursor + 1] <= header - cursor:
            raise ValueError('malformed TCP option length')
        size = tcp[cursor + 1]
        options.append({'kind': kind, 'hex': tcp[cursor:cursor + size].hex()})
        if kind == 3:
            if size != 3 or scale is not None or tcp[cursor + 2] > 14:
                raise ValueError('invalid or duplicate TCP window-scale option')
            scale = tcp[cursor + 2]
        cursor += size
    return {'raw_window': int.from_bytes(tcp[14:16], 'big'),
            'ack': int.from_bytes(tcp[8:12], 'big'), 'scale_offer': scale, 'options': options}


def timed_capture(path: Path, packet_limit: int = fixed.PACKET_LIMIT) -> tuple[list, list[int], int]:
    """Retain classic-PCAP realtime timestamps after the unchanged full audit parser."""
    packets = fixed.read_pcap(path, packet_limit)
    raw = path.read_bytes()
    magic = raw[:4]
    endian = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    tick = 1 if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1000
    linktype = struct.unpack(endian + 'I', raw[20:24])[0]
    timestamps, cursor = [], 24
    while cursor < len(raw):
        seconds, fraction, length, _ = struct.unpack(endian + 'IIII', raw[cursor:cursor + 16])
        cursor += 16
        frame = raw[cursor:cursor + length]
        cursor += length
        if fraction >= 1_000_000_000 // tick:
            raise ValueError('capture timestamp fraction exceeds precision')
        ether = None
        if linktype == 1: ether = int.from_bytes(frame[12:14], 'big')
        elif linktype == 113: ether = int.from_bytes(frame[14:16], 'big')
        elif linktype == 276: ether = int.from_bytes(frame[:2], 'big')
        if ether != 0x806:
            timestamps.append(seconds * 1_000_000_000 + fraction * tick)
    if len(timestamps) != len(packets):
        raise ValueError('timestamp/validated IP record count mismatch')
    return packets, timestamps, tick


def window_sequence(packets: list, flow: dict, side: str, pressure: bool,
                    capture_times: list[int] | None = None, release: dict | None = None,
                    capture_tick_ns: int = 1000) -> dict:
    """Require actual zero/reopen/ACK progress in the maintained leg's direction."""
    first = (flow['source'], flow['source_port'])
    second = (flow['destination'], flow['destination_port'])
    own_source, own_destination = (second, first) if side == 'a' else (first, second)
    def selected(p, own=True):
        a, b = (own_source, own_destination) if own else (own_destination, own_source)
        return p.protocol == 6 and (p.source, p.source_port) == a and (p.destination, p.destination_port) == b
    owned = [(index, p, tcp_window(p)) for index, p in enumerate(packets) if selected(p)]
    syn = [v for _, p, v in owned if p.flags & 2]
    peer_syn = [tcp_window(p) for p in packets if selected(p, False) and p.flags & 2]
    if not syn or not peer_syn: raise ValueError('both native SYN option sets required')
    if len({v['scale_offer'] for v in syn}) != 1 or len({v['scale_offer'] for v in peer_syn}) != 1:
        raise ValueError('conflicting retransmitted native scale offers')
    scale = syn[0]['scale_offer'] if syn[0]['scale_offer'] is not None and peer_syn[0]['scale_offer'] is not None else 0
    first_fin = min((i for i, p in enumerate(packets) if (selected(p) or selected(p, False)) and p.flags & 1), default=len(packets))
    established = [(i, v['raw_window'] << scale, v['ack']) for i, p, v in owned
                   if i < first_fin and p.flags & 0x10 and not p.flags & 7]
    if pressure and (capture_times is None or len(capture_times) != len(packets) or release is None):
        raise ValueError('pressure capture timestamps and actual downstream release required')
    proof = None
    for at, (index, window, ack) in enumerate(established):
        if window != 0 or not any(w > 0 for _, w, _ in established[:at]): continue
        if pressure and not (release['pause_begin_realtime_latest_ns'] < capture_times[index] - capture_tick_ns
                and capture_times[index] + capture_tick_ns < release['release_realtime_earliest_ns']):
            continue
        reopened = [(i, w, a) for i, w, a in established[at + 1:] if w > 0]
        if pressure and (not reopened or capture_times[reopened[0][0]] - capture_tick_ns
                         <= release['release_realtime_latest_ns']):
            continue
        progress = [(i, w, a) for i, w, a in reopened if 0 < ((a - ack) & 0xffffffff) < 2**31]
        if pressure:
            progress = [(i, w, a) for i, w, a in progress
                        if capture_times[i] - capture_tick_ns > release['release_realtime_latest_ns']]
        if reopened and progress:
            proof = {'zero_packet': index, 'zero_ack': ack, 'reopen_packet': reopened[0][0],
                     'reopen_scaled_bytes': reopened[0][1], 'progress_packet': progress[0][0],
                     'progress_ack': progress[0][2]}
            if pressure:
                proof.update(zero_realtime_ns=capture_times[index],
                             reopen_realtime_ns=capture_times[reopened[0][0]],
                             progress_realtime_ns=capture_times[progress[0][0]],
                             capture_tick_ns=capture_tick_ns, downstream_release=release)
            break
    if pressure and proof is None:
        raise ValueError('captured native zero-window/reopen/new original-byte ACK progress missing')
    return {'side': side, 'family': flow['family'], 'source_port': flow['source_port'],
        'native_leg_advertiser': list(own_source), 'initial_syn_window_unscaled': syn[0]['raw_window'],
        'own_syn_options': syn[0]['options'], 'peer_syn_options': peer_syn[0]['options'],
        'negotiated_scale': scale, 'established_window_samples': len(established),
        'maximum_scaled_window_bytes': max((w for _, w, _ in established), default=0),
        'pressure_reopen_ack_proof': proof, 'domain': 'maintained native advertised receive window; not cwnd or relay target'}


def audit_windows(paths: dict[str, Path], flows: list[dict], pressure: bool,
                  transfers: list[dict] | None = None,
                  packet_limits: dict[str, int] | None = None) -> list[dict]:
    limits = fixed.validated_capture_limits(packet_limits)
    result = []
    for side in ('a', 'b'):
        packets, timestamps, tick = timed_capture(paths[f'{side}_native'], limits[f'{side}_native'])
        for flow in flows:
            release = None
            if pressure:
                role = 'listen' if side == 'a' else 'connect'
                candidates = [r for r in transfers or [] if r.get('role') == role
                    and r.get('source') == [flow['source'], flow['source_port']]
                    and r.get('destination') == [flow['destination'], flow['destination_port']]]
                if len(candidates) != 1: raise ValueError('exact downstream pressure reader required')
                verify_probe(candidates[0], flow, role, True)
                release = {**release_clock(candidates[0]), 'reader_role': role}
            result.append(window_sequence(packets, flow, side, pressure, timestamps, release, tick))
    return result


def main(argv: list[str] | None = None) -> int:
    return fixed.main(argv, measured=sys.modules[__name__])


if __name__ == '__main__':
    raise SystemExit(main())
