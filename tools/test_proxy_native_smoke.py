"""Pure acceptance regressions and ordinary loopback probes; no namespaces/root."""
import contextlib
import copy
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from . import proxy_native_smoke as h


def snapshot(phase='Forwarding', terminal=False, lanes=1):
    status = {key: 0 for key in h.STATUS_FIELDS}
    status.update(phase=phase, flows=2 if terminal else 0, retired=2 if terminal else 0)
    report = {key: 0 for key in h.CLOSE_FIELDS}
    report.update(clean_flows=2, tls_lanes_closed=lanes,
                  local_user_records=17, peer_user_records=17,
                  local_transparent_packets=9, native_confirmed_packets=9)
    return {'version': 1, 'ok': True, 'code': 'ok', 'state': {
        'epoch': 1, 'phase': phase, 'compression': 'off', 'proxy': {
            'digest': 'ab' * 32, 'drain_accepted': terminal, 'runtime': status,
            'terminal': {'outcome': 'closed', 'report': report} if terminal else None}}}


def checksum(raw):
    padded = raw + b'\0' * (len(raw) % 2)
    total = sum(int.from_bytes(padded[i:i + 2], 'big') for i in range(0, len(padded), 2))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def ip_packet(source, destination, sport=32004, dport=24451, sequence=100, flags=2, protocol=6):
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    if protocol == 6:
        body = bytearray(struct.pack('!HHIIBBHHH', sport, dport, sequence, 0, 0x50, flags, 1024, 0, 0))
        check_offset = 16
    else:
        body = bytearray(bytes([8 if protocol == 1 else 128, 0]) + bytes(6))
        check_offset = 2
    pseudo = (src.packed + dst.packed + bytes([0, protocol]) + struct.pack('!H', len(body))
              if src.version == 4 else src.packed + dst.packed + struct.pack('!I', len(body)) + bytes([0, 0, 0, protocol]))
    body[check_offset:check_offset + 2] = checksum((b'' if protocol == 1 else pseudo) + body).to_bytes(2, 'big')
    if src.version == 4:
        header = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), 7, 0x4000,
                                       64, protocol, 0, src.packed, dst.packed))
        header[10:12] = checksum(header).to_bytes(2, 'big')
    else:
        header = struct.pack('!IHBB16s16s', 6 << 28, len(body), protocol, 64, src.packed, dst.packed)
    return bytes(header + body)


def pcap(packets, link=101):
    result = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, link))
    for raw in packets:
        ether = 0x800 if raw[0] >> 4 == 4 else 0x86dd
        if link == 1:
            raw = bytes(12) + struct.pack('!H', ether) + raw
        elif link == 113:
            raw = bytes(14) + struct.pack('!H', ether) + raw
        elif link == 276:
            raw = struct.pack('!H', ether) + bytes(18) + raw
        result.extend(struct.pack('<IIII', 1, 0, len(raw), len(raw)) + raw)
    return bytes(result)


def fixture_captures(directory, lanes=1):
    flows = h.case_plan('unit', 'full' if lanes == 1 else 'half')['flows']
    paths, packets = {}, {'a_native': [], 'b_native': []}
    for flow in flows:
        for side in ('a', 'b'):
            initial = 1000 + (100 if side == 'b' and flow['split'] else 0)
            for reverse, flags in [(False, 2), (True, 0x12), (False, 0x11), (True, 0x11)]:
                first = (flow['source'], flow['source_port'])
                second = (flow['destination'], flow['destination_port'])
                if reverse:
                    first, second = second, first
                packets[f'{side}_native'].append(ip_packet(first[0], second[0], first[1], second[1], initial, flags))
    for side in ('a', 'b'):
        packets[f'{side}_wan'] = [ip_packet('192.0.2.2', '192.0.2.6', 40000 + i, 18443 + i) for i in range(lanes)]
    for name, values in packets.items():
        paths[name] = Path(directory) / (name + '.pcap')
        paths[name].write_bytes(pcap(values))
    return paths, packets, flows


class CommonProxyTests(unittest.TestCase):
    def test_other_frozen_workers_can_load_only_the_original_helpers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('netns_lab.py', 'proxy_native_smoke.py', 'proxy_measured_native_smoke.py'):
                source = Path(h.__file__).with_name(name)
                (root / name).write_bytes(source.read_bytes())
            subprocess.run([sys.executable, '-I', '-B', '-c',
                "import sys; sys.path.insert(0, '.'); import proxy_measured_native_smoke as m; "
                "m.policy(); m.fixed.validated_capture_limits()"], cwd=root, check=True, timeout=5)

    def test_profiles_share_common_inputs_and_keep_admission_secrets_out_of_inspection(self):
        from . import proxy_measured_native_smoke as measured

        for duplex in ('full', 'half'):
            fixed = h.case_plan('test', duplex)
            for plan in (fixed, measured.case_plan('test', duplex), measured.case_plan('test', duplex, 'pressure')):
                self.assertEqual(plan['tls'], fixed['tls'])
                config = h.common_lab().transaction(duplex, plan['bounds_seconds']['case'])
                self.assertEqual(len(config['catalog']), 1)
                self.assertGreater(config['runtime']['lifetime']['lease_micros'], 120_000_000)
                for side in ('a', 'b'):
                    args = h.common_lab().arguments(plan, Path('case'), Path('private'), side, False)
                    opts = dict(zip(args[1::2], args[2::2]))
                    self.assertEqual(opts['--record-profile'], 'common')
                    self.assertEqual(opts['--proxy-close'], 'retained')
                    self.assertEqual(opts['--udp-cover'], 'tls-like')
                    self.assertIn('--session-admission-key-file', opts)
                    self.assertEqual('--session-cookie-key-file' in opts, side == 'b')
                    inspect = h.common_lab().arguments(plan, Path('case'), Path('private'), side, True)
                    self.assertNotIn('--device', inspect)
                    self.assertNotIn('--session-admission-key-file', inspect)
                    self.assertNotIn('--session-cookie-key-file', inspect)
        with self.assertRaises(ValueError):
            h.common_lab().transaction('full', 301)

    def test_unpublished_reply_is_not_a_measurement_or_an_error_mask(self):
        empty = {'version': 1, 'ok': True, 'code': 'ok', 'state': None}
        pair = {'a': empty, 'b': snapshot()}
        self.assertIsNone(h.forwarding_pair(pair, h.validate_proxy_snapshot))
        pair['b']['ok'] = False
        with self.assertRaises(ValueError):
            h.forwarding_pair(pair, h.validate_proxy_snapshot)
        pair = {'a': snapshot(), 'b': snapshot()}
        self.assertEqual(set(h.forwarding_pair(pair, h.validate_proxy_snapshot)), {'a', 'b'})

    def test_offline_rejection_precedes_namespace_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(h.common_lab(), 'inspect_roles', side_effect=ValueError('offline mismatch')), \
                    patch.object(h, 'bounded_lab') as lab, self.assertRaises(RuntimeError):
                h.run_case(h.case_plan('test', 'full'), root / 'bin', root / 'script', root, root, root)
            lab.assert_not_called()
            receipt = json.loads((root / 'tun-full-clean/receipt.json').read_text())
            self.assertEqual(receipt['error'], 'offline mismatch')

    def test_common_close_requires_original_lanes_and_matching_session(self):
        plan = h.case_plan('test', 'half')
        offline = {'requested_configuration': '01' * 32, 'tls': {'carrier': 'tcp'}}
        peers = {side: snapshot('Closed', True, 0) for side in ('a', 'b')}
        for side, reply in peers.items():
            proxy = reply['state']['proxy']
            local, peer = ('client', 'server') if side == 'a' else ('server', 'client')
            slots = [plan['tls'][name] for name in ('first', 'second')]
            lanes = [dict(local=row[local], peer=row[peer], configuration=[1] * 32, session=[i] * 16)
                     for i, row in enumerate(slots, 1)]
            proxy['common'] = dict(
                installed=True, running=False, released=True, graceful_close=True,
                requested_cover='tls-like', effective_cover='tls-like',
                requested_proxy_digest=[171] * 32, effective_proxy_digest=[171] * 32,
                requested_configuration=[1] * 32, effective_configuration=[2] * 32,
                requested_carrier=[3] * 32, effective_carrier=[3] * 32,
                local_addr=slots[0][local], peer_addr=slots[0][peer],
                compact_wire={'authenticated_proxy_records': True},
                maintained_carrier=dict(requested=offline['tls'], effective=offline['tls'],
                    binding=[4] * 32, send_boundary='TlsStreamFlushed', lanes=lanes))
        identity = h.common_lab().authenticated_identity(peers['a']['state']['proxy'], plan, 'a', offline)
        session = (plan, offline, identity)
        self.assertEqual(len(h.verify_peer_closures(peers, 2, session=session)), 2)
        with self.assertRaises(ValueError):
            h.verify_peer_closures(peers, 2)
        for field, value in [('effective_cover', 'stun-like'), ('released', False),
                             ('effective_configuration', [8] * 32), ('peer_addr', 'unrelated')]:
            altered = copy.deepcopy(peers)
            altered['b']['state']['proxy']['common'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                h.verify_peer_closures(altered, 2, session=session)
        lanes = peers['a']['state']['proxy']['common']['maintained_carrier']['lanes']
        lanes[1]['session'] = lanes[0]['session']
        with self.assertRaises(ValueError):
            h.verify_peer_closures(peers, 2, session=session)


class ProxyHarnessTests(unittest.TestCase):
    def test_dry_run_has_no_files_and_explicit_clean_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'must-not-exist'
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream), patch.object(h.subprocess, 'run') as run:
                self.assertEqual(h.main(['--lab-id', 'unit', '--output', str(output)]), 0)
            self.assertFalse(output.exists())
            run.assert_not_called()
            result = json.loads(stream.getvalue())
            self.assertEqual(result['status'], 'dry_run')
            self.assertEqual([c['lanes'] for c in result['cases']], [1, 2])
            for case in result['cases']:
                self.assertEqual(case['policy']['time_wait_reset'], 'maintained')
                self.assertEqual(case['clean_override']['loss_percent'], 0)
                self.assertEqual(len(case['flows']), 6)
                self.assertEqual(len({f['source_port'] for f in case['flows']}), 6)
                self.assertTrue(case['initial_topology_commands'])
            for lab, duplex in [('a' * 19, 'full'), ('../bad', 'half'), ('unit', 'invalid')]:
                with self.assertRaises(ValueError):
                    h.case_plan(lab, duplex)

    def test_strict_status_rejects_unknown_duplicate_or_unbounded_fields(self):
        self.assertIsNone(h.validate_proxy_snapshot(snapshot())['terminal'])
        for raw in ['{"a":1,"a":2}', '{"a":{"b":1,"b":2}}']:
            with self.assertRaises(ValueError): h.strict_json(raw)
        cases = []
        value = snapshot(); value['state']['active'] = {}; cases.append(value)
        value = snapshot(); value['state']['proxy']['runtime']['flows'] = True; cases.append(value)
        value = snapshot(); value['state']['proxy']['runtime']['flows'] = 2**64; cases.append(value)
        value = snapshot(); value['state']['proxy']['digest'] = 'a' * 63; cases.append(value)
        value = snapshot(); value['state']['proxy']['terminal'] = {'outcome': 'failed', 'error': 'x' * 257}; cases.append(value)
        value = snapshot(); value['state']['phase'] = 'Closed'; cases.append(value)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                h.validate_proxy_snapshot(value)
        value = snapshot('Starting'); value['state']['proxy']['runtime'] = None
        self.assertIsNone(h.validate_proxy_snapshot(value, allow_starting=True)['runtime'])
        with self.assertRaises(ValueError): h.validate_proxy_snapshot(value)
        with self.assertRaises(ValueError): h.validate_proxy_snapshot(snapshot(), 'ff' * 32)

    def test_actual_closure_is_distinct_from_acceptance_and_cross_fences_match(self):
        for lanes in (1, 2):
            peers = {side: snapshot('Closed', True, lanes) for side in ('a', 'b')}
            self.assertEqual(h.verify_peer_closures(peers, lanes)['a']['clean_flows'], 2)
            for key, replacement in [('peer_user_records', 18), ('native_confirmed_packets', 10),
                                      ('clean_flows', 1), ('stopped_flows', 1), ('tls_lanes_closed', 3 - lanes)]:
                changed = copy.deepcopy(peers)
                changed['b']['state']['proxy']['terminal']['report'][key] = replacement
                with self.subTest(key=key), self.assertRaises(ValueError): h.verify_peer_closures(changed, lanes)
            changed = copy.deepcopy(peers)
            changed['b']['state']['proxy']['terminal'] = None
            changed['b']['state']['proxy']['drain_accepted'] = True
            with self.assertRaises(ValueError): h.verify_peer_closures(changed, lanes)

    def test_exact_probe_bytes_tuple_and_eof_are_all_required(self):
        flow = h.case_plan('unit', 'full')['flows'][0]
        first, second = h.payload(65537, 11), h.payload(32771, 29)
        value = {'role': 'connect', 'source': [flow['source'], flow['source_port']],
                 'destination': [flow['destination'], flow['destination_port']], 'sent_bytes': len(first),
                 'received_bytes': len(second), 'sent_sha256': hashlib.sha256(first).hexdigest(),
                 'received_sha256': hashlib.sha256(second).hexdigest(), 'eof': True}
        h.verify_probe(value, flow, 'connect')
        for key, replacement in [('eof', False), ('received_bytes', 32770), ('received_sha256', '0' * 64),
                                  ('source', [flow['source'], 1]), ('sent_bytes', True), ('role', 'listen')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                h.verify_probe({**value, key: replacement}, flow, 'connect')

    def test_ip_parser_checks_checksums_lengths_and_extensions(self):
        for src, dst in [('198.19.0.1', '198.19.0.2'), ('fd42:12:19::1', 'fd42:12:19::2')]:
            raw = ip_packet(src, dst)
            self.assertEqual(h.decode_ip(raw).source, src)
            broken = raw[:-1] + bytes([raw[-1] ^ 1])
            with self.assertRaises(ValueError): h.decode_ip(broken)
            for length in range(len(raw)):
                with self.assertRaises((ValueError, h.Unsupported)): h.decode_ip(raw[:length])
            icmp = ip_packet(src, dst, protocol=1 if ':' not in src else 58)
            self.assertEqual(h.decode_ip(icmp).protocol, 1 if ':' not in src else 58)
        fragment = bytearray(ip_packet('198.19.0.1', '198.19.0.2')); fragment[6] = 0x20
        with self.assertRaises(h.Unsupported): h.decode_ip(bytes(fragment))
        extension = bytearray(ip_packet('fd42:12:19::1', 'fd42:12:19::2')); extension[6] = 0
        with self.assertRaises(h.Unsupported): h.decode_ip(bytes(extension))

    def test_pcap_link_formats_truncation_and_caps(self):
        raw = ip_packet('198.19.0.1', '198.19.0.2')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.pcap'
            for link in (1, 101, 113, 276):
                data = pcap([raw], link); path.write_bytes(data)
                self.assertEqual(h.read_pcap(path)[0].raw, raw)
                path.write_bytes(data[:-1])
                with self.assertRaises(ValueError): h.read_pcap(path)
            path.write_bytes(pcap([raw]))
            with patch.object(h, 'CAPTURE_LIMIT', 24), self.assertRaises(ValueError): h.read_pcap(path)
            with self.assertRaises(ValueError): h.read_pcap(path, packet_limit=1)
            path.write_bytes(pcap([]))
            with self.assertRaises(ValueError): h.read_pcap(path)
            data = bytearray(pcap([raw])); data[36:40] = struct.pack('<I', len(raw) + 1); path.write_bytes(data)
            with self.assertRaises(ValueError): h.read_pcap(path)
            path.write_bytes(pcap([raw + bytes(1500)]))
            with self.assertRaisesRegex(ValueError, 'beyond declared'): h.read_pcap(path)
            path.write_bytes(pcap([raw + bytes(6)], 1))
            self.assertEqual(h.read_pcap(path)[0].raw, raw)

    def test_capture_packet_boundaries_keep_default_and_explicit_allocations(self):
        raw = ip_packet('198.19.0.1', '198.19.0.2')
        def counters(count, drops=0):
            return f'{count} packets captured\n{count} packets received by filter\n{drops} packets dropped by kernel\n'
        self.assertEqual(h.PACKET_LIMIT, 8192)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bounded.pcap'
            for limit in (8192, 32768):
                path.write_bytes(pcap([raw] * (limit - 1)))
                self.assertEqual(len(h.read_pcap(path, limit)), limit - 1)
                self.assertEqual(h.capture_counts(counters(limit - 1), limit)['captured'], limit - 1)
                path.write_bytes(pcap([raw] * limit))
                with self.assertRaises(h.CaptureBound): h.read_pcap(path, limit)
                with self.assertRaises(h.CaptureBound): h.capture_counts(counters(limit), limit)
            # The old cap is still the omitted-argument cap, even after larger reads.
            path.write_bytes(pcap([raw] * 8192))
            self.assertEqual(len(h.read_pcap(path, 32768)), 8192)
            with self.assertRaises(h.CaptureBound): h.read_pcap(path)
            with self.assertRaises(h.CaptureBound): h.capture_counts(counters(8192))
            for count, drops in ((0, 0), (32767, 1)):
                with self.assertRaises(ValueError): h.capture_counts(counters(count, drops), 32768)
            truncated = pcap([raw])[:-1]
            path.write_bytes(truncated)
            with self.assertRaisesRegex(ValueError, 'truncated'): h.read_pcap(path, 32768)

    def test_invalid_capture_limits_fail_before_io_and_never_stop_a_child(self):
        missing = Path('/not-created-capture-limit-fixture')
        for limit in (0, 1, -1, 32769, True, False, 1.5, '8192', None):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError): h.read_pcap(missing, limit)
                with self.assertRaises(ValueError): h.capture_counts('', limit)
                with patch.object(h, 'stop') as stop, self.assertRaises(ValueError):
                    h.finish_capture(Mock(), missing, limit)
                stop.assert_not_called()
        default = {name: 8192 for name in ('a_native', 'b_native', 'a_wan', 'b_wan')}
        self.assertEqual(h.validated_capture_limits(), default)
        self.assertEqual(h.validated_capture_limits(default), default)
        for limits in ({}, [], {**default, 'unknown': 8192}, {**default, 'a_wan': True},
                       {**default, 'a_native': 32769}):
            with self.subTest(limits=limits), patch.object(h, 'read_pcap') as read:
                with self.assertRaises(ValueError): h.audit_native_captures({key: missing for key in default}, [], 1, limits)
                read.assert_not_called()

    def test_finish_capture_validates_selected_count_without_weakening_drops(self):
        for count, drops, error in ((8192, 0, None), (32768, 0, h.CaptureBound),
                                    (8192, 1, ValueError)):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'capture.log'
                path.write_text('tcpdump: listening on wan0\n')
                process = Mock(stderr=io.BytesIO(f'{count} packets captured\n{count} packets received by filter\n{drops} packets dropped by kernel\n'.encode()))
                with patch.object(h, 'stop') as stop:
                    if error is None:
                        self.assertEqual(h.finish_capture(process, path, 32768)['captured'], count)
                    else:
                        with self.assertRaises(error): h.finish_capture(process, path, 32768)
                stop.assert_called_once_with(process, interrupt=True)
                self.assertTrue(process.stderr.closed)
                self.assertIn('packets dropped by kernel', path.read_text())

    def test_capture_audit_propagates_each_surface_limit_and_keeps_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _, flows = fixture_captures(directory)
            selected = {'a_native': 8192, 'b_native': 8192, 'a_wan': 32768, 'b_wan': 32768}
            for limits in (None, selected):
                with patch.object(h, 'read_pcap', wraps=h.read_pcap) as read:
                    proof = h.audit_native_captures(paths, flows, 1, limits)
                self.assertEqual(len(proof['flows']), 6)
                self.assertEqual({call.args[0]: call.args[1] for call in read.call_args_list},
                    {path: (limits or h.validated_capture_limits())[key] for key, path in paths.items()})

    def test_capture_audit_requires_real_split_and_exact_bypass_both_fin_and_lanes(self):
        for lanes in (1, 2):
            with tempfile.TemporaryDirectory() as directory:
                paths, packets, flows = fixture_captures(directory, lanes)
                proof = h.audit_native_captures(paths, flows, lanes)
                self.assertEqual(len(proof['flows']), 6)
                # Successful native bytes do not substitute for distinct SYN sequence spaces.
                paths['b_native'].write_bytes(pcap(packets['a_native']))
                with self.assertRaisesRegex(ValueError, 'independent proxy'): h.audit_native_captures(paths, flows, lanes)
                paths['b_native'].write_bytes(pcap(packets['b_native'][:-1]))
                with self.assertRaisesRegex(ValueError, 'FIN'): h.audit_native_captures(paths, flows, lanes)
                paths['b_native'].write_bytes(pcap(packets['b_native']))
                paths['a_wan'].write_bytes(pcap(packets['a_wan'] + [packets['a_native'][0]]))
                with self.assertRaisesRegex(ValueError, 'escaped'): h.audit_native_captures(paths, flows, lanes)
                paths['a_wan'].write_bytes(pcap(packets['a_wan']))
                with self.assertRaisesRegex(ValueError, 'original authenticated lanes'):
                    h.audit_native_captures(paths, flows, 3 - lanes)
                # Replacing a denied SYN with another valid native SYN cannot prove transparency.
                altered = packets['b_native'].copy()
                flow = flows[2]
                altered[8] = ip_packet(flow['source'], flow['destination'], flow['source_port'], flow['destination_port'], 999)
                paths['b_native'].write_bytes(pcap(altered))
                with self.assertRaisesRegex(ValueError, 'original SYN'): h.audit_native_captures(paths, flows, lanes)
                flow = flows[0]
                rst = ip_packet(flow['source'], flow['destination'], flow['source_port'], flow['destination_port'], flags=4)
                paths['b_native'].write_bytes(pcap(packets['b_native'] + [rst]))
                with self.assertRaisesRegex(ValueError, 'reset'): h.audit_native_captures(paths, flows, lanes)

    def test_capture_counters_do_not_confuse_ten_drops_with_zero(self):
        text = '7 packets captured\n9 packets received by filter\n0 packets dropped by kernel\n'
        self.assertEqual(h.capture_counts(text)['captured'], 7)
        for changed in [text.replace('0 packets', '10 packets'), text + text,
                        text.replace('7 packets', '0 packets'), text.replace('7 packets', '8192 packets'), text[:-10]]:
            with self.assertRaises(ValueError): h.capture_counts(changed)

    def test_case_receipt_limit_is_a_bounded_failure_for_both_profiles(self):
        from . import proxy_measured_native_smoke as measured
        for suite in (None, measured):
            with self.subTest(measured=bool(suite)), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                plan = (suite or h).case_plan('unit', 'half')
                # Fail at the first publication after setup, before applying the topology.
                with (patch.object(h.common_lab(), 'inspect_roles', return_value={'result': 'x' * h.RECEIPT_LIMIT}),
                      patch.object(h, 'bounded_lab') as lab,
                      patch.object(h.netns_lab, 'NETNS_DIRECTORY', root / 'netns'),
                      self.assertRaises(RuntimeError)):
                    h.run_case(plan, root / 'unused', root / 'unused', root, root, root, measured=suite)
                lab.assert_not_called()
                path = root / plan['case'] / 'receipt.json'
                receipt = json.loads(path.read_bytes())
                self.assertEqual(receipt['status'], 'bound_exhausted')
                self.assertEqual(receipt['stage'], 'setup')
                self.assertEqual(receipt['cleanup'], 'passed')
                self.assertIn('receipt exceeds fixed bound', receipt['error'])
                self.assertNotIn('events', receipt)
                self.assertLessEqual(path.stat().st_size, h.RECEIPT_LIMIT)

    def test_full_stage_leaves_room_for_failure_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            receipt = h.Receipt(path, {'status': 'running', 'events': [], 'cleanup': 'pending'})
            room = h.RECEIPT_LIMIT - h.CASE_RESULT_RESERVE - path.stat().st_size - 2
            receipt.update(stage_evidence=True, events=['x' * room])
            self.assertEqual(path.stat().st_size, h.RECEIPT_LIMIT - h.CASE_RESULT_RESERVE)
            with self.assertRaises(h.EvidenceBound):
                receipt.update(stage_evidence=True, events=['x' * (room + 1)])
            self.assertEqual(h.receipt_error(ValueError('x' * 4097)), 'x' * 4096)
            message = h.receipt_error(ValueError(chr(0x10000) * 4096))
            self.assertTrue(message)
            self.assertLessEqual(len(json.dumps(message)), h.ERROR_JSON_LIMIT)
            receipt.update(status='bound_exhausted', error=message)
            receipt.update(status='failed', cleanup='failed', cleanup_error=message)
            saved = json.loads(path.read_bytes())
            self.assertEqual(saved['events'], ['x' * room])
            self.assertEqual((saved['error'], saved['cleanup_error']), (message, message))
            self.assertLessEqual(path.stat().st_size, h.RECEIPT_LIMIT)

    def test_receipt_is_exclusive_atomic_and_failed_oversize_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            receipt = h.Receipt(path, {'status': 'running', 'events': []})
            receipt.update(status='failed', error='injected')
            prior = path.read_bytes()
            with self.assertRaises(FileExistsError): h.Receipt(path, {'status': 'passed'})
            with patch.object(h, 'RECEIPT_LIMIT', 32), self.assertRaises(h.EvidenceBound): receipt.update(error='x' * 100)
            self.assertEqual(path.read_bytes(), prior)
            self.assertEqual(list(Path(directory).glob('.receipt-*')), [])
            nested = {'items': []}; receipt.update(extra=nested); nested['items'].append(1)
            self.assertEqual(receipt.value['extra'], {'items': []})

    def test_source_provenance_includes_manifests_vendor_patch_and_compile_assets(self):
        names = ['tools/proxy_common_lab.py', 'tools/proxy_common_plan.json', 'tools/common_lab_credentials.py',
                 'Cargo.toml', 'Cargo.lock', 'tools/proxy_native_smoke.py', 'tools/test_proxy_native_smoke.py',
                 'tools/netns_lab.py', 'crates/example/Cargo.toml', 'crates/example/src/lib.rs',
                 'crates/example/fixtures/body.bin', 'apps/example/Cargo.toml', 'third_party/source/src/lib.rs',
                 'third_party/source/LICENSE', 'third_party/source/Cargo.toml', 'third_party/source.patch',
                 'third_party/provenance.json', '.cargo/config.toml',
                 'crates/example/src/target/tests.rs', 'third_party/source/target/build-cache']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in [*names, 'target/build-cache']:
                path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(name)
            before = h.source_hashes(root)
            self.assertEqual(set(before), set(names))
            (root / 'third_party/provenance.json').write_text('changed provenance')
            self.assertNotEqual(before, h.source_hashes(root))

    def test_build_provenance_requires_equal_original_sources_and_exact_copied_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            binary, path = Path(directory) / 'binary', Path(directory) / 'build.json'
            binary.write_bytes(b'immutable original binary')
            sources = {'Cargo.toml': 'ab' * 32, 'third_party/source.rs': 'cd' * 32}
            good = {'status': 'passed', 'exit_code': 0, 'source_stable_during_build': True,
                    'changed_during_build': [], 'source_sha256_before': sources,
                    'source_sha256_after': sources, 'binary_sha256': h.file_hash(binary)}
            path.write_text(json.dumps(good))
            self.assertEqual(h.verified_build_receipt(path, binary), good)
            for key, value in [('status', 'failed'), ('exit_code', 1), ('source_stable_during_build', False),
                               ('changed_during_build', ['Cargo.toml']), ('source_sha256_after', {}),
                               ('binary_sha256', 'ff' * 32)]:
                path.write_text(json.dumps({**good, key: value}))
                with self.subTest(key=key), self.assertRaises(ValueError): h.verified_build_receipt(path, binary)
            path.write_text(json.dumps(good)); binary.write_bytes(b'different binary')
            with self.assertRaises(ValueError): h.verified_build_receipt(path, binary)

    def test_ipv6_is_disabled_only_on_exact_four_owned_ipv4_underlay_interfaces(self):
        namespaces = h.netns_lab.LabSpec('unit').namespaces
        with patch.object(h, 'command', side_effect=['0\n', '', '1\n'] * 4) as command:
            evidence = h.disable_underlay_ipv6(namespaces, 123)
        self.assertEqual(set(evidence), {'endpoint_a/wan0', 'endpoint_b/wan0', 'router/a0', 'router/b0'})
        for call in command.call_args_list:
            self.assertEqual(call.args[1], 123)
            self.assertEqual(call.args[0][:3], ['ip', 'netns', 'exec'])
            self.assertNotIn('tun0', ' '.join(call.args[0]))
        for replies in [['unexpected'], ['0', '', '0']]:
            with patch.object(h, 'command', side_effect=replies), self.assertRaises(h.Unsupported):
                h.disable_underlay_ipv6(namespaces, 123)

    def test_original_deadline_and_journal_runner_restored_on_failure(self):
        original = h.netns_lab.run
        with patch.object(h.time, 'monotonic', return_value=100):
            self.assertEqual(h.remaining(101, 15), 1)
            with self.assertRaises(TimeoutError): h.remaining(100, 15)
            def operation(spec, directory):
                h.netns_lab.run(['owned', 'command'])
                raise ValueError('injected journal failure')
            with patch.object(h.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
                with self.assertRaisesRegex(ValueError, 'injected'): h.bounded_lab(operation, None, None, 101)
                self.assertEqual(run.call_args.kwargs['timeout'], 1)
        self.assertIs(h.netns_lab.run, original)

    def test_owned_child_stop_never_uses_names_or_extends_each_wait(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('owned-child', 5), 0]
        h.stop(process)
        process.send_signal.assert_called_once()
        process.kill.assert_called_once()
        self.assertEqual([c.kwargs for c in process.wait.call_args_list], [{'timeout': 5}, {'timeout': 5}])
        process = Mock(); process.poll.return_value = 0
        h.stop(process); process.send_signal.assert_not_called()

    def test_case_failure_still_attempts_every_child_and_owned_namespace_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, secrets, namespaces = root / 'output', root / 'secrets', root / 'namespaces'
            for path in (output, secrets, namespaces): path.mkdir()
            children = [Mock(stderr=None), Mock(stderr=None)]
            calls = []
            def lab(operation, spec, state, deadline):
                calls.append(operation)
            def stop(process, interrupt=False):
                if process is children[1]: raise OSError('first retained child failure')
            with patch.object(h.common_lab(), 'inspect_roles', return_value={}), \
                 patch.object(h, 'bounded_lab', side_effect=lab), patch.object(h, 'command', return_value=''), \
                 patch.object(h, 'disable_underlay_ipv6', return_value={}), \
                 patch.object(h, 'offloads', return_value={'after': 'off'}), \
                 patch.object(h, 'start_capture', side_effect=[*children, OSError('capture startup injected')]), \
                 patch.object(h, 'stop', side_effect=stop) as stopped, \
                 patch.object(h.netns_lab, 'NETNS_DIRECTORY', namespaces):
                with self.assertRaises(RuntimeError):
                    h.run_case(h.case_plan('unit', 'full'), root / 'unused-binary', root / 'unused-script',
                               output, secrets, root / 'state')
            self.assertEqual(calls, [h.netns_lab.apply, h.netns_lab.cleanup])
            self.assertEqual([call.args[0] for call in stopped.call_args_list], list(reversed(children)))
            receipt = json.loads((output / 'tun-full-clean/receipt.json').read_text())
            self.assertEqual(receipt['status'], 'failed')
            self.assertEqual(receipt['cleanup'], 'failed')
            self.assertIn('capture startup injected', receipt['error'])
            self.assertIn('first retained child failure', receipt['cleanup_error'])
            self.assertEqual([event['stage'] for event in receipt['events']], ['offline', 'capture_start'])

    def test_rpc_expired_connect_never_submits_drain(self):
        clock = [10.0]
        with patch.object(h.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(h.socket, 'socket') as make:
            stream = make.return_value.__enter__.return_value
            def connect(path):
                clock[0] = 10.5
            stream.connect.side_effect = connect
            with self.assertRaises(h.RpcTimeout) as error:
                h.rpc(Path('test.sock'), 'drain_proxy', 10.5)
            stream.sendall.assert_not_called()
            self.assertEqual(error.exception.details['phase'], 'connect')
            self.assertEqual(error.exception.details['limit'], 'stage_or_case')

    def test_rpc_rebudgets_send_and_partial_reads(self):
        clock = [10.0]
        with patch.object(h.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(h.socket, 'socket') as make:
            stream = make.return_value.__enter__.return_value
            def advance(*args):
                clock[0] += 0.25
            chunks = iter([bytes(2), struct.pack('!H', 2), b'{', b'}'])
            def receive(length):
                advance()
                return next(chunks)
            stream.connect.side_effect = stream.sendall.side_effect = advance
            stream.recv.side_effect = receive
            self.assertEqual(h.rpc(Path('test.sock'), 'status', 20), {})
            self.assertEqual([call.args[0] for call in stream.settimeout.call_args_list],
                             [2, 1.75, 1.5, 1.25, 1, 0.75])

    def test_rpc_rejects_late_complete_reply(self):
        clock = [10.0]
        with patch.object(h.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(h.socket, 'socket') as make:
            stream = make.return_value.__enter__.return_value
            def receive(length):
                if length == 4:
                    return struct.pack('!I', 2)
                clock[0] = 12.125
                return b'{}'
            stream.recv.side_effect = receive
            with self.assertRaises(h.RpcTimeout) as error:
                h.rpc(Path('test.sock'), 'status', 20)
            details = error.exception.details
            self.assertEqual(details['phase'], 'reply_body')
            self.assertEqual(details['reply_bytes'], 6)
            self.assertEqual(details['elapsed_seconds'], 2.125)
            self.assertEqual(details['deadline_monotonic'], 12)
            self.assertEqual(details['limit'], 'rpc')

    def test_rpc_timeout_reports_only_bounded_progress(self):
        for phase, chunks, count in [('socket', [], 0), ('send', [], 0), ('reply_length', [b'xx'], 2),
                                     ('reply_body', [struct.pack('!I', 20), b'private'], 11)]:
            with self.subTest(phase=phase), patch.object(h.socket, 'socket') as make:
                stream = make.return_value.__enter__.return_value
                failure = TimeoutError('private error')
                if phase == 'socket':
                    make.side_effect = failure
                elif phase == 'send':
                    stream.sendall.side_effect = failure
                else:
                    stream.recv.side_effect = [*chunks, failure]
                with self.assertRaises(h.RpcTimeout) as error:
                    h.rpc(Path('private.sock'), 'status', time.monotonic() + 10, side='b', poll=17)
                details = error.exception.details
                self.assertIs(error.exception.__cause__, failure)
                self.assertEqual((details['action'], details['side'], details['drain_poll']), ('status', 'b', 17))
                self.assertEqual((details['phase'], details['reply_bytes']), (phase, count))
                self.assertNotIn('private', json.dumps(details) + str(error.exception))
                self.assertLessEqual(stream.sendall.call_count, 1)

    def test_rpc_checks_deadline_after_decode(self):
        with patch.object(h.time, 'monotonic', return_value=10) as clock, patch.object(h.socket, 'socket') as make:
            stream = make.return_value.__enter__.return_value
            stream.recv.side_effect = [struct.pack('!I', 2), b'{}']
            def decode(raw):
                clock.return_value = 12
                return {}
            with patch.object(h, 'strict_json', side_effect=decode), self.assertRaises(h.RpcTimeout) as error:
                h.rpc(Path('test.sock'), 'status', 20)
            self.assertEqual(error.exception.details['phase'], 'decode')

    def test_private_rpc_is_length_bounded_and_rejects_duplicate_json(self):
        for wire in [struct.pack('!I', 8193), struct.pack('!I', 13) + b'{"a":1,"a":2}', struct.pack('!I', 4) + b'{}']:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'control.sock'
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(str(path)); server.listen(1); server.settimeout(2)
                errors = []
                def peer():
                    try:
                        with server.accept()[0] as connection:
                            connection.settimeout(2)
                            connection.recv(4096)
                            connection.sendall(wire)
                    except Exception as error: errors.append(error)
                worker = threading.Thread(target=peer); worker.start()
                try:
                    with self.assertRaises(ValueError): h.rpc(path, 'status', time.monotonic() + 2)
                finally:
                    worker.join(3); server.close()
                self.assertFalse(worker.is_alive()); self.assertEqual(errors, [])

    def test_real_kernel_loopback_probe_exact_duplex_payload_and_eof(self):
        # Ordinary loopback only: this qualifies the helper, never native TUN proxying.
        for address, family in [('127.0.0.1', socket.AF_INET), ('::1', socket.AF_INET6)]:
            holders = [socket.socket(family, socket.SOCK_STREAM) for _ in range(2)]
            try:
                for holder in holders: holder.bind((address, 0))
                source, destination = [holder.getsockname()[1] for holder in holders]
            finally:
                for holder in holders: holder.close()
            flow = {'source': address, 'destination': address, 'source_port': source, 'destination_port': destination}
            args = [sys.executable, str(Path(h.__file__).resolve()), 'probe']
            fields = [address, address, str(source), str(destination)]
            with tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'server.log'
                server = h.launch([*args, 'listen', *fields], log)
                try:
                    end = time.monotonic() + 10
                    h.wait_log(server, log, 'Listening', end)
                    client = subprocess.run([*args, 'connect', *fields], capture_output=True, text=True,
                                            timeout=h.remaining(end, 10), check=False)
                    self.assertEqual(client.returncode, 0, client.stderr)
                    self.assertEqual(server.wait(timeout=h.remaining(end, 10)), 0, log.read_text())
                    h.verify_probe(json.loads(client.stdout.splitlines()[-1]), flow, 'connect')
                    h.verify_probe(json.loads(log.read_text().splitlines()[-1]), flow, 'listen')
                finally:
                    h.stop(server)


if __name__ == '__main__':
    unittest.main()
