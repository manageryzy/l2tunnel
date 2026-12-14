"""Shared Common inputs and authenticated lane checks for the native proxy labs."""
from __future__ import annotations

import json
from pathlib import Path

if __package__:
    from . import common_lab_credentials as credentials
else:
    import common_lab_credentials as credentials

FIXTURE = Path(__file__).with_name('proxy_common_plan.json')
# Exact client and server tuples in the journal-owned routed test topology.
LANES = (('192.0.2.2', 40000, '192.0.2.6', 18443),
         ('192.0.2.2', 40001, '192.0.2.6', 18444))
GEOMETRY = dict(path_mtu=1500, max_record_bytes=1430, max_bootstrap_bytes=1430,
                charged_overhead_bytes=70, bootstrap_overhead_bytes=70, framing_bytes=5)


def tls_policy(duplex: str) -> dict:
    def lane(row):
        a, port, b, remote = row
        return {'client': f'{a}:{port}', 'server': f'{b}:{remote}'}
    if duplex not in ('full', 'half'):
        raise ValueError('unknown maintained duplex')
    return dict(version=1, first=lane(LANES[0]), second=lane(LANES[1]) if duplex == 'half' else None,
                geometry=dict(GEOMETRY), transport=dict(kind='tls', record_timeout_micros=5000000))


def transaction(duplex: str, case_seconds: int) -> dict:
    # Canonical Aligned descriptors use split TCP, one raw-IP channel and a
    # 1,685-byte native budget in each direction. The real CLI decodes both.
    fixture = json.loads(FIXTURE.read_bytes())
    plan = fixture['plan']
    plan['catalog'] = [fixture['descriptors'][duplex]]
    if plan['runtime']['lifetime']['lease_micros'] < case_seconds * 1_000_000:
        raise ValueError('session lease cannot cover the whole case including retained drain')
    return plan


def arguments(plan: dict, directory: Path, keys: Path, side: str, inspect: bool) -> list[str]:
    role, local, remote = {'a': ('connect', 'cli', 'srv'), 'b': ('serve', 'srv', 'cli')}[side]
    profile = plan['profile'].copy()
    if inspect:
        i = profile.index('--device')
        del profile[i:i + 2]
    args = ['inspect-common-transaction-plan', '--role', role] if inspect else [role]
    args += [*profile, '--common-transaction-plan', str(directory / 'common.json'),
             '--maintained-policy', str(directory / 'tls.json'),
             '--proxy-policy', str(directory.parent / 'policy.json'),
             '--noise-private-key-file', str(keys / f'noise-{local}.key'),
             '--noise-peer-key-file', str(keys / f'noise-{remote}.pub')]
    if not inspect:
        args += ['--session-admission-key-file', str(keys / 'admission.key'),
                 '--remote' if side == 'a' else '--listen', plan['tls']['first']['server']]
        if side == 'b':
            args += ['--session-cookie-key-file', str(keys / 'cookie.key')]
    if side == 'a':
        return args + ['--identity', str(keys / 'member.pk8'), '--ca', str(keys / 'server.crt'),
                       '--server-name', 'l2tunnel.local']
    return args + ['--cert', str(keys / 'server.crt'), '--key', str(keys / 'server.key'),
                   '--allow-key', str(keys / 'member.pub')]


def octets(value, size=32) -> bytes:
    if (not isinstance(value, list) or len(value) != size
            or any(type(x) is not int or not 0 <= x <= 255 for x in value)):
        raise ValueError('invalid Common digest or session identifier')
    return bytes(value)


def inspect_roles(plan: dict, directory: Path, keys: Path, binary: Path, execute, decode) -> dict:
    for name, data in [('common', transaction(plan['duplex'], plan['bounds_seconds']['case'])),
                       ('tls', plan['tls'])]:
        with (directory / f'{name}.json').open('x') as stream:
            json.dump(data, stream, sort_keys=True)
    kind = {'proxy': 'fixed', 'proxy-measured': 'measured'}[plan['profile'][1]]
    observations = {}
    for side, role in [('a', 'initiator'), ('b', 'responder')]:
        output = execute([str(binary), *arguments(plan, directory, keys, side, True)])
        records = [decode(line) for line in output.splitlines()]
        if [row['event'] for row in records] != [
                'secure_udp_common_proxy_plan', 'secure_udp_common_plan_catalog',
                'secure_udp_common_proxy_plan_routes']:
            raise ValueError('unexpected Common plan records')
        report = records[0]
        carrier = report['maintained_carrier']
        if (carrier['binding'] is not None or carrier['effective'] is not None
                or carrier['lanes'] != [None, None] or report['proxy_effective'] is not None):
            raise ValueError('offline plan cannot prove installation')
        tls = carrier['requested']
        octets(tls['policy'])
        if tls != dict(GEOMETRY, policy=tls['policy'], duplex=plan['duplex'], carrier='tcp', quic_queues=None):
            raise ValueError('unexpected requested TLS geometry')
        requested = octets(report['requested_configuration'])
        if (report['role'] != role or report['backend'] != f'common_proxy_{kind}_retained_v1'
                or report['api_version'] != 1 or report['catalog_members'] != 1
                or report['configuration_scope'] != 'requested_base_E0'
                or octets(report['configuration']) != requested
                or report['authenticated'] is not False or report['effective_configuration'] is not None
                or report['authenticated_outer_binding_required'] is not True):
            raise ValueError('unexpected offline Common profile or authentication claim')
        observations[side] = dict(requested_configuration=requested.hex(), tls=tls, backend=report['backend'])
    if observations['a'] != observations['b']:
        raise ValueError('roles requested different Common configurations')
    return observations['a']

def authenticated_identity(proxy: dict, plan: dict, side: str, offline: dict) -> dict:
    """Bind runtime and terminal evidence to this plan, role and original TLS lanes."""
    common = proxy.get('common')
    if not isinstance(common, dict) or not isinstance(common.get('maintained_carrier'), dict):
        raise ValueError('missing installed Common TLS observation')
    carrier = common['maintained_carrier']
    if (common['installed'] is not True or common['graceful_close'] is not True
            or common['requested_cover'] != 'tls-like' or common['effective_cover'] != 'tls-like'
            or common['requested_proxy_digest'] != common['effective_proxy_digest']
            or octets(common['effective_proxy_digest']).hex() != proxy['digest']
            or octets(common['requested_configuration']).hex() != offline['requested_configuration']
            or common['requested_carrier'] != common['effective_carrier']
            or carrier['requested'] != offline['tls'] or carrier['effective'] != offline['tls']
            or carrier['send_boundary'] != 'TlsStreamFlushed'
            or common['compact_wire']['authenticated_proxy_records'] is not True):
        raise ValueError('Common authentication, proxy or carrier mismatch')
    phase = proxy['runtime']['phase']
    if phase == 'Forwarding' and (common['running'] is not True or common['released'] is not False):
        raise ValueError('forwarding requires the live Common owner')
    if phase == 'Closed' and (common['released'] is not True or common['running'] is not False):
        raise ValueError('Common owner still active after close')
    local, peer = ('client', 'server') if side == 'a' else ('server', 'client')
    first = plan['tls']['first']
    if common['local_addr'] != first[local] or common['peer_addr'] != first[peer]:
        raise ValueError('wrong original TLS endpoint')
    lanes = carrier['lanes']
    if not isinstance(lanes, list) or len(lanes) != 2:
        raise ValueError('expected two TLS lane slots')
    sessions = []
    for lane, name in zip(lanes, ('first', 'second')):
        addresses = plan['tls'][name]
        if addresses is None and lane is None:
            continue
        if (not addresses or not isinstance(lane, dict) or lane['local'] != addresses[local]
                or lane['peer'] != addresses[peer] or lane['configuration'] != common['requested_configuration']):
            raise ValueError('unexpected original TLS lane')
        sessions.append(octets(lane['session'], 16).hex())
    if len(set(sessions)) != plan['lanes']:
        raise ValueError('missing or repeated authenticated TLS lane')
    return dict(sessions=sessions, proxy=proxy['digest'], binding=octets(carrier['binding']).hex(),
                configuration=octets(common['effective_configuration']).hex(),
                carrier=octets(common['effective_carrier']).hex())
