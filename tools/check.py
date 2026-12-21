#!/usr/bin/env python3
"""Run local, unprivileged implementation checks; never configure network interfaces."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def run(*args: str, env: dict[str, str] | None = None) -> None:
    print('+ ' + ' '.join(args), flush=True)
    subprocess.run(args, cwd=ROOT, env=env, check=True)


def main() -> None:
    catalog = tomllib.loads((ROOT / 'config/mode-catalog.toml').read_text())
    modes = catalog['mode']
    ids = [mode['id'] for mode in modes]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate mode IDs')
    parity = (ROOT / 'docs/mode-parity.md').read_text()
    for mode in modes:
        if mode['status'] not in {'planned', 'implemented', 'integration-tested'}:
            raise ValueError(f"unknown status: {mode['id']}")
        if f"`{mode['id']}`" not in parity:
            raise ValueError(f"missing parity entry: {mode['id']}")
    for path in (ROOT / 'tools').glob('*.py'):
        ast.parse(path.read_text(), filename=str(path))
    print(f'Validated {len(modes)} mode entries and Python tool syntax.', flush=True)
    if sys.platform == 'linux':
        run(sys.executable, '-m', 'unittest', 'tools.test_benchmark_stream', 'tools.test_benchmark_raw_windows',
            'tools.test_path_bundle_netns_observe', '-v')
        run(sys.executable, 'tools/check_simulator.py', '--check-dependencies')
        run(sys.executable, '-m', 'unittest', 'tools.test_generic_cli_native', 'tools.test_common_carrier_cli_native', 'tools.test_common_native_matrix', 'tools.test_common_native_cell', 'tools.test_common_native_switch_plans', 'tools.test_common_native_outer_tcp', 'tools.test_common_native_campaign', 'tools.test_native_perf_profile', 'tools.test_kcp_native_reference', 'tools.test_common_python_reference', 'tools.test_common_matrix_report', '-v')
    run(sys.executable, 'tools/check_checklists.py')
    run(sys.executable, '-m', 'unittest', 'tools.test_record_check', 'tools.test_buffer_metrics_report', 'tools.test_buffer_metrics_raw_custody', 'tools.test_buffer_metrics_rolling', 'tools.test_buffer_metrics_pipeline', 'tools.test_buffer_metrics_reliable', 'tools.test_buffer_metrics_handoff', 'tools.test_buffer_metrics_rolling_ingress', '-v')
    run(sys.executable, 'tools/check_smoltcp_source.py')
    run(sys.executable, 'tools/generate_tcp_header_goldens.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'tools/generate_aligned_body_goldens.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'tools/generate_aligned_receiver_goldens.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'tools/generate_aligned_sender_goldens.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'tools/generate_packed_goldens.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'tools/generate_compact_arq_events.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run(sys.executable, 'crates/l2tunnel-fec/tests/generate_legacy_admission_vectors.py', '--check', env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    run('cargo', 'fmt', '--all', '--check')
    run('cargo', 'clippy', '--workspace', '--all-targets', '--all-features', '--locked', '--', '-D', 'warnings')
    run('cargo', 'test', '--workspace', '--all-features', '--locked', '--no-fail-fast')
    run('cargo', 'test', '-p', 'l2tunnel-codec', '--no-default-features', '--locked')
    run('cargo', 'doc', '--workspace', '--no-deps', '--locked', env={**os.environ, 'RUSTDOCFLAGS': '-D warnings'})
    run('cargo', 'run', '--quiet', '--locked', '-p', 'l2tunnelctl', '--', 'plan')
    result = subprocess.run(['cargo', 'run', '--quiet', '--locked', '-p', 'l2tunneld', '--', 'run'], cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 2 or 'Unknown command' not in result.stderr:
        raise RuntimeError('CLI must reject unspecified network execution')
    if sys.platform == 'linux':
        # Build the current daemon for the external Common CLI process probe.
        run('cargo', 'build', '--quiet', '--locked', '-p', 'l2tunneld')
        daemon = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve() / 'debug' / 'l2tunneld'
        # Real external CLI against authenticated shared service/Unix devices.
        # This does not attach production TAP/TUN or qualify native performance.
        directory = Path(tempfile.mkdtemp(prefix='l2tunnel-gcl-'))
        print(f'External CLI probe directory (retained on failure): {directory}', flush=True)
        run('cargo', 'run', '--quiet', '--locked', '-p', 'l2tunnel-client-core',
            '--example', 'common_cli_process_probe', '--', '--binary', str(daemon),
            '--work-dir', str(directory / 'common'))
        shutil.rmtree(directory)
    if sys.platform == 'linux':
        run(sys.executable, '-m', 'unittest', 'tools.test_secure_udp_native', 'tools.test_secure_udp_capture_observations', '-v')
        run(sys.executable, '-m', 'unittest', 'tools.test_netns_lab', 'tools.test_hub_netns_lab', 'tools.test_opengfw_lab', 'tools.test_benchmark_lossy_matrix', 'tools.test_native_smoke', 'tools.test_raw_native_smoke', 'tools.test_raw_packet_native_smoke', 'tools.test_rolling_native_smoke', 'tools.test_udp_burst_probe', 'tools.test_path_size_probe', 'tools.test_hub_wan_report', 'tools.test_hub_wan_setup', 'tools.test_proxy_native_smoke', 'tools.test_proxy_measured_native_smoke', 'tools.test_openvpn_drain_native_smoke', 'tools.test_native_throughput', 'tools.test_native_throughput_analysis', 'tools.test_native_throughput_profiles', 'tools.test_check_simulator', 'tools.test_selftest', 'tools.test_fake_local_service', 'tools.test_profile_daemon', 'tools.test_service_start', 'tools.test_merge_common_plans', 'tools.test_local_real_pair', 'tools.test_verify_linux_real_ui_e2e', 'tools.test_verify_android_real_ui_e2e', '-v')
    else:
        print('Linux namespace harness tests skipped on this host.', flush=True)
    if sys.platform == 'linux':
        run(sys.executable, 'tools/check_simulator.py')
    else:
        print('Full simulator checks run in the Linux CI job (native KCP C adapter).', flush=True)
    print('Local workspace checks passed. This command runs no privileged tests or remote CI.', flush=True)


if __name__ == '__main__':
    main()
