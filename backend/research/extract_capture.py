#!/usr/bin/env python3
"""Run one approved PCAP through a pinned extractor, without assigning labels.

The extractor and (if used) its runtime are identified by SHA-256. An output
run directory is created exclusively and retains logs and a result manifest.
This records reproducibility metadata; it does not validate extractor behavior
or prove that different machines compute equivalent features.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

from dataset_preflight import DATASETS, CAPTURE_SUFFIXES, digest


def verified_file(value, expected, base, description):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{description} path required')
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    path = path.resolve()
    if not path.is_file():
        raise ValueError(f'{description} is not a file: {path}')
    if not isinstance(expected, str) or len(expected) != 64:
        raise ValueError(f'{description} SHA-256 required')
    actual = digest(path)
    if actual.lower() != expected.lower():
        raise ValueError(f'{description} SHA-256 mismatch')
    return path, actual


def run_capture(root, capture, config_path, run_dir, expected_sha, timeout):
    root = root.resolve()
    capture = capture.resolve()
    if not capture.is_file() or capture.suffix.lower() not in CAPTURE_SUFFIXES:
        raise ValueError('capture must be an existing PCAP/PCAPNG/CAP file')
    dataset = next((name for name in DATASETS if capture.is_relative_to((root / name).resolve())), None)
    if dataset is None:
        raise ValueError('capture must be inside one of the six approved dataset folders')
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise ValueError('expected capture SHA-256 is required')
    input_hash = digest(capture)
    if input_hash.lower() != expected_sha.lower():
        raise ValueError('capture SHA-256 differs from expected')
    config_path = config_path.resolve()
    cfg = json.loads(config_path.read_text(encoding='utf-8'))
    if not isinstance(cfg, dict) or cfg.get('name') != 'CICFlowMeter':
        raise ValueError('config name must be CICFlowMeter')
    if not isinstance(cfg.get('version'), str) or not cfg['version'].strip():
        raise ValueError('extractor version/commit is required')
    if not isinstance(cfg.get('settings'), dict) or not cfg['settings']:
        raise ValueError('extractor settings must be a nonempty object')
    binary, binary_hash = verified_file(cfg.get('executable'), cfg.get('sha256'), config_path.parent, 'extractor')
    runtime_info = None
    cmd = []
    if 'runtime' in cfg:
        runtime = cfg['runtime']
        if not isinstance(runtime, dict):
            raise ValueError('runtime must be an object')
        runtime_path, runtime_hash = verified_file(runtime.get('path'), runtime.get('sha256'), config_path.parent, 'runtime')
        cmd.append(str(runtime_path))
        runtime_info = {'path': str(runtime_path), 'sha256': runtime_hash, 'version': runtime.get('version')}
    arguments = cfg.get('arguments')
    if not isinstance(arguments, list) or not arguments or not all(isinstance(x, str) for x in arguments):
        raise ValueError('arguments must be a nonempty list of strings')
    if not all(any(token in arg for arg in arguments) for token in ('{input}', '{output}')):
        raise ValueError('arguments must include {input} and {output} placeholders')
    if runtime_info is None:
        cmd.append(str(binary))
    elif not any('{extractor}' in arg for arg in arguments):
        raise ValueError('runtime arguments must include {extractor} placeholder')
    if timeout <= 0:
        raise ValueError('timeout must be positive')
    run_dir = run_dir.resolve()
    # Never overwrite an existing run or write to the input data tree.
    if run_dir.is_relative_to(root):
        raise ValueError('run directory must be outside the dataset tree')
    run_dir.mkdir(parents=True, exist_ok=False)
    out_dir = run_dir / 'flows'
    out_dir.mkdir()
    substitutions = {'{input}': str(capture), '{output}': str(out_dir), '{extractor}': str(binary)}
    def substitute(arg):
        for token, value in substitutions.items():
            arg = arg.replace(token, value)
        return arg
    cmd.extend(substitute(arg) for arg in arguments)
    record = {'dataset': dataset, 'role': DATASETS[dataset], 'capture': str(capture),
              'capture_sha256_before': input_hash, 'extractor': str(binary), 'extractor_sha256': binary_hash,
              'extractor_version': cfg['version'], 'runtime': runtime_info, 'settings': cfg['settings'],
              'config': str(config_path), 'config_sha256': digest(config_path), 'command': cmd,
              'started_utc': datetime.now(timezone.utc).isoformat(),
              'warning': 'Provenance only; outputs and label mapping require independent validation.'}
    (run_dir / 'run_started.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    try:
        with (run_dir / 'stdout.log').open('wb') as stdout, (run_dir / 'stderr.log').open('wb') as stderr:
            result = subprocess.run(cmd, stdout=stdout, stderr=stderr, timeout=timeout, check=False)
        record['exit_code'] = result.returncode
        record['timed_out'] = False
    except subprocess.TimeoutExpired:
        record['exit_code'] = None
        record['timed_out'] = True
    except OSError as exc:
        record['exit_code'] = None
        record['execution_error'] = str(exc)
    record['capture_sha256_after'] = digest(capture)
    record['capture_unchanged'] = record['capture_sha256_after'] == input_hash
    outputs = sorted(p for p in out_dir.rglob('*') if p.is_file() and p.suffix.lower() == '.csv')
    record['outputs'] = [{'path': str(p.relative_to(run_dir)), 'bytes': p.stat().st_size, 'sha256': digest(p)} for p in outputs]
    record['completed_utc'] = datetime.now(timezone.utc).isoformat()
    record['success'] = (record.get('exit_code') == 0 and record['capture_unchanged'] and bool(outputs)
                         and all(o['bytes'] > 0 for o in record['outputs']))
    (run_dir / 'run_result.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    return record


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path('datasets'))
    p.add_argument('--capture', type=Path, required=True)
    p.add_argument('--capture-sha256', required=True)
    p.add_argument('--config', type=Path, required=True)
    p.add_argument('--run-dir', type=Path, required=True)
    p.add_argument('--timeout', type=int, default=3600)
    a = p.parse_args()
    try:
        result = run_capture(a.root, a.capture, a.config, a.run_dir, a.capture_sha256, a.timeout)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f'Extraction refused: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result['success'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
