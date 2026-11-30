"""Run the optional signature-disabled Suricata adapter on supplied PCAPs.

This records event counts and evidence hashes, not attack detections, labels,
flow-assignment accuracy, or proof that Windows behaves identically.
"""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path

from app.services.suricata_service import MODE, analyze_capture


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', type=Path, required=True)
    parser.add_argument('--capture', type=Path, nargs='+', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError('Choose a new output file')
    executable = args.executable.resolve(strict=True)
    captures = [p.resolve(strict=True) for p in args.capture]
    os.environ['FORENXAI_SURICATA_ENABLED'] = '1'
    os.environ['FORENXAI_SURICATA_EXECUTABLE'] = str(executable)
    records = []
    for capture in captures:
        before = sha(capture)
        result = analyze_capture(capture)
        after = sha(capture)
        record = {'capture': str(capture), 'sha256_before': before, 'sha256_after': after,
                  'unchanged': before == after, 'result': result}
        if result.get('status') == 'completed' and (result.get('mode') != MODE or result.get('capture_sha256') != before):
            raise ValueError('Completed result does not identify the input or rule-free mode')
        records.append(record)
        print(capture.name, result.get('status'), result.get('event_counts', {}), flush=True)
    output = {'scope': 'Rule-free protocol metadata smoke test on selected captures; not attack detection, flow-ground-truth validation, or Windows testing.',
              'platform': platform.platform(), 'executable': str(executable), 'executable_sha256': sha(executable),
              'adapter_sha256': sha(Path(__file__).parents[1] / 'app/services/suricata_service.py'),
              'script_sha256': sha(Path(__file__)), 'captures': records}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        json.dump(output, stream, indent=2, allow_nan=False)
        stream.write('\n')
    if any(not r['unchanged'] or r['result'].get('status') != 'completed' for r in records):
        raise SystemExit('At least one capture did not complete or changed; inspect the saved record.')


if __name__ == '__main__':
    main()
