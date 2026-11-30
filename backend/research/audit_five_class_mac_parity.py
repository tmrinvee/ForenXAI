"""Compare research-mode macOS features with one pinned Java diagnostic fixture.

Both implementations are experimental. This is a narrow synthetic check,
not verification of the model's training extractor or Windows execution.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile

from app.services.mac_flowmeter import generate_mac_flow_csv


ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / 'research/extractor_validation/tcp_udp_known_flows.pcap'
REFERENCE = ROOT / 'research/extractor_validation/feature_candidate/known-v2.csv'
RUN = ROOT / 'research/extractor_validation/feature_candidate/known-v2-run.json'


def sha(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    run = json.loads(RUN.read_text())
    if (not run['success'] or sha(CAPTURE) != run['input_sha256_before'] or
            sha(REFERENCE) != run['outputs'][0]['sha256']):
        raise ValueError('Pinned reference run or fixture hash mismatch')
    if args.output.exists():
        raise FileExistsError('Use a new output directory')
    args.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='forenxai-parity-') as temp:
        os.environ['FORENXAI_DATA_DIR'] = temp
        os.environ['FORENXAI_MODEL_VARIANT'] = 'exploratory-five'
        (Path(temp) / 'cases' / 'fixture').mkdir(parents=True)
        exported = generate_mac_flow_csv(CAPTURE, 'fixture')
        target = args.output / 'mac_research_features.csv'
        shutil.copyfile(exported, target)
        shutil.copyfile(exported.with_suffix('.metadata.json'), args.output / 'mac_metadata.json')
    spec = importlib.util.spec_from_file_location('compare_extractors', ROOT / 'research/compare_mac_java_extractors.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    comparison = module.compare(target, REFERENCE)
    comparison.update({'fixture_sha256': sha(CAPTURE), 'reference_run_sha256': sha(RUN),
                       'script_sha256': sha(Path(__file__)),
                       'scope': 'Two synthetic flows. Java is a patched host-specific diagnostic, not a validated Windows build or the original training extractor. Numerical agreement does not validate either implementation.'})
    (args.output / 'comparison.json').write_text(json.dumps(comparison, indent=2, allow_nan=False) + '\n')
    print(json.dumps(comparison, indent=2))


if __name__ == '__main__':
    main()
