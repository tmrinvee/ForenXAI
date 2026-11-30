import hashlib
import importlib.util
import json
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / 'research' / 'dataset_preflight.py'
spec = importlib.util.spec_from_file_location('dataset_preflight', MODULE_PATH)
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


def fixture_inputs(tmp_path):
    root = tmp_path / 'datasets'
    datasets = {}
    for name in preflight.DATASETS:
        folder = root / name
        folder.mkdir(parents=True)
        (folder / 'capture.pcap').write_bytes(b'fake capture for inventory only')
        (folder / 'labels.csv').write_text('timestamp,label\n0,unknown\n')
        datasets[name] = [{'capture': 'capture.pcap', 'labels': 'labels.csv', 'mapping_method': 'timestamp and 5-tuple'}]
    manifest = tmp_path / 'manifest.json'
    manifest.write_text(json.dumps({'datasets': datasets}))
    exe = tmp_path / 'flowmeter.jar'
    exe.write_bytes(b'not an actual extractor')
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'name': 'test', 'version': '1', 'executable': str(exe),
        'sha256': hashlib.sha256(exe.read_bytes()).hexdigest(), 'arguments': ['{input}', '{output}'],
        'settings': {'flow_timeout': 'fixed'}}))
    return root, manifest, config


def test_unavailable_inputs_fail_closed(tmp_path):
    result = preflight.inspect(tmp_path, None, None)
    assert not result['inputs_ready_for_manual_review']
    assert all(v['capture_count'] == 0 for v in result['datasets'].values())
    assert result['global_issues']


def test_complete_inventory_is_only_ready_for_manual_review(tmp_path):
    root, manifest, config = fixture_inputs(tmp_path)
    result = preflight.inspect(root, manifest, config, hash_captures=True)
    assert result['inputs_ready_for_manual_review']
    assert 'do not verify' in result['warning']
    assert len(result['datasets']['Unraveled']['captures'][0]['sha256']) == 64


def test_unlisted_capture_bad_hash_and_path_escape_fail(tmp_path):
    root, manifest, config = fixture_inputs(tmp_path)
    (root / 'Unraveled' / 'unlisted.pcapng').write_bytes(b'capture')
    config_data = json.loads(config.read_text())
    config_data['sha256'] = '0' * 64
    config.write_text(json.dumps(config_data))
    manifest_data = json.loads(manifest.read_text())
    manifest_data['datasets']['TII-SSRC-23'][0]['labels'] = '../HIKARI-2021/labels.csv'
    manifest.write_text(json.dumps(manifest_data))
    result = preflight.inspect(root, manifest, config)
    assert not result['inputs_ready_for_manual_review']
    assert any('SHA-256' in issue for issue in result['global_issues'])
    assert result['datasets']['Unraveled']['issues']
    assert result['datasets']['TII-SSRC-23']['issues']
