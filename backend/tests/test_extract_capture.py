import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research'))
from extract_capture import run_capture


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture(tmp_path):
    dataset = tmp_path / 'datasets' / 'TII-SSRC-23'
    dataset.mkdir(parents=True)
    capture = dataset / 'test.pcap'
    capture.write_bytes(b'capture fixture')
    extractor = tmp_path / 'extractor'
    extractor.write_text('#!/usr/bin/env python3\nimport pathlib,sys\np=pathlib.Path(sys.argv[2]);(p/"flows.csv").write_text("Label,Value\\nbenign,1\\n")\n')
    extractor.chmod(0o755)
    cfg = tmp_path / 'config.json'
    cfg.write_text(json.dumps({'name':'CICFlowMeter', 'version':'fixture', 'executable':str(extractor), 'sha256':sha(extractor), 'arguments':['{input}','{output}'], 'settings':{'timeout':'fixture'}}))
    return tmp_path / 'datasets', capture, cfg


def test_success_records_hashes_and_refuses_overwrite(tmp_path):
    root, cap, cfg = fixture(tmp_path)
    out = tmp_path / 'run'
    result = run_capture(root, cap, cfg, out, sha(cap), 30)
    assert result['success'] and result['capture_unchanged']
    assert result['outputs'][0]['sha256'] == sha(out / 'flows/flows.csv')
    assert json.loads((out / 'run_result.json').read_text())['dataset'] == 'TII-SSRC-23'
    with pytest.raises(FileExistsError):
        run_capture(root, cap, cfg, out, sha(cap), 30)


def test_refuses_wrong_hash_or_unapproved_dataset(tmp_path):
    root, cap, cfg = fixture(tmp_path)
    with pytest.raises(ValueError, match='capture SHA-256 differs'):
        run_capture(root, cap, cfg, tmp_path / 'run', '0'*64, 30)
    outside = tmp_path / 'other.pcap'; outside.write_bytes(b'not approved')
    with pytest.raises(ValueError, match='six approved'):
        run_capture(root, outside, cfg, tmp_path / 'run', sha(outside), 30)
    assert not (tmp_path / 'run').exists()


def test_missing_csv_is_not_success(tmp_path):
    root, cap, cfg = fixture(tmp_path)
    exe = tmp_path / 'extractor'; exe.write_text('#!/usr/bin/env python3\n')
    config = json.loads(cfg.read_text());config['sha256'] = sha(exe);cfg.write_text(json.dumps(config))
    result = run_capture(root, cap, cfg, tmp_path / 'run', sha(cap), 30)
    assert not result['success'] and result['outputs'] == []
