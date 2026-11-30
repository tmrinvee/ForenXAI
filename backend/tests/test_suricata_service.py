import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from app.services import suricata_service as service


def test_disabled_never_runs(monkeypatch, tmp_path):
    monkeypatch.setenv('FORENXAI_SURICATA_ENABLED', '0')
    monkeypatch.setattr(service.subprocess, 'run', lambda *a, **kw: pytest.fail('must not start'))
    assert service.analyze_capture(tmp_path / 'capture.pcap')['status'] == 'not_configured'


def test_missing_rules_fails(monkeypatch, tmp_path):
    executable = tmp_path / 'engine'
    executable.write_text('engine')
    monkeypatch.setenv('FORENXAI_SURICATA_ENABLED', '1')
    monkeypatch.setenv('FORENXAI_SURICATA_EXECUTABLE', str(executable))
    monkeypatch.setenv('FORENXAI_SURICATA_RULES', str(tmp_path / 'missing'))
    assert service.analyze_capture(tmp_path / 'capture.pcap')['status'] == 'failed'


def test_alerts_are_exposed_and_evidence_unchanged(monkeypatch, tmp_path):
    executable = tmp_path / 'engine'; executable.write_text('engine')
    rules = tmp_path / 'rules'; rules.write_text('test rule')
    evidence = tmp_path / 'capture.pcap'; evidence.write_bytes(b'original')
    monkeypatch.setenv('FORENXAI_SURICATA_ENABLED', '1')
    monkeypatch.setenv('FORENXAI_SURICATA_EXECUTABLE', str(executable))
    monkeypatch.setenv('FORENXAI_SURICATA_RULES', str(rules))
    monkeypatch.setattr(service.subprocess, 'run', lambda *a, **kw: SimpleNamespace(stdout='This is Suricata version 8.0.7 RELEASE\n'))
    class Process:
        returncode = 0
        def __init__(self, args, **kwargs):
            assert '--disable-detection' not in args
            out = Path(args[args.index('-l') + 1])
            assert (out / 'forenxai.rules').read_text() == 'test rule'
            (out / 'eve.json').write_text(json.dumps({'event_type':'alert','src_ip':'192.0.2.1','alert':{'signature_id':123,'signature':'Test'}}) + '\n')
        def poll(self): return 0
    monkeypatch.setattr(service.subprocess, 'Popen', Process)
    result = service.analyze_capture(evidence)
    assert result['status'] == 'completed'
    assert result['alert_count'] == 1 and result['alerts'][0]['signature_id'] == 123
    assert result['rules_sha256'] == service._digest(rules)
    assert service.public_result(result) == result
    assert evidence.read_bytes() == b'original'


def test_real_suricata_with_controlled_signature(monkeypatch, tmp_path):
    engine = Path('/opt/homebrew/bin/suricata')
    sample = Path(__file__).resolve().parents[2] / 'FORENXAI-test-capture.pcap'
    if not engine.is_file() or not sample.is_file(): pytest.skip('Suricata or sample capture unavailable')
    rules = tmp_path / 'test.rules'
    rules.write_text('alert ip any any -> any any (msg:"Integration test"; sid:9900001; rev:1;)\n')
    monkeypatch.setenv('FORENXAI_SURICATA_ENABLED', '1')
    monkeypatch.setenv('FORENXAI_SURICATA_EXECUTABLE', str(engine))
    monkeypatch.setenv('FORENXAI_SURICATA_RULES', str(rules))
    result = service.analyze_capture(sample)
    assert result['status'] == 'completed', result
    assert result['alert_count'] > 0
    assert all(alert['signature_id'] == 9900001 for alert in result['alerts'])
