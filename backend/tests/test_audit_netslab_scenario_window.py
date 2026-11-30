from pathlib import Path
import sys
import zlib

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend' / 'research'))
import audit_netslab_scenario_window as subject

ARCHIVE = ROOT / 'datasets/NetsLab-5GORAN-IDD-v2/raw/Web.zip.part'
CAPTURE = ROOT / 'datasets/NetsLab-5GORAN-IDD-v2/raw/web_xss.pcap'


def test_actual_paired_scenario_window():
    if not ARCHIVE.exists() or not CAPTURE.exists():
        pytest.skip('optional approved dataset files are absent')
    result = subject.audit(ARCHIVE, CAPTURE)
    assert result['pcap_records'] == 440052
    assert result['radio_records'] == 245
    assert result['pcap_start_utc'] == '2025-06-30T11:16:37.477566+00:00'
    assert result['radio_start_utc'] == '2025-06-30T11:16:33.281000+00:00'
    assert result['pcap_start_minus_radio_start_seconds'] == pytest.approx(4.196566)
    assert 'not per-flow labels' in result['caveat']


def test_corrupt_radio_member_is_rejected(tmp_path):
    if not ARCHIVE.exists():
        pytest.skip('optional approved dataset archive is absent')
    with ARCHIVE.open('rb') as stream:
        prefix = bytearray(stream.read(subject.RADIO_OFFSET + 10000))
    prefix[subject.RADIO_OFFSET + 200] ^= 1
    damaged = tmp_path / 'damaged.zip'
    damaged.write_bytes(prefix)
    with pytest.raises((ValueError, zlib.error)):
        subject.radio_timestamps(damaged)


def test_wrong_pcap_hash_is_rejected(tmp_path):
    bad = tmp_path / 'different.pcap'
    bad.write_bytes(b'not the expected capture')
    with pytest.raises(ValueError, match='SHA-256'):
        subject.audit(ARCHIVE, bad)
