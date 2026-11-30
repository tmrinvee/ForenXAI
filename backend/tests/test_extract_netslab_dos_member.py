import importlib.util
from pathlib import Path
import zipfile
import pytest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('netslab_member', ROOT / 'backend/research/extract_netslab_dos_member.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def fixture_range(tmp_path, monkeypatch):
    archive = tmp_path / 'fixture.zip'
    expected = b'packet fixture payload' * 23
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as out:
        out.writestr('DoS/Network_Layer/test.pcap', expected)
    with zipfile.ZipFile(archive) as inp:
        item = inp.getinfo('DoS/Network_Layer/test.pcap')
        central_offset = inp.start_dir
    source = tmp_path / 'range.bin'
    source.write_bytes(archive.read_bytes()[:central_offset])
    monkeypatch.setitem(MODULE.MEMBERS, 'fixture', {'start': 0, 'end': central_offset - 1,
        'name': item.filename, 'compressed': item.compress_size, 'size': item.file_size,
        'crc32': f'{item.CRC:08x}'})
    return source, expected


def test_checks_and_records_extracted_member(tmp_path, monkeypatch):
    source, expected = fixture_range(tmp_path, monkeypatch)
    directory = tmp_path / 'output'
    result = MODULE.extract('fixture', source, directory)
    assert (directory / 'dos_fixture.pcap').read_bytes() == expected
    assert result['member_uncompressed_bytes'] == len(expected)
    assert len(result['member_local_sha256']) == 64
    with pytest.raises(FileExistsError):
        MODULE.extract('fixture', source, directory)


def test_rejects_wrong_range_and_crc_without_promoting(tmp_path, monkeypatch):
    source, _ = fixture_range(tmp_path, monkeypatch)
    info = MODULE.MEMBERS['fixture']
    info['crc32'] = '00000000'
    directory = tmp_path / 'output'
    with pytest.raises(ValueError, match='CRC'):
        MODULE.extract('fixture', source, directory)
    assert not (directory / 'dos_fixture.pcap').exists()
    assert not (directory / 'dos_fixture.pcap.incomplete').exists()
    source.write_bytes(source.read_bytes()[:-1])
    with pytest.raises(ValueError, match='Range length'):
        MODULE.extract('fixture', source, directory)
