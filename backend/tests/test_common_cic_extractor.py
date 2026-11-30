import importlib.util
import json
from pathlib import Path
import struct

import pytest

MODULE = Path(__file__).resolve().parents[1] / 'research' / 'common_cic_extractor.py'
spec = importlib.util.spec_from_file_location('common_cic_extractor', MODULE)
cic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cic)


def pcap(path, packets, linktype=1):
    content = b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiIII', 2, 4, 0, 0, 65535, linktype)
    for frame, original_length in packets:
        content += struct.pack('<IIII', 1, 0, len(frame), original_length) + frame
    path.write_bytes(content)


def udp_frame():
    return b'\0' * 12 + b'\x08\x00' + bytes.fromhex('4500001c00000000401100000000000000000000') + bytes.fromhex('0000000000080000')


def install(tmp_path):
    jre, jars, native_dir = tmp_path / 'jre', tmp_path / 'jars', tmp_path / 'native'
    (jre / 'bin').mkdir(parents=True)
    jars.mkdir()
    native_dir.mkdir()
    java = jre / 'bin' / 'java'
    java.write_text("#!/bin/sh\nfor last; do :; done\npython3 -c 'import csv,sys; f=open(sys.argv[1],\"w\"); w=csv.writer(f); w.writerow([chr(80)+chr(114)+chr(111)+chr(116)+chr(111)+chr(99)+chr(111)+chr(108),chr(84)+chr(111)+chr(116)+chr(97)+chr(108)+chr(32)+chr(70)+chr(119)+chr(100)+chr(32)+chr(80)+chr(97)+chr(99)+chr(107)+chr(101)+chr(116),chr(84)+chr(111)+chr(116)+chr(97)+chr(108)+chr(32)+chr(66)+chr(119)+chr(100)+chr(32)+chr(112)+chr(97)+chr(99)+chr(107)+chr(101)+chr(116)+chr(115)]+list(range(81))); w.writerow([17,1,0]+list(range(81))); f.close()' \"$last/result.csv\"\n")
    java.chmod(0o755)
    (jars / 'CICFlowMeter-4.0.jar').write_bytes(b'fake-extractor')
    (jars / 'jnetpcap.jar').write_bytes(b'fake-binding')
    native = native_dir / 'libjnetpcap.dylib'
    native.write_bytes(b'fake-native')
    return jre, jars, native


def test_classic_ethernet_accounting_and_refusals(tmp_path):
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame))])
    assert cic.audit_pcap(capture)['ipv4_tcp_udp'] == 1
    pcap(capture, [(frame, len(frame))], linktype=113)
    with pytest.raises(ValueError, match='Ethernet'):
        cic.audit_pcap(capture)
    capture.write_bytes(b'bad')
    with pytest.raises(ValueError, match='incomplete'):
        cic.audit_pcap(capture)


def test_lock_verifies_all_artifacts_and_runs_without_overwrite(tmp_path):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    lock = cic.build_lock(jre, jars, native, 'test fixture only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame))])
    result = cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert result['success'] and result['outputs'][0]['rows'] == 1
    assert result['input_unchanged'] and result['artifacts_unchanged']
    with pytest.raises(FileExistsError):
        cic.run(lock_path, capture, tmp_path / 'output', 10)
    (jars / 'jnetpcap.jar').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='jar_dir'):
        cic.run(lock_path, capture, tmp_path / 'other-output', 10)
    assert not (tmp_path / 'other-output').exists()


def test_truncated_capture_refused(tmp_path):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    lock = cic.build_lock(jre, jars, native, 'test only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame) + 1)])
    with pytest.raises(ValueError, match='truncated'):
        cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert not (tmp_path / 'output').exists()


def test_protocol_zero_output_fails_closed(tmp_path):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    java = jre / 'bin' / 'java'
    java.write_text(java.read_text().replace('w.writerow([17,1,0]', 'w.writerow([0,1,0]'))
    lock = cic.build_lock(jre, jars, native, 'test only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame))])
    result = cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert result['outputs'][0]['invalid_protocol_rows'] == 1
    assert result['success'] is False


@pytest.mark.parametrize('frame_change, category', [
    (lambda f: f[:20] + b'\x20\x00' + f[22:], 'ipv4_fragment'),
    (lambda f: f[:23] + b'\x01' + f[24:], 'ipv4_other'),
    (lambda f: f[:12] + b'\x86\xdd' + f[14:], 'non_ipv4'),
    (lambda f: f[:38] + b'\x00\x40' + f[40:], 'malformed'),
])
def test_unsupported_packet_types_fail_before_extraction(tmp_path, frame_change, category):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    lock = cic.build_lock(jre, jars, native, 'test only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = frame_change(udp_frame())
    pcap(capture, [(frame, len(frame))])
    assert cic.audit_pcap(capture)[category] == 1
    with pytest.raises(ValueError, match=category):
        cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert not (tmp_path / 'output').exists()


def test_missing_packet_coverage_fails_closed(tmp_path):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    lock = cic.build_lock(jre, jars, native, 'test only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame)), (frame, len(frame))])
    result = cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert result['packet_audit']['ipv4_tcp_udp'] == 2
    assert result['outputs'][0]['flow_packet_count_sum'] == 1
    assert not result['success']


def test_malformed_flow_packet_count_fails_closed(tmp_path):
    if cic.platform.system() != 'Darwin':
        pytest.skip('uses a Darwin-named fake native library')
    jre, jars, native = install(tmp_path)
    java = jre / 'bin' / 'java'
    java.write_text(java.read_text().replace('w.writerow([17,1,0]', "w.writerow([17,chr(78)+chr(97)+chr(78),0]"))
    lock = cic.build_lock(jre, jars, native, 'test only')
    lock_path = tmp_path / 'lock.json'
    lock_path.write_text(json.dumps(lock))
    capture = tmp_path / 'capture.pcap'
    frame = udp_frame()
    pcap(capture, [(frame, len(frame))])
    result = cic.run(lock_path, capture, tmp_path / 'output', 10)
    assert result['outputs'][0]['invalid_packet_count_rows'] == 1
    assert not result['success']
