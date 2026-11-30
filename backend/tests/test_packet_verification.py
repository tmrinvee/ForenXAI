import hashlib
import pytest
pytest.importorskip('scapy')
from scapy.all import Ether, IP, UDP, Raw, wrpcap, PcapNgWriter
from app.services.pcap_service import extract_packets
from app.services.packet_verification import verify_packet_reference


def packets():
    return [Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='192.0.2.1',dst='198.51.100.1')/UDP(sport=1111,dport=53)/Raw(b'first'),
            Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='192.0.2.1',dst='198.51.100.1')/UDP(sport=1111,dport=53)/Raw(b'second')]


@pytest.mark.parametrize('extension',['pcap','pcapng'])
def test_identifies_original_captured_record_and_detects_tampering(tmp_path,extension):
    path=tmp_path/('example.'+extension)
    if extension=='pcap':wrpcap(str(path),packets())
    else:
        writer=PcapNgWriter(str(path))
        for packet in packets():writer.write(packet)
        writer.close()
    extracted=extract_packets(path);capture_hash=hashlib.sha256(path.read_bytes()).hexdigest()
    assert len(extracted)==2 and len(extracted[0]['captured_packet_sha256'])==64
    result=verify_packet_reference(path,capture_hash,extracted[0])
    assert result['status']=='verified_packet_identity'
    assert 'does not verify assignment' in result['message']
    wrong=dict(extracted[0],captured_packet_sha256=extracted[1]['captured_packet_sha256'])
    assert verify_packet_reference(path,capture_hash,wrong)['status']=='packet_mismatch'
    assert verify_packet_reference(path,'0'*64,extracted[0])['status']=='evidence_mismatch'
    assert verify_packet_reference(path,capture_hash,{'packet_number':1})['status']=='unavailable'
