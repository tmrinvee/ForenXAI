import hashlib
import json
import sys
import types
import pytest
pytest.importorskip('fastapi')
pytest.importorskip('scapy')
pytest.importorskip('shap')
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether,IP,UDP,Raw,wrpcap
from app.services.pcap_service import extract_packets


def test_case_packet_verification_route(monkeypatch,tmp_path):
    fake=types.ModuleType('llama_cpp');fake.Llama=object
    monkeypatch.setitem(sys.modules,'llama_cpp',fake)
    from app.api import analysis
    monkeypatch.setattr(analysis,'get_cases_directory',lambda:tmp_path)
    case='FX-20261119-120000';folder=tmp_path/case/'evidence';folder.mkdir(parents=True)
    packet=Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='192.0.2.1',dst='192.0.2.2')/UDP(sport=12,dport=53)/Raw(b'abc')
    path=folder/'capture.pcap';wrpcap(str(path),[packet])
    data={'file_name':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'packets':extract_packets(path)}
    (folder.parent/'analysis.json').write_text(json.dumps(data))
    app=FastAPI();app.include_router(analysis.router);client=TestClient(app)
    assert client.get(f'/analysis/{case}/packets/1/verify').json()['status']=='verified_packet_identity'
    assert client.get(f'/analysis/{case}/packets/2/verify').status_code==404
    assert client.get('/analysis/bad/packets/1/verify').status_code==400
    data['file_name']='../capture.pcap';(folder.parent/'analysis.json').write_text(json.dumps(data))
    assert client.get(f'/analysis/{case}/packets/1/verify').status_code==400
