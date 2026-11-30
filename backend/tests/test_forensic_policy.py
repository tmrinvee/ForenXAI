import pytest
from research.forensic_policy import select_evidence


def test_selects_diverse_high_risk_verified_packets_and_logs_exclusions():
    flows=[{'id':'a','risk':.9,'anomaly':.1},{'id':'b','risk':.8,'anomaly':.9}]
    packets=[{'id':1,'cost':1,'candidates':['a'],'identity_status':'verified_packet_identity'},
             {'id':2,'cost':1,'candidates':['a'],'identity_status':'verified_packet_identity'},
             {'id':3,'cost':1,'candidates':['b'],'identity_status':'verified_packet_identity'},
             {'id':4,'cost':1,'candidates':['b'],'identity_status':'unavailable'}]
    result=select_evidence(packets,flows,2,'risk_diversity_cost')
    assert [x['packet_id'] for x in result['selected']]==[1,3]
    assert result['rejected_packet_ids']==[4]
    assert result['uncovered_flow_ids']==[]


def test_selection_is_reproducible_and_rejects_invalid_graphs():
    flows=[{'id':1,'risk':.1,'anomaly':.2}]
    packets=[{'id':i,'cost':1,'candidates':[1],'identity_status':'verified_packet_identity'} for i in range(8)]
    assert select_evidence(packets,flows,3,'random',42)==select_evidence(packets,flows,3,'random',42)
    with pytest.raises(ValueError):select_evidence(packets,flows,-1,'random')
    with pytest.raises(ValueError):select_evidence([{'id':1,'cost':0,'candidates':[1]}],flows,1,'risk')


def test_runner_checks_capture_and_records_hashes(tmp_path,monkeypatch):
    import json
    import sys
    from pathlib import Path
    from research.forensic_review_run import main
    fixture=Path(__file__).resolve().parents[1]/'research/study/synthetic_pilot/A'
    scores=tmp_path/'scores.csv';scores.write_text('flow_index,risk,anomaly\n0,0.8,0.2\n1,0.4,0.5\n2,0.6,0.3\n')
    output=tmp_path/'log.json'
    monkeypatch.setattr(sys,'argv',['runner',str(fixture/'analysis.json'),str(fixture/'evidence.pcap'),str(scores),str(output),'--budget','2'])
    main();record=json.loads(output.read_text())
    assert len(record['selected'])==2
    assert len(record['inputs_sha256']['capture'])==64
    assert all(x['status']=='verified_packet_identity' for x in record['identity_checks'])
    bad=tmp_path/'bad.pcap';bad.write_bytes((fixture/'evidence.pcap').read_bytes()+b'x')
    monkeypatch.setattr(sys,'argv',['runner',str(fixture/'analysis.json'),str(bad),str(scores),str(tmp_path/'bad.json'),'--budget','2'])
    with pytest.raises(ValueError,match='digest'):main()
