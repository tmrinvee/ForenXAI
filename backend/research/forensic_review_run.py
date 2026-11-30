"""Identity-check candidate packet records and save a reproducible review log."""
import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd
from app.services.packet_verification import verify_packet_reference
from research.forensic_policy import select_evidence


def sha256(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): digest.update(block)
    return digest.hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('analysis_json');parser.add_argument('pcap');parser.add_argument('scores_csv');parser.add_argument('output_json')
    parser.add_argument('--budget',type=int,required=True);parser.add_argument('--seed',type=int,default=42)
    parser.add_argument('--policy',choices=['random','risk','anomaly','diversity','risk_diversity_cost'],default='risk_diversity_cost')
    args=parser.parse_args();out=Path(args.output_json)
    if out.exists():raise FileExistsError('Output already exists')
    case_hash=sha256(args.analysis_json);evidence_hash=sha256(args.pcap);scores_hash=sha256(args.scores_csv)
    analysis=json.loads(Path(args.analysis_json).read_text());expected=str(analysis.get('sha256','')).lower()
    if evidence_hash!=expected:raise ValueError('Capture digest does not match saved analysis')
    scores=pd.read_csv(args.scores_csv,dtype={'flow_index':str})
    if not {'flow_index','risk','anomaly'}.issubset(scores.columns) or scores.flow_index.isna().any() or scores.flow_index.duplicated().any():
        raise ValueError('Scores require unique nonempty flow_index, risk, and anomaly columns')
    lookup=scores.set_index('flow_index');events=[e for inc in (analysis.get('incident_analysis') or {}).get('incidents',[]) for e in inc.get('timeline',[])]
    ids=[str(e.get('flow_index')) for e in events]
    if not events or len(set(ids))!=len(ids) or any(i not in lookup.index for i in ids):raise ValueError('Need unique incident flows with provided scores')
    flows=[{'id':i,'risk':lookup.loc[i,'risk'],'anomaly':lookup.loc[i,'anomaly']} for i in ids]
    stored={}
    for packet in analysis.get('packets',[]):
        number=packet.get('packet_number')
        if isinstance(number,int) and not isinstance(number,bool):
            if number in stored:raise ValueError('Duplicate packet number')
            stored[number]=packet
    edges={};truncated=[]
    for ident,event in zip(ids,events):
        refs=event.get('candidate_packet_numbers',[])
        if not isinstance(refs,list) or any(isinstance(p,bool) or not isinstance(p,int) or p<1 for p in refs):raise ValueError('Invalid packet candidate')
        if event.get('candidate_packet_count',0)>len(refs):truncated.append(ident)
        for packet in refs:edges.setdefault(packet,set()).add(ident)
    packets=[];checks=[]
    for number,refs in sorted(edges.items()):
        check=verify_packet_reference(args.pcap,expected,stored[number]) if number in stored else {'status':'unavailable'}
        packets.append({'id':number,'cost':1.,'candidates':list(refs),'identity_status':check['status']})
        checks.append({'packet_number':number,'status':check['status']})
    result=select_evidence(packets,flows,args.budget,args.policy,args.seed)
    # Refuse to write a log if any input changed during the operation.
    if (case_hash,evidence_hash,scores_hash)!=(sha256(args.analysis_json),sha256(args.pcap),sha256(args.scores_csv)):
        raise RuntimeError('Input changed during processing')
    result.update({'inputs_sha256':{'analysis':case_hash,'capture':evidence_hash,'scores':scores_hash},
                   'method_sha256':{'runner':sha256(__file__),'policy':sha256(Path(__file__).with_name('forensic_policy.py'))},
                   'identity_checks':checks,'truncated_flow_ids':truncated,
                   'scope':'Incident timeline findings with supplied scores only. Cost is fixed at one per packet. Candidate edges do not verify flow membership.'})
    out.write_text(json.dumps(result,indent=2,allow_nan=False));print('Wrote',out)


if __name__=='__main__':main()
