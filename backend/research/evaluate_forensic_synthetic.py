"""Synthetic fixture comparison of packet-review policies; no real findings."""
import json
import time
import tracemalloc
from pathlib import Path

import numpy as np
from research.forensic_policy import select_evidence
from research.training_experiment import file_hash


def fixture(seed):
    rng=np.random.default_rng(seed); nflows=80; n=300
    labels=rng.random(nflows)<.25
    flows=[{'id':i,'risk':float(np.clip(.2+.5*labels[i]+rng.normal(0,.25),0,1)),
            'anomaly':float(np.clip(.3+.25*labels[i]+rng.normal(0,.25),0,1))} for i in range(nflows)]
    truth=rng.integers(0,nflows,n); packets=[]
    for i,g in enumerate(truth):
        candidates=[int(g)]
        if rng.random()<.2:
            candidates.append(int(rng.integers(0,nflows))) # Deliberately ambiguous.
        packets.append({'id':i+1,'cost':float(rng.choice([1.,2.,3.])), 'candidates':candidates,
                        'identity_status':'verified_packet_identity' if rng.random()>.03 else 'unavailable'})
    return flows,packets,truth,labels


def main():
    out=Path('research/runs/forensic_synthetic_policies')
    if out.exists() and any(out.iterdir()):raise FileExistsError('Output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    report={'scope':'Synthetic simulated graphs, labels, scores, identity statuses, and costs; NOT real captures, model outputs, cryptographic checks, or participant findings.',
            'code_sha256':{p:file_hash(p) for p in [__file__,'research/forensic_policy.py']},
            'limitations':'Fixture risk scores are generated from synthetic labels; candidate links include simulated ambiguity. Results cannot establish forensic benefit or operational accuracy. Memory is Python allocations only.', 'runs':[]}
    for seed in (11,42,73):
        flows,packets,truth,labels=fixture(seed); eligible=[p for p in packets if p['identity_status']=='verified_packet_identity']; total_attack=sum(labels[truth[p['id']-1]] for p in eligible)
        true_attack_flows={int(truth[p['id']-1]) for p in eligible if labels[truth[p['id']-1]]}
        for fraction in (.01,.05,.1,.2):
            budget=int(np.floor(len(eligible)*fraction))
            for policy in ('random','risk','anomaly','diversity','risk_diversity_cost'):
                tracemalloc.start();start=time.perf_counter(); selection=select_evidence(packets,flows,budget,policy,seed);seconds=time.perf_counter()-start
                _,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                ids=[s['packet_id'] for s in selection['selected']]; attacks=sum(labels[truth[i-1]] for i in ids)
                attack_flows={int(truth[i-1]) for i in ids if labels[truth[i-1]]}
                report['runs'].append({'seed':seed,'fraction':fraction,'policy':policy,'eligible_packets':len(eligible),'budget':budget,'selected':len(ids),
                  'attack_packet_recall_at_k':attacks/total_attack if total_attack else None,
                  'attack_packet_precision_at_k':attacks/len(ids) if ids else None,
                  'true_attack_flow_coverage':len(attack_flows)/len(true_attack_flows) if true_attack_flows else None,
                  'candidate_flow_coverage':len(selection['candidate_covered_flow_ids'])/len(flows),
                  'budget_utilization':len(ids)/budget if budget else None,'cost_proxy':sum(x['cost_proxy'] for x in selection['selected']),
                  'runtime_seconds':seconds,'python_peak_bytes':peak,'selected_packet_ids':ids,
                  'uncovered_flow_ids':selection['uncovered_flow_ids'],'rejected_packet_ids':selection['rejected_packet_ids']})
        print('synthetic seed',seed,flush=True)
    (out/'results.json').write_text(json.dumps(report,indent=2,allow_nan=False));print('Saved',out,flush=True)


if __name__=='__main__':main()
