"""Budgeted candidate-evidence policies; packet identity is checked upstream."""
import math
import numpy as np


def select_evidence(packets, flows, k, policy, seed=42):
    """Select up to k eligible packet IDs; graph edges remain unverified candidates.

    Risk/anomaly are caller-provided nonnegative scores, never ground-truth labels.
    Cost is a positive relative review-cost proxy; budget k counts packets.
    """
    if isinstance(k,bool) or not isinstance(k,int) or k<0: raise ValueError('Invalid budget')
    if policy not in ('random','risk','anomaly','diversity','risk_diversity_cost'): raise ValueError('Unknown policy')
    f={}
    for row in flows:
        ident=row['id']; risk=float(row['risk']); anomaly=float(row['anomaly'])
        if ident in f or not np.isfinite([risk,anomaly]).all() or min(risk,anomaly)<0: raise ValueError('Invalid flow')
        f[ident]=(risk,anomaly)
    eligible={}; rejected=[]
    seen=set()
    for row in packets:
        ident=row['id']; cost=float(row['cost']); refs=set(row['candidates'])
        if ident in seen or not math.isfinite(cost) or cost<=0 or not refs<=set(f): raise ValueError('Invalid packet')
        seen.add(ident)
        if row.get('identity_status')!='verified_packet_identity': rejected.append(ident);continue
        eligible[ident]=(refs,cost)
    rng=np.random.default_rng(seed); random_order=list(eligible);rng.shuffle(random_order)
    covered=set(); selected=[]
    while eligible and len(selected)<k:
        def priority(ident):
            refs,cost=eligible[ident]; unseen=refs-covered
            if policy=='risk': return max((f[x][0] for x in refs),default=0.)
            if policy=='anomaly': return max((f[x][1] for x in refs),default=0.)
            if policy=='diversity': return float(len(unseen))
            if policy=='risk_diversity_cost': return (sum(f[x][0] for x in unseen)+.25*len(unseen))/cost
            return -random_order.index(ident)
        chosen=min(eligible,key=lambda ident:(-priority(ident),str(ident)))
        score=priority(chosen);refs,cost=eligible.pop(chosen)
        selected.append({'packet_id':chosen,'marginal_score':float(score),'new_candidate_flow_ids':sorted(refs-covered,key=str),'cost_proxy':cost})
        covered|=refs
    return {'selected':selected,'candidate_covered_flow_ids':sorted(covered,key=str),
            'uncovered_flow_ids':sorted(set(f)-covered,key=str),'rejected_packet_ids':sorted(rejected,key=str),
            'budget':k,'policy':policy,'seed':seed,
            'warning':'Identity status is caller-provided; candidate edges are not verified flow membership. Uncovered does not mean benign.'}
