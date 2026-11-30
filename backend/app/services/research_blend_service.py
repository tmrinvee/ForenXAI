"""Experimental CSE-trained binary blend, separate from desktop multiclass XGBoost.

The CICFlowMeter header aliases are tentative: names alone do not verify feature
units, direction, timeout semantics, or the extractor version. Scores are review
hints, not calibrated probabilities or verified forensic findings.
"""
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
import xgboost as xgb

from app.utils.runtime_paths import get_model_directory

# Explicit CSE training name -> desktop CICFlowMeter name. The aliases are
# derived from the existing external TII research mapping, not an assertion of
# cross-extractor equivalence.
FEATURE_ALIASES = {
    'Flow Duration':'Flow Duration','Tot Fwd Pkts':'Total Fwd Packet','Tot Bwd Pkts':'Total Bwd packets',
    'TotLen Fwd Pkts':'Total Length of Fwd Packet','TotLen Bwd Pkts':'Total Length of Bwd Packet',
    'Fwd Pkt Len Max':'Fwd Packet Length Max','Fwd Pkt Len Mean':'Fwd Packet Length Mean',
    'Bwd Pkt Len Max':'Bwd Packet Length Max','Bwd Pkt Len Mean':'Bwd Packet Length Mean',
    'Flow Byts/s':'Flow Bytes/s','Flow Pkts/s':'Flow Packets/s','Flow IAT Mean':'Flow IAT Mean',
    'Flow IAT Std':'Flow IAT Std','Fwd IAT Mean':'Fwd IAT Mean','Bwd IAT Mean':'Bwd IAT Mean',
    'Fwd Header Len':'Fwd Header Length','Bwd Header Len':'Bwd Header Length',
    'Pkt Len Mean':'Packet Length Mean','Pkt Len Std':'Packet Length Std',
    'SYN Flag Cnt':'SYN Flag Count','ACK Flag Cnt':'ACK Flag Count','RST Flag Cnt':'RST Flag Count',
    'Down/Up Ratio':'Down/Up Ratio',
}

NOTICE = ('Experimental binary review score; CICFlowMeter feature names are mapped '
          'but extractor units and semantics are not independently validated. '
          'The score is not a calibrated probability or proof of an attack.')


def _digest(path):
    h=sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()


@lru_cache(maxsize=1)
def _load_bundle():
    root = get_model_directory() / 'research_blend'
    # PyInstaller's one-file bundle unpacks data under _MEIPASS, whereas a
    # development or installed deployment may keep models beside the backend.
    if not root.is_dir() and getattr(sys, 'frozen', False):
        root = Path(sys._MEIPASS) / 'models' / 'forenxai' / 'research_blend'
    manifest = json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('format_version') != 1 or manifest.get('features') != list(FEATURE_ALIASES):
        raise ValueError('Research model manifest has an unexpected feature order or format.')
    expected_names={'isolation.npz','ordinary.ubj','augmented.ubj'}
    if set(manifest.get('files',{})) != expected_names:
        raise ValueError('Research model manifest has an unexpected artifact list.')
    for name,expected in manifest['files'].items():
        if _digest(root/name) != expected:
            raise ValueError(f'Research model artifact checksum mismatch: {name}')
    with np.load(root/'isolation.npz',allow_pickle=False) as archive:
        isolation={key:archive[key] for key in archive.files}
    ordinary=xgb.Booster(params={'nthread':1});ordinary.load_model(root/'ordinary.ubj')
    augmented=xgb.Booster(params={'nthread':1});augmented.load_model(root/'augmented.ubj')
    weight=float(manifest['weight']);threshold=float(manifest['threshold'])
    if weight != .075 or threshold != .07:
        raise ValueError('Research model blend or threshold does not match the locked configuration.')
    return {'manifest':manifest,'isolation':isolation,'ordinary':ordinary,'augmented':augmented}


def _feature_matrix(frame, isolation):
    if frame.empty: raise ValueError('No flow rows are available for the research model.')
    normalized=[str(c).replace('\ufeff','').strip() for c in frame.columns]
    if len(set(normalized))!=len(normalized):
        raise ValueError('Duplicate flow column names after normalization.')
    frame=frame.copy();frame.columns=normalized
    columns={};used_names={}
    for original,alias in FEATURE_ALIASES.items():
        if original in frame.columns and alias != original and alias in frame.columns:
            raise ValueError(f'Ambiguous input: both {original!r} and {alias!r} are present.')
        actual=original if original in frame.columns else alias
        if actual not in frame.columns: raise ValueError(f'Missing research flow feature: {original} (desktop alias: {alias})')
        values=pd.to_numeric(frame[actual],errors='coerce').to_numpy(dtype=np.float64)
        values[~np.isfinite(values)]=np.nan
        if np.isnan(values).all(): raise ValueError(f'Research flow feature contains no valid values: {actual}')
        columns[original]=values
        used_names[original]=actual
    x=np.column_stack([columns[name] for name in FEATURE_ALIASES]);missing=np.isnan(x)
    medians=isolation['imputer']
    if medians.shape!=(len(FEATURE_ALIASES),) or not np.isfinite(medians).all(): raise ValueError('Research imputer is invalid.')
    x[missing]=np.broadcast_to(medians,x.shape)[missing]
    return x,int(missing.sum()),used_names


def _anomaly_scores(x, isolation):
    """Exact sklearn IsolationForest path-length scoring for the exported trees."""
    z=np.asarray(x,dtype=np.float32);n=len(z);depths=np.zeros(n,dtype=np.float64)
    count=int(isolation['tree_count'][0]);normalizer=float(isolation['normalizer'][0])
    if count<1 or not np.isfinite(normalizer) or normalizer<=0:raise ValueError('Invalid Isolation Forest metadata.')
    rows=np.arange(n)
    for i in range(count):
        p=f't{i}_';left=isolation[p+'left'];right=isolation[p+'right'];feature=isolation[p+'feature'];threshold=isolation[p+'threshold'];feature_map=isolation[p+'feature_map']
        nodes=np.zeros(n,dtype=np.int64)
        while True:
            active=left[nodes]!=-1
            if not active.any():break
            selected=rows[active];current=nodes[active];f=feature_map[feature[current]]
            nodes[active]=np.where(z[selected,f]<=threshold[current],left[current],right[current])
        depths+=isolation[p+'depth'][nodes]+isolation[p+'average'][nodes]-1.0
    return np.exp2(-depths/(count*normalizer))


def analyze_research_flows(frame, desktop_findings):
    """Score each exact desktop CSV row; raise on invalid schema or alignment."""
    if not isinstance(frame,pd.DataFrame):raise ValueError('Original flow table is unavailable.')
    if len(frame)!=len(desktop_findings) or any(f.get('flow_index')!=i for i,f in enumerate(desktop_findings)):
        raise ValueError('Research rows cannot be aligned with desktop classification rows.')
    bundle=_load_bundle();iso=bundle['isolation'];x,missing,used_names=_feature_matrix(frame,iso)
    anomaly=_anomaly_scores(x,iso);lower=iso['lower'];upper=iso['upper']
    augmented=np.column_stack((x,anomaly,(x<lower).mean(axis=1),(x>upper).mean(axis=1)))
    base=bundle['ordinary'].predict(xgb.DMatrix(x));aug=bundle['augmented'].predict(xgb.DMatrix(augmented))
    score=(1-.075)*base+.075*aug
    if not np.isfinite(score).all():raise ValueError('Research model returned non-finite scores.')
    flags=score>=.07
    return {'status':'completed','notice':NOTICE,'threshold':.07,'blend_weight':.075,
            'model_sha256':bundle['manifest']['source_artifact_sha256'],
            'feature_mapping':used_names,'feature_semantics_verified':False,
            'total_flows':len(frame),'flagged_flows':int(flags.sum()),'imputed_values':missing,
            'findings':[{'flow_index':i,'score':float(value),'flagged':bool(flags[i])} for i,value in enumerate(score)]}


def attach_research_findings(frame, desktop_findings):
    """Attach separate scores or return an explicit unavailable status."""
    try:
        result=analyze_research_flows(frame,desktop_findings)
        rows=result.pop('findings')
        if len(rows)!=len(desktop_findings):
            raise ValueError('Research prediction count does not match flow findings.')
        for finding,row in zip(desktop_findings,rows):
            finding['research_blend']={'score':row['score'],'flagged':row['flagged']}
        return result
    except Exception as error:
        return {'status':'unavailable','notice':NOTICE,'reason':str(error)}
