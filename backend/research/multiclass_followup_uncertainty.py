"""Post-hoc paired exact-vector-cluster bootstrap for same-source follow-up.

Not an independent capture-level statistical test. The bootstrap conditions on
frozen fitted models and cannot quantify source, campaign, or training variation.
"""
import json
from pathlib import Path
import hashlib
import numpy as np
import pandas as pd
from multiclass_benchmark import sha256
from multiclass_paired_uncertainty import metric_values

OUT = Path('backend/research/runs/trustlab_multiclass_source_followup_v1')
OUTPUT = OUT/'posthoc_paired_uncertainty.json'
if OUTPUT.exists():
    raise FileExistsError(OUTPUT)
r = json.loads((OUT/'results.json').read_text())
p = json.loads((OUT/'protocol.json').read_text())
if sha256(OUT/'sample.pkl') != r['sample_sha256'] or sha256(OUT/'predictions.csv') != r['predictions_sha256'] or sha256(OUT/'protocol.json') != r['protocol_sha256']:
    raise ValueError('Result artifact hash mismatch')
manifest=json.loads(Path('research/historical_16_class_manifest.json').read_text())
features,classes=manifest['feature_order'],manifest['classes']
data=pd.read_pickle(OUT/'sample.pkl')
preds=pd.read_csv(OUT/'predictions.csv')
if len(data)!=len(preds) or not np.array_equal(data.Label.to_numpy(),preds.Label.to_numpy()):
    raise ValueError('Row/label mismatch')
values=data[features].to_numpy(dtype='<f8',copy=True)
values[values==0]=0
fingerprints=[hashlib.blake2b(row.tobytes(),digest_size=16).digest() for row in values]
_,cluster=np.unique(fingerprints,return_inverse=True)
n_clusters=int(cluster.max()+1)
lookup={name:i for i,name in enumerate(classes)}
y=np.array([lookup[v] for v in preds.Label],dtype=int)
models=p['prespecified']['models']; nclass=len(classes); benign=lookup['Benign']
codes={name:y*nclass+np.array([lookup[v] for v in preds[name]],dtype=int) for name in models}
def evaluate(weights):
    return {name:metric_values(np.bincount(code,weights=weights,minlength=nclass*nclass).reshape(nclass,nclass),benign) for name,code in codes.items()}
points=evaluate(np.ones(len(y)))
for name in models:
    if not np.isclose(points[name]['macro_f1'],r['models'][name]['macro_f1_all_manifest_classes']):
        raise ValueError('Computed point metric mismatch')
comparison=models[1:]; seed=20261127; repeats=2000
rng=np.random.default_rng(seed)
bootstrap={name:{metric:[] for metric in points[name]} for name in comparison}
for i in range(repeats):
    cluster_counts=np.bincount(rng.integers(n_clusters,size=n_clusters),minlength=n_clusters)
    scores=evaluate(cluster_counts[cluster])
    for name in comparison:
        for metric in bootstrap[name]:
            bootstrap[name][metric].append(scores[models[0]][metric]-scores[name][metric])
summary={name:{metric:{'difference':points[models[0]][metric]-points[name][metric],
                       'percentile_95_interval':np.quantile(np.asarray(samples),[.025,.975]).tolist()}
               for metric,samples in v.items()} for name,v in bootstrap.items()}
benign_rows=y==benign
primary=np.array(preds[models[0]])[benign_rows]!='Benign'
discordant={}
for name in comparison:
    control=np.array(preds[name])[benign_rows]!='Benign'
    discordant[name]={'both_fp':int(np.sum(primary & control)), 'primary_only_fp':int(np.sum(primary & ~control)),
                      'comparator_only_fp':int(np.sum(~primary & control))}
result={'status':'post-hoc descriptive analysis of same-source follow-up; not prespecified in frozen protocol',
        'method':'Paired percentile bootstrap with 2,000 resamples of exact-feature-vector clusters, preserving all rows in each selected cluster.',
        'seed':seed,'replicates':repeats,'clusters':n_clusters,'rows':len(y),
        'differences_tuned_minus_baseline':summary,'benign_discordant_counts':discordant,
        'limitations':['Intervals ignore capture/session dependence beyond exact vectors; near duplicates and related flows may span groups.',
            'Same-source non-independent data; intervals do not establish performance on new capture environments.',
            'Fixed-model conditional intervals omit training and model-selection variability.',
            'Original test and source were previously inspected; this analysis was not preregistered.',
            'Baseline tuning budgets differ, so a causal attribution to model design is unsupported.']}
with OUTPUT.open('x') as f:
    json.dump(result,f,indent=2,allow_nan=False); f.write('\n')
print(json.dumps(result,indent=2))
