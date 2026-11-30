"""Frozen-model follow-up on previously unused exact vectors from TRUSTLab.

This is same-source exploratory evaluation, not independent capture testing.
Prepare protocol BEFORE sampling; evaluation refuses changes and overwrites.
"""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from multiclass_benchmark import metrics, predict, read_frame, sha256
from multiclass_prepare import sample_one, source_parts

MODELS = ('xgboost__tuned', 'xgboost__original', 'random_forest__original')


def fingerprints(frame, features):
    values = frame[features].to_numpy(dtype='<f8', copy=True)
    values[values == 0] = 0.0
    if not np.isfinite(values).all():
        raise ValueError('Input must be cleaned exactly as the prior preparation')
    return [hashlib.blake2b(row.tobytes(), digest_size=16).digest() for row in values]


def write_json(path, obj):
    with Path(path).open('x') as f:
        json.dump(obj, f, indent=2, allow_nan=False)
        f.write('\n')


def protocol(args):
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=False)
    sample_dir, run_dir = Path(args.sample_dir), Path(args.run_dir)
    frozen = json.loads((run_dir/'frozen.json').read_text())
    original_sample = json.loads((sample_dir/'manifest.json').read_text())
    prior = json.loads((run_dir/'test_results.json').read_text())
    if sha256(run_dir/'frozen.json') != prior['frozen_sha256']:
        raise ValueError('Saved model freeze mismatch')
    for split in ('train', 'validation', 'test'):
        if sha256(sample_dir/f'{split}.pkl') != original_sample['partition_file_sha256'][split]:
            raise ValueError(f'Prior {split} hash mismatch')
    if sha256(run_dir/'preprocessor.joblib') != frozen['preprocessor_sha256']:
        raise ValueError('Preprocessor mismatch')
    for key in MODELS:
        rec = frozen['models'][key]
        if sha256(run_dir/rec['file']) != rec['sha256']:
            raise ValueError(f'Model mismatch {key}')
    p = {'title':'Prespecified same-TRUSTLab-source frozen-model follow-up',
         'prespecified': {'sample_seed':args.seed, 'max_rows_per_class_before_exclusion':args.per_class,
             'chunk_size':30000, 'sampling':'sample_one priority reservoir per class, then remove any exact feature vector from prior train, validation OR test; no backfilling',
             'models':list(MODELS), 'primary_metric':'macro-F1 over all 16 manifest classes',
             'secondary_metrics':['accuracy','benign-as-attack false-positive rate','per-class precision, recall, F1, support'],
             'comparisons':'Report all three fixed models; no retraining, threshold changes or post-hoc model selection',
             'scope':'Exploratory same-source follow-up. The previous test was already inspected and was used to motivate this follow-up; this is not an independent capture test.'},
         'prior_sample_manifest_sha256':sha256(sample_dir/'manifest.json'),
         'prior_partitions_sha256':original_sample['partition_file_sha256'],
         'frozen_sha256':sha256(run_dir/'frozen.json'), 'prior_results_sha256':sha256(run_dir/'test_results.json'),
         'preprocessor_sha256':frozen['preprocessor_sha256'],
         'model_sha256':{k:frozen['models'][k]['sha256'] for k in MODELS},
         'source_hashes':{label:{f['name']:f['sha256'] for f in original_sample['per_class_sources'][label]['files']} for label in original_sample['classes']},
         'script_sha256':sha256(__file__),
         'limitations':['Same publicly available source and class distribution are not independent captures, campaigns or environments.',
             'Exact-vector exclusion does not exclude related sessions, temporal neighbors or near duplicates.',
             'Sample is capped per class and cannot estimate real-world class prevalence or investigator workload.',
             'Original experiment and test already inspected; this follow-up is not a blinded prospective validation.',
             'Fitted models and training data are fixed; current desktop application has a different model and extractor and is not assessed.',
             'Recovered PortScan source is incomplete; class labels and feature mappings have not been independently verified.',
             'The model training and tuning budgets are unequal across baselines.']}
    write_json(output/'protocol.json',p)
    print('Protocol frozen:', output/'protocol.json', flush=True)


def evaluate(args):
    out, sample_dir, run_dir, source_dir = map(Path, (args.output,args.sample_dir,args.run_dir,args.source_dir))
    protocol_path=out/'protocol.json'
    p=json.loads(protocol_path.read_text())
    if sha256(__file__) != p['script_sha256']:
        raise ValueError('Script differs from frozen protocol')
    if sha256(run_dir/'frozen.json') != p['frozen_sha256'] or sha256(run_dir/'test_results.json') != p['prior_results_sha256']:
        raise ValueError('Original frozen metadata or results changed')
    if sha256(sample_dir/'manifest.json') != p['prior_sample_manifest_sha256']:
        raise ValueError('Sample manifest changed')
    frozen=json.loads((run_dir/'frozen.json').read_text())
    manifest=json.loads((sample_dir/'manifest.json').read_text())
    cfg=frozen['configuration']; features=cfg['features']; classes=cfg['classes']
    if sha256(run_dir/'preprocessor.joblib') != p['preprocessor_sha256']:
        raise ValueError('Preprocessor changed')
    for key in MODELS:
        if sha256(run_dir/frozen['models'][key]['file']) != p['model_sha256'][key]:
            raise ValueError(f'Model changed: {key}')
    for label in classes:
        actual = {file.name:sha256(file) for file in source_parts(source_dir,label)}
        if actual != p['source_hashes'][label]:
            raise ValueError(f'Source data differs: {label}')
    existing=set()
    for split in ('train','validation','test'):
        path=sample_dir/f'{split}.pkl'
        if sha256(path) != p['prior_partitions_sha256'][split]:
            raise ValueError(f'Prior partition changed: {split}')
        existing.update(fingerprints(pd.read_pickle(path),features))
    # Atomic exclusive marker preserves evidence if the run is interrupted.
    write_json(out/'evaluation_started.json', {'protocol_sha256':sha256(protocol_path)})
    sampled=[]; details={}
    for label in classes:
        print(f'Sampling {label}', flush=True)
        subset,info=sample_one(label,source_parts(source_dir,label),features,p['prespecified']['max_rows_per_class_before_exclusion'],p['prespecified']['sample_seed'],p['prespecified']['chunk_size'])
        fps=fingerprints(subset,features)
        keep=np.asarray([fp not in existing for fp in fps])
        details[label]={'sampled_before_exclusion':len(subset),'excluded_existing_vector':int((~keep).sum()),
                        'remaining_rows':int(keep.sum()),'remaining_unique_vectors':len(set(fp for fp,k in zip(fps,keep) if k)),
                        'available_source_rows':info['available_rows']}
        sampled.append(subset.loc[keep])
    data=pd.concat(sampled,ignore_index=True)
    fps=fingerprints(data,features)
    if not len(data) or any(fp in existing for fp in fps):
        raise ValueError('Empty sample or feature-vector exclusion failed')
    sample_path=out/'sample.pkl'
    data.to_pickle(sample_path)
    x,y=read_frame(sample_path,features,classes)
    prep=joblib.load(run_dir/'preprocessor.joblib')
    x=np.asarray(prep['scaler'].transform(prep['imputer'].transform(x)),dtype=np.float32)
    predictions={'Label':data['Label'].tolist()}
    scores={}
    for key in MODELS:
        print('Scoring',key,flush=True)
        rec=frozen['models'][key]
        model=joblib.load(run_dir/rec['file'])
        pred=predict(rec['family'],model,x,cfg['batch_size'])
        scores[key]=metrics(y,pred,classes)
        predictions[key]=[classes[i] for i in pred]
    pred_path=out/'predictions.csv'
    pd.DataFrame(predictions).to_csv(pred_path,index=False)
    report={'protocol_sha256':sha256(protocol_path),'sample_sha256':sha256(sample_path),'predictions_sha256':sha256(pred_path),
            'rows':len(data),'unique_feature_vectors':len(set(fps)), 'old_unique_feature_vectors':len(existing),
            'cross_partition_exact_vector_overlap':sum(fp in existing for fp in fps),
            'per_class_sampling':details, 'models':scores, 'limitations':p['limitations']}
    write_json(out/'results.json',report)
    print('Results written:',out/'results.json',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage',choices=['protocol','evaluate'])
    parser.add_argument('--output',default='backend/research/runs/trustlab_multiclass_source_followup_v1')
    parser.add_argument('--sample-dir',default='backend/research/runs/trustlab_multiclass_sample_v2')
    parser.add_argument('--run-dir',default='backend/research/runs/trustlab_multiclass_compare_v1')
    parser.add_argument('--source-dir',default='datasets/TRUSTLab')
    parser.add_argument('--per-class',type=int,default=5000)
    parser.add_argument('--seed',type=int,default=20261126)
    args=parser.parse_args()
    if args.stage=='protocol': protocol(args)
    else: evaluate(args)
