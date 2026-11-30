"""Audit exact feature-vector overlaps and label conflicts, not packet identity."""
import argparse
import json
from pathlib import Path
import pandas as pd
from research.training_experiment import FEATURES, file_hash


def audit(train, evaluation):
    required=FEATURES+['target','capture']
    for frame in [train,evaluation]:
        if any(c not in frame for c in required):raise ValueError('Missing required audit columns')
    # Compare every selected value directly; repeated vectors can represent
    # distinct flows, and pandas deliberately matches missing values here.
    left=evaluation[FEATURES+['target','capture']].copy().reset_index(drop=True)
    left['_row']=left.index
    right=train[FEATURES+['target']].drop_duplicates().rename(columns={'target':'train_target'})
    joined=left.merge(right,how='left',on=FEATURES,validate='many_to_many')
    matches=joined[joined.train_target.notna()]
    conflicts=matches[matches.target!=matches.train_target]
    eval_label_groups=evaluation.groupby(FEATURES,dropna=False)['target'].nunique()
    ambiguous=eval_label_groups[eval_label_groups>1]
    return {'train_rows':len(train),'evaluation_rows':len(evaluation),
        'evaluation_rows_matching_train_features':int(matches['_row'].nunique()),
        'evaluation_rows_with_opposite_train_label':int(conflicts['_row'].nunique()),
        'evaluation_feature_vectors_with_both_labels':int(len(ambiguous)),
        'warning':'Feature equality does not establish that two rows are the same flow; label conflicts need evidence-level investigation.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='research/runs/cse_exploratory');p.add_argument('--output',default='research/runs/development_audit.json')
    args=p.parse_args();root=Path(args.data);out=Path(args.output)
    if out.exists():raise FileExistsError('Audit output already exists')
    train=pd.read_pickle(root/'train.pkl');report={}
    for split in ('validation','test'):
        frame=pd.read_pickle(root/(split+'.pkl'))
        report[split]=audit(train,frame)
    report['data_sha256']={name:file_hash(root/(name+'.pkl')) for name in ('train','validation','test')}
    out.write_text(json.dumps(report,indent=2))
    print('Audit saved:',out)
if __name__=='__main__':main()
