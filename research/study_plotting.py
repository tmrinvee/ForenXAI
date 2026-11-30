"""Guarded plotting from externally produced, locked six-dataset evaluation artifacts.

File presence, hashes and review attestations support traceability but cannot prove
source independence, label correctness, extractor parity or absence of selection bias.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.metrics import precision_recall_fscore_support

DATASET_ROLES = {
    'TII-SSRC-23':'training', 'UWF-ZeekData24':'training', 'TON_IoT':'training',
    'NetsLab-5GORAN-IDD-v2':'training', 'Unraveled':'external testing', 'HIKARI-2021':'external testing'}
KNOWN_CLASSES = {'Benign', 'DoS', 'DDoS', 'Reconnaissance', 'Brute Force',
                 'Exploit', 'Web Attack', 'MITM', 'Exfiltration'}
KEY = ['dataset', 'capture_id', 'flow_id', 'split']


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def load_artifacts(folder):
    folder = Path(folder)
    files = [folder/'frozen_protocol.json', folder/'provenance.json', folder/'predictions.csv']
    missing = [p.name for p in files if not p.is_file()]
    if missing:
        print('SKIPPED: no compliant final artifacts; missing:', ', '.join(missing))
        return None
    protocol, provenance = [json.loads(p.read_text()) for p in files[:2]]
    require(isinstance(protocol, dict) and isinstance(provenance, dict), 'Metadata must be JSON objects')
    for name in ('frozen_protocol.json', 'predictions.csv'):
        require(provenance.get('sha256', {}).get(name) == sha256(folder/name), f'Checksum mismatch or missing for {name}')
    for label in ('selected_model', 'preprocessing'):
        name=provenance.get(f'{label}_file'); expected=provenance.get(f'{label}_sha256')
        require(isinstance(name,str) and name and Path(name).name==name and (folder/name).is_file(), f'Missing local {label} artifact')
        require(isinstance(expected,str) and expected==sha256(folder/name), f'Checksum mismatch for {label} artifact')
    checks = provenance.get('review_attestations', {})
    for check in ('common_extractor_validated', 'labels_audited', 'capture_splits_reviewed', 'model_and_preprocessing_frozen'):
        require(checks.get(check) is True, f'Missing manual review attestation: {check}')
    require(protocol.get('selection_split') == 'validation', 'Model selection must use validation only')
    classes = protocol.get('class_order'); models = protocol.get('models')
    require(isinstance(classes,list) and classes and all(isinstance(x,str) and x for x in classes) and len(classes)==len(set(classes)), 'Invalid class order')
    require(set(classes) == KNOWN_CLASSES, 'Class order must contain the nine planned known classes exactly; Uncertain is reserved for abstentions')
    require(isinstance(models,list) and models and all(isinstance(x,str) and x for x in models) and len(models)==len(set(models)), 'Invalid model list')
    require(protocol.get('selected_model') in models, 'Selected model is not in model list')
    assignments = pd.DataFrame(protocol.get('capture_split_assignments', []))
    require(set(['dataset','capture_id','split']).issubset(assignments.columns), 'Capture assignments must include dataset, capture_id, split')
    require(not assignments[['dataset','capture_id','split']].isna().any().any() and not assignments.duplicated(['dataset','capture_id']).any(), 'Each capture must have exactly one split')
    require(set(assignments.dataset).issubset(DATASET_ROLES), 'Unapproved source in assignments')
    require(set(assignments.split).issubset({'train','validation','internal_test','external_test'}), 'Invalid capture split')
    for row in assignments.itertuples(index=False):
        require((DATASET_ROLES[row.dataset] == 'external testing') == (row.split == 'external_test'), f'Wrong dataset role or split: {row.dataset}')
    p = pd.read_csv(folder/'predictions.csv', dtype=str, keep_default_na=False)
    required = KEY + ['model','true_label','predicted_label']
    require(set(required).issubset(p.columns), 'Predictions missing required columns: '+', '.join(required))
    require(len(p)>0 and not p[required].eq('').any().any(), 'Predictions contain empty fields')
    require(set(p.dataset).issubset(DATASET_ROLES) and set(p.model)==set(models), 'Unexpected dataset/model or incomplete model list')
    require(set(p.split).issubset({'validation','internal_test','external_test'}), 'Predictions must be validation or test only')
    require(set(p.true_label).issubset(classes), 'Unseen truth labels require explicit separate evaluation; do not force-map them')
    require(set(p.predicted_label).issubset(set(classes)|{'Uncertain'}), 'Unexpected predicted class')
    require(not p.duplicated(KEY + ['model']).any(), 'Duplicate prediction key for a model')
    joined = p.merge(assignments, on=['dataset','capture_id'], how='left', suffixes=('','_assigned'), validate='many_to_one')
    require(joined.split_assigned.notna().all() and (joined.split == joined.split_assigned).all(), 'Predictions do not match frozen capture splits')
    # Each model must score exactly the same flows, with the same labels, in each partition.
    ref = p[p.model==models[0]][KEY+['true_label']].sort_values(KEY).reset_index(drop=True)
    for model in models[1:]:
        actual = p[p.model==model][KEY+['true_label']].sort_values(KEY).reset_index(drop=True)
        require(ref.equals(actual), f'Model {model} does not use exactly the same flow keys and labels')
    figure = protocol.get('figure_selection', {})
    require(figure.get('dataset') in DATASET_ROLES and figure.get('split') in ('internal_test','external_test'), 'Predeclare a test dataset and split in figure_selection')
    subset = p[(p.dataset==figure['dataset']) & (p.split==figure['split'])]
    require(not subset.empty, 'Predeclared test dataset and split have no predictions')
    return {'folder':folder, 'protocol':protocol, 'provenance':provenance, 'predictions':p, 'subset':subset}


def metrics_table(evidence):
    p=evidence['predictions']; classes=evidence['protocol']['class_order']; summaries=[]; details=[]
    for (split, dataset, model), g in p.groupby(['split','dataset','model'], sort=True):
        precision, recall, f1, support = precision_recall_fscore_support(g.true_label,g.predicted_label, labels=classes, zero_division=0)
        # Macro-F1 is over truth-supported known classes only; missing classes are shown separately.
        supported=support>0
        benign=g.true_label.eq('Benign'); n_benign=int(benign.sum())
        false_positive=int((benign & ~g.predicted_label.isin(['Benign','Uncertain'])).sum())
        benign_uncertain=int((benign & g.predicted_label.eq('Uncertain')).sum())
        summaries.append({'split':split,'dataset':dataset,'model':model,'flows':len(g),
                          'macro_f1_supported':float(f1[supported].mean()) if supported.any() else np.nan,
                          'accuracy':float(g.true_label.eq(g.predicted_label).mean()),
                          'benign_false_positives':false_positive,'benign_support':n_benign,
                          'benign_fpr':false_positive/n_benign if n_benign else np.nan,
                          'benign_uncertain':benign_uncertain,
                          'benign_uncertain_rate':benign_uncertain/n_benign if n_benign else np.nan})
        for label,pr,re,score,n in zip(classes,precision,recall,f1,support):
            details.append({'split':split,'dataset':dataset,'model':model,'class':label,'support':int(n),'precision':pr,'recall':re,'f1':score})
    return pd.DataFrame(summaries),pd.DataFrame(details)


def save(fig,out,name):
    out.mkdir(parents=True,exist_ok=True)
    for extension in ('png','svg'): fig.savefig(out/f'{name}.{extension}',dpi=300,bbox_inches='tight')
    plt.show(); plt.close(fig)


def plot_evaluation(evidence, out):
    protocol=evidence['protocol']; selected=protocol['selected_model']; classes=protocol['class_order']; pred=evidence['subset']
    dataset=protocol['figure_selection']['dataset']; split=protocol['figure_selection']['split']
    summary,details=metrics_table(evidence)
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    summary.to_csv(out/'evaluated_summary.csv',index=False); details.to_csv(out/'evaluated_per_class.csv',index=False)
    table=summary[(summary.dataset==dataset)&(summary.split==split)].set_index('model').loc[protocol['models']]
    fig,ax=plt.subplots(figsize=(9,4)); table.macro_f1_supported.plot.bar(ax=ax,color='#367aa5')
    ax.set_ylim(0,1); ax.set_ylabel('Macro-F1 (truth-supported classes)'); ax.set_xlabel('Model')
    ax.set_title(f'Frozen model comparison: {dataset} / {split}'); fig.tight_layout(); save(fig,out,'04_model_comparison')
    if table.benign_support.gt(0).all():
        fig,ax=plt.subplots(figsize=(9,4)); (100*table.benign_fpr).plot.bar(ax=ax,color='#be813e')
        ax.set_ylabel('Benign false-positive rate (%)'); ax.set_xlabel('Model')
        ax.set_title(f'Benign predicted as known attack: {dataset} / {split}')
        for i, (_,row) in enumerate(table.iterrows()):
            ax.annotate(f"{int(row.benign_false_positives)}/{int(row.benign_support)}",(i,100*row.benign_fpr),xytext=(0,4),textcoords='offset points',ha='center')
        fig.tight_layout(); save(fig,out,'04b_benign_false_positives')
    else:
        print('No FPR figure: this evaluation subset has no benign ground truth.')
    g=pred[pred.model==selected]; prediction_classes=classes+(['Uncertain'] if 'Uncertain' in set(g.predicted_label) else [])
    matrix=pd.crosstab(pd.Categorical(g.true_label,categories=classes),pd.Categorical(g.predicted_label,categories=prediction_classes),dropna=False)
    fig,ax=plt.subplots(figsize=(max(6,len(prediction_classes)*.75),max(5,len(classes)*.65)))
    im=ax.imshow(matrix.values,cmap='Blues',aspect='auto'); fig.colorbar(im,ax=ax,label='Flow count')
    ax.set_xticks(range(len(prediction_classes)),prediction_classes,rotation=45,ha='right'); ax.set_yticks(range(len(classes)),classes)
    ax.set_xlabel('Predicted class'); ax.set_ylabel('Ground-truth class'); ax.set_title(f'{selected}: {dataset} / {split}')
    for i in range(len(classes)):
        for j in range(len(prediction_classes)): ax.text(j,i,str(matrix.iloc[i,j]),ha='center',va='center',fontsize=8,color='white' if matrix.iloc[i,j]>matrix.values.max()/2 else 'black')
    fig.tight_layout(); save(fig,out,'05_confusion_matrix')
    class_rows=details[(details.dataset==dataset)&(details.split==split)&(details.model==selected)].set_index('class').loc[classes]
    fig,ax=plt.subplots(figsize=(max(8,len(classes)*.8),4.5))
    class_rows[['precision','recall','f1']].plot.bar(ax=ax,width=.8)
    ax.set_ylim(0,1); ax.set_ylabel('Score'); ax.set_xlabel('Ground-truth class')
    ax.set_title(f'Per-class metrics and support: {selected} / {dataset}'); ax.legend(loc='lower right')
    ax.set_xticklabels([f'{label} (n={int(n)})' for label,n in zip(classes,class_rows.support)],rotation=45,ha='right')
    fig.tight_layout(); save(fig,out,'06_per_class_metrics')
    print('Saved model comparison, confusion matrix, per-class metrics, and underlying tables. Dataset/split:',dataset,split)
    print('Macro-F1 excludes classes with no ground-truth support; Uncertain predictions count as errors. FPR counts benign predicted as known attack, while benign Uncertain counts/rates are separate. Interpret per-dataset results separately.')
    return summary,details


def plot_shap(evidence,out):
    folder=evidence['folder']; p=evidence['protocol']; prov=evidence['provenance']
    files=['shap_values.csv','shap_margins.csv']
    if not all((folder/f).is_file() for f in files):
        print('SKIPPED SHAP: provide both real SHAP values and raw margins from the exact frozen model.'); return
    for f in files: require(prov.get('sha256',{}).get(f)==sha256(folder/f),f'Checksum mismatch or missing for {f}')
    spec=p.get('shap',{}); features=spec.get('feature_names'); selection=p['figure_selection']; model=p['selected_model']
    require(spec.get('output_space')=='raw_margin' and isinstance(spec.get('background_description'),str) and spec['background_description'].strip(), 'Record SHAP raw-margin mode and background')
    require(isinstance(features,list) and features and len(features)==len(set(features)), 'SHAP must declare distinct complete feature names')
    require(spec.get('model_sha256') == prov.get('selected_model_sha256') and isinstance(spec.get('model_sha256'),str) and len(spec['model_sha256'])==64, 'SHAP/model artifact hash mismatch')
    cls=spec.get('class'); require(cls in p['class_order'], 'Specify valid SHAP class before evaluation')
    s=pd.read_csv(folder/'shap_values.csv',dtype={'dataset':str,'capture_id':str,'flow_id':str,'split':str,'class':str,'feature':str})
    m=pd.read_csv(folder/'shap_margins.csv',dtype={'dataset':str,'capture_id':str,'flow_id':str,'split':str,'class':str})
    group=KEY+['class']; require(set(group+['feature','shap_value']).issubset(s.columns) and set(group+['base_value','raw_margin']).issubset(m.columns), 'Incomplete SHAP columns')
    require(len(s)>0 and len(m)>0 and not s.duplicated(group+['feature']).any() and not m.duplicated(group).any(), 'Empty or duplicated SHAP rows')
    for frame,columns in [(s,['shap_value']),(m,['base_value','raw_margin'])]:
        for col in columns: frame[col]=pd.to_numeric(frame[col],errors='raise'); require(np.isfinite(frame[col]).all(),f'Nonfinite {col}')
    require(set(s.feature)==set(features),'SHAP feature names differ from frozen declaration')
    require(s.groupby(group).feature.nunique().eq(len(features)).all(),'Every explanation needs every feature')
    totals=s.groupby(group,as_index=False).shap_value.sum().merge(m,on=group,how='outer',validate='one_to_one',indicator=True)
    require(totals['_merge'].eq('both').all(),'Missing SHAP contribution or margin')
    totals=totals.drop(columns='_merge')
    require(np.allclose(totals.base_value+totals.shap_value,totals.raw_margin,rtol=1e-5,atol=1e-5),'SHAP raw margin reconstruction failed')
    keys=evidence['predictions']; keys=keys[keys.model==model][KEY].drop_duplicates()
    require(totals.merge(keys,on=KEY,how='left',indicator=True)['_merge'].eq('both').all(),'SHAP keys are not frozen selected-model predictions')
    chosen=s[(s.dataset==selection['dataset'])&(s.split==selection['split'])&(s['class']==cls)]
    require(not chosen.empty,'No SHAP values for predeclared dataset/split/class')
    means=chosen.groupby('feature').shap_value.apply(lambda x: float(np.mean(np.abs(x)))).nlargest(15).sort_values()
    fig,ax=plt.subplots(figsize=(8,5)); means.plot.barh(ax=ax,color='#3479a5'); ax.set_xlabel('Mean |SHAP| in class raw-margin units')
    ax.set_title(f'SHAP for {cls}: {selection["dataset"]} / {selection["split"]}'); fig.tight_layout(); save(fig,Path(out),'07_shap_global')
    local=spec.get('local_example',{}); require(isinstance(local,dict) and local.get('capture_id') and local.get('flow_id'),'Predeclare SHAP local_example capture_id and flow_id')
    chosen=chosen[(chosen.capture_id==str(local['capture_id']))&(chosen.flow_id==str(local['flow_id']))]
    require(len(chosen)==len(features),'Local example is absent or incomplete')
    local_values=chosen.set_index('feature').shap_value; local_values=local_values.loc[local_values.abs().nlargest(15).index].sort_values()
    fig,ax=plt.subplots(figsize=(8,5)); local_values.plot.barh(ax=ax,color=['#d07538' if v>0 else '#3981a6' for v in local_values])
    ax.axvline(0,color='black',linewidth=.7); ax.set_xlabel('SHAP contribution to class raw margin')
    ax.set_title(f'Local SHAP for {cls} (predeclared flow)'); fig.tight_layout(); save(fig,Path(out),'08_shap_local')
    print('SHAP reconstruction checked on all supplied rows; this does not validate labels or causality.')
