#!/usr/bin/env python3
"""Draw exploratory five-class experiment figures from saved metrics; no model is fitted."""
from pathlib import Path
import json
import shutil
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'exploratory_five_class'
OUT = DATA / 'paper_figures'
CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
BASES = [('random_forest__original', 'Random Forest'), ('xgboost__original', 'XGBoost'),
         ('mlp__original', 'MLP'), ('cnn1d__original', 'CNN-1D'), ('lstm__original', 'LSTM')]
COLORS = ['#355caa', '#20a175', '#db9d3a', '#ae6ba7', '#d46660']
WARNING = 'EXPLORATORY: unverified labels/extractor; train, validation and test share captures'

def load(path):
    return json.loads((DATA / path).read_text())

def annotate(ax, bars, decimals=2, fontsize=7):
    """Keep small exploratory differences readable without truncating the percentage axis."""
    ax.bar_label(bars, labels=[f'{b.get_height():.{decimals}f}' for b in bars],
                 padding=2, fontsize=fontsize, rotation=90)

def create_figures():
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    plt.rcParams.update({'font.size': 10, 'axes.spines.top': False, 'axes.spines.right': False,
                         'figure.facecolor': 'white', 'savefig.facecolor': 'white'})

    def save(fig, stem, description, source):
        fig.text(.5, .005, WARNING, ha='center', fontsize=8, color='#8a3b1b')
        fig.tight_layout(rect=(0, .04, 1, .94))
        for ext in ('png', 'svg'):
            fig.savefig(OUT / f'{stem}.{ext}', dpi=180, bbox_inches='tight')
        plt.close(fig)
        manifest.append({'figure': stem, 'description': description, 'sources': source,
                         'png': f'{stem}.png', 'svg': f'{stem}.svg'})

    m = load('model_results/metrics.json')
    models = m['models']
    comparison = pd.read_csv(DATA / 'model_results/comparison.csv')
    x = np.arange(5)
    fig, ax = plt.subplots(figsize=(10, 5.5))
    for i, (part, color) in enumerate([('train', COLORS[0]), ('validation', COLORS[1]), ('test', COLORS[2])]):
        ax.bar(x+(i-1)*.24, [m['split_class_counts'][part][c] for c in CLASSES], .24, label=part.title(), color=color)
    ax.set_xticks(x, CLASSES, rotation=15, ha='right'); ax.set_ylabel('Candidate-labelled flows')
    ax.set_title('Flow counts in the sampled splits (not capture-disjoint)'); ax.legend()
    save(fig, '01_split_class_counts', 'Sampled five-class support for the original train, validation and test partitions.', ['model_results/metrics.json'])

    fig, axes = plt.subplots(1, 3, figsize=(15, 5.2))
    for ax, (col, title) in zip(axes, [('accuracy', 'Accuracy'), ('macro_f1_all_manifest_classes', 'Macro-F1'),
                                      ('benign_as_attack_false_positive_rate', 'Benign false-positive rate')]):
        for j, (part, color) in enumerate([('validation', COLORS[0]), ('test', COLORS[1])]):
            vals = [models[k][part][col] * 100 for k, _ in BASES]
            bars=ax.bar(x+(j-.5)*.37, vals, width=.37, color=color, label=part.title())
            annotate(ax,bars,fontsize=6)
        ax.set_xticks(x, [label for _, label in BASES], rotation=35, ha='right'); ax.set_ylim(0,115)
        ax.set_ylabel('Percent'); ax.set_title(title); ax.legend()
    fig.suptitle('Five original models: validation and previously inspected test (68 benign per split)')
    save(fig, '02_five_baselines_comparison', 'Five baseline accuracy, macro-F1 and benign false-positive rate on both splits; test was previously inspected.', ['model_results/metrics.json'])

    for i, (key, label) in enumerate(BASES, 3):
        result = models[key]['test']; cm = np.array(result['confusion_matrix']); per = result['per_class']
        fig, axes = plt.subplots(1, 2, figsize=(13, 5.3))
        im = axes[0].imshow(cm, cmap='Blues'); fig.colorbar(im, ax=axes[0], fraction=.047, label='Flows')
        axes[0].set_xticks(x, CLASSES, rotation=45, ha='right'); axes[0].set_yticks(x, CLASSES)
        axes[0].set_xlabel('Predicted class'); axes[0].set_ylabel('Candidate label')
        for row in range(5):
            for col in range(5):
                axes[0].text(col, row, str(cm[row,col]), ha='center', va='center',
                             color='white' if cm[row,col] > cm.max()/2 else 'black', fontsize=9)
        axes[0].set_title('Confusion matrix: counts')
        for j, (metric, color) in enumerate([('precision', COLORS[0]), ('recall', COLORS[1]), ('f1', COLORS[2])]):
            axes[1].bar(x+(j-1)*.25, [100*per[c][metric] for c in CLASSES], .25, label=metric.upper(), color=color)
        axes[1].set_xticks(x, CLASSES, rotation=35, ha='right'); axes[1].set_ylabel('Percent'); axes[1].set_ylim(0,105)
        axes[1].set_title('Per-class precision, recall and F1'); axes[1].legend()
        fig.suptitle(f'{label} — previously inspected test; benign n=68')
        save(fig, f'{i:02d}_{key}_test', f'{label}: test confusion matrix and precision, recall and F1 for each class.', ['model_results/metrics.json'])

    fig, axes = plt.subplots(1, 2, figsize=(13, 5.5))
    for ax, part in zip(axes, ['validation', 'test']):
        for i, family in enumerate(['XGBoost', 'Random Forest']):
            sub = comparison[comparison.model == family].set_index('variant').loc[['original','sqrt_balanced','balanced']]
            ax.plot(np.arange(3), sub[f'{part}_macro_f1_all_manifest_classes']*100, marker='o',
                    color=COLORS[i], label=family+' macro-F1')
            ax.plot(np.arange(3), sub[f'{part}_benign_as_attack_false_positive_rate']*100, marker='s',
                    color=COLORS[i], linestyle='--', label=family+' benign FPR')
        ax.set_xticks(np.arange(3), ['Original','Square-root\nweights','Balanced\nweights'])
        ax.set_ylim(0,105); ax.set_ylabel('Percent'); ax.set_title(part.title() + ' (benign n=68)'); ax.legend(fontsize=8)
    fig.suptitle('Class-weighted variants: discrimination and false-alarm trade-offs')
    save(fig, '08_weighted_variants', 'Original and class-weighted Random Forest and XGBoost variants, with macro-F1 and benign false-positive rates.', ['model_results/comparison.csv'])

    followup = load('xgb_followup/metrics.json'); trials = pd.read_csv(DATA/'xgb_followup/trials.csv')
    labels = ['Original'] + [f'Trial {int(n)}' for n in trials.trial]
    vals = [followup['baseline']['validation']['macro_f1_all_manifest_classes']] + trials.validation_macro_f1.tolist()
    fig, ax = plt.subplots(figsize=(11,5)); idx=np.arange(len(vals))
    bars=ax.bar(idx, np.array(vals)*100, color=[COLORS[1] if i==followup['selected_trial'] else COLORS[0] for i in idx])
    annotate(ax,bars)
    ax.set_xticks(idx, labels, rotation=35, ha='right'); ax.set_ylim(0,115); ax.set_ylabel('Validation macro-F1 (%)')
    ax.set_title(f'XGBoost tuning: original vs eight trials (selected trial {followup["selected_trial"]})')
    save(fig, '09_xgb_followup_trials', 'Validation macro-F1 for the original XGBoost and all eight same-training-row tuning trials.', ['xgb_followup/metrics.json','xgb_followup/trials.csv'])

    round2 = pd.read_csv(DATA/'xgb_followup_round2/training_cv_trials.csv')
    fig, axes = plt.subplots(1, 2, figsize=(12,5))
    colors = [COLORS[1] if flag else (COLORS[0] if eligible else '#aeb8c5') for flag, eligible in zip(round2.selected, round2.eligible)]
    xx=np.arange(len(round2)); labels=[f'Trial {n}' for n in round2.trial]
    axes[0].bar(xx, round2.macro_f1*100, color=colors); axes[0].set_ylabel('Out-of-fold macro-F1 (%)'); axes[0].set_ylim(0,105)
    axes[1].bar(xx, round2.benign_false_positives, color=colors); axes[1].set_ylabel('Benign as attack (n=203)')
    for ax in axes: ax.set_xticks(xx, labels, rotation=40, ha='right')
    fig.suptitle('Separate training-only cross-validation search: green selected, grey ineligible')
    save(fig, '10_training_cv_trial_search', 'Round-two training-only CV trial results; different evaluation protocol from held-out rows.', ['xgb_followup_round2/training_cv_trials.csv'])

    cv=load('training_cv_original_vs_previous/metrics.json')
    fig, axes=plt.subplots(1, 2, figsize=(11,5))
    for i,(key,label) in enumerate([('original','Original'),('previous_validation_selected','Earlier tuned')]):
        vals=[r for r in cv['fold_results'] if r['model']==key]
        axes[0].plot([r['fold'] for r in vals],[100*r['macro_f1_all_manifest_classes'] for r in vals],marker='o',label=label,color=COLORS[i])
        axes[1].plot([r['fold'] for r in vals],[100*r['benign_as_attack_false_positive_rate'] for r in vals],marker='o',label=label,color=COLORS[i])
    for ax in axes: ax.set_xlabel('Fold'); ax.legend(); ax.set_ylim(0,105)
    axes[0].set_ylabel('Macro-F1 (%)'); axes[1].set_ylabel('Benign FPR (%)')
    fig.suptitle('Training-only five-fold comparison (40–41 benign per fold)')
    save(fig, '11_training_cv_folds', 'Original versus previously tuned XGBoost by training-only CV fold; folds share captures.', ['training_cv_original_vs_previous/metrics.json'])

    shift=load('score_shift_validation/validation_diagnostic.json'); runs=shift['validation']
    fig, ax=plt.subplots(figsize=(10,5))
    names=list(runs); metrics=['macro_f1_all_manifest_classes','accuracy','benign_as_attack_false_positive_rate']
    for i,(metric,label) in enumerate(zip(metrics,['Macro-F1','Accuracy','Benign FPR'])):
        ax.bar(np.arange(len(names))+(i-1)*.25,[100*runs[n][metric] for n in names],width=.25,label=label,color=COLORS[i])
    ax.set_xticks(np.arange(len(names)), [n.replace('_',' ').title() for n in names], rotation=15, ha='right')
    ax.set_ylim(0,105); ax.set_ylabel('Percent'); ax.legend(); ax.set_title('Score-shift search on reused validation: selection and scoring use same labels')
    save(fig, '12_score_shift_validation', 'Validation-only decision-score multiplier diagnostic; not a separate test or a calibrated probability.', ['score_shift_validation/validation_diagnostic.json'])

    expanded=load('xgb_expanded/metrics.json'); etrials=expanded['trials']
    labels=['Original']+[f'Trial {t["trial"]}' for t in etrials]
    vals=[expanded['baseline_validation']['macro_f1_all_manifest_classes']]+[t['validation']['macro_f1_all_manifest_classes'] for t in etrials]
    fig, ax=plt.subplots(figsize=(10,5)); bars=ax.bar(np.arange(len(vals)),np.array(vals)*100,
        color=[COLORS[1] if j==expanded['selected_trial'] else COLORS[0] for j in range(len(vals))])
    annotate(ax,bars)
    ax.set_xticks(np.arange(len(vals)),labels,rotation=30,ha='right'); ax.set_ylim(0,115); ax.set_ylabel('Validation macro-F1 (%)')
    ax.set_title('Expanded training: six trials vs original (46,145 vs 9,803 training rows)')
    save(fig, '13_expanded_validation_trials', 'All expanded XGBoost training trials vs original validation baseline; models have unequal training sizes.', ['xgb_expanded/metrics.json'])

    audit=load('xgb_expanded/independent_audit.json')
    fig, axes=plt.subplots(1,2,figsize=(13,5))
    names=['Original (9,803 rows)','Expanded selected (46,145 rows)']
    for j, key in enumerate(['original','expanded_selected']):
        result=audit['results']['test'][key]
        bars=axes[0].bar(np.arange(3)+(j-.5)*.36,[100*result[k] for k in ['accuracy','macro_f1_all_manifest_classes','benign_as_attack_false_positive_rate']], .36,label=names[j],color=COLORS[j])
        annotate(axes[0],bars)
        axes[1].bar(x+(j-.5)*.36,[100*result['per_class'][c]['recall'] for c in CLASSES],.36,label=names[j],color=COLORS[j])
    axes[0].set_xticks(np.arange(3), ['Accuracy','Macro-F1','Benign FPR']); axes[0].set_title('Aggregate metrics')
    axes[1].set_xticks(x, CLASSES, rotation=30,ha='right'); axes[1].set_title('Per-class recall')
    for ax in axes: ax.set_ylim(0,105); ax.set_ylabel('Percent'); ax.legend(fontsize=8)
    axes[0].set_ylim(0,115)
    fig.suptitle('Previously inspected test: unequal training sizes; benign n=68 (FPR 6/68 for both)')
    save(fig, '14_expanded_test_comparison', 'Original versus expanded selected model, aggregate test metrics and per-class recall; test previously inspected.', ['xgb_expanded/independent_audit.json'])

    result=audit['results']['test']['expanded_selected']; cm=np.array(result['confusion_matrix']); per=result['per_class']
    fig, axes=plt.subplots(1,2,figsize=(13,5.3)); im=axes[0].imshow(cm,cmap='Blues');fig.colorbar(im,ax=axes[0],fraction=.047,label='Flows')
    axes[0].set_xticks(x,CLASSES,rotation=45,ha='right');axes[0].set_yticks(x,CLASSES);axes[0].set_xlabel('Predicted class');axes[0].set_ylabel('Candidate label')
    for r in range(5):
        for c in range(5): axes[0].text(c,r,str(cm[r,c]),ha='center',va='center',color='white' if cm[r,c]>cm.max()/2 else 'black')
    for j,metric in enumerate(['precision','recall','f1']):
        axes[1].bar(x+(j-1)*.25,[100*per[c][metric] for c in CLASSES],.25,label=metric.upper(),color=COLORS[j])
    axes[1].set_xticks(x,CLASSES,rotation=35,ha='right');axes[1].set_ylim(0,105);axes[1].set_ylabel('Percent');axes[1].legend()
    axes[0].set_title('Confusion matrix: counts');axes[1].set_title('Per-class precision, recall and F1')
    fig.suptitle('Expanded selected XGBoost — previously inspected test; benign n=68')
    save(fig, '15_expanded_model_test', 'Selected expanded model test confusion matrix and per-class statistics.', ['xgb_expanded/independent_audit.json'])

    for i, (key, label) in enumerate([
        ('xgboost__sqrt_balanced', 'XGBoost square-root weighted'),
        ('xgboost__balanced', 'XGBoost balanced'),
        ('random_forest__sqrt_balanced', 'Random Forest square-root weighted'),
        ('random_forest__balanced', 'Random Forest balanced'),
    ], 18):
        result=models[key]['test']; cm=np.array(result['confusion_matrix']); per=result['per_class']
        fig,axes=plt.subplots(1,2,figsize=(13,5.3)); im=axes[0].imshow(cm,cmap='Blues')
        fig.colorbar(im,ax=axes[0],fraction=.047,label='Flows')
        axes[0].set_xticks(x,CLASSES,rotation=45,ha='right'); axes[0].set_yticks(x,CLASSES)
        axes[0].set_xlabel('Predicted class'); axes[0].set_ylabel('Candidate label')
        for r in range(5):
            for c in range(5):
                axes[0].text(c,r,str(cm[r,c]),ha='center',va='center',color='white' if cm[r,c]>cm.max()/2 else 'black')
        for j,metric in enumerate(['precision','recall','f1']):
            axes[1].bar(x+(j-1)*.25,[100*per[c][metric] for c in CLASSES],.25,label=metric.upper(),color=COLORS[j])
        axes[1].set_xticks(x,CLASSES,rotation=35,ha='right'); axes[1].set_ylim(0,105)
        axes[1].set_ylabel('Percent'); axes[1].legend()
        axes[0].set_title('Confusion matrix: counts'); axes[1].set_title('Per-class precision, recall and F1')
        fig.suptitle(f'{label} — previously inspected test; benign n=68')
        save(fig,f'{i:02d}_{key}_test',f'{label}: test confusion matrix and per-class precision, recall and F1.', ['model_results/metrics.json'])

    follow_test=load('xgb_followup/test_metrics.json')['results']['test']
    round2val=load('xgb_followup_round2/validation_diagnostic.json')
    fig,axes=plt.subplots(1,2,figsize=(12,5))
    for ax,results,title in [(axes[0],follow_test,'Eight-trial follow-up: inspected test'),
                             (axes[1],round2val,'Round-two CV choice: reused validation')]:
        for j,key in enumerate(['original','selected']):
            r=results[key]
            vals=[100*r[k] for k in ['accuracy','macro_f1_all_manifest_classes','benign_as_attack_false_positive_rate']]
            bars=ax.bar(np.arange(3)+(j-.5)*.35,vals,.35,label=key.title(),color=COLORS[j])
            annotate(ax,bars)
        ax.set_xticks(np.arange(3),['Accuracy','Macro-F1','Benign FPR']); ax.set_ylim(0,115)
        ax.set_ylabel('Percent (benign n=68)'); ax.set_title(title); ax.legend()
    fig.suptitle('Separate XGBoost follow-ups: do not combine selection and split protocols')
    save(fig,'22_followup_diagnostics','Previously inspected test for the first follow-up and reused validation for the separate round-two CV selection.', ['xgb_followup/test_metrics.json','xgb_followup_round2/validation_diagnostic.json'])

    grid=pd.read_csv(DATA/'score_shift_validation/validation_grid.csv')
    fig,ax=plt.subplots(figsize=(10,5))
    for flag,label,color in [(False,'Ineligible',COLORS[0]),(True,'Eligible',COLORS[1])]:
        ax.hist(grid.loc[grid.eligible==flag,'macro_f1']*100,bins=np.linspace(80,101,43),alpha=.65,label=label,color=color)
    ax.set_xlabel('Reused validation macro-F1 (%)'); ax.set_ylabel('Number of score multipliers')
    ax.set_title('2,401 score-shift trials on selection data (not calibrated probabilities)');ax.legend()
    save(fig,'23_score_shift_search','Distribution of all score-shift trial macro-F1 scores; selection and scoring reuse validation labels.', ['score_shift_validation/validation_grid.csv'])

    # These figures are actual TreeSHAP output created and hash-checked separately by the notebook.
    for stem, source, description in [('16_shap_global','global_feature_importance','Mean absolute TreeSHAP contributions for 1,024 validation flows.'),
                                     ('17_shap_local','local_first_flow','TreeSHAP contributions for the predicted class of one validation flow.')]:
        for ext in ('png','svg'): shutil.copy2(DATA/'xgb_expanded_shap'/f'{source}.{ext}', OUT/f'{stem}.{ext}')
        manifest.append({'figure':stem,'description':description,'sources':['xgb_expanded_shap/shap_metadata.json','xgb_expanded_shap/shap_values.npz'], 'png':stem+'.png','svg':stem+'.svg'})
    manifest.sort(key=lambda item: item['figure'])
    (OUT/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest

if __name__ == '__main__':
    print(f'Generated {len(create_figures())} figure sets in {OUT}')
