"""Post-hoc numeric-label/category consistency audit; not ground-truth proof."""
import argparse
import json
from pathlib import Path
import zipfile
import pandas as pd
from research.external_hikari import CATEGORIES
from research.training_experiment import file_hash


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--protocol',default='research/runs/hikari_five_feature_frozen/protocol.json')
    p.add_argument('--output',default='research/runs/hikari_five_feature_frozen/label_audit.json')
    a=p.parse_args();out=Path(a.output)
    if out.exists():raise FileExistsError('Audit already exists')
    protocol=json.loads(Path(a.protocol).read_text())
    if file_hash(protocol['dataset'])!=protocol['dataset_sha256']:raise ValueError('Dataset differs from frozen source')
    with zipfile.ZipFile(protocol['dataset']) as z:
        names=[x for x in z.namelist() if x.lower().endswith('.csv') and not x.endswith('/')]
        if len(names)!=1:raise ValueError('Expected one CSV')
        with z.open(names[0]) as source:
            frame=pd.read_csv(source,usecols=['traffic_category','Label'],low_memory=False)
    normalized=frame.traffic_category.astype(str).str.lower().str.replace(r'[^a-z0-9]','',regex=True)
    mapped=normalized.map(CATEGORIES);numeric=pd.to_numeric(frame.Label,errors='coerce')
    mismatch=(mapped.isna()|numeric.isna()|(mapped!=numeric))
    table=frame.groupby(['traffic_category','Label'],dropna=False).size()
    result={'rows':len(frame),'category_label_mismatch':int(mismatch.sum()),
            'counts':[{'category':str(k[0]),'numeric_label':str(k[1]),'rows':int(v)} for k,v in table.items()],
            'limitation':'Consistency between source columns does not prove labeling is correct.'}
    out.write_text(json.dumps(result,indent=2));print('Saved label audit:',out,flush=True)
if __name__=='__main__':main()
