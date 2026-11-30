import zipfile
import numpy as np
import pandas as pd
import pytest
pytest.importorskip('torch')
from research.audit_development import audit
from research.external_tii import ALIASES, sample_zip, binary_counts
from research.training_experiment import FEATURES


def test_mapping_coverage_and_label_validation(tmp_path):
    assert list(ALIASES)==FEATURES
    rows=[]
    for label in ['Benign','Malicious']:
        r=dict.fromkeys(ALIASES.values(),2.0);r.update({'Label':label,'Traffic Type':'example','Traffic Subtype':'example'});rows.append(r)
    path=tmp_path/'tiny.zip'
    with zipfile.ZipFile(path,'w') as z:z.writestr('data.csv',pd.DataFrame(rows).to_csv(index=False))
    result,counts=sample_zip(path,10,11)
    assert len(result)==2 and set(result.target)=={0,1}
    assert counts['population_labels']=={'Benign':1,'Malicious':1}
    rows[0]['Label']='unknown'
    with zipfile.ZipFile(path,'w') as z:z.writestr('data.csv',pd.DataFrame(rows).to_csv(index=False))
    with pytest.raises(ValueError,match='Unknown TII labels'):sample_zip(path,10,11)


def test_audit_opposite_labels_and_binary_metrics():
    feature1=dict.fromkeys(FEATURES,1.)
    feature2=dict.fromkeys(FEATURES,2.)
    train=pd.DataFrame([{**feature1,'target':0,'capture':'a'}])
    val=pd.DataFrame([{**feature1,'target':1,'capture':'b'},{**feature2,'target':1,'capture':'b'}])
    result=audit(train,val)
    assert result['evaluation_rows_matching_train_features']==1
    assert result['evaluation_rows_with_opposite_train_label']==1
    assert binary_counts([0,0,1],[0,1,1])['confusion_matrix']==[[1,1],[0,1]]


def test_posthoc_stratified_sample_represents_each_label(tmp_path):
    from research.external_tii_diagnostic import stratified_sample
    rows=[]
    for label in ['Benign']*3+['Malicious']*40:
        r=dict.fromkeys(ALIASES.values(),1.0)
        r.update({'Label':label,'Traffic Type':'x','Traffic Subtype':'y'});rows.append(r)
    path=tmp_path/'tiny.zip'
    with zipfile.ZipFile(path,'w') as archive:archive.writestr('data.csv',pd.DataFrame(rows).to_csv(index=False))
    frame,counts,_=stratified_sample(path,{'Benign':10,'Malicious':5},7)
    assert counts=={'Benign':3,'Malicious':40}
    assert frame.Label.value_counts().to_dict()=={'Malicious':5,'Benign':3}
