"""In-memory flow-score microbenchmark, not a PCAP or end-to-end benchmark."""
import argparse,hashlib,json,platform,sys,time
from pathlib import Path
import joblib,numpy as np,pandas as pd
sys.path.insert(0,str(Path(__file__).resolve().parent))
from locked_blend_model import RUN,predict

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True);a=p.parse_args();out=Path(a.output)
 if out.exists():raise FileExistsError(out)
 model_path=RUN.parent/'locked_blend_7p5/model.joblib';manifest=json.loads((model_path.parent/'manifest.json').read_text());digest=hashlib.sha256(model_path.read_bytes()).hexdigest()
 if digest!=manifest['model_sha256']:raise ValueError('Frozen model hash mismatch')
 t=time.perf_counter();artifact=joblib.load(model_path);load=time.perf_counter()-t;frame=pd.read_pickle(RUN/'validation.pkl');runs={}
 for n in [1,100,3000]:
  x=frame.iloc[:n];predict(artifact,x);times=[]
  for _ in range(7):
   start=time.perf_counter();score,flags=predict(artifact,x);times.append(time.perf_counter()-start)
  runs[str(n)]={'median_seconds':float(np.median(times)),'min_seconds':min(times),'max_seconds':max(times),'repetitions':len(times),'alerts':int(flags.sum())}
 result={'scope':'Local CPU in-memory score-only microbenchmark on previously prepared 23-feature validation rows. Excludes PCAP parsing, evidence hashing, CICFlowMeter, desktop model, SHAP, I/O and setup. No deployment performance guarantee.','model_sha256':digest,'model_load_seconds':load,'platform':platform.platform(),'processor':platform.processor(),'results':runs}
 out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
