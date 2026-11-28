#!/usr/bin/env python3
"""GridCAD detector on the CIRCE real-substation IEC-104 dataset (Zenodo 15487636, processed-iec104).
Same pipeline as ithaca_detector.py. CICFlowMeter features; classes assigned from capture filenames
(attack-free + 7 attack captures). Up to K flows/class sampled for balance (the DoS capture is 128MB)."""
import json, glob, os, re
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import train_test_split
B=os.path.expanduser('~/circe/proc104/processed/iec104'); K=3000
files=[('NORMAL',B+'/attack-free-data/capture104-attackfree.csv')]
for f in sorted(glob.glob(B+'/attack-data/*.csv')):
    fam=re.sub(r'^capture104-|attack\.csv$|\.csv$','',os.path.basename(f)).upper()
    files.append((fam,f))
frames=[]
for fam,f in files:
    d=pd.read_csv(f,low_memory=False); d.columns=[c.strip() for c in d.columns]
    if len(d)>K: d=d.sample(n=K,random_state=0)
    d['__y']=fam; frames.append(d)
df=pd.concat(frames,ignore_index=True)
y=df['__y'].values; labels=sorted(set(y)); NORMAL='NORMAL'
has_ts='Timestamp' in df.columns
ts=pd.to_datetime(df['Timestamp'],errors='coerce') if has_ts else pd.Series(np.arange(len(df)))
drop={'','Unnamed: 0','Flow ID','Src IP','Dst IP','Timestamp','Label','__y'}; ident={'Src Port','Dst Port','Protocol'}
num=df.drop(columns=[c for c in df.columns if c in drop],errors='ignore').apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan).fillna(0.0)
feat_all=list(num.columns); feat_behav=[c for c in feat_all if c not in ident]
Xa=num[feat_all].values.astype(float); Xb=num[feat_behav].values.astype(float)
ybin=np.array([0 if v==NORMAL else 1 for v in y])
n=len(y); idx=np.arange(n)
rtr,rte=train_test_split(idx,test_size=0.3,random_state=0,stratify=y)
order=np.argsort(ts.values); k=int(0.7*n); ttr,tte=order[:k],order[k:]
FP=lambda m,X,a,b,yy:(m.fit(X[a],yy[a]),m.predict(X[b]))[1]
rf=lambda:RandomForestClassifier(n_estimators=300,max_depth=None,random_state=0,n_jobs=-1)
mlp=lambda:make_pipeline(StandardScaler(),MLPClassifier(hidden_layer_sizes=(90,)*10,activation='relu',solver='adam',batch_size=32,early_stopping=True,n_iter_no_change=5,max_iter=300,random_state=0))
counts={l:int((y==l).sum()) for l in labels}
out={'dataset':'CIRCE real-substation IEC-104 (Zenodo 15487636, processed-iec104, CICFlowMeter)','classes':labels,'class_counts':counts,'n':int(n),'n_features_all':len(feat_all),'n_features_behavioural':len(feat_behav),'temporal_split_uses_timestamp':bool(has_ts),'results':{}}
for name,mk in [('rf',rf),('mlp',mlp)]:
    pA=FP(mk(),Xa,rtr,rte,y); aA=accuracy_score(y[rte],pA); fA=f1_score(y[rte],pA,average='macro')
    pB=FP(mk(),Xb,rtr,rte,y); aB=accuracy_score(y[rte],pB); fB=f1_score(y[rte],pB,average='macro')
    pT=FP(mk(),Xb,ttr,tte,ybin); aT=accuracy_score(ybin[tte],pT); rT=recall_score(ybin[tte],pT,pos_label=1,zero_division=0)
    lofo={}
    for fam in labels:
        if fam==NORMAL: continue
        teI=np.where(y==fam)[0]; trI=np.where(y!=fam)[0]
        pred=FP(mk(),Xb,trI,teI,ybin); lofo[fam]=round(float((pred==1).mean()),4)
    out['results'][name]={'multiclass_all_random':{'acc':round(aA,4),'macro_f1':round(fA,4)},'multiclass_behavioural_random':{'acc':round(aB,4),'macro_f1':round(fB,4)},'leakage_inflation_acc':round(aA-aB,4),'binary_temporal':{'acc':round(aT,4),'attack_recall':round(rT,4),'note':'CIRCE attacks are separate captures; time-ordered split also shifts attack classes'},'leave_one_family_out_detection':lofo,'lofo_mean_detection':round(float(np.mean(list(lofo.values()))),4)}
json.dump(out,open(os.path.expanduser('~/dsdn-smartgrid/results/circe_detector_summary.json'),'w'),indent=2)
print('classes',len(labels),counts)
print('nfeat_all',len(feat_all),'nfeat_behav',len(feat_behav),'n',n,'ts',has_ts)
for nm,r in out['results'].items():
    print(nm,'| all_rand',r['multiclass_all_random']['acc'],'| behav_rand',r['multiclass_behavioural_random']['acc'],'| leak',r['leakage_inflation_acc'],'| temporal_bin',r['binary_temporal']['acc'],'| lofo',r['lofo_mean_detection'])
