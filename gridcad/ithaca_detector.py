#!/usr/bin/env python3
"""GridCAD detector on the ITHACA DNP3 Intrusion Detection Dataset (Zenodo 7348493).
Reproduces the headline multiclass detection on the CICFlowMeter balanced CSVs and runs
the honest-split robustness study (identity-free, temporal, leave-one-family-out) with RF
and MLP. Download the 7z from https://zenodo.org/records/7348493 and extract
Training_Testing_Balanced_CSV_Files/CICFlowMeter/*.csv."""
import json, glob, os
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import train_test_split
CIC = glob.glob(os.path.expanduser('~/ithaca/extracted')+'/**/CICFlowMeter', recursive=True)[0]
df = pd.concat([pd.read_csv(CIC+'/CICFlowMeter_Training_Balanced.csv', low_memory=False),
                pd.read_csv(CIC+'/CICFlowMeter_Testing_Balanced.csv', low_memory=False)], ignore_index=True)
df.columns=[c.strip() for c in df.columns]
y = np.array([str(v).strip() for v in df['Label'].values])
labels = sorted(set(y)); NORMAL=[l for l in labels if l.upper() in ('NORMAL','BENIGN')][0]
ts = pd.to_datetime(df['Timestamp'], errors='coerce')
drop={'','Unnamed: 0','Flow ID','Src IP','Dst IP','Timestamp','Label'}; ident={'Src Port','Dst Port','Protocol'}
num = df.drop(columns=[c for c in df.columns if c in drop], errors='ignore').apply(pd.to_numeric, errors='coerce')
num = num.replace([np.inf,-np.inf], np.nan).fillna(0.0)
feat_all=list(num.columns); feat_behav=[c for c in feat_all if c not in ident]
Xa=num[feat_all].values.astype(float); Xb=num[feat_behav].values.astype(float)
ybin=np.array([0 if str(v).strip().upper()==NORMAL.upper() else 1 for v in y])
n=len(y); idx=np.arange(n)
rtr,rte=train_test_split(idx,test_size=0.3,random_state=0,stratify=y)
order=np.argsort(ts.values); k=int(0.7*n); ttr,tte=order[:k],order[k:]
FP=lambda m,X,tr,te,yy:(m.fit(X[tr],yy[tr]),m.predict(X[te]))[1]
rf=lambda:RandomForestClassifier(n_estimators=300,max_depth=None,random_state=0,n_jobs=-1)
mlp=lambda:make_pipeline(StandardScaler(),MLPClassifier(hidden_layer_sizes=(90,)*10,activation='relu',solver='adam',batch_size=32,early_stopping=True,n_iter_no_change=5,max_iter=300,random_state=0))
out={'dataset':'ITHACA DNP3 Intrusion Detection Dataset (Zenodo 7348493, CICFlowMeter balanced)','classes':labels,'n':int(n),'n_features_all':len(feat_all),'n_features_behavioural':len(feat_behav),'results':{}}
for name,mk in [('rf',rf),('mlp',mlp)]:
    pA=FP(mk(),Xa,rtr,rte,y); aA=accuracy_score(y[rte],pA); fA=f1_score(y[rte],pA,average='macro')
    pB=FP(mk(),Xb,rtr,rte,y); aB=accuracy_score(y[rte],pB); fB=f1_score(y[rte],pB,average='macro')
    pT=FP(mk(),Xb,ttr,tte,ybin); aT=accuracy_score(ybin[tte],pT); rT=recall_score(ybin[tte],pT,pos_label=1,zero_division=0)
    lofo={}
    for fam in labels:
        if fam==NORMAL: continue
        teI=np.where(y==fam)[0]; trI=np.where(y!=fam)[0]
        pred=FP(mk(),Xb,trI,teI,ybin); lofo[fam]=round(float((pred==1).mean()),4)
    out['results'][name]={'multiclass_all_random':{'acc':round(aA,4),'macro_f1':round(fA,4)},
      'multiclass_behavioural_random':{'acc':round(aB,4),'macro_f1':round(fB,4)},
      'leakage_inflation_acc':round(aA-aB,4),
      'binary_temporal':{'acc':round(aT,4),'attack_recall':round(rT,4),'note':'attacks are time-blocked in ITHACA, so a time-ordered split also shifts attack classes'},
      'leave_one_family_out_detection':lofo,'lofo_mean_detection':round(float(np.mean(list(lofo.values()))),4)}
json.dump(out,open('results/ithaca_detector_summary.json','w'),indent=2)
print('classes',len(labels),'nfeat_all',len(feat_all),'nfeat_behav',len(feat_behav),'n',n)
for nm,r in out['results'].items():
    print(nm,'| all_rand',r['multiclass_all_random']['acc'],'| behav_rand',r['multiclass_behavioural_random']['acc'],'| leak',r['leakage_inflation_acc'],'| temporal_bin',r['binary_temporal']['acc'],'| lofo',r['lofo_mean_detection'])
