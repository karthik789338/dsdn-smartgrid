#!/usr/bin/env python3
"""GridCAD detector on the ITHACA IEC 60870-5-104 Intrusion Detection Dataset (Zenodo 7108614).
Same pipeline as ithaca_detector.py (DNP3): CICFlowMeter balanced CSVs, RF + MLP, honest-split
robustness (identity-free, temporal, leave-one-family-out). Uses the 120s flow-timeout CIC files
(tests_cic_120) to match the DNP3 run. Download Balanced_IEC104_Train_Test_CSV_Files.7z from
https://zenodo.org/records/7108614 and extract."""
import json, glob, os
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import train_test_split
D=os.path.expanduser('~/iec104/extracted')
tr=glob.glob(D+'/**/tests_cic_120/iec104_CICFLOWMETER_train_final.csv',recursive=True)[0]
te=glob.glob(D+'/**/tests_cic_120/iec104_CICFLOWMETER_test_final.csv',recursive=True)[0]
df=pd.concat([pd.read_csv(tr,low_memory=False),pd.read_csv(te,low_memory=False)],ignore_index=True)
df.columns=[c.strip() for c in df.columns]
y=np.array([str(v).strip() for v in df['Label'].values])
labels=sorted(set(y)); NORMAL=[l for l in labels if l.upper() in ('NORMAL','BENIGN')][0]
has_ts='Timestamp' in df.columns
ts=pd.to_datetime(df['Timestamp'],errors='coerce') if has_ts else pd.Series(np.arange(len(df)))
drop={'','Unnamed: 0','Flow ID','Src IP','Dst IP','Timestamp','Label'}; ident={'Src Port','Dst Port','Protocol'}
num=df.drop(columns=[c for c in df.columns if c in drop],errors='ignore').apply(pd.to_numeric,errors='coerce')
num=num.replace([np.inf,-np.inf],np.nan).fillna(0.0)
feat_all=list(num.columns); feat_behav=[c for c in feat_all if c not in ident]
Xa=num[feat_all].values.astype(float); Xb=num[feat_behav].values.astype(float)
ybin=np.array([0 if str(v).strip().upper()==NORMAL.upper() else 1 for v in y])
n=len(y); idx=np.arange(n)
rtr,rte=train_test_split(idx,test_size=0.3,random_state=0,stratify=y)
order=np.argsort(ts.values); k=int(0.7*n); ttr,tte=order[:k],order[k:]
FP=lambda m,X,a,b,yy:(m.fit(X[a],yy[a]),m.predict(X[b]))[1]
rf=lambda:RandomForestClassifier(n_estimators=300,max_depth=None,random_state=0,n_jobs=-1)
mlp=lambda:make_pipeline(StandardScaler(),MLPClassifier(hidden_layer_sizes=(90,)*10,activation='relu',solver='adam',batch_size=32,early_stopping=True,n_iter_no_change=5,max_iter=300,random_state=0))
out={'dataset':'ITHACA IEC 60870-5-104 Intrusion Detection Dataset (Zenodo 7108614, CICFlowMeter balanced, 120s timeout)','classes':labels,'n':int(n),'n_features_all':len(feat_all),'n_features_behavioural':len(feat_behav),'temporal_split_uses_timestamp':bool(has_ts),'results':{}}
for name,mk in [('rf',rf),('mlp',mlp)]:
    pA=FP(mk(),Xa,rtr,rte,y); aA=accuracy_score(y[rte],pA); fA=f1_score(y[rte],pA,average='macro')
    pB=FP(mk(),Xb,rtr,rte,y); aB=accuracy_score(y[rte],pB); fB=f1_score(y[rte],pB,average='macro')
    pT=FP(mk(),Xb,ttr,tte,ybin); aT=accuracy_score(ybin[tte],pT); rT=recall_score(ybin[tte],pT,pos_label=1,zero_division=0)
    lofo={}
    for fam in labels:
        if fam==NORMAL: continue
        teI=np.where(y==fam)[0]; trI=np.where(y!=fam)[0]
        pred=FP(mk(),Xb,trI,teI,ybin); lofo[fam]=round(float((pred==1).mean()),4)
    out['results'][name]={'multiclass_all_random':{'acc':round(aA,4),'macro_f1':round(fA,4)},'multiclass_behavioural_random':{'acc':round(aB,4),'macro_f1':round(fB,4)},'leakage_inflation_acc':round(aA-aB,4),'binary_temporal':{'acc':round(aT,4),'attack_recall':round(rT,4),'note':'IEC104 attacks are time-blocked; a time-ordered split also shifts attack classes'},'leave_one_family_out_detection':lofo,'lofo_mean_detection':round(float(np.mean(list(lofo.values()))),4)}
json.dump(out,open(os.path.expanduser('~/dsdn-smartgrid/results/iec104_detector_summary.json'),'w'),indent=2)
print('classes',len(labels),'nfeat_all',len(feat_all),'nfeat_behav',len(feat_behav),'n',n,'ts',has_ts)
for nm,r in out['results'].items():
    print(nm,'| all_rand',r['multiclass_all_random']['acc'],'| behav_rand',r['multiclass_behavioural_random']['acc'],'| leak',r['leakage_inflation_acc'],'| temporal_bin',r['binary_temporal']['acc'],'| lofo',r['lofo_mean_detection'])
