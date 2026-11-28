#!/usr/bin/env python3
"""Cross-protocol transfer: train a binary (normal vs attack) detector on one SCADA dataset and
test on another, using the shared identity-free CICFlowMeter feature columns. Tests whether the
attack-vs-normal flow signature learned on DNP3 generalizes to IEC-104 and vice versa."""
import glob,os,json,numpy as np,pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score,recall_score
from sklearn.model_selection import train_test_split
IDENT={'Src Port','Dst Port','Protocol'}; DROP={'','Unnamed: 0','Flow ID','Src IP','Dst IP','Timestamp','Label'}
def load(csvs):
    df=pd.concat([pd.read_csv(c,low_memory=False) for c in csvs],ignore_index=True)
    df.columns=[c.strip() for c in df.columns]
    y=df['Label'].astype(str).str.strip(); yb=(y.str.upper().ne('NORMAL')&y.str.upper().ne('BENIGN')).astype(int).values
    num=df.drop(columns=[c for c in df.columns if c in DROP or c in IDENT],errors='ignore').apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan).fillna(0.0)
    return num,yb
I=os.path.expanduser('~/iec104/extracted'); T=os.path.expanduser('~/ithaca/extracted')
dnp=load(glob.glob(T+'/**/CICFlowMeter/CICFlowMeter_*_Balanced.csv',recursive=True))
iec=load([glob.glob(I+'/**/tests_cic_120/iec104_CICFLOWMETER_train_final.csv',recursive=True)[0],glob.glob(I+'/**/tests_cic_120/iec104_CICFLOWMETER_test_final.csv',recursive=True)[0]])
shared=[c for c in dnp[0].columns if c in set(iec[0].columns)]
print('shared behavioural features:',len(shared))
def fit_eval(trX,trY,teX,teY):
    m=RandomForestClassifier(n_estimators=300,random_state=0,n_jobs=-1).fit(trX,trY); p=m.predict(teX)
    return dict(acc=round(accuracy_score(teY,p),4),attack_recall=round(recall_score(teY,p,pos_label=1,zero_division=0),4),normal_recall=round(recall_score(teY,p,pos_label=0,zero_division=0),4))
Xd=dnp[0][shared].values; Xi=iec[0][shared].values; yd=dnp[1]; yi=iec[1]
out={'shared_features':len(shared),'base_rate_attack':{'dnp3':round(float(yd.mean()),4),'iec104':round(float(yi.mean()),4)}}
# in-domain reference (random split) for each
for nm,X,Y in [('dnp3',Xd,yd),('iec104',Xi,yi)]:
    a,b=train_test_split(np.arange(len(Y)),test_size=0.3,random_state=0,stratify=Y)
    out['indomain_'+nm]=fit_eval(X[a],Y[a],X[b],Y[b])
out['transfer_dnp3_to_iec104']=fit_eval(Xd,yd,Xi,yi)
out['transfer_iec104_to_dnp3']=fit_eval(Xi,yi,Xd,yd)
json.dump(out,open(os.path.expanduser('~/dsdn-smartgrid/results/cross_dataset_transfer_summary.json'),'w'),indent=2)
for k,v in out.items():
    if isinstance(v,dict) and 'acc' in v: print(k,v)
    else: print(k,v)
