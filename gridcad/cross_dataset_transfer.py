#!/usr/bin/env python3
"""Cross-protocol transfer: train a binary (normal vs attack) detector on one SCADA dataset and
test on another, using shared identity-free CICFlowMeter feature columns. Tests whether the
attack-vs-normal flow signature learned on DNP3 generalizes to IEC-104 (CIRCE real substation)
and vice versa."""
import glob,os,re,json,numpy as np,pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score,recall_score
from sklearn.model_selection import train_test_split
IDENT={'Src Port','Dst Port','Protocol'}; DROP={'','Unnamed: 0','Flow ID','Src IP','Dst IP','Timestamp','Label','__y'}
def clean(df):
    df.columns=[c.strip() for c in df.columns]
    num=df.drop(columns=[c for c in df.columns if c in DROP or c in IDENT],errors='ignore').apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan).fillna(0.0)
    return num
def load_dnp3():
    T=os.path.expanduser('~/ithaca/extracted')
    cs=glob.glob(T+'/**/CICFlowMeter/CICFlowMeter_*_Balanced.csv',recursive=True)
    df=pd.concat([pd.read_csv(c,low_memory=False) for c in cs],ignore_index=True); df.columns=[c.strip() for c in df.columns]
    y=df['Label'].astype(str).str.strip(); yb=(~y.str.upper().isin(['NORMAL','BENIGN'])).astype(int).values
    return clean(df),yb
def load_circe(K=3000):
    B=os.path.expanduser('~/circe/proc104/processed/iec104'); frames=[]
    files=[('NORMAL',B+'/attack-free-data/capture104-attackfree.csv')]+[('ATK',f) for f in sorted(glob.glob(B+'/attack-data/*.csv'))]
    for fam,f in files:
        d=pd.read_csv(f,low_memory=False); d.columns=[c.strip() for c in d.columns]
        if len(d)>K: d=d.sample(n=K,random_state=0)
        d['__y']=fam; frames.append(d)
    df=pd.concat(frames,ignore_index=True)
    yb=(df['__y'].values!='NORMAL').astype(int)
    return clean(df),yb
dnpX,dnpY=load_dnp3(); cirX,cirY=load_circe()
shared=[c for c in dnpX.columns if c in set(cirX.columns)]
print('shared behavioural features:',len(shared))
def fit_eval(trX,trY,teX,teY):
    m=RandomForestClassifier(n_estimators=300,random_state=0,n_jobs=-1).fit(trX,trY); p=m.predict(teX)
    return dict(acc=round(accuracy_score(teY,p),4),attack_recall=round(recall_score(teY,p,pos_label=1,zero_division=0),4),normal_recall=round(recall_score(teY,p,pos_label=0,zero_division=0),4))
Xd=dnpX[shared].values; Xc=cirX[shared].values
out={'shared_features':len(shared),'base_rate_attack':{'dnp3':round(float(dnpY.mean()),4),'circe_iec104':round(float(cirY.mean()),4)}}
for nm,X,Y in [('dnp3',Xd,dnpY),('circe_iec104',Xc,cirY)]:
    a,b=train_test_split(np.arange(len(Y)),test_size=0.3,random_state=0,stratify=Y)
    out['indomain_'+nm]=fit_eval(X[a],Y[a],X[b],Y[b])
out['transfer_dnp3_to_circe']=fit_eval(Xd,dnpY,Xc,cirY)
out['transfer_circe_to_dnp3']=fit_eval(Xc,cirY,Xd,dnpY)
json.dump(out,open(os.path.expanduser('~/dsdn-smartgrid/results/cross_dataset_transfer_summary.json'),'w'),indent=2)
for k,v in out.items(): print(k,v)
