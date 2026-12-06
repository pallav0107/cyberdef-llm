import json
from fractions import Fraction
import numpy as np
cases=json.load(open("results/k8/x1_adv_cases.json"))["cases"]
by={}
for c in cases: by.setdefault(c["pair"],[]).append(c)
keep=[c for p,cs in by.items() if not any(x.get("desc_quotes_fix") or x.get("desc_empty") for x in cs) for c in cs]
print("non-excluded pairs",len(keep)//2)
ids=[c["id"] for c in keep]; y=np.array([1 if c["label"]=="VULNERABLE" else 0 for c in keep])
def pv(path):
    d={x["id"]:float(x["p_vuln"]) for x in json.load(open(path))["per_case"]}; return np.array([d[i] for i in ids])
def auc(p):
    pos,neg=p[y==1],p[y==0]; w=sum(2*int((a>neg).sum())+int((a==neg).sum()) for a in pos); return Fraction(w,2*len(pos)*len(neg))
b=auc(pv("results/ci_ev_qwen3.8-27b_x1advown.json"))
s=[auc(pv(f"results/ci_ev_adv_sft_s{k}_r8a3own.json")) for k in range(3)]
m=sum(s)/3
print("BASE",round(float(b),4),"TUNED seeds",[round(float(x),4) for x in s],"mean",round(float(m),4),"diff",round(float(m-b),4))
