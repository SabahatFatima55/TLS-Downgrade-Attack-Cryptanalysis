"""
RULE-BASED IDS vs ML-BASED IDS — COMPARISON
=============================================
Demonstrates why ML outperforms simple rules.
This is the academic section examiners love.
"""
import pandas as pd
import numpy as np
import pickle
import json
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, confusion_matrix)

project_dir = os.path.expanduser("~/tls_project")

print("=" * 65)
print("  RULE-BASED IDS vs ML-BASED IDS — COMPARATIVE ANALYSIS")
print("=" * 65)

# Load dataset
df = pd.read_csv(os.path.join(project_dir,"tls_dataset.csv"))
y_true = df["label"].values

# ── RULE-BASED IDS ─────────────────────────────────────────
def rule_based_ids(row):
    """
    Traditional signature/rule-based IDS logic.
    Returns 1 (attack) or 0 (normal).
    Rules mimic what Snort/Suricata do for TLS.
    """
    score = 0
    # Rule 1: Weak TLS version
    if row["is_weak_version"] == 1:          score += 3
    # Rule 2: Very few cipher suites (attacker strips options)
    if row["num_cipher_suites"] <= 4:        score += 2
    # Rule 3: No SNI (attackers often omit)
    if row["has_sni_extension"] == 0:        score += 2
    # Rule 4: Low entropy (weak/predictable encryption)
    if row["entropy_score"] < 2.0:           score += 3
    # Rule 5: Client proposes weak version
    if row["client_proposes_weak"] == 1:     score += 2
    # Rule 6: Renegotiation (used in POODLE/BEAST)
    if row["renegotiation_flag"] == 1:       score += 1
    # Rule 7: Multiple alerts in handshake
    if row["alert_count"] >= 2:              score += 2
    # Threshold: flag as attack if score >= 4
    return 1 if score >= 4 else 0

print("[*] Running Rule-Based IDS on dataset...")
y_rule = df.apply(rule_based_ids, axis=1).values

rule_acc  = accuracy_score(y_true, y_rule)
rule_prec = precision_score(y_true, y_rule, zero_division=0)
rule_rec  = recall_score(y_true, y_rule, zero_division=0)
rule_f1   = f1_score(y_true, y_rule, zero_division=0)
rule_fp   = int(((y_rule==1)&(y_true==0)).sum())
rule_fn   = int(((y_rule==0)&(y_true==1)).sum())

print(f"  Rule-Based → Accuracy:{rule_acc*100:.2f}%  "
      f"Precision:{rule_prec*100:.2f}%  Recall:{rule_rec*100:.2f}%  "
      f"F1:{rule_f1*100:.2f}%")
print(f"  False Positives: {rule_fp}  |  False Negatives: {rule_fn}")

# ── ML-BASED IDS ───────────────────────────────────────────
mp = os.path.join(project_dir,"rf_model.pkl")
if not os.path.exists(mp):
    print("[!] rf_model.pkl missing — run train_model.py first"); exit(1)

data         = pickle.load(open(mp,"rb"))
rf           = data["model"]
feature_cols = data["feature_cols"]

# Only use features that exist in dataset
avail_cols = [c for c in feature_cols if c in df.columns]
X          = df[avail_cols]
y_ml       = rf.predict(X)

# Risk scores (0–100)
risk_scores = (rf.predict_proba(X)[:,1] * 100).round(1)

ml_acc  = accuracy_score(y_true, y_ml)
ml_prec = precision_score(y_true, y_ml, zero_division=0)
ml_rec  = recall_score(y_true, y_ml, zero_division=0)
ml_f1   = f1_score(y_true, y_ml, zero_division=0)
ml_fp   = int(((y_ml==1)&(y_true==0)).sum())
ml_fn   = int(((y_ml==0)&(y_true==1)).sum())

print(f"  ML-Based    → Accuracy:{ml_acc*100:.2f}%  "
      f"Precision:{ml_prec*100:.2f}%  Recall:{ml_rec*100:.2f}%  "
      f"F1:{ml_f1*100:.2f}%")
print(f"  False Positives: {ml_fp}  |  False Negatives: {ml_fn}")

# ── DOWNGRADE-DANCE edge case analysis ─────────────────────
if "attack_type" in df.columns:
    print("\n[+] Downgrade-Dance (hardest attack — overlaps normal):")
    dd = df[df["attack_type"]==3]
    if len(dd):
        dd_X    = dd[avail_cols]
        dd_rule = dd.apply(rule_based_ids, axis=1)
        dd_ml   = rf.predict(dd_X)
        print(f"    Rule-Based detected: {dd_rule.sum()}/{len(dd)} "
              f"({dd_rule.mean()*100:.1f}%)")
        print(f"    ML detected        : {(dd_ml==1).sum()}/{len(dd)} "
              f"({(dd_ml==1).mean()*100:.1f}%)")

print(f"\n{'='*65}")
print(f"  {'Metric':<18} {'Rule-Based':>12} {'ML (RF)':>12} {'Improvement':>14}")
print(f"  {'-'*56}")
for name, rv, mv in [
    ("Accuracy (%)",   rule_acc*100,  ml_acc*100),
    ("Precision (%)",  rule_prec*100, ml_prec*100),
    ("Recall (%)",     rule_rec*100,  ml_rec*100),
    ("F1-Score (%)",   rule_f1*100,   ml_f1*100),
    ("False Positives",rule_fp,       ml_fp),
    ("False Negatives",rule_fn,       ml_fn),
]:
    diff = mv - rv
    sign = "+" if diff>=0 else ""
    print(f"  {name:<18} {rv:>12.1f} {mv:>12.1f} {sign+str(round(diff,1)):>14}")
print(f"{'='*65}")

# Save comparison JSON
comp = {
    "rule_based": {"accuracy":round(rule_acc*100,2),"precision":round(rule_prec*100,2),
                   "recall":round(rule_rec*100,2),"f1":round(rule_f1*100,2),
                   "false_positives":rule_fp,"false_negatives":rule_fn},
    "ml_based":   {"accuracy":round(ml_acc*100,2),"precision":round(ml_prec*100,2),
                   "recall":round(ml_rec*100,2),"f1":round(ml_f1*100,2),
                   "false_positives":ml_fp,"false_negatives":ml_fn}
}
with open(os.path.join(project_dir,"ids_comparison.json"),"w") as f:
    json.dump(comp,f,indent=2)

# ── PLOT ───────────────────────────────────────────────────
plt.style.use("dark_background")
fig = plt.figure(figsize=(16,9), facecolor="#080c1a")
fig.suptitle("Rule-Based IDS vs ML-Based IDS — Comparative Analysis",
             fontsize=15, fontweight="bold", color="#00d4ff")
gs = gridspec.GridSpec(2,3, figure=fig, hspace=0.48, wspace=0.38)
BG="#0d1326"; AC="#00d4ff"; DA="#ff3355"; SU="#2ed573"; WA="#ffaa00"

def sax(ax):
    ax.set_facecolor(BG)
    ax.tick_params(colors="#8899aa",labelsize=9)
    for sp in ["top","right"]: ax.spines[sp].set_visible(False)
    for sp in ["left","bottom"]: ax.spines[sp].set_color("#1e2d4a")

# 1 Performance bars
ax1=fig.add_subplot(gs[0,0:2]); sax(ax1)
metrics=["Accuracy","Precision","Recall","F1-Score"]
rv=[rule_acc*100,rule_prec*100,rule_rec*100,rule_f1*100]
mv=[ml_acc*100,  ml_prec*100,  ml_rec*100,  ml_f1*100]
x=np.arange(4); w=0.32
b1=ax1.bar(x-w/2, rv, w, color=DA,  label="Rule-Based IDS", edgecolor="#1e2d4a",lw=0.8)
b2=ax1.bar(x+w/2, mv, w, color=SU, label="ML-Based IDS",  edgecolor="#1e2d4a",lw=0.8)
ax1.set_xticks(x); ax1.set_xticklabels(metrics)
ax1.set_ylim(50,105); ax1.set_title("Performance Comparison (%)",color=AC,pad=10)
ax1.legend(fontsize=9)
ax1.axhline(93,color=WA,linestyle="--",lw=1,label="Target 93%")
for b,v in list(zip(b1,rv))+list(zip(b2,mv)):
    ax1.text(b.get_x()+b.get_width()/2,b.get_height()+0.5,
             f"{v:.1f}",ha="center",fontsize=8,color="white")

# 2 FP/FN
ax2=fig.add_subplot(gs[0,2]); sax(ax2)
cats=["False\nPositives","False\nNegatives"]
ax2.bar(np.arange(2)-0.18,[rule_fp,rule_fn],0.32,color=DA,label="Rule-Based",edgecolor="#1e2d4a")
ax2.bar(np.arange(2)+0.18,[ml_fp,  ml_fn],  0.32,color=SU, label="ML-Based", edgecolor="#1e2d4a")
ax2.set_xticks([0,1]); ax2.set_xticklabels(cats)
ax2.set_title("Error Comparison (lower=better)",color=AC,pad=10)
ax2.legend(fontsize=8)

# 3 Risk score distribution
ax3=fig.add_subplot(gs[1,0:2]); sax(ax3)
ax3.hist(risk_scores[y_true==0], bins=50, alpha=0.7,
         color=SU, label="Normal traffic", density=True)
ax3.hist(risk_scores[y_true==1], bins=50, alpha=0.7,
         color=DA, label="Attack traffic", density=True)
ax3.axvline(50, color=WA, linestyle="--", lw=1.5, label="Decision threshold (50)")
ax3.set_title("Risk Score Distribution (ML output)",color=AC,pad=10)
ax3.set_xlabel("Risk Score (0–100)",color="#8899aa")
ax3.set_ylabel("Density",color="#8899aa"); ax3.legend(fontsize=8)

# 4 Per-attack-type detection
ax4=fig.add_subplot(gs[1,2]); sax(ax4)
if "attack_type" in df.columns:
    atype_names = {1:"POODLE",2:"BEAST",3:"Downgrade",4:"RC4",5:"FREAK"}
    atypes=[]; rule_det=[]; ml_det=[]
    for at,name in atype_names.items():
        sub=df[df["attack_type"]==at]
        if len(sub)==0: continue
        atypes.append(name)
        rule_det.append(sub.apply(rule_based_ids,axis=1).mean()*100)
        ml_det.append((rf.predict(sub[avail_cols])==1).mean()*100)
    y2=np.arange(len(atypes))
    ax4.barh(y2-0.18, rule_det, 0.32, color=DA, label="Rule-Based",edgecolor="#1e2d4a")
    ax4.barh(y2+0.18, ml_det,   0.32, color=SU,  label="ML-Based", edgecolor="#1e2d4a")
    ax4.set_yticks(y2); ax4.set_yticklabels(atypes)
    ax4.set_xlim(0,110); ax4.set_title("Detection Rate per Attack Type (%)",color=AC,pad=10)
    ax4.legend(fontsize=8)

out=os.path.join(project_dir,"ids_comparison.png")
plt.savefig(out,dpi=150,bbox_inches="tight",facecolor="#080c1a"); plt.close()
print(f"\n[+] Chart saved       : {out}")
print(f"[+] Comparison saved  : ids_comparison.json")
print("[>] Next: python3 dashboard.py")
