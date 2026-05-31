"""
RANDOM FOREST TRAINING PIPELINE
================================
Uses realistic dataset — expects ~93-96% accuracy (NOT 100%)
"""
import pandas as pd
import numpy as np
import pickle
import os
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import (
    classification_report, confusion_matrix,
    roc_auc_score, roc_curve,
    accuracy_score, precision_score, recall_score, f1_score
)

SEED = 42
project_dir = os.path.expanduser("~/tls_project")
csv_path    = os.path.join(project_dir, "tls_dataset.csv")

if not os.path.exists(csv_path):
    print("[!] Dataset missing. Run: python3 generate_dataset.py")
    exit(1)

print("=" * 55)
print("  RANDOM FOREST MODEL TRAINING")
print("=" * 55)

df = pd.read_csv(csv_path)

feature_cols = [
    "record_version", "client_hello_version",
    "packet_length", "payload_length",
    "is_weak_version", "is_client_hello",
    "client_proposes_weak", "num_cipher_suites",
    "has_sni_extension", "entropy_score",
    "handshake_duration_ms", "cert_chain_length",
    "session_resumption", "alert_count", "renegotiation_flag"
]

# Verify all features exist
missing = [c for c in feature_cols if c not in df.columns]
if missing:
    print(f"[!] Missing features in dataset: {missing}")
    print(f"[!] Available: {list(df.columns)}")
    exit(1)

X = df[feature_cols]
y = df["label"]

print(f"[+] Dataset    : {len(df)} records")
print(f"[+] Features   : {len(feature_cols)}")
print(f"[+] Label dist : Normal={( y==0).sum()}  Attack={(y==1).sum()}")

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=SEED, stratify=y
)
print(f"[+] Train set  : {len(X_train)}")
print(f"[+] Test set   : {len(X_test)}")
print("\n[*] Training Random Forest (100 trees)...")

rf = RandomForestClassifier(
    n_estimators=100,
    max_depth=12,
    min_samples_split=8,
    min_samples_leaf=4,
    max_features="sqrt",
    random_state=SEED,
    n_jobs=-1
)
rf.fit(X_train, y_train)

y_pred = rf.predict(X_test)
y_prob = rf.predict_proba(X_test)[:, 1]

acc  = accuracy_score(y_test, y_pred)
auc  = roc_auc_score(y_test, y_prob)
prec = precision_score(y_test, y_pred)
rec  = recall_score(y_test, y_pred)
f1   = f1_score(y_test, y_pred)

print(f"\n{'=' * 55}")
print(f"  Accuracy  : {acc  * 100:.2f}%")
print(f"  AUC       : {auc  * 100:.2f}%")
print(f"  Precision : {prec * 100:.2f}%")
print(f"  Recall    : {rec  * 100:.2f}%")
print(f"  F1-Score  : {f1   * 100:.2f}%")
print(f"{'=' * 55}")
print("\nClassification Report:")
print(classification_report(y_test, y_pred, target_names=["Normal", "Attack"]))

cv = cross_val_score(
    rf, X, y,
    cv=StratifiedKFold(5, shuffle=True, random_state=SEED)
)
print(f"5-Fold CV: {cv.mean()*100:.2f}% (+/- {cv.std()*100:.2f}%)")

# Feature importances
fi = pd.Series(rf.feature_importances_, index=feature_cols).sort_values(ascending=False)
print("\n[+] Top 5 Important Features:")
for feat, val in fi.head(5).items():
    print(f"    {feat:<30} {val:.4f}")

stats = {
    "accuracy":  round(acc  * 100, 2),
    "auc":       round(auc  * 100, 2),
    "precision": round(prec * 100, 2),
    "recall":    round(rec  * 100, 2),
    "f1":        round(f1   * 100, 2),
    "cv_mean":   round(cv.mean() * 100, 2),
    "cv_std":    round(cv.std()  * 100, 2)
}
with open(os.path.join(project_dir, "model_stats.json"), "w") as f:
    json.dump(stats, f, indent=2)

# ── PLOTS ──────────────────────────────────────────────
plt.style.use("seaborn-v0_8-darkgrid")
fig, axes = plt.subplots(1, 3, figsize=(16, 5))
fig.suptitle("Random Forest — Model Evaluation", fontsize=14, fontweight="bold")

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
sns.heatmap(cm, annot=True, fmt="d", cmap="RdYlGn",
            xticklabels=["Normal", "Attack"],
            yticklabels=["Normal", "Attack"], ax=axes[0])
axes[0].set_title("Confusion Matrix")
axes[0].set_ylabel("Actual"); axes[0].set_xlabel("Predicted")

# ROC Curve
fpr, tpr, _ = roc_curve(y_test, y_prob)
axes[1].plot(fpr, tpr, "#00c853", lw=2, label=f"AUC = {auc:.3f}")
axes[1].plot([0, 1], [0, 1], "r--", lw=1, label="Random")
axes[1].set_title("ROC Curve")
axes[1].set_xlabel("False Positive Rate")
axes[1].set_ylabel("True Positive Rate")
axes[1].legend()

# Feature Importance (top 8)
top8 = fi.head(8)
axes[2].barh(top8.index[::-1], top8.values[::-1], color="#00b4d8")
axes[2].set_title("Feature Importance (Top 8)")
axes[2].set_xlabel("Importance Score")

plt.tight_layout()
plt.savefig(os.path.join(project_dir, "ml_results.png"), dpi=150, bbox_inches="tight")
plt.close()

# Save model
with open(os.path.join(project_dir, "rf_model.pkl"), "wb") as f:
    pickle.dump({"model": rf, "feature_cols": feature_cols, "stats": stats}, f)

print(f"\n[+] Model saved  : rf_model.pkl")
print(f"[+] Graph saved  : ml_results.png")
print(f"[+] Stats saved  : model_stats.json")
print("\n[>] Next: python3 attack_demo.py")
