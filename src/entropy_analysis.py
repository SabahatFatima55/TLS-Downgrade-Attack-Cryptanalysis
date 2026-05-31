"""
CRYPTANALYSIS — ENTROPY ANALYSIS
==================================
Shows entropy distribution difference between
normal TLS 1.3 traffic and downgrade attack traffic
"""
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import os
from scipy import stats as sp_stats

project_dir = os.path.expanduser("~/tls_project")
csv_path    = os.path.join(project_dir, "tls_dataset.csv")

print("=" * 55)
print("  TLS CRYPTANALYSIS — ENTROPY REPORT")
print("=" * 55)

df = pd.read_csv(csv_path)

normal = df[df["label"] == 0]["entropy_score"].dropna()
attack = df[df["label"] == 1]["entropy_score"].dropna()

print(f"\n[+] Normal samples : {len(normal)}")
print(f"[+] Attack samples : {len(attack)}")
print(f"\n[+] Normal entropy → Mean: {normal.mean():.3f}  Std: {normal.std():.3f}  Median: {normal.median():.3f}")
print(f"[+] Attack entropy → Mean: {attack.mean():.3f}  Std: {attack.std():.3f}  Median: {attack.median():.3f}")

# KS test
ks_stat, ks_p = sp_stats.ks_2samp(normal, attack)
print(f"\n[+] KS Test: statistic={ks_stat:.4f}  p-value={ks_p:.2e}")
if ks_p < 0.05:
    print("    → Distributions are SIGNIFICANTLY DIFFERENT (p < 0.05)")
    print("    → Entropy IS a valid discriminating feature for detection")
else:
    print("    → Distributions overlap significantly")

# Overlap zone
overlap = df[
    (df["entropy_score"] >= 1.8) & (df["entropy_score"] <= 3.0)
]
print(f"\n[+] Overlap zone (1.8 – 3.0 entropy):")
print(f"    Normal in zone : {(overlap.label==0).sum()}")
print(f"    Attack in zone : {(overlap.label==1).sum()}")
print(f"    → This overlap explains why accuracy < 100% (realistic!)")

# ── PLOTS ──────────────────────────────────────────────
plt.style.use("dark_background")
fig = plt.figure(figsize=(16, 10), facecolor="#080c1a")
fig.suptitle("TLS Entropy Cryptanalysis — Attack vs Normal Traffic",
             fontsize=15, fontweight="bold", color="#00d4ff", y=0.99)

gs = gridspec.GridSpec(2, 3, figure=fig, hspace=0.50, wspace=0.42)
BG = "#0d1326"

# 1 — Entropy histogram
ax1 = fig.add_subplot(gs[0, 0:2])
ax1.set_facecolor(BG)
ax1.hist(normal, bins=60, alpha=0.70, color="#00ff88",
         label=f"Normal  (mean={normal.mean():.2f})", density=True)
ax1.hist(attack, bins=60, alpha=0.70, color="#ff2244",
         label=f"Attack  (mean={attack.mean():.2f})", density=True)
ax1.axvspan(1.8, 3.0, alpha=0.12, color="yellow", label="Overlap zone")
ax1.axvline(normal.mean(), color="#00ff88", linestyle="--", lw=1.5, alpha=0.8)
ax1.axvline(attack.mean(), color="#ff2244", linestyle="--", lw=1.5, alpha=0.8)
ax1.set_title("Entropy Score Distribution (Normal vs Attack)",
              color="#00d4ff", pad=10)
ax1.set_xlabel("Entropy Score", color="#8899aa")
ax1.set_ylabel("Density",       color="#8899aa")
ax1.tick_params(colors="#8899aa")
ax1.legend(fontsize=9)
ax1.spines[["top","right"]].set_visible(False)
ax1.spines[["left","bottom"]].set_color("#1e2d4a")

# 2 — Box plot
ax2 = fig.add_subplot(gs[0, 2])
ax2.set_facecolor(BG)
bp = ax2.boxplot(
    [normal.values, attack.values],
    labels=["Normal", "Attack"],
    patch_artist=True,
    medianprops=dict(color="white", lw=2)
)
bp["boxes"][0].set_facecolor("#00ff8840")
bp["boxes"][0].set_edgecolor("#00ff88")
bp["boxes"][1].set_facecolor("#ff224440")
bp["boxes"][1].set_edgecolor("#ff2244")
for whisker in bp["whiskers"]:
    whisker.set_color("#4a6080")
for cap in bp["caps"]:
    cap.set_color("#4a6080")
for flier in bp["fliers"]:
    flier.set(marker="o", color="#4a6080", alpha=0.3, markersize=3)
ax2.set_title("Entropy Box Plot", color="#00d4ff", pad=10)
ax2.set_ylabel("Entropy Score",   color="#8899aa")
ax2.tick_params(colors="#8899aa")
ax2.spines[["top","right"]].set_visible(False)
ax2.spines[["left","bottom"]].set_color("#1e2d4a")

# 3 — Entropy per TLS version (cipher analysis)
ax3 = fig.add_subplot(gs[1, 0:2])
ax3.set_facecolor(BG)
ver_labels = {0x0300:"SSLv3", 0x0301:"TLS 1.0", 0x0302:"TLS 1.1",
              0x0303:"TLS 1.2", 0x0304:"TLS 1.3"}
ver_data = {}
for ver, lbl in ver_labels.items():
    subset = df[df["client_hello_version"] == ver]["entropy_score"].dropna()
    if len(subset) > 20:
        ver_data[lbl] = subset.values

if ver_data:
    positions = range(len(ver_data))
    colors_v  = ["#ff2244","#ff4466","#ff8800","#ffcc00","#00ff88"]
    for i, (lbl, vals) in enumerate(ver_data.items()):
        ax3.violinplot(vals, positions=[i], showmedians=True,
                       widths=0.7)
    ax3.set_xticks(list(positions))
    ax3.set_xticklabels(list(ver_data.keys()), color="#8899aa")
    ax3.set_title("Entropy Distribution per TLS Version",
                  color="#00d4ff", pad=10)
    ax3.set_ylabel("Entropy Score", color="#8899aa")
    ax3.tick_params(colors="#8899aa")
    ax3.spines[["top","right"]].set_visible(False)
    ax3.spines[["left","bottom"]].set_color("#1e2d4a")

# 4 — Summary stats bar
ax4 = fig.add_subplot(gs[1, 2])
ax4.set_facecolor(BG)
metrics_n = [normal.mean(), normal.std(), normal.median()]
metrics_a = [attack.mean(), attack.std(), attack.median()]
x = np.arange(3)
w = 0.32
b1 = ax4.bar(x - w/2, metrics_n, w, color="#00ff88", label="Normal",
             edgecolor="#0d1326", linewidth=0.8)
b2 = ax4.bar(x + w/2, metrics_a, w, color="#ff2244", label="Attack",
             edgecolor="#0d1326", linewidth=0.8)
ax4.set_xticks(x)
ax4.set_xticklabels(["Mean", "Std Dev", "Median"], color="#8899aa")
ax4.tick_params(colors="#8899aa")
ax4.set_title("Statistical Comparison", color="#00d4ff", pad=10)
ax4.legend(fontsize=8)
ax4.spines[["top","right"]].set_visible(False)
ax4.spines[["left","bottom"]].set_color("#1e2d4a")
for bar in list(b1) + list(b2):
    ax4.text(bar.get_x() + bar.get_width()/2,
             bar.get_height() + 0.02,
             f"{bar.get_height():.2f}",
             ha="center", fontsize=8, color="white")

out_path = os.path.join(project_dir, "entropy_analysis.png")
plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#080c1a")
plt.close()
print(f"\n[+] Chart saved : {out_path}")
print("[>] Next: python3 metrics.py")
