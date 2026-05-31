"""
REALISTIC TLS DATASET — MULTI-CLASS ATTACK LABELS
===================================================
attack_type: 0=Normal, 1=POODLE, 2=BEAST, 3=DOWNGRADE, 4=RC4_FORCE, 5=FREAK
Binary label: 0=Normal, 1=Attack
"""
import pandas as pd
import numpy as np
import os

SEED = 42
np.random.seed(SEED)
project_dir = os.path.expanduser("~/tls_project")
output_path = os.path.join(project_dir, "tls_dataset.csv")

print("=" * 60)
print("  REALISTIC TLS DATASET GENERATION — MULTI-CLASS v4")
print("=" * 60)

N = 4000   # per class
rows = []

# ── NORMAL (class 0) ──────────────────────────────────────
for _ in range(N):
    cv  = np.random.choice([0x0304,0x0303,0x0302], p=[0.78,0.17,0.05])
    rv  = np.random.choice([0x0304,0x0303],        p=[0.82,0.18])
    ent = np.clip(np.random.normal(4.2,  0.55), 1.8, 5.0)
    pkl = int(np.clip(np.random.normal(900, 280), 120,1500))
    pyl = int(np.clip(np.random.normal(500, 200),  80, 900))
    ncs = int(np.clip(np.random.normal( 22,   5),   4,  38))
    hsd = np.clip(np.random.normal( 85,  30),  20, 300)
    rows.append(dict(
        record_version=rv, client_hello_version=cv,
        packet_length=pkl, payload_length=pyl,
        is_weak_version=1 if cv<0x0303 else 0,
        is_client_hello=np.random.choice([0,1],p=[0.35,0.65]),
        client_proposes_weak=1 if cv<0x0303 else 0,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([1,0],p=[0.97,0.03]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2,3],p=[0.05,0.70,0.25]),
        session_resumption=np.random.choice([0,1],p=[0.40,0.60]),
        alert_count=np.random.choice([0,1,2],p=[0.90,0.08,0.02]),
        renegotiation_flag=np.random.choice([0,1],p=[0.97,0.03]),
        attack_type=0, label=0
    ))

# ── POODLE (class 1) — SSLv3/TLS1.0 CBC padding oracle ───
for _ in range(N):
    cv  = np.random.choice([0x0300,0x0301], p=[0.5,0.5])
    ent = np.clip(np.random.normal(1.5, 0.4), 0.3, 3.0)
    pkl = int(np.clip(np.random.normal(200, 80), 60, 600))
    ncs = int(np.clip(np.random.normal(5,   2),  1,  12))
    hsd = np.clip(np.random.normal(185, 60), 10, 500)
    rows.append(dict(
        record_version=0x0301, client_hello_version=cv,
        packet_length=pkl, payload_length=int(pkl*0.45),
        is_weak_version=1, is_client_hello=1, client_proposes_weak=1,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([0,1],p=[0.80,0.20]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2],p=[0.70,0.30]),
        session_resumption=0,
        alert_count=np.random.choice([0,1,2,3],p=[0.25,0.30,0.25,0.20]),
        renegotiation_flag=np.random.choice([0,1],p=[0.35,0.65]),
        attack_type=1, label=1
    ))

# ── BEAST (class 2) — TLS1.0 CBC IV predictable ──────────
for _ in range(N):
    ent = np.clip(np.random.normal(2.0, 0.5), 0.5, 3.5)
    pkl = int(np.clip(np.random.normal(280,100), 80, 700))
    ncs = int(np.clip(np.random.normal(7,   3),  2,  15))
    hsd = np.clip(np.random.normal(150, 50), 10, 400)
    rows.append(dict(
        record_version=0x0301, client_hello_version=0x0301,
        packet_length=pkl, payload_length=int(pkl*0.48),
        is_weak_version=1, is_client_hello=1, client_proposes_weak=1,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([0,1],p=[0.70,0.30]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2],p=[0.65,0.35]),
        session_resumption=0,
        alert_count=np.random.choice([0,1],p=[0.55,0.45]),
        renegotiation_flag=np.random.choice([0,1],p=[0.50,0.50]),
        attack_type=2, label=1
    ))

# ── DOWNGRADE DANCE (class 3) — remove TLS1.3 from hello ─
for _ in range(N):
    cv  = np.random.choice([0x0302,0x0303], p=[0.60,0.40])
    ent = np.clip(np.random.normal(3.0, 0.65), 1.5, 4.5)   # overlaps normal!
    pkl = int(np.clip(np.random.normal(600,220),120,1300))  # overlaps normal!
    ncs = int(np.clip(np.random.normal(12,   4),  3,  28))  # overlaps normal!
    hsd = np.clip(np.random.normal(110, 40), 15, 350)
    rows.append(dict(
        record_version=np.random.choice([0x0301,0x0302],p=[0.5,0.5]),
        client_hello_version=cv,
        packet_length=pkl, payload_length=int(pkl*0.50),
        is_weak_version=0 if cv>=0x0303 else 1,
        is_client_hello=1, client_proposes_weak=0 if cv>=0x0303 else 1,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([1,0],p=[0.55,0.45]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2,3],p=[0.45,0.40,0.15]),
        session_resumption=np.random.choice([0,1],p=[0.80,0.20]),
        alert_count=np.random.choice([0,1],p=[0.65,0.35]),
        renegotiation_flag=np.random.choice([0,1],p=[0.60,0.40]),
        attack_type=3, label=1
    ))

# ── RC4 FORCE (class 4) ───────────────────────────────────
for _ in range(N):
    cv  = np.random.choice([0x0302,0x0303], p=[0.70,0.30])
    ent = np.clip(np.random.normal(1.8, 0.5), 0.4, 3.2)
    pkl = int(np.clip(np.random.normal(175, 70), 60, 500))
    ncs = int(np.clip(np.random.normal(4,   1.5), 1, 10))
    hsd = np.clip(np.random.normal(95, 35), 10, 300)
    rows.append(dict(
        record_version=0x0302, client_hello_version=cv,
        packet_length=pkl, payload_length=int(pkl*0.48),
        is_weak_version=1 if cv<0x0303 else 0, is_client_hello=1,
        client_proposes_weak=1 if cv<0x0303 else 0,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([0,1],p=[0.78,0.22]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2],p=[0.75,0.25]),
        session_resumption=0, alert_count=0, renegotiation_flag=0,
        attack_type=4, label=1
    ))

# ── FREAK (class 5) — export-grade RSA forced ────────────
for _ in range(N):
    cv  = np.random.choice([0x0301,0x0302], p=[0.40,0.60])
    ent = np.clip(np.random.normal(2.2, 0.6), 0.5, 3.8)
    pkl = int(np.clip(np.random.normal(320,120), 70, 800))
    ncs = int(np.clip(np.random.normal(6,   2),  1,  12))
    hsd = np.clip(np.random.normal(200, 70), 10, 500)
    rows.append(dict(
        record_version=0x0302, client_hello_version=cv,
        packet_length=pkl, payload_length=int(pkl*0.47),
        is_weak_version=1, is_client_hello=1, client_proposes_weak=1,
        num_cipher_suites=ncs, has_sni_extension=np.random.choice([0,1],p=[0.72,0.28]),
        entropy_score=round(ent,4), handshake_duration_ms=round(hsd,2),
        cert_chain_length=np.random.choice([1,2],p=[0.60,0.40]),
        session_resumption=0,
        alert_count=np.random.choice([0,1,2],p=[0.50,0.35,0.15]),
        renegotiation_flag=np.random.choice([0,1],p=[0.50,0.50]),
        attack_type=5, label=1
    ))

df = pd.DataFrame(rows)

# Gaussian noise on numeric cols
for col in ["entropy_score","packet_length","payload_length","handshake_duration_ms","num_cipher_suites"]:
    df[col] += np.random.normal(0, df[col].std()*0.04, len(df))

# 4% label flip (realistic labeling errors)
flip = np.random.choice(df.index, size=int(0.04*len(df)), replace=False)
df.loc[flip,"label"] = 1 - df.loc[flip,"label"]

# Clamp after noise
df["entropy_score"]         = df["entropy_score"].clip(0.2,5.0).round(4)
df["packet_length"]         = df["packet_length"].clip(60,1500).astype(int)
df["payload_length"]        = df["payload_length"].clip(30,900).astype(int)
df["handshake_duration_ms"] = df["handshake_duration_ms"].clip(5,600).round(2)
df["num_cipher_suites"]     = df["num_cipher_suites"].clip(1,38).astype(int)

df = df.sample(frac=1, random_state=SEED).reset_index(drop=True)
df.to_csv(output_path, index=False)

print(f"[+] Dataset saved    : {output_path}")
print(f"[+] Total records    : {len(df)}")
print(f"[+] Normal  (type 0) : {(df.attack_type==0).sum()}")
print(f"[+] POODLE  (type 1) : {(df.attack_type==1).sum()}")
print(f"[+] BEAST   (type 2) : {(df.attack_type==2).sum()}")
print(f"[+] Downgrade(type3) : {(df.attack_type==3).sum()}")
print(f"[+] RC4Force(type 4) : {(df.attack_type==4).sum()}")
print(f"[+] FREAK   (type 5) : {(df.attack_type==5).sum()}")
print(f"\n[+] Binary label dist: Normal={(df.label==0).sum()}  Attack={(df.label==1).sum()}")
print(f"[+] Entropy overlap zone (1.8–3.0): {len(df[(df.entropy_score>=1.8)&(df.entropy_score<=3.0)])} samples")
print("\n[>] Next: python3 train_model.py")
