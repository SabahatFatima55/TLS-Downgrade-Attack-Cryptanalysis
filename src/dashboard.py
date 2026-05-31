"""
TLS-IDS SENTINEL — SOC Dashboard v2.4.1
Sklearn warning fixed: predict uses correct feature order
"""
from flask import Flask, jsonify, render_template_string, request as req
import ssl, pickle, os, random, json, time, warnings
import numpy as np
from datetime import datetime

# ── Suppress sklearn version warnings cleanly ──────────────
warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", message=".*n_features_in_.*")
warnings.filterwarnings("ignore", message=".*Trying to unpickle.*")

project_dir = os.path.expanduser("~/tls_project")
app = Flask(__name__)

# ── Load ML model ──────────────────────────────────────────
rf_model = None; feature_cols = []; model_stats = {}; ids_comp = {}

mp = os.path.join(project_dir, "rf_model.pkl")
if os.path.exists(mp):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            d = pickle.load(open(mp, "rb"))
        rf_model     = d["model"]
        feature_cols = d["feature_cols"]
        model_stats  = d.get("stats", {})
        print(f"[+] ML model loaded — {len(feature_cols)} features")
    except Exception as e:
        print(f"[!] Model load error: {e}")
else:
    print("[!] rf_model.pkl missing — run train_model.py")

cp = os.path.join(project_dir, "ids_comparison.json")
if os.path.exists(cp):
    try:
        ids_comp = json.load(open(cp))
    except:
        pass

# ── Load pcap reader ───────────────────────────────────────
try:
    import sys
    sys.path.insert(0, project_dir)
    from pcap_reader import get_pcap_status
except:
    def get_pcap_status(d):
        return {"pcap_exists": False, "packets": 0, "weak_tls": 0,
                "captured_at": None, "recent": [], "pcap_size_kb": 0}

# ── Runtime state ──────────────────────────────────────────
conn_log      = []
blocked_count = [0]
total_risk    = [0.0]
last_attack   = [None]
attack_counts = {"poodle": 0, "beast": 0, "downgrade": 0, "rc4": 0, "freak": 0}

# ── Prediction (sklearn warning fix: always pass all features in correct order) ──
def predict(feat):
    if not rf_model:
        return 0, 50.0
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            # Always use exact feature_cols order — missing cols become 0
            vals = [float(feat.get(f, 0)) for f in feature_cols]
            arr  = np.array([vals])
            pred = int(rf_model.predict(arr)[0])
            prob = rf_model.predict_proba(arr)[0]
            risk = round(float(prob[1]) * 100, 1)
        return pred, risk
    except Exception as e:
        print(f"[!] Predict error: {e}")
        return 0, 50.0

# ── Attack scenarios ───────────────────────────────────────
SCENARIOS = {
    "poodle": {
        "ver": "TLS 1.0", "cipher": "RC4-MD5", "cve": "CVE-2014-3566",
        "feat": {
            "record_version": 0x0301, "client_hello_version": 0x0301,
            "packet_length": 185,     "payload_length": 83,
            "is_weak_version": 1,     "is_client_hello": 1,
            "client_proposes_weak": 1,"num_cipher_suites": 3,
            "has_sni_extension": 0,   "entropy_score": 1.42,
            "handshake_duration_ms": 188, "cert_chain_length": 1,
            "session_resumption": 0,  "alert_count": 2,
            "renegotiation_flag": 1
        }
    },
    "beast": {
        "ver": "TLS 1.0", "cipher": "AES128-SHA", "cve": "CVE-2011-3389",
        "feat": {
            "record_version": 0x0301, "client_hello_version": 0x0301,
            "packet_length": 265,     "payload_length": 127,
            "is_weak_version": 1,     "is_client_hello": 1,
            "client_proposes_weak": 1,"num_cipher_suites": 6,
            "has_sni_extension": 0,   "entropy_score": 1.95,
            "handshake_duration_ms": 152, "cert_chain_length": 1,
            "session_resumption": 0,  "alert_count": 1,
            "renegotiation_flag": 1
        }
    },
    "downgrade": {
        "ver": "TLS 1.2", "cipher": "AES256-SHA256", "cve": "CVE-2014-8730",
        "feat": {
            "record_version": 0x0302, "client_hello_version": 0x0303,
            "packet_length": 590,     "payload_length": 295,
            "is_weak_version": 0,     "is_client_hello": 1,
            "client_proposes_weak": 0,"num_cipher_suites": 11,
            "has_sni_extension": 1,   "entropy_score": 2.85,
            "handshake_duration_ms": 112, "cert_chain_length": 2,
            "session_resumption": 0,  "alert_count": 0,
            "renegotiation_flag": 0
        }
    },
    "rc4": {
        "ver": "TLS 1.1", "cipher": "RC4-SHA", "cve": "CVE-2013-2566",
        "feat": {
            "record_version": 0x0302, "client_hello_version": 0x0302,
            "packet_length": 172,     "payload_length": 82,
            "is_weak_version": 1,     "is_client_hello": 1,
            "client_proposes_weak": 1,"num_cipher_suites": 4,
            "has_sni_extension": 0,   "entropy_score": 1.74,
            "handshake_duration_ms": 96, "cert_chain_length": 1,
            "session_resumption": 0,  "alert_count": 0,
            "renegotiation_flag": 0
        }
    },
    "freak": {
        "ver": "TLS 1.1", "cipher": "EXP-RC4-MD5", "cve": "CVE-2015-0204",
        "feat": {
            "record_version": 0x0302, "client_hello_version": 0x0302,
            "packet_length": 315,     "payload_length": 148,
            "is_weak_version": 1,     "is_client_hello": 1,
            "client_proposes_weak": 1,"num_cipher_suites": 6,
            "has_sni_extension": 0,   "entropy_score": 2.18,
            "handshake_duration_ms": 203, "cert_chain_length": 1,
            "session_resumption": 0,  "alert_count": 1,
            "renegotiation_flag": 1
        }
    }
}

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TLS-IDS Sentinel | SOC Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600;700&family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg0:#050810;--bg1:#080d18;--bg2:#0c1220;--bg3:#101828;
  --b1:#162035;--b2:#1e2d48;--b3:#243555;
  --tx0:#e8edf5;--tx1:#8899b0;--tx2:#4a5f7a;
  --ac:#3b82f6;--ac2:#60a5fa;
  --gr:#10b981;--gr2:#34d399;
  --rd:#ef4444;--rd2:#f87171;
  --or:#f59e0b;--or2:#fbbf24;
  --pu:#8b5cf6;--pu2:#a78bfa;
  --cy:#06b6d4;--cy2:#22d3ee;
  --mono:'JetBrains Mono',monospace;
  --sans:'Inter',sans-serif;
}
body{background:var(--bg0);color:var(--tx0);font-family:var(--sans);min-height:100vh;font-size:14px;overflow-x:hidden}

/* TOPBAR */
.topbar{display:flex;align-items:center;justify-content:space-between;height:52px;
  padding:0 20px;background:var(--bg1);border-bottom:1px solid var(--b1);
  position:sticky;top:0;z-index:100}
.tb-l{display:flex;align-items:center;gap:14px}
.logo-mark{width:30px;height:30px;border-radius:7px;
  background:linear-gradient(135deg,var(--ac),var(--pu));
  display:flex;align-items:center;justify-content:center;font-size:15px}
.logo-name{font-family:var(--mono);font-size:.88rem;font-weight:700;letter-spacing:.5px}
.logo-sub{font-size:.6rem;color:var(--tx1);letter-spacing:1.5px;text-transform:uppercase}
.tb-div{width:1px;height:28px;background:var(--b2)}
.tb-bc{font-family:var(--mono);font-size:.72rem;color:var(--tx1)}
.tb-bc span{color:var(--ac2)}
.tb-r{display:flex;align-items:center;gap:12px}
.pill{display:flex;align-items:center;gap:5px;padding:4px 11px;border-radius:20px;
  font-family:var(--mono);font-size:.7rem;border:1px solid}
.pill-g{color:var(--gr);border-color:rgba(16,185,129,.3);background:rgba(16,185,129,.07)}
.pill-b{color:var(--ac2);border-color:rgba(59,130,246,.3);background:rgba(59,130,246,.07)}
.pdot{width:5px;height:5px;border-radius:50%;background:currentColor;
  animation:pd 1.3s ease-in-out infinite}
@keyframes pd{0%,100%{opacity:1}50%{opacity:.15}}
.tb-time{font-family:var(--mono);font-size:.76rem;color:var(--tx1)}
.ver-tag{font-family:var(--mono);font-size:.65rem;color:var(--tx2);
  padding:2px 7px;border:1px solid var(--b2);border-radius:4px}

/* LAYOUT */
.layout{display:grid;grid-template-columns:200px 1fr;min-height:calc(100vh - 52px)}

/* SIDEBAR */
.sb{background:var(--bg1);border-right:1px solid var(--b1);padding:16px 0}
.sb-sec{padding:0 10px;margin-bottom:20px}
.sb-lbl{font-size:.6rem;font-weight:600;letter-spacing:1.8px;text-transform:uppercase;
  color:var(--tx2);padding:0 8px;margin-bottom:7px}
.sb-it{display:flex;align-items:center;gap:9px;padding:7px 10px;border-radius:6px;
  cursor:pointer;color:var(--tx1);font-size:.8rem;transition:all .15s;
  margin-bottom:1px;border:none;background:none;width:100%;text-align:left}
.sb-it:hover{background:var(--bg2);color:var(--tx0)}
.sb-it.act{background:rgba(59,130,246,.1);color:var(--ac2);border-left:2px solid var(--ac)}
.sb-ico{font-size:13px;width:15px;text-align:center;flex-shrink:0}
.sb-bdg{margin-left:auto;font-family:var(--mono);font-size:.62rem;
  padding:1px 6px;border-radius:8px;background:rgba(239,68,68,.15);color:var(--rd2)}
.sb-line{height:1px;background:var(--b1);margin:6px 10px}

/* MAIN */
.main{padding:20px;background:var(--bg0);overflow-y:auto}

/* PAGE HDR */
.ph{display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:20px}
.ph-t{font-size:1.1rem;font-weight:600;margin-bottom:2px}
.ph-s{font-size:.75rem;color:var(--tx1)}
.ph-acts{display:flex;gap:8px}

/* BUTTONS */
.btn{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border-radius:6px;
  font-size:.78rem;font-weight:500;cursor:pointer;border:none;
  transition:all .15s;font-family:var(--sans)}
.btn-rd{background:var(--rd);color:#fff}.btn-rd:hover{background:var(--rd2)}
.btn-gr{background:var(--gr);color:#fff}.btn-gr:hover{background:var(--gr2)}
.btn-gh{background:transparent;color:var(--tx1);border:1px solid var(--b2)}
.btn-gh:hover{background:var(--bg2);color:var(--tx0)}
.btn-sm{padding:5px 11px;font-size:.73rem}

/* ALERT */
.alert{display:none;align-items:center;gap:12px;padding:11px 14px;border-radius:8px;
  margin-bottom:18px;background:rgba(239,68,68,.07);
  border:1px solid rgba(239,68,68,.25);animation:ain .3s ease}
@keyframes ain{from{opacity:0;transform:translateY(-5px)}to{opacity:1;transform:translateY(0)}}
.alert.on{display:flex}
.a-ico{font-size:16px;flex-shrink:0}
.a-bod{flex:1}
.a-t{font-weight:600;color:var(--rd2);font-size:.83rem;margin-bottom:1px}
.a-d{font-family:var(--mono);font-size:.72rem;color:var(--tx1)}
.a-cve{padding:2px 9px;border-radius:3px;font-family:var(--mono);font-size:.68rem;
  background:rgba(139,92,246,.15);color:var(--pu2)}
.a-sev{padding:2px 9px;border-radius:3px;font-size:.68rem;font-weight:700;
  background:rgba(239,68,68,.2);color:var(--rd)}

/* KPI */
.kpi-row{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:18px}
.kpi{background:var(--bg1);border:1px solid var(--b1);border-radius:9px;
  padding:14px 16px;position:relative;overflow:hidden}
.kpi::before{content:'';position:absolute;top:0;left:0;right:0;height:2px}
.kpi.kbl::before{background:var(--ac)}.kpi.krd::before{background:var(--rd)}
.kpi.kgr::before{background:var(--gr)}.kpi.kor::before{background:var(--or)}
.kpi.kpu::before{background:var(--pu)}
.kpi-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.kpi-lbl{font-size:.65rem;font-weight:500;letter-spacing:.5px;
  text-transform:uppercase;color:var(--tx1)}
.kpi-ico{width:26px;height:26px;border-radius:5px;display:flex;
  align-items:center;justify-content:center;font-size:12px}
.ico-bl{background:rgba(59,130,246,.13);color:var(--ac2)}
.ico-rd{background:rgba(239,68,68,.13);color:var(--rd2)}
.ico-gr{background:rgba(16,185,129,.13);color:var(--gr2)}
.ico-or{background:rgba(245,158,11,.13);color:var(--or2)}
.ico-pu{background:rgba(139,92,246,.13);color:var(--pu2)}
.kpi-v{font-family:var(--mono);font-size:1.75rem;font-weight:700;line-height:1;margin-bottom:5px}
.kpi.kbl .kpi-v{color:var(--ac2)}.kpi.krd .kpi-v{color:var(--rd2)}
.kpi.kgr .kpi-v{color:var(--gr2)}.kpi.kor .kpi-v{color:var(--or2)}
.kpi.kpu .kpi-v{color:var(--pu2)}
.kpi-sub{font-size:.68rem;color:var(--tx1)}
.kpi-bar{height:2px;background:var(--b1);border-radius:1px;margin-top:10px;overflow:hidden}
.kpi-bf{height:100%;border-radius:1px;transition:width .9s ease}
.bf-bl{background:var(--ac)}.bf-rd{background:var(--rd)}
.bf-gr{background:var(--gr)}.bf-or{background:var(--or)}.bf-pu{background:var(--pu)}

/* PANELS */
.panel{background:var(--bg1);border:1px solid var(--b1);border-radius:9px;overflow:hidden}
.p-hdr{display:flex;align-items:center;justify-content:space-between;
  padding:13px 16px;border-bottom:1px solid var(--b1)}
.p-ttl{font-size:.8rem;font-weight:600;display:flex;align-items:center;gap:7px}
.p-dot{width:7px;height:7px;border-radius:50%}
.pd-bl{background:var(--ac)}.pd-rd{background:var(--rd)}
.pd-gr{background:var(--gr)}.pd-or{background:var(--or)}.pd-pu{background:var(--pu)}
.p-meta{font-family:var(--mono);font-size:.68rem;color:var(--tx1)}

/* THREAT METER */
.tm{padding:14px 16px}
.tm-track{height:7px;background:var(--b1);border-radius:4px;overflow:hidden;margin-bottom:7px}
.tm-fill{height:100%;border-radius:4px;
  background:linear-gradient(90deg,var(--gr),var(--or),var(--rd));
  transition:width 1s cubic-bezier(.4,0,.2,1)}
.tm-lbls{display:flex;justify-content:space-between;
  font-family:var(--mono);font-size:.62rem;color:var(--tx2)}
.tm-c{text-align:center;margin-top:10px}
.tm-v{font-family:var(--mono);font-size:1.8rem;font-weight:700;line-height:1}
.tm-l{font-size:.68rem;color:var(--tx1);margin-top:2px}

/* ATTACK TYPES */
.at-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;padding:14px 16px}
.at-c{background:var(--bg2);border:1px solid var(--b1);border-radius:7px;
  padding:11px;cursor:default;transition:all .2s}
.at-c.hit{border-color:var(--rd);background:rgba(239,68,68,.07)}
.at-n{font-size:.68rem;font-weight:600;color:var(--tx1);text-transform:uppercase;
  letter-spacing:.5px;margin-bottom:3px}
.at-v{font-family:var(--mono);font-size:1.4rem;font-weight:700;line-height:1;margin-bottom:3px}
.at-cve{font-family:var(--mono);font-size:.58rem;color:var(--pu2)}
.at-bar{height:2px;background:var(--b1);border-radius:1px;margin-top:7px;overflow:hidden}
.at-bf{height:100%;background:var(--rd);border-radius:1px;width:0%;transition:width .5s}

/* ML METRICS */
.ml-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;padding:14px 16px}
.ml-c{background:var(--bg2);border:1px solid var(--b1);border-radius:7px;
  padding:11px 8px;text-align:center}
.ml-v{font-family:var(--mono);font-size:1.25rem;font-weight:700;color:var(--ac2);line-height:1;margin-bottom:4px}
.ml-l{font-size:.6rem;color:var(--tx1);text-transform:uppercase;letter-spacing:.8px}
.ml-bar{height:2px;background:var(--b1);border-radius:1px;margin-top:7px;overflow:hidden}
.ml-bf{height:100%;background:var(--ac);border-radius:1px}

/* COMPARISON */
.cmp-table{width:100%;border-collapse:collapse;font-size:.78rem}
.cmp-table th{padding:9px 13px;text-align:left;font-size:.63rem;font-weight:600;
  letter-spacing:.8px;text-transform:uppercase;color:var(--tx1);
  background:var(--bg2);border-bottom:1px solid var(--b1)}
.cmp-table td{padding:9px 13px;border-bottom:1px solid rgba(22,32,53,.5)}
.cmp-table tr:last-child td{border-bottom:none}
.cmp-table tr:hover td{background:rgba(255,255,255,.012)}
.tg-ml{padding:2px 7px;border-radius:3px;font-family:var(--mono);font-size:.66rem;
  background:rgba(16,185,129,.13);color:var(--gr2)}
.tg-rl{padding:2px 7px;border-radius:3px;font-family:var(--mono);font-size:.66rem;
  background:rgba(239,68,68,.1);color:var(--rd2)}
.win{color:var(--gr2);font-weight:600}

/* PCAP PANEL */
.pcap-stat{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px}
.pcap-cell{background:var(--bg2);border:1px solid var(--b1);border-radius:6px;
  padding:9px;text-align:center}
.pcap-v{font-family:var(--mono);font-size:1.1rem;font-weight:700;line-height:1;margin-bottom:3px}
.pcap-l{font-size:.6rem;color:var(--tx1);text-transform:uppercase;letter-spacing:.7px}
.filter-row{display:flex;align-items:center;justify-content:space-between;
  padding:6px 10px;background:var(--bg2);border:1px solid var(--b1);
  border-radius:4px;margin-bottom:4px}
.filter-code{font-family:var(--mono);font-size:.7rem;color:var(--cy2)}
.filter-desc{font-size:.62rem;color:var(--tx1)}
.cap-pkt{display:flex;align-items:center;justify-content:space-between;
  padding:5px 9px;background:var(--bg2);border:1px solid var(--b1);
  border-radius:4px;margin-bottom:3px;font-family:var(--mono);font-size:.68rem}

/* LOG TABLE */
.log-wrap{overflow-x:auto;max-height:360px;overflow-y:auto}
.log-t{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.74rem}
.log-t th{padding:9px 13px;text-align:left;font-size:.61rem;font-weight:600;
  letter-spacing:.8px;text-transform:uppercase;color:var(--tx1);
  background:var(--bg2);border-bottom:1px solid var(--b1);
  position:sticky;top:0;z-index:5}
.log-t td{padding:8px 13px;border-bottom:1px solid rgba(22,32,53,.45)}
.log-t tr{animation:rIn .22s ease}
@keyframes rIn{from{opacity:0;transform:translateX(-3px)}to{opacity:1;transform:translateX(0)}}
.log-t tr:hover td{background:rgba(255,255,255,.012)}
.rp{display:inline-block;padding:2px 7px;border-radius:8px;font-size:.68rem;font-weight:600}
.rp-lo{background:rgba(16,185,129,.13);color:var(--gr2)}
.rp-md{background:rgba(245,158,11,.13);color:var(--or2)}
.rp-hi{background:rgba(239,68,68,.13);color:var(--rd2)}
.rp-cr{background:rgba(239,68,68,.22);color:var(--rd);border:1px solid rgba(239,68,68,.28)}
.sok{color:var(--gr2)}.sbd{color:var(--rd2)}
.att{padding:2px 7px;border-radius:3px;font-size:.66rem;font-weight:600;text-transform:uppercase}
.att-p{background:rgba(239,68,68,.13);color:#fca5a5}
.att-b{background:rgba(245,158,11,.13);color:#fde68a}
.att-d{background:rgba(139,92,246,.13);color:#c4b5fd}
.att-r{background:rgba(6,182,212,.13);color:#67e8f9}
.att-f{background:rgba(236,72,153,.13);color:#f9a8d4}
.att-n{color:var(--tx1)}
.empty-l{text-align:center;padding:45px;color:var(--tx1);font-size:.82rem}

/* 2-col / 3-col */
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.mb14{margin-bottom:14px}

/* SCROLLBAR */
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:var(--bg1)}
::-webkit-scrollbar-thumb{background:var(--b2);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--b3)}

@media(max-width:1050px){
  .kpi-row{grid-template-columns:repeat(3,1fr)}
  .layout{grid-template-columns:1fr}.sb{display:none}
}
</style>
</head>
<body>

<!-- TOPBAR -->
<div class="topbar">
  <div class="tb-l">
    <div class="logo-mark">🛡</div>
    <div>
      <div class="logo-name">TLS-IDS Sentinel</div>
      <div class="logo-sub">Security Operations Center</div>
    </div>
    <div class="tb-div"></div>
    <div class="tb-bc">Dashboard / <span>Live Monitor</span></div>
  </div>
  <div class="tb-r">
    <div class="pill pill-g"><div class="pdot"></div>IDS Engine Active</div>
    <div class="pill pill-b"><div class="pdot"></div>TLS 1.3 Enforced</div>
    <div class="tb-time" id="clock">--:--:--</div>
    <div class="ver-tag">v2.4.1</div>
  </div>
</div>

<div class="layout">

<!-- SIDEBAR -->
<div class="sb">
  <div class="sb-sec">
    <div class="sb-lbl">Navigation</div>
    <button class="sb-it act"><span class="sb-ico">📊</span>Live Dashboard</button>
    <button class="sb-it"><span class="sb-ico">🔍</span>Event Log
      <span class="sb-bdg" id="sb-ct">0</span></button>
    <button class="sb-it"><span class="sb-ico">🧠</span>ML Model</button>
    <button class="sb-it"><span class="sb-ico">📡</span>Packet Capture</button>
  </div>
  <div class="sb-line"></div>
  <div class="sb-sec">
    <div class="sb-lbl">Attack Simulation</div>
    <button class="sb-it" onclick="sim('poodle')"><span class="sb-ico">🔴</span>POODLE</button>
    <button class="sb-it" onclick="sim('beast')"><span class="sb-ico">🔴</span>BEAST</button>
    <button class="sb-it" onclick="sim('downgrade')"><span class="sb-ico">🟠</span>Downgrade</button>
    <button class="sb-it" onclick="sim('rc4')"><span class="sb-ico">🟠</span>RC4 Force</button>
    <button class="sb-it" onclick="sim('freak')"><span class="sb-ico">🟡</span>FREAK</button>
  </div>
  <div class="sb-line"></div>
  <div class="sb-sec">
    <div class="sb-lbl">Traffic</div>
    <button class="sb-it" onclick="sim('normal')"><span class="sb-ico">🟢</span>Normal Traffic</button>
    <button class="sb-it" onclick="clr()"><span class="sb-ico">🗑</span>Clear Session</button>
  </div>
</div>

<!-- MAIN -->
<div class="main">

  <!-- Page header -->
  <div class="ph">
    <div>
      <div class="ph-t">Live Threat Monitor</div>
      <div class="ph-s">Real-time TLS downgrade detection · CEP Information Security Project · AIOU</div>
    </div>
    <div class="ph-acts">
      <button class="btn btn-rd btn-sm" onclick="sim('poodle')">⚡ Simulate Attack</button>
      <button class="btn btn-gr btn-sm" onclick="sim('normal')">✔ Normal Traffic</button>
      <button class="btn btn-gh btn-sm" onclick="clr()">↺ Clear</button>
    </div>
  </div>

  <!-- Alert strip -->
  <div class="alert" id="alert">
    <div class="a-ico">⚠️</div>
    <div class="a-bod">
      <div class="a-t">DOWNGRADE ATTACK DETECTED</div>
      <div class="a-d" id="a-d">—</div>
    </div>
    <div class="a-cve" id="a-cve">—</div>
    <div class="a-sev">CRITICAL</div>
  </div>

  <!-- KPI Row -->
  <div class="kpi-row">
    <div class="kpi kbl">
      <div class="kpi-top"><div class="kpi-lbl">Total Connections</div><div class="kpi-ico ico-bl">📡</div></div>
      <div class="kpi-v" id="k-tot">0</div>
      <div class="kpi-sub">This session</div>
      <div class="kpi-bar"><div class="kpi-bf bf-bl" id="kb-tot" style="width:0%"></div></div>
    </div>
    <div class="kpi krd">
      <div class="kpi-top"><div class="kpi-lbl">Attacks Blocked</div><div class="kpi-ico ico-rd">🛡</div></div>
      <div class="kpi-v" id="k-blk">0</div>
      <div class="kpi-sub" id="k-blk-s">No threats yet</div>
      <div class="kpi-bar"><div class="kpi-bf bf-rd" id="kb-blk" style="width:0%"></div></div>
    </div>
    <div class="kpi kgr">
      <div class="kpi-top"><div class="kpi-lbl">Safe Connections</div><div class="kpi-ico ico-gr">✅</div></div>
      <div class="kpi-v" id="k-saf">0</div>
      <div class="kpi-sub">TLS 1.3 verified</div>
      <div class="kpi-bar"><div class="kpi-bf bf-gr" id="kb-saf" style="width:0%"></div></div>
    </div>
    <div class="kpi kor">
      <div class="kpi-top"><div class="kpi-lbl">Attack Rate</div><div class="kpi-ico ico-or">📊</div></div>
      <div class="kpi-v" id="k-rate">0%</div>
      <div class="kpi-sub">Of total traffic</div>
      <div class="kpi-bar"><div class="kpi-bf bf-or" id="kb-rate" style="width:0%"></div></div>
    </div>
    <div class="kpi kpu">
      <div class="kpi-top"><div class="kpi-lbl">Avg Risk Score</div><div class="kpi-ico ico-pu">⚡</div></div>
      <div class="kpi-v" id="k-risk">—</div>
      <div class="kpi-sub">ML confidence</div>
      <div class="kpi-bar"><div class="kpi-bf bf-pu" id="kb-risk" style="width:0%"></div></div>
    </div>
  </div>

  <!-- Threat + Attack Types -->
  <div class="two-col mb14">
    <div class="panel">
      <div class="p-hdr">
        <div class="p-ttl"><div class="p-dot pd-rd"></div>Threat Level</div>
        <div class="p-meta" id="tm-lbl">INACTIVE</div>
      </div>
      <div class="tm">
        <div class="tm-track"><div class="tm-fill" id="tm-f" style="width:0%"></div></div>
        <div class="tm-lbls"><span>0</span><span>25</span><span>50</span><span>75</span><span>100</span></div>
        <div class="tm-c">
          <div class="tm-v" id="tm-v">0%</div>
          <div class="tm-l">Current Attack Rate</div>
        </div>
      </div>
    </div>
    <div class="panel">
      <div class="p-hdr">
        <div class="p-ttl"><div class="p-dot pd-or"></div>Attack Type Monitor</div>
        <div class="p-meta" id="at-last">No attacks yet</div>
      </div>
      <div class="at-grid">
        <div class="at-c" id="atc-poodle">
          <div class="at-n">POODLE</div><div class="at-v" id="atn-poodle">0</div>
          <div class="at-cve">CVE-2014-3566</div>
          <div class="at-bar"><div class="at-bf" id="atb-poodle"></div></div>
        </div>
        <div class="at-c" id="atc-beast">
          <div class="at-n">BEAST</div><div class="at-v" id="atn-beast">0</div>
          <div class="at-cve">CVE-2011-3389</div>
          <div class="at-bar"><div class="at-bf" id="atb-beast"></div></div>
        </div>
        <div class="at-c" id="atc-downgrade">
          <div class="at-n">Downgrade</div><div class="at-v" id="atn-downgrade">0</div>
          <div class="at-cve">CVE-2014-8730</div>
          <div class="at-bar"><div class="at-bf" id="atb-downgrade"></div></div>
        </div>
        <div class="at-c" id="atc-rc4">
          <div class="at-n">RC4 Force</div><div class="at-v" id="atn-rc4">0</div>
          <div class="at-cve">CVE-2013-2566</div>
          <div class="at-bar"><div class="at-bf" id="atb-rc4"></div></div>
        </div>
        <div class="at-c" id="atc-freak">
          <div class="at-n">FREAK</div><div class="at-v" id="atn-freak">0</div>
          <div class="at-cve">CVE-2015-0204</div>
          <div class="at-bar"><div class="at-bf" id="atb-freak"></div></div>
        </div>
      </div>
    </div>
  </div>

  <!-- ML Metrics -->
  <div class="panel mb14">
    <div class="p-hdr">
      <div class="p-ttl"><div class="p-dot pd-bl"></div>ML Engine — Random Forest Classifier</div>
      <div class="p-meta">Trained · 24,000 records · 15 features · 5-fold CV</div>
    </div>
    <div class="ml-grid">
      <div class="ml-c"><div class="ml-v" id="ml-acc">—</div><div class="ml-l">Accuracy</div><div class="ml-bar"><div class="ml-bf" id="mlb-acc" style="width:0%"></div></div></div>
      <div class="ml-c"><div class="ml-v" id="ml-auc">—</div><div class="ml-l">AUC-ROC</div><div class="ml-bar"><div class="ml-bf" id="mlb-auc" style="width:0%"></div></div></div>
      <div class="ml-c"><div class="ml-v" id="ml-pre">—</div><div class="ml-l">Precision</div><div class="ml-bar"><div class="ml-bf" id="mlb-pre" style="width:0%"></div></div></div>
      <div class="ml-c"><div class="ml-v" id="ml-rec">—</div><div class="ml-l">Recall</div><div class="ml-bar"><div class="ml-bf" id="mlb-rec" style="width:0%"></div></div></div>
      <div class="ml-c"><div class="ml-v" id="ml-f1">—</div><div class="ml-l">F1-Score</div><div class="ml-bar"><div class="ml-bf" id="mlb-f1" style="width:0%"></div></div></div>
    </div>
  </div>

  <!-- Comparison + PCAP -->
  <div class="two-col mb14">
    <div class="panel">
      <div class="p-hdr">
        <div class="p-ttl"><div class="p-dot pd-pu"></div>IDS Comparison: Rule-Based vs ML</div>
        <div class="p-meta">Academic analysis</div>
      </div>
      <table class="cmp-table">
        <thead><tr><th>Metric</th><th>Rule-Based</th><th>ML-Based</th><th>Winner</th></tr></thead>
        <tbody id="cmp-body">
          <tr><td colspan="4" style="text-align:center;padding:18px;color:var(--tx1)">
            Run compare_ids.py to load</td></tr>
        </tbody>
      </table>
    </div>
    <div class="panel">
      <div class="p-hdr">
        <div class="p-ttl"><div class="p-dot pd-gr"></div>Network Capture Status</div>
        <div class="p-meta" id="pcap-meta">Checking...</div>
      </div>
      <div style="padding:14px 16px">
        <!-- PCAP status header -->
        <div style="display:flex;align-items:center;justify-content:space-between;
          background:var(--bg2);border:1px solid var(--b1);border-radius:7px;
          padding:11px 14px;margin-bottom:10px">
          <div style="display:flex;align-items:center;gap:9px">
            <span style="font-size:18px">🦈</span>
            <div>
              <div style="font-size:.8rem;font-weight:600">tls_capture.pcap</div>
              <div style="font-family:var(--mono);font-size:.65rem;color:var(--tx1)">
                ~/tls_project/tls_capture.pcap</div>
            </div>
          </div>
          <div id="pcap-badge" style="padding:2px 9px;border-radius:8px;font-size:.68rem;
            font-weight:600;background:rgba(245,158,11,.13);color:var(--or2)">CHECKING</div>
        </div>
        <!-- PCAP stats -->
        <div class="pcap-stat">
          <div class="pcap-cell">
            <div class="pcap-v" id="pcap-pkts" style="color:var(--ac2)">—</div>
            <div class="pcap-l">Packets</div>
          </div>
          <div class="pcap-cell">
            <div class="pcap-v" id="pcap-weak" style="color:var(--rd2)">—</div>
            <div class="pcap-l">Weak TLS</div>
          </div>
          <div class="pcap-cell">
            <div class="pcap-v" id="pcap-time" style="color:var(--or2)">—</div>
            <div class="pcap-l">Captured At</div>
          </div>
        </div>
        <!-- Wireshark filters -->
        <div style="font-size:.68rem;font-weight:600;color:var(--tx1);
          text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">
          Wireshark Display Filters</div>
        <div class="filter-row">
          <code class="filter-code">tls</code>
          <span class="filter-desc">All TLS traffic</span>
        </div>
        <div class="filter-row">
          <code class="filter-code">tls.handshake.type == 1</code>
          <span class="filter-desc">ClientHello only</span>
        </div>
        <div class="filter-row" style="margin-bottom:10px">
          <code class="filter-code" style="color:var(--rd2)">tls.record.version &lt; 0x0303</code>
          <span class="filter-desc">Weak versions</span>
        </div>
        <!-- Recent captured packets -->
        <div id="cap-list-sec" style="display:none">
          <div style="font-size:.68rem;font-weight:600;color:var(--tx1);
            text-transform:uppercase;letter-spacing:.5px;margin-bottom:5px">
            Recent Captured Packets</div>
          <div id="cap-list"></div>
        </div>
      </div>
    </div>
  </div>

  <!-- Live Log -->
  <div class="panel">
    <div class="p-hdr">
      <div class="p-ttl"><div class="p-dot pd-bl"></div>Live Connection Log</div>
      <div class="p-meta" id="log-meta">0 events</div>
    </div>
    <div class="log-wrap">
      <div id="log-empty" class="empty-l">📡 Click Simulate Attack or Normal Traffic to begin</div>
      <table class="log-t" id="log-t" style="display:none">
        <thead><tr>
          <th>#</th><th>Time</th><th>Source IP</th>
          <th>Attack Type</th><th>TLS Ver</th><th>Cipher</th>
          <th>Risk Score</th><th>Status</th>
        </tr></thead>
        <tbody id="log-body"></tbody>
      </table>
    </div>
  </div>

</div><!-- /main -->
</div><!-- /layout -->

<script>
let compLoaded=false;

function tick(){document.getElementById('clock').textContent=new Date().toLocaleTimeString('en-GB')}
tick();setInterval(tick,1000);

async function sim(t){await fetch('/sim?t='+t);await refresh()}
async function clr(){compLoaded=false;await fetch('/clr');await refresh()}

function rCls(r){return r>=80?'rp-cr':r>=60?'rp-hi':r>=35?'rp-md':'rp-lo'}
function rLbl(r){return r>=80?'CRITICAL':r>=60?'HIGH':r>=35?'MEDIUM':'LOW'}
function atCls(t){return{poodle:'att-p',beast:'att-b',downgrade:'att-d',rc4:'att-r',freak:'att-f'}[t]||'att-n'}

async function refresh(){
  let d;
  try{d=await(await fetch('/api')).json()}catch{return}

  const tot=d.total,blk=d.blocked,sf=d.safe,rate=d.rate;

  // KPIs
  document.getElementById('k-tot').textContent=tot;
  document.getElementById('k-blk').textContent=blk;
  document.getElementById('k-saf').textContent=sf;
  document.getElementById('k-rate').textContent=rate+'%';
  document.getElementById('k-blk-s').textContent=blk?'↑ '+blk+' threat'+(blk>1?'s':'')+' blocked':'No threats yet';
  document.getElementById('sb-ct').textContent=blk;
  document.getElementById('kb-tot').style.width=Math.min(tot*3,100)+'%';
  document.getElementById('kb-blk').style.width=Math.min(blk*5,100)+'%';
  document.getElementById('kb-saf').style.width=tot?Math.min(sf/tot*100,100)+'%':'0%';
  document.getElementById('kb-rate').style.width=rate+'%';

  // Avg risk
  if(d.log.length){
    const avg=Math.round(d.log.reduce((a,r)=>a+r.cf,0)/d.log.length);
    document.getElementById('k-risk').textContent=avg+'%';
    document.getElementById('kb-risk').style.width=avg+'%';
  }else{
    document.getElementById('k-risk').textContent='—';
    document.getElementById('kb-risk').style.width='0%';
  }

  // Threat meter
  document.getElementById('tm-f').style.width=rate+'%';
  document.getElementById('tm-v').textContent=rate+'%';
  const tl=rate>=75?'CRITICAL':rate>=50?'HIGH':rate>=25?'MEDIUM':rate>0?'LOW':'INACTIVE';
  document.getElementById('tm-lbl').textContent=tl;

  // ML stats
  if(d.stats){
    const s=d.stats;
    const map={acc:'accuracy',auc:'auc',pre:'precision',rec:'recall',f1:'f1'};
    Object.entries(map).forEach(([k,sk])=>{
      const v=s[sk];
      if(v!==undefined){
        document.getElementById('ml-'+k).textContent=v+'%';
        document.getElementById('mlb-'+k).style.width=Math.min(v,100)+'%';
      }
    });
  }

  // Alert
  const al=document.getElementById('alert');
  if(d.last&&d.last.atype){
    al.classList.add('on');
    document.getElementById('a-d').textContent=
      'Type: '+d.last.atype.toUpperCase()+
      ' | TLS: '+d.last.v+' | Cipher: '+d.last.c+
      ' | Risk: '+d.last.risk+'%';
    document.getElementById('a-cve').textContent=d.last.cve||'—';
    document.querySelectorAll('.at-c').forEach(c=>c.classList.remove('hit'));
    const ac=document.getElementById('atc-'+d.last.atype);
    if(ac)ac.classList.add('hit');
    document.getElementById('at-last').textContent='Last: '+d.last.atype.toUpperCase();
  }else{
    al.classList.remove('on');
    document.querySelectorAll('.at-c').forEach(c=>c.classList.remove('hit'));
  }

  // Attack counts
  const AC={poodle:0,beast:0,downgrade:0,rc4:0,freak:0};
  d.log.forEach(r=>{if(r.a&&r.atype)AC[r.atype]=(AC[r.atype]||0)+1});
  const mx=Math.max(...Object.values(AC),1);
  Object.keys(AC).forEach(k=>{
    document.getElementById('atn-'+k).textContent=AC[k];
    document.getElementById('atb-'+k).style.width=(AC[k]/mx*100)+'%';
  });

  // Comparison table
  if(!compLoaded&&d.comp&&d.comp.rule_based){
    compLoaded=true;
    const rb=d.comp.rule_based,ml=d.comp.ml_based;
    const rows=[
      ['Accuracy (%)',rb.accuracy,ml.accuracy,false],
      ['Precision (%)',rb.precision,ml.precision,false],
      ['Recall (%)',rb.recall,ml.recall,false],
      ['F1-Score (%)',rb.f1,ml.f1,false],
      ['False Positives',rb.false_positives,ml.false_positives,true],
      ['False Negatives',rb.false_negatives,ml.false_negatives,true],
    ];
    document.getElementById('cmp-body').innerHTML=rows.map(([m,r,ml2,lower])=>{
      const mlW=lower?(ml2<r):(ml2>r);
      return`<tr>
        <td>${m}</td>
        <td><span class="tg-rl">${r}</span></td>
        <td><span class="tg-ml">${ml2}</span></td>
        <td>${mlW?'<span class="win">ML ✓</span>':'Rule'}</td>
      </tr>`;
    }).join('');
  }

  // PCAP status
  if(d.pcap){
    const p=d.pcap;
    const badge=document.getElementById('pcap-badge');
    const meta=document.getElementById('pcap-meta');
    if(p.pcap_exists){
      badge.textContent='READY';
      badge.style.background='rgba(16,185,129,.13)';
      badge.style.color='var(--gr2)';
      meta.textContent=p.packets+' packets captured';
    }else{
      badge.textContent='NOT YET';
      badge.style.background='rgba(245,158,11,.13)';
      badge.style.color='var(--or2)';
      meta.textContent='Run: sudo tcpdump + attack_demo.py';
    }
    document.getElementById('pcap-pkts').textContent=p.packets||'0';
    document.getElementById('pcap-weak').textContent=p.weak_tls||'0';
    document.getElementById('pcap-time').textContent=p.captured_at||'—';
    if(p.recent&&p.recent.length){
      document.getElementById('cap-list-sec').style.display='block';
      document.getElementById('cap-list').innerHTML=p.recent.map(r=>
        `<div class="cap-pkt">
          <span style="color:var(--cy2)">${r.src_ip||'127.0.0.1'}</span>
          <span style="color:${r.is_weak_version?'var(--rd2)':'var(--gr2)'}">${r.tls_version_label}</span>
          <span style="color:var(--tx1)">entropy: ${r.entropy_score}</span>
        </div>`
      ).join('');
    }
  }

  // Log table
  const tbody=document.getElementById('log-body');
  const tbl=document.getElementById('log-t');
  const empty=document.getElementById('log-empty');
  document.getElementById('log-meta').textContent=d.log.length+' events';
  if(!d.log.length){tbl.style.display='none';empty.style.display='block';return}
  tbl.style.display='table';empty.style.display='none';
  tbody.innerHTML=[...d.log].reverse().map((r,i)=>{
    const n=d.log.length-i;
    const rc=rCls(r.cf);
    const atcls=r.a?atCls(r.atype):'att-n';
    const atype=r.a?(r.atype||'?').toUpperCase():'—';
    const st=r.a?'<span class="sbd">BLOCKED</span>':'<span class="sok">ALLOWED</span>';
    return`<tr>
      <td style="color:var(--tx2)">${n}</td>
      <td>${r.t}</td>
      <td style="color:var(--cy2)">${r.ip}</td>
      <td><span class="att ${atcls}">${atype}</span></td>
      <td style="font-size:.7rem">${r.v}</td>
      <td style="font-size:.7rem;color:var(--tx1)">${r.c}</td>
      <td><span class="rp ${rc}">${r.cf}% ${rLbl(r.cf)}</span></td>
      <td>${st}</td>
    </tr>`;
  }).join('');
}

setInterval(refresh,3000);
refresh();
</script>
</body></html>
"""

@app.route("/")
def index():
    return render_template_string(HTML)

@app.route("/sim")
def sim():
    t = req.args.get("t", "normal")
    if t in SCENARIOS:
        sc    = SCENARIOS[t]
        feat  = dict(sc["feat"])
        feat["packet_length"]         += random.randint(-20, 20)
        feat["entropy_score"]          = round(feat["entropy_score"] + random.uniform(-0.12, 0.12), 3)
        feat["handshake_duration_ms"]  = round(feat["handshake_duration_ms"] + random.uniform(-12, 12), 1)
        ver   = sc["ver"]; cipher = sc["cipher"]
        cve   = sc["cve"]; atype  = t
        ip    = f"10.{random.randint(0,9)}.{random.randint(1,254)}.{random.randint(2,254)}"
    else:
        feat = {
            "record_version": 0x0304, "client_hello_version": 0x0304,
            "packet_length": random.randint(400,1400),
            "payload_length": random.randint(200,900),
            "is_weak_version": 0, "is_client_hello": random.choice([0,1]),
            "client_proposes_weak": 0,
            "num_cipher_suites": random.randint(18,32),
            "has_sni_extension": 1,
            "entropy_score": round(random.uniform(3.8, 5.0), 3),
            "handshake_duration_ms": round(random.uniform(50,120), 1),
            "cert_chain_length": random.choice([2,3]),
            "session_resumption": random.choice([0,1]),
            "alert_count": 0, "renegotiation_flag": 0
        }
        ver   = "TLS 1.3"
        cipher = random.choice(["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"])
        cve   = "—"; atype = "normal"
        ip    = "127.0.0.1"

    pred, risk = predict(feat)
    is_atk     = pred == 1

    if is_atk:
        blocked_count[0] += 1
        total_risk[0]    += risk
        attack_counts[atype] = attack_counts.get(atype, 0) + 1
        last_attack[0] = {"v": ver, "c": cipher, "atype": atype, "cve": cve, "risk": risk}
    else:
        last_attack[0] = None

    conn_log.append({
        "t":     datetime.now().strftime("%H:%M:%S"),
        "ip":    ip, "v": ver, "c": cipher,
        "atype": atype if is_atk else "",
        "cf":    risk, "a": is_atk
    })
    if len(conn_log) > 120:
        conn_log.pop(0)

    return jsonify({"ok": 1})

@app.route("/clr")
def clr():
    conn_log.clear()
    blocked_count[0] = 0
    total_risk[0]    = 0.0
    attack_counts.update({k: 0 for k in attack_counts})
    last_attack[0]   = None
    return jsonify({"ok": 1})

@app.route("/api")
def api():
    tot = len(conn_log); blk = blocked_count[0]; sf = tot - blk
    pcap_info = get_pcap_status(project_dir)
    return jsonify({
        "total":   tot,
        "blocked": blk,
        "safe":    sf,
        "rate":    round(blk / tot * 100) if tot else 0,
        "stats":   model_stats if model_stats else None,
        "log":     conn_log,
        "last":    last_attack[0],
        "comp":    ids_comp if ids_comp else None,
        "pcap":    pcap_info
    })

@app.after_request
def add_headers(r):
    r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    r.headers["X-Frame-Options"]           = "DENY"
    r.headers["X-Content-Type-Options"]    = "nosniff"
    return r

if __name__ == "__main__":
    cert_p = os.path.join(project_dir, "server.crt")
    key_p  = os.path.join(project_dir, "server.key")
    if not os.path.exists(cert_p):
        print("[!] Certificate missing — run: python3 setup.py")
        exit(1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    except Exception:
        pass
    ctx.load_cert_chain(cert_p, key_p)
    print("\n" + "=" * 48)
    print("  TLS-IDS SENTINEL v2.4.1")
    print("  URL : https://localhost:5000")
    print("  Ctrl+C to stop")
    print("=" * 48 + "\n")
    app.run(host="0.0.0.0", port=5000,
            ssl_context=ctx, debug=False, use_reloader=False)
