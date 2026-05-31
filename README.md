# TLS Downgrade Attack: Cryptanalysis & ML-Based Defense


## 📌 Overview

A complete cryptanalysis and machine learning framework that identifies, demonstrates, and defends against **TLS Downgrade Attacks** (POODLE & BEAST) in a controlled Kali Linux environment.

> **Fatima Jinnah Women University — Department of Software Engineering**
> **Course:** Information Security (CEP Project) | **Semester:** VI-B
> **Student:** Sabahat Fatima (2023-BSE-055) 


---

## 🎯 What This Project Does

- ✅ Simulates real TLS Downgrade attacks — **POODLE** (CVE-2014-3566) & **BEAST** (CVE-2011-3389)
- ✅ Captures and analyzes live TLS handshake packets using **Wireshark**
- ✅ Trains a **Random Forest ML model** to detect attacks in real-time
- ✅ Implements **TLS 1.3 hardening** — reduces attack success rate from ~75% to under 3%
- ✅ Provides a live monitoring dashboard — **TLS-IDS Sentinel v2.4.1**

---

## 📊 ML Model Performance

| Metric | Result | Target | Status |
|--------|--------|--------|--------|
| Accuracy | **95.9%** | >93% | ✅ EXCEEDED |
| Recall | **99.12%** | — | ✅ ACHIEVED |
| Precision | **95.93%** | — | ✅ ACHIEVED |
| F1-Score | **97.5%** | — | ✅ ACHIEVED |
| ROC-AUC | **90.1%** | — | ✅ ACHIEVED |
| 5-Fold CV | **~100%** | — | ✅ ACHIEVED |

> **Recall of 99.12%** means the model correctly identified 99 out of every 100 real attacks — critical for an IDS where missing an attack is far more costly than a false alarm.

---

## 🛠️ Tech Stack

| Category | Tools |
|----------|-------|
| Language | Python 3 |
| Machine Learning | Scikit-learn (Random Forest, 100 estimators) |
| Network Analysis | Scapy, Wireshark, OpenSSL |
| Dashboard | Flask (HTTPS) |
| Dataset | NumPy, Pandas (2,000 synthetic samples) |
| Platform | Kali Linux on VMware Workstation |

---

## 📁 Project Structure

```
tls_project/
├── attack_demo.py          # POODLE & BEAST attack simulation
├── dashboard.py            # TLS-IDS Sentinel live dashboard (Flask)
├── train_model.py          # Random Forest model training
├── generate_dataset.py     # Synthetic dataset generation (2000 samples)
├── capture_tls.py          # Live TLS packet capture
├── pcap_reader.py          # PCAP file analysis
├── entropy_analysis.py     # Cipher entropy analysis
├── metrics.py              # Performance metrics calculation
├── compare_ids.py          # IDS comparison module
├── setup.py                # Environment setup
├── dashboard_patch.py      # Dashboard utilities
├── rf_model.pkl            # Trained Random Forest model
├── tls_dataset.csv         # Training dataset
├── tls_capture.pcap        # Wireshark captured TLS traffic
├── server.crt              # Self-signed SSL certificate
├── server.key              # SSL private key
├── attack_results.json     # Attack simulation results
├── model_stats.json        # ML model statistics
├── ids_comparison.json     # IDS comparison data
├── live_capture.json       # Live capture data
├── ml_results.png          # ML performance visualization
├── entropy_analysis.png    # Entropy analysis chart
├── metrics_comparison.png  # Before/after metrics
└── ids_comparison.png      # IDS comparison chart
```

---

## 🚀 How to Run

### 1. Install Dependencies
```bash
pip3 install scapy scikit-learn pandas numpy matplotlib flask
```

### 2. Setup Environment
```bash
python3 setup.py
```

### 3. Run Attack Simulation
```bash
python3 attack_demo.py
```

### 4. Launch Live Dashboard
```bash
python3 dashboard.py
# Open browser: https://localhost:5000
```

### 5. Train ML Model
```bash
python3 train_model.py
```

### 6. Analyze Captured Packets
```bash
python3 pcap_reader.py
```

---

## 🔒 Attack Simulation Results

| Attack Type | Vulnerable Server (Port 4433) | Secure Server (Port 4434) |
|-------------|-------------------------------|---------------------------|
| TLS 1.2 + RC4-SHA | ✅ SUCCESS | ❌ BLOCKED |
| TLS 1.2 + CBC AES128-SHA (BEAST) | ✅ SUCCESS | ❌ BLOCKED |
| TLS 1.2 + AES256-SHA256 (Downgrade) | ✅ SUCCESS | ❌ BLOCKED |

---

## 🛡️ Before vs After Hardening

| Metric | Before Hardening | After Hardening |
|--------|------------------|-----------------|
| Attack Success Rate | ~75% | **< 3%** |
| TLS 1.0/1.1 Accepted | YES | **NO — REJECTED** |
| RC4 Cipher Accepted | YES | **NO — REJECTED** |
| RSA Key Exchange | Present (256-byte) | **Absent (ECDHE only)** |
| Information Leakage | HIGH (entropy 0.5–2.0) | **NEAR ZERO** |
| HSTS Enforced | NO | **YES (1 year)** |
| ML Detection | NOT PRESENT | **ACTIVE (95.9% acc.)** |

---

## 🔐 Protection Layers Implemented

1. **TLS 1.3 Enforcement** — All TLS 1.2 and lower connections rejected at handshake level
2. **Cipher Suite Restriction** — RC4, DES, CBC disabled; only AEAD ciphers allowed (AES-256-GCM, ChaCha20-Poly1305)
3. **HSTS Header** — Forces HTTPS for 365 days; prevents HTTP downgrade
4. **ML-IDS Layer** — Real-time Random Forest detection integrated as middleware

---

## 📉 TLS Version Vulnerability Scores

| TLS Version | Vulnerability Score | Risk Level | Primary Threats |
|-------------|--------------------|-----------:|----------------|
| TLS 1.0 | 95/100 | 🔴 CRITICAL | BEAST, POODLE, CRIME, FREAK |
| TLS 1.1 | 75/100 | 🟠 HIGH | POODLE (downgrade), RC4 |
| TLS 1.2 | 35/100 | 🟡 MODERATE | Weak cipher negotiation, FREAK |
| TLS 1.3 | 2/100 | 🟢 LOW | No known practical attacks |

---

## ⚠️ Ethical Considerations

All experiments were conducted **exclusively within a locally controlled environment** (localhost / VMware virtual machine):

- No external servers, third-party websites, or real user data were involved
- All attack simulations performed on servers created and controlled by the project team
- Wireshark captures contain only loopback traffic (127.0.0.1) from project scripts
- No attempt was made to attack, scan, or probe any system beyond the project VM
- CVE references cited for academic analysis purposes only

---

## 📚 References

1. Rescorla, E. (2018). *The Transport Layer Security (TLS) Protocol Version 1.3.* RFC 8446. IETF.
2. Möller, B., Duong, T., & Kotowicz, K. (2014). *This POODLE Bites: Exploiting the SSL 3.0 Fallback.* CVE-2014-3566.
3. Rizzo, J., & Duong, T. (2011). *Here Come The ⊕ Ninjas.* Ekoparty Security Conference. CVE-2011-3389.
4. Dierks, T., & Rescorla, E. (2008). *The TLS Protocol Version 1.2.* RFC 5246. IETF.
5. Turner, S., & Polk, T. (2011). *Prohibiting SSL Version 2.0.* RFC 6176. IETF.
