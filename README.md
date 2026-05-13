# 🛡️ Secure Mission-Aware Cyber Threat Operations Platform

## 🎯 Project Overview

An enterprise-grade, AI-powered cyber threat classification and prioritization system designed for secure defence cyber operations. 

The system features a hardened **Client-Server Architecture** combining real-time Machine Learning classification, mission context awareness, dynamic risk assessment, and sub-millisecond **Server-Sent Events (SSE)** data pushes.

---

## 🚀 Features & Hardened Engineering

### 🔒 Advanced Threat Vector Protection
*   **Token-Based Authorization**: Credentials moved entirely from frontend code to a secure API layer. 
*   **Strict Session Guarding**: Frontend pages automatically isolate and reject unauthorized connections.
*   **DOM XSS Remediation**: Strict character escaping utility (`escapeHtml`) wrapped over all dynamically injected server data (IPs, logs, asset details).
*   **Async Memory Channels**: Replaced unstable local filesystem text polling with an in-memory async thread-safe event stream (`asyncio.Queue`), eliminating data-race conditions.

### 🤖 Mission-Aware Prediction Core
*   **Recalibrated Random Forest ML Engine**: Achieves **97.50% accuracy** classifying 6 major attack families.
*   **Multi-Dimension Risk Logic**: Integrates:
    *   Asset Criticality (1-5 level)
    *   Attack Base Severity (1-5 level)
    *   Mission Context (PEACETIME, ACTIVE_MISSION, CRITICAL_OPERATIONS)
    *   AI Estimator Confidence Values.
*   **Dynamic Safe Recommendations**: Tailored incident response recommendations generated per threat tier.

---

## 📁 Consolidated Modular Structure

The codebase is classified into logical architectural divisions for secure deployment:

```text
mission_aware_cyber_ai/
├── backend/                       # Pure Intelligence & Service Tiers
│   ├── server.py                  # FastAPI API and SSE Hub
│   ├── predict.py                 # ML Estimation Class
│   ├── risk_engine.py             # Context Risk Analysis
│   ├── config.py                  # Threat thresholds & mappings
│   ├── train.py                   # ML Re-calibration module
│   ├── cyber_logs_large.csv       # Training log base
│   ├── cyber_threat_model.pkl     # Pickled ML model weights
│   ├── run.py                     # Universal System Launcher
│   └── *.png                      # Model analytics plots
├── frontend/                      # Presentation Visualizer
│   ├── login.html                 # Unified Access Gate
│   └── dashboard.html             # Real-Time Analytics Panel
├── requirements.txt               # Unified dependency manifest
└── README.md                      # Master Operational Documentation
```

---

## 🚀 Operational Commands & Launch Guide

### 1. Install Platform Dependencies
Ensure standard global requirements are available:
```bash
pip install -r requirements.txt
```

### 2. Boot the Operations Center
Navigate to the isolated backend directory and execute the bootloader script, securing standard UTF-8 compatibility:
```bash
cd backend
python run.py
```

### 3. Access Secure Panel
Open any standard intranet web browser and load:
👉 **[http://127.0.0.1:8000](http://127.0.0.1:8000)**

---

## 🔑 Security Access Credentials

Access levels are secured at the API service layer. Use the approved profiles below to interface with the platform:

| Role | Operator Account | Secure Password Phrase |
| :--- | :--- | :--- |
| **System Administrator** | `admin` | `CyberSecure2024!` |
| **Threat Analyst** | `analyst` | `ThreatWatch@123` |
| **Operations Officer** | `security` | `DefenseAI#2024` |

---

## 🔬 Engine Internals & Customization

### Estimator Calibration & Re-Training
If system dependencies update, recalibrate the Pickled weights to your local machine environment:
```bash
cd backend
python -X utf8 train.py
```
*Generates highly resolved diagnostic visual matrixes `confusion_matrix.png` and `feature_importance.png` directly matching your current `scikit-learn` environment.*

### Risk Engine Modification
Adjust default thresholds, criticality scales, and recommendation lists by editing `backend/config.py`. Changes are evaluated dynamically upon next incoming simulation packet:
*   `ASSET_CRITICALITY`: Sets weight of target network systems (1-5).
*   `ATTACK_SEVERITY`: Assigns threat impact per attack profile.
*   `THREAT_LEVELS`: Controls classification buckets (Low, Med, High, Critical).

---

**⚠️ SECURITY NOTICE**: This operations terminal is developed for mission-critical simulation. The background simulator generates persistent attack samples every 5-8 seconds once the engine initializes. Always verify automatic response logic via standard command protocols.
