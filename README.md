# ☣ ReaperScan – Red-Teaming Core ☣

> **"Hunt Leaks. Kill Breaches."**

ReaperScan is a high-performance, autonomous security auditing unit designed for rapid reconnaissance and breach analysis. Built by **Sajid Inamdar**, it combines real-world tools with advanced OSINT vectors to map attack surfaces and identify critical data leaks.

---

## ⚡ Core Capabilities
- **Digital Recon:** Passive subdomain enumeration via CT Logs & HackerTarget APIs.
- **Nmap Engine:** Real-time port scanning and service fingerprinting.
- **Breach Intelligence:** Context-aware data leak detection (identifies `.env`, `.git`, backups, and SQL exports).
- **WAF Stealth:** Detects Cloudflare, Akamai, AWS WAF, and others.
- **Header Auditing:** NIST/ISO aligned security header compliance mapping.
- **Cloud Leak Detector:** Scans for open and listable AWS S3 buckets.
- **Auto-Hardening:** Generates patch recommendations for every identified vulnerability.

---

## 🛠 Installation

### 1. Prerequisites
Ensure you have **Python 3.8+** installed. ReaperScan also requires **Nmap** for real-time network auditing.
- **Download Nmap:** [nmap.org/download.html](https://nmap.org/download.html)

### 2. Setup
Clone the repository and enter the directory:
```bash
git clone https://github.com/sajidinamdar/ReaperScan.git
cd ReaperScan
```

---

## 💻 Usage

Run the main engine:
```bash
python reaperscan.py
```

### 🕹️ Interactive Workflow:
1.  **Dependency Check:** Select `[1] AUTO-INSTALL` to automatically install all Python libraries.
2.  **Target Verification:** Enter the website URL. ReaperScan will verify if the target is live before scanning.
3.  **Legal Consent:** Confirm authorization to proceed with the audit.
4.  **Real-Time Report:** All findings are displayed directly in your terminal with high-contrast hacker aesthetics.

---

## 📂 Project Logic
- `reaperscan.py`: The orchestrator and UI engine.
- `modules/`: Specialized auditing units (Nmap, WAF, Cloud, Sensitive Files).
- `data/`: Digital fingerprint databases for WAFs and Tech Stacks.

---

## ⚠️ Legal Disclaimer
**Created by Sajid Inamdar.**
This tool is for educational and authorized security testing purposes only. Usage of ReaperScan for attacking targets without prior mutual consent is strictly prohibited and illegal. The developer is not responsible for any misuse.

**Note:** No automated security tool is 100% accurate. Results may include false positives or false negatives. Manual verification of all findings is highly recommended.

---
**☣ STATUS: [REAPING_MODE_ACTIVE] ☣**
