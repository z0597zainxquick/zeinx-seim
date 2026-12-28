# 🛡️ ZEINX CYBER SIEM --------------- love zein)
**With ZEINX SIEM, you can learn SOC safely.**

ZEINX SIEM is a real-world, lightweight Security Information and Event Management (SIEM) platform designed to help cybersecurity students and aspiring Blue Teamers practice log analysis, threat detection, and incident response hands-on in a safe, transparent environment.
-----------==============-------------------- 
# 🎯 What You Will Learn:
* **Log Ingestion & Telemetry:** See how Windows Security Events (`4624`, `4625`, `1102`, etc.) and Linux `auth.log` are collected, signed via `HMAC-SHA256`, and transmitted in real time.
* **Detection Engineering:** Explore and customize rule-based detection logic (`detection_engine.py`) without the complexity of heavy enterprise tools.
* **Threat Intelligence & Honeypots:** Practice alert triage, IP reputation enrichment (`AbuseIPDB`), and attacker behavior analysis using built-in honeypot ingestion.

--  -         --

## 📋 Requirements
* **OS:** Kali Linux / Debian / Ubuntu (bare-metal or Virtual Machine).
* **Privileges & Network:** Active internet connection during installation and `sudo` privileges.
* **Runtime:** Node.js `20.19+` or `22.12+` (automatically verified by the installer).

---

## 🚀 Installation & Quick Start

1. **Clone the repository and enter the directory:**
```bash
git clone https://github.com
cd zeinx-siem
```

2. **Run the installer (One-Time Setup):**
```bash
bash install.sh
```
*(Note: Run this command as your regular user, **without** `sudo`.)*

3. **Start the SIEM platform:**
 bash
bash start.sh
