# CyberX Sentinel — AI-Based Log Investigation Framework
**Team:** Diya Goswami, Bansi Tanna, Aditya Raj, Nidhi Akbari  
**Mentor:** Prof. Yash Vasoya | Marwadi University, Rajkot

---

## What This Does
Automatically analyzes system/network logs to:
1. Detect suspicious activity using **Isolation Forest** (ML)
2. Reconstruct the **attack timeline** across log sources
3. Generate a **forensic report** with reasons and recommendations

---

## Project Structure
```
cyberx_sentinel/
│
├── main.py               ← Run this to start everything
├── log_collector.py      ← Reads .log/.txt files from logs/ folder
├── log_parser.py         ← Normalizes all logs to a standard format
├── feature_extractor.py  ← Converts logs to ML-readable numbers
├── anomaly_detector.py   ← Isolation Forest anomaly detection
├── timeline_builder.py   ← Groups flagged events by IP & time
├── report_generator.py   ← Writes the forensic report
│
├── logs/                 ← PUT YOUR LOG FILES HERE (.log or .txt)
├── reports/              ← Report is saved here automatically
└── requirements.txt
```

---

## Setup
```bash
pip install -r requirements.txt
```

---

## How to Run

**With demo logs (no files needed):**
```bash
python main.py
```

**With your own logs:**
1. Put your `.log` or `.txt` files in the `logs/` folder
2. Each line should have: timestamp, level, key=value pairs  
   Example: `2024-05-01 09:00:01 WARN user=admin action=LOGIN ip=1.2.3.4 status=FAILED`
3. Run `python main.py`
4. Check `reports/forensic_report.txt` for results

---

## Log Format Supported
```
YYYY-MM-DD HH:MM:SS LEVEL key1=value1 key2=value2 ...
```
Recognized keys: `user`, `action`, `ip`, `status`, `bytes`, `dest_ip`, `file`, `target`

Actions: `LOGIN`, `LOGOUT`, `FILE_ACCESS`, `FILE_MODIFY`, `FILE_DELETE`,  
`SSH_CONNECT`, `PRIVILEGE_ESCALATION`, `DATA_TRANSFER`

---

## How the AI Works
- **Isolation Forest** is an unsupervised ML algorithm — it doesn't need labelled data
- It learns what "normal" looks like, then flags deviations
- Features used: failed login count, privilege actions, external IPs, data transfer size, time of day, action type
- Anomaly score: lower = more suspicious

---

## Attack Stages Detected (MITRE ATT&CK aligned)
| Action | Stage |
|--------|-------|
| LOGIN (from external IP after failures) | Initial Access |
| PRIVILEGE_ESCALATION | Privilege Escalation |
| SSH_CONNECT (to internal hosts) | Lateral Movement |
| FILE_ACCESS on sensitive paths | Discovery |
| DATA_TRANSFER (large, to external IP) | Data Exfiltration |
| FILE_DELETE | Defense Evasion |
