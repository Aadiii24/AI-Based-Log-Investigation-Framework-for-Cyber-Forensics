"""
log_collector.py
Collects raw log lines from .log or .txt files in a given folder.
In a real deployment, this could also pull from syslog, Windows Event Viewer,
firewall exports, or a cloud SIEM like Splunk/ELK.
"""

import os


def collect_logs(folder_path):
    """
    Read all .log and .txt files from the given folder.
    Returns a list of dicts: { 'source': filename, 'line': raw log line }
    """
    all_lines = []

    if not os.path.exists(folder_path):
        print(f"  Warning: Folder '{folder_path}' not found. Using demo logs.")
        return _get_demo_logs()

    files_found = [f for f in os.listdir(folder_path) if f.endswith((".log", ".txt"))]

    if not files_found:
        print("  No log files found. Using demo logs.")
        return _get_demo_logs()

    for filename in files_found:
        filepath = os.path.join(folder_path, filename)
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line:  # skip blank lines
                    all_lines.append({"source": filename, "line": line})

    print(f"  Loaded {len(all_lines)} log entries from {len(files_found)} file(s).")
    return all_lines


def _get_demo_logs():
    """
    Demo logs so the framework runs even without real log files.
    Covers: normal traffic, brute force, privilege escalation, data exfiltration.
    """
    demo = [
        # Normal logins
        {"source": "auth.log", "line": "2024-05-01 08:00:01 INFO user=alice action=LOGIN ip=192.168.1.10 status=SUCCESS"},
        {"source": "auth.log", "line": "2024-05-01 08:05:22 INFO user=bob action=LOGIN ip=192.168.1.11 status=SUCCESS"},
        {"source": "auth.log", "line": "2024-05-01 08:10:44 INFO user=alice action=FILE_ACCESS file=/home/alice/report.pdf"},
        # Brute force attempt
        {"source": "auth.log", "line": "2024-05-01 09:00:01 WARN user=admin action=LOGIN ip=203.0.113.5 status=FAILED"},
        {"source": "auth.log", "line": "2024-05-01 09:00:03 WARN user=admin action=LOGIN ip=203.0.113.5 status=FAILED"},
        {"source": "auth.log", "line": "2024-05-01 09:00:05 WARN user=admin action=LOGIN ip=203.0.113.5 status=FAILED"},
        {"source": "auth.log", "line": "2024-05-01 09:00:07 WARN user=admin action=LOGIN ip=203.0.113.5 status=FAILED"},
        {"source": "auth.log", "line": "2024-05-01 09:00:09 WARN user=admin action=LOGIN ip=203.0.113.5 status=FAILED"},
        # Successful break-in after brute force
        {"source": "auth.log", "line": "2024-05-01 09:01:00 INFO user=admin action=LOGIN ip=203.0.113.5 status=SUCCESS"},
        # Privilege escalation
        {"source": "system.log", "line": "2024-05-01 09:02:15 CRITICAL user=admin action=PRIVILEGE_ESCALATION target=root ip=203.0.113.5"},
        # Lateral movement
        {"source": "network.log", "line": "2024-05-01 09:05:30 WARN user=admin action=SSH_CONNECT target=192.168.1.50 ip=203.0.113.5"},
        {"source": "network.log", "line": "2024-05-01 09:06:00 WARN user=admin action=SSH_CONNECT target=192.168.1.51 ip=203.0.113.5"},
        # Data exfiltration
        {"source": "network.log", "line": "2024-05-01 09:10:00 CRITICAL user=admin action=DATA_TRANSFER bytes=504000000 dest_ip=45.33.32.156 ip=203.0.113.5"},
        # Normal activity continues in background
        {"source": "app.log", "line": "2024-05-01 09:12:00 INFO user=carol action=LOGIN ip=192.168.1.20 status=SUCCESS"},
        {"source": "app.log", "line": "2024-05-01 09:15:00 INFO user=carol action=FILE_ACCESS file=/docs/project.docx"},
    ]
    print(f"  Loaded {len(demo)} demo log entries.")
    return demo
