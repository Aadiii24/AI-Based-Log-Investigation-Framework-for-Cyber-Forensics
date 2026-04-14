"""
feature_extractor.py

Converts normalized log entries into a numerical feature matrix
that the anomaly detection model can work with.

Features we extract per log entry:
  - failed_login_count:  how many FAILED logins came from the same IP so far
  - is_privileged_action: 1 if the action involves privilege / root access
  - is_external_ip:       1 if the source IP is outside the 192.168.x.x range
  - large_data_transfer:  1 if bytes transferred > 100 MB
  - hour_of_day:          0-23 (unusual hours = suspicious)
  - action_code:          numeric encoding of the action type
"""

import re
from collections import defaultdict


# Map action strings to numeric codes for the ML model
ACTION_MAP = {
    "LOGIN":               0,
    "LOGOUT":              1,
    "FILE_ACCESS":         2,
    "FILE_MODIFY":         3,
    "FILE_DELETE":         4,
    "SSH_CONNECT":         5,
    "PRIVILEGE_ESCALATION": 6,
    "DATA_TRANSFER":       7,
    "UNKNOWN":             8,
}

# Threshold for what counts as "large" data transfer (bytes)
LARGE_TRANSFER_BYTES = 100_000_000  # 100 MB


def extract_features(normalized_logs):
    """
    Returns a 2D list (matrix) of features, one row per log entry.
    Also returns the failed-login counter for use in reporting.
    """
    # Track how many times each IP has failed to log in
    failed_logins_per_ip = defaultdict(int)

    feature_matrix = []

    for entry in normalized_logs:
        # --- Failed login counter (rolling, per IP) ---
        ip = entry.get("ip") or "0.0.0.0"
        if entry["action"] == "LOGIN" and entry.get("status") == "FAILED":
            failed_logins_per_ip[ip] += 1
        failed_count = failed_logins_per_ip[ip]

        # --- Privileged action? ---
        is_privileged = 1 if entry["action"] in ("PRIVILEGE_ESCALATION",) else 0

        # --- External IP? (not 192.168.x.x or 10.x.x.x = internal) ---
        is_external = 0
        if ip and not (ip.startswith("192.168.") or ip.startswith("10.")):
            is_external = 1

        # --- Large data transfer? ---
        bytes_transferred = int(entry["extra"].get("bytes", 0))
        large_transfer = 1 if bytes_transferred > LARGE_TRANSFER_BYTES else 0

        # --- Hour of day ---
        hour = 12  # default to noon if no timestamp
        if entry.get("timestamp"):
            try:
                hour = int(entry["timestamp"][11:13])
            except (IndexError, ValueError):
                pass

        # --- Action code ---
        action_code = ACTION_MAP.get(entry["action"], ACTION_MAP["UNKNOWN"])

        feature_matrix.append([
            failed_count,
            is_privileged,
            is_external,
            large_transfer,
            hour,
            action_code,
        ])

    print(f"  Extracted {len(feature_matrix[0])} features for {len(feature_matrix)} entries.")
    return feature_matrix
