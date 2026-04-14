"""
anomaly_detector.py

Uses Isolation Forest — an unsupervised ML algorithm — to find anomalies
in the log feature matrix.

Why Isolation Forest?
- It doesn't need labelled training data (we rarely have that in forensics)
- Works well on high-dimensional data
- Fast even on large log volumes
- Produces an "anomaly score" we can use to rank suspicious events

Output: list of flagged log entries with an added 'anomaly_score' field
and a 'threat_reason' explanation in plain English.
"""

from sklearn.ensemble import IsolationForest
import numpy as np


# Contamination = expected fraction of anomalies.
# 0.2 means "we expect ~20% of logs to be suspicious."
# Tune this up/down depending on your environment.
CONTAMINATION = 0.2


def detect_anomalies(feature_matrix, normalized_logs):
    """
    Runs Isolation Forest on the feature matrix.
    Marks each log entry as anomalous or normal.
    Returns only the anomalous entries, with a reason attached.
    """
    X = np.array(feature_matrix)

    model = IsolationForest(
        n_estimators=100,      # number of trees in the forest
        contamination=CONTAMINATION,
        random_state=42,       # for reproducibility
        n_jobs=-1              # use all CPU cores
    )

    predictions = model.fit_predict(X)
    # Isolation Forest returns: -1 = anomaly, 1 = normal
    scores = model.score_samples(X)
    # Lower score = more anomalous

    flagged = []
    for i, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1:  # anomaly
            entry = dict(normalized_logs[i])  # copy so we don't mutate original
            entry["anomaly_score"] = round(float(score), 4)
            entry["threat_reason"] = _explain(feature_matrix[i], entry)
            flagged.append(entry)

    # Sort by anomaly score ascending (most suspicious first)
    flagged.sort(key=lambda e: e["anomaly_score"])

    print(f"  Found {len(flagged)} anomalous events out of {len(normalized_logs)} total.")
    return flagged


def _explain(features, entry):
    """
    Generates a plain-English reason for why this entry was flagged.
    Uses the feature values directly — no magic.
    """
    failed_count, is_privileged, is_external, large_transfer, hour, action_code = features

    reasons = []

    if failed_count >= 3:
        reasons.append(f"Brute force suspected: {failed_count} failed logins from {entry.get('ip')}")

    if is_privileged:
        reasons.append("Privilege escalation detected (root/admin access attempted)")

    if is_external and entry.get("action") in ("LOGIN", "SSH_CONNECT", "DATA_TRANSFER"):
        reasons.append(f"Activity from external IP: {entry.get('ip')}")

    if large_transfer:
        mb = int(entry["extra"].get("bytes", 0)) // 1_000_000
        reasons.append(f"Large data transfer: {mb} MB to {entry['extra'].get('dest_ip', 'unknown')}")

    if hour < 6 or hour >= 22:
        reasons.append(f"Unusual hour: activity at {hour:02d}:00")

    if not reasons:
        reasons.append("Statistical anomaly: behavior deviates from baseline patterns")

    return " | ".join(reasons)
