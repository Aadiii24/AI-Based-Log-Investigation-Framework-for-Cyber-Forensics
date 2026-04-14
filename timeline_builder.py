"""
timeline_builder.py

Takes the list of flagged anomalous events and organizes them into a
forensic timeline — sorted by time, grouped by attacker IP.

This is the "event correlation" step described in the framework:
matching events across different log sources by timestamp, IP, and user
to reconstruct the attack sequence.
"""

from collections import defaultdict
from log_parser import to_datetime


def build_timeline(anomalies):
    """
    Groups anomalous events by attacker IP and sorts them chronologically.
    Returns a list of attack sessions (one per unique IP involved).
    """
    # Group events by IP address
    sessions = defaultdict(list)
    for event in anomalies:
        ip = event.get("ip") or "unknown"
        sessions[ip].append(event)

    # Sort each IP's events by timestamp
    timeline = []
    for ip, events in sessions.items():
        events_sorted = sorted(events, key=lambda e: to_datetime(e.get("timestamp")))
        session = {
            "attacker_ip": ip,
            "event_count": len(events_sorted),
            "first_seen": events_sorted[0].get("timestamp", "N/A"),
            "last_seen": events_sorted[-1].get("timestamp", "N/A"),
            "users_targeted": list({e.get("user", "unknown") for e in events_sorted}),
            "sources_involved": list({e.get("source", "unknown") for e in events_sorted}),
            "events": events_sorted,
            "attack_stages": _identify_attack_stages(events_sorted),
        }
        timeline.append(session)

    # Sort sessions by how many events they have (most active attacker first)
    timeline.sort(key=lambda s: s["event_count"], reverse=True)

    print(f"  Built timeline with {len(timeline)} attack session(s).")
    return timeline


def _identify_attack_stages(events):
    """
    Maps the sequence of actions to known attack stages
    (loosely following the MITRE ATT&CK framework stages).
    Returns a list of identified stages in order.
    """
    stage_map = {
        "LOGIN":                "Initial Access",
        "PRIVILEGE_ESCALATION": "Privilege Escalation",
        "SSH_CONNECT":          "Lateral Movement",
        "DATA_TRANSFER":        "Data Exfiltration",
        "FILE_ACCESS":          "Discovery",
        "FILE_MODIFY":          "Impact",
        "FILE_DELETE":          "Defense Evasion",
    }

    seen_stages = []
    for event in events:
        action = event.get("action", "")
        stage = stage_map.get(action)
        if stage and stage not in seen_stages:
            seen_stages.append(stage)

    return seen_stages if seen_stages else ["Unknown Stage"]
