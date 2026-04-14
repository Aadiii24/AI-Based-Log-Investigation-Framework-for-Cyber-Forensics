"""
report_generator.py

Generates a structured forensic report from the attack timeline.
The report is designed to be readable by both technical investigators
and non-technical stakeholders (law enforcement, management).

Output: plain text file saved to the reports/ folder.
"""

import os
from datetime import datetime


def generate_report(timeline, output_path="reports/forensic_report.txt"):
    """
    Writes the full forensic report to a text file.
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    lines = []
    lines += _header()
    lines += _summary(timeline)
    lines += _detailed_sessions(timeline)
    lines += _footer()

    report_text = "\n".join(lines)

    with open(output_path, "w") as f:
        f.write(report_text)

    # Also print a short version to the console
    print("\n" + "=" * 60)
    print("  FORENSIC REPORT SUMMARY")
    print("=" * 60)
    for session in timeline:
        print(f"\n  Attacker IP : {session['attacker_ip']}")
        print(f"  Time Window : {session['first_seen']} → {session['last_seen']}")
        print(f"  Events      : {session['event_count']}")
        print(f"  Stages      : {' → '.join(session['attack_stages'])}")
        for event in session["events"]:
            print(f"    [{event.get('timestamp', 'N/A')}] {event['action']} | {event['threat_reason']}")


def _header():
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return [
        "=" * 70,
        "  CYBERX SENTINEL — FORENSIC INVESTIGATION REPORT",
        "  AI-Based Log Investigation Framework",
        "  Marwadi University, Rajkot | Team CyberX Sentinel",
        "=" * 70,
        f"  Report Generated : {now}",
        "=" * 70,
        "",
    ]


def _summary(timeline):
    total_events = sum(s["event_count"] for s in timeline)
    all_ips = [s["attacker_ip"] for s in timeline]
    lines = [
        "EXECUTIVE SUMMARY",
        "-" * 40,
        f"Total Suspicious Sessions Detected : {len(timeline)}",
        f"Total Anomalous Events             : {total_events}",
        f"Unique Attacker IPs                : {len(set(all_ips))}",
        "",
        "Attack sessions (most active first):",
    ]
    for i, session in enumerate(timeline, 1):
        lines.append(
            f"  {i}. IP={session['attacker_ip']} | "
            f"Events={session['event_count']} | "
            f"Stages: {' → '.join(session['attack_stages'])}"
        )
    lines.append("")
    return lines


def _detailed_sessions(timeline):
    lines = [
        "DETAILED ATTACK TIMELINE",
        "-" * 40,
        "",
    ]
    for i, session in enumerate(timeline, 1):
        lines += [
            f"SESSION {i}",
            f"  Attacker IP       : {session['attacker_ip']}",
            f"  First Seen        : {session['first_seen']}",
            f"  Last Seen         : {session['last_seen']}",
            f"  Users Targeted    : {', '.join(session['users_targeted'])}",
            f"  Log Sources       : {', '.join(session['sources_involved'])}",
            f"  Attack Stages     : {' → '.join(session['attack_stages'])}",
            "",
            "  Event Log:",
        ]
        for event in session["events"]:
            lines.append(
                f"    [{event.get('timestamp', 'N/A')}] "
                f"[{event.get('level', 'INFO')}] "
                f"Source={event.get('source')} "
                f"User={event.get('user')} "
                f"Action={event.get('action')}"
            )
            lines.append(f"      ↳ REASON: {event['threat_reason']}")
            lines.append(f"      ↳ SCORE : {event['anomaly_score']} (lower = more suspicious)")
        lines.append("")
        lines.append("  Recommended Actions:")
        lines += _recommend(session)
        lines += ["", "-" * 40, ""]
    return lines


def _recommend(session):
    """Simple rule-based recommendations based on the attack stages found."""
    recs = []
    stages = session["attack_stages"]

    if "Initial Access" in stages:
        recs.append("  • Block IP {} immediately on the firewall.".format(session["attacker_ip"]))
        recs.append("  • Reset credentials for affected users.")

    if "Privilege Escalation" in stages:
        recs.append("  • Audit all sudo/root activity on affected systems.")
        recs.append("  • Review sudoers file for unauthorized entries.")

    if "Lateral Movement" in stages:
        recs.append("  • Isolate affected internal hosts from the network.")
        recs.append("  • Review SSH authorized_keys on all internal servers.")

    if "Data Exfiltration" in stages:
        recs.append("  • Identify and classify all data accessed by this session.")
        recs.append("  • Notify relevant stakeholders of potential data breach.")
        recs.append("  • Block outbound traffic to destination IP in firewall.")

    if not recs:
        recs.append("  • Investigate manually — anomaly is statistical in nature.")

    return recs


def _footer():
    return [
        "=" * 70,
        "  END OF REPORT",
        "  This report was auto-generated by CyberX Sentinel.",
        "  All findings should be reviewed by a qualified forensic investigator.",
        "=" * 70,
    ]
