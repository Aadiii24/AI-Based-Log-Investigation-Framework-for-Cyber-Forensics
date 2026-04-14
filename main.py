"""
CyberX Sentinel - AI-Based Log Investigation Framework
Mentor: Prof. Yash Vasoya
"""

from log_collector import collect_logs
from log_parser import parse_and_normalize
from feature_extractor import extract_features
from anomaly_detector import detect_anomalies
from timeline_builder import build_timeline
from report_generator import generate_report


def main():
    print("=" * 60)
    print("  CyberX Sentinel — AI Log Investigation Framework")
    print("=" * 60)

    # Step 1: Collect logs from the /logs folder
    print("\n[1/6] Collecting logs...")
    raw_logs = collect_logs("logs/")

    # Step 2: Parse and normalize them into a standard structure
    print("[2/6] Parsing and normalizing logs...")
    normalized = parse_and_normalize(raw_logs)

    # Step 3: Pull out useful features (timestamps, IPs, actions, etc.)
    print("[3/6] Extracting features...")
    features = extract_features(normalized)

    # Step 4: Run AI anomaly detection on the features
    print("[4/6] Running anomaly detection (Isolation Forest)...")
    anomalies = detect_anomalies(features, normalized)

    # Step 5: Sort events into a forensic timeline
    print("[5/6] Building timeline...")
    timeline = build_timeline(anomalies)

    # Step 6: Generate the forensic report
    print("[6/6] Generating forensic report...")
    generate_report(timeline, output_path="reports/forensic_report.txt")

    print("\nDone! Report saved to: reports/forensic_report.txt")
    print("=" * 60)


if __name__ == "__main__":
    main()
