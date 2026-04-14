"""
log_parser.py
Parses raw log lines into a consistent dictionary format.

Real logs come in dozens of formats (Apache, Windows Event, Syslog, CEF, JSON...).
This module normalizes all of them into one standard structure so the
rest of the pipeline doesn't have to care about the source format.

Standard output format:
{
    "timestamp": "2024-05-01 09:00:01",
    "level":     "WARN",
    "user":      "admin",
    "action":    "LOGIN",
    "ip":        "203.0.113.5",
    "status":    "FAILED",
    "extra":     { any other key-value pairs from the log line },
    "source":    "auth.log",
    "raw":       original line
}
"""

import re
from datetime import datetime


# Regex to pull a timestamp from the start of a log line
TIMESTAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")

# Log severity levels we recognize
KNOWN_LEVELS = {"DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL"}


def parse_and_normalize(raw_logs):
    """
    Takes the list of raw log dicts from log_collector
    and returns a list of normalized log dicts.
    """
    normalized = []

    for entry in raw_logs:
        parsed = _parse_line(entry["line"], entry["source"])
        if parsed:
            normalized.append(parsed)

    print(f"  Normalized {len(normalized)} / {len(raw_logs)} log entries.")
    return normalized


def _parse_line(line, source):
    """
    Parse a single log line into a structured dict.
    Handles the key=value format used in the demo logs,
    but also falls back gracefully for other formats.
    """
    result = {
        "timestamp": None,
        "level": "INFO",
        "user": "unknown",
        "action": "UNKNOWN",
        "ip": None,
        "status": None,
        "extra": {},
        "source": source,
        "raw": line,
    }

    # --- Extract timestamp ---
    ts_match = TIMESTAMP_RE.search(line)
    if ts_match:
        result["timestamp"] = ts_match.group(1)
        # Remove timestamp from working string so we can parse the rest
        line_body = line[ts_match.end():].strip()
    else:
        line_body = line

    # --- Extract log level ---
    tokens = line_body.split()
    if tokens and tokens[0].upper() in KNOWN_LEVELS:
        result["level"] = tokens[0].upper()
        line_body = " ".join(tokens[1:])  # remove level from working string

    # --- Parse key=value pairs ---
    kv_pairs = re.findall(r"(\w+)=([^\s]+)", line_body)
    for key, value in kv_pairs:
        key_lower = key.lower()
        if key_lower == "user":
            result["user"] = value
        elif key_lower == "action":
            result["action"] = value.upper()
        elif key_lower == "ip":
            result["ip"] = value
        elif key_lower == "status":
            result["status"] = value.upper()
        else:
            result["extra"][key_lower] = value

    return result


def to_datetime(timestamp_str):
    """
    Helper: convert a timestamp string to a Python datetime object.
    Used by the timeline builder.
    """
    if not timestamp_str:
        return datetime.min
    try:
        return datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return datetime.min
