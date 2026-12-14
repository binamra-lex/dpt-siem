"""
run_pipeline.py — runs the full DPT pipeline (parse -> detect ->
correlate) against the sample logs and seeds the dashboard's database.
Run this once before starting the dashboard, and again any time the log
files change.

Usage:
    python3 run_pipeline.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from parsers import ssh_auth, web_access, firewall, dns
from detection import engine as detection_engine
from correlation import engine as correlation_engine
import db

SAMPLE_LOGS = os.path.join(os.path.dirname(__file__), "..", "sample-logs")
RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "rules", "detection_rules.json")


def main():
    events = []
    events += ssh_auth.parse_file(os.path.join(SAMPLE_LOGS, "auth.log"))
    events += web_access.parse_file(os.path.join(SAMPLE_LOGS, "access.log"))
    events += firewall.parse_file(os.path.join(SAMPLE_LOGS, "firewall.csv"))
    events += dns.parse_file(os.path.join(SAMPLE_LOGS, "dns.csv"))
    print(f"[*] Parsed {len(events)} normalized events from 4 log sources")

    rules = detection_engine.load_rules(RULES_PATH)
    alerts = detection_engine.run_rules(rules, events)
    print(f"[*] Detection engine fired {len(alerts)} alerts")

    incidents = correlation_engine.correlate(alerts, events)
    print(f"[*] Correlation engine produced {len(incidents)} incident(s)")

    db.init_schema()
    db.reseed(incidents, alerts)
    print("[+] Dashboard database seeded. Run: python3 app.py")


if __name__ == "__main__":
    main()
