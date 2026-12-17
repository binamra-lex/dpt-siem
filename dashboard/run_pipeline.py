"""
run_pipeline.py — runs the full DPT pipeline (parse -> detect ->
correlate) against a folder of log files and seeds the dashboard's database.

Usage:
    python run_pipeline.py              # one-off run against ../sample-logs

The dashboard (app.py) also calls run() automatically whenever the log
files change, so you normally don't need to run this by hand.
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

# (file name, parser) — a missing or half-written file is skipped, not fatal,
# so a log folder that only has some of the sources still works.
LOG_SOURCES = [
    ("auth.log", ssh_auth),
    ("access.log", web_access),
    ("firewall.csv", firewall),
    ("dns.csv", dns),
]


LAST_EVENTS = []   # most recent parsed events (the dashboard shows these as a live stream)


def run(log_dir=None, verbose=True):
    """Parse every log in log_dir, detect, correlate, and reseed the DB.
    Returns (event_count, alert_count, incident_count)."""
    log_dir = log_dir or SAMPLE_LOGS
    events = []
    for name, parser in LOG_SOURCES:
        path = os.path.join(log_dir, name)
        if not os.path.exists(path):
            continue
        try:
            events += parser.parse_file(path)
        except Exception as exc:  # e.g. a row caught mid-write; next change retries
            if verbose:
                print(f"[!] Skipped {name}: {exc}")
    global LAST_EVENTS
    LAST_EVENTS = events
    if verbose:
        print(f"[*] Parsed {len(events)} normalized events from {log_dir}")

    rules = detection_engine.load_rules(RULES_PATH)
    alerts = detection_engine.run_rules(rules, events)
    if verbose:
        print(f"[*] Detection engine fired {len(alerts)} alerts")

    incidents = correlation_engine.correlate(alerts, events)
    if verbose:
        print(f"[*] Correlation engine produced {len(incidents)} incident(s)")

    db.init_schema()
    db.reseed(incidents, alerts)
    return len(events), len(alerts), len(incidents)


def main():
    run(SAMPLE_LOGS, verbose=True)
    print("[+] Dashboard database seeded. Run: python app.py")


if __name__ == "__main__":
    main()
