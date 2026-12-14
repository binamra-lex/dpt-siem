"""
correlation/engine.py — the genuinely hard part of this project.

The detection engine (Phase 1) produces individual alerts per rule, per
source. On their own, "a port scan happened" and "someone brute-forced
SSH" are two medium/high alerts an analyst has to notice are related
themselves. This engine does that noticing automatically: it groups
alerts (and a few raw events) by source IP, maps each one onto a kill-
chain "stage", and when enough distinct stages show up from the same IP
within a time window, raises ONE Critical incident referencing every
underlying alert and event as a single timeline — instead of leaving an
analyst to manually connect 17 separate alerts.
"""

import datetime
from collections import defaultdict

# Maps a detection rule (or a raw-event condition) onto a kill-chain stage.
# This is intentionally small and explicit — a real SOC's correlation logic
# is exactly this kind of mapping, just with many more entries.
RULE_TO_STAGE = {
    "R005": "Reconnaissance",
    "R001": "Initial Access Attempt",
    "R002": "Initial Access Attempt",
    "R004": "Credential Access",
    "R003": "Exfiltration",  # per-event signal; R006 is the aggregate version of the same signal
    "R006": "Exfiltration",
}

INCIDENT_WINDOW = datetime.timedelta(minutes=30)
MIN_STAGES_FOR_INCIDENT = 3


def compute_incident_severity(stages_present: dict, compromised: bool) -> str:
    """
    Incident severity reflects what actually happened, not just "it
    correlated so it must be Critical" — a confirmed compromised credential
    is categorically worse than a scan+scan+scan with no breach confirmed,
    and the dashboard's severity sort should actually reflect that.
    """
    if compromised:
        return "Critical"
    if "Exfiltration" in stages_present or len(stages_present) >= 4:
        return "High"
    return "Medium"


def _parse_ts(ts: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(ts)


def find_compromise_confirmation(alerts: list, raw_events: list) -> dict:
    """
    If an IP has a brute-force alert (R004) and ALSO has a successful SSH
    login afterward, that's not just an attempt anymore — it's a confirmed
    compromised credential. This needs the raw event stream, not just
    alerts, since "a login succeeded" isn't itself a detection rule (a
    successful login is normal 99% of the time — it only matters here
    because of what preceded it).
    """
    confirmations = {}  # src_ip -> the accepted_login event dict
    bruteforce_ips = {a["src_ip"] for a in alerts if a["rule_id"] == "R004"}

    for event in raw_events:
        if (event.source == "ssh_auth" and event.action == "accepted_login"
                and event.src_ip in bruteforce_ips):
            confirmations[event.src_ip] = event.to_dict()

    return confirmations


def correlate(alerts: list, raw_events: list) -> list:
    by_ip = defaultdict(list)
    for alert in alerts:
        by_ip[alert["src_ip"]].append(alert)

    compromise_confirmations = find_compromise_confirmation(alerts, raw_events)

    incidents = []
    for src_ip, ip_alerts in by_ip.items():
        stages_present = {}
        for alert in ip_alerts:
            stage = RULE_TO_STAGE.get(alert["rule_id"])
            if stage:
                stages_present.setdefault(stage, []).append(alert)

        if src_ip in compromise_confirmations:
            stages_present["Credential Compromise Confirmed"] = [compromise_confirmations[src_ip]]

        if len(stages_present) < MIN_STAGES_FOR_INCIDENT:
            continue

        timestamps = [_parse_ts(a["timestamp"]) for a in ip_alerts]
        if src_ip in compromise_confirmations:
            timestamps.append(_parse_ts(compromise_confirmations[src_ip]["timestamp"]))
        span = max(timestamps) - min(timestamps)
        if span > INCIDENT_WINDOW:
            continue  # same IP, but too spread out in time to call it one chained attack

        # Build one chronological timeline across every alert + the confirmation
        timeline = []
        for alert in ip_alerts:
            timeline.append({
                "timestamp": alert["timestamp"],
                "stage": RULE_TO_STAGE.get(alert["rule_id"], "Unmapped"),
                "label": alert["rule_name"],
                "severity": alert["severity"],
                "mitre": alert["mitre"],
            })
        if src_ip in compromise_confirmations:
            conf = compromise_confirmations[src_ip]
            timeline.append({
                "timestamp": conf["timestamp"],
                "stage": "Credential Compromise Confirmed",
                "label": f"Successful SSH login as '{conf['user']}' following brute force",
                "severity": "Critical",
                "mitre": "T1078 - Valid Accounts",
            })
        timeline.sort(key=lambda t: t["timestamp"])

        incident_severity = compute_incident_severity(stages_present, src_ip in compromise_confirmations)

        incidents.append({
            "incident_id": f"INC-{src_ip.replace('.', '')}",
            "title": f"Multi-Stage Attack Chain from {src_ip}",
            "src_ip": src_ip,
            "severity": incident_severity,
            "stages": sorted(stages_present.keys()),
            "start_time": min(timestamps).isoformat(),
            "end_time": max(timestamps).isoformat(),
            "timeline": timeline,
            "summary": (
                f"{src_ip} progressed through {len(stages_present)} distinct attack stages "
                f"({', '.join(sorted(stages_present.keys()))}) within "
                f"{int(span.total_seconds() / 60)} minutes — consistent with a single, "
                f"deliberate, multi-stage attack rather than unrelated noise."
            ),
        })

    return incidents
