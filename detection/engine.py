"""
detection/engine.py — evaluates rules/detection_rules.json against a list
of normalized Events (from any/all of the parsers) and produces Alerts.

Three rule types:
  "simple"            — any single event matching `match` fires an alert.
  "threshold"         — N or more matching events, grouped by `group_by`,
                         within `window_seconds`, fires ONE alert for that
                         group (e.g. 5+ failed SSH logins from one IP).
  "threshold_distinct" — like threshold, but counts DISTINCT values of
                         `distinct_field` within the window rather than raw
                         event count (e.g. 8+ distinct ports touched by one
                         IP = a port scan, regardless of how many packets).

This file deliberately knows nothing about SSH, HTTP, or DNS specifically —
it only operates on the normalized Event shape from parsers/schema.py and
whatever a rule's `match` dict says to look for.
"""

import json
import datetime
from collections import defaultdict, deque


def _event_matches(event, match: dict) -> bool:
    for key, expected in match.items():
        if getattr(event, key, None) != expected:
            return False
    return True


def _parse_ts(event) -> datetime.datetime:
    return datetime.datetime.fromisoformat(event.timestamp)


def load_rules(path: str) -> list:
    with open(path) as f:
        return json.load(f)


def run_simple_rule(rule: dict, events: list) -> list:
    alerts = []
    for event in events:
        if _event_matches(event, rule["match"]):
            alerts.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "mitre": rule["mitre"],
                "description": rule["description"],
                "timestamp": event.timestamp,
                "src_ip": event.src_ip,
                "supporting_events": [event.to_dict()],
            })
    return alerts


def run_threshold_rule(rule: dict, events: list, distinct=False) -> list:
    matching = sorted(
        [e for e in events if _event_matches(e, rule["match"])],
        key=_parse_ts,
    )
    window = datetime.timedelta(seconds=rule["window_seconds"])
    group_by = rule["group_by"]
    threshold = rule["threshold"]
    distinct_field = rule.get("distinct_field")

    groups = defaultdict(deque)  # group_key -> deque of (timestamp, event)
    fired_groups = set()
    alerts = []

    for event in matching:
        key = getattr(event, group_by)
        if key in fired_groups:
            continue  # already alerted for this group; avoid duplicate noise

        t = _parse_ts(event)
        dq = groups[key]
        dq.append((t, event))

        # drop anything that's fallen outside the window
        while dq and (t - dq[0][0]) > window:
            dq.popleft()

        if distinct:
            count = len({getattr(e, distinct_field) for _, e in dq})
        else:
            count = len(dq)

        if count >= threshold:
            alerts.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "mitre": rule["mitre"],
                "description": rule["description"],
                "timestamp": event.timestamp,
                "src_ip": key,
                "supporting_events": [e.to_dict() for _, e in dq],
            })
            fired_groups.add(key)

    return alerts


def run_rules(rules: list, events: list) -> list:
    all_alerts = []
    for rule in rules:
        if rule["type"] == "simple":
            all_alerts.extend(run_simple_rule(rule, events))
        elif rule["type"] == "threshold":
            all_alerts.extend(run_threshold_rule(rule, events, distinct=False))
        elif rule["type"] == "threshold_distinct":
            all_alerts.extend(run_threshold_rule(rule, events, distinct=True))
    return sorted(all_alerts, key=lambda a: a["timestamp"])
