"""
Parses a DNS query log CSV into normalized Events.

Format (header row expected):
    timestamp,src_ip,query,query_type,response

Flags unusually long query labels here as a lightweight signal — classic
DNS tunneling encodes data into subdomain labels, making them far longer
than a normal hostname. The correlation engine does the heavier lifting
(many such queries to the same base domain = likely tunneling; queries at
suspiciously regular intervals = likely C2 beaconing).
"""

import csv
from .schema import Event

LONG_LABEL_THRESHOLD = 40  # characters in a single DNS label


def _longest_label(query: str) -> int:
    return max((len(label) for label in query.rstrip(".").split(".")), default=0)


def parse_file(path: str):
    events = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            query = row["query"]
            longest = _longest_label(query)
            action = "suspicious_long_label" if longest >= LONG_LABEL_THRESHOLD else "dns_query"

            events.append(Event(
                timestamp=row["timestamp"],
                source="dns",
                src_ip=row["src_ip"],
                action=action,
                detail={
                    "query": query,
                    "query_type": row["query_type"],
                    "response": row["response"],
                    "longest_label_length": longest,
                },
                raw=",".join(row.values()),
            ))
    return events
