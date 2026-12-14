"""
Parses a simple firewall/connection-log CSV into normalized Events.

Format (header row expected):
    timestamp,src_ip,dest_ip,dest_port,protocol,action

Where action is ALLOW or DENY. A fast sequence of DENY entries across many
dest_ports from the same src_ip is the classic port-scan signature — the
detection engine looks for exactly that pattern.
"""

import csv
from .schema import Event


def parse_file(path: str):
    events = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            action = "connection_allowed" if row["action"].upper() == "ALLOW" else "connection_denied"
            events.append(Event(
                timestamp=row["timestamp"],
                source="firewall",
                src_ip=row["src_ip"],
                dest_ip=row["dest_ip"],
                dest_port=int(row["dest_port"]),
                action=action,
                detail={"protocol": row["protocol"]},
                raw=",".join(row.values()),
            ))
    return events
