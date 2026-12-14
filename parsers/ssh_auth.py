"""
Parses Linux SSH auth log lines (the format /var/log/auth.log or
journalctl -u ssh typically produces) into normalized Events.

Handles:
    Failed password for <user> from <ip> port <port> ssh2
    Failed password for invalid user <user> from <ip> port <port> ssh2
    Accepted password for <user> from <ip> port <port> ssh2
    Accepted publickey for <user> from <ip> port <port> ssh2
"""

import re
import datetime
from .schema import Event

LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Failed|Accepted)\s+(?P<method>\w+)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+(?P<port>\d+)"
)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _to_iso(month: str, day: str, time_str: str, year: int) -> str:
    dt = datetime.datetime(year, _MONTHS[month], int(day),
                            *(int(p) for p in time_str.split(":")))
    return dt.isoformat()


def parse_line(line: str, year: int = 2026) -> Event | None:
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    is_invalid_user = "invalid user" in line
    action = "accepted_login" if g["status"] == "Accepted" else "failed_login"

    return Event(
        timestamp=_to_iso(g["month"], g["day"], g["time"], year),
        source="ssh_auth",
        src_ip=g["ip"],
        action=action,
        dest_port=22,
        user=g["user"],
        detail={
            "auth_method": g["method"],
            "invalid_user": is_invalid_user,
            "src_port": int(g["port"]),
        },
        raw=line.strip(),
    )


def parse_file(path: str, year: int = 2026):
    events = []
    with open(path) as f:
        for line in f:
            ev = parse_line(line, year)
            if ev:
                events.append(ev)
    return events
