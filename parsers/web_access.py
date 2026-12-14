"""
Parses nginx/Apache "combined" format access log lines into normalized
Events.

Format:
    <ip> - - [<timestamp>] "<method> <path> <protocol>" <status> <size> "<referer>" "<user_agent>"
"""

import re
import datetime
from .schema import Event

LINE_RE = re.compile(
    r'^(?P<ip>[\d.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d+)\s+(?P<size>\S+)\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)

# Known scanner / attack-tool user agents — a classic, simple detection signal
SCANNER_UA_PATTERNS = ["sqlmap", "nikto", "nmap", "masscan", "gobuster", "ffuf", "dirbuster"]

# Simple SQLi/XSS/path-traversal pattern signals in the request path/query
ATTACK_PATH_PATTERNS = [
    r"union\s+select", r"or\s+1=1", r"'\s*or\s*'", r"<script", r"\.\./\.\./", r"etc/passwd",
]


def _to_iso(ts: str) -> str:
    # e.g. "12/Dec/2026:10:16:00 +0000"
    dt = datetime.datetime.strptime(ts.split(" ")[0], "%d/%b/%Y:%H:%M:%S")
    return dt.isoformat()


def classify(path: str, ua: str) -> tuple[str, dict]:
    """Returns (action, extra_detail) based on simple signature matching."""
    ua_lower = ua.lower()
    for pattern in SCANNER_UA_PATTERNS:
        if pattern in ua_lower:
            return "scanner_useragent", {"matched_pattern": pattern}

    path_lower = path.lower()
    for pattern in ATTACK_PATH_PATTERNS:
        if re.search(pattern, path_lower):
            return "attack_pattern_in_request", {"matched_pattern": pattern}

    return "http_request", {}


def parse_line(line: str) -> Event | None:
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    action, extra = classify(g["path"], g["ua"])

    return Event(
        timestamp=_to_iso(g["ts"]),
        source="web_access",
        src_ip=g["ip"],
        action=action,
        detail={
            "method": g["method"],
            "path": g["path"],
            "status": int(g["status"]),
            "user_agent": g["ua"],
            **extra,
        },
        raw=line.strip(),
    )


def parse_file(path: str):
    events = []
    with open(path) as f:
        for line in f:
            ev = parse_line(line)
            if ev:
                events.append(ev)
    return events
