"""
schema.py — the one normalized event shape every parser in DPT produces.

Every log source (SSH auth, web access, firewall, DNS) looks completely
different in its raw form. The detection and correlation engines only ever
work with THIS shape — that separation is what lets one rule engine run
against four unrelated log formats without knowing anything about their
original syntax.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Event:
    timestamp: str          # ISO 8601
    source: str              # "ssh_auth" | "web_access" | "firewall" | "dns"
    src_ip: str
    action: str               # e.g. "failed_login", "http_request", "connection_denied", "dns_query"
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    user: Optional[str] = None
    detail: dict = field(default_factory=dict)   # source-specific extra fields
    raw: str = ""

    def to_dict(self):
        return asdict(self)
