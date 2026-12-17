"""
live_feed.py — simulates a live environment by continuously APPENDING new
lines to the four log files, the way real servers do.

Normal traffic flows in several times a second. Every 15-30 seconds a new
attacker starts a multi-stage attack (port scan -> web scanner -> SSH brute
force -> DNS tunneling) that plays out over ~1-2 minutes, so you can watch
alerts appear and get correlated into an incident in real time.

Use it through the dashboard:   python app.py --live
Or on its own:                  python live_feed.py [log_dir]
"""

import csv
import datetime
import os
import random
import sys
import threading
import time

BENIGN_IPS = ["198.51.100.10", "198.51.100.20", "198.51.100.30", "192.0.2.77", "192.0.2.15"]
NORMAL_DOMAINS = ["google.com", "github.com", "cloudflare.com", "update.microsoft.com", "slack.com"]
NORMAL_PATHS = ["/index.html", "/about", "/products", "/contact", "/static/app.js", "/pricing"]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
SCAN_PATHS = ["/admin", "/login.php", "/wp-admin", "/.env", "/phpmyadmin", "/backup.sql", "/config.php"]
BRUTE_USERS = ["admin", "root", "test", "administrator", "oracle", "postgres", "ubuntu", "guest"]
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5900]
SERVER_IP = "10.0.0.5"
WAVE_PACE = 0.5   # <1 compresses each attack so incidents form within ~30-40s

FW_HEADER = ["timestamp", "src_ip", "dest_ip", "dest_port", "protocol", "action"]
DNS_HEADER = ["timestamp", "src_ip", "query", "query_type", "response"]


def _now():
    return datetime.datetime.now().replace(microsecond=0)


class Feed:
    """Knows the four log formats and appends one event at a time."""

    def __init__(self, log_dir):
        self.dir = log_dir
        self.auth = os.path.join(log_dir, "auth.log")
        self.web = os.path.join(log_dir, "access.log")
        self.fw = os.path.join(log_dir, "firewall.csv")
        self.dns = os.path.join(log_dir, "dns.csv")

    # -- single-event writers -------------------------------------------
    def emit(self, kind, ts, args):
        getattr(self, "_" + kind)(ts, *args)

    def _ssh(self, ts, status, user, ip, invalid=False):
        who = f"invalid user {user}" if invalid else user
        stamp = f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"
        line = (f"{stamp} webserver sshd[{random.randint(1000, 9999)}]: {status} password "
                f"for {who} from {ip} port {random.randint(30000, 60000)} ssh2\n")
        with open(self.auth, "a") as f:
            f.write(line)

    def _web(self, ts, ip, path, status, ua):
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        line = f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"\n'
        with open(self.web, "a") as f:
            f.write(line)

    def _fw(self, ts, ip, port, action):
        with open(self.fw, "a", newline="") as f:
            csv.writer(f).writerow([ts.isoformat(), ip, SERVER_IP, port, "tcp", action])

    def _dns(self, ts, ip, query):
        with open(self.dns, "a", newline="") as f:
            csv.writer(f).writerow([ts.isoformat(), ip, query, "TXT" if len(query) > 40 else "A", "NOERROR"])

    # -- traffic generators ---------------------------------------------
    def benign_event(self, ts=None):
        ts = ts or _now()
        ip = random.choice(BENIGN_IPS)
        kind = random.choice(["web", "web", "fw", "dns", "dns"])
        if kind == "web":
            self._web(ts, ip, random.choice(NORMAL_PATHS), 200, BROWSER_UA)
        elif kind == "fw":
            self._fw(ts, ip, random.choice([80, 443]), "ALLOW")
        else:
            self._dns(ts, ip, random.choice(NORMAL_DOMAINS))
        if random.random() < 0.04:  # the occasional legitimate SSH login
            self._ssh(ts, "Accepted", "deploy", BENIGN_IPS[0])

    def reset(self, backfill_minutes=10):
        """Start a clean session: empty logs + some recent normal history so
        the activity chart isn't blank on the first page load."""
        os.makedirs(self.dir, exist_ok=True)
        open(self.auth, "w").close()
        open(self.web, "w").close()
        with open(self.fw, "w", newline="") as f:
            csv.writer(f).writerow(FW_HEADER)
        with open(self.dns, "w", newline="") as f:
            csv.writer(f).writerow(DNS_HEADER)
        now = _now()
        offsets = sorted(random.randint(5, backfill_minutes * 60) for _ in range(70))
        for off in reversed(offsets):  # oldest first, so files stay chronological
            self.benign_event(now - datetime.timedelta(seconds=off))


def make_wave(ip, profile):
    """Returns [(seconds_from_start, kind, args)] for one attack.
    profile: 'full'  -> all stages + successful SSH login (Critical)
             'nocompromise' -> all stages, brute force never succeeds (High)
             'partial' -> recon + web probing only (alerts, but no incident)"""
    ev, t = [], 0.0
    ports = random.sample(SCAN_PORTS, 12)
    for p in ports:
        ev.append((t, "fw", (ip, p, "ALLOW" if p in (22, 80) else "DENY")))
        t += random.uniform(0.8, 2.0)
    t += random.uniform(3, 6)
    for path in random.sample(SCAN_PATHS, 5):
        ev.append((t, "web", (ip, path, 404, "sqlmap/1.7.2#stable")))
        t += random.uniform(1.5, 3)
    ev.append((t, "web", (ip, "/products.php?id=1' OR '1'='1", 200, "sqlmap/1.7.2#stable")))
    t += random.uniform(4, 8)

    if profile in ("full", "nocompromise"):
        for _ in range(random.randint(6, 8)):
            user = random.choice(BRUTE_USERS)
            ev.append((t, "ssh", ("Failed", user, ip, user not in ("admin", "root"))))
            t += random.uniform(1.5, 3.5)
        if profile == "full":
            ev.append((t, "ssh", ("Accepted", "root", ip, False)))
            t += random.uniform(4, 8)
        for _ in range(random.randint(5, 7)):
            label = "".join(random.choice("abcdef0123456789") for _ in range(48))
            ev.append((t, "dns", (ip, f"{label}.exfil.example-c2.net")))
            t += random.uniform(2, 5)
    return ev


def run_forever(log_dir, stop=None, speed=1.0, first_wave_in=8.0, reset=True):
    """Reset the logs, then keep appending until `stop` is set.
    speed > 1 plays everything faster (handy for demos/testing)."""
    stop = stop or threading.Event()
    feed = Feed(log_dir)
    if reset:
        feed.reset()

    pending, used_ips = [], set()
    mono = time.monotonic
    next_benign = mono()
    next_wave = mono() + first_wave_in / speed

    while not stop.is_set():
        now = mono()
        if now >= next_wave:
            while True:
                ip = f"203.0.113.{random.randint(10, 250)}"
                if ip not in used_ips:
                    used_ips.add(ip)
                    break
            profile = random.choices(["full", "nocompromise", "partial"], weights=[55, 25, 20])[0]
            pending += [(now + off * WAVE_PACE / speed, kind, args) for off, kind, args in make_wave(ip, profile)]
            print(f"[{_now():%H:%M:%S}] ATTACK started from {ip}  ({profile})", flush=True)
            next_wave = now + random.uniform(15, 30) / speed
        if now >= next_benign:
            feed.benign_event()
            next_benign = now + random.uniform(0.3, 1.0) / speed
        due = sorted(p for p in pending if p[0] <= now)
        pending = [p for p in pending if p[0] > now]
        for _, kind, args in due:
            feed.emit(kind, _now(), args)
        stop.wait(0.2)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "live-logs")
    print(f"[*] Writing live traffic to {os.path.abspath(target)} — Ctrl+C to stop")
    try:
        run_forever(target)
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
