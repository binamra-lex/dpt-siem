"""
Generates four sample log files containing a realistic multi-stage attack
(port scan -> web scanner -> SSH brute force -> successful login -> DNS
tunneling), all from the same attacker IP within about 12 minutes, mixed in
with ordinary background traffic from unrelated IPs. This is what the
correlation engine (Phase 2) is meant to catch as ONE chained incident
instead of four disconnected low-level alerts.
"""

import csv
import random
import datetime

random.seed(42)

ATTACKER_IP = "203.0.113.50"
BENIGN_IPS = ["198.51.100.10", "198.51.100.20", "198.51.100.30", "192.0.2.77"]

BASE_TIME = datetime.datetime(2026, 12, 12, 9, 0, 0)


def ts(offset_seconds):
    return BASE_TIME + datetime.timedelta(seconds=offset_seconds)


# --- 1. Firewall log: port scan from the attacker, plus normal allowed traffic ---
def generate_firewall():
    rows = []
    # background: normal allowed connections, spread across the whole window
    for i in range(40):
        ip = random.choice(BENIGN_IPS)
        rows.append([ts(random.randint(0, 900)).isoformat(), ip, "10.0.0.5",
                     random.choice([80, 443]), "tcp", "ALLOW"])

    # the attack: a port scan — many ports, mostly denied, from one IP in a tight window
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995,
                  1433, 1723, 3306, 3389, 5900, 8080, 8443]
    for i, port in enumerate(scan_ports):
        action = "ALLOW" if port in (22, 80) else "DENY"  # only SSH/HTTP actually open
        rows.append([ts(10 + i * 2).isoformat(), ATTACKER_IP, "10.0.0.5", port, "tcp", action])

    rows.sort(key=lambda r: r[0])
    with open("firewall.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "dest_ip", "dest_port", "protocol", "action"])
        writer.writerows(rows)


# --- 2. Web access log: scanner traffic + an attack payload, plus normal browsing ---
def generate_web_access():
    lines = []

    def fmt(ip, offset, method, path, status, ua, size=512):
        t = ts(offset).strftime("%d/%b/%Y:%H:%M:%S +0000")
        return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'

    # background: normal browsing from benign IPs
    for i in range(25):
        ip = random.choice(BENIGN_IPS)
        lines.append((random.randint(0, 900), fmt(ip, random.randint(0, 900), "GET", "/index.html", 200,
                                                     "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")))

    # the attack: scanner user-agent sweeping common paths, then an explicit SQLi attempt
    scan_paths = ["/admin", "/login.php", "/wp-admin", "/.env", "/phpmyadmin", "/backup.sql"]
    offset = 60
    for path in scan_paths:
        lines.append((offset, fmt(ATTACKER_IP, offset, "GET", path, 404, "sqlmap/1.7.2#stable")))
        offset += 3

    lines.append((offset, fmt(ATTACKER_IP, offset, "GET",
                               "/products.php?id=1' OR '1'='1", 200, "sqlmap/1.7.2#stable")))

    lines.sort(key=lambda x: x[0])
    with open("access.log", "w") as f:
        for _, line in lines:
            f.write(line + "\n")


# --- 3. SSH auth log: brute force from the attacker, ending in a successful login ---
def generate_ssh_auth():
    lines = []

    def fmt(offset, status, user, ip, port, method="password", invalid=False):
        t = ts(offset)
        tstr = t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S")
        prefix = f"{tstr} webserver sshd[{random.randint(1000,9999)}]:"
        user_part = f"invalid user {user}" if invalid else user
        return f"{prefix} {status} {method} for {user_part} from {ip} port {port} ssh2"

    # background: an occasional legitimate login from a benign IP
    lines.append((5, fmt(5, "Accepted", "deploy", BENIGN_IPS[0], 51022)))

    # the attack: brute force against 'admin' and 'root', then a successful login —
    # i.e. the attacker eventually guessed correctly
    offset = 300
    usernames = ["admin", "root", "test", "administrator", "oracle", "postgres", "admin"]
    for i, user in enumerate(usernames):
        lines.append((offset, fmt(offset, "Failed", user, ATTACKER_IP, 40000 + i, invalid=(user != "admin" and user != "root"))))
        offset += 8

    lines.append((offset, fmt(offset, "Accepted", "root", ATTACKER_IP, 40099)))

    lines.sort(key=lambda x: x[0])
    with open("auth.log", "w") as f:
        for _, line in lines:
            f.write(line + "\n")


# --- 4. DNS log: normal queries, plus post-compromise tunneling-style queries ---
def generate_dns():
    rows = []
    normal_domains = ["google.com", "github.com", "cloudflare.com", "update.microsoft.com"]
    for i in range(30):
        ip = random.choice(BENIGN_IPS)
        rows.append([ts(random.randint(0, 900)).isoformat(), ip,
                     random.choice(normal_domains), "A", "NOERROR"])

    # post-compromise: long encoded-looking subdomain labels, repeated — classic tunneling shape
    offset = 760
    for i in range(8):
        label = "".join(random.choice("abcdef0123456789") for _ in range(48))
        rows.append([ts(offset).isoformat(), ATTACKER_IP, f"{label}.exfil.example-c2.net", "TXT", "NOERROR"])
        offset += 15

    rows.sort(key=lambda r: r[0])
    with open("dns.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "query", "query_type", "response"])
        writer.writerows(rows)


if __name__ == "__main__":
    generate_firewall()
    generate_web_access()
    generate_ssh_auth()
    generate_dns()
    print("Generated firewall.csv, access.log, auth.log, dns.csv")
