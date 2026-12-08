#!/usr/bin/env python3
"""Generate SYNTHETIC server logs for testing log_analyzer.py.

All IPs come from RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) or private space, and all hostnames/usernames are fictional.
Output is deterministic (fixed seed) so the report is reproducible.

Produces:
  sample_auth.log    - Linux auth.log (sshd) style
  sample_access.log  - Nginx/Apache "combined" style
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent  # write next to this script

random.seed(1337)
HOST = "srv-demo01"
D1 = datetime(2026, 12, 1)  # Tue

auth = []    # (datetime, line)
access = []  # (datetime, line)


def port():
    return random.randint(20000, 65000)


def pid():
    return random.randint(1000, 30000)


def syslog(ts, msg, proc="sshd"):
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} {HOST} {proc}[{pid()}]: {msg}"


def fail(ts, ip, user, valid=True):
    if not valid:
        auth.append((ts, syslog(ts, f"Invalid user {user} from {ip} port {port()}")))
        auth.append((ts, syslog(ts, f"Failed password for invalid user {user} from {ip} port {port()} ssh2")))
    else:
        auth.append((ts, syslog(ts, f"Failed password for {user} from {ip} port {port()} ssh2")))


def ok(ts, ip, user, method="password"):
    auth.append((ts, syslog(ts, f"Accepted {method} for {user} from {ip} port {port()} ssh2")))


# ---------- 1. Routine noise: typos followed by a successful login ----------
for day in range(4):
    for user, ip in [("alice", "192.0.2.10"), ("bob", "192.0.2.11"), ("carol", "10.0.5.23")]:
        t = D1 + timedelta(days=day, hours=random.randint(8, 16), minutes=random.randint(0, 59))
        for _ in range(random.choice([0, 1, 2])):
            fail(t, ip, user)
            t += timedelta(seconds=random.randint(8, 40))
        ok(t, ip, user)
        auth.append((t, syslog(t, f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)", "sshd")))

# one user fumbling slowly (6 failures over ~2h, then success) -> "suspicious", low
t = D1 + timedelta(days=1, hours=13)
for _ in range(6):
    fail(t, "192.0.2.14", "bob")
    t += timedelta(minutes=random.randint(15, 25))
ok(t, "192.0.2.14", "bob")

# a stray 3-failure typo from a lone IP, no success
t = D1 + timedelta(days=2, hours=13)
for _ in range(3):
    fail(t, "198.51.100.200", "alice")
    t += timedelta(seconds=random.randint(20, 50))

# unrelated sshd/cron chatter
for h in (1, 7, 12, 19):
    ts = D1 + timedelta(days=1, hours=h)
    auth.append((ts, syslog(ts, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", "CRON")))

# ---------- 2. High-volume brute force on root (pure failure) ----------
t = D1 + timedelta(days=1, hours=2, minutes=13, seconds=5)
for _ in range(84):
    fail(t, "203.0.113.45", "root")
    t += timedelta(seconds=random.randint(1, 3))

# ---------- 3. Brute force then SUCCESS (possible compromise) ----------
t = D1 + timedelta(days=2, hours=3, minutes=41)
for _ in range(27):
    fail(t, "198.51.100.23", "admin")
    t += timedelta(seconds=random.randint(4, 8))
ok(t, "198.51.100.23", "admin")

# ---------- 4. Username spraying / enumeration (slow, no burst) ----------
spray_users = ["test", "guest", "oracle", "postgres", "ubuntu", "pi", "ftp", "git", "user",
               "tomcat", "mysql", "support", "jenkins", "hadoop", "nagios", "www-data", "backup", "demo"]
t = D1 + timedelta(days=2, hours=14, minutes=20)
for u in spray_users:
    fail(t, "203.0.113.77", u, valid=False)
    t += timedelta(seconds=random.randint(25, 45))

# ---------- 5. Distributed low-and-slow attack on root ----------
for i in range(100, 106):
    t = D1 + timedelta(days=3, hours=10, minutes=random.randint(0, 59))
    for _ in range(4):
        fail(t, f"198.51.100.{i}", "root")
        t += timedelta(minutes=random.randint(20, 70))

# ---------- 6. Off-hours SUCCESSFUL logins (no prior failures / 1 failure) ----------
ok(D1 + timedelta(days=1, hours=23, minutes=47, seconds=12), "192.0.2.50", "dave", "publickey")
t = D1 + timedelta(days=3, hours=4, minutes=10)
fail(t, "192.0.2.51", "eve")
ok(t + timedelta(seconds=19), "192.0.2.51", "eve")

# =================== Web access log (Nginx combined) ===================
UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"


def web(ts, ip, method, path, status, ua=UA_BROWSER, user="-", size=None):
    size = size if size is not None else random.randint(200, 9000)
    access.append((ts, f'{ip} - {user} [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'))


# normal traffic
for _ in range(120):
    ts = D1 + timedelta(days=random.randint(0, 3), hours=random.randint(8, 18), minutes=random.randint(0, 59),
                        seconds=random.randint(0, 59))
    web(ts, random.choice(["192.0.2.10", "192.0.2.11", "192.0.2.12", "10.0.5.23"]), "GET",
        random.choice(["/", "/index.html", "/products", "/about", "/static/app.js"]), 200)

# normal login with one typo
t = D1 + timedelta(days=1, hours=9, minutes=5)
web(t, "192.0.2.10", "POST", "/login", 401)
web(t + timedelta(seconds=15), "192.0.2.10", "POST", "/login", 302, user="alice")

# Hydra-style credential brute force against /login
t = D1 + timedelta(days=2, hours=1, minutes=30)
for _ in range(40):
    web(t, "203.0.113.99", "POST", "/login", 401, ua="Mozilla/4.0 (Hydra)", size=512)
    t += timedelta(seconds=1)

# credential stuffing against wp-login with a normal-looking UA, slower
t = D1 + timedelta(days=3, hours=2, minutes=0)
for _ in range(25):
    web(t, "198.51.100.77", "POST", "/wp-login.php", 403)
    t += timedelta(seconds=random.randint(3, 6))

# SQL injection probing
t = D1 + timedelta(days=1, hours=5, minutes=2)
for p in ["/products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--",
          "/products?id=1%27%20OR%201=1--", "/search?q=1;DROP%20TABLE%20users"]:
    web(t, "203.0.113.150", "GET", p, 500, ua="sqlmap/1.7.11#stable (https://sqlmap.org)")
    t += timedelta(seconds=2)

# path traversal
web(D1 + timedelta(days=1, hours=6), "203.0.113.151", "GET", "/static/../../../../etc/passwd", 404)

# --------------------------- write files ---------------------------
for name, rows in (("sample_auth.log", auth), ("sample_access.log", access)):
    rows.sort(key=lambda r: r[0])
    with open(OUT_DIR / name, "w") as fh:
        fh.write("\n".join(line for _, line in rows) + "\n")
    print(f"wrote {name}: {len(rows)} lines")
