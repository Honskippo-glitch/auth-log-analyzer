#!/usr/bin/env python3
"""
log_analyzer.py - Authentication log analysis & brute-force detection.

Parses Linux auth.log (sshd) and Apache/Nginx "combined" access logs, tallies
failed logins per source IP / targeted username, detects anomalies and writes a
Markdown security incident report.

Detections
  * Brute force .............. failures per IP >= --brute-threshold
  * Rapid sequential attempts  >= --rapid-count failures inside --rapid-window s
  * Username spraying ........ one IP failing against >= --spray-users accounts
  * Account enumeration ...... majority of attempts against non-existent users
  * Default-account probing .. attempts against >= 3 common/default usernames
  * Distributed (low & slow).. many IPs, each under threshold, hitting one user
  * Off-hours access ......... logins between --off-start and --off-end hours
  * Success after failures ... possible account compromise (CRITICAL)
  * Web attack signatures .... scanner/attack-tool User-Agents, SQLi, traversal

SAFETY: only intended for sanitized or synthetic logs. The tool aborts if it
sees public IPs outside documentation/private ranges unless --force is given.

Usage
  python log_analyzer.py sample_auth.log sample_access.log -o security_report.md
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

try:  # optional, nicer tables if installed
    from tabulate import tabulate
except ImportError:  # pragma: no cover
    tabulate = None

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass
class Config:
    year: int = 2026               # syslog timestamps carry no year
    warn_threshold: int = 5        # failures -> "suspicious"
    brute_threshold: int = 10      # failures -> brute force
    rapid_count: int = 5           # failures ...
    rapid_window: int = 60         # ... within this many seconds
    volume_window_h: int = 24      # warn/brute thresholds use peak failures in this rolling window
    spray_users: int = 5           # distinct usernames from one IP
    dist_ips: int = 5              # distinct IPs against one user
    dist_total: int = 15           # total failures against that user
    off_start: int = 22            # off-hours start (inclusive, 24h)
    off_end: int = 6               # off-hours end (exclusive)


MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

COMMON_ACCOUNTS = {
    "root", "admin", "administrator", "test", "guest", "user", "oracle", "postgres", "mysql",
    "ubuntu", "pi", "ftp", "git", "tomcat", "support", "jenkins", "hadoop", "nagios", "backup",
    "demo", "www-data", "ec2-user", "vagrant", "operator",
}

SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "ROUTINE": 1, "INFO": 0}
SEV_FLAG = {"CRITICAL": "🔴 CRITICAL", "HIGH": "🟠 HIGH", "MEDIUM": "🟡 MEDIUM",
            "LOW": "🟢 LOW", "ROUTINE": "⚪ ROUTINE", "INFO": "🔵 INFO"}

# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass
class Event:
    ts: datetime
    ip: str
    user: str
    ok: bool
    source: str            # "ssh" | "web"
    invalid: bool = False  # username does not exist (sshd only)


@dataclass
class SigHit:
    ts: datetime
    ip: str
    name: str
    evidence: str


@dataclass
class Incident:
    severity: str
    category: str
    subject: str
    detail: str


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for (?P<inv>invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
ACCEPTED_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+ "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"')
LOGIN_PATH_RE = re.compile(r"/(login|signin|sign-in|auth|wp-login\.php|xmlrpc\.php|admin/login)", re.I)

TOOL_UA_RE = re.compile(r"(sqlmap|hydra|nikto|nmap|masscan|wpscan|gobuster|dirbuster|burp|medusa|zgrab)", re.I)
SQLI_RE = re.compile(r"(union(\s|%20|\+)+select|%27|'\s*or\s*1=1|or(\s|%20)+1=1|drop(\s|%20)+table|sleep\(\d+\))", re.I)
TRAVERSAL_RE = re.compile(r"(\.\./|%2e%2e|/etc/passwd|/etc/shadow)", re.I)


def parse_auth(path: Path, cfg: Config):
    """sshd lines from auth.log / secure. Only 'Failed ...' and 'Accepted ...' count;
    the companion 'Invalid user ...' line is ignored to avoid double counting."""
    events, total, parsed = [], 0, 0
    with open(path, errors="replace") as fh:
        for line in fh:
            total += 1
            m = SYSLOG_RE.match(line.rstrip("\n"))
            if not m or not m["proc"].startswith("sshd"):
                continue
            try:
                h, mi, s = map(int, m["time"].split(":"))
                ts = datetime(cfg.year, MONTHS[m["mon"]], int(m["day"]), h, mi, s)
            except (KeyError, ValueError):
                continue
            f = FAILED_RE.search(m["msg"])
            if f:
                events.append(Event(ts, f["ip"], f["user"], False, "ssh", bool(f["inv"])))
                parsed += 1
                continue
            a = ACCEPTED_RE.search(m["msg"])
            if a:
                events.append(Event(ts, a["ip"], a["user"], True, "ssh"))
                parsed += 1
    return events, [], total, parsed


def parse_access(path: Path, cfg: Config):
    """Nginx/Apache combined format. Failed login = POST to a login URL returning
    401/403; success = POST to a login URL returning 302. Also scans every request
    for attack-tool User-Agents, SQL injection and path traversal."""
    events, sigs, total, parsed = [], [], 0, 0
    with open(path, errors="replace") as fh:
        for line in fh:
            total += 1
            m = ACCESS_RE.match(line.strip())
            if not m:
                continue
            try:
                ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
            except ValueError:
                continue
            parsed += 1
            ip, path_, ua, status = m["ip"], m["path"], m["ua"], int(m["status"])
            user = m["user"] if m["user"] != "-" else "(not logged)"

            if m["method"] == "POST" and LOGIN_PATH_RE.search(path_):
                if status in (401, 403):
                    events.append(Event(ts, ip, user, False, "web"))
                elif status == 302:
                    events.append(Event(ts, ip, user, True, "web"))

            t = TOOL_UA_RE.search(ua)
            if t:
                sigs.append(SigHit(ts, ip, "Attack-tool User-Agent", t.group(1).lower()))
            if SQLI_RE.search(path_):
                sigs.append(SigHit(ts, ip, "SQL injection pattern", path_[:70]))
            if TRAVERSAL_RE.search(path_):
                sigs.append(SigHit(ts, ip, "Path traversal pattern", path_[:70]))
    return events, sigs, total, parsed


def detect_format(path: Path) -> str:
    with open(path, errors="replace") as fh:
        for _, line in zip(range(50), fh):
            if ACCESS_RE.match(line.strip()):
                return "access"
            if SYSLOG_RE.match(line.rstrip("\n")):
                return "auth"
    raise ValueError(f"Cannot detect log format of {path}")


# --------------------------------------------------------------------------- #
# Safety check: sanitized / synthetic data only
# --------------------------------------------------------------------------- #

DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def is_sanitized_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_loopback or any(a in n for n in DOC_NETS)


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #


def off_hours(ts: datetime, cfg: Config) -> bool:
    return ts.hour >= cfg.off_start or ts.hour < cfg.off_end


def max_in_window(times, window_s: int) -> int:
    times = sorted(times)
    best = j = 0
    for i, t in enumerate(times):
        while (t - times[j]).total_seconds() > window_s:
            j += 1
        best = max(best, i - j + 1)
    return best


def fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def analyze(events, sigs, cfg: Config):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)
    sigs_by_ip = defaultdict(list)
    for s in sigs:
        sigs_by_ip[s.ip].append(s)

    ip_rows, incidents = [], []

    for ip, evs in by_ip.items():
        fails = sorted((e for e in evs if not e.ok), key=lambda e: e.ts)
        oks = [e for e in evs if e.ok]
        if not fails:
            continue
        n = len(fails)  # total failures in the log
        n24 = max_in_window([e.ts for e in fails], cfg.volume_window_h * 3600)  # peak in rolling window
        users = Counter(e.user for e in fails)
        burst = max_in_window([e.ts for e in fails], cfg.rapid_window)
        n_invalid = sum(e.invalid for e in fails)
        n_off = sum(off_hours(e.ts, cfg) for e in fails)
        common_tried = {u for u in users if u in COMMON_ACCOUNTS}
        sources = "+".join(sorted({e.source for e in evs}))
        succ_after = [o for o in oks if o.ts >= fails[0].ts and o.user in users]

        tags = []
        if n24 >= cfg.brute_threshold:
            cls, sev = "Brute-force attack", "HIGH"
        elif burst >= cfg.rapid_count:
            cls, sev = "Rapid sequential attempts", "MEDIUM"
        elif n24 >= cfg.warn_threshold:
            cls, sev = "Suspicious (repeated failures)", "LOW"
        else:
            cls, sev = "Routine login error", "ROUTINE"

        if burst >= cfg.rapid_count:
            tags.append("rapid-fire")
        if len(users) >= cfg.spray_users:
            tags.append("user-spray")
            sev = max(sev, "MEDIUM", key=SEV_RANK.get)
        if n24 >= cfg.warn_threshold and n_invalid / n >= 0.5:
            tags.append("enumeration")
            sev = max(sev, "MEDIUM", key=SEV_RANK.get)
        if len(common_tried) >= 3:
            tags.append("default-accounts")
            sev = max(sev, "MEDIUM", key=SEV_RANK.get)
        if n_off and n24 >= cfg.warn_threshold:
            tags.append("off-hours")
        if ip in sigs_by_ip:
            tags.append("attack-signature")
            sev = max(sev, "HIGH", key=SEV_RANK.get)
        if succ_after and sev != "ROUTINE":
            tags.append("success-after-fail")
        if sev == "ROUTINE" and succ_after:
            cls = "Routine login error (typo, then success)"

        compromised = bool(succ_after) and (n24 >= cfg.brute_threshold or burst >= cfg.rapid_count)
        if compromised:
            sev = "CRITICAL"
            cls = "Brute force followed by SUCCESSFUL login"

        top_user, top_n = users.most_common(1)[0]
        ip_rows.append(dict(
            ip=ip, src=sources, n=n, n24=n24, users=len(users), top=f"{top_user} ({top_n})", burst=burst,
            off=n_off, first=fails[0].ts, last=fails[-1].ts, cls=cls, sev=sev,
            tags=", ".join(tags) or "-", succ=len(succ_after), user_set=users,
            ok_events=succ_after))

        if sev != "ROUTINE":
            span = (fails[-1].ts - fails[0].ts).total_seconds()
            detail = (f"{n} failed attempts, {len(users)} account(s) (top: {top_user}), "
                      f"peak {burst}/{cfg.rapid_window}s, window {fmt(fails[0].ts)} -> {fmt(fails[-1].ts)} "
                      f"({int(span)}s)")
            incidents.append(Incident(sev, cls, ip, detail))
        if compromised:
            o = succ_after[0]
            incidents.append(Incident(
                "CRITICAL", "Possible account compromise", f"{ip} -> {o.user}",
                f"Successful login at {fmt(o.ts)} after {n} failures from the same IP. "
                f"Treat account '{o.user}' as compromised: reset credentials, revoke sessions/keys."))
        if "user-spray" in tags:
            incidents.append(Incident(
                "MEDIUM", "Username spraying / enumeration", ip,
                f"{len(users)} distinct usernames tried, {n_invalid}/{n} against non-existent accounts"))

    # Distributed low-and-slow attack on a single account
    brute_ips = {r["ip"] for r in ip_rows if r["n"] >= cfg.brute_threshold}
    per_user = defaultdict(lambda: Counter())
    for r in ip_rows:
        if r["ip"] in brute_ips:
            continue
        for u, c in r["user_set"].items():
            per_user[u][r["ip"]] += c
    dist_rows = []
    for u, ipc in per_user.items():
        total = sum(ipc.values())
        if len(ipc) >= cfg.dist_ips and total >= cfg.dist_total:
            dist_rows.append((u, len(ipc), total, ", ".join(sorted(ipc))))
            incidents.append(Incident(
                "HIGH", "Distributed low-and-slow attack", f"user '{u}'",
                f"{total} failures from {len(ipc)} IPs, each below the per-IP brute-force threshold"))

    # Off-hours successful logins
    off_rows = []
    for e in sorted((e for e in events if e.ok and off_hours(e.ts, cfg)), key=lambda e: e.ts):
        prior = sum(1 for f in by_ip[e.ip] if not f.ok and f.ts <= e.ts)
        off_rows.append((fmt(e.ts), e.ip, e.user, e.source, prior))
        already = any(i.category == "Possible account compromise" and i.subject.startswith(e.ip) for i in incidents)
        if not already:
            incidents.append(Incident(
                "MEDIUM", "Off-hours successful login", f"{e.ip} -> {e.user}",
                f"Login at {fmt(e.ts)} outside {cfg.off_end:02d}:00-{cfg.off_start:02d}:00 "
                f"({prior} failure(s) beforehand). Verify with the account owner."))

    # Signature hits (web)
    sig_rows = []
    sig_group = defaultdict(list)
    for s in sigs:
        sig_group[(s.ip, s.name)].append(s)
    for (ip, name), hits in sorted(sig_group.items()):
        sig_rows.append((ip, name, len(hits), fmt(min(h.ts for h in hits)), hits[0].evidence))
        incidents.append(Incident("HIGH", f"Attack signature: {name}", ip,
                                  f"{len(hits)} request(s), first at {fmt(min(h.ts for h in hits))}, e.g. {hits[0].evidence}"))

    ip_rows.sort(key=lambda r: (-SEV_RANK[r["sev"]], -r["n"]))
    incidents.sort(key=lambda i: -SEV_RANK[i.severity])
    return dict(ip_rows=ip_rows, incidents=incidents, dist_rows=dist_rows, off_rows=off_rows,
                sig_rows=sig_rows, events=events, sigs=sigs)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #


def md_table(headers, rows) -> str:
    if not rows:
        return "_None detected._\n"
    rows = [[str(c) for c in r] for r in rows]
    if tabulate:
        return tabulate(rows, headers=headers, tablefmt="github") + "\n"
    esc = lambda s: s.replace("|", "\\|")
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def build_report(res, cfg: Config, files, stats) -> str:
    ev = res["events"]
    fails = [e for e in ev if not e.ok]
    oks = [e for e in ev if e.ok]
    ts_all = [e.ts for e in ev] + [s.ts for s in res["sigs"]]
    sev_count = Counter(i.severity for i in res["incidents"])
    ip_rows = res["ip_rows"]
    attack = [r for r in ip_rows if SEV_RANK[r["sev"]] >= SEV_RANK["HIGH"]]
    routine = [r for r in ip_rows if r["sev"] in ("ROUTINE", "LOW")]

    L = []
    a = L.append
    a("# Security Incident Report - Authentication Log Analysis\n")
    a(f"**Generated:** {datetime.now():%Y-%m-%d %H:%M}  ")
    a(f"**Analysis period:** {fmt(min(ts_all))} -> {fmt(max(ts_all))}  " if ts_all else "")
    a("**Data classification:** synthetic / sanitized sample data (documentation IP ranges)\n")

    a("## 1. Sources analyzed\n")
    a(md_table(["File", "Format", "Lines", "Parsed events"],
               [(Path(f).name, fmtname, t, p) for f, fmtname, t, p in stats]))

    a("## 2. Executive summary\n")
    a(md_table(["Metric", "Value"], [
        ("Failed login events", len(fails)),
        ("Successful logins", len(oks)),
        ("Distinct IPs with failures", len(ip_rows)),
        ("IPs classified as attacks (HIGH/CRITICAL)", len(attack)),
        ("IPs with routine / low-level errors", len(routine)),
        ("Total incidents raised", len(res["incidents"])),
    ]))
    a(md_table(["Severity", "Incidents"],
               [(SEV_FLAG[s], sev_count[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if sev_count[s]]))
    crit = [i for i in res["incidents"] if i.severity == "CRITICAL"]
    if crit:
        a(f"> **ACTION REQUIRED:** {len(crit)} critical incident(s) - "
          f"brute force succeeded for: {', '.join(sorted({i.subject for i in crit if 'compromise' in i.category}))}.\n")

    a("## 3. Incident register\n")
    a(md_table(["Severity", "Category", "Subject", "Details"],
               [(SEV_FLAG[i.severity], i.category, i.subject, i.detail) for i in res["incidents"]]))

    a("## 4. Failed attempts per source IP\n")
    a("Classification thresholds (applied to peak failures in a rolling "
      f"{cfg.volume_window_h}h window): **routine** < {cfg.warn_threshold}; **suspicious** >= {cfg.warn_threshold}; "
      f"**brute force** >= {cfg.brute_threshold}; **rapid** >= {cfg.rapid_count} failures in {cfg.rapid_window}s.\n")
    a(md_table(["IP", "Src", "Failed", f"Peak/{cfg.volume_window_h}h", "Accts", "Top target", f"Peak/{cfg.rapid_window}s", "Off-hrs", "First seen",
                "Last seen", "Classification", "Severity", "Indicators"],
               [(r["ip"], r["src"], r["n"], r["n24"], r["users"], r["top"], r["burst"], r["off"], fmt(r["first"]),
                 fmt(r["last"]), r["cls"], SEV_FLAG[r["sev"]], r["tags"]) for r in ip_rows]))

    a("## 5. Failed attempts per IP and targeted username\n")
    pair_rows = []
    for r in ip_rows:
        if SEV_RANK[r["sev"]] < SEV_RANK["LOW"]:
            continue
        for u, c in r["user_set"].most_common(5):
            pair_rows.append((r["ip"], u, c, SEV_FLAG[r["sev"]]))
    a("_Top 5 accounts per IP, for non-routine sources only._\n")
    a(md_table(["IP", "Username", "Failed", "Severity"], pair_rows))

    a("## 6. Anomaly details\n")
    a("### 6.1 Distributed low-and-slow attacks\n")
    a(md_table(["Target user", "Distinct IPs", "Total failures", "Source IPs"], res["dist_rows"]))
    a(f"### 6.2 Off-hours successful logins ({cfg.off_start:02d}:00-{cfg.off_end:02d}:00)\n")
    a(md_table(["Time", "IP", "User", "Src", "Prior failures"], res["off_rows"]))
    a("### 6.3 Known attack signatures (web logs)\n")
    a(md_table(["IP", "Signature", "Hits", "First seen", "Evidence"], res["sig_rows"]))

    a("## 7. Routine login errors vs. attacks\n")
    a("**Attack traffic** (HIGH/CRITICAL): high volume, machine-speed or multi-account activity.\n")
    a(md_table(["IP", "Failed", "Classification", "Severity"],
               [(r["ip"], r["n"], r["cls"], SEV_FLAG[r["sev"]]) for r in attack]))
    a("**Routine / low-level** (typos, forgotten passwords; no action beyond monitoring):\n")
    a(md_table(["IP", "Failed", "Account(s)", "Classification", "Later success"],
               [(r["ip"], r["n"], ", ".join(r["user_set"]), r["cls"], "yes" if r["succ"] else "no") for r in routine]))
    if attack and routine:
        avg_att = sum(r["n"] for r in attack) / len(attack)
        avg_rt = sum(r["n"] for r in routine) / len(routine)
        a(f"Average failures per source: attacks **{avg_att:.1f}** vs. routine **{avg_rt:.1f}**.\n")

    a("## 8. Recommended actions\n")
    for s in [
        "Reset credentials and revoke active sessions/SSH keys for any account in a CRITICAL incident; review its post-login activity.",
        "Block or rate-limit brute-force sources (fail2ban / firewall / WAF); consider geo- or ASN-based controls where appropriate.",
        "Disable SSH password authentication and root login; enforce key-based auth and MFA.",
        "Alert on distributed attacks by aggregating failures per *username*, not just per IP.",
        "Review off-hours logins with the account owners; restrict access windows where feasible.",
        "Add account lockout / progressive delays on web login endpoints and block known scanner User-Agents.",
    ]:
        a(f"- {s}")
    a("\n---\n*Generated by log_analyzer.py. Findings are heuristic; validate before taking enforcement action.*")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Detect repeated failed-login anomalies in auth/access logs.")
    p.add_argument("logs", nargs="+", type=Path)
    p.add_argument("-o", "--output", type=Path, default=Path("security_report.md"))
    p.add_argument("--format", choices=["auto", "auth", "access"], default="auto")
    p.add_argument("--year", type=int, default=Config.year, help="year for syslog timestamps")
    p.add_argument("--warn-threshold", type=int, default=Config.warn_threshold)
    p.add_argument("--brute-threshold", type=int, default=Config.brute_threshold)
    p.add_argument("--rapid-count", type=int, default=Config.rapid_count)
    p.add_argument("--rapid-window", type=int, default=Config.rapid_window)
    p.add_argument("--volume-window-h", type=int, default=Config.volume_window_h)
    p.add_argument("--spray-users", type=int, default=Config.spray_users)
    p.add_argument("--off-start", type=int, default=Config.off_start)
    p.add_argument("--off-end", type=int, default=Config.off_end)
    p.add_argument("--force", action="store_true", help="analyze logs containing non-sanitized public IPs")
    args = p.parse_args(argv)

    cfg = Config(year=args.year, warn_threshold=args.warn_threshold, brute_threshold=args.brute_threshold,
                 rapid_count=args.rapid_count, rapid_window=args.rapid_window, volume_window_h=args.volume_window_h, spray_users=args.spray_users,
                 off_start=args.off_start, off_end=args.off_end)

    events, sigs, stats = [], [], []
    for path in args.logs:
        if not path.is_file():
            print(f"error: {path} not found", file=sys.stderr)
            return 2
        kind = args.format if args.format != "auto" else detect_format(path)
        e, s, total, parsed = (parse_auth if kind == "auth" else parse_access)(path, cfg)
        events += e
        sigs += s
        stats.append((str(path), "sshd auth.log" if kind == "auth" else "web access (combined)", total, parsed))

    if not events and not sigs:
        print("No relevant events found.", file=sys.stderr)
        return 1

    ips = {e.ip for e in events} | {s.ip for s in sigs}
    real = sorted(ip for ip in ips if not is_sanitized_ip(ip))
    if real and not args.force:
        print("REFUSING to run: log contains public IPs outside documentation/private ranges:\n  "
              + ", ".join(real[:10]) + ("..." if len(real) > 10 else "")
              + "\nThis tool is for sanitized/synthetic data only. Sanitize the log or pass --force.",
              file=sys.stderr)
        return 3

    res = analyze(events, sigs, cfg)
    args.output.write_text(build_report(res, cfg, args.logs, stats), encoding="utf-8")

    sev = Counter(i.severity for i in res["incidents"])
    print(f"Report written to {args.output}")
    print("Incidents: " + ", ".join(f"{k}={v}" for k, v in sorted(sev.items(), key=lambda kv: -SEV_RANK[kv[0]])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
