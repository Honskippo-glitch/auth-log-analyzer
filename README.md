# Auth Log Analyzer.

A Python tool that parses server authentication logs, detects repeated failed-login anomalies, and generates a structured Markdown security incident report with severity flags.

> **Data safety:** this project is designed for **sanitized or synthetic logs only**. All sample data uses RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fictional hosts and usernames. The analyzer refuses to run on logs containing public IPs unless you pass `--force`.

## Features

- Parses **Linux `auth.log`** (sshd) and **Apache/Nginx combined access logs**, with automatic format detection
- Tallies failed logins **per source IP** and **per IP + targeted username**
- Separates **routine login errors** from **high-volume brute-force attacks**
- Generates a Markdown report with formatted tables and severity flags

### Detections

| Detection | Rule (defaults) | Severity |
|---|---|---|
| Brute force | ≥ 10 failures from one IP (peak in rolling 24h) | 🟠 HIGH |
| Brute force then success | brute force followed by a successful login from the same IP | 🔴 CRITICAL |
| Rapid sequential attempts | ≥ 5 failures within 60 seconds | 🟡 MEDIUM |
| Suspicious repeated failures | 5–9 failures | 🟢 LOW |
| Routine login error | fewer than 5 failures | ⚪ ROUTINE |
| Username spraying | one IP failing against ≥ 5 distinct usernames | 🟡 MEDIUM |
| Account enumeration | majority of attempts against non-existent users | 🟡 MEDIUM |
| Default-account probing | ≥ 3 common usernames tried (root, admin, oracle, ...) | 🟡 MEDIUM |
| Distributed low-and-slow | ≥ 5 IPs, ≥ 15 total failures against one account, each IP below the brute-force threshold | 🟠 HIGH |
| Off-hours access | successful login between 22:00 and 06:00 | 🟡 MEDIUM |
| Web attack signatures | scanner User-Agents (sqlmap, hydra, nikto...), SQL injection, path traversal | 🟠 HIGH |

All thresholds are configurable from the command line.

## Project structure

```
.
├── log_analyzer.py      # main analyzer
├── gen_sample_logs.py   # generates the synthetic test logs
├── sample_auth.log      # synthetic sshd log (226 lines)
├── sample_access.log    # synthetic Nginx access log (191 lines)
├── security_report.md   # example generated report
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.8+
- Optional: [`tabulate`](https://pypi.org/project/tabulate/) for nicer tables. The script has a built-in fallback, so it is not required.

```bash
pip install -r requirements.txt
```

## Usage

**1. Generate the synthetic logs** (deterministic, same output every run):

```bash
python gen_sample_logs.py
```

**2. Run the analyzer:**

```bash
python log_analyzer.py sample_auth.log sample_access.log -o security_report.md
```

On Windows, use `py` instead of `python` if `python` is not recognized.

**3. Open `security_report.md`** (in VS Code: `Ctrl+Shift+V` for a rendered preview).

### Options

| Option | Default | Description |
|---|---|---|
| `-o, --output` | `security_report.md` | report file |
| `--format` | `auto` | `auto`, `auth`, or `access` |
| `--year` | `2026` | year for syslog timestamps (syslog lines have none) |
| `--warn-threshold` | `5` | failures to mark an IP suspicious |
| `--brute-threshold` | `10` | failures to mark an IP as brute force |
| `--rapid-count` / `--rapid-window` | `5` / `60` | failures within N seconds = rapid attempts |
| `--volume-window-h` | `24` | rolling window for the warn/brute thresholds |
| `--spray-users` | `5` | distinct usernames to flag spraying |
| `--off-start` / `--off-end` | `22` / `6` | off-hours range (24h clock) |
| `--force` | off | analyze logs containing non-sanitized public IPs |

Example with custom thresholds:

```bash
python log_analyzer.py sample_auth.log -o test.md --brute-threshold 30 --off-start 20 --off-end 7
```

## Sample results

Running against the included synthetic logs produces **15 incidents** (2 CRITICAL, 9 HIGH, 3 MEDIUM, 1 LOW):

| Scenario in the data | Detected as |
|---|---|
| 27 failures on `admin`, then a successful login | 🔴 CRITICAL: possible account compromise |
| 84 failures on `root` within about 3 minutes | 🟠 HIGH: brute force |
| 18 different usernames tried slowly | 🟠 HIGH, plus spraying and enumeration flags |
| 6 IPs with 4 `root` failures each | 🟠 HIGH: distributed low-and-slow attack |
| hydra login flood, sqlmap and traversal probes | 🟠 HIGH: attack signatures |
| successful logins at 23:47 and 04:10 | 🟡 MEDIUM: off-hours access |
| occasional typos followed by a successful login | ⚪ ROUTINE |

Attack sources average about 38.8 failed attempts each, versus 4.0 for routine sources. See [`security_report.md`](security_report.md) for the full output.

## How it works

1. **Parse:** regexes turn each log line into an event (timestamp, IP, username, success or failure). For sshd, only `Failed ...` and `Accepted ...` lines are counted, so the companion `Invalid user` line does not double-count an attempt.
2. **Tally:** failures are counted per IP and per IP and username pair.
3. **Detect:** a sliding window finds bursts of attempts, per-IP username sets reveal spraying, and failures are aggregated per username to expose distributed attacks.
4. **Score:** rule-based severity (see table above), escalated when a successful login follows a brute-force pattern.
5. **Report:** a Markdown report with an executive summary, incident register, per-IP and per-user tables, anomaly details and recommended actions.

## Limitations

- Detections are **heuristic**. Validate findings before taking enforcement action.
- Syslog timestamps have no year or timezone; the year comes from `--year`, and web log timezones are ignored.
- Web login failure detection assumes POST requests to common login URLs returning 401, 403 or 302. Other applications may need regex changes.
- Per-IP classification judges each IP in isolation, so IPs that belong to a distributed attack still appear as individually routine in the per-IP tables. The distributed attack is reported separately in the anomaly section.
- Built for batch analysis of log files, not real-time monitoring.

## Disclaimer

For educational and defensive security use on synthetic or sanitized data. Do not commit real logs to a public repository.

## Author

Add your name here.
