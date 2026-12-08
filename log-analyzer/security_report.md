# Security Incident Report - Authentication Log Analysis

**Generated:** 2026-12-07 15:45  
**Analysis period:** 2026-12-01 09:27:00 -> 2026-12-04 16:33:48  
**Data classification:** synthetic / sanitized sample data (documentation IP ranges)

## 1. Sources analyzed

| File              | Format                |   Lines |   Parsed events |
|-------------------|-----------------------|---------|-----------------|
| sample_auth.log   | sshd auth.log         |     226 |             192 |
| sample_access.log | web access (combined) |     191 |             191 |

## 2. Executive summary

| Metric                                    |   Value |
|-------------------------------------------|---------|
| Failed login events                       |     242 |
| Successful logins                         |      17 |
| Distinct IPs with failures                |      17 |
| IPs classified as attacks (HIGH/CRITICAL) |       5 |
| IPs with routine / low-level errors       |      12 |
| Total incidents raised                    |      15 |

| Severity   |   Incidents |
|------------|-------------|
| 🔴 CRITICAL |           2 |
| 🟠 HIGH     |           9 |
| 🟡 MEDIUM   |           3 |
| 🟢 LOW      |           1 |

> **ACTION REQUIRED:** 2 critical incident(s) - brute force succeeded for: 198.51.100.23 -> admin.

## 3. Incident register

| Severity   | Category                                 | Subject                | Details                                                                                                                                                    |
|------------|------------------------------------------|------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 🔴 CRITICAL | Brute force followed by SUCCESSFUL login | 198.51.100.23          | 27 failed attempts, 1 account(s) (top: admin), peak 11/60s, window 2026-12-03 03:41:00 -> 2026-12-03 03:43:40 (160s)                                       |
| 🔴 CRITICAL | Possible account compromise              | 198.51.100.23 -> admin | Successful login at 2026-12-03 03:43:48 after 27 failures from the same IP. Treat account 'admin' as compromised: reset credentials, revoke sessions/keys. |
| 🟠 HIGH     | Brute-force attack                       | 203.0.113.45           | 84 failed attempts, 1 account(s) (top: root), peak 30/60s, window 2026-12-02 02:13:05 -> 2026-12-02 02:16:07 (182s)                                        |
| 🟠 HIGH     | Brute-force attack                       | 203.0.113.77           | 18 failed attempts, 18 account(s) (top: test), peak 3/60s, window 2026-12-03 14:20:00 -> 2026-12-03 14:30:05 (605s)                                        |
| 🟠 HIGH     | Brute-force attack                       | 203.0.113.99           | 40 failed attempts, 1 account(s) (top: (not logged)), peak 40/60s, window 2026-12-03 01:30:00 -> 2026-12-03 01:30:39 (39s)                                 |
| 🟠 HIGH     | Brute-force attack                       | 198.51.100.77          | 25 failed attempts, 1 account(s) (top: (not logged)), peak 15/60s, window 2026-12-04 02:00:00 -> 2026-12-04 02:01:41 (101s)                                |
| 🟠 HIGH     | Distributed low-and-slow attack          | user 'root'            | 24 failures from 6 IPs, each below the per-IP brute-force threshold                                                                                        |
| 🟠 HIGH     | Attack signature: Attack-tool User-Agent | 203.0.113.150          | 3 request(s), first at 2026-12-02 05:02:00, e.g. sqlmap                                                                                                    |
| 🟠 HIGH     | Attack signature: SQL injection pattern  | 203.0.113.150          | 3 request(s), first at 2026-12-02 05:02:00, e.g. /products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--                                     |
| 🟠 HIGH     | Attack signature: Path traversal pattern | 203.0.113.151          | 1 request(s), first at 2026-12-02 06:00:00, e.g. /static/../../../../etc/passwd                                                                            |
| 🟠 HIGH     | Attack signature: Attack-tool User-Agent | 203.0.113.99           | 40 request(s), first at 2026-12-03 01:30:00, e.g. hydra                                                                                                    |
| 🟡 MEDIUM   | Username spraying / enumeration          | 203.0.113.77           | 18 distinct usernames tried, 18/18 against non-existent accounts                                                                                           |
| 🟡 MEDIUM   | Off-hours successful login               | 192.0.2.50 -> dave     | Login at 2026-12-02 23:47:12 outside 06:00-22:00 (0 failure(s) beforehand). Verify with the account owner.                                                 |
| 🟡 MEDIUM   | Off-hours successful login               | 192.0.2.51 -> eve      | Login at 2026-12-04 04:10:19 outside 06:00-22:00 (1 failure(s) beforehand). Verify with the account owner.                                                 |
| 🟢 LOW      | Suspicious (repeated failures)           | 192.0.2.14             | 6 failed attempts, 1 account(s) (top: bob), peak 1/60s, window 2026-12-02 13:00:00 -> 2026-12-02 14:49:00 (6540s)                                          |

## 4. Failed attempts per source IP

Classification thresholds (applied to peak failures in a rolling 24h window): **routine** < 5; **suspicious** >= 5; **brute force** >= 10; **rapid** >= 5 failures in 60s.

| IP             | Src     |   Failed |   Peak/24h |   Accts | Top target        |   Peak/60s |   Off-hrs | First seen          | Last seen           | Classification                           | Severity   | Indicators                                |
|----------------|---------|----------|------------|---------|-------------------|------------|-----------|---------------------|---------------------|------------------------------------------|------------|-------------------------------------------|
| 198.51.100.23  | ssh     |       27 |         27 |       1 | admin (27)        |         11 |        27 | 2026-12-03 03:41:00 | 2026-12-03 03:43:40 | Brute force followed by SUCCESSFUL login | 🔴 CRITICAL | rapid-fire, off-hours, success-after-fail |
| 203.0.113.45   | ssh     |       84 |         84 |       1 | root (84)         |         30 |        84 | 2026-12-02 02:13:05 | 2026-12-02 02:16:07 | Brute-force attack                       | 🟠 HIGH     | rapid-fire, off-hours                     |
| 203.0.113.99   | web     |       40 |         40 |       1 | (not logged) (40) |         40 |        40 | 2026-12-03 01:30:00 | 2026-12-03 01:30:39 | Brute-force attack                       | 🟠 HIGH     | rapid-fire, off-hours, attack-signature   |
| 198.51.100.77  | web     |       25 |         25 |       1 | (not logged) (25) |         15 |        25 | 2026-12-04 02:00:00 | 2026-12-04 02:01:41 | Brute-force attack                       | 🟠 HIGH     | rapid-fire, off-hours                     |
| 203.0.113.77   | ssh     |       18 |         18 |      18 | test (1)          |          3 |         0 | 2026-12-03 14:20:00 | 2026-12-03 14:30:05 | Brute-force attack                       | 🟠 HIGH     | user-spray, enumeration, default-accounts |
| 192.0.2.14     | ssh     |        6 |          6 |       1 | bob (6)           |          1 |         0 | 2026-12-02 13:00:00 | 2026-12-02 14:49:00 | Suspicious (repeated failures)           | 🟢 LOW      | success-after-fail                        |
| 10.0.5.23      | ssh     |        6 |          3 |       1 | carol (6)         |          2 |         0 | 2026-12-01 09:27:00 | 2026-12-04 09:12:00 | Routine login error (typo, then success) | ⚪ ROUTINE  | -                                         |
| 192.0.2.10     | ssh+web |        5 |          2 |       2 | alice (4)         |          2 |         0 | 2026-12-01 16:45:00 | 2026-12-04 16:33:11 | Routine login error (typo, then success) | ⚪ ROUTINE  | -                                         |
| 198.51.100.102 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:06:00 | 2026-12-04 12:06:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 198.51.100.101 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:35:00 | 2026-12-04 13:12:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 198.51.100.103 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:37:00 | 2026-12-04 12:19:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 198.51.100.100 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:43:00 | 2026-12-04 13:08:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 198.51.100.104 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:45:00 | 2026-12-04 13:03:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 198.51.100.105 | ssh     |        4 |          4 |       1 | root (4)          |          1 |         0 | 2026-12-04 10:55:00 | 2026-12-04 13:16:00 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 192.0.2.11     | ssh     |        3 |          2 |       1 | bob (3)           |          2 |         0 | 2026-12-01 13:58:00 | 2026-12-04 15:34:24 | Routine login error (typo, then success) | ⚪ ROUTINE  | -                                         |
| 198.51.100.200 | ssh     |        3 |          3 |       1 | alice (3)         |          2 |         0 | 2026-12-03 13:00:00 | 2026-12-03 13:01:03 | Routine login error                      | ⚪ ROUTINE  | -                                         |
| 192.0.2.51     | ssh     |        1 |          1 |       1 | eve (1)           |          1 |         1 | 2026-12-04 04:10:00 | 2026-12-04 04:10:00 | Routine login error (typo, then success) | ⚪ ROUTINE  | -                                         |

## 5. Failed attempts per IP and targeted username

_Top 5 accounts per IP, for non-routine sources only._

| IP            | Username     |   Failed | Severity   |
|---------------|--------------|----------|------------|
| 198.51.100.23 | admin        |       27 | 🔴 CRITICAL |
| 203.0.113.45  | root         |       84 | 🟠 HIGH     |
| 203.0.113.99  | (not logged) |       40 | 🟠 HIGH     |
| 198.51.100.77 | (not logged) |       25 | 🟠 HIGH     |
| 203.0.113.77  | test         |        1 | 🟠 HIGH     |
| 203.0.113.77  | guest        |        1 | 🟠 HIGH     |
| 203.0.113.77  | oracle       |        1 | 🟠 HIGH     |
| 203.0.113.77  | postgres     |        1 | 🟠 HIGH     |
| 203.0.113.77  | ubuntu       |        1 | 🟠 HIGH     |
| 192.0.2.14    | bob          |        6 | 🟢 LOW      |

## 6. Anomaly details

### 6.1 Distributed low-and-slow attacks

| Target user   |   Distinct IPs |   Total failures | Source IPs                                                                                     |
|---------------|----------------|------------------|------------------------------------------------------------------------------------------------|
| root          |              6 |               24 | 198.51.100.100, 198.51.100.101, 198.51.100.102, 198.51.100.103, 198.51.100.104, 198.51.100.105 |

### 6.2 Off-hours successful logins (22:00-06:00)

| Time                | IP            | User   | Src   |   Prior failures |
|---------------------|---------------|--------|-------|------------------|
| 2026-12-02 23:47:12 | 192.0.2.50    | dave   | ssh   |                0 |
| 2026-12-03 03:43:48 | 198.51.100.23 | admin  | ssh   |               27 |
| 2026-12-04 04:10:19 | 192.0.2.51    | eve    | ssh   |                1 |

### 6.3 Known attack signatures (web logs)

| IP            | Signature              |   Hits | First seen          | Evidence                                                              |
|---------------|------------------------|--------|---------------------|-----------------------------------------------------------------------|
| 203.0.113.150 | Attack-tool User-Agent |      3 | 2026-12-02 05:02:00 | sqlmap                                                                |
| 203.0.113.150 | SQL injection pattern  |      3 | 2026-12-02 05:02:00 | /products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users-- |
| 203.0.113.151 | Path traversal pattern |      1 | 2026-12-02 06:00:00 | /static/../../../../etc/passwd                                        |
| 203.0.113.99  | Attack-tool User-Agent |     40 | 2026-12-03 01:30:00 | hydra                                                                 |

## 7. Routine login errors vs. attacks

**Attack traffic** (HIGH/CRITICAL): high volume, machine-speed or multi-account activity.

| IP            |   Failed | Classification                           | Severity   |
|---------------|----------|------------------------------------------|------------|
| 198.51.100.23 |       27 | Brute force followed by SUCCESSFUL login | 🔴 CRITICAL |
| 203.0.113.45  |       84 | Brute-force attack                       | 🟠 HIGH     |
| 203.0.113.99  |       40 | Brute-force attack                       | 🟠 HIGH     |
| 198.51.100.77 |       25 | Brute-force attack                       | 🟠 HIGH     |
| 203.0.113.77  |       18 | Brute-force attack                       | 🟠 HIGH     |

**Routine / low-level** (typos, forgotten passwords; no action beyond monitoring):

| IP             |   Failed | Account(s)          | Classification                           | Later success   |
|----------------|----------|---------------------|------------------------------------------|-----------------|
| 192.0.2.14     |        6 | bob                 | Suspicious (repeated failures)           | yes             |
| 10.0.5.23      |        6 | carol               | Routine login error (typo, then success) | yes             |
| 192.0.2.10     |        5 | alice, (not logged) | Routine login error (typo, then success) | yes             |
| 198.51.100.102 |        4 | root                | Routine login error                      | no              |
| 198.51.100.101 |        4 | root                | Routine login error                      | no              |
| 198.51.100.103 |        4 | root                | Routine login error                      | no              |
| 198.51.100.100 |        4 | root                | Routine login error                      | no              |
| 198.51.100.104 |        4 | root                | Routine login error                      | no              |
| 198.51.100.105 |        4 | root                | Routine login error                      | no              |
| 192.0.2.11     |        3 | bob                 | Routine login error (typo, then success) | yes             |
| 198.51.100.200 |        3 | alice               | Routine login error                      | no              |
| 192.0.2.51     |        1 | eve                 | Routine login error (typo, then success) | yes             |

Average failures per source: attacks **38.8** vs. routine **4.0**.

## 8. Recommended actions

- Reset credentials and revoke active sessions/SSH keys for any account in a CRITICAL incident; review its post-login activity.
- Block or rate-limit brute-force sources (fail2ban / firewall / WAF); consider geo- or ASN-based controls where appropriate.
- Disable SSH password authentication and root login; enforce key-based auth and MFA.
- Alert on distributed attacks by aggregating failures per *username*, not just per IP.
- Review off-hours logins with the account owners; restrict access windows where feasible.
- Add account lockout / progressive delays on web login endpoints and block known scanner User-Agents.

---
*Generated by log_analyzer.py. Findings are heuristic; validate before taking enforcement action.*
