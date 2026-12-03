# Linux Authentication Monitoring & Suspicious Login Detection

A Python standard-library project that parses OpenSSH password-authentication events from Linux `auth.log`, monitors new events, and writes terminal/file alerts for five behavioural rules.

## Detection rules

1. **Brute force:** at least 5 failed password events from one source IP in a rolling 5-minute window.
2. **Password spraying pattern:** at least 5 distinct usernames with failed password events from one source IP in a rolling 5-minute window. This is a pattern indicator; auth logs do not reveal attempted passwords, so it cannot prove one password was reused.
3. **Unusual source IP:** first successful login observed from a source IP not yet in the monitor's learned IP set. The first IP is also flagged unless you seed `known_ips` in the state file.
4. **Odd-hour login:** successful login outside 07:00–22:00 India Standard Time (IST). This is a configurable example schedule, not proof of malicious activity.
5. **Successful login after repeated failures:** a successful login for the same username and source IP after at least 3 failures in the previous 10 minutes.

## Requirements

- Linux with OpenSSH server and readable authentication logs.
- Python 3.10+ (uses `zoneinfo`; no third-party packages).
- Permission to read `/var/log/auth.log`. On Ubuntu, add your user to the `adm` group if appropriate, then sign out/in, or run with suitable privileges. Do not make the log world-readable.

## Project layout

```text
linux-auth-monitor-v1/
├── src/
│   ├── parser.py
│   ├── detector.py
│   ├── monitor.py
│   ├── test_parser.py
│   └── test_detector.py
├── data/
│   └── README.md
├── docs/
│   ├── architecture.md
│   └── limitations.md
├── logs/                 # runtime files; ignored by Git
├── .gitignore
└── README.md
```

## Run tests

From the project root:

```bash
python3 -m unittest discover -s src -p 'test_*.py' -v
```

The supplied test suite contains 17 tests (5 parser, 12 detector). These validate rule logic and parsing against controlled test strings. They are not a substitute for end-to-end testing against your own SSH server.

## Run the monitor

From the project root:

```bash
python3 src/monitor.py
```

The monitor reads `/var/log/auth.log`, starts at the end of the file on a first run, and then processes new complete lines. Press `Ctrl+C` to stop.

Runtime files are created in `logs/`:

- `security_alerts.log`: generated alerts
- `detection_state.json`: learned IPs and detection history
- `auth_log.checkpoint`: inode and byte offset

Do not commit real authentication logs, runtime state, or checkpoints. They may contain usernames, IP addresses, and other operational details.

## Safe lab testing

Keep SSH bound to localhost (for example `127.0.0.1:2222`) while testing. Generate a small number of controlled failed and successful logins using accounts you own. Do not expose the test SSH service to the public internet and do not use credentials belonging to others.

For the new-IP rule, the unit tests use documentation-only IP values. They prove the function's logic, not that your current localhost lab has multiple genuine source IPs. Validate multi-IP behaviour only with legitimate traffic from a second device/network you control.

## Important implementation notes

- The parser currently targets ISO-8601 timestamps and OpenSSH `sshd` / `sshd-session` password-authentication messages in the observed Ubuntu log format.
- The monitor uses an inode/byte-offset checkpoint and detects basic replacement/truncation. This is a learning/portfolio implementation, not a production-grade log shipper. Rotation races and draining the old file's unread tail need further hardening before production use.
- The first successful login from an IP not in `known_ips` triggers an unusual-IP alert. Review/seed the baseline deliberately before a demonstration.
- Odd-hour checks use `Asia/Kolkata` and a default schedule of 07:00–22:00 IST. Adjust these constants in `src/detector.py` to reflect the lab's expected schedule.
- Detection history is stored locally. Keep it private and back it up before manually changing it.

## MITRE ATT&CK references

- Brute force and password-spraying patterns relate to **T1110 – Brute Force** and **T1110.003 – Password Spraying**.
- The other rules are behavioural heuristics and should not be assigned a technique solely because they produce an alert. Explain them as local detection logic unless you have evidence supporting a more specific mapping.

## Project status

This is a consolidated Version 1 baseline. Before presenting it as a completed measured security evaluation, collect labelled benign and attack sessions from your own controlled lab, calculate precision/recall/false-positive and false-negative counts, and document the sample size and test procedure. Do not claim production readiness or zero event loss.
