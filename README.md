# Linux Authentication Monitoring & Suspicious Login Detection

A Python standard-library project that monitors Linux SSH password-authentication events, detects suspicious login patterns, and generates terminal and file-based security alerts.

The project uses a controlled SSH lab environment and includes automated detection tests, edge-case testing, and a synthetic rule-behaviour evaluation module.

## Features

- SSH authentication log parsing
- Live authentication log monitoring
- Five behavioural detection rules
- Persistent detection state
- Log monitoring checkpoint
- Terminal and file-based security alerts
- Automated unit and edge-case tests
- Synthetic evaluation with precision, recall and false-positive rate calculations
- MITRE ATT&CK references

## Detection Rules

1. **Brute Force:** At least 5 failed password events from one source IP in a rolling 5-minute window.

2. **Password Spraying Pattern:** At least 5 distinct usernames with failed password events from one source IP in a rolling 5-minute window. This is a pattern indicator. Authentication logs do not reveal attempted passwords, so the rule cannot prove that one password was reused.

3. **Unusual Source IP:** First successful login observed from a source IP not yet in the monitor's learned IP set. The first IP is also flagged unless you seed `known_ips` in the state file.

4. **Odd-Hour Login:** Successful login outside 07:00–22:00 India Standard Time (IST). This is a configurable example schedule, not proof of malicious activity.

5. **Successful Login After Repeated Failures:** A successful login for the same username and source IP after at least 3 failures in the previous 10 minutes.

## Technologies Used

- Python 3.10+
- Linux / Ubuntu
- OpenSSH
- Python standard library
- Bash
- Git and GitHub
- WSL2 for the development and testing environment

No third-party Python packages are required.

## Project Structure

```text
linux-auth-monitor-v1/
├── src/
│   ├── parser.py
│   ├── detector.py
│   ├── monitor.py
│   ├── evaluate.py
│   ├── test_parser.py
│   ├── test_detector.py
│   └── test_evaluation.py
├── data/
│   ├── README.md
│   └── evaluation_results.json
├── docs/
│   ├── architecture.md
│   └── limitations.md
├── logs/
│   └── .gitkeep
├── .gitignore
├── requirements.txt
└── README.md
```

## Requirements

- Linux with OpenSSH server and readable authentication logs.
- Python 3.10+ (uses `zoneinfo`; no third-party packages).
- Permission to read `/var/log/auth.log`.

On Ubuntu, add your user to the `adm` group if appropriate, then sign out and back in, or run with suitable privileges. Do not make authentication logs world-readable.

## Installation and Setup

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/linux-auth-monitor.git
cd linux-auth-monitor
```

No third-party packages are required.

## Running the Monitor

From the project root:

```bash
python3 src/monitor.py
```

The monitor reads `/var/log/auth.log`, starts at the end of the file on a first run, and processes new complete lines.

Press `Ctrl+C` to stop monitoring.

### Runtime Files

The monitor creates runtime files in `logs/`:

| File | Purpose |
|---|---|
| `security_alerts.log` | Generated security alerts |
| `detection_state.json` | Learned IPs and detection history |
| `auth_log.checkpoint` | Inode and byte-offset checkpoint |

Do not commit real authentication logs, runtime state, or checkpoints. They may contain usernames, IP addresses, and other operational details.

## Testing

The project currently contains **28 automated unit tests**.

The tests cover:

- Authentication log parsing
- Brute-force detection
- Password-spraying detection
- New source IP detection
- Odd-hour login detection
- Successful login after repeated failures
- Threshold and time-window boundaries
- Repeated usernames and IP isolation
- Time-zone boundary conditions

Run the complete test suite:

```bash
python3 -m unittest discover -s src -p 'test_*.py' -v
```

Latest recorded result:

**28 tests passed.**

These tests validate parsing and detection behaviour using controlled test inputs. They are not a substitute for end-to-end testing against a real SSH server.

## Synthetic Rule-Behaviour Evaluation

The project includes an evaluation module:

```text
src/evaluate.py
```

It evaluates all five detection rules using labelled synthetic attack-like and benign scenarios.

The evaluation process:

1. Generates controlled test scenarios.
2. Runs the existing detection functions.
3. Compares expected and actual detection outcomes.
4. Calculates TP, FP, TN and FN.
5. Calculates precision, recall and false-positive rate.
6. Saves a structured JSON report.

Run the evaluation:

```bash
python3 src/evaluate.py
```

The report is saved to:

```text
data/evaluation_results.json
```

### Evaluation Metrics

- **True Positive (TP):** Attack-like scenario correctly detected.
- **False Positive (FP):** Benign scenario incorrectly flagged.
- **True Negative (TN):** Benign scenario correctly ignored.
- **False Negative (FN):** Attack-like scenario not detected.

Precision:

```text
TP / (TP + FP)
```

Recall:

```text
TP / (TP + FN)
```

False Positive Rate:

```text
FP / (FP + TN)
```

### Synthetic Benchmark Results

The current benchmark contains 20 scenarios, with 2 attack-like and 2 benign scenarios per detection rule.

| Detection Rule | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Brute Force | 2 | 0 | 2 | 0 | 100% | 100% |
| Password Spraying | 2 | 0 | 2 | 0 | 100% | 100% |
| New Source IP | 2 | 0 | 2 | 0 | 100% | 100% |
| Odd-Hour Login | 2 | 0 | 2 | 0 | 100% | 100% |
| Success After Failures | 2 | 0 | 2 | 0 | 100% | 100% |

**Overall benchmark result: 20/20 scenarios passed.**

These results demonstrate that the detection functions behaved as expected on the selected synthetic scenarios. They do not represent real-world detection accuracy or prove that every flagged event is malicious.

### Evaluation Limitations

- The benchmark uses synthetic scenarios rather than a representative real-world authentication dataset.
- Each detection rule currently has four benchmark scenarios.
- New source IP and odd-hour alerts are behavioural indicators, not proof of an attack.
- Further testing with labelled benign and attack sessions from the controlled SSH lab is required to estimate performance on observed authentication traffic.

## Safe Lab Testing

Keep SSH bound to localhost (for example `127.0.0.1:2222`) while testing.

Generate a small number of controlled failed and successful logins using accounts you own.

Do not expose the test SSH service to the public internet and do not use credentials belonging to others.

For the new-IP rule, unit tests use documentation-only IP values. They prove the function's logic, not that the localhost lab has multiple genuine source IPs. Validate multi-IP behaviour only with legitimate traffic from a second device or network you control.

## Important Implementation Notes and Limitations

- The parser currently targets ISO-8601 timestamps and OpenSSH `sshd` / `sshd-session` password-authentication messages in the observed Ubuntu log format.
- The monitor uses an inode/byte-offset checkpoint and detects basic replacement and truncation.
- This is a learning and portfolio implementation, not a production-grade log shipper. Rotation races and draining the old file's unread tail need further hardening before production use.
- The first successful login from an IP not in `known_ips` triggers an unusual-IP alert. Review and seed the baseline deliberately before a demonstration.
- Odd-hour checks use `Asia/Kolkata` and a default schedule of 07:00–22:00 IST.
- Detection history is stored locally. Keep it private and back it up before manually changing it.
- Password-spraying detection identifies multiple usernames from one IP. It cannot establish whether the same password was attempted against each account.

## MITRE ATT&CK References

- **T1110 – Brute Force**
- **T1110.003 – Password Spraying**

The other detection rules are behavioural heuristics and should not be assigned an ATT&CK technique solely because they produce an alert. A more specific mapping requires supporting evidence.

## Project Status

This project is a consolidated Version 1 portfolio implementation.

Completed:

- Five SSH authentication detection rules
- Live monitoring and alert generation
- Persistent detection state and checkpointing
- Controlled SSH lab demonstrations
- 28 automated unit tests
- 20-scenario synthetic evaluation benchmark
- JSON evaluation report
- GitHub version control

Future improvements:

- Expand the labelled evaluation dataset using controlled real SSH sessions.
- Measure detection performance against observed benign and attack traffic.
- Further harden log rotation and recovery.
- Improve detection baselines and configurable thresholds.
- Add more edge-case and end-to-end integration tests.

The project is not presented as production-ready and does not claim zero event loss.

