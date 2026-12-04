## Linux Authentication Monitoring & Suspicious Login Detection

A Python standard-library project that monitors Linux SSH password authentication events, detects suspicious login patterns, and generates terminal and file based security alerts.

## Why I built this

I wanted to understand how SSH attacks actually appear in Linux logs. So, I set up a local SSH server in WSL2, generated failed and successful login attempts, and experimented with different scenarios, such as incorrect passwords, logins at unusual hours, and attempts involving multiple usernames.

## Features

- SSH authentication log parsing
- Live authentication log monitoring
- Five behavioural detection rules
- Persistent detection state
- Log monitoring checkpoint
- Terminal and file based security alerts
- Automated unit and edge case tests
- Synthetic evaluation with precision, recall
- MITRE ATT&CK references

## Detection Rules

1. **Brute Force:** At least 5 failed password events from one source IP in a rolling 5-minute window.

2. **Password Spraying Pattern:** At least 5 distinct usernames with failed password events from one source IP in a rolling 5-minute window. This is a pattern indicator. Authentication logs do not reveal attempted passwords, so the rule cannot prove that one password was reused.

3. **Unusual Source IP:** First successful login observed from a source IP not yet in the monitor's learned IP set.

4. **Odd-Hour Login:** Successful login outside 07:00-22:00 India Standard Time (IST). This is a configurable example schedule.

5. **Successful Login After Repeated Failures:** A successful login for the same username and source IP after at least 3 failures in the previous 10 minutes.

## Technologies Used

- Python 3.10+
- Linux / Ubuntu
- OpenSSH
- Python standard library
- Git and GitHub
- WSL2 for the development and testing environment


## Project Structure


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

## Installation and Setup

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/linux-auth-monitor.git
cd linux-auth-monitor-v1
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

These tests validate parsing and detection behaviour using controlled test inputs.

## Synthetic Rule-Behaviour Evaluation

The project includes an evaluation module:

src/evaluate.py

It evaluates all five detection rules using labelled synthetic attack-like and benign scenarios.

Run the evaluation:
```bash
python3 src/evaluate.py
```
The report is saved to:
```bash
data/evaluation_results.json
```

### Evaluation Metrics

- True Positive (TP)
- False Positive (FP)
- True Negative (TN)
- False Negative (FN)

Precision: TP / (TP + FP)

Recall: TP / (TP + FN)


### Synthetic Benchmark Results

The current benchmark contains 20 scenarios, with 2 attack-like and 2 benign scenarios per detection rule.

| Detection Rule | TP | FP | TN | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| Brute Force | 2 | 0 | 2 | 0 | 100% | 100% |
| Password Spraying | 2 | 0 | 2 | 0 | 100% | 100% |
| New Source IP | 2 | 0 | 2 | 0 | 100% | 100% |
| Odd-Hour Login | 2 | 0 | 2 | 0 | 100% | 100% |
| Success After Failures | 2 | 0 | 2 | 0 | 100% | 100% |

**Overall benchmark result: 20/20 scenarios passed.**

These results demonstrate that the detection functions behaved as expected on the selected synthetic scenarios. 

## Important Implementation Notes and Limitations

- The parser currently targets ISO-8601 timestamps and OpenSSH `sshd` / `sshd-session` password-authentication messages in the observed Ubuntu log format.
- The monitor uses an inode/byte-offset checkpoint and detects basic replacement and truncation.
- This is a learning and portfolio implementation, not a production-grade log shipper. Rotation races and draining the old file's unread tail need further hardening before production use.
- The first successful login from an IP not in `known_ips` triggers an unusual-IP alert. Review and seed the baseline deliberately before a demonstration.
- Odd-hour checks use `Asia/Kolkata` and a default schedule of 07:00-22:00 IST.
- Detection history is stored locally. Keep it private and back it up before manually changing it.
- Password-spraying detection identifies multiple usernames from one IP. It cannot establish whether the same password was attempted against each account.

## MITRE ATT&CK References

- **T1110 - Brute Force**
- **T1110.003 - Password Spraying**

## Project Demonstration

### 1. Live Detection Alerts

The system monitors SSH authentication logs and generates alerts when suspicious login patterns are detected during controlled testing.

![Live detection alerts](docs/images/detection-alerts.webp)

### 2. Detection Evaluation

The evaluation module tests all five detection rules against 20 predefined synthetic scenarios.

![Detection evaluation results](docs/images/evaluation-results.webp)

### 3. Unit Testing

The project includes 28 unit tests covering log parsing, detection logic, and edge cases.

![Unit test results](docs/images/unit-tests.webp)

## Future improvements

- Expand the labelled evaluation dataset using controlled real SSH sessions.
- Measure detection performance against observed benign and attack traffic.
- Further harden log rotation and recovery.
- Improve detection baselines and configurable thresholds.
- Add more edge-case and end-to-end integration tests.



