# Limitations and validation plan

- Current parser supports the observed ISO-8601 OpenSSH password log format and IPv4/IPv6-shaped source fields. Other distributions and syslog timestamp formats may require parser adapters.
- Password spraying is inferred from distinct usernames per source IP. The log does not disclose password values.
- A new IP is unusual relative to the learned local baseline, not inherently malicious.
- Odd-hour thresholds are policy assumptions. Tune them to the account's actual usage and timezone.
- Success-after-failures correlates the same username and source IP, using 3 failures in 10 minutes by default.
- The file tailer handles basic inode replacement and truncation but is not lossless under all rotation races. A production design should drain the old inode, handle copy-truncate races, and use a durable event queue or journald cursor.
- Unit tests use controlled fixture strings and deterministic timestamps. They do not establish real-world detection rates.

Before claiming measured performance, run labelled benign and attack scenarios, record event counts, and compute TP, FP, TN, FN, precision, recall, false-positive rate, and false-negative rate.
