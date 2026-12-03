"""Parse OpenSSH authentication messages from syslog-style auth logs."""
import re

SSH_PROCESS_RE = re.compile(r"\bsshd(?:-session)?\[\d+\]")
TIMESTAMP_RE = re.compile(r"^(\S+)")
DETAILS_RE = re.compile(
    r"(?:Accepted|Failed) password for (?:invalid user )?"
    r"(\S+) from ([0-9a-fA-F:.]+) port (\d+)"
)


def parse_line(line):
    if not SSH_PROCESS_RE.search(line):
        return None
    if "Accepted password" in line:
        status = "SUCCESS"
    elif "Failed password" in line:
        status = "FAILED"
    else:
        return None
    timestamp_match = TIMESTAMP_RE.search(line)
    details_match = DETAILS_RE.search(line)
    if not timestamp_match or not details_match:
        return None
    from datetime import datetime
    timestamp = timestamp_match.group(1)
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    return {
        "timestamp": timestamp,
        "username": details_match.group(1),
        "source_ip": details_match.group(2),
        "source_port": int(details_match.group(3)),
        "status": status,
    }
