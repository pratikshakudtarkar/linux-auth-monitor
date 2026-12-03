"""Detection rules and persistent state for SSH authentication monitoring."""
import json
import os
from datetime import timedelta
from zoneinfo import ZoneInfo

THRESHOLD = 5
TIME_WINDOW = 300
SPRAY_THRESHOLD = 5
SPRAY_TIME_WINDOW = 300
# Local time zone used for schedule checks. India has no daylight-saving changes.
NORMAL_START_HOUR = 7
NORMAL_END_HOUR = 22


def update_brute_force(ip, event_time, failed_attempts, alerted_ips):
    attempts = failed_attempts.setdefault(ip, [])
    attempts.append(event_time)
    cutoff = event_time - timedelta(seconds=TIME_WINDOW)
    attempts[:] = [t for t in attempts if cutoff <= t <= event_time]
    if len(attempts) >= THRESHOLD and ip not in alerted_ips:
        alerted_ips.add(ip)
        return True
    if len(attempts) < THRESHOLD:
        alerted_ips.discard(ip)
    return False


def update_spray_detection(ip, username, event_time, spray_attempts, alerted_spray_ips):
    attempts = spray_attempts.setdefault(ip, [])
    attempts.append((username, event_time))
    cutoff = event_time - timedelta(seconds=SPRAY_TIME_WINDOW)
    attempts[:] = [(u, t) for u, t in attempts if cutoff <= t <= event_time]
    distinct_users = {u for u, _ in attempts}
    if len(distinct_users) >= SPRAY_THRESHOLD and ip not in alerted_spray_ips:
        alerted_spray_ips.add(ip)
        return True
    if len(distinct_users) < SPRAY_THRESHOLD:
        alerted_spray_ips.discard(ip)
    return False


def update_known_ip_detection(ip, known_ips):
    if ip not in known_ips:
        known_ips.add(ip)
        return True
    return False


def is_odd_hour_login(event_time):
    # Convert timestamp to the host's local timezone before checking its hour.
    local_hour = event_time.astimezone(ZoneInfo("Asia/Kolkata")).hour
    return local_hour < NORMAL_START_HOUR or local_hour >= NORMAL_END_HOUR


def update_success_after_failures(username, ip, event_time, failed_by_user, threshold=3, window_seconds=600):
    """Flag success if same username has >= threshold recent failures from same IP."""
    key = (username, ip)
    cutoff = event_time - timedelta(seconds=window_seconds)
    recent = [t for t in failed_by_user.get(key, []) if cutoff <= t <= event_time]
    failed_by_user[key] = recent
    if len(recent) >= threshold:
        failed_by_user[key] = []
        return True
    return False


def record_failure_for_success_rule(username, ip, event_time, failed_by_user):
    key = (username, ip)
    failed_by_user.setdefault(key, []).append(event_time)


def default_state():
    return {
        "failed_attempts": {}, "alerted_ips": [],
        "spray_attempts": {}, "alerted_spray_ips": [],
        "known_ips": [], "failed_by_user": {},
    }


def load_state(path):
    if not os.path.exists(path):
        return default_state()
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        state = default_state()
        state.update(raw)
        return state
    except (OSError, json.JSONDecodeError, TypeError):
        # Preserve service availability but make corruption visible to the operator.
        print(f"WARNING: Could not read state file {path}; starting with empty state.")
        return default_state()


def save_state(path, state):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(temp, path)
