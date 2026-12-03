
"""Live SSH authentication log monitor with checkpoint and rotation handling."""

import json
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from parser import parse_line

from detector import (
    update_brute_force,
    update_spray_detection,
    update_known_ip_detection,
    is_odd_hour_login,
    update_success_after_failures,
    record_failure_for_success_rule,
    load_state,
    save_state,
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

LOG_PATH = "/var/log/auth.log"
LOG_DIR = "logs"

ALERT_PATH = os.path.join(LOG_DIR, "security_alerts.log")
STATE_PATH = os.path.join(LOG_DIR, "detection_state.json")
CHECKPOINT_PATH = os.path.join(LOG_DIR, "auth_log.checkpoint")

POLL_SECONDS = 1
LOCAL_TIMEZONE = ZoneInfo("Asia/Kolkata")


# --------------------------------------------------
# ALERT GENERATION
# --------------------------------------------------

def alert(message):

    print("\n" + message)

    os.makedirs(LOG_DIR, exist_ok=True)

    with open(ALERT_PATH, "a", encoding="utf-8") as file:
        file.write(message + "\n")
        file.write("-" * 45 + "\n")


# --------------------------------------------------
# FAILURE HISTORY CONVERSION
# --------------------------------------------------

def load_failed_by_user(state):

    failed_map = {}

    for key, values in state["failed_by_user"].items():

        username, ip = key.split("\t", 1)

        failed_map[(username, ip)] = [
            datetime.fromisoformat(timestamp)
            for timestamp in values
        ]

    return failed_map


def save_failed_by_user(state, failed_map):

    state["failed_by_user"] = {
        f"{username}\t{ip}": [
            timestamp.isoformat()
            for timestamp in timestamps
        ]
        for (username, ip), timestamps in failed_map.items()
    }


# --------------------------------------------------
# EVENT PROCESSING
# --------------------------------------------------

def process_event(event, state):

    ip = event["source_ip"]
    username = event["username"]
    timestamp = event["timestamp"]

    event_time = datetime.fromisoformat(timestamp)

    # ==============================================
    # FAILED LOGIN
    # ==============================================

    if event["status"] == "FAILED":

        # BRUTE-FORCE DETECTION

        failed = {
            key: [
                datetime.fromisoformat(value)
                for value in values
            ]
            for key, values in state["failed_attempts"].items()
        }

        alerted = set(state["alerted_ips"])

        if update_brute_force(
            ip,
            event_time,
            failed,
            alerted
        ):

            alert(
                f"BRUTE FORCE ALERT | IP={ip} "
                f"| attempts={len(failed[ip])} "
                f"| time={timestamp}"
            )

        state["failed_attempts"] = {
            key: [
                value.isoformat()
                for value in values
            ]
            for key, values in failed.items()
        }

        state["alerted_ips"] = sorted(alerted)

        # PASSWORD-SPRAYING DETECTION

        spray = {
            key: [
                (
                    entry["username"],
                    datetime.fromisoformat(entry["timestamp"])
                )
                for entry in values
            ]
            for key, values in state["spray_attempts"].items()
        }

        spray_alerted = set(state["alerted_spray_ips"])

        if update_spray_detection(
            ip,
            username,
            event_time,
            spray,
            spray_alerted
        ):

            names = sorted({
                user for user, timestamp_value in spray[ip]
            })

            alert(
                f"PASSWORD SPRAYING ALERT | IP={ip} "
                f"| distinct_usernames={len(names)} "
                f"| usernames={','.join(names)} "
                f"| time={timestamp}"
            )

        state["spray_attempts"] = {
            key: [
                {
                    "username": user,
                    "timestamp": timestamp_value.isoformat()
                }
                for user, timestamp_value in values
            ]
            for key, values in spray.items()
        }

        state["alerted_spray_ips"] = sorted(spray_alerted)

        # RECORD FAILURE FOR SUCCESS-AFTER-FAILURES RULE

        failed_map = load_failed_by_user(state)

        record_failure_for_success_rule(
            username,
            ip,
            event_time,
            failed_map
        )

        save_failed_by_user(state, failed_map)

    # ==============================================
    # SUCCESSFUL LOGIN
    # ==============================================

    elif event["status"] == "SUCCESS":

        # UNUSUAL SOURCE IP DETECTION

        known = set(state["known_ips"])

        if update_known_ip_detection(ip, known):

            alert(
                f"UNUSUAL SOURCE IP ALERT "
                f"| new_successful_login_ip={ip} "
                f"| user={username} "
                f"| time={timestamp}"
            )

        state["known_ips"] = sorted(known)

        # ODD-HOUR LOGIN DETECTION

        if is_odd_hour_login(event_time):

            local_time = event_time.astimezone(LOCAL_TIMEZONE)

            alert(
                f"ODD-HOUR LOGIN ALERT "
                f"| user={username} "
                f"| IP={ip} "
                f"| time={timestamp} "
                f"| local_hour={local_time.hour}"
            )

        # SUCCESS AFTER REPEATED FAILURES

        failed_map = load_failed_by_user(state)

        if update_success_after_failures(
            username,
            ip,
            event_time,
            failed_map
        ):

            alert(
                f"SUCCESS AFTER REPEATED FAILURES ALERT "
                f"| user={username} "
                f"| IP={ip} "
                f"| time={timestamp}"
            )

        save_failed_by_user(state, failed_map)


# --------------------------------------------------
# CHECKPOINT MANAGEMENT
# --------------------------------------------------

def load_checkpoint():

    try:

        with open(CHECKPOINT_PATH, "r", encoding="utf-8") as file:
            return json.load(file)

    except (OSError, json.JSONDecodeError):
        return None


def save_checkpoint(inode, position):

    os.makedirs(LOG_DIR, exist_ok=True)

    checkpoint = {
        "inode": inode,
        "position": position
    }

    temporary_path = CHECKPOINT_PATH + ".tmp"

    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(checkpoint, file)

    os.replace(temporary_path, CHECKPOINT_PATH)


# --------------------------------------------------
# PROCESS ONE COMPLETE LOG LINE
# --------------------------------------------------

def process_raw_line(raw, state):

    decoded = raw.decode(
        "utf-8",
        errors="replace"
    )

    event = parse_line(decoded)

    if event is not None:
        process_event(event, state)
        save_state(STATE_PATH, state)


# --------------------------------------------------
# LIVE MONITOR
# --------------------------------------------------

def run_monitor():

    os.makedirs(LOG_DIR, exist_ok=True)

    state = load_state(STATE_PATH)
    checkpoint = load_checkpoint()

    print(f"Monitoring {LOG_PATH}")
    print("Five detection rules enabled.")
    print("Press Ctrl+C to stop.\n")

    with open(LOG_PATH, "rb") as log:

        info = os.fstat(log.fileno())

        inode = info.st_ino
        size = info.st_size

        # Restore the saved byte position.
        if checkpoint:

            if checkpoint.get("inode") == inode:

                position = checkpoint.get("position", 0)

                if position > size:
                    print("Checkpoint exceeds log size. Resetting.")
                    position = 0

            else:

                print("Log identity changed since last run.")
                position = 0

        else:

            # First run starts at EOF to avoid replaying
            # historical authentication events.
            position = size

        log.seek(position)

        save_checkpoint(inode, position)

        replacement_pending = False

        try:

            while True:

                # Check whether the log path now points
                # to a different file.
                try:

                    path_info = os.stat(LOG_PATH)

                    if path_info.st_ino != inode:
                        replacement_pending = True

                except FileNotFoundError:

                    time.sleep(POLL_SECONDS)
                    continue

                # Detect truncation of the current file.
                current_size = os.fstat(log.fileno()).st_size

                if current_size < position:

                    print("Log truncation detected. Resetting position.")

                    position = 0
                    log.seek(0)

                    save_checkpoint(inode, position)

                # Read one line from the currently open file.
                raw = log.readline()

                if raw:

                    # Only process complete lines.
                    if not raw.endswith(b"\n"):

                        log.seek(position)

                        if replacement_pending:

                            print(
                                "Incomplete trailing line in old log; "
                                "switching to replacement."
                            )

                            break

                        time.sleep(POLL_SECONDS)
                        continue

                    position = log.tell()

                    process_raw_line(raw, state)

                    save_checkpoint(inode, position)

                    continue

                # No more data in the old file.
                # If replacement was detected, switch now.
                if replacement_pending:

                    print("Log replacement detected. Switching file.")

                    break

                time.sleep(POLL_SECONDS)

        except KeyboardInterrupt:

            print("\nMonitor stopped.")

            return

        # The old file has been drained. Open the replacement.
        if replacement_pending:

            try:

                new_log = open(LOG_PATH, "rb")

            except FileNotFoundError:

                print("Replacement log is not available yet.")
                return

            with new_log:

                new_inode = os.fstat(new_log.fileno()).st_ino

                if new_inode == inode:
                    return

                inode = new_inode
                position = 0

                save_checkpoint(inode, position)

                print("Monitoring replacement log from its beginning.")

                # Continue monitoring the replacement without
                # recursively restarting run_monitor().
                while True:

                    try:

                        path_info = os.stat(LOG_PATH)

                    except FileNotFoundError:

                        time.sleep(POLL_SECONDS)
                        continue

                    if path_info.st_ino != inode:
                        print("Another log replacement detected.")
                        return

                    current_size = os.fstat(new_log.fileno()).st_size

                    if current_size < position:

                        print("Log truncation detected. Resetting position.")

                        position = 0
                        new_log.seek(0)

                        save_checkpoint(inode, position)

                    raw = new_log.readline()

                    if not raw:

                        time.sleep(POLL_SECONDS)
                        continue

                    if not raw.endswith(b"\n"):

                        new_log.seek(position)
                        time.sleep(POLL_SECONDS)
                        continue

                    position = new_log.tell()

                    process_raw_line(raw, state)

                    save_checkpoint(inode, position)


if __name__ == "__main__":
    run_monitor()
