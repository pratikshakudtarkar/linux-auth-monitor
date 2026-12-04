
"""Evaluate SSH authentication detection rules using synthetic scenarios.

This benchmark tests rule behaviour with labelled attack-like and
benign scenarios. It does not measure real-world security accuracy.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detector import (
    update_brute_force,
    update_spray_detection,
    update_known_ip_detection,
    is_odd_hour_login,
    update_success_after_failures,
    record_failure_for_success_rule,
)


BASE_TIME = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)


# --------------------------------------------------
# 1. BRUTE-FORCE EVALUATION
# --------------------------------------------------

def brute_force_scenario(count, interval):
    failed_attempts = {}
    alerted_ips = set()
    result = False

    for i in range(count):
        event_time = BASE_TIME + timedelta(seconds=i * interval)

        result = update_brute_force(
            "192.0.2.10",
            event_time,
            failed_attempts,
            alerted_ips
        )

    return result


# --------------------------------------------------
# 2. PASSWORD-SPRAYING EVALUATION
# --------------------------------------------------

def spraying_scenario(usernames, interval):
    spray_attempts = {}
    alerted_ips = set()
    result = False

    for i, username in enumerate(usernames):
        event_time = BASE_TIME + timedelta(seconds=i * interval)

        result = update_spray_detection(
            "192.0.2.20",
            username,
            event_time,
            spray_attempts,
            alerted_ips
        )

    return result


# --------------------------------------------------
# 3. NEW SOURCE IP EVALUATION
# --------------------------------------------------

def new_ip_scenario(ip, known_ips):
    known_ip_set = set(known_ips)

    return update_known_ip_detection(
        ip,
        known_ip_set
    )


# --------------------------------------------------
# 4. ODD-HOUR LOGIN EVALUATION
# --------------------------------------------------

def odd_hour_scenario(hour_utc):
    event_time = BASE_TIME.replace(hour=hour_utc)

    return is_odd_hour_login(event_time)


# --------------------------------------------------
# 5. SUCCESS AFTER REPEATED FAILURES EVALUATION
# --------------------------------------------------

def success_after_failures_scenario(
    failure_minutes,
    success_minute=9
):
    failed_by_user = {}

    for minute in failure_minutes:
        event_time = BASE_TIME + timedelta(minutes=minute)

        record_failure_for_success_rule(
            "testuser",
            "192.0.2.30",
            event_time,
            failed_by_user
        )

    success_time = BASE_TIME + timedelta(minutes=success_minute)

    return update_success_after_failures(
        "testuser",
        "192.0.2.30",
        success_time,
        failed_by_user
    )


# --------------------------------------------------
# 6. LABELLED TEST SCENARIOS
# --------------------------------------------------

SCENARIOS = {

    "brute_force": [
        (
            "attack",
            "five failures within five minutes",
            lambda: brute_force_scenario(5, 60),
            True
        ),
        (
            "attack",
            "five rapid failures",
            lambda: brute_force_scenario(5, 1),
            True
        ),
        (
            "benign",
            "four failures only",
            lambda: brute_force_scenario(4, 30),
            False
        ),
        (
            "benign",
            "attempts spread beyond window",
            lambda: brute_force_scenario(5, 90),
            False
        ),
    ],

    "password_spraying": [
        (
            "attack",
            "five distinct usernames",
            lambda: spraying_scenario(
                ["a", "b", "c", "d", "e"], 30
            ),
            True
        ),
        (
            "attack",
            "another five distinct usernames",
            lambda: spraying_scenario(
                ["u1", "u2", "u3", "u4", "u5"], 60
            ),
            True
        ),
        (
            "benign",
            "four distinct usernames",
            lambda: spraying_scenario(
                ["a", "b", "c", "d"], 30
            ),
            False
        ),
        (
            "benign",
            "repeated attempts for one username",
            lambda: spraying_scenario(
                ["alice", "alice", "alice", "alice", "alice"], 30
            ),
            False
        ),
    ],

    "new_source_ip": [
        (
            "attack",
            "first observed source IP",
            lambda: new_ip_scenario(
                "192.0.2.40", ["127.0.0.1"]
            ),
            True
        ),
        (
            "attack",
            "another unseen source IP",
            lambda: new_ip_scenario(
                "192.0.2.41", ["127.0.0.1"]
            ),
            True
        ),
        (
            "benign",
            "previously known source IP",
            lambda: new_ip_scenario(
                "127.0.0.1", ["127.0.0.1"]
            ),
            False
        ),
        (
            "benign",
            "another known source IP",
            lambda: new_ip_scenario(
                "192.0.2.50", ["192.0.2.50"]
            ),
            False
        ),
    ],

    "odd_hour": [
        (
            "attack",
            "22:30 IST login",
            lambda: odd_hour_scenario(17),
            True
        ),
        (
            "attack",
            "early morning IST login",
            lambda: odd_hour_scenario(1),
            True
        ),
        (
            "benign",
            "10:30 IST login",
            lambda: odd_hour_scenario(5),
            False
        ),
        (
            "benign",
            "15:00 IST login",
            lambda: odd_hour_scenario(9),
            False
        ),
    ],

    "success_after_failures": [
        (
            "attack",
            "three failures followed by success",
            lambda: success_after_failures_scenario(
                [0, 2, 4], 9
            ),
            True
        ),
        (
            "attack",
            "four failures followed by success",
            lambda: success_after_failures_scenario(
                [0, 1, 2, 3], 9
            ),
            True
        ),
        (
            "benign",
            "only two failures before success",
            lambda: success_after_failures_scenario(
                [0, 2], 9
            ),
            False
        ),
        (
            "benign",
            "failures outside ten-minute window",
            lambda: success_after_failures_scenario(
                [0, 1, 2], 13
            ),
            False
        ),
    ],
}


# --------------------------------------------------
# 7. METRIC CALCULATION
# --------------------------------------------------

def calculate_metrics(results):

    tp = 0
    fp = 0
    tn = 0
    fn = 0

    for expected, actual in results:

        if expected and actual:
            tp += 1

        elif not expected and actual:
            fp += 1

        elif not expected and not actual:
            tn += 1

        else:
            fn += 1

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    fpr = fp / (fp + tn) if fp + tn else 0

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
    }


# --------------------------------------------------
# 8. MAIN EVALUATION
# --------------------------------------------------

def main():

    report = {
        "benchmark_type": "synthetic_rule_behaviour",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "warning": (
            "Synthetic scenarios only. Results do not represent "
            "real-world security detection accuracy."
        ),
        "rules": {}
    }

    print("\nSSH AUTHENTICATION DETECTION EVALUATION")
    print("=" * 65)

    total_passed = 0
    total_failed = 0

    for rule_name, scenarios in SCENARIOS.items():

        results = []
        scenario_reports = []

        for label, description, run_case, expected in scenarios:

            actual = bool(run_case())
            passed = expected == actual

            results.append((expected, actual))

            if passed:
                total_passed += 1
            else:
                total_failed += 1

            scenario_reports.append({
                "label": label,
                "description": description,
                "expected_detection": expected,
                "actual_detection": actual,
                "passed": passed
            })

        metrics = calculate_metrics(results)

        report["rules"][rule_name] = {
            "metrics": metrics,
            "scenarios": scenario_reports
        }

        print(f"\nRule: {rule_name}")
        print(
            f"TP={metrics['TP']}  "
            f"FP={metrics['FP']}  "
            f"TN={metrics['TN']}  "
            f"FN={metrics['FN']}"
        )
        print(f"Precision: {metrics['precision']:.2%}")
        print(f"Recall: {metrics['recall']:.2%}")
        print(
            f"False-positive rate: "
            f"{metrics['false_positive_rate']:.2%}"
        )

        for case in scenario_reports:
            status = "PASS" if case["passed"] else "FAIL"
            print(f"  {status}: {case['description']}")

    report["summary"] = {
        "total_scenarios": total_passed + total_failed,
        "passed": total_passed,
        "failed": total_failed
    }

    output_path = (
        Path(__file__).resolve().parent.parent
        / "data"
        / "evaluation_results.json"
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print("\n" + "=" * 65)
    print(f"Scenarios passed: {total_passed}")
    print(f"Scenarios failed: {total_failed}")
    print(f"Results saved to: {output_path}")


if __name__ == "__main__":
    main()

