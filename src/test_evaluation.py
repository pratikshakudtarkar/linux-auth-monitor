
"""Edge-case tests for SSH authentication detection rules."""

import unittest
from datetime import datetime, timedelta, timezone

from detector import (
    update_brute_force,
    update_spray_detection,
    update_known_ip_detection,
    is_odd_hour_login,
    update_success_after_failures,
    record_failure_for_success_rule,
)


BASE_TIME = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)


class TestBruteForceBoundaries(unittest.TestCase):

    def run_attempts(self, intervals):
        history = {}
        alerted = set()
        result = False

        for seconds in intervals:
            result = update_brute_force(
                "192.0.2.10",
                BASE_TIME + timedelta(seconds=seconds),
                history,
                alerted
            )

        return result

    def test_exactly_five_minute_boundary(self):
        # Five attempts span exactly 300 seconds.
        self.assertTrue(
            self.run_attempts([0, 75, 150, 225, 300])
        )

    def test_one_second_outside_window(self):
        # First attempt expires before the fifth attempt.
        self.assertFalse(
            self.run_attempts([0, 76, 152, 228, 304])
        )


class TestSprayingBoundaries(unittest.TestCase):

    def test_exactly_five_minute_boundary(self):
        history = {}
        alerted = set()
        usernames = ["a", "b", "c", "d", "e"]

        result = False

        for username, seconds in zip(
            usernames, [0, 75, 150, 225, 300]
        ):
            result = update_spray_detection(
                "192.0.2.20",
                username,
                BASE_TIME + timedelta(seconds=seconds),
                history,
                alerted
            )

        self.assertTrue(result)

    def test_spray_attempts_from_different_ips(self):
        history = {}
        alerted = set()

        # Each IP sees only one username.
        for i, username in enumerate(["a", "b", "c", "d", "e"]):
            result = update_spray_detection(
                f"192.0.2.{i + 1}",
                username,
                BASE_TIME + timedelta(seconds=i),
                history,
                alerted
            )

        self.assertFalse(result)

    def test_repeated_username_does_not_count_as_distinct_users(self):
        history = {}
        alerted = set()
        result = False

        for i in range(5):
            result = update_spray_detection(
                "192.0.2.20",
                "alice",
                BASE_TIME + timedelta(seconds=i),
                history,
                alerted
            )

        self.assertFalse(result)


class TestNewIPBoundaries(unittest.TestCase):

    def test_first_observation_triggers(self):
        known_ips = {"127.0.0.1"}

        self.assertTrue(
            update_known_ip_detection("192.0.2.40", known_ips)
        )

    def test_second_observation_does_not_trigger(self):
        known_ips = {"127.0.0.1", "192.0.2.40"}

        self.assertFalse(
            update_known_ip_detection("192.0.2.40", known_ips)
        )


class TestOddHourBoundaries(unittest.TestCase):

    def test_exactly_seven_am_ist_is_normal(self):
        # 01:30 UTC = 07:00 IST.
        event_time = datetime(
            2026, 12, 4, 1, 30, tzinfo=timezone.utc
        )

        self.assertFalse(is_odd_hour_login(event_time))

    def test_exactly_ten_pm_ist_is_odd(self):
        # 16:30 UTC = 22:00 IST.
        event_time = datetime(
            2026, 12, 4, 16, 30, tzinfo=timezone.utc
        )

        self.assertTrue(is_odd_hour_login(event_time))


class TestSuccessAfterFailuresBoundaries(unittest.TestCase):

    def test_exactly_ten_minute_boundary(self):
        history = {}

        # Three failures at the same timestamp.
        for _ in range(3):
            record_failure_for_success_rule(
                "alice",
                "192.0.2.30",
                BASE_TIME,
                history
            )

        success_time = BASE_TIME + timedelta(minutes=10)

        self.assertTrue(
            update_success_after_failures(
                "alice",
                "192.0.2.30",
                success_time,
                history
            )
        )

    def test_one_second_outside_ten_minute_window(self):
        history = {}

        for _ in range(3):
            record_failure_for_success_rule(
                "alice",
                "192.0.2.30",
                BASE_TIME,
                history
            )

        success_time = BASE_TIME + timedelta(
            minutes=10, seconds=1
        )

        self.assertFalse(
            update_success_after_failures(
                "alice",
                "192.0.2.30",
                success_time,
                history
            )
        )


if __name__ == "__main__":
    unittest.main()
