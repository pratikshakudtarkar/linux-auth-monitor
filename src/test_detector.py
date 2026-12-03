import unittest
from datetime import datetime, timedelta, timezone
from detector import (update_brute_force, update_spray_detection,
    update_known_ip_detection, is_odd_hour_login,
    update_success_after_failures, record_failure_for_success_rule)

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)

class TestBruteForce(unittest.TestCase):
    def setUp(self): self.history, self.alerted = {}, set()
    def test_threshold(self):
        for i in range(4): self.assertFalse(update_brute_force('1.1.1.1', T0+timedelta(seconds=i), self.history, self.alerted))
        self.assertTrue(update_brute_force('1.1.1.1', T0+timedelta(seconds=4), self.history, self.alerted))
    def test_new_burst_after_window(self):
        for i in range(5): result=update_brute_force('1.1.1.1', T0+timedelta(minutes=i), self.history, self.alerted)
        self.assertTrue(result)
        self.assertFalse(update_brute_force('1.1.1.1', T0+timedelta(minutes=10), self.history, self.alerted))
        for i in range(11,15): result=update_brute_force('1.1.1.1', T0+timedelta(minutes=i), self.history, self.alerted)
        self.assertTrue(result)

class TestSpraying(unittest.TestCase):
    def setUp(self): self.history, self.alerted = {}, set()
    def run_names(self, names, minutes):
        result=False
        for name, minute in zip(names, minutes): result=update_spray_detection('1.1.1.1', name, T0+timedelta(minutes=minute), self.history, self.alerted)
        return result
    def test_four_users(self): self.assertFalse(self.run_names(['a','b','c','d'],[0,1,2,3]))
    def test_five_users(self): self.assertTrue(self.run_names(['a','b','c','d','e'],[0,1,2,3,4]))
    def test_repeated_user(self): self.assertFalse(self.run_names(['a','a','b','c','d'],[0,1,2,3,4]))
    def test_outside_window(self): self.assertFalse(self.run_names(['a','b','c','d','e'],[0,1,2,3,6]))

class TestNewIP(unittest.TestCase):
    def test_new_ip(self):
        known={'127.0.0.1'}
        self.assertTrue(update_known_ip_detection('192.0.2.5',known))
        self.assertIn('192.0.2.5',known)
    def test_known_ip(self): self.assertFalse(update_known_ip_detection('127.0.0.1',{'127.0.0.1'}))

class TestOddHour(unittest.TestCase):
    def test_odd_hour_IST(self): self.assertTrue(is_odd_hour_login(datetime(2026,12,1,18,0,tzinfo=timezone.utc))) # 23:30 IST
    def test_normal_hour_IST(self): self.assertFalse(is_odd_hour_login(datetime(2026,12,1,5,0,tzinfo=timezone.utc))) # 10:30 IST

class TestSuccessAfterFailures(unittest.TestCase):
    def test_success_after_three_failures(self):
        history={}
        for i in range(3): record_failure_for_success_rule('alice','1.1.1.1',T0+timedelta(minutes=i),history)
        self.assertTrue(update_success_after_failures('alice','1.1.1.1',T0+timedelta(minutes=4),history))
    def test_other_user_not_flagged(self):
        history={}
        for i in range(3): record_failure_for_success_rule('alice','1.1.1.1',T0+timedelta(minutes=i),history)
        self.assertFalse(update_success_after_failures('bob','1.1.1.1',T0+timedelta(minutes=4),history))

if __name__ == '__main__': unittest.main()
