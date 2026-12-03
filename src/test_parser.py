import unittest
from parser import parse_line

class TestParser(unittest.TestCase):
    def test_success(self):
        e = parse_line('2026-12-01T10:00:00+00:00 host sshd-session[12]: Accepted password for alice from 127.0.0.1 port 5000 ssh2')
        self.assertEqual(e['status'], 'SUCCESS')
        self.assertEqual(e['username'], 'alice')
    def test_failed(self):
        e = parse_line('2026-12-01T10:00:00+00:00 host sshd-session[12]: Failed password for alice from 127.0.0.1 port 5000 ssh2')
        self.assertEqual(e['status'], 'FAILED')
    def test_invalid_user(self):
        e = parse_line('2026-12-01T10:00:00+00:00 host sshd-session[12]: Failed password for invalid user bob from 127.0.0.1 port 5000 ssh2')
        self.assertEqual(e['username'], 'bob')
    def test_irrelevant(self):
        self.assertIsNone(parse_line('2026-12-01T10:00:00+00:00 host sudo: session opened'))
    def test_malformed(self):
        self.assertIsNone(parse_line('bad sshd-session[12]: Failed password'))

if __name__ == '__main__':
    unittest.main()
