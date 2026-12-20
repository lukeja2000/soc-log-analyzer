import unittest
from collections import Counter

from log_analyzer import LOG_RE, flag_brute_force


class TestLogAnalyzer(unittest.TestCase):
    def test_parses_failed_and_invalid_user(self):
        line = ("Dec 20 14:03:11 server sshd[1102]: Failed password for "
                "invalid user admin from 203.0.113.7 port 51234 ssh2")
        match = LOG_RE.search(line)
        self.assertEqual(match["result"], "Failed")
        self.assertEqual(match["user"], "admin")
        self.assertEqual(match["ip"], "203.0.113.7")

    def test_flags_only_at_threshold(self):
        failed = Counter({"1.2.3.4": 6, "5.6.7.8": 2})
        flagged = flag_brute_force(failed, Counter(), threshold=5)
        self.assertEqual([f["ip"] for f in flagged], ["1.2.3.4"])


if __name__ == "__main__":
    unittest.main()
