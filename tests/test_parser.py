import unittest
from parse_auth_log import parse, detect, report

def failed(time, ip='198.51.100.23', user='admin'):
    return f'Nov 17 {time} host sshd[1]: Failed password for invalid user {user} from {ip} port 1234 ssh2'

class ParserTests(unittest.TestCase):
    def test_threshold_in_window(self):
        events, skipped = parse([failed(f'19:00:0{i}') for i in range(5)], 2025)
        self.assertEqual(skipped, 0)
        self.assertIn('198.51.100.23', detect(events))
    def test_spread_out(self):
        events, _ = parse([failed(f'19:{i*6:02}:00') for i in range(5)], 2025)
        self.assertFalse(detect(events))
    def test_separate_ips(self):
        events, _ = parse([failed('19:00:00', f'198.51.100.{i}') for i in range(1, 6)], 2025)
        self.assertFalse(detect(events))
    def test_boundary(self):
        events, _ = parse([failed('19:00:00'), failed('19:05:00')], 2025)
        self.assertTrue(detect(events, 2, 300))
        self.assertFalse(detect(events, 2, 299))
    def test_sudo_and_accepted(self):
        events, _ = parse(['Nov 17 19:00:00 host sudo: alice : TTY=pts/0', 'Nov 17 19:00:01 host sshd[1]: Accepted publickey for alice from 2001:db8::1 port 123 ssh2'], 2025)
        self.assertEqual([e[1] for e in events], ['sudo', 'accepted'])
        self.assertIn('alice: 1', report(events, 0, 5, 300))
    def test_malformed(self):
        events, skipped = parse([failed('19:00:00', 'not-an-ip'), 'unrelated message'], 2025)
        self.assertEqual((events, skipped), ([], 1))
    def test_out_of_order(self):
        events, _ = parse([failed('19:00:04'), failed('19:00:00')], 2025)
        self.assertTrue(detect(events, 2, 5))

if __name__ == '__main__':
    unittest.main()
