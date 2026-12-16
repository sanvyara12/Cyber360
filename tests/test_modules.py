import unittest
from modules.password_checker import evaluate_password
from modules.phishing_detector import inspect_url
from modules.network_scanner import run_safe_port_scan


class CyberShieldTests(unittest.TestCase):
    def test_weak_and_strong_passwords(self):
        weak = evaluate_password("123456")
        strong = evaluate_password("CyberShield#2026!Secure")
        self.assertEqual(weak["rating"], "Weak")
        self.assertEqual(strong["rating"], "Strong")

    def test_phishing_url_heuristics(self):
        risky = inspect_url("http://192.168.1.5/bank-login/verify-kyc")
        safe = inspect_url("https://www.python.org/downloads/")
        self.assertEqual(risky["risk_level"], "High")
        self.assertEqual(safe["risk_level"], "Low")

    def test_scanner_allowlist_protection(self):
        blocked = run_safe_port_scan("8.8.8.8", "80", confirmed=True)
        self.assertFalse(blocked["allowed"])


if __name__ == "__main__":
    unittest.main()
