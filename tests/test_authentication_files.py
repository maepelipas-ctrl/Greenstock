import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestAuthenticationFiles(unittest.TestCase):
    def test_authentication_modules_exist(self):
        modules = [
            "login.py",
            "registration.py",
            "otp.py",
            "password_recovery.py",
            "password_change.py",
            "security.py",
        ]
        for module in modules:
            with self.subTest(module=module):
                self.assertTrue((ROOT / module).is_file())

if __name__ == "__main__":
    unittest.main()
