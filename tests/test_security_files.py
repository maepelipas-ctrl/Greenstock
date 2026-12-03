import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestSecurityFiles(unittest.TestCase):
    def test_security_modules_exist(self):
        modules = [
            "security.py",
            "security_logger.py",
            "security_monitor.py",
            "admin_security.py",
            "ip_security.py",
        ]
        for module in modules:
            with self.subTest(module=module):
                self.assertTrue((ROOT / module).is_file())

if __name__ == "__main__":
    unittest.main()
