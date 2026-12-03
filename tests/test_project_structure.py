import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestProjectStructure(unittest.TestCase):
    def test_required_files_exist(self):
        files = [
            "app.py",
            "db.py",
            "login.py",
            "registration.py",
            "products.py",
            "stock.py",
            "sales.py",
            "requirements.txt",
            "templates/login.html",
            "templates/register.html",
            "templates/dashboard.html"
        ]

        for filename in files:
            with self.subTest(filename=filename):
                self.assertTrue((ROOT / filename).is_file())

if __name__ == "__main__":
    unittest.main()
