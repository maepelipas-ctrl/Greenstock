import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestTemplates(unittest.TestCase):
    def test_important_templates_exist(self):
        templates = [
            "templates/login.html",
            "templates/register.html",
            "templates/dashboard.html",
            "templates/products.html",
            "templates/stock.html",
            "templates/sales.html",
            "templates/admin_security.html",
        ]
        for template in templates:
            with self.subTest(template=template):
                self.assertTrue((ROOT / template).is_file())

if __name__ == "__main__":
    unittest.main()
