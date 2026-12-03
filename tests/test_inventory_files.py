import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestInventoryFiles(unittest.TestCase):
    def test_inventory_and_sales_modules_exist(self):
        modules = [
            "products.py",
            "stock.py",
            "sales.py",
        ]
        for module in modules:
            with self.subTest(module=module):
                self.assertTrue((ROOT / module).is_file())

if __name__ == "__main__":
    unittest.main()
