import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

class TestPythonSyntax(unittest.TestCase):
    def test_python_files_have_valid_syntax(self):
        files = [
            p for p in ROOT.glob("*.py")
            if p.is_file()
        ]

        self.assertGreater(len(files), 0)

        for path in files:
            with self.subTest(file=path.name):
                source = path.read_text(encoding="utf-8-sig")
                ast.parse(source, filename=str(path))

if __name__ == "__main__":
    unittest.main()
