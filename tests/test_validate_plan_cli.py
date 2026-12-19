import json
import tempfile
import unittest
from pathlib import Path

from camelguard.cli import main


class ValidatePlanCliTests(unittest.TestCase):
    def test_valid_plan_returns_zero(self):
        plan = [{"type": "bind", "name": "x", "literal": 1}]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "plan.json"
            p.write_text(json.dumps(plan), encoding="utf-8")
            self.assertEqual(main(["validate-plan", str(p)]), 0)
            self.assertEqual(main(["validate-plan", str(p), "--json"]), 0)

    def test_invalid_plan_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text("{not json", encoding="utf-8")
            self.assertEqual(main(["validate-plan", str(p)]), 2)

    def test_missing_file_returns_one(self):
        self.assertEqual(main(["validate-plan", "/nonexistent/plan.json"]), 1)


if __name__ == "__main__":
    unittest.main()
