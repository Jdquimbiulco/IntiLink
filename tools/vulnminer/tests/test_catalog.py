import json
import unittest
from pathlib import Path


class OwaspCatalogTests(unittest.TestCase):
    def test_catalog_has_all_official_categories_with_status(self):
        path = Path("data/reference/owasp_catalog.json")
        categories = json.loads(path.read_text(encoding="utf-8"))["categories"]
        self.assertEqual(20, len(categories))
        self.assertEqual(10, sum(item["standard"] == "owasp_top10_2025" for item in categories))
        self.assertEqual(10, sum(item["standard"] == "owasp_api_2023" for item in categories))
        for item in categories:
            self.assertIn(item["status"], {"evaluated", "not_evaluated"})
            if item["status"] == "not_evaluated":
                self.assertTrue(item.get("reason"))


if __name__ == "__main__":
    unittest.main()
