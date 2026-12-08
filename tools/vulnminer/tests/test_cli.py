import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cli import run_scan


class CliTests(unittest.TestCase):
    @patch("src.cli.VulnerabilityClassifierEngine")
    @patch("src.cli.extract_code_candidates", return_value=[])
    @patch("src.cli.discover_project_structure")
    def test_invalid_standard_is_rejected_with_code_2(self, discover, extract, classifier):
        discover.return_value = {
            "project_name": "project",
            "root_path": ".",
            "total_services": 0,
            "microservices": {},
            "analyzable_files": [],
            "total_files": 0,
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            code = run_scan(".", "invalid", "json", tmp_dir)
            report = json.loads((Path(tmp_dir) / "analisis.json").read_text(encoding="utf-8"))

        self.assertEqual(2, code)
        self.assertEqual("ERROR", report["overall_result"])
        self.assertEqual(2, report["exit_code"])
        self.assertTrue(report["error"])
        classifier.return_value.predict_candidates.assert_not_called()


if __name__ == "__main__":
    unittest.main()
