import tempfile
import unittest
from pathlib import Path

from src.scanner.reporter import generate_html_report


class ReportTests(unittest.TestCase):
    def test_html_evidence_uses_white_background_and_black_text(self):
        result = {
            "include_snippets": True,
            "findings": [{"file": "source.py", "line": 8, "evidence": "unsafe_call()"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            generate_html_report(result, str(output))
            html = output.read_text(encoding="utf-8")

        self.assertIn("background: #ffffff;", html)
        self.assertIn("color: #000000;", html)
        self.assertIn("pre code {", html)
        self.assertIn("background: transparent;", html)
        self.assertIn("unsafe_call()", html)

    def test_html_escapes_untrusted_finding_text(self):
        finding = {
            "severity": "Alta", "owasp_top10": "A05:2025", "owasp_api": "N/A", "cwe": "CWE-89",
            "confidence": 0.9, "service": "<script>alert(1)</script>", "file": "source.py", "line": 1,
            "problem": "<img src=x onerror=alert(1)>", "recommendation": "Fix", "evidence": "<b>unsafe</b>",
        }
        result = {"project_name": "<project>", "microservices_count": 1, "files_analyzed_count": 1, "findings": [finding]}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            generate_html_report(result, str(output))
            html = output.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)


if __name__ == "__main__":
    unittest.main()
