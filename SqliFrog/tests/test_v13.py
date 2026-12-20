import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core.log import get_logger
from core.reporter import Finding, Reporter


class TestReporterV13(unittest.TestCase):
    def test_structured_finding_and_json(self):
        r = Reporter()
        r.add("http://x.test/?id=1", "id", "boolean", "DETECTED", "DBMS=SQLite")
        self.assertIsInstance(r.findings[0], Finding)
        self.assertEqual(r.dump_json()[0]["param"], "id")
        self.assertEqual(r.rows[0][2], "boolean")  # backwards compatible

    def test_html_report_escapes(self):
        r = Reporter()
        r.add("http://x.test/?q=<script>", "q", "boolean", "DETECTED", "<b>x</b>")
        page = r.dump_html()
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)
        self.assertIn("<table>", page)

    def test_logger_levels(self):
        self.assertTrue(get_logger("sqlifrog.test", debug=True).isEnabledFor(10))
        get_logger("sqlifrog.test", debug=False)


if __name__ == "__main__":
    unittest.main()
