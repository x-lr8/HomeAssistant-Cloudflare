import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloudflare"))
import dashboard

class DashboardTests(unittest.TestCase):
    def test_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "application.log"
            path.write_text("secret-token")
            self.assertEqual(dashboard.tail(path, "secret-token"), "[REDACTED]")

    def test_acme_filter(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "letsencrypt.log"
            path.write_text("Keeping the existing certificate\nsecret payload\n")
            self.assertEqual(dashboard.tail(path, ""), "Keeping the existing certificate")

    def test_record_status(self):
        dashboard.set_record({"zone":"example.com","hostname":"home","type":"A"}, "8.8.8.8", "updated")
        self.assertEqual(dashboard.records[("example.com","home","A")]["status"], "updated")
