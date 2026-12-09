import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloudflare"))
import main
import dashboard

class SecurityTests(unittest.TestCase):
    def test_private_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            target = Path(directory) / "target"
            source.write_bytes(b"test")
            main.secure_copy(source, target, 0o600)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.read_bytes(), b"test")

    def test_ttl(self):
        for ttl in (0, 1, 60, 86400):
            self.assertEqual(main.validate_ttl({"ttl": ttl}), ttl)
        with self.assertRaises(ValueError):
            main.validate_ttl({"ttl": 30})

    def test_console(self):
        for line in ("Authorization: Bearer secret", '{"payload":"secret"}', "-----BEGIN PRIVATE KEY-----"):
            self.assertIsNone(dashboard.safe_console_line(line, "secret"))
        self.assertEqual(dashboard.safe_console_line("Keeping the existing certificate", "secret"), ("INFO", "Keeping the existing certificate"))

    def test_event(self):
        event = dashboard.CheckEvent()
        event.set()
        event.wait(0)
        self.assertFalse(event.pending)
        event.set()
        self.assertTrue(event.pending)
