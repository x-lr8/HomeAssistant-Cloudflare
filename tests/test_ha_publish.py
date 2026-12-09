import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloudflare"))
from ha_publish import Publisher, record_id

class PublisherTests(unittest.TestCase):
    def test_record_ids(self):
        r = dict(zone="example.com", hostname="home", type="A")
        self.assertEqual(record_id(r), record_id(dict(r)))
        self.assertNotEqual(record_id(r), record_id(dict(r, type="AAAA")))

    def test_alert_dedup_and_recovery(self):
        p = Publisher({"ha_notifications": True})
        with patch.object(p, "post", return_value=True) as post:
            p.alert("test", "failed")
            p.alert("test", "failed")
            p.alert("test", None)
            self.assertEqual(post.call_count, 2)
            self.assertTrue(post.call_args.args[0].endswith("/dismiss"))

    def test_disabled(self):
        p = Publisher({})
        with patch.object(p, "post") as post:
            p.sensor("test", 1)
            p.alert("test", "failed")
            post.assert_not_called()

    def test_failed_notification_retries(self):
        p = Publisher({"ha_notifications": True})
        with patch.object(p, "post", return_value=False) as post:
            p.alert("test", "failed")
            p.alert("test", "failed")
            self.assertEqual(post.call_count, 2)
