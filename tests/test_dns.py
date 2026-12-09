import sys
import unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloudflare"))
from main import Cloudflare

class DNS(unittest.TestCase):
    def setUp(self):
        self.client = Cloudflare("test")
        self.record = dict(zone="example.com", hostname="home.example.com", type="A", proxied=False, ttl=300)

    def test_create(self):
        self.client.call = Mock(side_effect=[[{"id":"z","name":"example.com"}], [], {}])
        self.assertTrue(self.client.update(self.record, "8.8.8.8"))
        self.assertEqual(self.client.call.call_args.args[0], "POST")

    def test_unchanged(self):
        existing = dict(name="home.example.com", type="A", content="8.8.8.8", proxied=False, ttl=300)
        self.client.call = Mock(side_effect=[[{"id":"z","name":"example.com"}], [existing]])
        self.assertFalse(self.client.update(self.record, "8.8.8.8"))

    def test_duplicate(self):
        self.client.call = Mock(side_effect=[[{"id":"z","name":"example.com"}], [{}, {}]])
        with self.assertRaises(ValueError):
            self.client.update(self.record, "8.8.8.8")

    def test_short_name_default_ttl(self):
        self.record["hostname"] = "home"
        del self.record["ttl"]
        self.client.call = Mock(side_effect=[[{"id":"z","name":"example.com"}], [], {}])
        self.client.update(self.record, "8.8.8.8")
        self.assertEqual(self.client.call.call_args.kwargs["json"]["name"], "home.example.com")
        self.assertEqual(self.client.call.call_args.kwargs["json"]["ttl"], 60)

    def test_apex_auto_ttl(self):
        self.record.update(hostname="@", ttl=0)
        self.client.call = Mock(side_effect=[[{"id":"z","name":"example.com"}], [], {}])
        self.client.update(self.record, "8.8.8.8")
        self.assertEqual(self.client.call.call_args.kwargs["json"]["name"], "example.com")
        self.assertEqual(self.client.call.call_args.kwargs["json"]["ttl"], 1)

    def test_outside_zone(self):
        self.record["hostname"] = "other.com"
        self.client.call = Mock()
        with self.assertRaises(ValueError):
            self.client.update(self.record, "8.8.8.8")
        self.client.call.assert_not_called()
