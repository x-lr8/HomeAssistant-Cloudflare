import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cloudflare"))
import main
import dashboard

class LifecycleTests(unittest.TestCase):
    def tearDown(self):
        main.STOP.clear()

    def test_shutdown_no_alert(self):
        publish = Mock()
        def interrupt(options):
            main.STOP.set()
            raise InterruptedError("shutdown")
        with patch.object(main, "certificate", side_effect=interrupt), patch.object(dashboard, "set_acme") as status:
            main.run_acme_loop({}, publish)
        publish.assert_not_called()
        status.assert_called_once_with("checking")

    def test_proxied_ttl(self):
        self.assertEqual(main.validate_ttl({"proxied": True, "ttl": 30}), 1)

    def test_invalid_ttl_names_record(self):
        with self.assertRaisesRegex(ValueError, "ha.example.com A"):
            main.validate_ttl({"hostname": "ha.example.com", "type": "A", "ttl": 30})

    def test_cloudflare_error_codes(self):
        client = main.Cloudflare("test-token")
        response = Mock(ok=False, status_code=403)
        response.json.return_value = {"success": False, "errors": [{"code": 10000, "message": "test-token"}]}
        with patch.object(client.session, "request", return_value=response):
            with self.assertRaises(main.CloudflareError) as error:
                client.call("GET", "/zones")
        self.assertIn("10000", str(error.exception))
        self.assertNotIn("test-token", str(error.exception))

    def test_malformed_response(self):
        client = main.Cloudflare("test-token")
        response = Mock(ok=True, status_code=200)
        response.json.return_value = []
        with patch.object(client.session, "request", return_value=response):
            with self.assertRaises(main.CloudflareError):
                client.call("GET", "/zones")

    def test_version(self):
        import re
        manifest = Path(dashboard.__file__).with_name("config.yaml").read_text()
        self.assertEqual(dashboard.app_version(), re.search(r'version: "([^"]+)"', manifest).group(1))
