"""Optional Home Assistant REST state and notification publisher."""
import hashlib
import logging
import os
import re
import time
import requests

LOG = logging.getLogger("cloudflare")
PREFIX = "sensor.cloudflare_ddns_acme_"

def record_id(record):
    key = "|".join(record[k].lower() for k in ("zone", "hostname", "type"))
    return re.sub(r"[^a-z0-9]+", "_", key).strip("_")[:100] + "_" + hashlib.sha256(key.encode()).hexdigest()[:8]

class Publisher:
    def __init__(self, options):
        self.options = options
        self.token = os.getenv("SUPERVISOR_TOKEN")
        self.alerts = {}
        self.last_error = 0

    def post(self, path, body):
        if not self.token:
            return False
        try:
            response = requests.post("http://supervisor/core/api/" + path,
                headers={"Authorization": "Bearer " + self.token},
                json=body, timeout=5)
            response.raise_for_status()
            return True
        except requests.RequestException:
            if time.monotonic() - self.last_error > 60 or not self.last_error:
                LOG.warning("Home Assistant status publishing unavailable; will retry")
                self.last_error = time.monotonic()
            return False

    def sensor(self, name, state, **attributes):
        if self.options.get("ha_sensors", False):
            self.post("states/" + PREFIX + name,
                      {"state": str(state) if state is not None else "unknown", "attributes": attributes})

    def alert(self, name, message):
        if not self.options.get("ha_notifications", False):
            return
        if name in self.alerts and self.alerts[name] == message:
            return
        service = "create" if message else "dismiss"
        body = {"notification_id": "cloudflare_ddns_acme_" + name}
        if message:
            body.update(title="Cloudflare DDNS & Let's Encrypt", message=message)
        if self.post("services/persistent_notification/" + service, body):
            self.alerts[name] = message

    def record(self, record, ip, status, checked, last_success):
        name = record_id(record)
        label = record["hostname"] + " " + record["type"]
        self.sensor(name, status, friendly_name="Cloudflare " + label,
                    public_ip=ip, last_checked=checked, last_success=last_success,
                    zone=record["zone"], record_type=record["type"])
        self.sensor(name + "_ip", ip, friendly_name="Cloudflare " + label + " public IP")
        self.alert(name, "DNS check failed for " + label + ". Inspect application logs." if status == "failed" else None)

    def certificate(self, mode, status, info, checked, last_success):
        attrs = {"mode": mode, "last_checked": checked, "last_success": last_success}
        self.sensor("certificate_status", status, friendly_name="Cloudflare certificate status", **attrs)
        self.sensor("certificate_expiry", info.get("expires"), friendly_name="Cloudflare certificate expiration", device_class="timestamp", **attrs)
        days = info.get("days_remaining")
        self.sensor("certificate_days", days, friendly_name="Cloudflare certificate days remaining", unit_of_measurement="d", **attrs)
        message = None
        if status == "failed":
            message = "Certificate check failed (" + mode + "). Inspect Let's Encrypt logs."
        elif days is None:
            message = "No readable certificate (" + mode + ")."
        elif days <= 14:
            message = "Certificate expires within 14 days (" + mode + ")."
        self.alert("certificate", message)
