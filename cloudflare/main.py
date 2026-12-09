import ipaddress
import json
import logging
import os
from pathlib import Path
import shutil
import tempfile
import signal
import subprocess
import time
import threading
from logging.handlers import RotatingFileHandler
import requests
import dashboard
from ha_publish import Publisher
from datetime import datetime, timezone
import ssl
from requests.adapters import HTTPAdapter

class TLSAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        kwargs['ssl_context'] = context
        return super().init_poolmanager(*args, **kwargs)

def secure_session():
    session = requests.Session()
    session.mount('https://', TLSAdapter())
    return session

LOG = logging.getLogger("cloudflare")
BASE = "https://api.cloudflare.com/client/v4"
STOP = threading.Event()

def validate_ttl(record):
    if record.get("proxied", False):
        return 1
    ttl = record.get("ttl", 60)
    if ttl not in (0, 1) and not 60 <= ttl <= 86400:
        raise ValueError(f"Invalid TTL for {record.get('hostname', 'unknown')} {record.get('type', 'record')}: use 0 or 1 (automatic), or 60–86400 seconds")
    return ttl

def secure_copy(source, target, mode):
    fd, name = tempfile.mkstemp(dir=target.parent, prefix="." + target.name + ".")
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), mode)
            with source.open("rb") as inp:
                shutil.copyfileobj(inp, out)
        os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)

class CloudflareError(RuntimeError):
    pass


def public_ip(kind):
    url = {"A": "https://api.ipify.org", "AAAA": "https://api6.ipify.org"}[kind]
    with secure_session() as session:
        response = session.get(url, timeout=15)
    response.raise_for_status()
    ip = ipaddress.ip_address(response.text.strip())
    if ip.version != (4 if kind == "A" else 6) or not ip.is_global:
        raise ValueError("Invalid public IP")
    return str(ip)

class Cloudflare:
    def __init__(self, token):
        self.session = secure_session()
        self.session.headers["Authorization"] = "Bearer " + token

    def call(self, method, path, **kwargs):
        response = self.session.request(method, BASE + path, timeout=20, **kwargs)
        try:
            data = response.json()
        except ValueError:
            raise CloudflareError(f"Cloudflare HTTP {response.status_code}") from None
        if not isinstance(data, dict):
            raise CloudflareError(f"Malformed Cloudflare response (HTTP {response.status_code})")
        if not response.ok or not data.get("success"):
            codes = [str(e["code"]) for e in (data.get("errors") or []) if isinstance(e, dict) and isinstance(e.get("code"), int)]
            raise CloudflareError("Cloudflare HTTP %s; error codes: %s" % (response.status_code, ", ".join(codes) or "unknown"))
        if "result" not in data:
            raise CloudflareError("Cloudflare response missing result")
        return data["result"]

    def update(self, record, ip):
        zone = record["zone"].lower().rstrip(".")
        name = record["hostname"].strip().lower().rstrip(".")
        if name == "@":
            name = zone
        elif "." not in name and name:
            name += "." + zone
        if name != zone and not name.endswith("." + zone):
            raise ValueError("Hostname outside configured zone")
        zones = self.call("GET", "/zones", params={"name": zone})
        if len(zones) != 1 or zones[0]["name"] != zone:
            raise ValueError("Zone not uniquely identified")
        path = "/zones/" + zones[0]["id"] + "/dns_records"
        kind = record["type"]
        existing = self.call("GET", path, params={"name": name, "type": kind})
        if len(existing) > 1:
            raise ValueError("Multiple matching records; refusing update")
        ttl = validate_ttl(record)
        desired = {"name": name, "type": kind, "content": ip,
                   "proxied": record.get("proxied", False),
                   "ttl": 1 if record.get("proxied", False) or ttl == 0 else ttl}
        if existing:
            current = existing[0]
            if current["name"] != name or current["type"] != kind:
                raise ValueError("Unexpected DNS record")
            if all(current.get(k) == v for k, v in desired.items()):
                return False
            self.call("PATCH", path + "/" + current["id"], json=desired)
        else:
            self.call("POST", path, json=desired)
        return True

def certificate(options):
    staging = options["staging"]
    mode = "staging" if staging else "production"
    root = Path("/data/acme") / mode
    root.mkdir(parents=True, exist_ok=True)
    credentials = root / "cloudflare.ini"
    fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.truncate(0)
        handle.write("dns_cloudflare_api_token = " + options["api_token"] + "\n")
    domains = options["domains"]
    if not domains or not options["email"]:
        raise ValueError("Certificate domains and email required")
    cmd = ["certbot", "certonly", "--non-interactive", "--agree-tos",
           "--email", options["email"], "--dns-cloudflare",
           "--dns-cloudflare-credentials", str(credentials),
           "--dns-cloudflare-propagation-seconds", "60",
           "--config-dir", str(root / "config"), "--work-dir", str(root / "work"),
           "--logs-dir", str(root / "logs"), "--cert-name", "homeassistant",
           "--keep-until-expiring"]
    algorithm = options.get("key_algorithm", "ecdsa")
    cmd.extend(["--key-type", algorithm])
    cmd.extend(["--elliptic-curve", "secp384r1"] if algorithm == "ecdsa" else ["--rsa-key-size", "3072"])
    if staging:
        cmd.append("--staging")
    for domain in domains:
        cmd.extend(["-d", domain])
    if options.get("acme_verbose", False):
        cmd.append("--verbose")
    # Capture console output without exposing raw debug payloads in ingress.
    (root / "logs").mkdir(parents=True, exist_ok=True)
    console = logging.getLogger("acme.console")
    console.setLevel(logging.DEBUG)
    console.propagate = False
    output = RotatingFileHandler(root / "logs/console.log", maxBytes=1048576, backupCount=3)
    output.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    console.addHandler(output)
    try:
        started = time.monotonic()
        console.info("Starting %s certificate check", mode)
        console.debug("Certificate domains: %d; key algorithm: %s", len(domains), algorithm)
        console.debug("DNS propagation wait: 60 seconds; process timeout: 900 seconds")
        console.debug("Using existing certificate lineage if renewal is not due")
        # A reader thread drains output while the main thread enforces the timeout.
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", bufsize=1) as proc:
            def drain():
                for line in proc.stdout:
                    try:
                        safe = dashboard.safe_console_line(line, options["api_token"])
                        if safe:
                            level, message = safe
                            console.log(getattr(logging, level), message)
                            LOG.log(getattr(logging, level), "%s", message)
                    except Exception:
                        # Continue draining even if a diagnostic sink fails.
                        continue
            reader = threading.Thread(target=drain, daemon=True)
            reader.start()
            try:
                deadline = time.monotonic() + 900
                while proc.poll() is None:
                    if STOP.wait(0.25):
                        LOG.info("Stopping Certbot; allowing up to 30 seconds for cleanup")
                        proc.terminate()
                        try:
                            proc.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            LOG.warning("Certbot cleanup grace expired; forcing termination")
                            proc.kill()
                            proc.wait()
                        reader.join(timeout=5)
                        raise InterruptedError("Shutdown requested")
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(cmd, 900)
                code = proc.returncode
            except subprocess.TimeoutExpired:
                LOG.error("Certbot exceeded 900-second timeout")
                proc.kill()
                proc.wait()
                reader.join()
                raise
            reader.join()
            console.debug("Certbot exit status: %d; elapsed: %.2f seconds", code, time.monotonic() - started)
            if code:
                LOG.error("Certbot exited with code %d after %.2f seconds", code, time.monotonic() - started)
                raise subprocess.CalledProcessError(code, cmd)
        source = root / "config/live/homeassistant"
        for name in ("fullchain.pem", "privkey.pem"):
            path = source / name
            if not path.is_file() or path.stat().st_size == 0:
                raise ValueError("Certificate output missing or empty")
            console.debug("Verified %s exists and is nonempty (%d bytes)", name, path.stat().st_size)
        console.info("Certificate check completed successfully")
    except InterruptedError:
        console.info("Certificate check interrupted by shutdown")
        raise
    except Exception as exc:
        console.error("Certificate check failed (%s)", type(exc).__name__)
        raise
    finally:
        console.removeHandler(output)
        output.close()
    source = root / "config/live/homeassistant"
    # Never overwrite production files with untrusted staging certificates.
    target = Path("/ssl/cloudflare") / mode
    target.mkdir(parents=True, exist_ok=True)
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat
    cert = x509.load_pem_x509_certificate((source / "fullchain.pem").read_bytes())
    key = load_pem_private_key((source / "privkey.pem").read_bytes(), password=None)
    if cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) != key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo):
        raise ValueError("Certificate and private key do not match")
    for name in ("fullchain.pem", "privkey.pem"):
        secure_copy(source / name, target / name, 0o600 if name == "privkey.pem" else 0o644)
    LOG.info("Certificate files available in %s", target)

def run_acme_loop(options, publish_acme):
    while not STOP.is_set():
        try:
            dashboard.set_acme("checking")
            certificate(options)
            if STOP.is_set():
                return
            dashboard.set_acme("success")
            publish_acme("success")
            dashboard.acme_event.wait(86400)
        except InterruptedError:
            if STOP.is_set():
                return
            raise
        except Exception as exc:
            if STOP.is_set():
                return
            LOG.error("Certificate operation failed (%s)", type(exc).__name__)
            dashboard.set_acme("failed")
            publish_acme("failed")
            dashboard.acme_event.wait(3600)

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    handler = RotatingFileHandler("/data/application.log", maxBytes=1048576, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger().addHandler(handler)
    options = json.loads(Path("/data/options.json").read_text())
    if not options["api_token"] and (options["ddns_enabled"] or options["acme_enabled"]):
        raise SystemExit("Cloudflare API token required")
    for record in options["records"] if options["ddns_enabled"] else []:
        validate_ttl(record)
    def shutdown(*_):
        STOP.set()
        dashboard.dns_event.set()
        dashboard.acme_event.set()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    client = Cloudflare(options["api_token"])
    dashboard.start(options)
    publisher = Publisher(options)
    last_success = {}
    def now():
        return datetime.now(timezone.utc).isoformat()
    def publish_acme(status):
        checked = now()
        if status == 'success':
            last_success['acme'] = checked
        mode = 'staging' if options['staging'] else 'production'
        publisher.certificate(mode, status, dashboard.certificate_info(mode), checked, last_success.get('acme'))
    def publish_record(record, ip, status):
        checked = now()
        key = (record['zone'], record['hostname'], record['type'])
        if status != 'failed':
            last_success[key] = checked
        publisher.record(record, ip, status, checked, last_success.get(key))
    LOG.info("Runtime: %s", dashboard.runtime())
    worker = None
    try:
        if options["acme_enabled"]:
            worker = threading.Thread(target=run_acme_loop, args=(options, publish_acme))
            worker.start()
        while not STOP.is_set():
            if options["ddns_enabled"]:
                ips = {}
                for record in options["records"]:
                    if STOP.is_set():
                        break
                    try:
                        kind = record["type"]
                        if kind not in ips:
                            ips[kind] = public_ip(kind)
                        changed = client.update(record, ips[kind])
                        dashboard.set_record(record, ips[kind], "updated" if changed else "unchanged")
                        LOG.info("%s %s", record["hostname"], "updated" if changed else "unchanged")
                        publish_record(record, ips[kind], "updated" if changed else "unchanged")
                    except Exception as exc:
                        dashboard.set_record(record, None, "failed")
                        publish_record(record, None, "failed")
                        LOG.error("DNS update failed for %s: %s", record["hostname"], str(exc) if isinstance(exc, (ValueError, CloudflareError)) else type(exc).__name__)
            dashboard.dns_event.wait(max(60, options["interval"]))
    finally:
        shutdown()
        if worker is not None:
            worker.join()


if __name__ == "__main__":
    main()
