"""Read-only diagnostics and queued checks via Supervisor ingress."""
import hmac
import json
import os
import platform
import secrets
import ssl
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path

dns_event = threading.Event()
acme_event = threading.Event()
lock = threading.Lock()
records = {}
acme = {}
nonce = secrets.token_urlsafe(32)

def runtime():
    result = {"Python": platform.python_version(), "OpenSSL": ssl.OPENSSL_VERSION}
    for package in ("certbot", "acme", "cryptography", "certbot-dns-cloudflare"):
        try:
            result[package] = version(package)
        except PackageNotFoundError:
            result[package] = "not installed"
    return result

def set_record(record, ip, status):
    with lock:
        records[(record["zone"], record["hostname"], record["type"])] = {
            "zone": record["zone"], "hostname": record["hostname"], "type": record["type"],
            "public_ip": ip, "status": status, "checked": datetime.now(timezone.utc).isoformat()}

def set_acme(status):
    with lock:
        acme.update(status=status, checked=datetime.now(timezone.utc).isoformat())

def certificate_info(mode):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    path = Path("/ssl/cloudflare") / mode / "fullchain.pem"
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        key = cert.public_key()
        algorithm = ("ECDSA " + key.curve.name if isinstance(key, ec.EllipticCurvePublicKey)
                     else "RSA" if isinstance(key, rsa.RSAPublicKey) else type(key).__name__)
        expiry = cert.not_valid_after_utc
        return {"algorithm": algorithm, "bits": getattr(key, "key_size", None),
                "expires": expiry.isoformat(), "days_remaining": (expiry - datetime.now(timezone.utc)).days}
    except (OSError, ValueError):
        return {"status": "No readable certificate"}

def tail(path, token):
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - 32768))
            content = handle.read().decode("utf-8", errors="replace")
        if token:
            content = content.replace(token, "[REDACTED]")
        # Raw Certbot debug logs can contain signed requests or account data.
        # Expose only selected operational lines, not arbitrary debug payloads.
        if "letsencrypt" in str(path):
            allowed = ("certificate not yet due", "keeping the existing certificate", "waiting",
                       "requesting a certificate", "successfully received certificate",
                       "plugins selected", "cannot extract ocsp", "renewal", "challenge failed")
            content = "\n".join(line for line in content.splitlines()
                                if any(term in line.lower() for term in allowed)
                                and not any(term in line.lower() for term in ("authorization", "token", "payload", "secret", "private key", "jws")))
        return content
    except OSError:
        return "No log available yet."

def start(options):
    mode = "staging" if options["staging"] else "production"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def reply(self, body, content_type="application/json", status=200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'")
            self.end_headers()
            self.wfile.write(body)
        def allowed(self):
            if self.client_address[0] != "172.30.32.2":
                self.reply(b"Forbidden", "text/plain", 403)
                return False
            return True
        def do_GET(self):
            if not self.allowed():
                return
            if self.path == "/":
                self.reply(HTML.encode(), "text/html; charset=utf-8")
            elif self.path == "/dashboard.js":
                self.reply(Path("/app/dashboard.js").read_bytes(), "application/javascript; charset=utf-8")
            elif self.path == "/status":
                with lock:
                    data = {"version": "0.3.4", "mode": mode, "ddns_enabled": options["ddns_enabled"],
                            "acme_enabled": options["acme_enabled"], "records": list(records.values()),
                            "acme": dict(acme), "nonce": nonce}
                data.update(certificate=certificate_info(mode), runtime=runtime(),
                            application_log=tail("/data/application.log", options["api_token"]),
                            acme_log=tail(Path("/data/acme") / mode / "logs/letsencrypt.log", options["api_token"]))
                self.reply(json.dumps(data).encode())
            else:
                self.reply(b"Not found", "text/plain", 404)
        def do_POST(self):
            if not self.allowed():
                return
            if not hmac.compare_digest(self.headers.get("X-Check-Token", ""), nonce):
                self.reply(b"Forbidden", "text/plain", 403)
                return
            if self.path == "/dns-check" and options["ddns_enabled"]:
                dns_event.set()
            elif self.path == "/acme-check" and options["acme_enabled"]:
                acme_event.set()
            else:
                self.reply(b"Unavailable", "text/plain", 400)
                return
            self.reply(b'{"queued":true}', status=202)
    server = ThreadingHTTPServer(("0.0.0.0", 8099), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

HTML = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloudflare DDNS &amp; Let's Encrypt</title>
<style>
:root{color-scheme:light dark;--accent:#039be5;--good:#43a047;--border:#8885}*{box-sizing:border-box}body{font:15px system-ui;margin:0 auto;padding:16px;max-width:1100px}h1{font-size:22px;margin:0}h2{font-size:18px;margin:0}p{margin:8px 0}header,.heading,.controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.heading{justify-content:space-between;margin-bottom:12px}header svg{width:40px;height:40px;flex:none}section{border:1px solid var(--border);border-radius:14px;padding:16px;margin:12px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:12px}.grid section{margin:0}button{font:inherit;border:1px solid var(--border);border-radius:8px;padding:9px 12px;background:transparent;color:inherit;cursor:pointer}button:disabled{opacity:.5;cursor:default}button.primary,button[aria-selected=true]{background:var(--accent);color:#fff;border-color:var(--accent)}.muted,dt{opacity:.75}.pill{border:1px solid var(--border);border-radius:20px;padding:4px 10px;font-size:12px}.good{color:var(--good)}.warn{color:#d97706}.bad{color:#e53935}.record{border-top:1px solid var(--border);padding:12px 0;overflow-wrap:anywhere}.big{font-size:26px;font-weight:650;margin:6px 0}dl{margin:8px 0}dl div{display:flex;justify-content:space-between;gap:12px;padding:5px 0}dd{margin:0;text-align:right;overflow-wrap:anywhere;min-width:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 monospace;max-height:420px;overflow:auto;background:#171b21;color:#e5e7eb;padding:12px;border-radius:8px;margin:10px 0}.log-error{color:#fca5a5}.log-warn{color:#fcd34d}.log-info{color:#86efac}#message{min-height:1.4em}label{font-size:13px} [hidden]{display:none!important}
.log-time{color:#94a3b8}.log-level{font-weight:650}.log-debug{color:#93c5fd}.log-info{color:#86efac}.log-warning,.log-warn{color:#fcd34d}.log-error,.log-critical{color:#fca5a5}.log-source{color:#a5b4c8}.log-entry{color:#e5e7eb}pre#log{white-space:pre;overflow-wrap:normal;overflow-x:auto;overflow-y:auto;max-width:100%;min-width:0;touch-action:pan-x pan-y;scrollbar-width:auto;scrollbar-color:#64748b #171b21}pre#log.wrap{white-space:pre-wrap;overflow-wrap:anywhere}pre#log::-webkit-scrollbar{width:10px;height:10px}pre#log::-webkit-scrollbar-thumb{background:#64748b;border-radius:5px}pre#log::-webkit-scrollbar-track{background:#171b21}section{min-width:0}</style>
<header><svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#f48120" d="M12 33a9 9 0 0 1-1-18 13 13 0 0 1 25 3 8 8 0 0 1 0 16H12z"/><path fill="none" stroke="white" stroke-width="3" d="M18 25l5 5 10-11"/></svg><div><h1>Cloudflare DDNS &amp; ACME</h1><p id="summary" class="muted">Loading...</p></div><span id="mode" class="pill"></span></header>
<div class="grid"><section><div class="heading"><h2>Dynamic DNS</h2><button class="primary" id="dns" disabled>Check now</button></div><div id="records">Waiting for status...</div></section>
<section><div class="heading"><h2>SSL certificate</h2><button class="primary" id="acme" disabled>Check renewal</button></div><div id="cert">Waiting for status...</div><p id="staging" class="warn" hidden>Staging certificates are not publicly trusted.</p></section></div>
<p id="message" role="status"></p><section><h2>Diagnostics</h2><div class="controls" role="tablist"><button role="tab" data-tab="application_log" aria-selected="true">Application</button><button role="tab" data-tab="acme_log" aria-selected="false">Let's Encrypt</button><button role="tab" data-tab="runtime" aria-selected="false">System</button></div><div class="heading"><h3 id="logtitle">Application log</h3><span id="refreshstate" class="muted">Auto refresh</span></div><div class="controls"><button id="pause">Pause</button><button id="refresh">Refresh</button><button id="copy">Copy</button><label id="followlabel"><input type="checkbox" id="follow" checked> Follow latest</label><label id="wraplabel"><input type="checkbox" id="wrap"> Word wrap</label></div><pre id="log" tabindex="0" aria-label="Scrollable log output"></pre><div id="system" hidden></div></section><script src="./dashboard.js" defer></script></html>"""
