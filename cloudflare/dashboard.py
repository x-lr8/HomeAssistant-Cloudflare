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
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'self'")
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
            elif self.path == "/status":
                with lock:
                    data = {"version": "0.3.0", "mode": mode, "ddns_enabled": options["ddns_enabled"],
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
:root{color-scheme:light dark}body{font:16px system-ui;margin:24px;max-width:1100px}h1{font-size:24px}section{border:1px solid #8886;border-radius:12px;padding:16px;margin:12px 0}button{padding:10px;margin:4px;cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;max-height:420px;overflow:auto}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid #8885}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
</style><h1>Cloudflare DDNS &amp; Let's Encrypt</h1><p id="summary">Loading...</p>
<div class="grid"><section><h2>Dynamic DNS</h2><button id="dns">Check now</button><pre id="records"></pre></section><section><h2>Certificate</h2><button id="acme">Check renewal</button><pre id="cert"></pre></section></div>
<section><button data-tab="application_log">Application log</button><button data-tab="acme_log">Let's Encrypt log</button><button data-tab="runtime">System</button><pre id="log"></pre></section><p id="message" role="status"></p>
<script>
let state={},tab='application_log';const el=id=>document.getElementById(id);
function render(){el('log').textContent=typeof state[tab]==='string'?state[tab]:JSON.stringify(state[tab],null,2);}
async function refresh(){try{const r=await fetch('./status',{cache:'no-store'});if(!r.ok)throw Error(r.status);state=await r.json();el('summary').textContent='Version '+state.version+' | '+state.mode;el('records').textContent=state.records.map(x=>x.hostname+' ('+x.zone+') '+x.type+' | '+(x.public_ip||'unknown')+' | '+x.status+' | '+x.checked).join('\n')||'No checks yet';el('cert').textContent=JSON.stringify({...state.acme,...state.certificate},null,2);el('dns').disabled=!state.ddns_enabled;el('acme').disabled=!state.acme_enabled;render();}catch(e){el('message').textContent='Status unavailable: '+e;}}
async function check(path){try{const r=await fetch('./'+path,{method:'POST',headers:{'X-Check-Token':state.nonce}});el('message').textContent=r.ok?'Check queued; results will refresh automatically.':'Check unavailable';}catch(e){el('message').textContent='Request failed';}}
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;render();});el('dns').onclick=()=>check('dns-check');el('acme').onclick=()=>check('acme-check');refresh();setInterval(refresh,5000);
</script></html>"""
