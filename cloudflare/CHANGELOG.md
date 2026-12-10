# 0.4.3

Add a Certificate Installation panel with copyable production certificate and key paths, staging warnings and HTTPS setup guidance.

# 0.4.2

Avoid false shutdown alerts, stop and join ACME worker on main-loop exit, allow 30 seconds for Certbot cleanup, log exit codes, improve TTL validation, derive dashboard version from manifest, and add lifecycle regression tests.

# 0.4.1

Secure key and credential permissions, sanitize console output, improve shutdown and manual check synchronization, validate TTL at startup, report Cloudflare error codes and verify certificate/key matching before export.

# 0.4.0

Optional Home Assistant REST sensors and persistent failure/expiry notifications. No MQTT required. Both options default off.

# 0.3.8

Replace log detail dropdown with themed segmented buttons. Add safe diagnostic events for routine checks, including elapsed time, exit status and nonempty certificate output checks.

# 0.3.7

Capture sanitized Certbot console events in rotating per-environment logs. Add Standard and Detailed views with Cloudflare API method, endpoint category and response status. Preserve native console output and existing log controls.

# 0.3.6

Add visual separation between timestamped log entries in both wrapping modes. Raw copied logs remain unchanged.

# 0.3.5

Display log timestamps on their own line, followed by severity and message. Preserve raw clipboard text, optional wrapping and scrolling.

# 0.3.4

Disable log word wrapping by default, add optional Word wrap control, horizontal and vertical scrolling, keyboard focus and preserve horizontal scroll position during refresh.

# 0.3.3

Color individual log fields instead of entire lines. Distinguish timestamps, severity, Certbot logger names and message text; preserve unmatched lines and raw clipboard contents.

# 0.3.2

Responsive dashboard cards, formatted certificate and DNS fields, local timestamps, selected diagnostic tabs, log severity colors, pause/refresh/copy and follow-latest controls, and queued-check feedback. No DDNS or ACME worker changes.

# 0.3.1

Fix dashboard JavaScript escaping by serving a standalone script; add JavaScript syntax validation to CI.

# 0.3.0

Supervisor Ingress dashboard, DNS and certificate status, filtered ACME log viewer, application log viewer, runtime versions, actual certificate key inspection, queued manual checks and TLS 1.2 minimum for direct DDNS requests. DSA upstream warning remains under investigation.

# 0.2.0

Short hostnames and apex support, optional TTL and proxy settings, default 60-second TTL, independent ACME scheduling, explicit ECDSA P-384 or RSA 3072, persistent application logs and verbose ACME option. Updated dependencies and configuration labels. Separate Ingress log viewer pending.

# 0.1.0

Experimental initial DDNS and DNS-01 certificate implementation. Live validation pending.
