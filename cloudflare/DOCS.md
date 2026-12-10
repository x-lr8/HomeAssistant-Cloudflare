# Configuration

Both services are disabled initially. Create a zone-scoped Cloudflare token with DNS Edit and Zone Read. Enter it only in the add-on configuration.

```yaml
api_token: YOUR_TOKEN
ddns_enabled: true
interval: 300
records:
  - zone: example.com
    hostname: ha
    type: A
    proxied: false
    ttl: 60
acme_enabled: true
email: admin@example.com
domains:
  - example.com
  - "*.example.com"
staging: true
```

Add an AAAA entry only if the add-on has usable public IPv6 connectivity. The detected IPv6 address may not belong to the intended service; verify before enabling. Existing duplicate records are refused. Proxied records use automatic TTL regardless of configured TTL. DNS-only records accept 0 or 1 (automatic), or 60–86400 seconds; other values fail startup validation.

Staging certificates are untrusted and saved under /ssl/cloudflare/staging/. After successful validation, set staging to false. Production certificates are saved under /ssl/cloudflare/production/. Configure Home Assistant or your reverse proxy to use those files and reload it after renewal. Automatic reload is not implemented.

ACME account data persists under /data/acme. Back up add-on data securely. The initial implementation supports one certificate containing multiple names. DDNS and certificate checks run independently. No inbound ports are needed for DNS validation.

Short hostnames, full names and @ (zone apex) are accepted. Omit TTL for 60 seconds; 0 or 1 selects automatic TTL. Omit proxied for DNS-only. Use key_algorithm: ecdsa (P-384) or rsa (3072 bits). acme_verbose requests additional Certbot verbosity; only allowlisted, sanitized messages appear in the Supervisor and ingress logs. Failures include exit codes or timeout reasons. Raw debug logs remain local to the add-on container. Application logs persist in /data/application.log; detailed Certbot logs persist in /data/acme/{staging,production}/logs/letsencrypt.log. These paths are inside the add-on container; an Ingress dashboard displays application logs and selected ACME operational messages. The normal HA Log tab displays both services. Never share raw debug logs without reviewing for secrets.

## Dashboard
Open Web UI from the add-on page. Status refreshes every five seconds. Check now queues a DNS check; Check renewal queues a normal eligibility check, not forced issuance. The certificate panel inspects the actual exported public certificate. System shows installed dependency versions. ACME log view is filtered; raw debug logs remain inside the container. The dashboard accepts connections only from the Supervisor ingress proxy. Direct DDNS HTTPS connections use TLS 1.2 or later; Certbot uses its own TLS stack.

## Home Assistant monitoring

Enable `ha_sensors` and/or `ha_notifications` in the app configuration. Sensors are REST-created entities (not device-registry entities); search Developer Tools → States for `sensor.cloudflare_ddns_acme_`. Each DNS record has a status and IP sensor; certificate sensors report status, expiry and days remaining. Status attributes include last check and last successful check since app startup. Persistent notifications report failed checks or certificates with 14 days or less remaining and dismiss after recovery. These are Home Assistant UI notifications, not mobile push notifications. Entities are republished on checks after a Core restart; obsolete entities may need manual removal or a Core restart. Both options are off by default.

## Optional native Home Assistant dashboard

See the [installation guide](https://github.com/x-lr8/HomeAssistant-Cloudflare/blob/main/examples/README.md) and [dashboard YAML](https://github.com/x-lr8/HomeAssistant-Cloudflare/blob/main/examples/dashboard.yaml) for a separate Lovelace dashboard using the optional sensors.

## Installing the certificate in Home Assistant

After successful production issuance, open the add-on Web UI and find Certificate Installation. Copy the SSL certificate and key paths into Settings → System → Network → SSL/TLS (where supported), or configure the equivalent HTTP settings. Leave peer certificate blank for ordinary HTTPS. Use a hostname covered by the certificate. Changing HTTPS settings may require restarting Home Assistant and updating its local URL; retain a recovery method. Reload the certificate consumer after renewal. The panel never displays private key contents and does not recommend staging certificates.
