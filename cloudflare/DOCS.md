# Configuration

Both services are disabled initially. Create a zone-scoped Cloudflare token with DNS Edit and Zone Read. Enter it only in the add-on configuration.

```yaml
api_token: YOUR_TOKEN
ddns_enabled: true
interval: 300
records:
  - zone: example.com
    hostname: home.example.com
    type: A
    proxied: false
    ttl: 300
acme_enabled: true
email: admin@example.com
domains:
  - example.com
  - "*.example.com"
staging: true
```

Add an AAAA entry only if the add-on has usable public IPv6 connectivity. The detected IPv6 address may not belong to the intended service; verify before enabling. Existing duplicate records are refused. Proxied records use automatic TTL.

Staging certificates are untrusted and saved under /ssl/cloudflare/staging/. After successful validation, set staging to false. Production certificates are saved under /ssl/cloudflare/production/. Configure Home Assistant or your reverse proxy to use those files and reload it after renewal. Automatic reload is not implemented.

ACME account data persists under /data/acme. Back up add-on data securely. The initial implementation supports one certificate containing multiple names. DDNS checks may be delayed during certificate issuance. No inbound ports are needed for DNS validation.
