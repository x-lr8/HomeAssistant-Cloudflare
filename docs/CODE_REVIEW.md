# Independent code review remediation

User-supplied review reported 13 passing tests. Findings are tracked here; live verification remains separate.

## 0.4.1
- Secure temporary private key and existing credential permissions.
- Sanitize Supervisor console and remove raw debug fallback.
- Continue draining on diagnostic exceptions.
- SIGTERM handling and init process.
- Startup TTL validation.
- Cloudflare numeric error codes (arbitrary messages omitted for privacy).
- Verify certificate/key match before export.
- Synchronize manual check requests.
- Pending: pair-wide atomic deployment, mocked Certbot tests and live shutdown validation.

## Future
- Cache zone and record IDs with revalidation.
- Secondary IP provider and disagreement handling.
- Consecutive failure alerts, ACME retry backoff, last-known IP preservation.
- Review TLS adapter, version source, warning threshold, runtime caching.
- Pin dependencies/actions and add linting.
- Test staging domain and key algorithm changes.
- Verify automatic renewal, WAN IP changes and notifications; repeat independent review.

Public examples must use example.com, ha.example.com and documentation IP ranges. Never commit real network identifiers or secrets.
