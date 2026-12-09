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

## 0.4.2 follow-up review

Reviewer reported 17 passing tests for 0.4.1. Implemented quiet intentional shutdown, main-loop cleanup, 30-second Certbot grace, exit-code diagnostics, proxied TTL handling, manifest-derived version and gitignore. Staging cleanup and full mocked certificate export tests remain pending. Supervisor stop timeout may limit cleanup grace. Raw logging remains disabled.
