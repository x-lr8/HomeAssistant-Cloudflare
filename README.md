# Cloudflare DDNS & Let's Encrypt for Home Assistant

[![Tests](https://github.com/x-lr8/HomeAssistant-Cloudflare/actions/workflows/tests.yml/badge.svg)](https://github.com/x-lr8/HomeAssistant-Cloudflare/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Last commit](https://img.shields.io/github/last-commit/x-lr8/HomeAssistant-Cloudflare)](https://github.com/x-lr8/HomeAssistant-Cloudflare/commits/main/)
[![Co-created with AI](https://madebyhuman.iamjarl.com/badges/co-created-white.svg)](https://madebyhuman.iamjarl.com/badges)

Keep your Cloudflare DNS records synchronized with your home internet connection and obtain trusted Let's Encrypt certificates without opening inbound ports for validation.

> **Early development:** v0.3.0 is experimental. Home Assistant installation and staging certificate issuance were verified on v0.1.0; DDNS updates and certificate persistence were verified on v0.2.0; the dashboard awaits live testing.

## Features

- IPv4 and optional IPv6 dynamic DNS across multiple zones.
- Exact-name A/AAAA record management, with duplicate-record protection.
- Configurable TTL, proxy state and polling interval.
- DNS-01 certificates, including wildcards, using Certbot's Cloudflare plugin.
- Persistent ACME state and certificate renewal.
- Independent DDNS and certificate switches.

- Supervisor Ingress dashboard with status, logs and manual checks.

## Installation

Requires Home Assistant OS or another installation with Supervisor add-on support.

1. Open Settings → Add-ons → Add-on Store → Repositories.
2. Add `https://github.com/x-lr8/HomeAssistant-Cloudflare`.
3. Install Cloudflare DDNS & Let's Encrypt.
4. Create a restricted Cloudflare API token with Zone:DNS:Edit and Zone:Zone:Read for your selected zones.
5. Configure the add-on, start it, and inspect its logs.

See [configuration documentation](cloudflare/DOCS.md). Never commit tokens. DNS-only records are required for ordinary WireGuard endpoints. DNS updates do not themselves expose a service or configure port forwarding.

## Development

Run `python -m unittest discover -s tests` from the repository root. CI also builds the container. Live tests require a disposable DNS record and Let's Encrypt staging.

## License

MIT. Independently developed; not affiliated with Cloudflare, Let's Encrypt or Home Assistant. Co-created with AI under human direction.
