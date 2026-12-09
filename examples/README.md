# Optional Home Assistant dashboard

This is a native Lovelace dashboard, separate from the app's Ingress Web UI. No HACS or custom cards are required. Requires app v0.4.0 or later.

## Find your sensors

1. In the app Configuration tab enable `ha_sensors`, save and restart the app.
2. Wait for the enabled DNS and certificate services to complete a check.
3. Open Home Assistant **Developer Tools → States** and filter entities by `sensor.cloudflare_ddns_acme_`.
4. Copy the exact entity IDs from the results. These REST-created sensors may not appear in the device registry.

| Sensor | Entity ID or pattern |
| --- | --- |
| Certificate days remaining | `sensor.cloudflare_ddns_acme_certificate_days` |
| Certificate expiration | `sensor.cloudflare_ddns_acme_certificate_expiry` |
| Certificate status | `sensor.cloudflare_ddns_acme_certificate_status` |
| DNS status | `sensor.cloudflare_ddns_acme_<record_id>` |
| Public IP | `sensor.cloudflare_ddns_acme_<record_id>_ip` |

The record ID is generated from the zone, hostname and record type, with a hash suffix to avoid collisions. Do not guess it. Match the friendly name (Cloudflare followed by your hostname and A or AAAA), and copy the full ID including the hash. The IP sensor ends in `_ip`. Certificate IDs are fixed by the app.

## Install

1. Open [dashboard.yaml](dashboard.yaml) and copy its contents into a text editor.
2. Replace every occurrence of `sensor.cloudflare_ddns_acme_replace_record_ip` with your actual IP sensor ID, then replace every occurrence of `sensor.cloudflare_ddns_acme_replace_record` with your DNS status sensor ID. Replace `home.example.com` with your hostname and adjust the IPv4 label for AAAA records.
3. In Home Assistant go to **Settings → Dashboards → Add dashboard**. Create a dashboard from scratch named Cloudflare and optionally show it in the sidebar.
4. Open that dashboard, enter edit mode, and choose **Raw configuration editor** from the three-dot menu.
5. Replace the configuration with your edited YAML and save.

For additional DNS records, duplicate the Dynamic DNS section and substitute the matching sensor pair. Remove DNS or certificate sections (including their history entries and warning card) if the corresponding service is disabled.

## What to expect

The certificate gauge uses a 90-day scale, with red below 14 days, yellow from 14 days and green from 30 days. Adjust the maximum if your certificate lifetime differs. The expiration tile may display a relative date. The warning card appears below 15 days. Status history is not an uptime measurement; it shows reported check states. Graphs populate as Recorder collects data and are limited by its retention and exclusions. If a sensor is unknown or missing, check that its service is enabled and has completed a check. Last-success timestamps describe the current app process, not necessarily the last DNS change or certificate issuance.

The original single-record layout was visually tested on a mobile Home Assistant installation with v0.4.0. This generalized example requires substituting your own entity IDs. Automatic production renewal and notification delivery have not yet been live-verified.
