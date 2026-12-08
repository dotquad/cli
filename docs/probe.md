# Dotquad Probe

Dotquad Probe watches a home or office connection around the clock, from a machine that's always on: a Raspberry Pi, a NAS or a home server. It's part of this CLI, as `dotquad probe`, and it's free and open source (MIT).

It measures:

- **Latency, jitter and loss** to your router, 1.1.1.1 and 8.8.8.8, every 10 seconds, kept as 1-minute summaries.
- **Your public IP**, IPv4 and IPv6, every 2 minutes.
- **Your own services**: a URL, a TCP port or a ping, every 60 seconds.
- **Certificates**, once a day, including internal hosts the public internet can't reach.
- **Your DNS resolvers**, every 15 minutes: how fast they answer, and whether one rewrites names that don't exist.
- **Providers' status pages**, every 5 minutes, for the providers you pick, such as GitHub or Cloudflare.
- **Your domains' report cards**, once a day, with a key.

It can also keep a **Cloudflare DNS record** pointed at your public IP.

When something changes it raises an event. Events show on the status page and can go to ntfy, Discord, Slack, Pushover or any URL that takes JSON. Prometheus can scrape `/metrics`. **Lab** in Dotquad Net, on the Mac, iPhone and iPad, pairs with the probe and reads it over HTTPS.

Everything stays on the probe. Dotquad's servers see only the requests any API client sends.

## Run it with Docker

```sh
docker run -d --name dotquad-probe --restart unless-stopped \
  --network host -v dotquad-probe:/data \
  ghcr.io/dotquad/probe
```

Then open `http://<the machine's address>:9330/`.

- **`--network host`** lets the probe find your router and measure the connection as the machine sees it. Without it, "router" is Docker's own bridge.
- **The image** is for `linux/amd64` and `linux/arm64`, and runs on a Raspberry Pi 3 or newer. It uses about 5 MB of memory.
- **It runs as a non-root user** and measures latency with ICMP through Linux ping sockets, which needs no extra capabilities. If your system doesn't allow ping sockets, the probe uses TCP connects instead and says so on the status page. To allow them: `sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`.
- **Never forward port 9330 or 8443 to the internet.** The page, the JSON API and pairing are for your LAN or your own tailnet.

With Compose:

```yaml
services:
  probe:
    image: ghcr.io/dotquad/probe
    restart: unless-stopped
    network_mode: host
    volumes:
      - dotquad-probe:/data
    environment:
      DOTQUAD_KEY: dq_live_xxxxxxxx # optional, see below
volumes:
  dotquad-probe:
```

## Run it without Docker

Install the CLI ([README](../README.md#install)), then:

```sh
dotquad probe run
```

The settings and history go in a `dotquad-probe` folder in your data folder (`~/.local/share/dotquad-probe` on Linux), or wherever `--data` or `DOTQUAD_PROBE_DATA` says. On macOS and Windows it works too, though only Linux with Docker is supported.

## Settings

On first run the probe writes `probe.yaml` to its data folder (`/data` in the container), with every setting commented. Edit it, then restart the probe.

With a named volume, the file is inside Docker's storage. To edit it easily, run the probe with a folder instead: `-v /srv/dotquad-probe:/data`, after `sudo mkdir /srv/dotquad-probe && sudo chown 65532:65532 /srv/dotquad-probe`.

An example:

```yaml
latency:
  anchors: [router, 1.1.1.1, 8.8.8.8]

services:
  - name: Jellyfin
    url: http://nas.lan:8096/health
  - name: Home Assistant
    url: https://ha.lan:8123
    insecure: true # accept a self-signed certificate
  - name: NAS SSH
    tcp: nas.lan:22
  - name: Pi-hole
    ping: 192.168.1.2

certificates:
  - example.com
  - nas.lan:8443

status_pages: [github, cloudflare]

domains: [example.com] # needs DOTQUAD_KEY

ddns:
  cloudflare:
    records: [home.example.com]
    ipv6: true

webhooks:
  - ntfy: https://ntfy.sh/your-topic
  - discord: https://discord.com/api/webhooks/...
    events: [service_down, service_up, link_down, link_up]

metrics: true
token: a-long-random-string
```

### Environment variables

| Variable | What it does |
| --- | --- |
| `DOTQUAD_KEY` | A Dotquad API key. Optional: it adds the network's name to IP changes and shows your API usage |
| `CLOUDFLARE_API_TOKEN` | The token for dynamic DNS, in place of `ddns.cloudflare.token` |
| `DOTQUAD_PROBE_TOKEN` | In place of `token` |
| `DOTQUAD_PROBE_LISTEN` | In place of `listen`, such as `0.0.0.0:9331` |
| `DOTQUAD_PROBE_HTTPS_LISTEN` | In place of `https_listen`, such as `0.0.0.0:8444`, or `off` |
| `DOTQUAD_PROBE_DATA` | The data folder. `/data` in the image |
| `DOTQUAD_PROBE_NAME` | The name on the status page. Default: the host name |

Secrets (the API key, the Cloudflare token, webhook URLs) live only on the probe. `probe.yaml`, the history and the probe's certificate key are readable only by the probe's user.

## What each check does

| Check | How often | How | Events |
| --- | --- | --- | --- |
| Latency | Every 10 s, 3 echoes to each anchor | ICMP echo, or a TCP connect on 443, 80 or 53 when ICMP isn't allowed. A refused connection still counts as an answer | `latency_high`, `loss_high`, `link_down`, `link_up` |
| Public IP | Every 2 min | `v4.api.dotquad.app` and `v6.api.dotquad.app` answer with the address they see. No key needed | `ip_changed`, `ipv6_changed` |
| Dynamic DNS | At start, then when the IP changes | Cloudflare's API | `ddns_updated`, `ddns_failed` |
| Services | Every 60 s | HTTP(S) GET, TCP connect or ICMP echo, with a 10 s limit. HTTP is up when it answers below 400; redirects aren't followed, so a redirect to a sign-in page counts as up | `service_down`, `service_up` |
| Certificates | At start, then daily | A TLS handshake from the probe. Certificates no public authority vouches for (self-signed, a private CA) are still read, and marked | `cert_expiring` |
| DNS resolvers | Every 15 min | Each resolver in `/etc/resolv.conf` is asked for a made-up name under dotquad.app, which doesn't exist. Up to 3 tries 2 s apart, as systems do, timed from the first. An address back means the resolver rewrites failed lookups. Turn it off with `dns: false` | `resolver_changed`, `dns_tampering` |
| Status pages | Every 5 min | Each provider's own `/api/v2/status.json` (Statuspage's format). Known names: `github`, `cloudflare`, `discord`, `tailscale`, `vercel`, `digitalocean`, `dropbox`, `reddit`, `1password`; or any Statuspage `https://` URL. Only the pages you list are asked | `provider_incident`, `provider_ok` |
| Domains | At start, then daily, with a key | `/v1/check/{domain}`: the report card for HTTPS, email, DNS, registration and DNSSEC. One request each. Also where the name points, to compare with your public IP | None |
| API usage | Daily, with a key | `/v1/usage`, which isn't counted as a request | None |

### When events are raised

- **`latency_high`:** latency to an anchor is over 3 times its 24-hour median, and over 30 ms, for 2 minutes. It needs 30 minutes of history first.
- **`loss_high`:** an anchor loses more than 2% of echoes for 2 minutes. Not while the link is down.
- **`link_down`:** 1.1.1.1, 8.8.8.8 and any other public anchor stop answering for 30 seconds. The event says whether the router still answers, which tells the provider's fault from your own network's. **`link_up`** says how long it was down.
- **`service_down`:** 2 failed checks in a row. **`service_up`:** the first success after that, with how long it was down.
- **`cert_expiring`:** 14 and 3 days before expiry, once each.
- **`ip_changed`, `ipv6_changed`:** when the address differs from the last one. The first address the probe sees isn't a change.
- **`resolver_changed`:** the list of resolvers in `/etc/resolv.conf` changed, such as when DHCP hands out a new one.
- **`dns_tampering`:** a resolver returned an address for a name that doesn't exist. Once, until it stops.
- **`provider_incident`, `provider_ok`:** a status page stops reporting "none", and when it does again.
- **`ddns_failed`:** once for each new error, not every 2 minutes. The probe only edits records that exist: create the A (and AAAA) record once in Cloudflare's dashboard. It keeps each record's proxy setting and TTL.

The thresholds can be changed under `thresholds:` in `probe.yaml`: `latency_factor`, `latency_floor_ms`, `loss`, `minutes`, `cert_days` and `service_failures`.

### Dynamic DNS

1. In Cloudflare: **My Profile → API Tokens → Create Token → Edit zone DNS**, limited to your domain.
2. Create the record once, such as `home.example.com`, type A, with any address.
3. Add the token and the record to `probe.yaml`, or set `CLOUDFLARE_API_TOKEN`.

The probe checks the record at start and whenever the public IP changes, and writes only when it differs.

## Webhooks

| Kind | What's sent |
| --- | --- |
| `ntfy` | The message, with a title, tags and priority 4 for problems |
| `discord` | `{"content": "**Title**: message"}` |
| `slack` | `{"text": "*Title*: message"}` |
| `pushover: { token, user }` | A Pushover message with a title |
| `json` | The event as JSON: `at`, `kind`, `target`, `message`, `data` |

`events:` limits a webhook to some kinds. A failed delivery is tried once more after 5 seconds, then logged.

## Pairing with Dotquad Net

**Lab** in Dotquad Net reads the probe over HTTPS on port 8443, straight across your LAN or tailnet, on the Mac, iPhone and iPad. Nothing goes through Dotquad's servers.

1. **Start the probe.** On first start it makes its own certificate and logs a QR code and an 8-character pairing code: `docker logs dotquad-probe`.
2. **In Dotquad Net,** open **Lab**. On iPhone, scan the QR code with the Camera app, or with **Scan Pairing Code**. On the Mac, pick the probe under **On This Network** (it finds it with Bonjour) and type the code, or use **Pair by Address**.
3. **Your other devices** with the same Apple Account are paired too, through iCloud Keychain.
The app keeps the probe's certificate fingerprint and its token in the Keychain.

To pair another device, make a new code: `docker exec dotquad-probe dotquad probe pair`. Add `--admin` for a device that may change settings, once the app can.

- **A code works once, for an hour.** After 10 wrong codes in a row, every open code stops working; make a new one.
- **The certificate is the probe's own,** made on first run and kept in `/data/tls`. The app trusts that certificate and no other, so no certificate authority is needed and a swapped certificate fails. The fingerprint is logged at every start, to compare with the app. Removing `/data/tls` makes a new one, and every device must pair again.
- **Each device gets its own token,** stored on the probe only as a hash. `dotquad probe devices` lists them, and `dotquad probe devices --revoke <ID>` unpairs one. A device token works only over HTTPS.
- **Bonjour** announces the probe as `_dotquad-probe._tcp`, with its version, ID and certificate fingerprint. It needs `--network host`. Turn it off with `bonjour: false`; the app can still pair by address.
- **No pairing at all:** `https_listen: off`.

## The status page, API and metrics

| Path | What it is |
| --- | --- |
| `/` | The status page. Read-only; it refreshes every 30 seconds |
| `/api/v1/status` | What the page shows, as JSON |
| `/api/v1/events?limit=100&since=<unix time>` | Events, newest first |
| `/api/v1/history?kind=latency&target=1.1.1.1&hours=24` | 1-minute summaries. `kind=service` with a service's name for services |
| `/metrics` | Prometheus metrics, when `metrics: true` |
| `/healthz` | `ok` |
| `POST /api/v1/pair` | HTTPS only. `{"code", "name"}` in, a device token out |
| `GET /api/v1/device` | HTTPS only. The device the token belongs to, and the probe's ID, name and version. `DELETE` unpairs it |

All of these are served on both ports: plain HTTP on 9330 and HTTPS on 8443.

- **On 9330,** with `token` set, `/api` and `/metrics` need `Authorization: Bearer <token>`. Without it, they're open to the LAN, as the status page is.
- **On 8443,** `/api` and `/metrics` always need a paired device's token or the `token` from `probe.yaml`.

A Prometheus job:

```yaml
- job_name: dotquad-probe
  authorization:
    credentials: a-long-random-string
  static_configs:
    - targets: ["pi.lan:9330"]
```

The metrics: `dotquad_probe_latency_seconds`, `_jitter_seconds` and `_loss_ratio` for each anchor, `dotquad_probe_link_up`, `dotquad_probe_public_ip_info`, `dotquad_probe_service_up` and `_service_response_seconds`, `dotquad_probe_certificate_expiry_timestamp_seconds`, `dotquad_probe_dns_response_seconds`, `dotquad_probe_provider_ok`, `dotquad_probe_domain_score`, `dotquad_probe_ddns_updated_timestamp_seconds`, `dotquad_probe_events_stored`, and with a key, `dotquad_probe_api_requests_used` and `_quota`.

## Commands

| Command | What it does |
| --- | --- |
| `dotquad probe run` | Runs the probe |
| `dotquad probe run --once` | Runs every check once, prints the results and stops. Use it to try your settings |
| `dotquad probe status` | What a running probe sees. `docker exec dotquad-probe dotquad probe status` in the container; `--url http://pi.lan:9330` for one elsewhere |
| `dotquad probe export --table events --format csv` | The history as JSON or CSV: `events`, `summaries` or `samples` |
| `dotquad probe pair` | A new pairing code and QR code. `--admin` for admin access |
| `dotquad probe devices` | The paired devices. `--revoke <ID>` unpairs one |

`--json` on `run --once`, `status`, `pair` and `devices` prints JSON.

## History

The history is SQLite in the data folder, `probe.db`. Raw samples are kept 48 hours, 1-minute summaries 90 days and events a year. Change them under `retention:`. `dotquad probe export` writes all of it, so your data is never trapped.

## API requests

Without a key the probe makes no Dotquad API requests: the public IP comes from the address hosts, which need no key.

With a key, it asks `/v1/ip/{address}` once each time the IP changes, for the network's name, `/v1/check/{domain}` once a day for each domain in `domains`, and `/v1/usage` once a day, which isn't counted. With two domains that's about 60 requests a month, far inside a free key's 30,000.

## Coming next

The probe is the first part of the Command Center: **Lab** in Dotquad Net, on the Mac, iPhone and iPad. Later versions add speed tests, LAN devices and the rogue DHCP check.
