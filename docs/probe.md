# Dotquad Probe

Dotquad Probe watches a home or office connection around the clock, from a machine that's always on: a Raspberry Pi, a NAS or a home server. It's part of this CLI, as `dotquad probe`, and it's free and open source (MIT).

It measures:

- **Latency, jitter and loss** to your router, 1.1.1.1 and 8.8.8.8, every 10 seconds, kept as 1-minute summaries.
- **Your public IP**, IPv4 and IPv6, every 2 minutes.
- **Your own services**: a URL, a TCP port or a ping, every 60 seconds.
- **Certificates**, once a day, including internal hosts the public internet can't reach.
- **Your DNS resolvers**, every 15 minutes: how fast they answer, whether a slow answer comes from the resolver or from past it, and whether one rewrites names that don't exist.
- **Providers' status pages**, every 5 minutes, for the providers you pick, such as iCloud, AWS, GitHub or Claude.
- **Your domains' report cards**, once a day, with a key.
- **From outside:** which ports the internet can reach on your public address, once a day, with a key, and a warning if the probe itself can be reached.
- **Devices on your network**, every 5 minutes, with a `new_device` event for one it hasn't seen before.
- **Rogue DHCP**, every 15 minutes when turned on: a second DHCP server handing out addresses.
- **Certificate Transparency:** every certificate issued for your domains, once a day.
- **Machines:** the processor, memory, disks, network and temperatures of the machine it runs on, every 10 seconds, with its busiest apps, who's signed in, power and batteries, disk speed and health, graphics cards, updates, listening ports, the devices connected to it and the clock. Other machines can join only to report theirs, and so can a Mac running Dotquad Net; machines that can't run the probe are read from their Prometheus exporter. See [Machines](#machines).
- **Tools you already run:** Tailscale, Pi-hole, AdGuard Home, Uptime Kuma, your router (UniFi, OPNsense or pfSense), Docker and a UPS through NUT.

It can also keep a **Cloudflare DNS record** pointed at your public IP.

When something changes it raises an event. Events show on the status page and can go to ntfy, Pushover, Telegram, Discord, Slack, Microsoft Teams, Gotify, Home Assistant or any URL that takes JSON. Prometheus can scrape `/metrics`. **Lab** in Dotquad Net, on the Mac, iPhone and iPad, pairs with the probe and reads it over HTTPS.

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
- **`--pid host`** lets the probe see the host's apps for [Machines](#machines), and **`-v /var/run/utmp:/var/run/utmp:ro`** who's signed in. **`-v /:/host:ro`** lets it see the host's waiting updates and restarts, and **`--gpus all`** an NVIDIA card. All are optional: without them the probe still reads the host's processor, memory, disks, network, batteries, listening ports and connected devices.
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

## Run it in Dotquad Net on a Mac

Dotquad Net for Mac bundles this probe: **Pair a Probe › This Mac as a Probe** turns it on, and Net pairs with it as an admin. It runs as the **Dotquad Probe** login item, so it keeps watching with Net closed and starts when you log in (not before, and not while you're logged out). Its data is in Net's group container (`~/Library/Group Containers/group.app.dotquad.DotquadNet/Probe`), with `probe.yaml` as anywhere else.

- **Net Pro counts as a paid plan** for the Settings and Devices pages and containers' readings, with no API key: Net keeps `net.json` beside `probe.yaml` with whether the Mac has Pro, until when, and its App Store signed transaction, and it holds for 3 days past that while Net isn't opened.
- **Without a key, it asks Dotquad's server through the app's own routes:** domain report cards (`/app/check`) and the public IP's network (`/app/ip`) for everyone, as in Net, and From Outside (`/app/ports/me`) with Net Pro, which sends the signed transaction in `X-Dotquad-Pro`. A `key` still wins when it's set.
- **It runs in the App Sandbox,** as Mac App Store apps must. The ARP table is hidden there, so it finds devices on the network by pinging each address in the /24 instead, without MAC addresses or makers, and a new device is told apart by its address. It can't read the busiest apps, who's signed in, other apps' listening ports, connected devices or software updates. For those, and for watching around the clock, run the probe in Docker on a server or NAS.
- **Docker takes one command,** since the sandbox can't open Docker's socket. Turn on **Docker** in Settings › Integrations, then run this once in Terminal on that Mac:

  ```sh
  docker run -d --name dotquad-docker-proxy --restart unless-stopped -p 127.0.0.1:2375:2375 -v /var/run/docker.sock:/var/run/docker.sock:ro -e CONTAINERS=1 -e INFO=1 tecnativa/docker-socket-proxy
  ```

  It runs a read-only proxy only that Mac can reach. The probe looks for it at `http://127.0.0.1:2375` by itself, so the containers show within a minute with no address to fill in. Other apps on the Mac could read container details through it too, including passwords in environment variables. To remove it, run `docker rm -f dotquad-docker-proxy`.

## Settings

On first run the probe writes `probe.yaml` to its data folder (`/data` in the container), with every setting commented. Edit it, then restart the probe, or change the settings from Dotquad Net: see [Settings from Dotquad Net](#settings-from-dotquad-net).

**Its name** shows at the top of the status page, in Dotquad Net and in Bonjour. Set it with `name: Shed NAS`, `DOTQUAD_PROBE_NAME`, or **This probe** in the settings page. Without one, the probe uses the best name it can find for its machine: the host's name from Docker (with the Docker integration; through a socket proxy, give it `INFO=1`), then its name on Tailscale, then its own host name. In a container that last one is the container's ID, so it's skipped.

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

ct_watch: [example.com]
ct_issuers: [Let's Encrypt]

rogue_dhcp: true # needs --user 0
dhcp_servers: [192.168.1.1]

integrations:
  tailscale: true
  pihole:
    url: http://pi.hole
  uptime_kuma:
    url: http://kuma.lan:3001
  plex:
    url: http://127.0.0.1:32400
    token: your-plex-token

ddns:
  cloudflare:
    records:
      - home.example.com                                  # this network's public address
      - { name: nas.example.com, lan: probe }             # the probe's machine, at home
      - { name: ha.example.com, lan: 'aa:bb:cc:dd:ee:ff' } # a device at home, by its MAC address
    ipv6: true

webhooks:
  - pushover: { token: app-token, user: user-key, priority: 1 }
    events: [service_down, container_down, media_down, ups_on_battery]
  - ntfy: https://ntfy.sh/your-topic
  - discord: https://discord.com/api/webhooks/...
    events: [service_down, service_up, link_down, link_up]

metrics: true
mcp: true
token: a-long-random-string
density: dense   # the pages' layout, for everyone: roomy (the default) or dense
```

### Environment variables

| Variable | What it does |
| --- | --- |
| `DOTQUAD_KEY` | A Dotquad API key. Optional: it adds the network's name to IP changes and shows your API usage |
| `CLOUDFLARE_API_TOKEN` | The token for dynamic DNS, in place of `ddns.cloudflare.token` |
| `PIHOLE_PASSWORD` | Pi-hole's app password, in place of `integrations.pihole.password` |
| `ADGUARD_PASSWORD` | In place of `integrations.adguard.password` |
| `UPTIME_KUMA_API_KEY` | In place of `integrations.uptime_kuma.api_key` |
| `UNIFI_API_KEY` | In place of `integrations.unifi.api_key` |
| `OPNSENSE_KEY`, `OPNSENSE_SECRET` | In place of `integrations.opnsense.key` and `.secret` |
| `PFSENSE_API_KEY` | In place of `integrations.pfsense.api_key` |
| `NUT_PASSWORD` | In place of `integrations.nut.password` |
| `PLEX_TOKEN` | In place of `integrations.plex.token` |
| `JELLYFIN_API_KEY` | In place of `integrations.jellyfin.api_key` |
| `DOTQUAD_PROBE_TOKEN` | In place of `token` |
| `DOTQUAD_PROBE_MCP` | `true` in place of `mcp: true`, to let [AI apps](#ai-apps) read the probe |
| `DOTQUAD_PROBE_PAGE_LOGIN` | `true` in place of `page_login: true`, such as `-e DOTQUAD_PROBE_PAGE_LOGIN=true` with `-e DOTQUAD_PROBE_TOKEN=…` |
| `DOTQUAD_PROBE_LISTEN` | In place of `listen`, such as `0.0.0.0:9331` |
| `DOTQUAD_PROBE_HTTPS_LISTEN` | In place of `https_listen`, such as `0.0.0.0:8444`, or `off` |
| `DOTQUAD_PROBE_CONFIG_WRITES` | `false` in place of `config_writes: false` |
| `DOTQUAD_PROBE_DATA` | The data folder. `/data` in the image |
| `DOTQUAD_PROBE_NAME` | What the probe is called: `name`. Default: the best name found for its machine |

Secrets (the API key, the Cloudflare token, webhook URLs) live only on the probe. `probe.yaml`, the history and the probe's certificate key are readable only by the probe's user.

## What each check does

| Check | How often | How | Events |
| --- | --- | --- | --- |
| Latency | Every 10 s, 3 echoes to each anchor | ICMP echo, or a TCP connect on 443, 80 or 53 when ICMP isn't allowed. A refused connection still counts as an answer | `latency_high`, `loss_high`, `link_down`, `link_up` |
| Public IP | Every 2 min | `v4.api.dotquad.app` and `v6.api.dotquad.app` answer with the address they see. No key needed | `ip_changed`, `ipv6_changed` |
| Dynamic DNS | At start, then when the IP changes | Cloudflare's API | `ddns_updated`, `ddns_failed` |
| Services | Every 60 s | HTTP(S) GET, TCP connect or ICMP echo, with a 10 s limit. HTTP is up when it answers below 400; redirects aren't followed, so a redirect to a sign-in page counts as up | `service_down`, `service_up` |
| Certificates | At start, then daily | A TLS handshake from the probe. Certificates no public authority vouches for (self-signed, a private CA) are still read, and marked | `cert_expiring` |
| DNS resolvers | Every 15 min | Each resolver in `/etc/resolv.conf` is asked for 3 made-up names under dotquad.app, which don't exist, and the middle time counts. Each gets up to 3 tries 2 s apart, as systems do, timed from the first. Then it's asked again for `dotquad.app`, a name it has just looked up: if that's quick, a slow answer comes from past the resolver. While a resolver is slow (over 300 ms) or silent, 1.1.1.1 is asked for made-up names too, to compare. An address back means the resolver rewrites failed lookups. Turn it off with `dns: false` | `resolver_changed`, `dns_tampering` |
| Status pages | Every 5 min | Each provider's own status page. Known names: `1password`, `apple`, `aws`, `claude`, `cloudflare`, `cohere`, `digitalocean`, `discord`, `dropbox`, `elevenlabs`, `gemini`, `github`, `grok`, `groq`, `icloud`, `mistral`, `openai`, `perplexity`, `reddit`, `tailscale`, `vercel`; or any Statuspage `https://` URL. `apple` is every service Apple lists, `icloud` only iCloud's. `aws` is every region, without events open for over a week; `aws:us-east-1` is one region, with all of them. `gemini` is the Gemini app, not its API. Only the pages you list are asked | `provider_incident`, `provider_ok` |
| Domains | At start, then daily, with a key | `/v1/check/{domain}`: the report card for HTTPS, email, DNS, registration and DNSSEC. One request each. Also where the name points, to compare with your public IP | None |
| API usage | Daily, with a key | `/v1/usage`, which isn't counted as a request | None |
| From outside | 20 s after start, then daily, with a key | `/v1/ports/me`: Dotquad's server tries about 25 well-known ports on the address the request comes from, the same check as [dotquad.app/ports](https://dotquad.app/ports/), plus the probe's own ports (9330 and 8443 unless changed). It can only ever check your own address. One request each time. Turn it off with `outside: false` | `port_open`, `probe_exposed` |
| Devices | Every 5 min | One UDP packet to the discard port of every address in the probe's /24, so the system learns each device's MAC address, then the ARP table, plus Bonjour for names. Makers come from the IEEE's list of address blocks, fetched once a month into the data folder. Needs `--network host`. Run directly on macOS, rather than in Docker, it may find nothing, since macOS can keep the ARP table from it. Turn it off with `lan: false` | `new_device` |
| Rogue DHCP | Every 15 min, when `rogue_dhcp: true` | A DHCP discover, broadcast from a made-up address. The probe listens for offers for 4 seconds and never asks for the address offered, so it takes no lease. Needs `--network host` and root (`--user 0`), since answers come to port 68 | `rogue_dhcp` |
| Certificate Transparency | At start, then daily, for `ct_watch` | [Cert Spotter](https://sslmate.com/certspotter/)'s free search of the public CT logs, asked by the probe itself, so your domains never pass through Dotquad. Includes subdomains | `cert_issued`, `cert_unexpected` |
| Integrations | Every minute | See [Integrations](#integrations) | `service_down`, `service_up` (Uptime Kuma), `blocking_paused`, `blocking_resumed`, `wan_down`, `wan_up`, `network_device_down`, `network_device_up`, `container_down`, `container_up`, `ups_on_battery`, `ups_on_mains`, `ups_low_battery`, `media_down`, `media_up`, `remote_access_down`, `remote_access_up` |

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
- **`port_open`:** a high or medium risk port is open to the internet that wasn't at the last check. Low-risk ports, such as a web server you run on purpose, show on the page without an event.
- **`probe_exposed`:** the probe's own status page or HTTPS port answers from the internet. It's also logged as a warning on every check until it's fixed. Remove the port forward on your router.
- **`new_device`:** a MAC address the probe hasn't seen in the last year. The first sweep only learns what's there. Phones and laptops on Wi-Fi often use a private address that changes, which the event says.
- **`rogue_dhcp`:** a DHCP server answered that isn't in `dhcp_servers`. Without that setting, the first server the probe hears is trusted. Once for each server.
- **`cert_issued`:** a new certificate for a watched domain or its subdomains. More than 5 at once become one event. The first check only learns what's already logged.
- **`cert_unexpected`:** a new certificate from an issuer not in `ct_issuers`. If you didn't ask for it, someone else may have.
- **`blocking_paused`, `blocking_resumed`:** a paired device paused Pi-hole or AdGuard Home, or turned it back on. The event names the device.
- **`wan_down`, `wan_up`:** OPNsense or pfSense says a gateway went down, or came back. When another gateway is still up, the event names it: that's failover. Only on a change, so a gateway already down when the probe starts raises nothing.
- **`network_device_down`, `network_device_up`:** a UniFi device (an access point, a switch) dropped off the controller, or came back.
- **`container_down`, `container_up`:** a container's health check started failing, it kept restarting or it stopped with an error, and when it's running again. A container stopped cleanly (exit code 0) isn't a problem.
- **`ups_on_battery`, `ups_on_mains`, `ups_low_battery`:** the power went out and the UPS took over, the power came back, or the battery ran low. Each says the charge and the time left.
- **`media_down`, `media_up`:** Plex or Jellyfin stopped answering, and when it answers again.
- **`remote_access_down`, `remote_access_up`:** Plex can no longer be reached from outside the home, as Plex itself reports it, and when it can again.
- **`invite_accepted`, `invite_approved`, `invite_declined`, `invite_cancelled`, `invite_expired`:** someone took an invite and is waiting; an admin approved them, declined them or cancelled the invite; or the invite ran out, used or not, checked every minute.
- **`config_changed`:** a device changed the settings from Dotquad Net. The event names it and the sections it changed.
- **`cpu_high`, `memory_high`:** a machine's processor, or its memory, over 90% for 10 minutes. Once, until it's back under. On a Mac, `memory_high` also comes when macOS says memory is critical, once until it's normal again.
- **`disk_low`:** a disk over 90% full, or under 20 GB free on a disk over 200 GB. Once, until it's under 88%.
- **`temperature_high`:** a sensor at its own critical temperature, or 85 °C (at most 100 °C). Once, until it's 5 °C cooler. On a Mac, also when macOS's heat level is serious or critical (it has slowed the Mac to cool it), once until it's back to nominal.
- **`host_down`, `host_up`:** a machine that joins only to report, or an exporter, stopped for 2 minutes, and when it's back. A Mac that stops when Dotquad Net quits raises nothing.
- **`power_battery`, `power_mains`:** a machine with a battery of its own, or a UPS on USB, lost mains power, and when it's back. A machine with only devices' batteries never raises them.
- **`battery_low`:** a battery fell to `resources.battery_low` (20%) and isn't charging, a mouse's included. Once, until it's charging or 5 points higher.
- **`disk_filling`:** at the last day's pace, a disk will be full within `resources.filling_days` (7). Once, until the forecast is twice that.
- **`disk_failing`:** SMART, through smartctl_exporter, says a disk is failing.
- **`restart_needed`:** the machine installed updates that need a restart. Once, until it restarts.
- **`clock_off`:** the clock is further off than `resources.clock_max_ms` (1 second). Once, until it's within half that.
- **`listening_new`:** something new listens on a port other devices can reach. The first look only learns what's there, and a port that closes and opens again isn't new.
- **`ddns_failed`:** once for each new error, not every 2 minutes. The probe only edits records that exist: create the A (and AAAA) record once in Cloudflare's dashboard. It keeps each record's proxy setting and TTL.

The thresholds can be changed under `thresholds:` in `probe.yaml`: `latency_factor`, `latency_floor_ms`, `loss`, `minutes`, `cert_days` and `service_failures`.

### Dynamic DNS

1. In Cloudflare: **My Profile → API Tokens → Create Token → Edit zone DNS**, limited to your domain.
2. Create the record once, such as `home.example.com`, type A, with any address.
3. Add the token and the record to `probe.yaml`, or set `CLOUDFLARE_API_TOKEN`.

The probe checks the record at start and whenever the public IP changes, and writes only when it differs.

**A name for each device, with Tailscale.** Every device at home shares one public address, so a plain record reaches your router, not a particular device. To give a device its own name, point the record at its Tailscale address instead. It then reaches that device from anywhere you're signed in to Tailscale, and nowhere else:

```yaml
integrations: { tailscale: true }   # in Docker, also mount its socket: -v /var/run/tailscale:/var/run/tailscale
ddns:
  cloudflare:
    records:
      - home.example.com                              # this network's public address
      - { name: mini.example.com, tailscale: mini }   # the Mac mini's Tailscale address
      - { name: nas.example.com, tailscale: nas }     # the probe's own machine works too
```

- **The machine** is its name on the Machines page in Tailscale (or its MagicDNS name). The probe reads the tailnet every minute, and within seconds of Tailscale connecting, and follows the machine if its address changes; the status page shows which machine each name follows.
- **Create each record once** in Cloudflare, type A, with the proxy off (DNS only, the grey cloud): Cloudflare can't proxy a Tailscale address. Only an A record is kept for a Tailscale name; `ipv6` applies to the public names.
- **A device without Tailscale,** such as the router, can still be reached from away through a machine on your home network set up as a Tailscale subnet router. Give it an ordinary record in Cloudflare with its home address; its address doesn't change, so it needs no updating.
**A name for each device at home.** A name can also point at a device's own address on your network, such as `nas.example.com` for the NAS, so you never need to know its address, even when the router gives it a new one. The name works only at home (or through a Tailscale subnet router):

```yaml
lan: true   # the devices check, which finds each device's address
ddns:
  cloudflare:
    records:
      - { name: nas.example.com, lan: probe }               # the machine the probe runs on
      - { name: printer.example.com, lan: 'aa:bb:cc:dd:ee:ff' } # a device, by its MAC address
```

- **`lan: probe`** follows the machine the probe runs on, by the address it uses on the network. It needs nothing else.
- **A MAC address** follows that device. The probe looks it up among the devices it saw on the network, every 5 minutes, and moves the name when the address changes. It needs the devices check (`lan: true`). The MAC is on the device's network settings or the router's list of clients; a phone with a private Wi-Fi address shows a different one for each network, so turn that off for your home network first.
- **Create each record once** in Cloudflare, type A, with the proxy off (DNS only, the grey cloud): Cloudflare can't proxy an address at home. Only an A record is kept.
- **In the settings page and Dotquad Net,** each name has a **Points at** choice (the page), with the devices the probe has seen to pick from, or sits under **Tailscale Names** or **Names at Home** (the app).

## Integrations

Each is read every minute, straight from the probe. Tailscale is also read within seconds of connecting or disconnecting. Credentials stay in `probe.yaml` on the probe and never reach the app.

| Tool | Setting | What's read |
| --- | --- | --- |
| **Tailscale** | `tailscale: true`. In Docker, also mount the socket: `-v /var/run/tailscale:/var/run/tailscale`. On a Mac, use the Tailscale app from [tailscale.com](https://tailscale.com/download/mac): the App Store version can't be read by other apps | The tailnet's peers, whether each is reached directly or through a relay (and which), the exit node, and one echo to each online peer from the probe |
| **Pi-hole** 6 or later | `pihole: { url, password }`. Make an app password under Settings › Web interface / API | Whether blocking is on, today's queries, the blocked share and the top 5 clients |
| **AdGuard Home** | `adguard: { url, username, password }` | The same |
| **Uptime Kuma** | `uptime_kuma: { url, api_key }`. Make a key under Settings › API Keys | Every monitor and its state, from Uptime Kuma's `/metrics`. They join the probe's services, with the same events |
| **UniFi** | `unifi: { url, api_key, site }`, with the console's address, such as `https://192.168.1.1`. Make a key under Settings › Control Plane › Integrations | The gateway's download and upload rate, the client count, and devices that drop off, through Ubiquiti's official local API. That API doesn't report WAN state or failover, so the probe's own latency covers the line |
| **OPNsense** | `opnsense: { url, key, secret, wan }`. Make a key under System › Access › Users, for a user with the Status: Gateways, Reporting: Traffic and Diagnostics: ARP Table pages | Each gateway's state, latency and loss, the WAN's rate, and clients from the ARP table. `wan` names the WAN interfaces (`[wan]` unless set) |
| **pfSense** | `pfsense: { url, api_key, wan }`. Needs the [REST API package](https://pfrest.org/) (v2); make a key under System › REST API › Keys | The same as OPNsense. The package works until pfSense removes PHP, some time after 26.10; the probe moves to pfSense's own API once Netgate documents it |
| **Docker** | `docker: {}`, and the socket mounted read-only: `-v /var/run/docker.sock:/var/run/docker.sock:ro`. Better: a read-only proxy such as `tecnativa/docker-socket-proxy` with `CONTAINERS=1` and `INFO=1`, given as `docker: { url: http://docker-proxy:2375 }` | Every container on the host, running or not, and its health check. With a key on a paid plan, each running container's CPU (as a share of the host's processors), memory and network too, read once a minute. `INFO=1` gives the host's name, processors and memory. Off unless set, since the socket gives full control of the host |
| **NUT** (a UPS) | `nut: { host, port, ups }`: upsd's address, port 3493 unless changed, and one UPS by name (every one when left out). `username` and `password` only if upsd asks | On battery or mains, charge, load, time left, and whether the battery needs replacing |
| **Plex** | `plex: { url, token }`: the server, such as `http://127.0.0.1:32400` on the same machine, and its X-Plex-Token (Plex's help article *Finding an authentication token* shows where it is) | Whether it answers, each stream (who, what, on which player, from home or away) and whether it plays as it is or is converted on the fly, and whether it can be reached from outside the home |
| **Jellyfin** | `jellyfin: { url, api_key }`: the server, such as `http://127.0.0.1:8096`, and a key from Dashboard › API Keys | Whether it answers, each stream as for Plex, and whether an update is waiting |

Routers are read only. Nothing on them is changed. If UniFi doesn't report the gateway's internet traffic, the Network activity card says why.

**Test**, under each integration in Settings, reads it once with what's filled in, before you save, and says what it found ("Plex answered: 2 watching") or what went wrong. Nothing is kept. Over the API: `POST /settings/test` with `{"what": "plex", "value": {…}}` from the settings page.

**Pausing DNS filtering.** Lab in Dotquad Net can pause Pi-hole or AdGuard Home for 5, 15 or 60 minutes, or turn it back on, from a device paired with an admin code (`dotquad probe pair --admin`). The app asks before it does, and the change is an event in the timeline. Over the API: `POST /api/v1/integrations/pause` with `{"filter": "pihole", "minutes": 15}` (0 turns blocking back on), with an admin device's token or the `token` from `probe.yaml`.

## Settings from Dotquad Net

**Lab** in Dotquad Net can show and change every setting in `probe.yaml`, from a device paired with an admin code. Open the probe's menu (…) and choose **Settings**.

- **Admin access:** pair with `dotquad probe pair --admin`, or give a device that's already paired admin access: `dotquad probe devices` to find its ID, then `dotquad probe devices --admin <ID>`. `--read <ID>` takes it back.
- **Secrets stay on the probe.** API keys, passwords, tokens and webhook URLs show as set or not set, with a hint such as a URL's host. They can be replaced or removed, never read back.
- **A setting from an environment variable** shows the variable's name and can't be changed in the app: the variable wins over the file.
- **Ports and Bonjour** (`listen`, `https_listen`, `bonjour`) and `config_writes` change only in `probe.yaml`, since a wrong port would stop the probe starting.
- **Every change is checked** as the probe checks the file when it starts, so a mistake is refused with the reason and nothing changes. If the file changed since the app read it, by hand or from another device, the change is refused too: open the settings again.
- **Applied at once:** the probe writes the file and restarts itself in place, which takes a second or two. The container doesn't stop. A `config_changed` event says which device changed what.
- **The old file is kept** in `config-history/` in the data folder, the last 10. The new file has no comments: this page explains every setting.
- **To manage the file yourself,** with Git or Ansible, set `config_writes: false`. The app then shows the settings without changing them.

### Settings on the status page

The same settings can be changed in a browser at `https://<probe>:8443/settings`, when `key` (or `DOTQUAD_KEY`) is a Dotquad API key on a paid plan: Starter, Pro or Business. The status page links to it as **Settings**; on port 9330 that link only points to the HTTPS address, so the token and secrets never cross the network in the clear.

- **The browser warns about the certificate** the first time, since it's the probe's own. Check that its fingerprint matches the one in the probe's log (`docker logs dotquad-probe`) or `dotquad probe pair` before going on.
- **Signing in** is at `/signin`, as below. A browser with view-only access never sees the settings: it's offered **Sign in again**, to come back with admin access, and the command that gives it.
- **Settings and Devices are pages of the dashboard,** with its top bar, the sidebar in the dense layout, and the theme switch.
- **Every setting has its own control,** in the same sections as Settings in Dotquad Net: Services, Certificates and domains, Certificate Transparency, Network checks, Integrations, Dynamic DNS, Notifications, Access, Thresholds and History. An index of the sections stays beside them, and each section has an **About** note in plain words. Changed settings are marked, in the section and in the index, and a bar lists the sections you've changed, with **Discard** and **Review changes**.
- **Secrets** show as "Set · ends in …", with **Replace** and **Remove**; they're never sent to the browser. A setting an environment variable sets shows as **Set by the container**, since the variable wins over the file. `listen`, `https_listen`, `bonjour` and `config_writes` are shown but change only in `probe.yaml`.
- **Edit as YAML** (`/settings?view=yaml`) shows the whole file in a text box, for pasting or bulk changes. A secret shows there as `{set: true, ref: …, hint: …}`: leave it to keep the secret, put the new value in its place, or delete the line to remove it.
- **The page runs one script of its own,** allowed by its hash and nothing else, which turns the form back into settings. Without JavaScript, use the YAML editor.
- **Every save is reviewed first,** listing the sections that change, and then works as in the app: checked, refused if the file changed meanwhile, the old file kept in `config-history/`, and the probe restarted in place.
- **The plan is checked** with Dotquad's server (`/v1/probe/plan`, which isn't counted) at most once an hour, or, in Dotquad Net on a Mac, with Net Pro ([above](#run-it-in-dotquad-net-on-a-mac)). If the server can't be reached, a paid answer from the last 24 hours still counts.
- **Devices** (`/settings/devices`, behind the same login) pairs and manages devices without a terminal. **Make a pairing code** shows the code and its QR code, for view-only or admin access, with the address the page was opened at; it works as `dotquad probe pair` does. Each paired app is listed with the browsers it let in under it, and browsers signed in with a code or the token come after; each shows its access and when it was last seen, to switch it between view only and admin, unpair it (after asking, in its row) or sign it out. Unpairing a device also signs out the browsers it let in. The device you're signed in with can't change or unpair itself there.

Over the API, with an admin device's token or the `token` from `probe.yaml`, over HTTPS only: `GET /api/v1/config` returns `revision`, `settings` (secrets as `{"set": true, "ref", "hint"}`), `env` (settings set by a variable), `locked`, `writable` and `place` (`docker`, `net` for a probe in Dotquad Net, or `plain`). `PUT /api/v1/config` takes `{"revision", "settings"}`; send a secret back as it came to keep it, as `{"set": false}` to remove it, or as a string to replace it. It answers `changed` (the sections) and `restarting`, or 400 with the reason, 403 when locked, 409 when stale.

## Notifications

| Kind | What's sent |
| --- | --- |
| `ntfy` | The message, with a title, tags and priority 4 for problems |
| `discord` | `{"content": "**Title**: message"}` |
| `slack` | `{"text": "*Title*: message"}` |
| `pushover: { token, user }` | A Pushover message with a title. Optional: `priority` for problems (`-1` quiet, `0` normal, `1` high, which rings in quiet hours; good news is never louder than normal), `sound` (one of Pushover's) and `device` (one of the user's devices) |
| `telegram: { token, chat }` | A message from your bot, made with @BotFather, to a chat's ID |
| `teams` | A card in a Microsoft Teams channel, from the Workflows template *Post to a channel when a webhook request is received* |
| `gotify: { url, token }` | A Gotify message, priority 8 for problems and 4 otherwise, with an application's token |
| `home_assistant: { url, token, notify }` | A notification through Home Assistant's notify action, such as `mobile_app_iphone` (`notify`, the default, sends to every device), with a long-lived access token |
| `json` | The event as JSON: `at`, `kind`, `target`, `message`, `data` |

Add as many as you like, such as one Pushover for each person. **Send a test** in Settings sends a test message with what's filled in, before you save. `events:` limits one to some kinds; left out, it sends every kind, including kinds added later. In Settings they're under **Notifications**, where **Sends** is a list of the events by topic to tick. A failed delivery is tried once more after 5 seconds, then logged.

## Pairing with Dotquad Net

**Lab** in Dotquad Net reads the probe over HTTPS on port 8443, straight across your LAN or tailnet, on the Mac, iPhone and iPad. Nothing goes through Dotquad's servers.

1. **Start the probe.** While nothing is paired, it logs a QR code and an 8-character pairing code each time it starts: `docker logs dotquad-probe`, or **Containers › dotquad-probe › Logs** in Portainer. This first code gives admin access and works until something is paired, by the app or a browser; each start makes a new one and stops the last. It also signs a browser in at `/signin`.
2. **In Dotquad Net,** open **Lab**. On iPhone, tap **Scan Code** and scan the QR code, or use the Camera app. On the Mac, pick the probe under **Pair a Probe** (it finds it with Bonjour) and type the code, or use **Pair by Address**.
3. **Your other devices** with the same Apple Account are paired too, through iCloud Keychain.
The app keeps the probe's certificate fingerprint and its token in the Keychain.

To pair another device, make a new code: `docker exec dotquad-probe dotquad probe pair` (in Portainer's **Console**, the image has no shell: choose **Custom** and enter `/usr/local/bin/dotquad probe pair`), or **Make a pairing code** on the [Devices page](#settings-on-the-status-page) with a paid API key. Add `--admin` for a device that may change the settings and pause Pi-hole or AdGuard Home. For a device that's already paired: `docker exec dotquad-probe dotquad probe devices --admin <ID>`.

- **A code works once, for an hour.** After 10 wrong codes in a row, every open code stops working; make a new one.
- **Someone who isn't there,** such as family in another house: invite them, as below.

### Inviting people

An admin in Dotquad Net invites someone from **Lab › ⋯ › People › Invite Someone**. Give their name, your own (so they know who it's from), their access (View Only unless you choose Admin) and how long the link works: 1 hour, 24 hours (the default) or 7 days. Net asks Face ID, then shows a QR code for someone in the room and **Share Invite** for anyone else.

1. **They tap the link** on an iPhone, iPad or Mac with Dotquad Net, or scan the QR code with **Scan Code** or the Camera app. Without the app, the link opens a page on dotquad.app with the App Store button.
2. **Net shows who invited them,** to what, with which access. They tap **Join**, and wait.
3. **An admin approves them.** Lab shows **Waiting to Join** with the device's name, where it's joining from (the home network, the tailnet or outside) and two check words both screens show, for a check on a call. **Approve** asks Face ID; **Decline** turns them away. A notification goes out too, if one sends **Someone is waiting to join** (`invite_accepted`).

Why a forwarded link isn't enough:

- **Approval is always needed,** in person too. A link's device reads nothing until an admin approves it by name.
- **The secret stays after the `#`** in `https://dotquad.app/invite/#…`, so it never reaches dotquad.app or a chat app's link preview. Only Net sends it, to the probe, over HTTPS.
- **The link pins the probe's certificate,** as a pairing QR code does, so nothing can stand in for the probe.
- **The secret is 128 bits,** stored only as a hash, and works once. Wrong ones count with wrong pairing codes.
- **The link carries the probe's addresses:** the one the admin used, its LAN address, its names at home from [Dynamic DNS](#dynamic-dns) that point at it, and its tailnet name and address. Net tries them in order. Never a public name: port 8443 stays closed to the internet, so someone outside the home joins over the tailnet.

**People** in Net lists everyone paired, the people waiting and the open invites. From there an admin changes someone's access, unpairs them, signs a browser out, or cancels an invite. The [Devices page](#settings-on-the-status-page) lists invites too, to cancel or decline; approving is only in Net, which asks Face ID. Only an app with admin access, or `token` from `probe.yaml`, can invite and approve. Without Dotquad Pro, Net invites up to 3 people besides you.
- **The certificate is the probe's own,** made on first run and kept in `/data/tls`. The app trusts that certificate and no other, so no certificate authority is needed and a swapped certificate fails. The fingerprint is logged at every start, to compare with the app. Removing `/data/tls` makes a new one, and every device must pair again.
- **Each device gets its own token,** stored on the probe only as a hash. `dotquad probe devices` lists them, and `dotquad probe devices --revoke <ID>` unpairs one. A device token works only over HTTPS.
- **Bonjour** announces the probe as `_dotquad-probe._tcp`, with its version, ID and certificate fingerprint. It needs `--network host`. Turn it off with `bonjour: false`; the app can still pair by address.
- **No pairing at all:** `https_listen: off`.

## Machines

Every probe reports the machine it runs on: processor, memory and swap, load, uptime, each disk, network traffic, and its temperature sensors, every 10 seconds, kept as 1-minute summaries. The dashboard shows them in **Machines**, and so does Lab in Dotquad Net. **Show** on the card chooses what this browser shows of each machine, such as only power and disks; Net has the same on each device. It changes only that page, not what the probe reads or warns about. Open a machine's **Details** for its processor and memory over the last 24 hours, every disk and temperature, swap, the load over 1, 5 and 15 minutes and its clock, as well as its **busiest apps**, by processor and by memory, with what each reads and writes to disk, **who's signed in**, at the machine or remotely, and the rest below: power and batteries, disk speed, health and when each disk will be full, network health, waiting, graphics cards, updates, listening ports and **connected devices**, with the service each uses.

Under `resources:` in `probe.yaml`, or Settings › Machines:

```yaml
resources:
  top_apps: 5          # apps to list by processor, and by memory; 0 for none, at most 25
  signed_in: true      # who's signed in
  power: true          # mains or battery, and each battery: the machine's, a UPS on USB, devices'
  battery_low: 20      # warn when a battery falls to this %, and isn't charging; 0 for none
  disk_io: true        # each disk's read and write speed, and how busy it is
  filling_days: 7      # warn when a disk will be full within this many days; 0 for none
  network_health: true # each interface's link speed, Wi-Fi signal, errors and drops
  strain: true         # how long work waits for the processor, memory and disks
  gpu: true            # NVIDIA through nvidia-smi, AMD from /sys
  updates: true        # waiting updates (Ubuntu) and a restart needed (Debian, Ubuntu)
  host_root: null      # where the host's / is mounted in Docker, if not at /host
  listening: true      # TCP ports other devices on the network can reach
  connected: true      # devices connected to those ports, and the service each uses
  new_port_alerts: true
  clock: true          # check the clock every 10 minutes
  clock_server: pool.ntp.org
  clock_max_ms: 1000   # warn when it's further off than this
  exporters:           # machines read from a Prometheus exporter, every 30 seconds
    - name: Gaming PC
      url: http://192.168.1.20:9182/metrics
    - name: NAS disks
      url: http://127.0.0.1:9633/metrics
      machine: probe   # add a smartctl_exporter's disks' health to this probe's machine
```

What each needs, and where it comes from:

- **Processor, memory, disks, network, disk speed, network health, waiting and listening ports** are the host's in Docker with `--network host`, from `/proc` and `/sys`. Waiting is Linux's pressure stall information: above about 20%, the machine feels slow. Listening ports leave out those only the machine itself can reach; on a Mac they come from `nettop`, and a port macOS picks for an app, 49152 or higher, raises no alert, since it changes each time the app starts.
- **Connected devices** are read twice a minute, from the same place on Linux and from `nettop` on a Mac: each device with a TCP connection open to a port this machine listens on, such as a computer using a NAS's shared folders. The service is named from its usual port. It shows the device, not the person: the system doesn't know who signed in to a shared folder. A device that connects through a reverse proxy shows as the proxy. Connections to a container that publishes its ports, rather than using host networking, usually don't show.
- **Apps** need `--pid host`; **who's signed in**, `-v /var/run/utmp:/var/run/utmp:ro`.
- **Power** reads `/sys/class/power_supply` on Linux, which lists a laptop's battery, a UPS on USB and devices such as a wireless mouse, and `pmset` on a Mac. A UPS through NUT has its own card; see [Integrations](#integrations).
- **Disk filling** is worked out from each disk's use an hour apart over the last day, and shows once there are 6 hours of it.
- **Updates and restarts** need the host's files: mount them with `-v /:/host:ro`, and the probe finds them at `/host`. Set `host_root` if you mount them somewhere else. Outside Docker the probe reads them directly, and Settings leaves out **Host's files**.
- **Graphics cards:** NVIDIA needs the NVIDIA Container Toolkit and `--gpus all`; AMD cards are read from `/sys/class/drm`.
- **On the probe's own machine,** the line says how many of the Docker integration's containers are running; they're listed in their own card.

### Machines read from an exporter

A machine that can't run the probe, such as a Windows PC, can still show in Machines through its Prometheus exporter: [windows_exporter](https://github.com/prometheus-community/windows_exporter) (port 9182) on Windows, or [node-exporter](https://github.com/prometheus/node_exporter) (port 9100) on Linux. Add it under `resources.exporters`, or Settings › Machines › Exporters. The probe reads it every 30 seconds: processor, memory, disks and their speed, network, load, uptime, temperatures, batteries and waiting, as the exporter has them. Its alerts work as for any machine, and it's said to have stopped reporting when it doesn't answer for 2 minutes.

[smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) (port 9633) adds each disk's own health: SMART's verdict, its temperature and an SSD's wear. Give it `machine: probe` to add the disks to this probe's machine, or the machine ID of another, such as `exporter-gaming-pc`.

### Machines that only report

Any other machine can join a probe only to send its readings, with no dashboard or checks of its own:

1. In Dotquad Net, **Lab › ⋯ › People › Invite Someone**, with **Reports Only** access.
2. On that machine, run the probe with the link:

   ```sh
   docker run -d --name dotquad-report --restart unless-stopped \
     --network host --pid host -v /var/run/utmp:/var/run/utmp:ro \
     -v dotquad-report:/data -e DOTQUAD_JOIN='<the link>' \
     ghcr.io/dotquad/probe
   ```

   or `dotquad probe report --join '<the link>'` without Docker.
3. It logs two check words. **Approve** it in Net, where it waits to join with the same two words.

It then sends a reading every 10 seconds over HTTPS, pinned to the probe's certificate as the link says, and follows the probe's `resources:` settings, less what it keeps to itself.

**What a reporting machine shares** is its own choice too, with `DOTQUAD_SHARE` (or `--share`). Processor, memory, disk space, network traffic, load and uptime are always sent. Of the rest, list what to keep back, each with a minus, or only what to share:

```sh
-e DOTQUAD_SHARE='-apps,-signed_in,-listening'   # everything but these
-e DOTQUAD_SHARE='power,disk_health,clock'       # only these, of the parts below
```

The parts: `apps`, `signed_in`, `temperatures`, `power`, `disk_io`, `disk_health`, `network_health`, `strain`, `gpu`, `updates`, `listening`, `connected` and `clock`. What's kept back isn't read at all, and the probe's dashboard and Net say it's kept on the machine. A Mac running Net chooses the same in Lab's ⋯ menu, under This Mac Shares. It remembers it joined, in `report.json` in its data folder, so `DOTQUAD_JOIN` can stay set or go. A reporting machine's token can send readings and nothing else: it reads no status, events or settings. Unpair it under Devices or in Net, and it stops.

**A Mac running Dotquad Net** can report too, while Net runs: turn on **Send This Mac's Readings** in Lab's settings for the probe. Net needs no Reports Only invite for that; any paired Mac can. It sends the Mac's processor, memory, disk and network: macOS doesn't let App Store apps see other apps or sign-ins, so for those, run the probe on the Mac.

Without Dotquad Pro, Net shows the probe's own machine and one more. Pro shows every machine, with their history and alerts.

## The status page, API and metrics

| Path | What it is |
| --- | --- |
| `/` | The status page: a dashboard, as below. Read-only |
| `/?view=simple` | The plain page from before, which needs no JavaScript and refreshes every 30 seconds |
| `/overview.json` | What the dashboard draws, asked for every 10 seconds. `?history=1&hours=24` adds the charts' readings. It asks for what the page asks for |
| `/assets/…` | The page's fonts (Inter, Space Grotesk and JetBrains Mono, under the SIL Open Font License: `/assets/OFL.txt`) |
| `/api/v1/status` | What the page shows, as JSON. `web_port` is the port the pages are on, or null when they're off or only that machine can open them |
| `/api/v1/events?limit=100&since=<unix time>` | Events, newest first |
| `/api/v1/history?kind=latency&target=1.1.1.1&hours=24` | 1-minute summaries. `kind=service` with a service's name for services |
| `/metrics` | Prometheus metrics, when `metrics: true` |
| `/healthz` | `ok` |
| `POST /mcp` | With `mcp: true`: the MCP server, as in [AI apps](#ai-apps). HTTPS and an AI app's key, or this machine only |
| `POST /api/v1/pair` | HTTPS only. `{"code", "name"}` in, a device token out |
| `/signin` | The sign-in page, as in [Signing in](#signing-in). `POST /signin` takes the form; `POST /signout` signs the browser out |
| `POST /signin/request`, `GET /signin/request?id&poll` | The sign-in page's own: a QR code, then whether it was approved. Only the page itself may ask |
| `POST /api/v1/signin/scan`, `approve`, `cancel` | HTTPS only, a paired app's token. `{"id"}` in, what's asking out; `approve` takes `{"id", "number", "role"}`, or `{"id", "here": true, "role", "keep"}` to approve on this device, which answers with a one-time `finish` link |
| `GET /signin/finish?id&k` | HTTPS only. The one-time link Net opens after approving on its own device: it signs in the browser that opens it |
| `POST /api/v1/invites`, `GET /api/v1/invites` | HTTPS only, an admin app's token or `token`. `{"name", "role", "hours": 1, 24 or 168, "from"}` in (`from`, who it's from, defaults to the device's name), the invite and its link out; `GET` lists open and waiting invites |
| `POST /api/v1/invites/approve`, `cancel` | The same. `{"id"}` in. `cancel` cancels an open invite or declines a waiting one |
| `POST /api/v1/invites/accept` | HTTPS only, no token. `{"secret", "name"}` in; a token out, which reads nothing until an admin approves |
| `GET /api/v1/invites/mine` | HTTPS only, the token `accept` gave. `waiting` or `approved`; 404 once declined, cancelled or expired |
| `POST /api/v1/ai-apps` | HTTPS only, an admin app's token or `token`. `{"name"}` in, an [AI app's](#ai-apps) key out, shown once |
| `GET /api/v1/devices`, `POST /api/v1/devices/role`, `unpair` | HTTPS only, an admin app's token or `token`. Everything paired, with each browser's `owner`: the ID of the device that let it in; `{"id", "role"}` changes another device's access, `{"id"}` unpairs it |
| `GET /api/v1/device` | HTTPS only. The device the token belongs to, and the probe's ID, name and version. `DELETE` unpairs it |
| `GET`, `PUT /api/v1/config` | HTTPS only, an admin device's token or `token`. The settings, as in [Settings from Dotquad Net](#settings-from-dotquad-net) |
| `/settings` | HTTPS only, with a paid API key: the settings in a browser, as in [Settings on the status page](#settings-on-the-status-page). On 9330, a link to it |
| `/settings/devices` | The same: pairing codes with a QR code, and the paired devices, to change their access or unpair them |
| `POST /api/v1/resources` | HTTPS only, a reporting machine's or a paired Mac's token. `{"os", "reading"}` in, the `resources:` settings out |
| `GET /api/v1/resources/history?host=<id>&hours=24` | A machine's 1-minute summaries: processor, memory, network, fullest disk and hottest sensor |
| `POST /api/v1/integrations/pause` | An admin device's token, or `token` from `probe.yaml`. `{"filter": "pihole" or "adguard", "minutes": 5, 15, 60 or 0}` |

All of these are served on both ports: plain HTTP on 9330 and HTTPS on 8443.

**Without a dashboard.** `dashboard: false` turns off every page in a browser: the dashboard, settings, devices and sign-in. Port 9330 closes, so the JSON API and metrics there stop too, and so do `dotquad probe status` and `events` on the probe's own machine. Port 8443 still answers paired devices and AI apps. Browsers that were signed in get nothing. A probe set up in Dotquad Net on a Mac starts this way; its switch is **Web Dashboard**, in **This Mac as a Probe**.

**The dashboard** answers "is it me or them?" first: a headline, then the chain from the probe through your router, provider and DNS to the internet, with any link that's struggling in amber or red. Below it: latency, jitter, loss and DNS with the last hour's trend, latency over 1 hour to 7 days (30 days in Dense) with the highs and any loss marked, how calls would sound, and a card for each check and integration that's set up: services with their last 24 hours, containers, the timeline, devices on the network, Tailscale, Dynamic DNS, DNS and Pi-hole or AdGuard, the UPS, certificates and domains, and providers. The layout is `density` in `probe.yaml`, the same for everyone: `roomy` (the default) has big cards and the pages in the top bar; `dense` puts more on screen, with the pages in a sidebar, and adds a 7-day heatmap of latency by hour. Its cards sit in rows that fill the width, each row's cards the same height. Clicking any item opens its details: what's wrong, what to do about it, and every reading the probe has of it. A domain lists each problem from its report card with how to fix it. The details stay current while they're open; Esc or a click beside them closes them. Settings › This probe › **Layout** changes it. The theme is each person's own: the button in the top bar steps through the system's, light and dark, and the browser remembers it. The page follows Reduced Motion, and needs nothing from the internet: the script, its styles and fonts all come from the probe.

- **On 9330,** with `token` set, `/api` and `/metrics` need `Authorization: Bearer <token>`. Without it, they're open to the LAN, as the status page is.
- **On 8443,** `/api` and `/metrics` always need a paired device's token or the `token` from `probe.yaml`.
- **The status page** is open to anyone who can reach the probe, unless `page_login: true` is set (it needs `token`), or `DOTQUAD_PROBE_PAGE_LOGIN=true` with `DOTQUAD_PROBE_TOKEN` in Docker. Then a browser goes to the sign-in page first. The page and `/overview.json` also take `Authorization: Bearer <token>`, and HTTP Basic with the token as the password, for scripts. Turn it on if the probe can be reached from beyond your home network, for example through a reverse proxy or a Tailscale share.

### Signing in

The settings pages, and the status page with `page_login`, send a browser to `/signin`, then back where it was going. Two ways in:

- **Scan with Dotquad Net.** The page shows a QR code that changes every minute. Scan it with the iPhone's camera, or Scan Pairing Code in Lab, on a device paired with the probe. Net shows which browser is asking and from where, with a warning when that isn't your home network or tailnet. Pick View Only or Admin, tap the number the browser shows, and confirm with Face ID, Touch ID or the passcode. A wrong number refuses it. A browser never gets more access than the device that let it in.
- **Open in Dotquad Net, on the same device.** On an iPhone, iPad or Mac, the page also has **Open in Dotquad Net**, for when the browser and Net are on the same device and there's no screen to scan. Net shows the same choice, with no number to tap: confirm with Face ID, and Net opens the page in the device's browser, signed in. The page that asked follows. The approval goes only to a one-time link Net opens on its own device, so a sign-in code someone else sends you can't sign their browser in: the session would land in yours. It needs HTTPS.
- **A pairing code or the token.** Type a code from Devices, `dotquad probe pair` or the log, which gives the code's access, or the `token`, which gives admin. While nothing is paired, the page says where the log's code and the token are, and starts on the code, since no phone can approve yet. Five wrong tries in a minute and the page waits a minute. Wrong pairing codes count toward the limit that stops every open code.

Each signed-in browser is a device of its own, named like "Safari on Mac", and listed under Devices, below the device that approved it. **Sign out** at the top of the page, or under Devices, ends it. It lasts 12 hours, or 30 days with **Keep me signed in**. Its key is kept in a cookie the page's scripts can't read, sent only to this probe and only over HTTPS.

On port 9330 the page isn't encrypted: it points to the HTTPS address, takes only the token, and a browser signed in there can only view, with a cookie of its own. Scanning with Net works there too, also view only.

A Prometheus job:

```yaml
- job_name: dotquad-probe
  authorization:
    credentials: a-long-random-string
  static_configs:
    - targets: ["pi.lan:9330"]
```

The metrics: `dotquad_probe_latency_seconds`, `_jitter_seconds` and `_loss_ratio` for each anchor, `dotquad_probe_link_up`, `dotquad_probe_public_ip_info`, `dotquad_probe_service_up` and `_service_response_seconds`, `dotquad_probe_certificate_expiry_timestamp_seconds`, `dotquad_probe_dns_response_seconds`, `dotquad_probe_dns_known_response_seconds`, `dotquad_probe_provider_ok`, `dotquad_probe_domain_score`, `dotquad_probe_ddns_updated_timestamp_seconds`, `dotquad_probe_outside_open_ports` (by risk) and `dotquad_probe_exposed`, `dotquad_probe_lan_devices`, `dotquad_probe_dhcp_servers` (by trusted), `dotquad_probe_ct_certificates_seen`, `dotquad_probe_tailscale_peers` (direct or relay), `dotquad_probe_dns_filter_blocking` and `_blocked_ratio`, `dotquad_probe_gateway_up` and `_gateway_rtt_ms`, `dotquad_probe_wan_bits_per_second` (by direction), `dotquad_probe_router_clients`, `dotquad_probe_container_problem`, `dotquad_probe_ups_on_battery`, `_ups_charge_ratio` and `_ups_runtime_seconds`, `dotquad_probe_media_up`, `_media_streams` (direct or transcode) and `_media_remote_access`, `dotquad_probe_host_cpu_ratio`, `_host_memory_ratio`, `_host_load1`, `_host_network_receive_bytes_per_second` and `_transmit_bytes_per_second` for each machine, with `_host_disk_used_ratio` and `_host_disk_days_left` (by path), `_host_disk_busy_ratio` (by disk), `_host_temperature_celsius` (by sensor), `_host_on_battery`, `_host_battery_ratio` (by battery), `_host_clock_offset_seconds`, `_host_restart_needed` and `_host_listening_ports`, `dotquad_probe_events_stored`, and with a key, `dotquad_probe_api_requests_used` and `_quota`.

## AI apps

An AI app that speaks MCP, such as Claude, can read the probe. It's free, read only, and off until you turn it on. Then you can ask:

- "Is anything down at home?"
- "Which container keeps restarting?"
- "When did the internet drop last night, and for how long?"
- "Which disk is fullest?"

### Turn it on or off

Use any one of these:

| Where | On | Off |
| --- | --- | --- |
| Docker | Recreate the container with `-e DOTQUAD_PROBE_MCP=true`, or add it under `environment:` in Compose | Recreate it with `false` |
| `probe.yaml` | `mcp: true`, then restart the probe | `mcp: false`, then restart the probe |
| The probe's Settings page | Access › **AI apps can read this probe** | The same switch |

The variable wins over the file and the page. Off stops every AI app at once and keeps their keys for next time.

### Connect an AI app

**On another computer,** which is the usual way, the AI app needs a key:

1. Install `dotquad` on the AI app's computer ([README](../README.md#install)). The app runs it to reach the probe, and it trusts only your probe's certificate.
2. Make a key on the probe, named after the app: `docker exec dotquad-probe dotquad probe mcp --new-key Claude`, or without Docker `dotquad probe mcp --new-key Claude`. The probe's Devices page makes them too.
3. Put what it prints into the app, as below. The key is shown once. In Docker, check the address: it should be the one you open the probe's page at.

```json
{
  "mcpServers": {
    "dotquad-probe": {
      "command": "dotquad",
      "args": ["probe", "mcp", "--url", "https://192.168.1.20:8443", "--fingerprint", "<the probe's>"],
      "env": { "DOTQUAD_MCP_KEY": "<the key>" }
    }
  }
}
```

| AI app | Where it goes |
| --- | --- |
| Claude Desktop | Settings › Developer › Edit Config, then quit and reopen Claude |
| Claude Code | Run the `claude mcp add` command printed with the key |
| Cursor | `~/.cursor/mcp.json` |
| VS Code | **MCP: Add Server** in the Command Palette. Choose the command (stdio) kind, and give it the same command, arguments and variable |
| Others | The app's MCP settings. Many take the same JSON |

**On the probe's own machine,** no key is needed. Give the app the command `dotquad probe mcp`, or with Docker `docker exec -i dotquad-probe dotquad probe mcp`.

An AI app that can trust the probe's certificate can use `https://<probe>:8443/mcp` directly, with `Authorization: Bearer <key>`.

### What it can see

| Tool | What it answers |
| --- | --- |
| `lab_status` | Everything on the status page now, starting with what's down: the connection, services, containers, devices, certificates, routers, the UPS, providers and the rest |
| `lab_history` | Round trips minute by minute, up to 24 hours back |
| `lab_events` | What happened and when, or only the problems |
| `machine_readings` | Each machine's processor, memory, disks, temperatures and more |

- **What it can't do:** change a setting, restart a container, pause a DNS filter or read a container's logs.
- **What's left out:** who is watching what on Plex and Jellyfin (it gets how many streams), who is signed in to a machine, which devices are connected to it, and the DNS filters' busiest clients.
- **What the AI app sees goes to that app's maker,** as anything you type into it does. That includes the names and addresses of devices on your network.
- **A key opens `/mcp` and nothing else,** only over HTTPS. Remove one app's key on the Devices page, or with `dotquad probe devices`, then `dotquad probe devices --revoke <ID>`.
- **Keep it at home.** Don't forward the port to the internet: use Tailscale from elsewhere. AI apps that connect from the cloud can't reach it.
- **On a Mac with Dotquad Net,** Net has an MCP server of its own (Settings › AI Apps), with the same four tools plus tests from the Mac. You need only one of them.

### If it doesn't connect

| What the app says | What to do |
| --- | --- |
| This probe's MCP server is off | Turn it on, as above |
| This needs an AI app's key | The key was removed or mistyped. Make a new one |
| Couldn't reach the probe | Open `https://<probe>:8443` in a browser on that computer. If it doesn't answer, check the address, and that Docker publishes port 8443 |
| This isn't the probe's certificate | The fingerprint is another probe's, or the probe's data folder was replaced. Make a new key, which prints the right one |
| The app can't find `dotquad` | Give the full path in `command`: `which dotquad` prints it, or `where dotquad` on Windows |

## Commands

| Command | What it does |
| --- | --- |
| `dotquad probe run` | Runs the probe |
| `dotquad probe run --once` | Runs every check once, prints the results and stops. Use it to try your settings |
| `dotquad probe status` | What a running probe sees. `docker exec dotquad-probe dotquad probe status` in the container; `--url http://pi.lan:9330` for one elsewhere |
| `dotquad probe status --check` | Prints only what's down, and exits with code 3 when something is: the connection, a service, a router's line, a container, a media server, a machine that stopped reporting, an expired certificate, or the power. A provider's own incident doesn't count |
| `dotquad probe events` | What happened and when, the newest last. `-n 100` shows more, `--follow` keeps watching |
| `dotquad probe export --table events --format csv` | The history as JSON or CSV: `events`, `summaries` or `samples` |
| `dotquad probe report --join '<link>'` | Joins a probe only to report this machine, as in [Machines that only report](#machines-that-only-report) |
| `dotquad probe mcp` | Lets an AI app read the probe, as in [AI apps](#ai-apps). `--new-key <name>` makes a key |
| `dotquad probe pair` | A new pairing code and QR code. `--admin` for admin access |
| `dotquad probe devices` | The paired devices. `--revoke <ID>` unpairs one, `--admin <ID>` and `--read <ID>` change one's access |

`--json` on `run --once`, `status`, `events`, `pair` and `devices` prints JSON. With `events --follow`, it's one event on each line.

## History

The history is SQLite in the data folder, `probe.db`. Raw samples are kept 48 hours, 1-minute summaries 90 days and events a year. Change them under `retention:`. `dotquad probe export` writes all of it, so your data is never trapped.

## API requests

Without a key the probe makes no Dotquad API requests: the public IP comes from the address hosts, which need no key.

With a key, it asks `/v1/ip/{address}` once each time the IP changes, for the network's name, `/v1/check/{domain}` once a day for each domain in `domains`, `/v1/ports/me` once a day, and `/v1/usage` once a day, which isn't counted. Opening the settings page asks `/v1/probe/plan` at most once an hour, which isn't counted either. With two domains that's about 90 requests a month, far inside a free key's 30,000.

**Other services the probe asks directly,** only when their check is on: each status page you list, Cert Spotter for `ct_watch`, and `standards-oui.ieee.org` once a month for the list of device makers.

## Coming next

The probe is the first part of the Command Center: **Lab** in Dotquad Net, on the Mac, iPhone and iPad. Speed tests come later.
