# Changelog

## [Unreleased]

## [0.37.4] - 2027-01-02

### Fixed

- **Logo in the dense layout:** the dashboard, Settings and Devices show the full Dotquad logo at the top, on phones too. Before, there was only a small mark in the sidebar, and none on a phone.

## [0.37.3] - 2027-01-01

### Changed

- **New logo:** the dashboard, the sign-in page and their browser icon show Dotquad's new mark, four dots set as a d.

## [0.37.2] - 2026-12-30

### Added

- `/api/v1/status` has `web_port`, the port the web dashboard is on, so Dotquad Net can open it from Lab. It's null when the dashboard is off or listens only on its own machine.

### Changed

- **Tailscale connecting or disconnecting shows within seconds.** The probe looks at its state every 5 seconds, where a change used to wait for the next minute's reading, and reads the machines more often for the first minute after one. A slow router, NAS or media server no longer holds the reading up.
- With Tailscale off on a Mac, `/api/v1/status` also gives its `state` as `Stopped`, and the dashboard's card says **Off**.

## [0.37.1] - 2026-12-30

### Fixed

- **Tailscale turned off on a Mac:** the probe says it's off. It used to suggest replacing the App Store version, even with the one from tailscale.com. It now says that only when the App Store version is installed.

## [0.37.0] - 2026-12-30

### Added

- **DNS readings that say where the wait is:** each resolver is also timed on a name it has just looked up, and one that's slow or silent is compared with 1.1.1.1. The dashboard's details, `/api/v1/status`, the MCP server and the metrics (`dotquad_probe_dns_known_response_seconds`) have the new readings, with the resolver's usual time and since when it's been slow.

### Changed

- A resolver's time is the middle of 3 lookups, so one lost message no longer makes it look slow.
- The dashboard's advice for a slow resolver follows the cause: with Pi-hole or AdGuard Home at that address it's about the filter, not the router, and it suggests 1.1.1.1 only when that's quicker from here.

### Fixed

- **Tailscale on a Mac:** the probe reads the Tailscale app from tailscale.com, in Dotquad Net and with `dotquad probe run`, and Tailscale from Homebrew outside Net. The message about mounting a socket shows only in Docker.

## [0.36.0] - 2026-12-30

### Added

- **`dashboard: false`** turns off the pages in a browser: the dashboard, settings and sign-in. The plain port, 9330, closes too, with its JSON API and metrics. Paired devices and AI apps keep using HTTPS on 8443. A probe set up in Dotquad Net from now on starts with it off, and Net has a switch for it. Everywhere else, and on probes already set up, it stays on.
- **Connected devices:** a machine's **Details** on the dashboard lists the devices connected to it and the service each uses, such as file sharing (SMB) on a NAS. It works on Linux, in Docker with `--network host`, and on a Mac that runs the probe directly, not yet inside Dotquad Net. It shows devices, not user names. Turn it off with `resources.connected: false` or in Settings under **Machines**; a machine that only reports can keep it back with `DOTQUAD_SHARE=-connected`. AI apps don't get it.
- **Listening ports on a Mac** that runs the probe directly, with an event when a new one opens. Ports macOS picks for apps, 49152 or higher, raise no event, since they change each time an app starts.

### Changed

- **Docker inside Dotquad Net** needs no address: the probe looks for a read-only proxy on its own Mac, and until there is one, the Containers card shows the command that runs it.
- When Docker can't be read, the message says which problem it is: nothing answers at the address, the proxy doesn't share containers, or Docker isn't answering the proxy.

## [0.35.0] - 2026-12-29

### Added

- In Docker, the probe finds the host's files at `/host` by itself. Mount them with `-v /:/host:ro` and it reads waiting updates and restarts, with no `resources.host_root` to set.

### Changed

- Settings and hints only for Docker, such as **Host's files**, are left out when the probe runs in Dotquad Net or on its own. One that has a value still shows.
- Settings says which socket the Docker integration uses when the box is empty. In Dotquad Net, which can't open the socket, it asks for an address.
- `GET /api/v1/config` says where the probe runs, as `place`: `docker`, `net` or `plain`.

## [0.34.0] - 2026-12-29

### Added

- The probe reads the status pages of AWS, Apple, iCloud, Claude, OpenAI, Gemini, Grok, Mistral, Perplexity, Cohere, Groq and ElevenLabs. Add their names to `status_pages`, or in Settings under **Providers**. `aws:us-east-1` reads one AWS region.

## [0.33.3] - 2026-12-29

### Fixed

- `dotquad speed` no longer shows a very low upload speed when one upload gets stuck and finishes long after the others.
- The probe inside Dotquad Net stops when the app that started it is gone. After an update, an old copy could keep running and hold the ports, and Net then couldn't read it.

## [0.33.2] - 2026-12-29

### Changed

- **Devices** lists each signed-in browser under the device that let it in. Browsers that signed in with a code or the probe's token are listed after them. `GET /api/v1/devices` gives the device as `owner`.
- Unpairing a device also signs out the browsers it let in. They used to stay signed in until they expired, up to 30 days.

### Fixed

- On a phone, the settings page's boxes for a Dynamic DNS name, a service and an exporter are wide enough to read.
- In Settings, the background behind an integration's settings reaches its edge, the Test buttons have room around them, and the boxes that add to a list have their outline again. The arrow in each menu isn't pressed against its edge.

## [0.33.1] - 2026-12-29

### Changed

- The dashboard's top bar no longer says Live while all is well. It speaks up only when the page can't reach the probe, with how long ago the last update was.

## [0.33.0] - 2026-12-29

### Added

- **Everything on Dotquad Probe's dashboard opens.** Click a domain, service, container, device, certificate or any other item to see what's wrong, what to do about it, and every reading the probe has. The problems in the headline open too, and so do the stops from the probe to the internet.
- **A domain lists its problems and how to fix each,** where it used to show only how many there were. The simple page and AI apps list them as well.

### Changed

- Disks of a terabyte or more are shown in TB.

### Fixed

- The dashboard warns when a new service hasn't answered yet, before it counts as down.

## [0.32.0] - 2026-12-28

### Changed

- **Dotquad Probe's pages have new colors, matching dotquad.app:** pale green paper with navy ink in light mode, navy with a softer green in dark. The layout is the same.

## [0.31.0] - 2026-12-28

### Fixed

- **The dashboard leads with the worst problem.** Something down now comes before something slow, and every other problem is listed with what to do about it.
- Keyboard and screen reader use: focus stays where it was when a card updates, buttons say whether they're open, and "updated 3 s ago" is no longer read out every second.
- Small grey text, amber labels and focused fields are easier to read.
- Dense uses the width of a laptop window, two cards to a row.
- Teal no longer marks a reading that isn't there yet, or a device last seen a while ago.
- `dotquad probe status` lines up its columns.

### Changed

- **Review changes shows each setting as it is and as it will be,** not only its section. A secret says only that it changes.
- Problems say what to do next, in plainer words.
- The first sign-in and the access pages give the steps for how the probe runs: in Docker, on its own or inside Dotquad Net.
- A new AI app's key has Copy buttons, and the page says first when AI apps are off.
- On the latency chart, the second internet line is dashed.

## [0.30.0] - 2026-12-28

### Added

- **Turn AI apps on from Docker:** `DOTQUAD_PROBE_MCP=true`, with no file to edit.
- A new AI app's key comes with the one command Claude Code needs, as well as the settings for other apps.
- An admin app can make and remove AI apps' keys through the probe's API.

### Changed

- The probe's guide and Devices page say how to turn AI apps on and off, connect each app, and fix one that doesn't connect.

## [0.29.0] - 2026-12-28

### Added

- **AI apps can read the probe (MCP).** Claude and other AI apps can ask what's down, what happened and when, and how your containers and machines are doing. It's free, read only and off until you turn on `mcp`. Each app gets its own key: `dotquad probe mcp --new-key Claude`. See [AI apps](docs/probe.md#ai-apps).

## [0.28.0] - 2026-12-28

### Added

- **`dotquad doctor`: is it you or them?** Checks your router, provider, DNS and the web once, then says where the problem is and what to do. No probe or key needed.
- **`dotquad speed`:** download, upload, latency and latency under load, measured as on the website. Up to 20 tests a day from one address, shared with the website.
- **`dotquad probe events`:** what happened and when. `--follow` keeps watching.
- **Pass or fail for scripts:** `dotquad check example.com --min-grade B` and `dotquad probe status --check` exit with code 3 when they don't pass.
- `dotquad probe status` shows each machine's processor, memory, disks and temperature, and your providers' incidents.
- On Windows, the probe finds the router by itself.

### Fixed

- Notifications for a failing or nearly full disk, a hot or busy machine, a machine that stopped reporting, a low battery and a wrong clock are now sent as problems, with a warning mark and higher priority. They went out as good news.

## [0.27.0] - 2026-12-28

### Added

- **A machine's Details show everything it gives:** its processor and memory over the last 24 hours, memory and swap apart, every disk's space, every temperature, the load over 1, 5 and 15 minutes, and its clock.

### Changed

- In the settings page, **Status pages** is now **Providers**, as on the dashboard. `status_pages` in `probe.yaml` is the same.

### Fixed

- In Machines, the busiest apps' table fits its card, and an app's disk speed no longer reads far too high for the first 10 seconds after the probe starts.
- On a phone: the Latency title no longer sits under the loss label, **Sign out** stays on the screen, the probe's name has room, the last two labels under "Is it me or them?" no longer touch, timeline messages show in full, and the Services and Containers tables fit the most useful columns.
- On a phone, the settings page keeps each switch beside its label and gives a notification's address its own line, and an iPhone no longer zooms in when a field is tapped.

## [0.26.0] - 2026-12-26

### Added

- On a Mac, a "Running hot" alert when macOS slows the Mac down to cool it, and a "Memory nearly full" alert when macOS says memory is critical.

## [0.25.0] - 2026-12-26

### Added

- **In Dotquad Net on a Mac, no key needed for Dotquad's server:** domain report cards and the public IP's network use the app's own routes, and From Outside comes with Net Pro.
- On a Mac, the machine's heat level (nominal, fair, serious or critical), beside its memory level.

### Fixed

- A critical memory level reads "Memory very tight" on the dashboard, not "Very hot".

## [0.24.0] - 2026-12-25

### Added

- **Runs in Dotquad Net on a Mac:** Net for Mac bundles the probe as its login item, and there Net Pro counts as a paid plan for the Settings and Devices pages, with no API key.
- **A build for Intel Macs** (`x86_64-apple-darwin`), beside Apple silicon's.
- When the ARP table can't be read, as in the App Sandbox, devices on the network are found by pinging each address instead.
- On a Mac, the machine's memory pressure level (normal, warning or critical), as Dotquad Net shows it.

## [0.23.0] - 2026-12-25

### Added

- **What a machine shares is its own choice:** a reporting machine keeps parts to itself with `DOTQUAD_SHARE` (or `--share`), such as `-apps,-signed_in`, or shares only some, such as `power,clock`. What's kept back isn't read, and the dashboard says it's kept on the machine.
- **Show** on the Machines card chooses what each browser shows of every machine, without changing what's read or warned about.

## [0.22.0] - 2026-12-25

### Added

- **More in Machines,** each with its own switch under `resources:` or Settings › Machines: mains or battery and every battery's charge (the machine's own, a UPS on USB, and devices such as a mouse), each disk's speed and when it'll be full, each interface's link speed, Wi-Fi signal, errors and drops, how long work waits (Linux's pressure stall information), NVIDIA and AMD graphics cards, waiting updates and restarts (`resources.host_root` for Docker), listening ports, and how far the clock is off. The probe's own machine says how many of its Docker containers are running.
- **Machines read from an exporter:** `resources.exporters` reads node-exporter, windows_exporter and smartctl_exporter every 30 seconds, as machines of their own or, for disks' health, added to one.
- Alerts: **On battery** and **Back on mains power** (`power_battery`, `power_mains`) and **Battery low** in the Power group; **Disk filling up**, **Disk failing**, **Restart needed**, **Clock is wrong** and **New port open** in Machines.

### Fixed

- Pseudo interfaces such as `bonding_masters` and `ip6_vti0` are left out of a machine's network.

## [0.21.0] - 2026-12-25

### Added

- Invite events in the People group, for both ends of an invite: **Someone joined** (`invite_approved`), **Invite declined** (`invite_declined`), **Invite cancelled** (`invite_cancelled`) and **Invite ran out** (`invite_expired`), checked every minute. Dotquad Net turns them into notifications on the admin's devices, and the person waiting hears when they're in.

## [0.20.0] - 2026-12-25

### Added

- **Machines:** every probe reports the machine it runs on, every 10 seconds: processor, memory and swap, load, uptime, disks, network traffic and temperatures, on the dashboard and in Lab. Open a machine for its busiest apps by processor and memory, with their disk reads and writes, and who's signed in. Settings › Machines sets how many apps (`resources.top_apps`, 5 by default) and turns the sign-ins off (`resources.signed_in`).
- **Machines that only report:** invite a machine from Dotquad Net with Reports Only access, then run the probe there with `DOTQUAD_JOIN='<link>'` or `dotquad probe report --join`. It sends its readings over HTTPS, pinned to the probe's certificate, and its token can do nothing else.
- A Mac running Dotquad Net can send its own readings to the probes it's paired with, while Net runs.
- Alerts in a new **Machines** group: processor busy, memory nearly full, disk nearly full, running hot, and a machine that stopped reporting or is back. Each warns once and remembers it across restarts.
- `GET /api/v1/resources/history`, and Prometheus metrics for each machine's processor, memory, load, network, disks and temperatures.

## [0.19.3] - 2026-12-25

### Fixed

- On the Devices page, the Pair a device card was squeezed into a narrow column beside its own heading, on every screen size. It fills the card again.
- On a phone in the Dense layout, Settings kept its list of sections beside the settings, and the section names ran over each other. The list is a row across the top that scrolls sideways, as in the Roomy layout.

## [0.19.2] - 2026-12-25

### Changed

- On a phone, the page tabs and sidebar give way to a menu button at the top left, which opens Dashboard, Settings and Devices. The tabs no longer wrap onto a second row over the page.
- The path from the probe to the internet shows each stop's icon again (probe, router, provider, DNS, internet, status pages), with a badge on a stop that has a problem. Through a stretch with a problem, the moving dot slows, takes its colour and drags a little.

## [0.19.1] - 2026-12-25

### Added

- **Open in Dotquad Net** on the sign-in page, on an iPhone, iPad or Mac: when the browser and Net are on the same device, approve with Face ID in Net, with no code to scan or number to tap. Net opens the page signed in, through a one-time link only it gets.

### Fixed

- In the Dense layout on a phone held upright, the page tabs were hidden along with the sidebar, so there was no way to move between pages. They show at the top now.

## [0.19.0] - 2026-12-25

### Added

- **Invite people** from Dotquad Net: an admin sends a link or shows a QR code, the person joins, and an admin approves the device by name with Face ID before it can read anything. The invite's secret stays after the link's `#`, works once, and pins the probe's certificate. API: `/api/v1/invites`.
- **People** in Dotquad Net lists everything paired, to change access or unpair, through `/api/v1/devices`.
- The Devices page lists open and waiting invites, to cancel or decline them.
- **Someone is waiting to join** (`invite_accepted`), a new event for notifications, under People.

## [0.18.2] - 2026-12-25

### Changed

- While nothing is paired, the pairing code in the log works until something is paired, not for an hour, and gives admin access. Each start makes a new one.
- The sign-in page says where the first code and the token are when nothing is paired yet, and starts on the code.

## [0.18.1] - 2026-12-25

### Fixed

- **Status page needs signing in** can be turned on when the token is set in the container, as `DOTQUAD_PROBE_TOKEN`. It said there was no token.

## [0.18.0] - 2026-12-25

### Added

- **Test** under each integration in Settings, and **Send a test** on each notification: they try it at once with what's filled in, before you save, and say what they found or what went wrong.

### Changed

- The theme switch is one button that steps through the system's, light and dark.
- In Dense, the dashboard's cards fill each row, at the same height, without gaps between them.

### Fixed

- When UniFi doesn't report the gateway's internet traffic, Network activity says why instead of waiting. The gateway is also found by its model, and its traffic wherever UniFi's statistics carry it.

## [0.17.0] - 2026-12-24

### Added

- Plex and Jellyfin: whether the server is up, who's watching what, and whether each stream plays as it is or is converted on the fly, on the dashboard and in alerts. Plex also shows whether people away from home can reach it, with an alert when that stops. Jellyfin shows when an update is waiting.
- Notifications to Telegram, Microsoft Teams, Gotify and Home Assistant.
- Pushover's priority for problems, sound and device.
- Settings › Notifications picks each one's events from a list by topic, in plain words, instead of typing their names.

### Changed

- Webhooks are called Notifications in Settings.

### Fixed

- Alerts for the internet line, network devices, containers and the UPS have their own titles, and problems among them ring at the right priority.
- Settings saves with an empty field that has a default, such as Docker's socket path beside a proxy's address.

## [0.16.0] - 2026-12-24

### Added

- Dynamic DNS names for devices at home: a name can follow the probe's own machine, or a device by its MAC address, and moves when the router gives it a new address. Pick the device in Settings › Dynamic DNS.

### Fixed

- Settings no longer marks a list of names as changed when nothing was edited.

## [0.15.1] - 2026-12-24

### Fixed

- A browser signed in with view-only access is told why Settings won't open, in plain words, with **Sign in again** to come back with admin access.
- When Docker can't be read, the message says where to give a socket proxy's address, as well as how to mount the socket.

## [0.15.0] - 2026-12-24

### Added

- The theme switch in the top bar: the system's, light or dark, each person's own choice, kept in the browser.
- The probe's pages show the Dotquad icon in the browser tab.

### Changed

- Settings and Devices are pages of the dashboard, with its top bar and sidebar, in its look: an index beside the sections, settings with their controls on the right, and Devices with pairing beside the paired apps and the signed-in browsers. Unpairing asks in the device's row.
- The layout is a setting, `density: roomy` or `dense` in `probe.yaml` (Settings › This probe › Layout), the same for everyone who opens the pages. The switch in the top bar is gone.
- Overview is called Dashboard.

## [0.14.1] - 2026-12-24

### Fixed

- 0.14.0 was released without its downloads, Homebrew formula, npm package or Docker image. 0.14.1 has them, with the same changes.

## [0.14.0] - 2026-12-24

### Added

- A sign-in page in place of the browser's password pop-up, for the settings pages and, with `page_login`, the status page. Scan its QR code with Dotquad Net, pick View Only or Admin, tap the number the browser shows and confirm with Face ID; or type a pairing code or the token. Each signed-in browser is listed under Devices, where it can be signed out, and lasts 12 hours or 30 days with Keep me signed in. Over plain HTTP a browser can only view. Sign out is on every page. Scripts can still send the token in an Authorization header, or use HTTP Basic.

## [0.13.0] - 2026-12-24

### Added

- The status page is a dashboard: it says whether it's you or them, shows the chain from the probe to the internet, latency, jitter, loss and DNS with their trend, latency over 1 hour to 30 days with the highs and loss marked, how calls would sound, and a card for each check and integration. It updates every 10 seconds, in a Roomy or Dense layout (Dense adds a 7-day heatmap by hour), in light or dark, with the brand's fonts served by the probe. The plain page is still at `/?view=simple`, and the data at `/overview.json`.
- A name for the probe: `name` in `probe.yaml`, `DOTQUAD_PROBE_NAME`, or This probe on the settings page. Without one it uses the host's name from Docker, then its Tailscale name, then its own host name, skipping a container's random ID.
- Container resources: with a key on a paid plan, each running container's CPU, memory and network, read once a minute through Docker or its socket proxy.

## [0.12.0] - 2026-12-24

### Added

- Dynamic DNS names for devices: a record can follow a Tailscale machine's address instead of the public one, as `{ name: mini.example.com, tailscale: mini }`, so each device gets its own name that works anywhere on your tailnet. The probe follows the machine when its address changes, the status page shows which machine each name follows, and the settings page has a Points at choice for each name.

## [0.11.0] - 2026-12-24

### Added

- Settings on the status page as a form: every setting with its own control (switches, numbers with units, lists, services, integrations, Dynamic DNS and webhooks), in the same sections as Settings in Dotquad Net, with an About note for each. Secrets show as "Set · ends in …" with Replace and Remove, settings from the container are marked, and a bar lists what changed before the review. The YAML editor is still there, as Edit as YAML.

## [0.10.1] - 2026-12-24

### Fixed

- The buttons on the Devices and Settings pages answered "This form only works from the probe's own … page" in every browser. The pages told the browser to send no referrer, which also makes it send `Origin: null` with their own forms. They now use `same-origin`, and a post counts as the page's own when the browser marks it so (`Sec-Fetch-Site`).

### Changed

- Devices page: each device's access is a Read | Admin switch, Unpair is a quiet link at the end of the row, dates read as "Dec 23, 2026" and "5 minutes ago", and messages name the device.

## [0.10.0] - 2026-12-24

### Added

- Devices on the status page: `https://<probe>:8443/settings/devices`, behind the same login and paid API key as Settings. Makes a pairing code with its QR code, for read or admin access, and lists the paired devices, to switch one between read and admin or unpair it. The device you're signed in with can't lock itself out.

## [0.9.0] - 2026-12-24

### Added

- Settings on the status page: `https://<probe>:8443/settings`, for the probe's `token` or an admin device's, when `key` is on a paid Dotquad API plan (Starter, Pro or Business). `probe.yaml` as YAML with secrets write-only, a review of what changes before each save, and the same checks, history and restart in place as settings from Dotquad Net. The status page links to it.

## [0.8.1] - 2026-12-23

### Fixed

- 0.8.0 was never published: GitHub's Apple Silicon runners never picked up its macOS build. 0.8.1 is the same CLI and probe, with the settings from Dotquad Net listed under 0.8.0. The Apple Silicon build now runs on an Intel runner, and the probe image no longer waits for the macOS and Windows builds.

## [0.8.0] - 2026-12-23

### Added

- Probe settings from Dotquad Net: `GET` and `PUT /api/v1/config` over HTTPS, for a device paired with an admin code or the probe's `token`. Secrets are never sent back, only replaced. A write is checked with the same parser the probe starts with, refused if the file changed since it was read, kept in `config-history/` (the last 10), and applied by the probe restarting itself in place. `listen`, `https_listen`, `bonjour` and `config_writes` change only in `probe.yaml`.
- `config_writes`, on unless set to false (or `DOTQUAD_PROBE_CONFIG_WRITES=false`), to manage `probe.yaml` yourself.
- The `config_changed` event, naming the device and what it changed.
- `dotquad probe devices --admin <ID>` and `--read <ID>` change a paired device's access without pairing again.

## [0.7.1] - 2026-12-21

### Changed

- Built with rustls 0.23.49.

## [0.7.0] - 2026-12-20

### Added

- Probe `page_login`, off unless set: the status page asks for the probe's `token` before it shows, with the browser's own login prompt. For a probe reachable beyond the home network. In Docker: `DOTQUAD_PROBE_PAGE_LOGIN=true` with `DOTQUAD_PROBE_TOKEN`.

## [0.6.0] - 2026-12-20

### Added

- Probe **router integrations**: UniFi (the gateway's rate, clients, devices that drop off), OPNsense and pfSense (each gateway's state, latency and loss, failover, the WAN's rate, clients), with `wan_down`, `wan_up`, `network_device_down` and `network_device_up` events.
- Probe **Docker** integration, off unless set: every container and its health, with `container_down` and `container_up`.
- Probe **NUT** integration for a UPS: on battery or mains, charge, load and time left, with `ups_on_battery`, `ups_on_mains` and `ups_low_battery`.

## [0.5.0] - 2026-12-20

### Added

- Probe check **From outside**: once a day, with a key, which ports the internet can reach on the public address (`/v1/ports/me`), and a warning when the probe's own ports can be reached. Events `port_open` and `probe_exposed`.
- Probe check **Devices**: what's on the LAN every 5 minutes, from the ARP table and Bonjour, with makers from the IEEE's list. Event `new_device`.
- Probe check **Rogue DHCP** (`rogue_dhcp: true`, needs root): which DHCP servers answer a discover, without taking a lease. Event `rogue_dhcp`.
- Probe **Certificate Transparency watch** (`ct_watch`): new certificates for your domains from Cert Spotter's search, asked directly. Events `cert_issued` and `cert_unexpected` (an issuer not in `ct_issuers`).
- Probe **integrations**: Tailscale (peers, direct or relayed, exit node, latency), Pi-hole 6 and AdGuard Home (blocking, queries, blocked share, top clients) and Uptime Kuma (its monitors join the services).
- `POST /api/v1/integrations/pause`: pauses Pi-hole or AdGuard Home for 5, 15 or 60 minutes, or turns it back on, for a device paired with `--admin`. Events `blocking_paused` and `blocking_resumed`.
- Status page sections, `dotquad probe status` lines and metrics for each.

## [0.4.0] - 2026-12-08

### Added

- Probe checks for this machine's DNS resolvers (time to answer, and whether one rewrites names that don't exist), providers' status pages (GitHub, Cloudflare and others, or any Statuspage URL) and your domains' report cards (with a key).
- Events `resolver_changed`, `dns_tampering`, `provider_incident` and `provider_ok`, and metrics for each new check.
- `dns`, `status_pages` and `domains` settings.

## [0.3.0] - 2026-12-08

### Added

- Pairing for Dotquad Net: the probe serves HTTPS on port 8443 with a self-signed certificate the app pins, and announces itself on the LAN with Bonjour. On first start it logs a one-time pairing code and a QR code. Each paired device gets its own token.
- `dotquad probe pair` makes a new pairing code, and `dotquad probe devices` lists paired devices or unpairs one with `--revoke`.
- `https_listen` and `bonjour` settings, and `DOTQUAD_PROBE_HTTPS_LISTEN`.

## [0.2.0] - 2026-12-08

### Added

- `dotquad probe run`: Dotquad Probe, which watches a connection around the clock. It checks latency, jitter and loss to the router and two public anchors, the public IPv4 and IPv6 addresses, your own services (URL, TCP port or ping) and certificates. It can keep Cloudflare DNS records pointed at the public IP. See [docs/probe.md](docs/probe.md).
- Events for IP changes, high latency, packet loss, the connection going down and coming back, services going down and coming back, expiring certificates and DNS updates. They go to ntfy, Discord, Slack, Pushover or a JSON webhook.
- A read-only status page, a JSON API and Prometheus metrics on port 9330, with an optional token.
- `dotquad probe run --once` tries the settings, `dotquad probe status` shows what a running probe sees, and `dotquad probe export` writes its history as JSON or CSV.
- The `ghcr.io/dotquad/probe` image for `linux/amd64` and `linux/arm64`, published after each release.

## [0.1.1] - 2026-11-26

### Changed

- macOS builds are for Apple silicon only. Intel Macs can build from source with `cargo install`.

## [0.1.0] - 2026-11-26

### Added

- `dotquad <query>` works out whether the query is an IP, domain, ASN, CIDR block or link, and runs the matching check.
- Commands for IP lookup (`me`, `ip`), `asn`, `dns`, `whois`, `dnssec`, `tls`, `email`, `check`, `takeover`, `link`, `blacklist`, `subnet` and `usage`.
- `--json` on every command prints the API's JSON.
- Your own IP, IP lookups and the report card work without a key, through the open terminal endpoints.
- `dotquad config set-key` saves the key to a file only you can read and checks it. `DOTQUAD_KEY` is used first.
- Shell completions for bash, zsh, fish, PowerShell and Elvish.
