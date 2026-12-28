# dotquad

IP lookup, DNS, WHOIS and domain checks from your terminal, using the [Dotquad API](https://dotquad.app/docs/?ref=cli).

```console
$ dotquad 1.1.1.1
IP           1.1.1.1
Version      IPv4
Hostname     one.one.one.one           (Live reverse DNS lookup)
Location     Sydney, New South Wales   (DB-IP City Lite, 2026-11-01)
Country      AU                        (IPinfo Lite, 2026-11-25)
Coordinates  -33.8688, 151.209         (DB-IP City Lite, 2026-11-01)
Timezone     Australia/Sydney          (Timezone Boundary Builder, 2026-09-16)
Network      AS13335 Cloudflare, Inc.  (IPinfo Lite, 2026-11-25)
Prefix       1.1.1.0/24                (IPinfo Lite, 2026-11-25)
Privacy      Starter plan and up
...

$ dotquad example.com
example.com: C (65 out of 100)

F    HTTPS and headers  TLS 1.3, certificate valid for 2 months, no HSTS
A+   Email              SPF -all, DMARC reject, no DKIM key found
A    DNS                2 nameservers, IPv4 only, no CAA
A+   Registration       RESERVED-Internet Assigned Numbers Authority, registered 1995, expires in 8 months
F    DNSSEC             Broken: validating resolvers refuse to answer

To fix (11)
! DNSSEC             DNSSEC is broken
! HTTPS and headers  TLS 1.1 and TLS 1.0 still accepted
...
```

It's a single binary with no runtime, for macOS, Linux and Windows.

## Install

```sh
# Homebrew (macOS and Linux)
brew install dotquad/tap/dotquad

# npm
npm install -g dotquad

# macOS and Linux, without either
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/dotquad/cli/releases/latest/download/dotquad-installer.sh | sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -c "irm https://github.com/dotquad/cli/releases/latest/download/dotquad-installer.ps1 | iex"
```

Each [release](https://github.com/dotquad/cli/releases) also has the archives for macOS (Apple silicon), Linux (x64 and ARM64) and Windows (x64), with SHA-256 checksums.

To build it from source, install [Rust](https://rustup.rs) and run:

```sh
cargo install --git https://github.com/dotquad/cli
```

## Use it

Give it anything, and it works out what it is:

| Command                             | What it shows                                         |
| ----------------------------------- | ----------------------------------------------------- |
| `dotquad`                           | Your own IP address, its location and network         |
| `dotquad 1.1.1.1`                   | IP lookup for an IPv4 or IPv6 address                 |
| `dotquad example.com`               | The domain report card, graded A+ to F                |
| `dotquad AS13335`                   | ASN lookup: the network's owner, country and prefixes |
| `dotquad 10.0.0.0/22`               | Subnet calculator (CIDR)                              |
| `dotquad https://example.com/login` | Warning signs in a link                               |

Or name the check:

| Command                                                | What it shows                                                                |
| ------------------------------------------------------ | ---------------------------------------------------------------------------- |
| `dotquad dns example.com`                              | DNS records. Give it an IP for reverse DNS (PTR record)                      |
| `dotquad whois example.com`                            | Registration record for a domain, IP or ASN. `--raw` adds the registry's own |
| `dotquad tls example.com`                              | Certificate, TLS versions and security headers, graded A+ to F               |
| `dotquad email example.com`                            | SPF, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI, graded A+ to F                  |
| `dotquad dnssec example.com`                           | The DNSSEC chain of trust, checked from the root                             |
| `dotquad takeover example.com`                         | Subdomains whose DNS points at something anyone could claim                  |
| `dotquad blacklist 203.0.113.9`                        | Whether an IPv4 address, or a domain's mail servers, are on a blocklist      |
| `dotquad subnet 192.168.1.10 255.255.255.0 --split 26` | Subnet calculator, with the block split into /26s                            |
| `dotquad asn AS13335 --all`                            | Every prefix, not just the first 20                                          |
| `dotquad ip 8.8.8.8 --abuse`                           | Adds the network's abuse contact from its regional registry                  |
| `dotquad usage`                                        | Your plan and this month's requests                                          |
| `dotquad doctor`                                       | Is it you or them? Checks your router, provider, DNS and the web             |
| `dotquad speed`                                        | Speed test: download, upload, latency, and latency under load                |

`dotquad --help` lists every option, and `dotquad <command> --help` explains one.

### Is it you or them?

`dotquad doctor` checks your router, the internet past it, DNS and the web once, then says where the problem is and what to do. It takes a few seconds and needs no key:

```console
$ dotquad doctor
Router        192.168.1.1       3.1 ms    nothing lost
Provider      Example Cable
Internet      1.1.1.1           No answer
              8.8.8.8           No answer
DNS           Doesn't work
Websites      Don't load

It's not you: your internet is down
Your router answers, so the problem is past it. Unplug the modem for 30 seconds and plug it back in. ...
```

### Speed test

`dotquad speed` takes about 20 seconds and measures to the nearest Cloudflare location, as the website's [speed test](https://dotquad.app/speed-test/?ref=cli) does. On a fast line it can use over 1 GB of data. It needs no key. You get 20 tests a day from one address, shared with the website.

### JSON for scripts

Add `--json` to any command to get the API's JSON as it is:

```sh
dotquad 8.8.8.8 --json | jq -r .network.org
dotquad check example.com --json | jq -r .grade
```

`doctor`, `speed` and `probe status` have no API answer to print, so their JSON is their own.

On an error, `--json` prints the API's error object to stdout, the message goes to stderr, and the exit code is 1.

### Pass or fail for scripts

```sh
dotquad check example.com --min-grade B   # fails when the grade is lower
dotquad probe status --check              # fails when something your probe watches is down
dotquad doctor                            # fails when it finds a problem
```

| Exit code | Meaning                                            |
| --------- | -------------------------------------------------- |
| 0         | It passed                                          |
| 1         | It couldn't run: no connection, or an error        |
| 2         | The command was mistyped                           |
| 3         | It ran and didn't pass                             |

### Colors

Output is colored in a terminal and plain when piped. Set `NO_COLOR=1` to turn colors off.

### Shell completions

```sh
dotquad completions zsh  > "${fpath[1]}/_dotquad"
dotquad completions bash > ~/.local/share/bash-completion/completions/dotquad
dotquad completions fish > ~/.config/fish/completions/dotquad.fish
```

## API key

Your own IP, IP lookups and the domain report card work without a key. They share the website's limit for each visitor.

Everything else needs a key. A free key covers 30,000 requests a month, and Dotquad never bills overages:

1. Get a key at [dotquad.app/signup](https://dotquad.app/signup/?ref=cli).
2. Run `dotquad config set-key` and paste it. It doesn't show as you paste.

The key is saved in `~/.config/dotquad/config.toml` (`%APPDATA%\dotquad\config.toml` on Windows), readable only by you. Or set `DOTQUAD_KEY` in your environment, which is used first.

| Command                    |                                                   |
| -------------------------- | ------------------------------------------------- |
| `dotquad config set-key`   | Save a key and check that it works                |
| `dotquad config show`      | Which key is used, masked, and where it came from |
| `dotquad config unset-key` | Remove the saved key                              |
| `dotquad config path`      | Print the config file's path                      |

The free plan includes location, network and every check above. Privacy detection (VPN, proxy, Tor and hosting) is on the Starter plan and up: [pricing](https://dotquad.app/pricing/?ref=cli).

## Dotquad Probe

`dotquad probe run` watches your connection around the clock from a machine that's always on, such as a Raspberry Pi or a NAS. It tracks latency, jitter and loss, your public IP, your own services and certificates, what the internet can reach on your address, devices on your network, rogue DHCP servers and new certificates for your domains. It reads Tailscale, Pi-hole, AdGuard Home, Uptime Kuma, UniFi, OPNsense, pfSense, Docker, Plex, Jellyfin and a UPS through NUT, and can keep Cloudflare DNS names pointed at your IP or at devices at home. Events go to its status page, ntfy, Pushover, Telegram, Discord, Slack, Microsoft Teams, Gotify, Home Assistant or a JSON webhook, and Prometheus can scrape it.

```sh
docker run -d --name dotquad-probe --restart unless-stopped \
  --network host -v dotquad-probe:/data ghcr.io/dotquad/probe
```

Then open `http://<the machine's address>:9330/`. It needs no API key. To watch it from **Lab** in Dotquad Net, on the Mac, iPhone or iPad, scan the QR code or enter the code the probe logs on first start (`docker logs dotquad-probe`). [docs/probe.md](docs/probe.md) covers the settings, events, webhooks and metrics.

## Privacy

The CLI sends your query and your key to `api.dotquad.app`. `dotquad speed` also moves random data to and from `speed.dotquad.app`. `dotquad doctor` pings 1.1.1.1 and 8.8.8.8, loads a test page from Cloudflare, and asks `api.dotquad.app` who your provider is. It has no telemetry. The probe's history stays on the machine it runs on. Dotquad keeps no logs of what you look up; each key's monthly request count is the only thing recorded. [Privacy Policy](https://dotquad.app/privacy/?ref=cli).

Links the CLI prints end in `?ref=cli`, so Dotquad can count visits from the CLI in total. It doesn't identify you.

## Data

IP data comes from [IPinfo](https://ipinfo.io) Lite (CC BY-SA 4.0) and [DB-IP](https://db-ip.com) City Lite (CC BY 4.0), and timezones from Timezone Boundary Builder (ODbL). Location is approximate, usually to about city level. [Credits](https://dotquad.app/attribution/?ref=cli).

## Develop

```sh
cargo test                                  # unit tests, and the binary against a mock API
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

`DOTQUAD_API_URL` points the CLI at another API, such as a local one (`http://localhost:8080`). `DOTQUAD_CONFIG` uses another config file.

### Release

Write the release notes under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and commit them. Then, on an up-to-date `main`:

```sh
scripts/release.sh patch     # or minor, major, or a version such as 0.3.0
```

The script:

1. Works out the next version.
2. Refuses if the tree has changes, `main` isn't the same as `origin/main`, the tag exists, or there are no release notes.
3. Runs `cargo fmt --check`, clippy and the tests.
4. Asks before changing anything (`--yes` skips the question).
5. Sets the version in `Cargo.toml` and `Cargo.lock`, and moves the Unreleased notes under `## [x.y.z] - date`.
6. Commits `chore: release x.y.z`, tags `vx.y.z`, and pushes both.

A prerelease version such as `0.3.0-rc.1` makes a GitHub prerelease only, and leaves the changelog as it is. The script needs [cargo-dist](https://opensource.axo.dev/cargo-dist/) (`cargo install cargo-dist --locked`) to check the release plan.

Pushing the tag starts [release.yml](.github/workflows/release.yml), built by cargo-dist.

It builds every archive and installer and makes the GitHub release. It then commits the formula to [dotquad/homebrew-tap](https://github.com/dotquad/homebrew-tap) and publishes `dotquad` to npm with Trusted Publishing. After changing `dist-workspace.toml`, run `dist generate`, then put the npm job's Trusted Publishing edits back.

The same tag starts [probe-image.yml](.github/workflows/probe-image.yml). It waits for the release's Linux binaries, then copies them into `ghcr.io/dotquad/probe` for `linux/amd64` and `linux/arm64`, tagged with the version (`0.2.0` and `0.2`) and `latest`. To republish an image, run it by hand with the tag as the ref.

## License

The code is MIT licensed ([LICENSE](LICENSE)). The fonts the probe's status page serves are under the SIL Open Font License ([src/probe/assets/fonts/OFL.txt](src/probe/assets/fonts/OFL.txt)). The Dotquad name, logo and other brand assets aren't: see [TRADEMARKS.md](TRADEMARKS.md). The Dotquad service itself is closed source; this CLI is client code.
