# Changelog

## [Unreleased]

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
