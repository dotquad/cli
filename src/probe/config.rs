//! The probe's settings: `probe.yaml` in the data folder, plus environment variables for the
//! essentials. The file is the one source. The probe writes it on first run, and when a
//! device paired with an admin code changes the settings from Dotquad Net (see `settings`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "probe.yaml";
pub const DEFAULT_LISTEN: &str = "0.0.0.0:9330";
pub const DEFAULT_HTTPS_LISTEN: &str = "0.0.0.0:8443";

/// Written on first run, so every setting is visible and commented in one place.
pub const STARTER: &str = r#"# Dotquad Probe settings. See https://github.com/dotquad/cli/blob/main/docs/probe.md
# Restart the probe after changing this file.

# The page and the JSON API listen here. Never forward this port to the internet.
listen: 0.0.0.0:9330

# Dotquad Net pairs with the probe and reads it over HTTPS here, with a certificate the
# probe makes and the app pins. "off" turns it off. Never forward this port either.
https_listen: 0.0.0.0:8443

# Announce the probe on the LAN with Bonjour, so Dotquad Net finds it.
bonjour: true

# Let Dotquad Net change these settings, from a device paired with an admin code
# (dotquad probe pair --admin). It keeps the old file in config-history/ and comments
# here aren't kept. false to manage this file yourself.
config_writes: true

# Set a token to require "Authorization: Bearer <token>" on /api and /metrics.
# token: a-long-random-string

# Put the status page behind the sign-in page too, as Settings and Devices are. Sign in
# with Dotquad Net, a pairing code or the token. Needs token. Turn this on if the probe can
# be reached from beyond your home network.
page_login: false

# The dashboard, settings and sign-in pages in a browser. false closes the listen port, with
# its JSON API and metrics, and leaves https_listen for paired devices and AI apps only.
dashboard: true

# How the probe's pages are laid out: roomy, or dense for more on screen.
density: roomy

# Prometheus metrics on /metrics. Off unless turned on.
metrics: false

# Let AI apps such as Claude read this probe through MCP, at /mcp. Read only, and each app
# needs a key: dotquad probe mcp --new-key Claude. Off unless turned on.
mcp: false

latency:
  # "router" is the default gateway. Add any IP address or host name.
  anchors: [router, 1.1.1.1, 8.8.8.8]

# Your own services, checked every 60 seconds. One of url, tcp or ping each.
services: []
#  - name: Jellyfin
#    url: http://nas.lan:8096/health
#  - name: Home Assistant
#    url: https://ha.lan:8123
#    insecure: true        # accept a self-signed certificate
#  - name: NAS SSH
#    tcp: nas.lan:22
#  - name: Pi-hole
#    ping: 192.168.1.2

# Certificates checked daily, with an event 14 and 3 days before expiry.
certificates: []
#  - example.com
#  - nas.lan:8443

# This machine's DNS resolvers, every 15 minutes: time to answer, and whether one rewrites
# names that don't exist.
dns: true

# Providers' status pages, every 5 minutes, so you know when a problem is theirs.
# Known: 1password, apple, aws, claude, cloudflare, cohere, digitalocean, discord, dropbox,
# elevenlabs, gemini, github, grok, groq, icloud, mistral, openai, perplexity, reddit,
# tailscale, vercel. For one AWS region, aws:us-east-1. Or any Statuspage URL, such as
# https://status.example.com.
status_pages: []
#  - github
#  - cloudflare

# Your domains' report cards (HTTPS, email, DNS, registration, DNSSEC), daily. Needs a key.
domains: []
#  - example.com

# What the internet can reach on this network's public address, daily, with a key: the
# same check as dotquad.app/ports, plus this probe's own ports, which should never be open.
outside: true

# Devices on this network, every 5 minutes, from the ARP table and Bonjour. A new one raises
# new_device. Makers come from the IEEE's list, fetched once a month into the data folder.
lan: true

# Rogue DHCP: asks for an address every 15 minutes (and never takes one) to see which DHCP
# servers answer. More than one, or one that isn't yours, raises rogue_dhcp. Needs host
# networking and root (--user 0), since DHCP answers come to port 68.
rogue_dhcp: false
# dhcp_servers: [192.168.1.1]   # yours; without this, the first one seen is trusted

# Certificate Transparency: every certificate issued for these domains and their subdomains,
# daily, from Cert Spotter's public search. A new one raises cert_issued, or cert_unexpected
# when the issuer isn't one you listed.
ct_watch: []
#  - example.com
# ct_issuers: [Let's Encrypt]

# Tools you already run. Each is read every minute; Dotquad Net can pause DNS filtering
# from a device paired with an admin code (dotquad probe pair --admin).
integrations: {}
#  tailscale: true               # in Docker, mount the socket: -v /var/run/tailscale:/var/run/tailscale
#  pihole:
#    url: http://pi.hole         # Pi-hole 6 or later
#    password: app-password      # or PIHOLE_PASSWORD
#  adguard:
#    url: http://adguard.lan:3000
#    username: admin
#    password: your-password     # or ADGUARD_PASSWORD
#  uptime_kuma:
#    url: http://kuma.lan:3001
#    api_key: uk1_...            # or UPTIME_KUMA_API_KEY; its monitors join the services
#  unifi:
#    url: https://192.168.1.1    # the console; Settings › Control Plane › Integrations
#    api_key: ...                # or UNIFI_API_KEY
#    site: Default               # the first site when left out
#  opnsense:
#    url: https://192.168.1.1
#    key: ...                    # or OPNSENSE_KEY; a user with Status and Diagnostics access
#    secret: ...                 # or OPNSENSE_SECRET
#    wan: [wan]                  # the WAN interfaces, for traffic
#  pfsense:
#    url: https://192.168.1.1    # needs the REST API package (pfrest, v2)
#    api_key: ...                # or PFSENSE_API_KEY
#    wan: [wan]
#  docker:                       # gives full control of the host: prefer a read-only proxy
#    socket: /var/run/docker.sock   # mount it :ro, or give url: http://docker-proxy:2375
#  nut:
#    host: nas.lan               # upsd, Network UPS Tools
#    port: 3493
#    ups: rack                   # every UPS when left out
#  plex:
#    url: http://127.0.0.1:32400
#    token: ...                  # the X-Plex-Token, or PLEX_TOKEN
#  jellyfin:
#    url: http://127.0.0.1:8096
#    api_key: ...                # Dashboard › API Keys, or JELLYFIN_API_KEY

# Keeps DNS records at Cloudflare pointed at this network's public IP.
# The token needs "Zone: DNS: Edit" for the domain only. CLOUDFLARE_API_TOKEN works too.
# ddns:
#   cloudflare:
#     token: your-token
#     records:
#       - home.example.com                              # this network's public address
#       - { name: mini.example.com, tailscale: mini }   # a machine's Tailscale address
#     ipv6: true          # also update the AAAA record, when there's a public IPv6 address

# Events sent elsewhere. Leave out "events" to send every kind.
webhooks: []
#  - ntfy: https://ntfy.sh/your-topic
#  - discord: https://discord.com/api/webhooks/...
#  - slack: https://hooks.slack.com/services/...
#  - pushover: { token: app-token, user: user-key, priority: 1, sound: siren }
#  - telegram: { token: bot-token, chat: '123456789' }
#  - teams: https://...logic.azure.com/workflows/...
#  - gotify: { url: http://192.168.1.2:8080, token: app-token }
#  - home_assistant: { url: http://homeassistant.local:8123, token: ..., notify: mobile_app_iphone }
#  - json: https://example.com/hook
#    events: [ip_changed, service_down, service_up]

retention:
  samples_hours: 48
  summaries_days: 90
  events_days: 365
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// What this probe is called. Empty for the machine's own name. `DOTQUAD_PROBE_NAME` is
    /// used first.
    pub name: Option<String>,
    /// The Dotquad API key. `DOTQUAD_KEY` is used first.
    pub key: Option<String>,
    pub listen: String,
    /// HTTPS for paired devices; "off" for none.
    pub https_listen: String,
    pub bonjour: bool,
    /// Dotquad Net may change these settings, from a device paired with an admin code.
    pub config_writes: bool,
    pub token: Option<String>,
    /// The status page asks for the token too.
    pub page_login: bool,
    /// The pages in a browser, and the plain port. Off, only HTTPS answers, without the pages.
    pub dashboard: bool,
    /// How the probe's pages are laid out, for everyone who opens them.
    pub density: Density,
    pub metrics: bool,
    /// AI apps may read this probe through MCP, at `/mcp`.
    pub mcp: bool,
    pub latency: Latency,
    pub services: Vec<Service>,
    pub certificates: Vec<String>,
    /// Check this machine's DNS resolvers every 15 minutes.
    pub dns: bool,
    /// Providers' status pages: "github", or a Statuspage URL.
    pub status_pages: Vec<String>,
    /// Domains given a daily report card. Needs a key.
    pub domains: Vec<String>,
    /// Check the public address's open ports daily, with a key.
    pub outside: bool,
    /// Devices on the LAN, every 5 minutes.
    pub lan: bool,
    /// Ask for DHCP offers every 15 minutes. Needs root.
    pub rogue_dhcp: bool,
    /// The DHCP servers that are yours. Empty trusts the first one seen.
    pub dhcp_servers: Vec<String>,
    /// Domains watched in Certificate Transparency logs.
    pub ct_watch: Vec<String>,
    /// Issuers expected for `ct_watch`, by name. Empty expects any.
    pub ct_issuers: Vec<String>,
    pub integrations: Integrations,
    pub ddns: Option<Ddns>,
    pub webhooks: Vec<Webhook>,
    pub retention: Retention,
    pub thresholds: Thresholds,
    /// What the machines' readings include besides CPU, memory, disks and network.
    pub resources: Resources,
    /// Where the public addresses come from, for testing.
    #[serde(skip_serializing)]
    pub endpoints: Endpoints,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: None,
            key: None,
            listen: DEFAULT_LISTEN.into(),
            https_listen: DEFAULT_HTTPS_LISTEN.into(),
            bonjour: true,
            config_writes: true,
            token: None,
            page_login: false,
            dashboard: true,
            density: Density::Roomy,
            metrics: false,
            mcp: false,
            latency: Latency::default(),
            services: Vec::new(),
            certificates: Vec::new(),
            dns: true,
            status_pages: Vec::new(),
            domains: Vec::new(),
            outside: true,
            lan: true,
            rogue_dhcp: false,
            dhcp_servers: Vec::new(),
            ct_watch: Vec::new(),
            ct_issuers: Vec::new(),
            integrations: Integrations::default(),
            ddns: None,
            webhooks: Vec::new(),
            retention: Retention::default(),
            thresholds: Thresholds::default(),
            resources: Resources::default(),
            endpoints: Endpoints::default(),
        }
    }
}

/// Roomy: big cards and a top bar. Dense: more on screen, with a sidebar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    #[default]
    Roomy,
    Dense,
}

impl Density {
    pub fn as_str(self) -> &'static str {
        match self {
            Density::Roomy => "roomy",
            Density::Dense => "dense",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Latency {
    pub anchors: Vec<String>,
}

impl Default for Latency {
    fn default() -> Self {
        Latency { anchors: vec!["router".into(), "1.1.1.1".into(), "8.8.8.8".into()] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub url: Option<String>,
    pub tcp: Option<String>,
    pub ping: Option<String>,
    /// Accept any certificate for `url`.
    #[serde(default)]
    pub insecure: bool,
}

/// What a service check does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Http(String),
    Tcp(String),
    Ping(String),
}

impl Service {
    pub fn target(&self) -> Result<Target> {
        match (&self.url, &self.tcp, &self.ping) {
            (Some(u), None, None) => {
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    bail!("Service \"{}\": url must start with http:// or https://", self.name);
                }
                Ok(Target::Http(u.clone()))
            }
            (None, Some(t), None) => {
                if !t.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
                    bail!("Service \"{}\": tcp needs a host and port, such as nas.lan:22", self.name);
                }
                Ok(Target::Tcp(t.clone()))
            }
            (None, None, Some(p)) => Ok(Target::Ping(p.clone())),
            _ => bail!("Service \"{}\" needs exactly one of url, tcp or ping", self.name),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Integrations {
    /// Tailscale's local API, through its socket.
    pub tailscale: bool,
    pub pihole: Option<Pihole>,
    pub adguard: Option<Adguard>,
    pub uptime_kuma: Option<UptimeKuma>,
    pub unifi: Option<Unifi>,
    pub opnsense: Option<Opnsense>,
    pub pfsense: Option<Pfsense>,
    /// Off unless set, since the Docker socket gives full control of the host.
    pub docker: Option<Docker>,
    pub nut: Option<Nut>,
    pub plex: Option<Plex>,
    pub jellyfin: Option<Jellyfin>,
}

impl Integrations {
    pub fn any(&self) -> bool {
        self.tailscale
            || self.pihole.is_some()
            || self.adguard.is_some()
            || self.uptime_kuma.is_some()
            || self.unifi.is_some()
            || self.opnsense.is_some()
            || self.pfsense.is_some()
            || self.docker.is_some()
            || self.nut.is_some()
            || self.plex.is_some()
            || self.jellyfin.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unifi {
    /// The console, such as https://192.168.1.1, or a full `…/integration` address.
    pub url: String,
    /// From Settings › Control Plane › Integrations. `UNIFI_API_KEY` is used first.
    pub api_key: Option<String>,
    /// A site's name or id. The first site when left out.
    pub site: Option<String>,
}

fn wan_default() -> Vec<String> {
    vec!["wan".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opnsense {
    pub url: String,
    /// `OPNSENSE_KEY` and `OPNSENSE_SECRET` are used first.
    pub key: Option<String>,
    pub secret: Option<String>,
    /// The WAN interfaces, by name or description, for traffic.
    #[serde(default = "wan_default")]
    pub wan: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pfsense {
    pub url: String,
    /// A key from the REST API package. `PFSENSE_API_KEY` is used first.
    pub api_key: Option<String>,
    #[serde(default = "wan_default")]
    pub wan: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Docker {
    pub socket: String,
    /// A Docker API address, such as a read-only socket proxy. Used instead of the socket.
    pub url: Option<String>,
}

impl Default for Docker {
    fn default() -> Docker {
        Docker { socket: "/var/run/docker.sock".into(), url: None }
    }
}

fn nut_port() -> u16 {
    3493
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nut {
    pub host: String,
    #[serde(default = "nut_port")]
    pub port: u16,
    /// One UPS by name. Every UPS upsd knows when left out.
    pub ups: Option<String>,
    pub username: Option<String>,
    /// `NUT_PASSWORD` is used first.
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plex {
    /// The server, such as http://127.0.0.1:32400.
    pub url: String,
    /// The X-Plex-Token. `PLEX_TOKEN` is used first.
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jellyfin {
    /// The server, such as http://127.0.0.1:8096.
    pub url: String,
    /// From Dashboard › API Keys. `JELLYFIN_API_KEY` is used first.
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pihole {
    pub url: String,
    /// An app password, or the web password. `PIHOLE_PASSWORD` is used first.
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adguard {
    pub url: String,
    pub username: Option<String>,
    /// `ADGUARD_PASSWORD` is used first.
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UptimeKuma {
    pub url: String,
    /// An API key from Settings › API Keys. `UPTIME_KUMA_API_KEY` is used first.
    pub api_key: Option<String>,
}

/// A name kept current: at the public address, at a Tailscale machine's address, or at a
/// device's address on this network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Record {
    Public(String),
    Device(DeviceRecord),
    Local(LocalRecord),
}

/// A name for a device at home, at its address on this network, which follows it when the
/// router gives it a new one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRecord {
    pub name: String,
    /// The device, by its hardware (MAC) address, such as `aa:bb:cc:dd:ee:ff`; or `probe` for
    /// the machine the probe runs on.
    pub lan: String,
}

/// `lan: probe`: the machine the probe runs on.
pub const THIS_PROBE: &str = "probe";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub name: String,
    /// A machine on the tailnet, by its Tailscale name, such as `mini`.
    pub tailscale: String,
}

impl Record {
    pub fn name(&self) -> &str {
        match self {
            Record::Public(n) => n,
            Record::Device(d) => &d.name,
            Record::Local(l) => &l.name,
        }
    }
}

impl From<&str> for Record {
    fn from(name: &str) -> Record {
        Record::Public(name.into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ddns {
    pub cloudflare: Cloudflare,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cloudflare {
    /// `CLOUDFLARE_API_TOKEN` is used first.
    pub token: Option<String>,
    pub records: Vec<Record>,
    #[serde(default = "yes")]
    pub ipv6: bool,
    /// Cloudflare's API, for testing.
    #[serde(default = "cloudflare_api", skip_serializing)]
    pub api: String,
}

fn yes() -> bool {
    true
}

fn cloudflare_api() -> String {
    "https://api.cloudflare.com/client/v4".into()
}

/// One webhook target: exactly one of the kinds, plus an optional event filter.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Webhook {
    pub ntfy: Option<String>,
    pub discord: Option<String>,
    pub slack: Option<String>,
    pub pushover: Option<Pushover>,
    pub telegram: Option<Telegram>,
    /// A Microsoft Teams Workflows address, from "Post to a channel when a webhook request is
    /// received".
    pub teams: Option<String>,
    pub gotify: Option<Gotify>,
    pub home_assistant: Option<HomeAssistant>,
    pub json: Option<String>,
    /// Event kinds to send. Empty sends every kind.
    pub events: Vec<String>,
}

/// The webhook kinds, as they're named in `probe.yaml`.
pub const WEBHOOK_KINDS: &[&str] =
    &["ntfy", "discord", "slack", "pushover", "telegram", "teams", "gotify", "home_assistant", "json"];

impl Webhook {
    pub fn kinds_set(&self) -> usize {
        [
            self.ntfy.is_some(),
            self.discord.is_some(),
            self.slack.is_some(),
            self.pushover.is_some(),
            self.telegram.is_some(),
            self.teams.is_some(),
            self.gotify.is_some(),
            self.home_assistant.is_some(),
            self.json.is_some(),
        ]
        .into_iter()
        .filter(|k| *k)
        .count()
    }
}

/// Pushover's sounds, for its `sound` setting.
pub const PUSHOVER_SOUNDS: &[&str] = &[
    "pushover",
    "bike",
    "bugle",
    "cashregister",
    "classical",
    "cosmic",
    "falling",
    "gamelan",
    "incoming",
    "intermission",
    "magic",
    "mechanical",
    "pianobar",
    "siren",
    "spacealarm",
    "tugboat",
    "alien",
    "climb",
    "persistent",
    "echo",
    "updown",
    "vibrate",
    "none",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pushover {
    pub token: String,
    pub user: String,
    /// Only these of the user's devices, by name. Every device when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// For problems: -1 quiet, 0 normal, 1 high (past quiet hours). Good news is always normal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i8>,
    /// One of Pushover's sounds. The app's own choice when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    /// Pushover's API, for testing.
    #[serde(default = "pushover_api", skip_serializing)]
    pub api: String,
}

fn pushover_api() -> String {
    "https://api.pushover.net/1/messages.json".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telegram {
    /// The bot's token, from @BotFather.
    pub token: String,
    /// The chat to send to: a person's, a group's or a channel's ID.
    pub chat: String,
    /// Telegram's API, for testing.
    #[serde(default = "telegram_api", skip_serializing)]
    pub api: String,
}

fn telegram_api() -> String {
    "https://api.telegram.org".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gotify {
    /// The server, such as http://192.168.1.2:8080.
    pub url: String,
    /// An application's token, from Apps in Gotify.
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeAssistant {
    /// The server, such as http://homeassistant.local:8123.
    pub url: String,
    /// A long-lived access token, from the user's Security page.
    pub token: String,
    /// The notify action, such as mobile_app_iphone. `notify` sends to every device.
    #[serde(default = "ha_notify")]
    pub notify: String,
}

fn ha_notify() -> String {
    "notify".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    pub samples_hours: u32,
    pub summaries_days: u32,
    pub events_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Retention { samples_hours: 48, summaries_days: 90, events_days: 365 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Latency over this many times its 24-hour median...
    pub latency_factor: f64,
    /// ...and over this many milliseconds, so a 2 ms router doesn't alert at 7 ms.
    pub latency_floor_ms: f64,
    /// Loss over this share (0.02 is 2%).
    pub loss: f64,
    /// For this many minutes in a row.
    pub minutes: u32,
    /// Days before a certificate expires.
    pub cert_days: Vec<i64>,
    /// Failed checks in a row before a service is down.
    pub service_failures: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            latency_factor: 3.0,
            latency_floor_ms: 30.0,
            loss: 0.02,
            minutes: 2,
            cert_days: vec![14, 3],
            service_failures: 2,
        }
    }
}

/// Machines' readings: how many of the busiest apps to list, and whether to list who's
/// signed in. Machines that report to this probe follow it too.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    /// The busiest apps by processor, and by memory, 0 to 25. 0 lists none.
    pub top_apps: u32,
    /// Who's signed in to the machine, with where from.
    pub signed_in: bool,
    /// Mains or battery, and each battery's charge: the machine's own, a UPS on USB, and
    /// devices'.
    pub power: bool,
    /// Warn when a battery falls to this share, 1 to 99. 0 for no warning.
    pub battery_low: u32,
    /// Each disk's read and write speed, and how busy it is.
    pub disk_io: bool,
    /// Warn when a disk will be full within this many days at the last day's pace. 0 for no
    /// warning.
    pub filling_days: u32,
    /// Each interface's link speed, Wi‑Fi signal, errors and drops.
    pub network_health: bool,
    /// How long work waits for the processor, memory and disks.
    pub strain: bool,
    /// Graphics cards: NVIDIA through nvidia-smi, AMD from the system.
    pub gpu: bool,
    /// Waiting updates, and a warning when the machine needs a restart.
    pub updates: bool,
    /// Where the host's own files are mounted, for updates in Docker, such as `/host`.
    pub host_root: Option<String>,
    /// TCP ports something listens on.
    pub listening: bool,
    /// Other devices connected to those ports, and the service each uses.
    pub connected: bool,
    /// Warn when a new port opens to the network.
    pub new_port_alerts: bool,
    /// Check the clock against a time server, every 10 minutes.
    pub clock: bool,
    /// The time server for the clock check.
    pub clock_server: String,
    /// Warn when the clock is off by more than this many milliseconds.
    pub clock_max_ms: u32,
    /// Other machines' Prometheus exporters, read every 30 seconds: node-exporter,
    /// windows_exporter and smartctl_exporter.
    pub exporters: Vec<Exporter>,
}

/// A Prometheus exporter, read as a machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Exporter {
    pub name: String,
    /// Its metrics page, such as `http://192.168.1.20:9100/metrics`.
    pub url: String,
    /// Add its disks' health to another machine instead, such as `probe` for this one: for
    /// a smartctl_exporter beside a machine that's already shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

impl Default for Resources {
    fn default() -> Self {
        Resources {
            top_apps: 5,
            signed_in: true,
            power: true,
            battery_low: 20,
            disk_io: true,
            filling_days: 7,
            network_health: true,
            strain: true,
            gpu: true,
            updates: true,
            host_root: None,
            listening: true,
            connected: true,
            new_port_alerts: true,
            clock: true,
            clock_server: "pool.ntp.org".into(),
            clock_max_ms: 1000,
            exporters: Vec::new(),
        }
    }
}

impl Resources {
    pub const MAX_TOP_APPS: u32 = 25;

    pub fn top(&self) -> usize {
        self.top_apps.min(Self::MAX_TOP_APPS) as usize
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Endpoints {
    /// Cert Spotter's issuances API, for the Certificate Transparency watch.
    pub certspotter: String,
    /// The IEEE's list of MAC address blocks, for device makers.
    pub oui: String,
    /// Tailscale's local API socket.
    pub tailscale_socket: String,
    /// Answers `{ "ip", "version" }` over IPv4 only.
    pub v4: String,
    /// The same over IPv6 only.
    pub v6: String,
    pub api: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            certspotter: "https://api.certspotter.com/v1/issuances".into(),
            oui: "https://standards-oui.ieee.org/oui/oui.csv".into(),
            tailscale_socket: "/var/run/tailscale/tailscaled.sock".into(),
            v4: "https://v4.api.dotquad.app/site/address".into(),
            v6: "https://v6.api.dotquad.app/site/address".into(),
            api: crate::api::DEFAULT_API.into(),
        }
    }
}

/// The first `probe.yaml`. Inside Dotquad Net the app shows everything, so the pages start off.
fn starter(in_net: bool) -> String {
    if in_net { STARTER.replace("\ndashboard: true\n", "\ndashboard: false\n") } else { STARTER.into() }
}

impl Config {
    /// Where HTTPS listens, unless it's off.
    pub fn https(&self) -> Option<&str> {
        let l = self.https_listen.trim();
        (!l.is_empty() && !l.eq_ignore_ascii_case("off")).then_some(l)
    }

    /// The port a browser elsewhere on the network can open the pages on: none with the pages
    /// off, or when only this machine can reach them.
    pub fn web_port(&self) -> Option<u16> {
        let (host, port) = self.listen.trim().rsplit_once(':')?;
        let host = host.trim_matches(['[', ']']);
        let here_only =
            host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        (self.dashboard && !here_only).then(|| port.parse().ok()).flatten()
    }

    /// Reads `probe.yaml`, writing the starter file first if there's none.
    pub fn load_or_create(data: &Path) -> Result<(Config, bool)> {
        let path = data.join(FILE_NAME);
        let created = !path.exists();
        if created {
            write_private(&path, &starter(super::net_app::inside()))?;
        }
        let text = fs::read_to_string(&path).with_context(|| format!("Couldn't open {}", path.display()))?;
        let mut config = Config::parse(&text).with_context(|| format!("Couldn't read {}", path.display()))?;
        config.apply_env();
        Ok((config, created))
    }

    pub fn parse(text: &str) -> Result<Config> {
        let config: Config =
            if text.trim().is_empty() { Config::default() } else { serde_yaml_ng::from_str(text)? };
        config.validate()?;
        Ok(config)
    }

    pub(super) fn apply_env(&mut self) {
        if let Some(n) = env("DOTQUAD_PROBE_NAME") {
            self.name = Some(n);
        }
        if let Some(k) = env("DOTQUAD_KEY") {
            self.key = Some(k);
        }
        if let Some(t) = env("DOTQUAD_PROBE_TOKEN") {
            self.token = Some(t);
        }
        if let Some(v) = env("DOTQUAD_PROBE_PAGE_LOGIN") {
            self.page_login = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        }
        if let Some(v) = env("DOTQUAD_PROBE_MCP") {
            self.mcp = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        }
        if let Some(v) = env("DOTQUAD_PROBE_CONFIG_WRITES") {
            self.config_writes = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        }
        if let Some(l) = env("DOTQUAD_PROBE_LISTEN") {
            self.listen = l;
        }
        if let Some(l) = env("DOTQUAD_PROBE_HTTPS_LISTEN") {
            self.https_listen = l;
        }
        if let Some(api) = env("DOTQUAD_API_URL") {
            self.endpoints.api = api;
        }
        if let Some(p) = &mut self.integrations.pihole
            && let Some(v) = env("PIHOLE_PASSWORD")
        {
            p.password = Some(v);
        }
        if let Some(a) = &mut self.integrations.adguard
            && let Some(v) = env("ADGUARD_PASSWORD")
        {
            a.password = Some(v);
        }
        if let Some(k) = &mut self.integrations.uptime_kuma
            && let Some(v) = env("UPTIME_KUMA_API_KEY")
        {
            k.api_key = Some(v);
        }
        if let Some(u) = &mut self.integrations.unifi
            && let Some(v) = env("UNIFI_API_KEY")
        {
            u.api_key = Some(v);
        }
        if let Some(o) = &mut self.integrations.opnsense {
            if let Some(v) = env("OPNSENSE_KEY") {
                o.key = Some(v);
            }
            if let Some(v) = env("OPNSENSE_SECRET") {
                o.secret = Some(v);
            }
        }
        if let Some(f) = &mut self.integrations.pfsense
            && let Some(v) = env("PFSENSE_API_KEY")
        {
            f.api_key = Some(v);
        }
        if let Some(n) = &mut self.integrations.nut
            && let Some(v) = env("NUT_PASSWORD")
        {
            n.password = Some(v);
        }
        if let Some(x) = &mut self.integrations.plex
            && let Some(v) = env("PLEX_TOKEN")
        {
            x.token = Some(v);
        }
        if let Some(j) = &mut self.integrations.jellyfin
            && let Some(v) = env("JELLYFIN_API_KEY")
        {
            j.api_key = Some(v);
        }
        if let Some(d) = &mut self.ddns
            && let Some(t) = env("CLOUDFLARE_API_TOKEN")
        {
            d.cloudflare.token = Some(t);
        }
    }

    fn validate(&self) -> Result<()> {
        if let Some(n) = &self.name
            && (n.chars().count() > 60 || n.chars().any(char::is_control))
        {
            bail!("name is at most 60 letters, on one line.");
        }
        // The token may come from the container instead, which is applied after this check.
        if self.page_login && self.token.is_none() && env("DOTQUAD_PROBE_TOKEN").is_none() {
            bail!(
                "page_login needs a token: the status page asks for it. Set token, or DOTQUAD_PROBE_TOKEN."
            );
        }
        for p in &self.status_pages {
            if super::providers::resolve(p).is_none() {
                bail!(
                    "status_pages: \"{p}\" isn't a known provider ({}, or aws: and a region) or an https:// Statuspage URL.",
                    super::providers::names()
                );
            }
        }
        let mut names = std::collections::HashSet::new();
        for s in &self.services {
            s.target()?;
            if !names.insert(s.name.as_str()) {
                bail!("Two services are named \"{}\". Each needs its own name.", s.name);
            }
        }
        let mut exporters = std::collections::HashSet::new();
        for e in &self.resources.exporters {
            if e.name.trim().is_empty() || e.name.chars().count() > 60 {
                bail!("resources.exporters: each needs a name, at most 60 letters.");
            }
            if !(e.url.starts_with("http://") || e.url.starts_with("https://")) {
                bail!(
                    "resources.exporters: {}'s url is an http:// or https:// address, such as http://192.168.1.20:9100/metrics.",
                    e.name
                );
            }
            if !exporters.insert(super::exporters::id(&e.name)) {
                bail!("resources.exporters: two are named \"{}\". Each needs its own name.", e.name);
            }
        }
        if !(1..=99).contains(&self.resources.battery_low) && self.resources.battery_low != 0 {
            bail!("resources.battery_low is a share from 1 to 99, or 0 for no warning.");
        }
        for (i, w) in self.webhooks.iter().enumerate() {
            if w.kinds_set() != 1 {
                bail!("Webhook {} needs exactly one of {}", i + 1, WEBHOOK_KINDS.join(", "));
            }
            if let Some(po) = &w.pushover {
                if po.priority.is_some_and(|p| !(-1..=1).contains(&p)) {
                    bail!("Webhook {}: Pushover's priority is -1 (quiet), 0 (normal) or 1 (high).", i + 1);
                }
                if let Some(s) = &po.sound
                    && !PUSHOVER_SOUNDS.contains(&s.as_str())
                {
                    bail!(
                        "Webhook {}: \"{s}\" isn't one of Pushover's sounds: {}",
                        i + 1,
                        PUSHOVER_SOUNDS.join(", ")
                    );
                }
            }
            for (name, url) in [
                ("gotify", w.gotify.as_ref().map(|g| &g.url)),
                ("home_assistant", w.home_assistant.as_ref().map(|h| &h.url)),
                ("teams", w.teams.as_ref()),
            ] {
                if let Some(u) = url
                    && !(u.starts_with("http://") || u.starts_with("https://"))
                {
                    bail!("Webhook {}: the {name} address must start with http:// or https://", i + 1);
                }
            }
            for e in &w.events {
                if !super::events::KINDS.contains(&e.as_str()) {
                    bail!(
                        "Webhook {}: \"{e}\" isn't an event kind. The kinds: {}",
                        i + 1,
                        super::events::KINDS.join(", ")
                    );
                }
            }
        }
        for s in &self.dhcp_servers {
            if s.parse::<std::net::Ipv4Addr>().is_err() {
                bail!("dhcp_servers: \"{s}\" isn't an IPv4 address.");
            }
        }
        for d in &self.ct_watch {
            let d = d.trim();
            if d.is_empty() || d.contains(['/', ':', ' ', '*']) || !d.contains('.') {
                bail!("ct_watch: \"{d}\" isn't a domain. Give it bare, such as example.com.");
            }
        }
        let i = &self.integrations;
        for (name, url) in [
            ("pihole", i.pihole.as_ref().map(|x| &x.url)),
            ("adguard", i.adguard.as_ref().map(|x| &x.url)),
            ("uptime_kuma", i.uptime_kuma.as_ref().map(|x| &x.url)),
            ("unifi", i.unifi.as_ref().map(|x| &x.url)),
            ("opnsense", i.opnsense.as_ref().map(|x| &x.url)),
            ("pfsense", i.pfsense.as_ref().map(|x| &x.url)),
            ("docker", i.docker.as_ref().and_then(|x| x.url.as_ref())),
            ("plex", i.plex.as_ref().map(|x| &x.url)),
            ("jellyfin", i.jellyfin.as_ref().map(|x| &x.url)),
        ] {
            if let Some(u) = url
                && !(u.starts_with("http://") || u.starts_with("https://"))
            {
                bail!("integrations.{name}.url must start with http:// or https://");
            }
        }
        if let Some(d) = &self.ddns {
            if d.cloudflare.records.is_empty() {
                bail!(
                    "ddns.cloudflare.records is empty. Name at least one record, such as home.example.com."
                );
            }
            for r in &d.cloudflare.records {
                if r.name().trim().is_empty() || !r.name().contains('.') {
                    bail!(
                        "A ddns record needs a full name, such as home.example.com (got \"{}\").",
                        r.name()
                    );
                }
                if let Record::Device(dev) = r
                    && dev.tailscale.trim().is_empty()
                {
                    bail!(
                        "{} points at a Tailscale machine but doesn't name it. Give its Tailscale name, such as mini.",
                        dev.name
                    );
                }
            }
            for r in &d.cloudflare.records {
                let Record::Local(l) = r else { continue };
                let target = l.lan.trim();
                if target.is_empty() {
                    bail!(
                        "{} points at a device on this network but doesn't say which. Give its MAC address, such as aa:bb:cc:dd:ee:ff, or probe for this probe's machine.",
                        l.name
                    );
                }
                if target != THIS_PROBE {
                    if super::lan::normalize_mac(target).is_none() {
                        bail!(
                            "{} points at \"{target}\", which isn't a MAC address. Give one such as aa:bb:cc:dd:ee:ff, or probe for this probe's machine.",
                            l.name
                        );
                    }
                    if !self.lan {
                        bail!(
                            "{} follows a device on this network, which needs the devices check: set lan: true.",
                            l.name
                        );
                    }
                }
            }
            if d.cloudflare.records.iter().any(|r| matches!(r, Record::Device(_)))
                && !self.integrations.tailscale
            {
                bail!(
                    "Names that point at Tailscale machines need the Tailscale integration: set integrations.tailscale: true. In Docker, also mount its socket."
                );
            }
        }
        Ok(())
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The data folder: `--data`, `DOTQUAD_PROBE_DATA`, or a `dotquad-probe` folder beside the CLI's config.
pub fn data_dir(flag: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = flag {
        return Ok(p);
    }
    if let Some(p) = std::env::var_os("DOTQUAD_PROBE_DATA").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    use etcetera::BaseStrategy;
    let base = etcetera::choose_base_strategy().context("Couldn't find your home folder")?;
    Ok(base.data_dir().join("dotquad-probe"))
}

/// Writes a file only the probe's user can read: it can hold the API key and tokens.
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("Couldn't create {}", dir.display()))?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| format!("Couldn't write {}", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_for_tailscale_machines() {
        let base = "integrations: { tailscale: true }\nddns:\n  cloudflare:\n    token: t\n    records:\n";
        let cfg = Config::parse(&format!(
            "{base}      - home.example.com\n      - {{ name: mini.example.com, tailscale: mini }}\n"
        ))
        .unwrap();
        let records = &cfg.ddns.unwrap().cloudflare.records;
        assert_eq!(records[0], Record::Public("home.example.com".into()));
        assert_eq!(
            records[1],
            Record::Device(DeviceRecord { name: "mini.example.com".into(), tailscale: "mini".into() })
        );
        let no_machine =
            Config::parse(&format!("{base}      - {{ name: mini.example.com, tailscale: \"\" }}\n"));
        assert!(no_machine.unwrap_err().to_string().contains("doesn't name it"));
        let no_tailscale = Config::parse(
            "ddns:\n  cloudflare:\n    token: t\n    records: [{ name: mini.example.com, tailscale: mini }]\n",
        );
        assert!(no_tailscale.unwrap_err().to_string().contains("integrations.tailscale"));
        assert!(
            Config::parse(&format!("{base}      - mini\n")).unwrap_err().to_string().contains("full name")
        );
    }

    #[test]
    fn the_dashboard_starts_off_only_in_net() {
        assert!(Config::parse("").unwrap().dashboard, "a file from before the setting keeps its pages");
        assert!(Config::parse(&starter(false)).unwrap().dashboard);
        assert!(!Config::parse(&starter(true)).unwrap().dashboard);
        let port = |yaml: &str| Config::parse(yaml).unwrap().web_port();
        assert_eq!(port(""), Some(9330));
        assert_eq!(port("listen: '[::]:9331'"), Some(9331));
        assert_eq!(port("dashboard: false"), None);
        assert_eq!(port("listen: 127.0.0.1:9330"), None, "only that machine can open it");
        assert_eq!(port("listen: '[::1]:9330'"), None);
    }

    #[test]
    fn page_login_needs_a_token() {
        let err = Config::parse("page_login: true\n").unwrap_err().to_string();
        assert!(err.contains("page_login needs a token"), "{err}");
        assert!(Config::parse("page_login: true\ntoken: t\n").unwrap().page_login);
        assert!(!Config::parse("token: t\n").unwrap().page_login);
    }

    #[test]
    fn starter_file_parses() {
        let c = Config::parse(STARTER).unwrap();
        assert_eq!(c.listen, DEFAULT_LISTEN);
        assert_eq!(c.https_listen, DEFAULT_HTTPS_LISTEN);
        assert!(c.bonjour);
        assert_eq!(c.latency.anchors, ["router", "1.1.1.1", "8.8.8.8"]);
        assert!(c.services.is_empty());
        assert!(!c.metrics);
    }

    #[test]
    fn empty_file_is_defaults() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.retention.samples_hours, 48);
    }

    #[test]
    fn services_need_one_target() {
        let err = Config::parse("services:\n  - name: a\n    url: http://a\n    tcp: a:1\n").unwrap_err();
        assert!(err.to_string().contains("exactly one"));
        let err = Config::parse("services:\n  - name: a\n    tcp: nas.lan\n").unwrap_err();
        assert!(err.to_string().contains("host and port"));
        let c = Config::parse("services:\n  - name: a\n    ping: 10.0.0.1\n").unwrap();
        assert_eq!(c.services[0].target().unwrap(), Target::Ping("10.0.0.1".into()));
    }

    #[test]
    fn webhooks_are_checked() {
        let err =
            Config::parse("webhooks:\n  - ntfy: https://ntfy.sh/x\n    events: [ip_moved]\n").unwrap_err();
        assert!(err.to_string().contains("isn't an event kind"));
        let c = Config::parse("webhooks:\n  - pushover: { token: t, user: u }\n").unwrap();
        assert_eq!(c.webhooks[0].pushover.as_ref().unwrap().user, "u");
    }

    #[test]
    fn checks_the_new_settings() {
        assert!(Config::parse("dhcp_servers: [router]\n").is_err());
        assert!(Config::parse("ct_watch: [https://example.com]\n").is_err());
        assert!(Config::parse("integrations:\n  pihole: { url: pi.hole }\n").is_err());
        let c = Config::parse(
            "ct_watch: [example.com]\nintegrations:\n  tailscale: true\n  adguard: { url: http://a.lan:3000, username: u }\n",
        )
        .unwrap();
        assert!(c.integrations.any());
        assert!(c.outside && c.lan && !c.rogue_dhcp);
    }

    #[test]
    fn reads_router_docker_and_ups_settings() {
        assert!(Config::parse("integrations:\n  opnsense: { url: 192.168.1.1 }\n").is_err());
        let c = Config::parse(
            "integrations:\n  unifi: { url: https://192.168.1.1, api_key: k }\n  opnsense: { url: https://fw.lan, key: a, secret: b }\n  pfsense: { url: https://pf.lan, wan: [WAN, LTE] }\n  docker: {}\n  nut: { host: nas.lan }\n",
        )
        .unwrap();
        let i = &c.integrations;
        assert_eq!(i.opnsense.as_ref().unwrap().wan, vec!["wan"]);
        assert_eq!(i.pfsense.as_ref().unwrap().wan, vec!["WAN", "LTE"]);
        assert_eq!(i.docker.as_ref().unwrap().socket, "/var/run/docker.sock");
        assert_eq!(i.nut.as_ref().unwrap().port, 3493);
        assert!(i.any());
    }

    #[test]
    fn unknown_settings_are_refused() {
        assert!(Config::parse("listne: 0.0.0.0:1\n").is_err());
    }
}
