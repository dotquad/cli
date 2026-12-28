use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

const AFTER_HELP: &str = "\
Examples:
  dotquad                     Your own IP address
  dotquad 1.1.1.1             IP lookup
  dotquad example.com         Domain report card, graded A+ to F
  dotquad AS13335             ASN lookup
  dotquad 10.0.0.0/22         Subnet calculator (CIDR)
  dotquad dns example.com     DNS records
  dotquad doctor              Is it you or them? Finds where a problem is
  dotquad speed               Speed test: download, upload and latency
  dotquad 8.8.8.8 --json      The API's JSON, for jq and scripts

Your own IP, IP lookups and the report card work without a key, within a per-minute limit.
So do doctor, speed and the probe.
Everything else needs a free key (30,000 requests a month): https://dotquad.app/signup/?ref=cli
Then run `dotquad config set-key`, or set DOTQUAD_KEY.";

/// IP lookup, DNS, WHOIS and domain checks from the Dotquad API.
#[derive(Debug, Parser)]
#[command(name = "dotquad", version, args_conflicts_with_subcommands = true, after_help = AFTER_HELP)]
pub struct Cli {
    /// An IP address, domain, ASN (AS13335), CIDR block or link. Leave it out for your own IP.
    pub query: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub global: Global,
}

#[derive(Debug, Args)]
pub struct Global {
    /// Print the API's JSON instead of a table
    #[arg(long, global = true)]
    pub json: bool,

    /// The API's address, for testing
    #[arg(long, global = true, env = "DOTQUAD_API_URL", hide = true)]
    pub api_url: Option<String>,

    /// The website's address, for links
    #[arg(long, global = true, env = "DOTQUAD_SITE_URL", hide = true)]
    pub site_url: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Your own IP address: location, network and hostname
    Me {
        /// Add the network's abuse contact from its regional registry
        #[arg(long)]
        abuse: bool,
    },
    /// IP lookup: location, network and hostname for an IPv4 or IPv6 address
    Ip {
        ip: String,
        /// Add the network's abuse contact from its regional registry
        #[arg(long)]
        abuse: bool,
    },
    /// ASN lookup: a network's owner, country and announced prefixes
    Asn {
        /// AS13335 or 13335
        asn: String,
        /// List every prefix, not just the first 20
        #[arg(long)]
        all: bool,
    },
    /// DNS records for a name, or reverse DNS (PTR record) for an IP
    Dns { query: String },
    /// Registration record for a domain, IP or ASN
    Whois {
        query: String,
        /// Add the registry's own record
        #[arg(long)]
        raw: bool,
    },
    /// DNSSEC chain of trust, checked from the root
    Dnssec { name: String },
    /// A site's HTTPS: certificate, TLS versions and security headers, graded A+ to F
    Tls { host: String },
    /// A domain's email authentication: SPF, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI
    Email {
        domain: String,
        /// More DKIM selectors to check, comma-separated
        #[arg(long, value_delimiter = ',')]
        selectors: Vec<String>,
    },
    /// Domain report card: HTTPS, email, DNS, registration and DNSSEC, graded A+ to F
    Check {
        domain: String,
        /// Exit with code 3 when the grade is lower than this: A+, A, B, C, D or F
        #[arg(long, value_name = "GRADE", value_parser = grade)]
        min_grade: Option<String>,
    },
    /// Subdomain takeover check, from DNS
    Takeover {
        domain: String,
        /// More subdomain names to check, comma-separated
        #[arg(long, value_delimiter = ',')]
        names: Vec<String>,
    },
    /// Warning signs in a web link: look-alike names, redirects, site age and certificate
    Link { url: String },
    /// Whether an IPv4 address, or a domain's mail servers, are on a blocklist
    Blacklist { query: String },
    /// Subnet calculator (CIDR): network, netmask, host range and count
    Subnet {
        /// 10.0.0.0/24, 2001:db8::/48, or an address and netmask (192.168.1.10 255.255.255.0)
        #[arg(required = true, num_args = 1..=2)]
        block: Vec<String>,
        /// List the smaller subnets of this prefix length
        #[arg(long, value_name = "PREFIX")]
        split: Option<u8>,
    },
    /// Is it you or them? Checks your router, provider, DNS and the web, and says where the
    /// problem is. Exits with code 3 when there is one
    Doctor,
    /// Speed test: download, upload, latency, and latency while the line is busy
    ///
    /// Takes about 20 seconds. On a fast line it can use over 1 GB of data. Up to 20 tests a
    /// day from one address, shared with the website.
    Speed {
        /// The speed server, for testing
        #[arg(long, env = "DOTQUAD_SPEED_URL", default_value = crate::speed::DEFAULT_SPEED, hide = true)]
        speed_url: String,
        /// How long each direction runs, for testing
        #[arg(long, env = "DOTQUAD_SPEED_MS", default_value_t = 8000, hide = true)]
        phase_ms: u64,
    },
    /// Your plan and this month's requests
    Usage,
    /// Dotquad Probe: watch this connection around the clock (guide: https://dotquad.app/apps/cli/)
    Probe {
        #[command(subcommand)]
        action: ProbeAction,
    },
    /// Set, show or remove your API key
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a shell completion script
    Completions { shell: Shell },
}

#[derive(Debug, Subcommand)]
pub enum ProbeAction {
    /// Run the probe: checks, the status page on port 9330, HTTPS for Dotquad Net on 8443, webhooks and metrics
    Run {
        /// The folder for probe.yaml and the history. Default: DOTQUAD_PROBE_DATA, or a
        /// dotquad-probe folder in your data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// Run every check once, print the results and stop. For trying the settings
        #[arg(long)]
        once: bool,
    },
    /// Report only: send this machine's CPU, memory, disks and network to another probe,
    /// joined with an invite link from Dotquad Net. No pages, no checks
    Report {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// The invite link (Reports Only access), needed the first time. Also DOTQUAD_JOIN
        #[arg(long, value_name = "LINK", env = "DOTQUAD_JOIN")]
        join: Option<String>,
        /// What this machine keeps to itself, such as -apps,-signed_in; or only what it shares,
        /// such as power,clock. Also DOTQUAD_SHARE
        #[arg(long, value_name = "PARTS", env = "DOTQUAD_SHARE")]
        share: Option<String>,
    },
    /// Show what a running probe sees
    Status {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// The probe's address, such as http://192.168.1.20:9330, for a probe elsewhere
        #[arg(long)]
        url: Option<String>,
        /// Print only what's down, and exit with code 3 when something is
        #[arg(long)]
        check: bool,
    },
    /// What happened and when, the newest last
    Events {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// The probe's address, such as http://192.168.1.20:9330, for a probe elsewhere
        #[arg(long)]
        url: Option<String>,
        /// How many to show
        #[arg(long, short = 'n', default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        /// Keep watching, and print each new event as it happens
        #[arg(long, short)]
        follow: bool,
    },
    /// Make a one-time code, and its QR code, to pair Dotquad Net with this probe
    Pair {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// Let the device change the probe's settings, once the app can
        #[arg(long)]
        admin: bool,
    },
    /// List the paired devices, or unpair one
    Devices {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// Unpair the device with this ID. It must pair again to read the probe
        #[arg(long, value_name = "ID")]
        revoke: Option<i64>,
        /// Give the device with this ID admin access: settings and pausing DNS filtering
        #[arg(long, value_name = "ID", conflicts_with_all = ["revoke", "read"])]
        admin: Option<i64>,
        /// Give the device with this ID read access only
        #[arg(long, value_name = "ID", conflicts_with = "revoke")]
        read: Option<i64>,
    },
    /// Let an AI app read the probe through MCP: it runs this command and talks to it. Off
    /// until you turn it on: `mcp: true` in probe.yaml, DOTQUAD_PROBE_MCP=true in Docker, or
    /// "AI apps can read this probe" in the probe's Settings
    Mcp {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// The probe's address, such as https://192.168.1.20:8443, for a probe elsewhere. Needs
        /// --fingerprint, and the AI app's key in DOTQUAD_MCP_KEY
        #[arg(long, requires = "fingerprint")]
        url: Option<String>,
        /// The probe's certificate fingerprint, shown with the key
        #[arg(long, value_name = "SHA-256", requires = "url")]
        fingerprint: Option<String>,
        /// Make a key for an AI app with this name, and show how to set it up
        #[arg(long, value_name = "NAME", conflicts_with = "url")]
        new_key: Option<String>,
    },
    /// Write the probe's history as JSON or CSV
    Export {
        /// The probe's folder. Default: DOTQUAD_PROBE_DATA, or a dotquad-probe folder in your
        /// data folder
        #[arg(long, value_name = "FOLDER")]
        data: Option<PathBuf>,
        /// What to write
        #[arg(long, value_enum, default_value = "events")]
        table: crate::probe::store::Table,
        #[arg(long, value_enum, default_value = "json")]
        format: ExportFormat,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Save your API key. Leave KEY out to paste it without it showing.
    SetKey { key: Option<String> },
    /// Remove the saved key
    UnsetKey,
    /// Show where the key comes from, masked
    Show,
    /// Print the config file's path
    Path,
}

/// The report card's grades, best first.
pub const GRADES: [&str; 6] = ["A+", "A", "B", "C", "D", "F"];

fn grade(s: &str) -> Result<String, String> {
    let g = s.trim().to_uppercase();
    if GRADES.contains(&g.as_str()) { Ok(g) } else { Err(format!("choose from {}", GRADES.join(", "))) }
}
