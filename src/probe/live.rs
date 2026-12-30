//! What the probe knows right now: the status page, `/api/v1/status` and `/metrics` read it.

use serde::Serialize;

use super::ping::Method;
use super::store::Summary;

#[derive(Debug, Clone, Serialize)]
pub struct Live {
    pub version: &'static str,
    pub started_at: i64,
    pub latency_method: Method,
    pub link: Link,
    pub anchors: Vec<Anchor>,
    pub public: Public,
    pub services: Vec<Service>,
    pub certificates: Vec<Certificate>,
    /// None when dynamic DNS isn't set up.
    pub ddns: Option<Vec<Record>>,
    pub usage: Option<Usage>,
    /// The machine's DNS resolvers, every 15 minutes.
    pub resolvers: Vec<Resolver>,
    /// The providers' status pages the user picked.
    pub status_pages: Vec<StatusPage>,
    /// The user's domains' report cards, daily, with a key.
    pub domains: Vec<Domain>,
    /// What the internet reaches on the public address, daily, with a key.
    pub outside: Option<Outside>,
    /// Devices on the LAN, every 5 minutes.
    pub lan: Option<Lan>,
    /// DHCP servers answering, every 15 minutes, when the check is on.
    pub dhcp: Option<Dhcp>,
    /// Certificates in Certificate Transparency logs for the watched domains.
    pub ct: Vec<CtDomain>,
    /// Tools the user runs: Tailscale, DNS filters and Uptime Kuma.
    pub integrations: Integrations,
    /// The machines: this probe's first, then those that report to it.
    pub resources: Vec<super::resources::Machine>,
    /// Checks that are off, and why.
    pub off: Vec<Off>,
}

impl Live {
    pub fn new(method: Method) -> Live {
        Live {
            version: env!("CARGO_PKG_VERSION"),
            started_at: super::now(),
            latency_method: method,
            link: Link { up: true, since: super::now() },
            anchors: Vec::new(),
            public: Public::default(),
            services: Vec::new(),
            certificates: Vec::new(),
            ddns: None,
            usage: None,
            resolvers: Vec::new(),
            status_pages: Vec::new(),
            domains: Vec::new(),
            outside: None,
            lan: None,
            dhcp: None,
            ct: Vec::new(),
            integrations: Integrations::default(),
            resources: Vec::new(),
            off: Vec::new(),
        }
    }

    pub fn anchor_mut(&mut self, name: &str) -> Option<&mut Anchor> {
        self.anchors.iter_mut().find(|a| a.name == name)
    }

    pub fn service_mut(&mut self, name: &str) -> Option<&mut Service> {
        self.services.iter_mut().find(|s| s.name == name)
    }

    pub fn set_off(&mut self, check: &str, reason: impl Into<String>) {
        let reason = reason.into();
        match self.off.iter_mut().find(|o| o.check == check) {
            Some(o) => o.reason = reason,
            None => self.off.push(Off { check: check.into(), reason }),
        }
    }

    pub fn clear_off(&mut self, check: &str) {
        self.off.retain(|o| o.check != check);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Link {
    /// Whether any internet anchor answers.
    pub up: bool,
    pub since: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Anchor {
    /// As written in the settings: "router", "1.1.1.1" or a host name.
    pub name: String,
    pub ip: Option<String>,
    /// The port used when measuring with TCP connects.
    pub tcp_port: Option<u16>,
    /// The last whole minute.
    pub last: Option<Summary>,
    /// The 24-hour median of the per-minute averages.
    pub median_ms: Option<f64>,
    pub latency_high: bool,
    pub loss_high: bool,
    /// Why it isn't measured, when it isn't.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Public {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// "AS7922 Comcast Cable Communications, LLC", from the API, when a key is set.
    pub network: Option<String>,
    pub checked_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub name: String,
    /// "https://nas.lan", "tcp nas.lan:22" or "ping 10.0.0.2".
    pub target: String,
    /// None until the first check.
    pub up: Option<bool>,
    pub rtt_ms: Option<f64>,
    /// "200", "connection refused", "no answer in 10 s".
    pub detail: Option<String>,
    pub since: Option<i64>,
    pub checked_at: Option<i64>,
    /// Where it comes from when the probe doesn't check it itself: "uptime_kuma".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Misses in a row. Below the threshold it isn't down yet, and the dashboard says it isn't
    /// answering.
    pub failures: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Certificate {
    /// "example.com" or "nas.lan:8443".
    pub host: String,
    pub expires_at: Option<i64>,
    pub days_left: Option<i64>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Whether a public certificate authority vouches for it, for this name.
    pub trusted: Option<bool>,
    pub untrusted_reason: Option<String>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Record {
    /// "home.example.com A".
    pub name: String,
    pub content: Option<String>,
    pub updated_at: Option<i64>,
    pub checked_at: Option<i64>,
    pub error: Option<String>,
    /// The Tailscale machine it follows, for a device's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<String>,
    /// The device on this network it follows, by name, for a device's name at home.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Resolver {
    pub address: String,
    /// Time to answer a name nobody has cached: the middle of a few lookups.
    pub ms: Option<f64>,
    /// Time to answer a name it has just looked up, so only the server and the way to it count.
    /// Slow here is the server or this network; slow only above is what the server asks.
    pub known_ms: Option<f64>,
    /// The middle of the last day's readings, once there are a few.
    pub usual_ms: Option<f64>,
    /// When it became slow, in Unix seconds, while it is.
    pub slow_since: Option<i64>,
    /// A public DNS server asked the same way, while this one is slow or doesn't answer.
    pub compared: Option<Compared>,
    /// Whether it returned an address for a name that doesn't exist.
    pub rewrites_missing: Option<bool>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
    /// The last day's readings, oldest first, for `usual_ms`.
    #[serde(skip)]
    pub readings: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Compared {
    pub address: String,
    /// Nothing when it didn't answer either.
    pub ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StatusPage {
    /// "github", or the page's host.
    pub id: String,
    pub name: String,
    pub url: String,
    /// "none", "minor", "major" or "critical".
    pub indicator: Option<String>,
    /// The page's own words: "All Systems Operational".
    pub description: Option<String>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Domain {
    pub domain: String,
    /// "A+" to "F", from `/v1/check`.
    pub grade: Option<String>,
    pub score: Option<i64>,
    pub problems: Option<i64>,
    /// The first IPv4 address the name points to, to compare with the public IP.
    pub points_to: Option<String>,
    pub sections: Vec<DomainSection>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DomainSection {
    pub title: String,
    pub grade: Option<String>,
    pub summary: String,
    /// What to fix, the most important first.
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Finding {
    /// "fail" or "warn".
    pub level: String,
    pub title: String,
    /// Why it matters and how to fix it, in the report's own words.
    pub detail: Option<String>,
    /// What it takes off the section's score.
    pub points: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub plan: String,
    pub requests_used: u64,
    pub requests_quota: u64,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Off {
    pub check: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Outside {
    pub ip: Option<String>,
    /// Open ports, with Dotquad's note on each.
    pub open: Vec<OpenPort>,
    /// This probe's own ports that answer from the internet. They never should.
    pub exposed: Vec<u16>,
    /// Ports checked in all.
    pub checked: usize,
    /// The address is a cloud provider's: likely a VPN, so this checked the VPN's server.
    pub hosting: bool,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
    /// "high", "medium" or "low".
    pub risk: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Lan {
    /// "192.168.1.0/24".
    pub subnet: String,
    pub devices: Vec<LanDevice>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct LanDevice {
    pub ip: String,
    /// "aa:bb:cc:dd:ee:ff".
    pub mac: String,
    /// From Bonjour or reverse DNS.
    pub name: Option<String>,
    /// From the IEEE's list.
    pub vendor: Option<String>,
    /// A locally administered address, as phones and laptops use for privacy on Wi-Fi.
    pub private_mac: bool,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Dhcp {
    pub servers: Vec<DhcpServer>,
    /// The servers that are the user's: from the settings, or the first one seen.
    pub trusted: Vec<String>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct DhcpServer {
    /// The server identifier it gave.
    pub server: String,
    /// The address it offered.
    pub offered: Option<String>,
    pub router: Option<String>,
    pub dns: Vec<String>,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CtDomain {
    pub domain: String,
    /// The newest certificates seen, newest first, at most 10.
    pub recent: Vec<CtCertificate>,
    /// Seen since the watch began.
    pub seen: u64,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct CtCertificate {
    pub id: String,
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// The issuer is one listed in ct_issuers, or none are listed.
    pub expected: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Integrations {
    pub tailscale: Option<Tailscale>,
    /// Pi-hole and AdGuard Home.
    pub dns_filters: Vec<DnsFilter>,
    pub uptime_kuma: Option<UptimeKuma>,
    /// UniFi, OPNsense and pfSense.
    pub routers: Vec<Router>,
    pub docker: Option<Docker>,
    pub nut: Option<Nut>,
    /// Plex and Jellyfin.
    pub media: Vec<MediaServer>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct MediaServer {
    /// "plex" or "jellyfin".
    pub id: String,
    /// The server's own name, or Plex or Jellyfin.
    pub name: String,
    pub url: String,
    pub version: Option<String>,
    /// It answered.
    pub up: bool,
    pub error: Option<String>,
    pub streams: Vec<Stream>,
    /// Plex: reachable from outside the home. None when it's off, or Plex can't tell yet.
    pub remote_access: Option<bool>,
    pub remote_error: Option<String>,
    /// Jellyfin: an update is waiting.
    pub update_available: bool,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Stream {
    pub user: String,
    /// What's playing, such as "Severance · S2 E4".
    pub title: String,
    /// The device it plays on.
    pub player: String,
    /// "playing", "paused" or "buffering".
    pub state: String,
    /// Converted on the fly, which works the server hard. Otherwise played as it is.
    pub transcode: bool,
    pub bandwidth_kbps: Option<u64>,
    /// Watching from outside the home.
    pub away: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Router {
    /// "unifi", "opnsense" or "pfsense".
    pub id: String,
    pub name: String,
    pub url: String,
    /// The router's gateways, its internet lines. None from UniFi, whose API doesn't say.
    pub gateways: Vec<Gateway>,
    /// A gateway is down while another carries the traffic.
    pub failover: bool,
    /// The WAN's rates, in bits a second.
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    pub clients: Option<u64>,
    /// UniFi: its devices, and the names of those that dropped off.
    pub devices: Option<u64>,
    pub devices_offline: Vec<String>,
    /// Why the internet traffic isn't known, when the rest is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_note: Option<String>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Gateway {
    pub name: String,
    pub address: Option<String>,
    pub up: Option<bool>,
    /// "online", "degraded", "down" or "unknown".
    pub state: String,
    /// The router's own words: "Packetloss", "highdelay".
    pub detail: Option<String>,
    pub rtt_ms: Option<f64>,
    /// 0 to 1.
    pub loss: Option<f64>,
    /// When `up` last changed, as Unix seconds.
    pub since: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Docker {
    pub containers: Vec<Container>,
    /// The host's name, processors and memory, from Docker's `/info`. A socket proxy shares
    /// them with INFO=1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total: Option<u64>,
    /// Whether CPU and memory are read for each container: with a key on a paid plan.
    pub resources: bool,
    pub error: Option<String>,
    /// The command that sets up the helper, while a probe in Dotquad Net still needs it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<&'static str>,
    pub checked_at: Option<i64>,
    /// Docker has answered since the probe started, so it was set up.
    #[serde(skip)]
    pub answered: bool,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Container {
    pub name: String,
    pub image: String,
    /// Docker's: "running", "exited", "restarting".
    pub state: String,
    /// "healthy", "unhealthy" or "starting", when it has a health check.
    pub health: Option<String>,
    /// Docker's own line: "Up 2 hours (healthy)".
    pub status: String,
    /// Unhealthy, restarting, or stopped with an error.
    pub problem: bool,
    pub since: Option<i64>,
    /// Docker's ID, to ask for its numbers.
    #[serde(skip)]
    pub id: String,
    /// Its share of the host's processors over the last minute, 0 to 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    /// Memory in use, in bytes, without the file cache, and its limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<u64>,
    /// Network traffic, bytes a second over the last minute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Nut {
    pub host: String,
    pub ups: Vec<Ups>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Ups {
    pub name: String,
    pub model: Option<String>,
    /// NUT's flags: "OL", "OB DISCHRG", "OB LB".
    pub status: String,
    pub on_battery: bool,
    pub low_battery: bool,
    pub replace_battery: bool,
    /// 0 to 1.
    pub charge: Option<f64>,
    pub load: Option<f64>,
    pub runtime_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Tailscale {
    /// "Running", "Stopped", "NeedsLogin".
    pub state: Option<String>,
    pub tailnet: Option<String>,
    /// This machine on the tailnet.
    pub host: Option<String>,
    pub ip: Option<String>,
    pub exit_node: Option<String>,
    pub peers: Vec<TailscalePeer>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct TailscalePeer {
    pub name: String,
    pub ip: Option<String>,
    pub os: Option<String>,
    pub online: bool,
    /// Reached straight, not through a relay.
    pub direct: bool,
    /// The relay's region code, when relayed: "nyc".
    pub relay: Option<String>,
    pub exit_node: bool,
    /// One echo from the probe.
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DnsFilter {
    /// "pihole" or "adguard".
    pub id: String,
    pub name: String,
    pub url: String,
    pub blocking: Option<bool>,
    /// When a pause ends, as Unix seconds.
    pub paused_until: Option<i64>,
    pub queries: Option<u64>,
    pub blocked: Option<u64>,
    pub blocked_share: Option<f64>,
    pub top_clients: Vec<TopClient>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct TopClient {
    pub client: String,
    pub queries: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct UptimeKuma {
    pub url: String,
    pub monitors: usize,
    pub down: usize,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
}
