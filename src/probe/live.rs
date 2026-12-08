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
    #[serde(skip)]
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
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Resolver {
    pub address: String,
    /// Time to answer a name nobody has cached.
    pub ms: Option<f64>,
    /// Whether it returned an address for a name that doesn't exist.
    pub rewrites_missing: Option<bool>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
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
