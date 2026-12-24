//! What the probe is called: on its pages, in Bonjour and in Dotquad Net.
//!
//! `name` in probe.yaml (or `DOTQUAD_PROBE_NAME`) when it's set. Otherwise the best name the
//! probe can find for the machine it runs on: the host's name from Docker, its name on the
//! tailnet, then its own host name. In a container that last one is the container's ID, which
//! means nothing to anyone, so it's skipped.

use std::sync::RwLock;

use super::config::Config;
use super::live::Live;

static NAME: RwLock<String> = RwLock::new(String::new());

/// A name the probe found, and where from, for the settings page.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub name: String,
    pub from: &'static str,
}

/// The name now.
pub fn current() -> String {
    let n = NAME.read().unwrap();
    if n.is_empty() { machine().unwrap_or_else(|| FALLBACK.into()) } else { n.clone() }
}

const FALLBACK: &str = "Dotquad Probe";

/// Works the name out again, after the checks have learned something about the machine.
pub fn refresh(cfg: &Config, live: &Live) {
    let name = pick(cfg, &found(live));
    let mut n = NAME.write().unwrap();
    if *n != name {
        *n = name;
    }
}

/// The name to use: the setting, or the first name found.
pub fn pick(cfg: &Config, found: &[Found]) -> String {
    cfg.name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(String::from)
        .or_else(|| found.first().map(|f| f.name.clone()))
        .unwrap_or_else(|| FALLBACK.into())
}

/// The name without the checks' help, for commands run beside the probe.
pub fn offline(cfg: &Config) -> String {
    let machine: Vec<Found> =
        machine().map(|name| Found { name, from: "This machine's host name" }).into_iter().collect();
    pick(cfg, &machine)
}

/// Every name the probe knows for its machine, best first.
pub fn found(live: &Live) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut add = |name: Option<&str>, from: &'static str| {
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty() && !container_id(n))
            && !out.iter().any(|f| f.name.eq_ignore_ascii_case(n))
        {
            out.push(Found { name: n.to_string(), from });
        }
    };
    add(live.integrations.docker.as_ref().and_then(|d| d.host.as_deref()), "The host's name, from Docker");
    add(live.integrations.tailscale.as_ref().and_then(|t| t.host.as_deref()), "Its name on Tailscale");
    add(machine().as_deref(), "This machine's host name");
    out
}

/// The machine's own host name, unless it's a container's ID.
pub fn machine() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .map(|h| h.trim_end_matches(".local").to_string())
        .filter(|h| !h.is_empty() && !container_id(h))
}

/// Docker names a container by the start of its ID: 12 hex digits, or all 64.
fn container_id(name: &str) -> bool {
    matches!(name.len(), 12 | 64) && name.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_a_containers_id_and_prefers_the_hosts_name() {
        assert!(container_id("3f2a9c1b7d4e"));
        assert!(!container_id("ugreen-nas"));
        assert!(!container_id("DEADBEEF1234"));
        let mut live = Live::new(super::super::ping::Method::Tcp);
        live.integrations.tailscale =
            Some(super::super::live::Tailscale { host: Some("nas".into()), ..Default::default() });
        live.integrations.docker =
            Some(super::super::live::Docker { host: Some("DXP4800PLUS-8A2C".into()), ..Default::default() });
        let f = found(&live);
        assert_eq!(f[0], Found { name: "DXP4800PLUS-8A2C".into(), from: "The host's name, from Docker" });
        assert_eq!(f[1].name, "nas");
        let mut cfg = Config::default();
        assert_eq!(pick(&cfg, &f), "DXP4800PLUS-8A2C");
        cfg.name = Some("  UGREEN NAS ".into());
        assert_eq!(pick(&cfg, &f), "UGREEN NAS");
        cfg.name = Some(" ".into());
        assert_eq!(pick(&cfg, &[]), "Dotquad Probe");
    }
}
