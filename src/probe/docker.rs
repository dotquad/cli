//! Docker: the containers on the probe's host and their health, read every minute. Off by
//! default, since it needs the Docker socket, which gives full control of the host. A read-only
//! socket proxy (such as tecnativa/docker-socket-proxy with CONTAINERS=1) is the better way in:
//! give its address as `url`. Dotquad Net's sandbox can't open the socket at all, so a probe there
//! looks for that proxy on its own machine, at [`HELPER`], and hands out the command that runs it.
//!
//! A container is a problem when its health check fails, it keeps restarting, or it stopped
//! with an error. One stopped cleanly isn't. `container_down` and `container_up` follow the
//! change from a known state.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::config::Docker;
use super::events::Event;
use super::place::Place;
use super::{Probe, live, now};

/// Where a probe in Dotquad Net looks for Docker when no address is set.
pub const HELPER: &str = "http://127.0.0.1:2375";

/// Runs the read-only proxy [`HELPER`] expects. It answers only this machine. Dotquad Net shows
/// the same command, from its own copy.
pub const HELPER_COMMAND: &str = "docker run -d --name dotquad-docker-proxy --restart unless-stopped -p 127.0.0.1:2375:2375 -v /var/run/docker.sock:/var/run/docker.sock:ro -e CONTAINERS=1 -e INFO=1 tecnativa/docker-socket-proxy";

/// Whether this probe reads Docker through the helper: in Dotquad Net, with nothing else chosen.
fn uses_helper(cfg: &Docker, place: Place) -> bool {
    place == Place::Net && cfg.url.is_none() && cfg.socket == Docker::default().socket
}

/// The address to read, or nothing for the socket.
fn address(cfg: &Docker, place: Place) -> Option<&str> {
    if uses_helper(cfg, place) { Some(HELPER) } else { cfg.url.as_deref() }
}

/// Why Docker couldn't be read.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// Nothing answers at the address.
    Silent,
    /// The proxy or Docker answered with this HTTP status.
    Status(u16),
    Other(String),
}

/// What to tell someone, and whether they still have the helper to set up. `answered` is whether
/// Docker has answered this probe before.
fn explain(cfg: &Docker, place: Place, answered: bool, why: &Failure) -> (String, bool) {
    let helper = uses_helper(cfg, place);
    let Some(url) = address(cfg, place) else {
        let e = match why {
            Failure::Other(e) => e.clone(),
            Failure::Status(s) => format!("it answered {s}"),
            Failure::Silent => "it isn't answering".into(),
        };
        return (
            format!(
                "Couldn't read Docker ({e}). With a socket proxy, give its address in Settings › Integrations › Docker, such as http://dotquad-docker-proxy:2375. Or mount the socket read-only: -v /var/run/docker.sock:/var/run/docker.sock:ro"
            ),
            false,
        );
    };
    match why {
        Failure::Silent if helper && !answered => (
            "Docker needs a small helper before the probe can see your containers. If you've already set it up, check that Docker is running.".into(),
            true,
        ),
        Failure::Silent if helper => {
            ("Docker stopped answering. Check that Docker is running on the probe's computer.".into(), false)
        }
        Failure::Silent => (
            format!("Nothing answers at {url}. Check that Docker and its proxy are running, and that the address is right."),
            false,
        ),
        Failure::Status(403) => (
            format!("The proxy at {url} doesn't share containers. Run it with CONTAINERS=1."),
            false,
        ),
        Failure::Status(502..=504) => {
            ("The proxy is running, but Docker isn't answering it. Restart Docker.".into(), false)
        }
        Failure::Status(s) => (format!("{url} answered {s}. Check that it's Docker's address."), false),
        Failure::Other(e) => (format!("Couldn't read Docker at {url}: {e}"), false),
    }
}

/// Docker's containers, or why not, in words for the settings page's Test.
pub fn containers(p: &Probe, cfg: &Docker) -> Result<Value, String> {
    get(p, cfg, LIST).map_err(|e| explain(cfg, super::place::here(), false, &e).0)
}

const LIST: &str = "/containers/json?all=true";

pub fn check(p: &Probe, cfg: &Docker) -> live::Docker {
    let at = now();
    let before = p.live.lock().unwrap().integrations.docker.clone();
    let answered = before.as_ref().is_some_and(|b| b.answered);
    let mut d = match get(p, cfg, LIST) {
        Ok(v) => {
            live::Docker { containers: read(&v), checked_at: Some(at), answered: true, ..Default::default() }
        }
        Err(e) => {
            let (error, setup) = explain(cfg, super::place::here(), answered, &e);
            live::Docker {
                error: Some(error),
                setup: setup.then_some(HELPER_COMMAND),
                checked_at: Some(at),
                answered,
                ..Default::default()
            }
        }
    };
    if d.error.is_none() {
        // A socket proxy without INFO=1 refuses this; the host's name is then found elsewhere.
        if let Ok(info) = get(p, cfg, "/info") {
            d.host = info.get("Name").and_then(Value::as_str).map(String::from).filter(|n| !n.is_empty());
            d.cpus = info.get("NCPU").and_then(Value::as_u64).map(|n| n as u32);
            d.memory_total = info.get("MemTotal").and_then(Value::as_u64);
        }
        d.resources = super::settings_page::paid(p).is_ok();
        if d.resources {
            resources(p, cfg, &mut d.containers, at);
        }
    }
    if let Some(b) = &before {
        for c in &mut d.containers {
            if let Some(o) = b.containers.iter().find(|o| o.name == c.name) {
                c.since = if o.problem == c.problem { o.since } else { Some(at) };
            }
        }
        for e in changes(b, &d) {
            p.emit(e);
        }
    }
    d
}

pub(super) fn get(p: &Probe, cfg: &Docker, path: &str) -> Result<Value, Failure> {
    let Some(url) = address(cfg, super::place::here()) else {
        return super::integrations::unix_get(&cfg.socket, "docker", path).map_err(Failure::Other);
    };
    let mut res =
        p.http.get(&format!("{}{path}", url.trim_end_matches('/'))).call().map_err(|e| match e {
            ureq::Error::StatusCode(s) => Failure::Status(s),
            ureq::Error::Io(_) | ureq::Error::ConnectionFailed | ureq::Error::Timeout(_) => Failure::Silent,
            e => Failure::Other(e.to_string()),
        })?;
    let text = res.body_mut().read_to_string().unwrap_or_default();
    serde_json::from_str(&text).map_err(|_| Failure::Other("it didn't send JSON".into()))
}

/// The counters from one reading, kept to work out the next minute's rates.
#[derive(Clone, Copy)]
struct Reading {
    at: i64,
    cpu: u64,
    system: u64,
    rx: u64,
    tx: u64,
}

static READINGS: Mutex<Option<HashMap<String, Reading>>> = Mutex::new(None);

/// CPU, memory and network for each running container, from one reading of its stats.
fn resources(p: &Probe, cfg: &Docker, containers: &mut [live::Container], at: i64) {
    let mut kept = READINGS.lock().unwrap();
    let before = kept.take().unwrap_or_default();
    let mut now_ = HashMap::new();
    for c in containers.iter_mut().filter(|c| c.state == "running" && !c.id.is_empty()) {
        // one-shot answers at once, instead of waiting a second for a second reading.
        let Ok(v) = get(p, cfg, &format!("/containers/{}/stats?stream=false&one-shot=true", c.id)) else {
            continue;
        };
        let r = stats(&v, at);
        apply(c, &v, r, before.get(&c.id).copied());
        if let Some(r) = r {
            now_.insert(c.id.clone(), r);
        }
    }
    *kept = Some(now_);
}

fn stats(v: &Value, at: i64) -> Option<Reading> {
    let n = |path: &str| v.pointer(path).and_then(Value::as_u64);
    let (mut rx, mut tx) = (0, 0);
    for net in v.get("networks").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
        rx += net.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0);
        tx += net.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0);
    }
    Some(Reading {
        at,
        cpu: n("/cpu_stats/cpu_usage/total_usage")?,
        system: n("/cpu_stats/system_cpu_usage").unwrap_or(0),
        rx,
        tx,
    })
}

/// Fills in a container's numbers from its stats and the reading before.
fn apply(c: &mut live::Container, v: &Value, now_: Option<Reading>, before: Option<Reading>) {
    let n = |path: &str| v.pointer(path).and_then(Value::as_u64);
    if let Some(usage) = n("/memory_stats/usage") {
        // The file cache can be dropped at any time, so it isn't counted, as `docker stats` does.
        let cache =
            n("/memory_stats/stats/inactive_file").or_else(|| n("/memory_stats/stats/total_inactive_file"));
        c.memory = Some(usage.saturating_sub(cache.unwrap_or(0)));
        c.memory_limit = n("/memory_stats/limit");
    }
    if let (Some(a), Some(b)) = (now_, before) {
        let system = a.system.saturating_sub(b.system);
        if system > 0 && a.cpu >= b.cpu {
            c.cpu = Some(((a.cpu - b.cpu) as f64 / system as f64).clamp(0.0, 1.0));
        }
        let secs = (a.at - b.at) as f64;
        if secs > 0.0 && a.rx >= b.rx && a.tx >= b.tx {
            c.rx_bps = Some((a.rx - b.rx) as f64 / secs);
            c.tx_bps = Some((a.tx - b.tx) as f64 / secs);
        }
    }
}

/// `/containers/json?all=true`: names, images, states and the health in the status text.
pub fn read(v: &Value) -> Vec<live::Container> {
    let mut out: Vec<live::Container> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let name = c
                .get("Names")
                .and_then(Value::as_array)
                .and_then(|n| n.first())
                .and_then(Value::as_str)?
                .trim_start_matches('/')
                .to_string();
            let state = c.get("State").and_then(Value::as_str).unwrap_or("").to_string();
            let status = c.get("Status").and_then(Value::as_str).unwrap_or("").to_string();
            let health = if status.contains("(unhealthy)") {
                Some("unhealthy")
            } else if status.contains("(healthy)") {
                Some("healthy")
            } else if status.contains("(health: starting)") {
                Some("starting")
            } else {
                None
            };
            let crashed = state == "exited" && !status.starts_with("Exited (0)");
            let problem =
                health == Some("unhealthy") || crashed || matches!(state.as_str(), "restarting" | "dead");
            Some(live::Container {
                name,
                image: c.get("Image").and_then(Value::as_str).unwrap_or("").to_string(),
                state,
                health: health.map(String::from),
                status,
                problem,
                since: None,
                id: c.get("Id").and_then(Value::as_str).unwrap_or("").to_string(),
                ..Default::default()
            })
        })
        .collect();
    out.sort_by(|a, b| b.problem.cmp(&a.problem).then(a.name.cmp(&b.name)));
    out
}

pub fn changes(before: &live::Docker, now_: &live::Docker) -> Vec<Event> {
    if before.error.is_some() || now_.error.is_some() {
        return Vec::new();
    }
    let mut events = Vec::new();
    for c in &now_.containers {
        let Some(o) = before.containers.iter().find(|o| o.name == c.name) else { continue };
        if c.problem && !o.problem {
            let why = match (c.health.as_deref(), c.state.as_str()) {
                (Some("unhealthy"), _) => "its health check is failing".to_string(),
                (_, "restarting") => "it keeps restarting".to_string(),
                _ => format!("it stopped: {}", c.status),
            };
            events.push(
                Event::new("container_down", &c.name, format!("Container {} is in trouble: {why}.", c.name))
                    .with(json!({ "state": c.state, "health": c.health, "image": c.image })),
            );
        } else if !c.problem && o.problem {
            events.push(
                Event::new("container_up", &c.name, format!("Container {} is running again.", c.name))
                    .with(json!({ "state": c.state, "health": c.health })),
            );
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_containers_and_their_health() {
        let v = json!([
            { "Names": ["/jellyfin"], "Image": "jellyfin/jellyfin", "State": "running", "Status": "Up 2 hours (healthy)" },
            { "Names": ["/db"], "Image": "postgres:17", "State": "running", "Status": "Up 5 minutes (unhealthy)" },
            { "Names": ["/backup"], "Image": "restic", "State": "exited", "Status": "Exited (0) 3 hours ago" },
            { "Names": ["/app"], "Image": "app", "State": "exited", "Status": "Exited (137) 1 minute ago" }
        ]);
        let c = read(&v);
        let problems: Vec<_> = c.iter().filter(|c| c.problem).map(|c| c.name.as_str()).collect();
        assert_eq!(problems, vec!["app", "db"]);
        assert_eq!(c.iter().find(|c| c.name == "jellyfin").unwrap().health.as_deref(), Some("healthy"));
        assert!(!c.iter().find(|c| c.name == "backup").unwrap().problem);
    }

    #[test]
    fn works_out_cpu_memory_and_network_from_two_readings() {
        let reading = |cpu: u64, system: u64, rx: u64| {
            json!({
                "cpu_stats": { "cpu_usage": { "total_usage": cpu }, "system_cpu_usage": system },
                "memory_stats": { "usage": 600_000_000u64, "limit": 2_000_000_000u64, "stats": { "inactive_file": 100_000_000u64 } },
                "networks": { "eth0": { "rx_bytes": rx, "tx_bytes": rx / 10 } }
            })
        };
        let (one, two) = (reading(1_000, 100_000, 6_000), reading(26_000, 200_000, 66_000));
        let mut c = live::Container::default();
        apply(&mut c, &one, stats(&one, 0), None);
        assert_eq!(c.cpu, None, "one reading isn't enough for a rate");
        assert_eq!(c.memory, Some(500_000_000));
        apply(&mut c, &two, stats(&two, 60), stats(&one, 0));
        assert_eq!(c.cpu, Some(0.25));
        assert_eq!(c.rx_bps, Some(1_000.0));
        assert_eq!(c.tx_bps, Some(100.0));
        assert_eq!(c.memory_limit, Some(2_000_000_000));
    }

    #[test]
    fn a_probe_in_net_looks_for_the_helper_unless_told_otherwise() {
        let none = Docker::default();
        assert_eq!(address(&none, Place::Net), Some(HELPER));
        assert_eq!(address(&none, Place::Docker), None, "elsewhere, the socket");
        assert_eq!(address(&none, Place::Plain), None);
        let own = Docker { url: Some("http://nas:2375".into()), ..Default::default() };
        assert_eq!(address(&own, Place::Net), Some("http://nas:2375"));
        let socket = Docker { socket: "/run/user/501/docker.sock".into(), url: None };
        assert_eq!(address(&socket, Place::Net), None);
        assert!(HELPER_COMMAND.contains("-p 127.0.0.1:2375:2375"), "only this machine can reach it");
    }

    #[test]
    fn says_which_problem_it_is() {
        let none = Docker::default();
        let say = |cfg: &Docker, answered, why| explain(cfg, Place::Net, answered, &why);
        let (text, setup) = say(&none, false, Failure::Silent);
        assert!(setup && text.contains("helper"));
        let (text, setup) = say(&none, true, Failure::Silent);
        assert!(!setup && text.contains("stopped answering"), "it was set up: {text}");
        let (text, setup) = say(&none, false, Failure::Status(503));
        assert!(!setup && text.contains("Restart Docker"));
        let own = Docker { url: Some("http://nas:2375".into()), ..Default::default() };
        let (text, setup) = say(&own, false, Failure::Silent);
        assert!(!setup && text.contains("http://nas:2375"));
        assert!(say(&own, false, Failure::Status(403)).0.contains("CONTAINERS=1"));
        let (text, setup) = explain(&none, Place::Docker, false, &Failure::Other("no such file".into()));
        assert!(!setup && text.contains("mount the socket"));
    }

    #[test]
    fn raises_container_events() {
        let one = |problem: bool, health: Option<&str>| live::Docker {
            containers: vec![live::Container {
                name: "db".into(),
                state: "running".into(),
                health: health.map(String::from),
                problem,
                ..Default::default()
            }],
            ..Default::default()
        };
        let e = changes(&one(false, Some("healthy")), &one(true, Some("unhealthy")));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "container_down");
        assert!(e[0].message.contains("health check"));
        assert_eq!(changes(&one(true, None), &one(false, None))[0].kind, "container_up");
    }
}
