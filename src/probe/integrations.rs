//! Integrations: tools the user already runs, read every minute, and Tailscale again as soon as it
//! connects or disconnects. Reads only, except pausing a
//! DNS filter, which a device paired with an admin code asks for (`pause`), and which goes in
//! the timeline as an event.
//!
//! - **Tailscale:** the local API through tailscaled's socket or, on a Mac, the app's port. Peers, whether each is reached
//!   directly or through a relay, the exit node, and one echo to each online peer.
//! - **Pi-hole 6 and AdGuard Home:** whether blocking is on, queries, the blocked share and the
//!   top clients.
//! - **Uptime Kuma:** its monitors, from its Prometheus metrics, join the probe's services, with
//!   the same `service_down` and `service_up` events.
//! - **Routers, Docker, NUT, Plex and Jellyfin:** in `routers`, `docker`, `ups` and `media`.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::config::{Adguard, Pihole};
use super::events::Event;
use super::place::{self, Place};
use super::{Probe, live, now, ping};

/// Peers echoed, at most, each round.
const ECHO_PEERS: usize = 25;

/// Pi-hole session IDs by URL, reused until they stop working: Pi-hole allows few sessions.
static PIHOLE_SIDS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

/// Every integration but Tailscale, which has its own watch: a slow one here can't hold it up.
pub fn check(p: &Probe) {
    let i = &p.cfg.integrations;
    let mut filters = Vec::new();
    if let Some(ph) = &i.pihole {
        filters.push(pihole(p, ph));
    }
    if let Some(ag) = &i.adguard {
        filters.push(adguard(p, ag));
    }
    if i.uptime_kuma.is_some() {
        uptime_kuma(p);
    }
    let routers = super::routers::check(p);
    let docker = i.docker.as_ref().map(|d| super::docker::check(p, d));
    let nut = i.nut.as_ref().map(|n| super::ups::check(p, n));
    let media = super::media::check(p);
    let mut l = p.live.lock().unwrap();
    l.integrations.dns_filters = filters;
    l.integrations.routers = routers;
    l.integrations.docker = docker;
    l.integrations.nut = nut;
    l.integrations.media = media;
    super::naming::refresh(&p.cfg, &l);
}

// ---------------------------------------------------------------- Tailscale

/// How often Tailscale is asked only for its state, which takes it under a millisecond.
const LOOK: Duration = Duration::from_secs(5);
/// Whole readings after a change, `SETTLE_EVERY` apart: machines come online, and paths go from a
/// relay to direct, in the first minute.
const SETTLE: u32 = 6;
const SETTLE_EVERY: Duration = Duration::from_secs(10);

/// Reads Tailscale whole every minute, and at once when it connects or disconnects.
pub fn watch_tailscale(p: &Probe) {
    let mut settling = 0;
    loop {
        let state = check_tailscale(p);
        let every = if settling > 0 { SETTLE_EVERY } else { Duration::from_secs(60) };
        settling = if wait_for_change(p, &state, every, LOOK) { SETTLE } else { settling.saturating_sub(1) };
    }
}

/// Reads Tailscale into the live status. Its state, or `None` when it can't be read.
pub fn check_tailscale(p: &Probe) -> Option<String> {
    let t = tailscale(p);
    let state = if t.error.is_none() { t.state.clone() } else { None };
    let mut l = p.live.lock().unwrap();
    l.integrations.tailscale = Some(t);
    super::naming::refresh(&p.cfg, &l);
    state
}

/// Waits up to `every`, looking each `look`: true as soon as Tailscale's state isn't `state`.
fn wait_for_change(p: &Probe, state: &Option<String>, every: Duration, look: Duration) -> bool {
    let began = Instant::now();
    while began.elapsed() < every {
        std::thread::sleep(look);
        let now = tailscale_status(&p.cfg.endpoints.tailscale_socket, STATE)
            .ok()
            .and_then(|v| v.get("BackendState").and_then(Value::as_str).map(String::from));
        if now != *state {
            return true;
        }
    }
    false
}

pub(super) fn tailscale(p: &Probe) -> live::Tailscale {
    let at = now();
    let socket = &p.cfg.endpoints.tailscale_socket;
    let place = place::here();
    let app = tailscale_app();
    match tailscale_status(socket, STATUS) {
        Ok(v) => {
            let mut t = read_tailscale(&v);
            t.checked_at = Some(at);
            // One echo to each online peer, at once.
            std::thread::scope(|s| {
                let handles: Vec<_> = t
                    .peers
                    .iter()
                    .enumerate()
                    .filter(|(_, peer)| peer.online)
                    .take(ECHO_PEERS)
                    .filter_map(|(i, peer)| {
                        let ip = peer.ip.as_ref()?.parse().ok()?;
                        Some(s.spawn(move || (i, ping::once(p.method, ip, 443))))
                    })
                    .collect();
                for h in handles {
                    if let Ok((i, rtt)) = h.join() {
                        t.peers[i].rtt_ms = rtt;
                    }
                }
            });
            t
        }
        Err(e) => live::Tailscale {
            // Off, as it says itself while it can still answer.
            state: (e == OFF && app == Some(MacApp::Direct)).then(|| "Stopped".into()),
            error: Some(tailscale_problem(&e, place, app)),
            checked_at: Some(at),
            ..Default::default()
        },
    }
}

const STATUS: &str = "/localapi/v0/status";
/// The same without the other machines.
const STATE: &str = "/localapi/v0/status?peers=false";
const TAILSCALE_HOST: &str = "local-tailscaled.sock";

/// Tailscale's status, from wherever it answers on this machine: tailscaled's socket or, on a
/// Mac, the Tailscale app's port.
fn tailscale_status(socket: &str, path: &str) -> Result<Value, String> {
    let linux = unix_get(socket, TAILSCALE_HOST, path);
    if linux.is_ok() || !cfg!(target_os = "macos") {
        return linux;
    }
    // Tailscale from Homebrew keeps its socket here.
    unix_get("/var/run/tailscaled.socket", TAILSCALE_HOST, path)
        .or_else(|_| mac_app_get(Path::new("/Library/Tailscale"), path))
}

/// The Tailscale app on a Mac.
#[derive(Clone, Copy, PartialEq, Debug)]
enum MacApp {
    /// From tailscale.com: other apps can read it.
    Direct,
    /// From the App Store: they can't.
    AppStore,
}

/// The Tailscale app on this Mac, if any.
fn tailscale_app() -> Option<MacApp> {
    cfg!(target_os = "macos").then(|| mac_app(Path::new("/Applications/Tailscale.app"))).flatten()
}

/// Which Tailscale is at `app`. The App Store leaves its receipt in the apps it installs.
fn mac_app(app: &Path) -> Option<MacApp> {
    if !app.exists() {
        return None;
    }
    Some(if app.join("Contents/_MASReceipt").exists() { MacApp::AppStore } else { MacApp::Direct })
}

/// The Tailscale app on a Mac is there but off.
const OFF: &str = "it's off";

/// A GET to the Tailscale app on a Mac. It listens on a port of this machine only, and keeps the
/// port and a key in `dir`. The key only for reading comes first; an older Tailscale has just
/// the one its own command line uses. Off, it stops listening but leaves the old port behind; one
/// that hasn't connected yet has no port.
fn mac_app_get(dir: &Path, path: &str) -> Result<Value, String> {
    let off = |e: std::io::Error, kind| if e.kind() == kind { OFF.to_string() } else { e.to_string() };
    let port = std::fs::read_link(dir.join("ipnport")).map_err(|e| off(e, ErrorKind::NotFound))?;
    let port: u16 = port.to_str().and_then(|p| p.parse().ok()).ok_or("it gives no port")?;
    let key = std::fs::read_to_string(dir.join(format!("sameuserproof-ro-{port}")))
        .or_else(|_| std::fs::read_to_string(dir.join(format!("sameuserproof-{port}"))))
        .map_err(|e| e.to_string())?;
    let s = std::net::TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| off(e, ErrorKind::ConnectionRefused))?;
    s.set_read_timeout(Some(ANSWER)).map_err(|e| e.to_string())?;
    let auth = format!("Authorization: Basic {}\r\n", base64(format!(":{}", key.trim()).as_bytes()));
    http_get(s, TAILSCALE_HOST, path, &auth)
}

/// What to tell someone when Tailscale can't be read. `app`: the Mac app installed.
fn tailscale_problem(e: &str, place: Place, app: Option<MacApp>) -> String {
    if place == Place::Docker {
        return format!(
            "Couldn't read Tailscale ({e}). Mount its socket into the container: -v /var/run/tailscale:/var/run/tailscale"
        );
    }
    match app {
        Some(MacApp::AppStore) => {
            return "The probe can't read the App Store version of Tailscale. Install the one from tailscale.com on the probe's computer instead.".into();
        }
        Some(MacApp::Direct) if e == OFF => return "Tailscale is off on the probe's computer.".into(),
        Some(MacApp::Direct) => return format!("Tailscale isn't answering on the probe's computer ({e})."),
        None => {}
    }
    if place == Place::Net {
        return "Couldn't find the Tailscale app on the probe's computer. Dotquad Net reads the one from tailscale.com, not Tailscale from Homebrew.".into();
    }
    if e == OFF {
        return "Couldn't find Tailscale on the probe's computer.".into();
    }
    format!("Couldn't read Tailscale on the probe's computer ({e}).")
}

/// tailscaled's `/localapi/v0/status`.
pub fn read_tailscale(v: &Value) -> live::Tailscale {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    let first_v4 = |v: &Value| {
        v.get("TailscaleIPs")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().filter_map(Value::as_str).find(|ip| ip.contains('.')).map(String::from))
    };
    let name = |peer: &Value| {
        s(peer, "DNSName")
            .and_then(|d| d.split('.').next().map(String::from))
            .or_else(|| s(peer, "HostName"))
            .unwrap_or_else(|| "?".into())
    };
    let mut peers: Vec<live::TailscalePeer> = v
        .get("Peer")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
        .map(|peer| {
            let online = peer.get("Online").and_then(Value::as_bool).unwrap_or(false);
            let cur = s(peer, "CurAddr");
            live::TailscalePeer {
                name: name(peer),
                ip: first_v4(peer),
                os: s(peer, "OS"),
                online,
                direct: online && cur.is_some(),
                relay: if online && cur.is_none() { s(peer, "Relay") } else { None },
                exit_node: peer.get("ExitNode").and_then(Value::as_bool).unwrap_or(false),
                rtt_ms: None,
            }
        })
        .collect();
    peers.sort_by(|a, b| b.online.cmp(&a.online).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    let me = v.get("Self").cloned().unwrap_or(Value::Null);
    live::Tailscale {
        state: s(v, "BackendState"),
        tailnet: v.get("CurrentTailnet").and_then(|t| s(t, "Name")),
        host: Some(name(&me)).filter(|n| n != "?"),
        ip: first_v4(&me),
        exit_node: peers.iter().find(|p| p.exit_node).map(|p| p.name.clone()),
        peers,
        error: None,
        checked_at: None,
    }
}

/// How long a local program has to answer.
const ANSWER: Duration = Duration::from_secs(5);

/// A GET over a connection to a program on this machine. HTTP/1.0, so the answer isn't chunked.
/// `headers`: more lines, each with its line end.
fn http_get(mut s: impl Read + Write, host: &str, path: &str, headers: &str) -> Result<Value, String> {
    let ask = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n{headers}\r\n");
    s.write_all(ask.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.take(8 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no answer")?;
    if !head.split_whitespace().nth(1).is_some_and(|c| c == "200") {
        return Err(head.lines().next().unwrap_or("").to_string());
    }
    serde_json::from_str(body).map_err(|_| "it didn't send JSON".into())
}

/// A GET over a Unix socket.
pub fn unix_get(socket: &str, host: &str, path: &str) -> Result<Value, String> {
    #[cfg(unix)]
    {
        let s = std::os::unix::net::UnixStream::connect(socket).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(ANSWER)).map_err(|e| e.to_string())?;
        http_get(s, host, path, "")
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, host, path);
        Err("a Unix socket needs Linux or macOS".into())
    }
}

// ---------------------------------------------------------------- Pi-hole and AdGuard Home

pub(super) fn pihole(p: &Probe, cfg: &Pihole) -> live::DnsFilter {
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut row = live::DnsFilter {
        id: "pihole".into(),
        name: "Pi-hole".into(),
        url: base.clone(),
        checked_at: Some(now()),
        ..Default::default()
    };
    let result = (|| -> Result<(), String> {
        let summary = pihole_get(p, cfg, "/api/stats/summary")?;
        let blocking = pihole_get(p, cfg, "/api/dns/blocking")?;
        let clients = pihole_get(p, cfg, "/api/stats/top_clients?count=5").unwrap_or(Value::Null);
        read_pihole(&mut row, &summary, &blocking, &clients);
        Ok(())
    })();
    if let Err(e) = result {
        row.error = Some(e);
    }
    row
}

pub fn read_pihole(row: &mut live::DnsFilter, summary: &Value, blocking: &Value, clients: &Value) {
    let q = summary.get("queries");
    row.queries = q.and_then(|q| q.get("total")).and_then(Value::as_u64);
    row.blocked = q.and_then(|q| q.get("blocked")).and_then(Value::as_u64);
    row.blocked_share = q.and_then(|q| q.get("percent_blocked")).and_then(Value::as_f64).map(|p| p / 100.0);
    row.blocking = blocking.get("blocking").and_then(Value::as_str).map(|b| b == "enabled");
    row.paused_until = blocking
        .get("timer")
        .and_then(Value::as_f64)
        .filter(|_| row.blocking == Some(false))
        .map(|t| now() + t.round() as i64);
    row.top_clients = clients
        .get("clients")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let name = c.get("name").and_then(Value::as_str).filter(|n| !n.is_empty());
            let ip = c.get("ip").and_then(Value::as_str)?;
            Some(live::TopClient { client: name.unwrap_or(ip).into(), queries: c.get("count")?.as_u64()? })
        })
        .collect();
}

/// A Pi-hole API call, signing in when there's a password and no session that works.
fn pihole_get(p: &Probe, cfg: &Pihole, path: &str) -> Result<Value, String> {
    pihole_call(p, cfg, "GET", path, None)
}

fn pihole_call(
    p: &Probe,
    cfg: &Pihole,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    let base = cfg.url.trim_end_matches('/');
    for attempt in 0..2 {
        let sid = PIHOLE_SIDS.lock().unwrap().as_ref().and_then(|m| m.get(base).cloned());
        let url = format!("{base}{path}");
        let res = match (method, body) {
            ("POST", Some(b)) => {
                let mut r = p.http_insecure.post(&url).header("content-type", "application/json");
                if let Some(sid) = &sid {
                    r = r.header("x-ftl-sid", sid);
                }
                r.send(b.to_string())
            }
            _ => {
                let mut r = p.http_insecure.get(&url);
                if let Some(sid) = &sid {
                    r = r.header("x-ftl-sid", sid);
                }
                r.call()
            }
        };
        let mut res = res.map_err(|e| e.to_string())?;
        let status = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        if status == 401 && attempt == 0 {
            pihole_sign_in(p, cfg)?;
            continue;
        }
        if status == 404 {
            return Err("Pi-hole's API isn't there. Dotquad reads Pi-hole 6 or later.".into());
        }
        if !(200..300).contains(&status) {
            return Err(format!("Pi-hole answered {status}."));
        }
        return serde_json::from_str(&text).map_err(|_| "Pi-hole didn't send JSON.".into());
    }
    Err("Pi-hole didn't accept the password.".into())
}

fn pihole_sign_in(p: &Probe, cfg: &Pihole) -> Result<(), String> {
    let base = cfg.url.trim_end_matches('/');
    let Some(password) = &cfg.password else {
        return Err("Pi-hole wants a password: set integrations.pihole.password, or PIHOLE_PASSWORD.".into());
    };
    let mut res = p
        .http_insecure
        .post(format!("{base}/api/auth"))
        .header("content-type", "application/json")
        .send(json!({ "password": password }).to_string())
        .map_err(|e| e.to_string())?;
    let text = res.body_mut().read_to_string().unwrap_or_default();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let session = v.get("session");
    if session.and_then(|s| s.get("valid")).and_then(Value::as_bool) != Some(true) {
        return Err("Pi-hole didn't accept the password. An app password works best.".into());
    }
    let sid = session.and_then(|s| s.get("sid")).and_then(Value::as_str).unwrap_or("").to_string();
    PIHOLE_SIDS.lock().unwrap().get_or_insert_with(HashMap::new).insert(base.to_string(), sid);
    Ok(())
}

pub(super) fn adguard(p: &Probe, cfg: &Adguard) -> live::DnsFilter {
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut row = live::DnsFilter {
        id: "adguard".into(),
        name: "AdGuard Home".into(),
        url: base.clone(),
        checked_at: Some(now()),
        ..Default::default()
    };
    let result = (|| -> Result<(), String> {
        let status = adguard_call(p, cfg, "GET", "/control/status", None)?;
        let stats = adguard_call(p, cfg, "GET", "/control/stats", None)?;
        read_adguard(&mut row, &status, &stats);
        Ok(())
    })();
    if let Err(e) = result {
        row.error = Some(e);
    }
    row
}

pub fn read_adguard(row: &mut live::DnsFilter, status: &Value, stats: &Value) {
    row.blocking = status.get("protection_enabled").and_then(Value::as_bool);
    row.paused_until = status
        .get("protection_disabled_duration")
        .and_then(Value::as_i64)
        .filter(|ms| *ms > 0 && row.blocking == Some(false))
        .map(|ms| now() + ms / 1000);
    row.queries = stats.get("num_dns_queries").and_then(Value::as_u64);
    row.blocked = stats.get("num_blocked_filtering").and_then(Value::as_u64);
    row.blocked_share = match (row.queries, row.blocked) {
        (Some(q), Some(b)) if q > 0 => Some(b as f64 / q as f64),
        _ => None,
    };
    row.top_clients = stats
        .get("top_clients")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_object()?.iter().next().map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0))))
        .take(5)
        .map(|(client, queries)| live::TopClient { client, queries })
        .collect();
}

fn adguard_call(
    p: &Probe,
    cfg: &Adguard,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    let url = format!("{}{path}", cfg.url.trim_end_matches('/'));
    let auth = match (&cfg.username, &cfg.password) {
        (Some(u), Some(pw)) => Some(format!("Basic {}", base64(format!("{u}:{pw}").as_bytes()))),
        _ => None,
    };
    let res = match (method, body) {
        ("POST", Some(b)) => {
            let mut r = p.http_insecure.post(&url).header("content-type", "application/json");
            if let Some(a) = &auth {
                r = r.header("authorization", a);
            }
            r.send(b.to_string())
        }
        _ => {
            let mut r = p.http_insecure.get(&url);
            if let Some(a) = &auth {
                r = r.header("authorization", a);
            }
            r.call()
        }
    };
    let mut res = res.map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let text = res.body_mut().read_to_string().unwrap_or_default();
    match status {
        200..=299 => Ok(serde_json::from_str(&text).unwrap_or(Value::Null)),
        401 | 403 => Err("AdGuard Home didn't accept the user name and password.".into()),
        s => Err(format!("AdGuard Home answered {s}.")),
    }
}

/// Pauses blocking for `minutes`, or turns it back on with 0. For a device with admin access.
/// The change goes in the timeline.
pub fn pause(p: &Probe, filter: &str, minutes: u32, by: &str) -> Result<(), String> {
    if ![0, 5, 15, 60].contains(&minutes) {
        return Err("minutes must be 5, 15 or 60, or 0 to turn blocking back on.".into());
    }
    let i = &p.cfg.integrations;
    let name = match filter {
        "pihole" => {
            let cfg = i.pihole.as_ref().ok_or("Pi-hole isn't set up on this probe.")?;
            let body = if minutes == 0 {
                json!({ "blocking": true, "timer": null })
            } else {
                json!({ "blocking": false, "timer": minutes * 60 })
            };
            pihole_call(p, cfg, "POST", "/api/dns/blocking", Some(&body))?;
            "Pi-hole"
        }
        "adguard" => {
            let cfg = i.adguard.as_ref().ok_or("AdGuard Home isn't set up on this probe.")?;
            let body = if minutes == 0 {
                json!({ "enabled": true })
            } else {
                json!({ "enabled": false, "duration": u64::from(minutes) * 60_000 })
            };
            adguard_call(p, cfg, "POST", "/control/protection", Some(&body))?;
            "AdGuard Home"
        }
        _ => return Err("filter must be pihole or adguard.".into()),
    };
    let event = if minutes == 0 {
        Event::new("blocking_resumed", name, format!("Blocking is back on in {name}, turned on from {by}."))
    } else {
        Event::new(
            "blocking_paused",
            name,
            format!("Blocking paused in {name} for {minutes} minutes, from {by}."),
        )
        .with(json!({ "minutes": minutes }))
    };
    p.emit(event.with(json!({ "minutes": minutes, "by": by })));
    check(p);
    Ok(())
}

// ---------------------------------------------------------------- Uptime Kuma

/// Uptime Kuma's monitors, from its metrics.
pub(super) fn kuma_monitors(p: &Probe, cfg: &super::config::UptimeKuma) -> Result<Vec<KumaMonitor>, String> {
    let base = cfg.url.trim_end_matches('/');
    let mut r = p.http_insecure.get(format!("{base}/metrics"));
    if let Some(k) = &cfg.api_key {
        r = r.header("authorization", format!("Basic {}", base64(format!(":{k}").as_bytes())));
    }
    r.call().map_err(|e| e.to_string()).and_then(|mut res| {
        let status = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        match status {
            200 => Ok(read_kuma(&text)),
            401 | 403 => Err("Uptime Kuma didn't accept the API key.".to_string()),
            s => Err(format!("Uptime Kuma answered {s}.")),
        }
    })
}

fn uptime_kuma(p: &Probe) {
    let Some(cfg) = &p.cfg.integrations.uptime_kuma else { return };
    let base = cfg.url.trim_end_matches('/').to_string();
    let at = now();
    let result = kuma_monitors(p, cfg);
    let monitors = match result {
        Ok(m) => m,
        Err(e) => {
            p.live.lock().unwrap().integrations.uptime_kuma = Some(live::UptimeKuma {
                url: base,
                error: Some(e),
                checked_at: Some(at),
                ..Default::default()
            });
            return;
        }
    };
    let down = monitors.iter().filter(|m| m.status == 0).count();
    // Each monitor as a service, with the usual events when one goes down or comes back.
    let mut events = Vec::new();
    {
        let mut l = p.live.lock().unwrap();
        let own: Vec<String> = p.cfg.services.iter().map(|s| s.name.clone()).collect();
        for m in &monitors {
            let name = if own.contains(&m.name) { format!("Kuma: {}", m.name) } else { m.name.clone() };
            let up = match m.status {
                1 | 3 => Some(true),
                0 => Some(false),
                _ => None,
            };
            let entry = match l.service_mut(&name) {
                Some(s) => s,
                None => {
                    l.services.push(live::Service {
                        name: name.clone(),
                        target: m.target.clone(),
                        up: None,
                        rtt_ms: None,
                        detail: None,
                        since: None,
                        checked_at: None,
                        source: Some("uptime_kuma".into()),
                        failures: 0,
                    });
                    l.services.last_mut().unwrap()
                }
            };
            entry.checked_at = Some(at);
            entry.rtt_ms = m.response_ms;
            entry.detail = (m.status == 3).then(|| "maintenance".to_string());
            if up.is_some() && entry.up != up {
                let was = entry.up;
                let since = entry.since;
                entry.up = up;
                entry.since = Some(at);
                match (was, up) {
                    (Some(true) | None, Some(false)) => events.push(
                        Event::new("service_down", &name, format!("{name} is down, says Uptime Kuma."))
                            .with(json!({ "source": "uptime_kuma" })),
                    ),
                    (Some(false), Some(true)) => {
                        let down = since.map(|t| at - t).unwrap_or(0);
                        events.push(
                            Event::new(
                                "service_up",
                                &name,
                                format!(
                                    "{name} is up again after {}, says Uptime Kuma.",
                                    super::checks::duration(down)
                                ),
                            )
                            .with(json!({ "source": "uptime_kuma", "down_seconds": down })),
                        );
                    }
                    _ => {}
                }
            }
        }
        // Monitors removed from Uptime Kuma leave the list.
        let names: Vec<String> = monitors
            .iter()
            .map(|m| if own.contains(&m.name) { format!("Kuma: {}", m.name) } else { m.name.clone() })
            .collect();
        l.services.retain(|s| s.source.as_deref() != Some("uptime_kuma") || names.contains(&s.name));
        l.integrations.uptime_kuma = Some(live::UptimeKuma {
            url: base,
            monitors: monitors.len(),
            down,
            error: None,
            checked_at: Some(at),
        });
    }
    for e in events {
        p.emit(e);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KumaMonitor {
    pub name: String,
    pub target: String,
    /// 0 down, 1 up, 2 pending, 3 maintenance.
    pub status: u8,
    pub response_ms: Option<f64>,
}

/// Uptime Kuma's `/metrics`: `monitor_status{monitor_name="…",monitor_url="…"} 1`.
pub fn read_kuma(text: &str) -> Vec<KumaMonitor> {
    let mut by_name: Vec<KumaMonitor> = Vec::new();
    for line in text.lines() {
        let (metric, rest) = match line.split_once('{') {
            Some(x) => x,
            None => continue,
        };
        if metric != "monitor_status" && metric != "monitor_response_time" {
            continue;
        }
        let Some((labels, value)) = rest.rsplit_once('}') else { continue };
        let label = |k: &str| {
            let start = labels.find(&format!("{k}=\""))? + k.len() + 2;
            let end = labels[start..].find('"')? + start;
            Some(labels[start..end].replace("\\\"", "\""))
        };
        let Some(name) = label("monitor_name") else { continue };
        let Ok(v) = value.trim().parse::<f64>() else { continue };
        let target = ["monitor_url", "monitor_hostname"]
            .iter()
            .filter_map(|k| label(k))
            .find(|v| !v.is_empty() && v != "null" && v != "https://")
            .unwrap_or_else(|| "Uptime Kuma".into());
        let m = match by_name.iter_mut().find(|m| m.name == name) {
            Some(m) => m,
            None => {
                by_name.push(KumaMonitor { name, target, status: 2, response_ms: None });
                by_name.last_mut().unwrap()
            }
        };
        if metric == "monitor_status" {
            m.status = v as u8;
        } else if v >= 0.0 {
            m.response_ms = Some(v);
        }
    }
    by_name
}

pub fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_helps_where_the_probe_runs() {
        let e = "No such file or directory (os error 2)";
        assert!(tailscale_problem(e, Place::Docker, None).contains("Mount its socket"));
        let apps = [None, Some(MacApp::Direct), Some(MacApp::AppStore)];
        for (place, app) in [Place::Net, Place::Plain].into_iter().flat_map(|p| apps.map(|a| (p, a))) {
            let said = tailscale_problem(e, place, app);
            assert!(!said.contains("ontainer") && !said.contains("ocket"), "{said}");
        }
        assert!(tailscale_problem(OFF, Place::Net, Some(MacApp::AppStore)).contains("App Store"));
        assert_eq!(
            tailscale_problem(OFF, Place::Net, Some(MacApp::Direct)),
            "Tailscale is off on the probe's computer."
        );
        assert!(!tailscale_problem(e, Place::Net, Some(MacApp::Direct)).contains("App Store"));
    }

    #[test]
    fn tells_the_app_store_tailscale_by_its_receipt() {
        let app = std::env::temp_dir().join(format!("dq-ts-app-{}", std::process::id()));
        assert_eq!(mac_app(&app), None);
        std::fs::create_dir_all(app.join("Contents")).unwrap();
        assert_eq!(mac_app(&app), Some(MacApp::Direct));
        std::fs::create_dir_all(app.join("Contents/_MASReceipt")).unwrap();
        assert_eq!(mac_app(&app), Some(MacApp::AppStore));
        std::fs::remove_dir_all(&app).ok();
    }

    #[test]
    #[cfg(unix)]
    fn says_when_the_tailscale_app_is_off() {
        let dir = std::env::temp_dir().join(format!("dq-ts-off-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(mac_app_get(&dir, STATUS).unwrap_err(), OFF, "never connected");
        // A port nothing listens on any more, as Tailscale leaves it.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::os::unix::fs::symlink(port.to_string(), dir.join("ipnport")).unwrap();
        std::fs::write(dir.join(format!("sameuserproof-ro-{port}")), "reads").unwrap();
        assert_eq!(mac_app_get(&dir, STATUS).unwrap_err(), OFF, "disconnected");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(unix)]
    fn reads_the_tailscale_app_on_a_mac() {
        let app = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = app.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("dq-ts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(port.to_string(), dir.join("ipnport")).unwrap();
        std::fs::write(dir.join(format!("sameuserproof-{port}")), "writes").unwrap();
        std::fs::write(dir.join(format!("sameuserproof-ro-{port}")), "reads\n").unwrap();
        let asked = std::thread::spawn(move || {
            let (mut s, _) = app.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.0 200 OK\r\n\r\n{\"BackendState\":\"Running\"}").unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let v = mac_app_get(&dir, STATUS).unwrap();
        assert_eq!(v["BackendState"], "Running");
        let asked = asked.join().unwrap();
        assert!(asked.contains(&format!("Basic {}", base64(b":reads"))), "the key only for reading: {asked}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(unix)]
    fn sees_tailscale_connect_and_reads_it_again() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("ts.sock");
        let daemon = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let connected = Arc::new(AtomicBool::new(false));
        let on = connected.clone();
        std::thread::spawn(move || {
            for s in daemon.incoming() {
                let mut s = s.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).unwrap();
                let state = if on.load(Ordering::SeqCst) { "Running" } else { "Stopped" };
                let _ = write!(s, "HTTP/1.0 200 OK\r\n\r\n{{\"BackendState\":\"{state}\"}}");
            }
        });
        let mut cfg = super::super::config::Config::parse("integrations: { tailscale: true }").unwrap();
        cfg.endpoints.tailscale_socket = socket.to_str().unwrap().into();
        let p = Probe::new(cfg, dir.path(), super::super::store::Store::memory(), false);
        let (every, look) = (Duration::from_millis(60), Duration::from_millis(10));

        let state = check_tailscale(&p);
        assert_eq!(state.as_deref(), Some("Stopped"));
        assert!(!wait_for_change(&p, &state, every, look), "nothing changed");
        connected.store(true, Ordering::SeqCst);
        assert!(wait_for_change(&p, &state, Duration::from_secs(60), look), "it connected");
        check_tailscale(&p);
        let live = p.live.lock().unwrap();
        assert_eq!(live.integrations.tailscale.as_ref().unwrap().state.as_deref(), Some("Running"));
    }

    #[test]
    fn reads_tailscale_status() {
        let v = json!({
            "BackendState": "Running",
            "CurrentTailnet": { "Name": "jj@example.com" },
            "Self": { "DNSName": "pi.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.1", "fd7a::1"] },
            "Peer": {
                "a": { "DNSName": "nas.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.2"], "Online": true, "CurAddr": "192.168.1.5:41641", "OS": "linux" },
                "b": { "HostName": "Phone", "TailscaleIPs": ["100.64.0.3"], "Online": true, "CurAddr": "", "Relay": "nyc", "ExitNode": true },
                "c": { "HostName": "old", "TailscaleIPs": ["100.64.0.4"], "Online": false, "Relay": "nyc" }
            }
        });
        let t = read_tailscale(&v);
        assert_eq!(t.host.as_deref(), Some("pi"));
        assert_eq!(t.ip.as_deref(), Some("100.64.0.1"));
        assert_eq!(t.exit_node.as_deref(), Some("Phone"));
        let nas = t.peers.iter().find(|p| p.name == "nas").unwrap();
        assert!(nas.direct && nas.relay.is_none());
        let phone = t.peers.iter().find(|p| p.name == "Phone").unwrap();
        assert!(!phone.direct && phone.relay.as_deref() == Some("nyc"));
        assert!(!t.peers.last().unwrap().online);
    }

    #[test]
    fn reads_pihole_and_adguard() {
        let mut row = live::DnsFilter::default();
        read_pihole(
            &mut row,
            &json!({ "queries": { "total": 1000, "blocked": 250, "percent_blocked": 25.0 } }),
            &json!({ "blocking": "disabled", "timer": 120.0 }),
            &json!({ "clients": [{ "ip": "192.168.1.9", "name": "laptop", "count": 400 }] }),
        );
        assert_eq!((row.queries, row.blocked, row.blocking), (Some(1000), Some(250), Some(false)));
        assert_eq!(row.blocked_share, Some(0.25));
        assert!(row.paused_until.is_some());
        assert_eq!(row.top_clients[0].client, "laptop");

        let mut ag = live::DnsFilter::default();
        read_adguard(
            &mut ag,
            &json!({ "protection_enabled": true }),
            &json!({ "num_dns_queries": 200, "num_blocked_filtering": 50, "top_clients": [{ "192.168.1.2": 120 }] }),
        );
        assert_eq!(ag.blocked_share, Some(0.25));
        assert_eq!(ag.blocking, Some(true));
        assert!(ag.paused_until.is_none());
        assert_eq!(ag.top_clients[0], live::TopClient { client: "192.168.1.2".into(), queries: 120 });
    }

    #[test]
    fn reads_uptime_kuma_metrics() {
        let text = "# HELP monitor_status x\n\
            monitor_status{monitor_name=\"Jellyfin\",monitor_type=\"http\",monitor_url=\"http://nas:8096\",monitor_hostname=\"null\",monitor_port=\"null\"} 1\n\
            monitor_response_time{monitor_name=\"Jellyfin\",monitor_type=\"http\",monitor_url=\"http://nas:8096\",monitor_hostname=\"null\",monitor_port=\"null\"} 23\n\
            monitor_status{monitor_name=\"Router\",monitor_type=\"ping\",monitor_url=\"https://\",monitor_hostname=\"192.168.1.1\",monitor_port=\"null\"} 0\n";
        let m = read_kuma(text);
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[0],
            KumaMonitor {
                name: "Jellyfin".into(),
                target: "http://nas:8096".into(),
                status: 1,
                response_ms: Some(23.0)
            }
        );
        assert_eq!((m[1].status, m[1].target.as_str()), (0, "192.168.1.1"));
    }

    #[test]
    fn encodes_base64() {
        assert_eq!(base64(b":uk1_abc"), "OnVrMV9hYmM=");
        assert_eq!(base64(b"admin:pw"), "YWRtaW46cHc=");
    }
}
