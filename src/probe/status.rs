//! What a running probe sees, from the terminal: asking it, the machines and providers in
//! `probe status`, what counts as down for `--check`, and `probe events`.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use anstream::{eprintln, println};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;

use super::config::{self, Config};
use super::resources::{QUIET_SECS, size};
use super::{events, now};
use crate::style::{dim, flag, ok};

fn s<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path).and_then(Value::as_str)
}

fn f(v: &Value, path: &str) -> Option<f64> {
    v.pointer(path).and_then(Value::as_f64)
}

fn arr<'a>(v: &'a Value, path: &str) -> &'a [Value] {
    v.pointer(path).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

// ---------------------------------------------------------------- asking the probe

/// A running probe's API: this machine's, found from its settings, or one at `--url`.
pub struct Remote {
    base: String,
    token: Option<String>,
    agent: ureq::Agent,
}

/// This machine's probe, from its settings: its address and its token, if it has one.
pub fn here(data: Option<PathBuf>) -> Result<(String, Option<String>)> {
    let env_token = std::env::var("DOTQUAD_PROBE_TOKEN").ok();
    let path = config::data_dir(data)?.join(config::FILE_NAME);
    if !path.exists() {
        bail!("No probe settings at {}. Start one with `dotquad probe run`, or give --url.", path.display());
    }
    let text = std::fs::read_to_string(&path)?;
    let cfg = Config::parse(&text).with_context(|| format!("Couldn't read {}", path.display()))?;
    if !cfg.dashboard {
        bail!(
            "This probe's web dashboard is off (dashboard: false in {}), and with it the port this command reads. Turn it on, or read the probe in Dotquad Net.",
            path.display()
        );
    }
    let port_of = |l: &str| l.rsplit_once(':').map(|(_, p)| p.to_string());
    let port = std::env::var("DOTQUAD_PROBE_LISTEN")
        .ok()
        .and_then(|l| port_of(&l))
        .or_else(|| port_of(&cfg.listen))
        .unwrap_or_else(|| "9330".into());
    Ok((format!("http://127.0.0.1:{port}"), env_token.or(cfg.token)))
}

impl Remote {
    pub fn new(data: Option<PathBuf>, url: Option<String>) -> Result<Remote> {
        let (base, token) = match url {
            Some(u) => (u.trim_end_matches('/').to_string(), std::env::var("DOTQUAD_PROBE_TOKEN").ok()),
            None => here(data)?,
        };
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Remote { base, token, agent })
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        let base = &self.base;
        let mut req = self.agent.get(format!("{base}{path}"));
        if let Some(t) = &self.token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let mut res =
            req.call().map_err(|e| anyhow!("Couldn't reach the probe at {base} ({e}). Is it running?"))?;
        let code = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        if code == 401 {
            bail!("The probe wants its token. Set DOTQUAD_PROBE_TOKEN.");
        }
        if code != 200 {
            bail!("The probe answered {code}: {}", text.trim());
        }
        serde_json::from_str(&text).context("The probe sent no JSON")
    }
}

// ---------------------------------------------------------------- machines and providers

/// A machine that reports to this probe and has gone quiet.
fn quiet(m: &Value, now: i64) -> bool {
    s(m, "/kind") != Some("probe") && f(m, "/reading/at").is_some_and(|at| now - at as i64 > QUIET_SECS)
}

fn percent(used: Option<f64>, total: Option<f64>) -> Option<f64> {
    Some(used? / total.filter(|t| *t > 0.0)? * 100.0)
}

/// The machines' section: one line each, then a line for each disk.
pub fn machines(v: &Value, now: i64) -> Vec<String> {
    let all = arr(v, "/resources");
    if all.is_empty() {
        return Vec::new();
    }
    let w = all
        .iter()
        .map(|m| s(m, "/name").unwrap_or("").chars().count())
        .chain(
            all.iter()
                .flat_map(|m| arr(m, "/reading/disks"))
                .map(|d| s(d, "/mount").unwrap_or("").chars().count() + 2),
        )
        .max()
        .unwrap_or(0)
        .max(14)
        + 2;
    let mut out = vec!["Machines".to_string()];
    for m in all {
        let name = s(m, "/name").unwrap_or("");
        let Some(r) = m.get("reading").filter(|r| !r.is_null()) else {
            out.push(format!("  {name:<w$}{}", dim("No reading yet")));
            continue;
        };
        if quiet(m, now) {
            let ago = super::checks::duration(now - f(r, "/at").unwrap_or(0.0) as i64);
            out.push(format!("  {name:<w$}{}", flag(&format!("Stopped reporting {ago} ago"))));
            continue;
        }
        let mut parts = vec![format!("processor {:.0}%", f(r, "/cpu").unwrap_or(0.0) * 100.0)];
        if let Some(p) = percent(f(r, "/memory_used"), f(r, "/memory_total")) {
            let total = size(f(r, "/memory_total").unwrap_or(0.0) as u64);
            parts.push(format!("memory {p:.0}% of {total}"));
        }
        let hottest = arr(r, "/temperatures")
            .iter()
            .filter(|t| f(t, "/celsius").is_some())
            .max_by(|a, b| f(a, "/celsius").partial_cmp(&f(b, "/celsius")).unwrap());
        if let Some(t) = hottest {
            let c = f(t, "/celsius").unwrap_or(0.0);
            let text = format!("{c:.0} °C");
            let hot = f(t, "/critical").is_some_and(|max| c >= max);
            parts.push(if hot { flag(&text) } else { text });
        }
        if let Some(up) = f(r, "/uptime_secs").filter(|u| *u > 0.0) {
            parts.push(format!("up {}", super::checks::duration(up as i64)));
        }
        out.push(format!("  {name:<w$}{}", parts.join("  ")));
        for d in arr(r, "/disks") {
            let Some(p) = percent(f(d, "/used"), f(d, "/total")) else { continue };
            let (used, total) = (f(d, "/used").unwrap_or(0.0), f(d, "/total").unwrap_or(0.0));
            let free = size((total - used).max(0.0) as u64);
            let text = format!("{p:.0}% full, {free} free of {}", size(total as u64));
            let filling = f(d, "/days_left")
                .filter(|days| *days < 30.0)
                .map(|days| flag(&format!("  full in about {}", days_text(days))))
                .unwrap_or_default();
            out.push(format!(
                "    {:<pad$}{}{filling}",
                s(d, "/mount").unwrap_or(""),
                if p > 90.0 { flag(&text) } else { dim(&text) },
                pad = w - 2
            ));
        }
    }
    out
}

fn days_text(days: f64) -> String {
    match days.round() as i64 {
        d if d < 1 => "a day".into(),
        1 => "1 day".into(),
        d => format!("{d} days"),
    }
}

/// The providers' section: each status page the user picked, in the page's own words.
pub fn providers(v: &Value) -> Vec<String> {
    let all = arr(v, "/status_pages");
    if all.is_empty() {
        return Vec::new();
    }
    let w = all.iter().map(|p| s(p, "/name").unwrap_or("").chars().count()).max().unwrap_or(0).max(14) + 2;
    let mut out = vec!["Providers".to_string()];
    for p in all {
        let words = s(p, "/description").filter(|d| !d.is_empty());
        let line = match (s(p, "/indicator"), s(p, "/error")) {
            (_, Some(e)) => dim(&format!("Couldn't read its status page: {e}")),
            (Some("none"), _) => ok("No problems reported"),
            (Some(_), _) => flag(words.unwrap_or("Reports a problem")),
            (None, None) => dim("Not checked yet"),
        };
        out.push(format!("  {:<w$}{line}", s(p, "/name").unwrap_or("")));
    }
    out
}

// ---------------------------------------------------------------- --check

/// Whether the probe has measured the connection yet. Just started, it has nothing to say.
pub fn measured(v: &Value) -> bool {
    let watched: Vec<&Value> = arr(v, "/anchors").iter().filter(|a| s(a, "/note").is_none()).collect();
    watched.is_empty() || watched.iter().any(|a| a.get("last").is_some_and(|l| !l.is_null()))
}

/// Everything that's down, one plain sentence each. Slow, nearly full and a provider's own
/// incident aren't down, so they don't count.
pub fn down(v: &Value, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    let is = |v: &Value, path: &str, want: bool| v.pointer(path).and_then(Value::as_bool) == Some(want);
    let named = |v: &Value| s(v, "/name").unwrap_or("?").to_string();
    if is(v, "/link/up", false) {
        out.push("The internet connection is down.".into());
    }
    for x in arr(v, "/services").iter().filter(|x| is(x, "/up", false)) {
        let why = s(x, "/detail").filter(|d| !d.is_empty()).map(|d| format!(" ({d})")).unwrap_or_default();
        out.push(format!("{} is down{why}.", named(x)));
    }
    for c in arr(v, "/certificates").iter().filter(|c| f(c, "/days_left").is_some_and(|d| d < 0.0)) {
        out.push(format!("The certificate for {} has expired.", s(c, "/host").unwrap_or("?")));
    }
    for m in arr(v, "/resources").iter().filter(|m| s(m, "/kind") != Some("mac") && quiet(m, now)) {
        out.push(format!("{} stopped reporting.", named(m)));
    }
    for r in arr(v, "/integrations/routers") {
        for g in arr(r, "/gateways").iter().filter(|g| is(g, "/up", false)) {
            out.push(format!("{} on {} is down.", named(g), named(r)));
        }
    }
    for c in arr(v, "/integrations/docker/containers").iter().filter(|c| is(c, "/problem", true)) {
        out.push(format!(
            "Container {} is in trouble: {}.",
            named(c),
            s(c, "/status").unwrap_or("no status")
        ));
    }
    if arr(v, "/integrations/nut/ups").iter().any(|u| is(u, "/on_battery", true)) {
        out.push("The power is out: running on the UPS battery.".into());
    }
    for m in arr(v, "/integrations/media").iter().filter(|m| is(m, "/up", false)) {
        out.push(format!("{} is down.", named(m)));
    }
    out
}

/// `probe status --check`: only what's down. False when something is.
pub fn check(v: &Value, json: bool) -> Result<bool> {
    if json {
        println!("{}", serde_json::to_string_pretty(v)?);
    }
    if !measured(v) {
        bail!("The probe has no readings yet. Try again in a minute.");
    }
    let down = down(v, now());
    for d in &down {
        // With --json, stdout is the JSON and nothing else.
        if json { eprintln!("{}", flag(d)) } else { println!("{}", flag(d)) }
    }
    if down.is_empty() && !json {
        println!("{}", ok("Nothing is down."));
    }
    Ok(down.is_empty())
}

// ---------------------------------------------------------------- events

/// How often `--follow` asks for new events.
const EVERY: Duration = Duration::from_secs(5);
/// How far back each ask looks, so an event stored late still shows.
const LOOK_BACK: i64 = 3600;

/// One event on one line: when, what, and the sentence that says it all.
fn line(e: &Value) -> String {
    let kind = s(e, "/kind").unwrap_or("");
    let title = events::title_for(kind);
    let width = 32;
    let padded = format!("{title:<width$}");
    format!(
        "{}  {}  {}",
        dim(&local_time(e.get("at").and_then(Value::as_i64).unwrap_or(0))),
        if events::is_bad_kind(kind) { flag(&padded) } else { padded },
        s(e, "/message").unwrap_or("")
    )
}

/// The new ones, oldest first: `list` is newest first, as the probe sends it.
fn after(list: &[Value], last: i64) -> Vec<&Value> {
    let id = |e: &Value| e.get("id").and_then(Value::as_i64).unwrap_or(0);
    let mut new: Vec<&Value> = list.iter().filter(|e| id(e) > last).collect();
    new.sort_by_key(|e| id(e));
    new
}

/// `probe events`: the last `limit`, oldest first, then with `follow` each new one as it comes.
pub fn events(probe: &Remote, limit: u32, follow: bool, json: bool) -> Result<()> {
    let first = probe.get(&format!("/api/v1/events?limit={limit}"))?;
    if json && !follow {
        println!("{}", serde_json::to_string_pretty(&first)?);
        return Ok(());
    }
    let list = arr(&first, "/events");
    if list.is_empty() && !follow {
        println!("Nothing has happened yet.");
        return Ok(());
    }
    // False once nobody reads the output any more, as with `| head`.
    let show = |e: &Value| -> bool {
        let text = if json { e.to_string() } else { line(e) };
        let mut out = anstream::stdout().lock();
        writeln!(out, "{text}").and_then(|()| out.flush()).is_ok()
    };
    let mut last = 0;
    for e in after(list, 0) {
        last = e.get("id").and_then(Value::as_i64).unwrap_or(last);
        if !show(e) {
            return Ok(());
        }
    }
    if !follow {
        return Ok(());
    }
    if !json {
        eprintln!("{}", dim("Watching for more. Press Control-C to stop."));
    }
    let mut lost = false;
    loop {
        std::thread::sleep(EVERY);
        match probe.get(&format!("/api/v1/events?limit=1000&since={}", now() - LOOK_BACK)) {
            Ok(v) => {
                if std::mem::take(&mut lost) {
                    eprintln!("{}", dim("The probe answers again."));
                }
                for e in after(arr(&v, "/events"), last) {
                    last = e.get("id").and_then(Value::as_i64).unwrap_or(last);
                    if !show(e) {
                        return Ok(());
                    }
                }
            }
            // Say it once, and keep trying: a probe restarts after an update.
            Err(e) if !lost => {
                lost = true;
                eprintln!("{}", flag(&format!("{e:#} Still trying.")));
            }
            Err(_) => {}
        }
    }
}

/// "2026-12-07 14:03:11" in this computer's timezone; UTC, marked Z, where it isn't known.
fn local_time(at: i64) -> String {
    #[cfg(unix)]
    {
        let t = at as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are to locals that outlive the call.
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            );
        }
    }
    super::timestamp(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn machine(kind: &str, at: i64) -> Value {
        json!({ "id": "1", "name": "NAS", "kind": kind, "reading": {
            "at": at, "cpu": 0.123, "memory_used": 4u64 << 30, "memory_total": 8u64 << 30,
            "uptime_secs": 90_000,
            "disks": [
                { "mount": "/", "used": 10u64 << 30, "total": 100u64 << 30, "days_left": null },
                { "mount": "/volume1", "used": 95u64 << 30, "total": 100u64 << 30, "days_left": 3.2 }],
            "temperatures": [{ "label": "CPU", "celsius": 48.2, "critical": 100.0 },
                { "label": "Disk", "celsius": 39.0, "critical": null }] } })
    }

    #[test]
    fn a_machine_shows_its_readings_and_each_disk() {
        let text = machines(&json!({ "resources": [machine("probe", 0)] }), 1_000_000).join("\n");
        for want in [
            "processor 12%",
            "memory 50% of 8.0 GB",
            "48 °C",
            "up 1 day",
            "10% full",
            "95% full",
            "in about 3 days",
        ] {
            assert!(text.contains(want), "{want} missing from:\n{text}");
        }
    }

    #[test]
    fn a_quiet_machine_says_so_instead_of_old_readings() {
        let text = machines(&json!({ "resources": [machine("reporter", 1000)] }), 1600).join("\n");
        assert!(text.contains("Stopped reporting 10 min ago"), "{text}");
        assert!(!text.contains("processor"));
        assert!(machines(&json!({ "resources": [] }), 0).is_empty());
    }

    #[test]
    fn providers_use_their_own_words() {
        let v = json!({ "status_pages": [
            { "name": "GitHub", "indicator": "none", "description": "All Systems Operational" },
            { "name": "Cloudflare", "indicator": "minor", "description": "Minor Service Outage" },
            { "name": "Discord", "indicator": null, "error": "it answered 500" }] });
        let text = providers(&v).join("\n");
        assert!(text.contains("No problems reported") && text.contains("Minor Service Outage"));
        assert!(text.contains("it answered 500"));
    }

    #[test]
    fn only_what_is_down_fails_the_check() {
        let fine = json!({
            "link": { "up": true },
            "services": [{ "name": "Web", "up": true }, { "name": "New", "up": null }],
            "certificates": [{ "host": "a.example", "days_left": 2 }],
            "status_pages": [{ "name": "GitHub", "indicator": "major" }],
            "resources": [machine("probe", 0), machine("mac", 0), machine("exporter", 990)],
        });
        assert_eq!(down(&fine, 1000), Vec::<String>::new());
        let bad = json!({
            "link": { "up": false },
            "services": [{ "name": "Web", "up": false, "detail": "connection refused" }],
            "certificates": [{ "host": "a.example", "days_left": -1 }],
            "resources": [machine("reporter", 0)],
            "integrations": {
                "routers": [{ "name": "UniFi", "gateways": [{ "name": "WAN2", "up": false }] }],
                "docker": { "containers": [{ "name": "db", "problem": true, "status": "Exited (1)" }] },
                "nut": { "ups": [{ "on_battery": true }] },
                "media": [{ "name": "Plex", "up": false }] },
        });
        let all = down(&bad, 1000);
        assert_eq!(all.len(), 8, "{all:?}");
        assert_eq!(all[1], "Web is down (connection refused).");
    }

    #[test]
    fn a_probe_that_just_started_hasnt_measured() {
        assert!(!measured(&json!({ "anchors": [{ "name": "1.1.1.1", "last": null }] })));
        assert!(measured(&json!({ "anchors": [{ "name": "1.1.1.1", "last": { "sent": 3 } }] })));
        assert!(measured(&json!({ "anchors": [] })));
    }

    #[test]
    fn new_events_come_oldest_first_and_once() {
        let list = [json!({ "id": 9 }), json!({ "id": 8 }), json!({ "id": 7 })];
        let ids: Vec<i64> = after(&list, 7).iter().map(|e| e["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, [8, 9]);
        assert!(after(&list, 9).is_empty());
    }
}
