//! Settings' Test buttons: one integration read once, or one notification sent once, with what's
//! in the form, before it's saved. Nothing is kept and no event is raised; the answer is one
//! plain sentence.

use serde_json::{Value, json};

use super::events::Event;
use super::{Probe, live};

/// Tests `what`: an integration, such as "plex", or "webhook". `value` is its settings from
/// the form.
pub fn run(p: &Probe, what: &str, value: Value) -> Result<String, String> {
    if what == "webhook" {
        let cfg = super::settings::trial(p, json!({ "webhooks": [value] }))?;
        let hook = cfg.webhooks.into_iter().next().ok_or("There's nothing to send to yet.")?;
        let e = Event::new(
            "test",
            "Settings",
            "This is a test from Dotquad Probe's settings. If you can read it, alerts will reach you here.",
        );
        let sender = super::webhooks::Sender::new(Vec::new());
        return match sender.try_one(&hook, &e) {
            Ok(()) => Ok("Sent. Check that the test message arrived.".into()),
            Err(err) => Err(format!("It didn't take the message: {err}")),
        };
    }
    let value = if what == "tailscale" { Value::Bool(true) } else { value };
    let cfg = super::settings::trial(p, json!({ "integrations": { what: value } }))?;
    let i = &cfg.integrations;
    match what {
        "tailscale" => tailscale(&super::integrations::tailscale(p)),
        "pihole" => filter(&super::integrations::pihole(p, i.pihole.as_ref().ok_or(EMPTY)?)),
        "adguard" => filter(&super::integrations::adguard(p, i.adguard.as_ref().ok_or(EMPTY)?)),
        "uptime_kuma" => {
            let m = super::integrations::kuma_monitors(p, i.uptime_kuma.as_ref().ok_or(EMPTY)?)?;
            let down = m.iter().filter(|x| x.status == 0).count();
            Ok(format!("Uptime Kuma answered: {} monitors, {down} down.", m.len()))
        }
        "unifi" => router(&super::routers::unifi(p, i.unifi.as_ref().ok_or(EMPTY)?)),
        "opnsense" => router(&super::routers::opnsense(p, i.opnsense.as_ref().ok_or(EMPTY)?)),
        "pfsense" => router(&super::routers::pfsense(p, i.pfsense.as_ref().ok_or(EMPTY)?)),
        "docker" => docker(p, i.docker.as_ref().ok_or(EMPTY)?),
        "nut" => {
            let list = super::ups::read_upsd(i.nut.as_ref().ok_or(EMPTY)?)?;
            match list.first() {
                None => Err("NUT answered, but it has no UPS by that name.".into()),
                Some(u) => Ok(format!(
                    "NUT answered: {}{}, {}.",
                    u.model.as_deref().unwrap_or(&u.name),
                    if list.len() > 1 { format!(" and {} more", list.len() - 1) } else { String::new() },
                    if u.on_battery { "on battery" } else { "on mains" }
                )),
            }
        }
        "plex" => media(&super::media::plex(p, i.plex.as_ref().ok_or(EMPTY)?)),
        "jellyfin" => media(&super::media::jellyfin(p, i.jellyfin.as_ref().ok_or(EMPTY)?)),
        _ => Err(format!("There's no test for {what}.")),
    }
}

const EMPTY: &str = "Fill in its address first.";

fn tailscale(t: &live::Tailscale) -> Result<String, String> {
    if let Some(e) = &t.error {
        return Err(e.clone());
    }
    let online = t.peers.iter().filter(|x| x.online).count();
    Ok(format!(
        "Tailscale answered: {}, with {online} of {} machines online.",
        t.state.as_deref().unwrap_or("running"),
        t.peers.len()
    ))
}

fn filter(f: &live::DnsFilter) -> Result<String, String> {
    if let Some(e) = &f.error {
        return Err(e.clone());
    }
    Ok(format!(
        "{} answered: blocking is {}{}.",
        f.name,
        if f.blocking == Some(false) { "off" } else { "on" },
        f.queries.map(|q| format!(", {q} lookups today")).unwrap_or_default()
    ))
}

fn router(r: &live::Router) -> Result<String, String> {
    if let Some(e) = &r.error {
        return Err(e.clone());
    }
    let mut parts = Vec::new();
    if let Some(c) = r.clients {
        parts.push(format!("{c} clients"));
    } else if let Some(d) = r.devices {
        parts.push(format!("{d} devices"));
    }
    if !r.gateways.is_empty() {
        parts.push(format!("{} internet lines", r.gateways.len()));
    }
    let mut out = format!("{} answered", r.name);
    if !parts.is_empty() {
        out.push_str(&format!(": {}", parts.join(", ")));
    }
    out.push('.');
    match (&r.traffic_note, r.download_bps) {
        (_, Some(_)) => out.push_str(" Its internet traffic shows too."),
        (Some(n), None) => out.push_str(&format!(" {n}")),
        _ => {}
    }
    Ok(out)
}

fn docker(p: &Probe, cfg: &super::config::Docker) -> Result<String, String> {
    let list = super::docker::get(p, cfg, "/containers/json?all=true")
        .map_err(|e| format!("Couldn't read Docker: {e}"))?;
    let c = super::docker::read(&list);
    let running = c.iter().filter(|x| x.state == "running").count();
    let host = super::docker::get(p, cfg, "/info")
        .ok()
        .and_then(|i| i.get("Name").and_then(Value::as_str).map(String::from))
        .map(|n| format!(" on {n}"))
        .unwrap_or_else(|| ". Give the proxy INFO=1 for the host's name, processors and memory".into());
    Ok(format!("Docker answered: {running} of {} containers running{host}.", c.len()))
}

fn media(m: &live::MediaServer) -> Result<String, String> {
    if !m.up {
        return Err(m.error.clone().unwrap_or_else(|| "It isn't answering.".into()));
    }
    if let Some(e) = &m.error {
        return Err(e.clone());
    }
    let watching = match m.streams.len() {
        0 => "nothing playing".to_string(),
        n => format!("{n} watching"),
    };
    let away = match m.remote_access {
        Some(true) => ", reachable away from home",
        Some(false) => ", but not reachable away from home",
        None => "",
    };
    Ok(format!(
        "{} answered{}: {watching}{away}.",
        m.name,
        m.version.as_deref().map(|v| format!(" ({v})")).unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_it_found_in_plain_words() {
        let m = live::MediaServer {
            name: "UGREEN NAS".into(),
            up: true,
            version: Some("1.41".into()),
            remote_access: Some(false),
            ..Default::default()
        };
        assert_eq!(
            media(&m).unwrap(),
            "UGREEN NAS answered (1.41): nothing playing, but not reachable away from home."
        );
        let r = live::Router {
            name: "UniFi".into(),
            clients: Some(30),
            traffic_note: Some("No traffic.".into()),
            ..Default::default()
        };
        assert_eq!(router(&r).unwrap(), "UniFi answered: 30 clients. No traffic.");
        let f = live::DnsFilter {
            name: "Pi-hole".into(),
            error: Some("Wrong password.".into()),
            ..Default::default()
        };
        assert_eq!(filter(&f).unwrap_err(), "Wrong password.");
    }
}
