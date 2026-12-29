//! From outside: what the internet can reach on this network's public address, from
//! Dotquad's server (`/v1/ports/me`, the same check as dotquad.app/ports). It checks only the
//! address the request comes from, so it always describes this network. The probe also asks
//! about its own ports, which should never be reachable from the internet.

use serde_json::{Value, json};

use super::events::Event;
use super::{Probe, live, log, now};

/// This probe's own ports, from `listen` and `https_listen`, that are open.
pub fn own_ports(p: &Probe) -> Vec<u16> {
    let port = |l: &str| l.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
    let mut ports: Vec<u16> = [p.cfg.dashboard.then_some(p.cfg.listen.as_str()), p.cfg.https()]
        .into_iter()
        .flatten()
        .filter_map(port)
        .collect();
    ports.dedup();
    // The API checks extra ports from 1024 up; a probe on a lower port is checked by the list.
    ports.retain(|p| *p >= 1024);
    ports
}

/// One check. Raises `port_open` for a newly open high or medium risk port, and
/// `probe_exposed` when the probe's own ports answer.
pub fn check(p: &Probe) {
    if !p.cfg.outside {
        return;
    }
    if p.api.is_none() && !p.net_pro() {
        let why = if super::net_app::inside() {
            "From outside comes with Dotquad Pro in Dotquad Net, or a Dotquad API key: it asks Dotquad's server which ports it can reach."
        } else {
            "From outside needs a Dotquad API key (DOTQUAD_KEY): it asks Dotquad's server which ports it can reach."
        };
        p.live.lock().unwrap().set_off("outside", why);
        return;
    }
    p.live.lock().unwrap().clear_off("outside");
    let own = own_ports(p);
    let also = own.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    let path = if also.is_empty() { "/ports/me".to_string() } else { format!("/ports/me?also={also}") };
    let at = now();
    let result = match p.server(&path).expect("checked above") {
        Ok(v) => read(&v, &own, at),
        Err(e) => live::Outside { error: Some(e.message), checked_at: Some(at), ..Default::default() },
    };
    if result.error.is_none() {
        raise(p, &result);
    }
    p.live.lock().unwrap().outside = Some(result);
}

/// The API's answer, as the probe keeps it.
pub fn read(v: &Value, own: &[u16], at: i64) -> live::Outside {
    let ports = v.get("ports").and_then(Value::as_array).cloned().unwrap_or_default();
    let open: Vec<live::OpenPort> = ports
        .iter()
        .filter(|p| p.get("state").and_then(Value::as_str) == Some("open"))
        .map(|p| live::OpenPort {
            port: p.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
            service: p.get("service").and_then(Value::as_str).unwrap_or("").into(),
            risk: p.get("risk").and_then(Value::as_str).unwrap_or("low").into(),
            why: p.get("why").and_then(Value::as_str).unwrap_or("").into(),
        })
        .collect();
    let exposed = v
        .get("also")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|a| a.get("state").and_then(Value::as_str) == Some("open"))
        .filter_map(|a| a.get("port").and_then(Value::as_u64).map(|p| p as u16))
        .chain(open.iter().map(|o| o.port).filter(|p| own.contains(p)))
        .fold(Vec::new(), |mut acc, p| {
            if !acc.contains(&p) {
                acc.push(p);
            }
            acc
        });
    live::Outside {
        ip: v.get("ip").and_then(Value::as_str).map(String::from),
        checked: ports.len() + v.get("also").and_then(Value::as_array).map_or(0, Vec::len),
        hosting: v.get("hosting").and_then(Value::as_bool).unwrap_or(false),
        open,
        exposed,
        error: None,
        checked_at: Some(at),
    }
}

/// Events for what's new since the last check, kept in the store so a restart doesn't repeat them.
fn raise(p: &Probe, o: &live::Outside) {
    let key = "outside_open";
    let before: Vec<u16> = p
        .store
        .lock()
        .unwrap()
        .state(key)
        .ok()
        .flatten()
        .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    let now_open: Vec<u16> = o.open.iter().map(|x| x.port).collect();
    let _ = p
        .store
        .lock()
        .unwrap()
        .set_state(key, &now_open.iter().map(u16::to_string).collect::<Vec<_>>().join(","));
    for port in &o.open {
        if before.contains(&port.port) || port.risk == "low" || o.exposed.contains(&port.port) {
            continue;
        }
        let ip = o.ip.clone().unwrap_or_default();
        p.emit(
            Event::new(
                "port_open",
                format!("{ip}:{}", port.port),
                format!(
                    "Port {} ({}) is open to the internet on {ip}. {}",
                    port.port, port.service, port.why
                ),
            )
            .with(json!({ "port": port.port, "service": port.service, "risk": port.risk })),
        );
    }
    let was_exposed = p.store.lock().unwrap().state("probe_exposed").ok().flatten().is_some();
    if o.exposed.is_empty() {
        if was_exposed {
            let _ = p.store.lock().unwrap().delete_state("probe_exposed");
        }
        return;
    }
    let list = o.exposed.iter().map(u16::to_string).collect::<Vec<_>>().join(" and ");
    log(&format!(
        "WARNING: this probe's port {list} can be reached from the internet. Remove the port forward or firewall rule: the probe is for your LAN or tailnet only."
    ));
    if !was_exposed {
        let _ = p.store.lock().unwrap().set_state("probe_exposed", &list);
        p.emit(
            Event::new(
                "probe_exposed",
                o.ip.clone().unwrap_or_default(),
                format!(
                    "This probe can be reached from the internet on port {list}. Remove the port forward on your router: the probe is for your LAN or tailnet only."
                ),
            )
            .with(json!({ "ports": o.exposed })),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_open_ports_and_the_probes_own() {
        let v = json!({
            "ip": "203.0.113.7",
            "hosting": false,
            "ports": [
                { "port": 3389, "service": "Remote Desktop", "risk": "high", "why": "Attacked all day.", "state": "open" },
                { "port": 22, "service": "SSH", "risk": "medium", "why": "x", "state": "closed" },
                { "port": 8443, "service": "HTTPS (alt)", "risk": "low", "why": "y", "state": "open" }
            ],
            "also": [{ "port": 9330, "state": "filtered" }, { "port": 8443, "state": "open" }]
        });
        let o = read(&v, &[9330, 8443], 1);
        assert_eq!(o.open.iter().map(|p| p.port).collect::<Vec<_>>(), [3389, 8443]);
        assert_eq!(o.exposed, [8443]);
        assert_eq!(o.checked, 5);
        assert_eq!(o.ip.as_deref(), Some("203.0.113.7"));
    }
}
