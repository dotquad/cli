//! Routers, read every minute: UniFi, OPNsense and pfSense. Reads only.
//!
//! - **UniFi:** the Network application's official local API (`/proxy/network/integration/v1`),
//!   with an API key from Settings › Control Plane › Integrations. The gateway's uplink rate,
//!   the client count, and devices that drop off. It doesn't report WAN state, so there are no
//!   gateways here: the probe's own latency covers the line.
//! - **OPNsense:** its API, with a key and secret. Gateways (state, latency, loss), the WAN
//!   interfaces' traffic, and the ARP table for clients.
//! - **pfSense:** the REST API package (pfrest, v2), with an API key. The same readings. The
//!   package works until pfSense drops PHP, some time after 26.10; the official API takes over
//!   once it's documented.
//!
//! Each gateway raises `wan_down` and `wan_up`, and a UniFi device `network_device_down` and
//! `network_device_up`, on a change from a known state.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::config::{Opnsense, Pfsense, Unifi};
use super::events::Event;
use super::{Probe, checks, live, now};

/// A reading of a router's WAN byte counters: (when, received, sent).
type Reading = (i64, u64, u64);

/// The last reading of each router, for a rate.
static COUNTERS: Mutex<Option<HashMap<String, Reading>>> = Mutex::new(None);

pub fn check(p: &Probe) -> Vec<live::Router> {
    let i = &p.cfg.integrations;
    let mut out = Vec::new();
    if let Some(c) = &i.unifi {
        out.push(unifi(p, c));
    }
    if let Some(c) = &i.opnsense {
        out.push(opnsense(p, c));
    }
    if let Some(c) = &i.pfsense {
        out.push(pfsense(p, c));
    }
    let before = p.live.lock().unwrap().integrations.routers.clone();
    for e in changes(&before, &out) {
        p.emit(e);
    }
    out
}

/// The events between two rounds: gateways and devices that changed from a known state.
pub fn changes(before: &[live::Router], now_: &[live::Router]) -> Vec<Event> {
    let mut events = Vec::new();
    for r in now_ {
        let Some(old) = before.iter().find(|b| b.id == r.id) else { continue };
        if r.error.is_some() || old.error.is_some() {
            continue;
        }
        for g in &r.gateways {
            let Some(was) = old.gateways.iter().find(|o| o.name == g.name) else { continue };
            match (was.up, g.up) {
                (Some(true), Some(false)) => {
                    let backup = r.gateways.iter().find(|o| o.name != g.name && o.up == Some(true));
                    let msg = match backup {
                        Some(b) => {
                            format!("{} on {} is down. {} is carrying the traffic.", g.name, r.name, b.name)
                        }
                        None => format!("{} on {} is down.", g.name, r.name),
                    };
                    events.push(Event::new("wan_down", &g.name, msg).with(json!({
                        "router": r.id, "detail": g.detail, "backup": backup.map(|b| b.name.clone()),
                    })));
                }
                (Some(false), Some(true)) => {
                    let down = was.since.map(|t| super::now() - t).unwrap_or(0);
                    events.push(
                        Event::new(
                            "wan_up",
                            &g.name,
                            format!("{} on {} is up again after {}.", g.name, r.name, checks::duration(down)),
                        )
                        .with(json!({ "router": r.id, "down_seconds": down })),
                    );
                }
                _ => {}
            }
        }
        for d in &r.devices_offline {
            if !old.devices_offline.contains(d) {
                events.push(
                    Event::new("network_device_down", d, format!("{d} dropped off {}.", r.name))
                        .with(json!({ "router": r.id })),
                );
            }
        }
        for d in &old.devices_offline {
            if !r.devices_offline.contains(d) {
                events.push(
                    Event::new("network_device_up", d, format!("{d} is back on {}.", r.name))
                        .with(json!({ "router": r.id })),
                );
            }
        }
    }
    events
}

/// Keeps `since` across rounds, so a gateway knows when it last changed.
fn keep_since(p: &Probe, r: &mut live::Router) {
    let l = p.live.lock().unwrap();
    let old = l.integrations.routers.iter().find(|o| o.id == r.id);
    let at = r.checked_at;
    for g in &mut r.gateways {
        let was = old.and_then(|o| o.gateways.iter().find(|x| x.name == g.name));
        g.since = match was {
            Some(w) if w.up == g.up => w.since,
            _ => at,
        };
    }
}

fn base(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

fn row(id: &str, name: &str, url: &str) -> live::Router {
    live::Router {
        id: id.into(),
        name: name.into(),
        url: base(url),
        checked_at: Some(now()),
        ..Default::default()
    }
}

/// Bits a second from two readings of byte counters. None on the first round or a reset.
fn rate(id: &str, at: i64, rx: u64, tx: u64) -> (Option<f64>, Option<f64>) {
    let mut c = COUNTERS.lock().unwrap();
    let map = c.get_or_insert_with(HashMap::new);
    let prev = map.insert(id.to_string(), (at, rx, tx));
    match prev {
        Some((t, prx, ptx)) if at > t && rx >= prx && tx >= ptx => {
            let dt = (at - t) as f64;
            (Some((rx - prx) as f64 * 8.0 / dt), Some((tx - ptx) as f64 * 8.0 / dt))
        }
        _ => (None, None),
    }
}

/// A number given as a number or as text with a unit: 1.2, "1.2", "1.2 ms", "0.0 %".
pub fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let t: String =
                s.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-').collect();
            t.parse().ok()
        }
        _ => None,
    }
}

fn get_json(r: ureq::RequestBuilder<ureq::typestate::WithoutBody>, who: &str) -> Result<Value, String> {
    let mut res = r.call().map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let text = res.body_mut().read_to_string().unwrap_or_default();
    match status {
        200..=299 => serde_json::from_str(&text).map_err(|_| format!("{who} didn't send JSON.")),
        401 | 403 => Err(format!("{who} didn't accept the key.")),
        404 => Err(format!("{who}'s API isn't at that address.")),
        s => Err(format!("{who} answered {s}.")),
    }
}

/// Gateway states from OPNsense and pfSense (dpinger's words): online, degraded or down.
pub fn gateway_state(status: &str) -> (Option<bool>, &'static str) {
    match status.to_ascii_lowercase().as_str() {
        "none" | "online" => (Some(true), "online"),
        "down" | "force_down" | "highloss" => (Some(false), "down"),
        "loss" | "delay" | "delay+loss" | "highdelay" => (Some(true), "degraded"),
        _ => (None, "unknown"),
    }
}

/// Whether a gateway's interface is one of the WANs named in the config.
fn is_wan(names: &[String], candidates: &[Option<&str>]) -> bool {
    candidates.iter().flatten().any(|c| names.iter().any(|n| n.eq_ignore_ascii_case(c)))
}

fn finish(r: &mut live::Router) {
    let up = r.gateways.iter().filter(|g| g.up == Some(true)).count();
    r.failover = r.gateways.len() > 1 && up > 0 && r.gateways.iter().any(|g| g.up == Some(false));
}

// ---------------------------------------------------------------- UniFi

pub(super) fn unifi(p: &Probe, cfg: &Unifi) -> live::Router {
    let mut r = row("unifi", "UniFi", &cfg.url);
    let root = if r.url.contains("/integration") {
        r.url.clone()
    } else {
        format!("{}/proxy/network/integration", r.url)
    };
    let Some(key) = &cfg.api_key else {
        r.error = Some("UniFi wants an API key: set integrations.unifi.api_key, or UNIFI_API_KEY.".into());
        return r;
    };
    let get =
        |path: &str| get_json(p.http_insecure.get(format!("{root}{path}")).header("x-api-key", key), "UniFi");
    let result = (|| -> Result<(), String> {
        let sites = get("/v1/sites?limit=200")?;
        let site = pick_site(&sites, cfg.site.as_deref()).ok_or_else(|| match &cfg.site {
            Some(s) => format!("UniFi has no site called {s}."),
            None => "UniFi has no sites.".into(),
        })?;
        let devices = get(&format!("/v1/sites/{site}/devices?limit=200"))?;
        let clients = get(&format!("/v1/sites/{site}/clients?limit=1")).ok();
        let gw = read_unifi_devices(&mut r, &devices);
        r.traffic_note = match gw {
            None => Some(
                "UniFi didn't list a gateway, such as a Dream Machine or Cloud Gateway, so the internet traffic isn't known."
                    .into(),
            ),
            Some(id) => match get(&format!("/v1/sites/{site}/devices/{id}/statistics/latest")) {
                Ok(s) => read_unifi_stats(&mut r, &s),
                Err(e) => Some(format!("UniFi didn't give the gateway's statistics, for its traffic: {e}")),
            },
        };
        if let Some(n) = &r.traffic_note {
            note_once(n);
        }
        r.clients = clients.as_ref().and_then(|c| c.get("totalCount")).and_then(Value::as_u64);
        Ok(())
    })();
    if let Err(e) = result {
        r.error = Some(e);
    }
    r
}

/// The site's id: the one named (by name, internal reference or id), or the first.
pub fn pick_site(sites: &Value, want: Option<&str>) -> Option<String> {
    let list = sites.get("data")?.as_array()?;
    let found = match want {
        Some(w) => list.iter().find(|s| {
            ["name", "internalReference", "id"].iter().any(|k| s.get(*k).and_then(Value::as_str) == Some(w))
        }),
        None => list.first(),
    };
    found?.get("id")?.as_str().map(String::from)
}

/// Devices and which are offline. Returns the gateway's id, for its statistics.
pub fn read_unifi_devices(r: &mut live::Router, devices: &Value) -> Option<String> {
    let list = devices.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    r.devices = Some(list.len() as u64);
    let mut offline: Vec<String> = list
        .iter()
        .filter(|d| {
            matches!(
                d.get("state").and_then(Value::as_str),
                Some("OFFLINE" | "CONNECTION_INTERRUPTED" | "ISOLATED")
            )
        })
        .map(|d| {
            d.get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .or_else(|| d.get("model").and_then(Value::as_str))
                .unwrap_or("A device")
                .to_string()
        })
        .collect();
    offline.sort();
    r.devices_offline = offline;
    list.iter()
        .find(|d| {
            d.get("features")
                .and_then(Value::as_array)
                .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("gateway")))
        })
        .or_else(|| {
            // Some versions don't list features: a gateway's model names it.
            list.iter().find(|d| {
                d.get("model").and_then(Value::as_str).is_some_and(|m| {
                    let m = m.to_ascii_uppercase();
                    ["UDM", "UCG", "UXG", "UDR", "UX", "EFG", "DREAM", "CLOUD GATEWAY", "EXPRESS"]
                        .iter()
                        .any(|g| m.starts_with(g))
                })
            })
        })
        .and_then(|d| d.get("id").and_then(Value::as_str).map(String::from))
}

/// The gateway's latest statistics: its uplink is the internet line. Bytes a second, as unifly
/// and the older API read it. Where there's no uplink, the first rates anywhere in them, such as
/// a WAN port's. A note, when there are none, naming what UniFi did send.
pub fn read_unifi_stats(r: &mut live::Router, stats: &Value) -> Option<String> {
    fn rates(v: &Value) -> Option<(f64, f64)> {
        if let (Some(rx), Some(tx)) =
            (v.get("rxRateBps").and_then(Value::as_f64), v.get("txRateBps").and_then(Value::as_f64))
        {
            return Some((rx, tx));
        }
        match v {
            Value::Object(o) => o.values().find_map(rates),
            Value::Array(a) => a.iter().find_map(rates),
            _ => None,
        }
    }
    let found = stats.get("uplink").and_then(rates).or_else(|| rates(stats));
    match found {
        Some((rx, tx)) => {
            r.download_bps = Some(rx * 8.0);
            r.upload_bps = Some(tx * 8.0);
            None
        }
        None => {
            let keys: Vec<&str> =
                stats.as_object().map(|o| o.keys().map(String::as_str).collect()).unwrap_or_default();
            Some(format!(
                "UniFi's statistics for the gateway don't include its internet traffic (it sent: {}). Newer UniFi Network versions may add it.",
                if keys.is_empty() { "nothing".to_string() } else { keys.join(", ") }
            ))
        }
    }
}

/// Logs a note the first time it's seen, so `docker logs` says why without repeating it.
fn note_once(n: &str) {
    static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap();
    if last.as_deref() != Some(n) {
        super::log(n);
        *last = Some(n.to_string());
    }
}

// ---------------------------------------------------------------- OPNsense

pub(super) fn opnsense(p: &Probe, cfg: &Opnsense) -> live::Router {
    let mut r = row("opnsense", "OPNsense", &cfg.url);
    let (Some(key), Some(secret)) = (&cfg.key, &cfg.secret) else {
        r.error = Some(
            "OPNsense wants an API key and secret: set integrations.opnsense.key and .secret, or OPNSENSE_KEY and OPNSENSE_SECRET."
                .into(),
        );
        return r;
    };
    let auth = format!("Basic {}", super::integrations::base64(format!("{key}:{secret}").as_bytes()));
    let get = |path: &str| {
        get_json(p.http_insecure.get(format!("{}{path}", r.url)).header("authorization", &auth), "OPNsense")
    };
    let result = (|| -> Result<(Value, Value, Value), String> {
        let gw = get("/api/routes/gateway/status")?;
        let traffic = get("/api/diagnostics/traffic/interface").unwrap_or(Value::Null);
        let arp = get("/api/diagnostics/interface/get_arp").unwrap_or(Value::Null);
        Ok((gw, traffic, arp))
    })();
    match result {
        Ok((gw, traffic, arp)) => {
            read_opnsense(&mut r, &gw, &traffic, &arp, &cfg.wan);
            keep_since(p, &mut r);
        }
        Err(e) => r.error = Some(e),
    }
    r
}

pub fn read_opnsense(r: &mut live::Router, gw: &Value, traffic: &Value, arp: &Value, wan: &[String]) {
    r.gateways = gw
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| {
            let name = g.get("name")?.as_str()?.to_string();
            let status = g.get("status").and_then(Value::as_str).unwrap_or("");
            let (up, state) = gateway_state(status);
            Some(live::Gateway {
                name,
                address: g.get("address").and_then(Value::as_str).filter(|a| *a != "~").map(String::from),
                up,
                state: state.into(),
                detail: g.get("status_translated").and_then(Value::as_str).map(String::from),
                rtt_ms: num(g.get("delay")),
                loss: num(g.get("loss")).map(|l| l / 100.0),
                since: None,
            })
        })
        .collect();
    let (mut rx, mut tx, mut any) = (0u64, 0u64, false);
    for (key, i) in traffic.get("interfaces").and_then(Value::as_object).into_iter().flatten() {
        if is_wan(wan, &[Some(key), i.get("name").and_then(Value::as_str)]) {
            rx += num(i.get("bytes received")).unwrap_or(0.0) as u64;
            tx += num(i.get("bytes transmitted")).unwrap_or(0.0) as u64;
            any = true;
        }
    }
    if any {
        let at = traffic.get("time").and_then(Value::as_f64).map(|t| t as i64).unwrap_or_else(now);
        (r.download_bps, r.upload_bps) = rate("opnsense", at, rx, tx);
    }
    let rows = arp.as_array().or_else(|| arp.get("rows").and_then(Value::as_array));
    r.clients = rows.map(|rows| {
        rows.iter()
            .filter(|e| {
                !is_wan(
                    wan,
                    &[
                        e.get("intf_description").and_then(Value::as_str),
                        e.get("intf").and_then(Value::as_str),
                    ],
                )
            })
            .count() as u64
    });
    finish(r);
}

// ---------------------------------------------------------------- pfSense

pub(super) fn pfsense(p: &Probe, cfg: &Pfsense) -> live::Router {
    let mut r = row("pfsense", "pfSense", &cfg.url);
    let Some(key) = &cfg.api_key else {
        r.error =
            Some("pfSense wants an API key: set integrations.pfsense.api_key, or PFSENSE_API_KEY.".into());
        return r;
    };
    let get = |path: &str| {
        get_json(p.http_insecure.get(format!("{}{path}", r.url)).header("x-api-key", key), "pfSense").map_err(
            |e| {
                if e.contains("isn't at") {
                    "pfSense's REST API isn't there. Install the pfrest package (v2).".into()
                } else {
                    e
                }
            },
        )
    };
    let result = (|| -> Result<(Value, Value, Value), String> {
        let gw = get("/api/v2/status/gateways")?;
        let ifs = get("/api/v2/status/interfaces").unwrap_or(Value::Null);
        let arp = get("/api/v2/diagnostics/arp_table").unwrap_or(Value::Null);
        Ok((gw, ifs, arp))
    })();
    match result {
        Ok((gw, ifs, arp)) => {
            read_pfsense(&mut r, &gw, &ifs, &arp, &cfg.wan, now());
            keep_since(p, &mut r);
        }
        Err(e) => r.error = Some(e),
    }
    r
}

pub fn read_pfsense(r: &mut live::Router, gw: &Value, ifs: &Value, arp: &Value, wan: &[String], at: i64) {
    let data = |v: &Value| v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    r.gateways = data(gw)
        .iter()
        .filter_map(|g| {
            let name = g.get("name")?.as_str()?.to_string();
            let status = g.get("status").and_then(Value::as_str).unwrap_or("");
            let (up, state) = gateway_state(status);
            let sub = g.get("substatus").and_then(Value::as_str).filter(|s| !s.is_empty() && *s != "none");
            Some(live::Gateway {
                name,
                address: g.get("monitorip").and_then(Value::as_str).map(String::from),
                up,
                state: state.into(),
                detail: sub.map(String::from),
                rtt_ms: num(g.get("delay")),
                loss: num(g.get("loss")).map(|l| l / 100.0),
                since: None,
            })
        })
        .collect();
    let (mut rx, mut tx, mut any) = (0u64, 0u64, false);
    for i in data(ifs) {
        if is_wan(wan, &[i.get("name").and_then(Value::as_str), i.get("descr").and_then(Value::as_str)]) {
            rx += num(i.get("inbytes")).unwrap_or(0.0) as u64;
            tx += num(i.get("outbytes")).unwrap_or(0.0) as u64;
            any = true;
        }
    }
    if any {
        (r.download_bps, r.upload_bps) = rate("pfsense", at, rx, tx);
    }
    if arp.get("data").is_some() {
        r.clients = Some(
            data(arp).iter().filter(|e| !is_wan(wan, &[e.get("interface").and_then(Value::as_str)])).count()
                as u64,
        );
    }
    finish(r);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_numbers_with_units() {
        assert_eq!(num(Some(&json!("1.5 ms"))), Some(1.5));
        assert_eq!(num(Some(&json!("0.0 %"))), Some(0.0));
        assert_eq!(num(Some(&json!(12))), Some(12.0));
        assert_eq!(num(Some(&json!("~"))), None);
    }

    #[test]
    fn reads_opnsense() {
        let mut r = live::Router { id: "opnsense".into(), ..Default::default() };
        read_opnsense(
            &mut r,
            &json!({ "items": [
                { "name": "WAN_DHCP", "address": "203.0.113.1", "status": "down", "status_translated": "Offline", "loss": "100.0 %", "delay": "0.0 ms" },
                { "name": "LTE", "address": "~", "status": "none", "status_translated": "Online", "loss": "0.0 %", "delay": "41.2 ms" }
            ], "status": "ok" }),
            &json!({ "interfaces": { "wan": { "name": "WAN", "bytes received": "1000", "bytes transmitted": "500" },
                                     "lan": { "name": "LAN", "bytes received": "9", "bytes transmitted": "9" } }, "time": 100.0 }),
            &json!([{ "ip": "192.168.1.2", "intf_description": "LAN" }, { "ip": "203.0.113.1", "intf_description": "WAN" }]),
            &["wan".into()],
        );
        assert_eq!(r.gateways.len(), 2);
        assert_eq!((r.gateways[0].up, r.gateways[0].state.as_str()), (Some(false), "down"));
        assert_eq!(r.gateways[1].rtt_ms, Some(41.2));
        assert!(r.gateways[0].address.is_some() && r.gateways[1].address.is_none());
        assert!(r.failover);
        assert_eq!(r.clients, Some(1));
        assert_eq!(r.download_bps, None, "the first round has nothing to compare with");
    }

    #[test]
    fn reads_pfsense_with_a_rate() {
        let gw = json!({ "code": 200, "status": "ok", "data": [
            { "name": "WAN_DHCP", "monitorip": "1.1.1.1", "delay": 9.5, "loss": 2.0, "status": "loss", "substatus": "loss" }
        ]});
        let ifs = |rx: u64, tx: u64| {
            json!({ "data": [
                { "name": "wan", "descr": "WAN", "inbytes": rx, "outbytes": tx },
                { "name": "lan", "descr": "LAN", "inbytes": 5, "outbytes": 5 }
            ]})
        };
        let arp = json!({ "data": [{ "ip_address": "192.168.1.5", "interface": "LAN" }, { "ip_address": "192.168.1.6", "interface": "LAN" }] });
        let wan = vec!["wan".to_string()];
        let mut r = live::Router { id: "pfsense".into(), ..Default::default() };
        read_pfsense(&mut r, &gw, &ifs(1_000, 1_000), &arp, &wan, 1_000);
        read_pfsense(&mut r, &gw, &ifs(1_000 + 75_000, 1_000 + 7_500), &arp, &wan, 1_060);
        assert_eq!((r.gateways[0].up, r.gateways[0].state.as_str()), (Some(true), "degraded"));
        assert_eq!(r.gateways[0].loss, Some(0.02));
        assert_eq!(r.download_bps, Some(10_000.0));
        assert_eq!(r.upload_bps, Some(1_000.0));
        assert_eq!(r.clients, Some(2));
        assert!(!r.failover);
    }

    #[test]
    fn reads_unifi() {
        let sites = json!({ "data": [{ "id": "s1", "name": "Default", "internalReference": "default" }, { "id": "s2", "name": "Cabin" }] });
        assert_eq!(pick_site(&sites, None).as_deref(), Some("s1"));
        assert_eq!(pick_site(&sites, Some("Cabin")).as_deref(), Some("s2"));
        assert_eq!(pick_site(&sites, Some("Nope")), None);
        let mut r = live::Router::default();
        let gw = read_unifi_devices(
            &mut r,
            &json!({ "data": [
                { "id": "g", "name": "Dream Router", "features": ["gateway", "switching"], "state": "ONLINE" },
                { "id": "a", "name": "Garage AP", "features": ["accessPoint"], "state": "OFFLINE" }
            ]}),
        );
        assert_eq!(gw.as_deref(), Some("g"));
        assert_eq!(r.devices, Some(2));
        assert_eq!(r.devices_offline, vec!["Garage AP".to_string()]);
        assert_eq!(
            read_unifi_stats(&mut r, &json!({ "uplink": { "rxRateBps": 1_250_000, "txRateBps": 125_000 } })),
            None
        );
        assert_eq!(r.download_bps, Some(10_000_000.0));
    }

    #[test]
    fn finds_unifi_traffic_elsewhere_or_says_why_not() {
        let mut r = live::Router::default();
        let wan =
            json!({ "interfaces": { "wans": [{ "name": "WAN1", "rxRateBps": 500, "txRateBps": 50 }] } });
        assert_eq!(read_unifi_stats(&mut r, &wan), None);
        assert_eq!(r.download_bps, Some(4_000.0));
        let mut r = live::Router::default();
        let note = read_unifi_stats(&mut r, &json!({ "uptimeSec": 9, "cpuUtilizationPct": 3 })).unwrap();
        assert!(
            note.contains("uptimeSec, cpuUtilizationPct") || note.contains("cpuUtilizationPct, uptimeSec"),
            "{note}"
        );
        let devices = json!({ "data": [{ "id": "g1", "model": "UCG Ultra", "state": "ONLINE" }] });
        assert_eq!(read_unifi_devices(&mut r, &devices).as_deref(), Some("g1"));
    }

    #[test]
    fn raises_wan_and_device_events() {
        let gw =
            |name: &str, up: bool| live::Gateway { name: name.into(), up: Some(up), ..Default::default() };
        let before = vec![live::Router {
            id: "opnsense".into(),
            name: "OPNsense".into(),
            gateways: vec![gw("WAN", true), gw("LTE", true)],
            devices_offline: vec!["Garage AP".into()],
            ..Default::default()
        }];
        let after = vec![live::Router {
            id: "opnsense".into(),
            name: "OPNsense".into(),
            gateways: vec![gw("WAN", false), gw("LTE", true)],
            devices_offline: vec!["Office switch".into()],
            ..Default::default()
        }];
        let e = changes(&before, &after);
        let kinds: Vec<_> = e.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec!["wan_down", "network_device_down", "network_device_up"]);
        assert!(e[0].message.contains("LTE is carrying the traffic"));
        assert!(changes(&after, &after).is_empty());
    }
}
