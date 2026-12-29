//! Each check: what it measures, what it stores, and when it raises an event.

use std::collections::HashMap;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::config::{Target, Thresholds};
use super::ddns::{Outcome, Updater};
use super::events::Event;
use super::live;
use super::ping::{self, Method};
use super::{Probe, now};

// ---------------------------------------------------------------- latency

/// Echoes sent to each anchor in a round.
const ECHOES: usize = 3;
/// Rounds in a row with no answer from any internet anchor before the link is down (30 s).
const DOWN_ROUNDS: u32 = 3;

#[derive(Debug, Clone)]
pub struct Anchor {
    pub name: String,
    pub ip: Option<IpAddr>,
    pub tcp_port: Option<u16>,
    /// A public address, so it says whether the internet answers. The router doesn't.
    pub internet: bool,
}

/// Finds each anchor's address, and with TCP connects, a port that answers.
pub fn resolve_anchors(p: &Probe) -> Vec<Anchor> {
    let anchors: Vec<Anchor> = std::thread::scope(|s| {
        let handles: Vec<_> = p
            .cfg
            .latency
            .anchors
            .iter()
            .map(|name| {
                s.spawn(move || {
                    let ip = if name == "router" { ping::default_gateway() } else { ping::resolve(name) };
                    let tcp_port = match (p.method, ip) {
                        (Method::Tcp, Some(ip)) => ping::tcp_port_for(ip),
                        _ => None,
                    };
                    Anchor {
                        name: name.clone(),
                        ip,
                        tcp_port,
                        internet: name != "router" && ip.is_some_and(is_public),
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut live = p.live.lock().unwrap();
    for a in &anchors {
        let note = match (a.ip, p.method, a.tcp_port) {
            (None, _, _) if a.name == "router" => {
                Some("Couldn't find the default gateway. Run with --network host.".into())
            }
            (None, _, _) => Some(format!("Couldn't find {}.", a.name)),
            (Some(_), Method::Tcp, None) => Some(format!(
                "Doesn't answer TCP on ports {}, and ICMP isn't allowed here.",
                ping::TCP_PORTS.map(|p| p.to_string()).join(", ")
            )),
            _ => None,
        };
        let entry = match live.anchor_mut(&a.name) {
            Some(e) => e,
            None => {
                live.anchors.push(live::Anchor { name: a.name.clone(), ..Default::default() });
                live.anchors.last_mut().unwrap()
            }
        };
        entry.ip = a.ip.map(|i| i.to_string());
        entry.tcp_port = a.tcp_port;
        entry.note = note;
    }
    anchors
}

/// Tracks the link between rounds.
#[derive(Debug, Default)]
pub struct LinkState {
    silent_rounds: u32,
    down_since: Option<i64>,
}

/// One round: a few echoes to each anchor, stored as samples. Raises link_down and link_up.
pub fn latency_round(p: &Probe, anchors: &[Anchor], link: &mut LinkState) {
    let results: Vec<(&Anchor, usize)> = std::thread::scope(|s| {
        let handles: Vec<_> = anchors
            .iter()
            .filter_map(|a| {
                let ip = a.ip?;
                let port = match p.method {
                    Method::Tcp => a.tcp_port?,
                    _ => 0,
                };
                Some(s.spawn(move || {
                    let mut answered = 0;
                    for i in 0..ECHOES {
                        if i > 0 {
                            std::thread::sleep(Duration::from_millis(300));
                        }
                        let rtt = ping::once(p.method, ip, port);
                        answered += usize::from(rtt.is_some());
                        let _ = p.store.lock().unwrap().sample(now(), "latency", &a.name, rtt);
                    }
                    (a, answered)
                }))
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let internet: Vec<&(&Anchor, usize)> = results.iter().filter(|(a, _)| a.internet).collect();
    if internet.is_empty() {
        return;
    }
    if internet.iter().any(|(_, n)| *n > 0) {
        link.silent_rounds = 0;
        if let Some(since) = link.down_since.take() {
            let secs = now() - since;
            p.live.lock().unwrap().link = live::Link { up: true, since: now() };
            p.emit(
                Event::new(
                    "link_up",
                    "internet",
                    format!("The connection is back after {}.", duration(secs)),
                )
                .with(json!({ "down_seconds": secs })),
            );
        }
        return;
    }
    link.silent_rounds += 1;
    if link.silent_rounds == DOWN_ROUNDS && link.down_since.is_none() {
        let since = now() - 10 * i64::from(DOWN_ROUNDS - 1);
        link.down_since = Some(since);
        p.live.lock().unwrap().link = live::Link { up: false, since };
        let names: Vec<&str> = internet.iter().map(|(a, _)| a.name.as_str()).collect();
        let router = results.iter().find(|(a, _)| a.name == "router").map(|(_, n)| *n > 0);
        let hint = match router {
            Some(true) => " The router answers, so the problem is past it: the modem or the provider.",
            Some(false) => " The router isn't answering either.",
            None => "",
        };
        p.emit(
            Event::new(
                "link_down",
                "internet",
                format!("The connection is down: {} stopped answering.{hint}", list(&names)),
            )
            .with(json!({ "router_answers": router })),
        );
    }
}

/// After each minute's roll-up: updates the live view and raises latency_high and loss_high.
pub fn latency_minute(p: &Probe, at: i64) {
    let t = &p.cfg.thresholds;
    let names: Vec<String> = p.cfg.latency.anchors.clone();
    let link_up = p.live.lock().unwrap().link.up;
    for name in names {
        let (recent, median) = {
            let st = p.store.lock().unwrap();
            let recent =
                st.summaries("latency", &name, at - 60 * (i64::from(t.minutes) + 2)).unwrap_or_default();
            let median = st.median_avg("latency", &name, at - 86_400).ok().flatten();
            (recent, median)
        };
        let Some(last) = recent.last().cloned() else { continue };
        let window: Vec<_> = recent.iter().rev().take(t.minutes as usize).collect();
        let full = window.len() == t.minutes as usize;
        let mut events = Vec::new();
        {
            let mut live = p.live.lock().unwrap();
            let Some(a) = live.anchor_mut(&name) else { continue };
            a.last = Some(last.clone());
            a.median_ms = median.map(|(m, _)| m);

            // Latency: needs half an hour of history to know what's usual.
            if let Some((usual, n)) = median.filter(|(_, n)| *n >= 30) {
                let bar = (usual * t.latency_factor).max(t.latency_floor_ms);
                let high = full && window.iter().all(|s| s.avg_ms.is_some_and(|v| v > bar));
                if high && !a.latency_high {
                    a.latency_high = true;
                    let now_ms = last.avg_ms.unwrap_or_default();
                    events.push(
                        Event::new(
                            "latency_high",
                            &name,
                            format!(
                                "Latency to {name} is {} ms, over {} times its usual {} ms, for {} minutes.",
                                round(now_ms),
                                t.latency_factor,
                                round(usual),
                                t.minutes
                            ),
                        )
                        .with(json!({ "latency_ms": now_ms, "usual_ms": usual, "minutes_of_history": n })),
                    );
                } else if a.latency_high && last.avg_ms.is_some_and(|v| v <= bar) {
                    a.latency_high = false;
                }
            }

            // Loss: link_down covers a connection that's gone.
            let lossy = full && link_up && window.iter().all(|s| s.loss() > t.loss);
            if lossy && !a.loss_high {
                a.loss_high = true;
                let share = window.iter().map(|s| s.loss()).sum::<f64>() / window.len() as f64;
                events.push(
                    Event::new(
                        "loss_high",
                        &name,
                        format!(
                            "{name} lost {}% of packets for {} minutes.",
                            (share * 100.0).round(),
                            t.minutes
                        ),
                    )
                    .with(json!({ "loss": share })),
                );
            } else if a.loss_high && last.loss() <= t.loss {
                a.loss_high = false;
            }
        }
        for e in events {
            p.emit(e);
        }
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            !(v.is_loopback()
                || v.is_unspecified()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

// ---------------------------------------------------------------- public IP and dynamic DNS

#[derive(Default)]
pub struct DdnsState {
    updater: Option<Updater>,
    /// Each record and the address it was last brought up to date with.
    synced: Vec<(String, String)>,
    /// The last error for each record, so a failure is raised once, not every 2 minutes.
    errors: HashMap<String, String>,
}

/// Reads both public addresses, raises ip_changed and ipv6_changed, then keeps DNS current.
pub fn public_ip(p: &Probe, ddns: &mut DdnsState) {
    let v4 = address(p, &p.cfg.endpoints.v4, false);
    let v6 = address(p, &p.cfg.endpoints.v6, true);
    let checked = now();

    let mut errors = Vec::new();
    for (family, kind, key, got) in
        [("IPv4", "ip_changed", "ipv4", &v4), ("IPv6", "ipv6_changed", "ipv6", &v6)]
    {
        let Ok(Some(ip)) = got else {
            if let Err(e) = got {
                errors.push(format!("{family}: {e}"));
            }
            continue;
        };
        let before = p.store.lock().unwrap().state(key).ok().flatten();
        if before.as_deref() == Some(ip.as_str()) {
            continue;
        }
        let _ = p.store.lock().unwrap().set_state(key, ip);
        let network = network_of(p, ip);
        if family == "IPv4" || p.live.lock().unwrap().public.network.is_none() {
            p.live.lock().unwrap().public.network = network.clone();
        }
        // The first address seen is a starting point, not a change.
        if let Some(old) = before {
            let on = network.as_deref().map(|n| format!(" ({n})")).unwrap_or_default();
            p.emit(
                Event::new(kind, family, format!("Public {family} changed from {old} to {ip}{on}."))
                    .with(json!({ "from": old, "to": ip, "network": network })),
            );
        }
    }

    {
        let mut live = p.live.lock().unwrap();
        let public = &mut live.public;
        public.ipv4 = v4.as_ref().ok().cloned().flatten().or(public.ipv4.take());
        // No IPv6 answer means no IPv6 here; an error keeps the last one.
        if let Ok(v) = &v6 {
            public.ipv6 = v.clone();
        }
        public.checked_at = Some(checked);
        public.error = if errors.is_empty() { None } else { Some(errors.join(" ")) };
    }

    let v4 = v4.ok().flatten();
    let v6 = v6.ok().flatten();
    sync_ddns(p, ddns, v4, v6);
}

/// The caller's address on one family. Ok(None) when there's no route on that family.
fn address(p: &Probe, url: &str, v6: bool) -> Result<Option<String>, String> {
    match p.http.get(url).header("accept", "application/json").call() {
        Ok(mut res) if res.status().is_success() => {
            let text = res.body_mut().read_to_string().unwrap_or_default();
            let v: Value =
                serde_json::from_str(&text).map_err(|_| "the address service sent no JSON".to_string())?;
            Ok(v.get("ip").and_then(Value::as_str).map(String::from))
        }
        Ok(res) => Err(format!("the address service answered {}", res.status().as_u16())),
        // No IPv6 route (or no IPv4) shows up as a failed connection or an unreachable network.
        Err(ureq::Error::ConnectionFailed | ureq::Error::HostNotFound) => Ok(None),
        Err(ureq::Error::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::AddrNotAvailable
            ) =>
        {
            Ok(None)
        }
        // Without IPv6, the IPv6-only host doesn't even resolve, or can't be reached.
        Err(e) if v6 && !matches!(e, ureq::Error::Timeout(_)) => Ok(None),
        Err(e) => Err(describe(&e)),
    }
}

/// "AS7922 Comcast Cable Communications, LLC", when there's a key.
fn network_of(p: &Probe, ip: &str) -> Option<String> {
    let v = p.server(&format!("/ip/{}", crate::api::seg(ip)))?.ok()?;
    let asn = v.pointer("/network/asn").and_then(Value::as_u64)?;
    Some(match v.pointer("/network/org").and_then(Value::as_str) {
        Some(org) => format!("AS{asn} {org}"),
        None => format!("AS{asn}"),
    })
}

/// Where a Tailscale machine is on the tailnet, by its Tailscale name (or its MagicDNS name).
pub fn tailscale_address(ts: &live::Tailscale, machine: &str) -> Result<String, String> {
    let want = machine.trim().split('.').next().unwrap_or_default().to_lowercase();
    let me = ts.host.as_deref().map(str::to_lowercase);
    if me.as_deref() == Some(want.as_str()) {
        return ts.ip.clone().ok_or_else(|| format!("Tailscale hasn't given {machine} an address yet."));
    }
    match ts.peers.iter().find(|p| p.name.to_lowercase() == want) {
        Some(peer) => peer.ip.clone().ok_or_else(|| format!("{machine} has no Tailscale address yet.")),
        None => Err(format!(
            "No machine called {machine} on the tailnet. Use its name from the Machines page in Tailscale, such as {}.",
            ts.peers.first().map(|p| p.name.as_str()).or(ts.host.as_deref()).unwrap_or("mini")
        )),
    }
}

/// What a name follows.
#[derive(Debug, Clone, PartialEq)]
enum Via {
    Public,
    /// A Tailscale machine, by its name.
    Tailscale(String),
    /// A device on this network, by what it's called.
    Local(String),
}

impl Via {
    fn tailscale(&self) -> Option<String> {
        if let Via::Tailscale(m) = self { Some(m.clone()) } else { None }
    }
    fn local(&self) -> Option<String> {
        if let Via::Local(d) = self { Some(d.clone()) } else { None }
    }
}

/// Where a device is on this network now, and what it's called: by its MAC address in the
/// latest look at the network, or `probe` for the machine the probe runs on. `None` until the
/// network has been looked at.
pub fn local_address(target: &str, lan: Option<&live::Lan>) -> Result<Option<(String, String)>, String> {
    let target = target.trim();
    if target == super::config::THIS_PROBE {
        return match super::pairing::lan_address() {
            Some(ip) => Ok(Some((ip, "this probe's machine".to_string()))),
            None => Err("Couldn't find this probe's address on the network.".into()),
        };
    }
    let Some(mac) = super::lan::normalize_mac(target) else {
        return Err(format!("\"{target}\" isn't a MAC address, such as aa:bb:cc:dd:ee:ff."));
    };
    let Some(lan) = lan else { return Ok(None) };
    if lan.checked_at.is_none() {
        return Ok(None);
    }
    match lan.devices.iter().filter(|d| d.mac == mac).max_by_key(|d| d.last_seen) {
        Some(d) => Ok(Some((
            d.ip.clone(),
            d.name.clone().or_else(|| d.vendor.clone()).unwrap_or_else(|| mac.clone()),
        ))),
        None => Err(format!(
            "The probe hasn't seen {mac} on the network lately. Check that the device is on and connected. A phone or laptop with a private Wi-Fi address uses a different one on each network: look it up in the device's Wi-Fi settings."
        )),
    }
}

fn sync_ddns(p: &Probe, st: &mut DdnsState, v4: Option<String>, v6: Option<String>) {
    use super::config::Record;
    let Some(cfg) = &p.cfg.ddns else { return };
    let cf = &cfg.cloudflare;
    let (tailscale, lan) = {
        let l = p.live.lock().unwrap();
        (l.integrations.tailscale.clone(), l.lan.clone())
    };
    // Each record and where it should point, with what it follows.
    let mut targets: Vec<(String, String, Via)> = Vec::new();
    let mut problems: Vec<(String, String)> = Vec::new();
    for record in &cf.records {
        match record {
            Record::Public(name) => {
                for ip in [&v4, if cf.ipv6 { &v6 } else { &None }].into_iter().flatten() {
                    targets.push((name.clone(), ip.clone(), Via::Public));
                }
            }
            Record::Device(d) => match &tailscale {
                // Not read yet, just after the start: next time.
                None => {}
                Some(ts) if ts.error.is_some() || ts.checked_at.is_none() => {
                    if let Some(e) = &ts.error {
                        problems.push((
                            format!("{} A", d.name),
                            format!("Couldn't follow {} on Tailscale: {e}", d.tailscale),
                        ));
                    }
                }
                Some(ts) => match tailscale_address(ts, &d.tailscale) {
                    Ok(ip) => targets.push((d.name.clone(), ip, Via::Tailscale(d.tailscale.clone()))),
                    Err(e) => problems.push((format!("{} A", d.name), e)),
                },
            },
            Record::Local(l) => match local_address(&l.lan, lan.as_ref()) {
                Ok(Some((ip, called))) => targets.push((l.name.clone(), ip, Via::Local(called))),
                // The network hasn't been looked at yet, just after the start: next time.
                Ok(None) => {}
                Err(e) => problems.push((format!("{} A", l.name), e)),
            },
        }
    }
    let want: Vec<(String, String)> = targets.iter().map(|(n, ip, _)| (n.clone(), ip.clone())).collect();
    if want == st.synced && st.errors.is_empty() && problems.is_empty() {
        return;
    }
    if st.updater.is_none() {
        match Updater::new(cf) {
            Ok(u) => st.updater = Some(u),
            Err(e) => {
                p.live.lock().unwrap().set_off("ddns", e.to_string());
                return;
            }
        }
    }
    let updater = st.updater.as_mut().unwrap();
    let mut rows = Vec::new();
    let mut all_ok = problems.is_empty();
    for (label, msg) in problems {
        rows.push(live::Record {
            name: label.clone(),
            checked_at: Some(now()),
            error: Some(msg.clone()),
            ..Default::default()
        });
        fail(p, &mut st.errors, &label, msg);
    }
    for (name, ip, via) in &targets {
        let kind = if ip.contains(':') { "AAAA" } else { "A" };
        let label = format!("{name} {kind}");
        let on = match via {
            Via::Public => String::new(),
            Via::Tailscale(m) => format!(", {m} on Tailscale"),
            Via::Local(d) => format!(", {d} on this network"),
        };
        let mut row = live::Record {
            name: label.clone(),
            checked_at: Some(now()),
            tailscale: via.tailscale(),
            local: via.local(),
            ..Default::default()
        };
        match updater.sync(name, ip) {
            Ok(Outcome::Current) => {
                row.content = Some(ip.clone());
                st.errors.remove(&label);
            }
            Ok(Outcome::Updated { from }) => {
                row.content = Some(ip.clone());
                row.updated_at = Some(now());
                st.errors.remove(&label);
                p.emit(
                    Event::new(
                        "ddns_updated",
                        &label,
                        format!("{name} ({kind}) now points at {ip}{on}, was {from}."),
                    )
                    .with(json!({ "record": name, "type": kind, "from": from, "to": ip, "tailscale": via.tailscale(), "local": via.local() })),
                );
            }
            Ok(Outcome::Missing) if kind == "AAAA" => continue,
            Ok(Outcome::Missing) => {
                all_ok = false;
                let msg = format!(
                    "{name} has no A record at Cloudflare. Create it once; the probe keeps it current."
                );
                row.error = Some(msg.clone());
                fail(p, &mut st.errors, &label, msg);
            }
            Err(e) => {
                all_ok = false;
                let mut msg = format!("Couldn't update {name} ({kind}): {e}");
                if via != &Via::Public && e.to_string().to_lowercase().contains("proxied") {
                    msg.push_str(" A name for a device's own address must be DNS only: turn off its proxy (the grey cloud) in Cloudflare.");
                }
                row.error = Some(msg.clone());
                fail(p, &mut st.errors, &label, msg);
            }
        }
        rows.push(row);
    }
    if all_ok {
        st.synced = want;
    }
    let mut live = p.live.lock().unwrap();
    live.clear_off("ddns");
    // Keep when each record was last changed.
    let before = live.ddns.take().unwrap_or_default();
    for r in &mut rows {
        if r.updated_at.is_none() {
            r.updated_at = before.iter().find(|b| b.name == r.name).and_then(|b| b.updated_at);
        }
    }
    live.ddns = Some(rows);
}

fn fail(p: &Probe, errors: &mut HashMap<String, String>, label: &str, msg: String) {
    if errors.get(label) != Some(&msg) {
        errors.insert(label.into(), msg.clone());
        p.emit(Event::new("ddns_failed", label, msg));
    }
}

// ---------------------------------------------------------------- services

/// A round-trip time and what the service said, or why it failed.
type ServiceResult = Result<(f64, Option<String>), String>;

const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks every service at once, then raises service_down and service_up.
pub fn services_round(p: &Probe) {
    let results: Vec<(String, ServiceResult)> = std::thread::scope(|s| {
        let handles: Vec<_> = p
            .cfg
            .services
            .iter()
            .map(|svc| {
                s.spawn(move || {
                    let target = svc.target().expect("checked when the settings were read");
                    let r = match &target {
                        Target::Http(url) => http_check(p, url, svc.insecure),
                        Target::Tcp(addr) => tcp_check(addr).map(|r| (r, None)),
                        Target::Ping(host) => ping_check(p, host).map(|r| (r, None)),
                    };
                    (svc.name.clone(), r)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let t = &p.cfg.thresholds;
    for (name, r) in results {
        let at = now();
        let _ = p.store.lock().unwrap().sample(at, "service", &name, r.as_ref().ok().map(|(rtt, _)| *rtt));
        let event = {
            let mut live = p.live.lock().unwrap();
            let Some(s) = live.service_mut(&name) else { continue };
            s.checked_at = Some(at);
            match r {
                Ok((rtt, detail)) => {
                    s.rtt_ms = Some(rtt);
                    s.detail = detail;
                    s.failures = 0;
                    let was_down = s.up == Some(false);
                    let since = s.since;
                    if s.up != Some(true) {
                        s.up = Some(true);
                        s.since = Some(at);
                    }
                    was_down.then(|| {
                        let down = since.map(|t| at - t).unwrap_or(0);
                        Event::new(
                            "service_up",
                            &name,
                            format!("{name} is answering again, after {} down.", duration(down)),
                        )
                        .with(json!({ "down_seconds": down }))
                    })
                }
                Err(detail) => {
                    s.rtt_ms = None;
                    s.failures += 1;
                    s.detail = Some(detail.clone());
                    if s.failures >= t.service_failures && s.up != Some(false) {
                        s.up = Some(false);
                        s.since = Some(at);
                        Some(
                            Event::new("service_down", &name, format!("{name} isn't answering: {detail}."))
                                .with(json!({ "detail": detail, "target": s.target })),
                        )
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(e) = event {
            p.emit(e);
        }
    }
}

fn http_check(p: &Probe, url: &str, insecure: bool) -> ServiceResult {
    let agent = if insecure { &p.http_insecure } else { &p.http_service };
    let start = Instant::now();
    match agent.get(url).call() {
        Ok(res) => {
            let code = res.status().as_u16();
            let rtt = ms(start.elapsed());
            if code < 400 {
                Ok((rtt, Some(format!("HTTP {code}"))))
            } else {
                Err(format!("it answered HTTP {code}"))
            }
        }
        Err(e) => Err(describe(&e)),
    }
}

fn tcp_check(addr: &str) -> Result<f64, String> {
    let resolved = addr
        .to_socket_addrs()
        .map_err(|_| format!("couldn't find {}", addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)))?
        .next()
        .ok_or_else(|| format!("couldn't find {addr}"))?;
    let start = Instant::now();
    match TcpStream::connect_timeout(&resolved, SERVICE_TIMEOUT) {
        Ok(_) => Ok(ms(start.elapsed())),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Err("connection refused".into()),
        Err(_) => Err(format!("no answer in {} s", SERVICE_TIMEOUT.as_secs())),
    }
}

fn ping_check(p: &Probe, host: &str) -> Result<f64, String> {
    let ip = ping::resolve(host).ok_or_else(|| format!("couldn't find {host}"))?;
    let port = match p.method {
        Method::Tcp => {
            ping::tcp_port_for(ip).ok_or("ICMP isn't allowed here, and it doesn't answer TCP either")?
        }
        _ => 0,
    };
    (0..3)
        .find_map(|_| ping::once(p.method, ip, port))
        .ok_or_else(|| format!("no answer in {} s", ping::TIMEOUT.as_secs() * 3))
}

pub fn describe(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => format!("no answer in {} s", SERVICE_TIMEOUT.as_secs()),
        ureq::Error::HostNotFound => "couldn't find the host".into(),
        ureq::Error::ConnectionFailed => "couldn't connect".into(),
        ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
            "connection refused".into()
        }
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) => {
            "its certificate isn't trusted. Add insecure: true for a self-signed certificate".into()
        }
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------- certificates

/// Reads each certificate, then raises cert_expiring once per threshold.
pub fn certificates(p: &Probe) {
    let results: Vec<(String, anyhow::Result<super::tls::CertInfo>)> = std::thread::scope(|s| {
        let handles: Vec<_> = p
            .cfg
            .certificates
            .iter()
            .map(|host| s.spawn(move || (host.clone(), super::tls::check(host))))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let at = now();
    for (host, r) in results {
        let mut row = live::Certificate { host: host.clone(), checked_at: Some(at), ..Default::default() };
        match r {
            Ok(info) => {
                let days = (info.not_after - at).div_euclid(86_400);
                row.expires_at = Some(info.not_after);
                row.days_left = Some(days);
                row.subject = Some(info.subject.clone());
                row.issuer = Some(info.issuer.clone());
                row.trusted = Some(info.untrusted.is_none());
                // "It has expired" says nothing the expiry date doesn't.
                row.untrusted_reason = info.untrusted.clone().filter(|_| days >= 0);
                if let Some(e) = expiry_event(p, &p.cfg.thresholds, &host, info.not_after, days) {
                    p.emit(e);
                }
            }
            Err(e) => row.error = Some(e.to_string()),
        }
        let mut live = p.live.lock().unwrap();
        match live.certificates.iter_mut().find(|c| c.host == host) {
            Some(c) => *c = row,
            None => live.certificates.push(row),
        }
    }
}

/// The event for the nearest threshold passed, once per certificate and threshold.
fn expiry_event(p: &Probe, t: &Thresholds, host: &str, not_after: i64, days: i64) -> Option<Event> {
    let mut passed: Vec<i64> = t.cert_days.iter().copied().filter(|d| days <= *d).collect();
    passed.sort_unstable();
    let nearest = *passed.first()?;
    let key = format!("cert:{host}:{not_after}:{nearest}");
    let st = p.store.lock().unwrap();
    if st.state(&key).ok().flatten().is_some() {
        return None;
    }
    // Mark the farther thresholds too, so a probe started late sends one event, not several.
    for d in &passed {
        let _ = st.set_state(&format!("cert:{host}:{not_after}:{d}"), "sent");
    }
    let message = if days < 0 {
        format!("The certificate for {host} has expired.")
    } else if days == 0 {
        format!("The certificate for {host} expires today.")
    } else {
        format!("The certificate for {host} expires in {days} day{}.", if days == 1 { "" } else { "s" })
    };
    Some(
        Event::new("cert_expiring", host, message)
            .with(json!({ "expires_at": not_after, "days_left": days })),
    )
}

// ---------------------------------------------------------------- API usage

/// This month's requests, once a day. Reading usage isn't counted as a request.
pub fn usage(p: &Probe) {
    let Some(api) = &p.api else { return };
    match api.v1("/usage") {
        Ok(u) => {
            p.live.lock().unwrap().usage = Some(live::Usage {
                plan: u.get("plan").and_then(Value::as_str).unwrap_or("?").into(),
                requests_used: u.get("requests_used").and_then(Value::as_u64).unwrap_or(0),
                requests_quota: u.get("requests_quota").and_then(Value::as_u64).unwrap_or(0),
                checked_at: now(),
            });
            p.live.lock().unwrap().clear_off("api");
        }
        Err(e) if e.code == "invalid_key" => {
            p.live
                .lock()
                .unwrap()
                .set_off("api", format!("The Dotquad API doesn't accept the key: {}", e.message));
        }
        Err(_) => {}
    }
}

/// A report card section's problems, the ones that fail first, then by what they cost.
fn findings(section: &Value) -> Vec<live::Finding> {
    let text = |f: &Value, k: &str| f.get(k).and_then(Value::as_str).map(String::from);
    let mut all: Vec<live::Finding> = section
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| {
            Some(live::Finding {
                level: text(f, "level").filter(|l| l == "fail" || l == "warn")?,
                title: text(f, "title")?,
                detail: text(f, "detail"),
                points: f.get("points").and_then(Value::as_i64).unwrap_or(0),
            })
        })
        .collect();
    all.sort_by_key(|f| (f.level != "fail", -f.points));
    all
}

/// Each domain's report card from `/v1/check`, one request each, and where it points.
pub fn domains(p: &Probe) {
    if p.cfg.domains.is_empty() {
        return;
    }
    if !p.reaches_server() {
        p.live
            .lock()
            .unwrap()
            .set_off("domains", "Domain report cards need a Dotquad API key (DOTQUAD_KEY).");
        return;
    }
    p.live.lock().unwrap().clear_off("domains");
    let at = now();
    for domain in &p.cfg.domains {
        let mut row = live::Domain { domain: domain.clone(), checked_at: Some(at), ..Default::default() };
        row.points_to = std::net::ToSocketAddrs::to_socket_addrs(&(domain.as_str(), 443))
            .ok()
            .and_then(|mut a| a.find(|a| a.is_ipv4()))
            .map(|a| a.ip().to_string());
        let answer = p
            .server(&format!(
                "/check/{}",
                percent_encoding::utf8_percent_encode(domain, percent_encoding::NON_ALPHANUMERIC)
            ))
            .expect("checked above");
        match answer {
            Ok(r) => {
                row.grade = r.get("grade").and_then(Value::as_str).map(String::from);
                row.score = r.get("score").and_then(Value::as_i64);
                row.problems = r.get("problems").and_then(Value::as_i64);
                row.sections = r
                    .get("sections")
                    .and_then(Value::as_array)
                    .map(|s| {
                        s.iter()
                            .filter(|s| s.get("status").and_then(Value::as_str) == Some("ok"))
                            .map(|s| live::DomainSection {
                                title: s.get("title").and_then(Value::as_str).unwrap_or("").into(),
                                grade: s.get("grade").and_then(Value::as_str).map(String::from),
                                summary: s.get("summary").and_then(Value::as_str).unwrap_or("").into(),
                                findings: findings(s),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            }
            Err(e) => row.error = Some(e.message),
        }
        let mut live = p.live.lock().unwrap();
        match live.domains.iter_mut().find(|d| d.domain == *domain) {
            Some(d) => *d = row,
            None => live.domains.push(row),
        }
    }
}

// ---------------------------------------------------------------- helpers

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

fn round(v: f64) -> String {
    if v < 10.0 { format!("{v:.1}") } else { format!("{v:.0}") }
}

/// "45 s", "4 min", "2 h 5 min", "3 days".
pub fn ms_text(ms: f64) -> String {
    if ms < 10.0 { format!("{ms:.1} ms") } else { format!("{ms:.0} ms") }
}

pub fn duration(secs: i64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 86_400 => match (s % 3600) / 60 {
            0 => format!("{} h", s / 3600),
            m => format!("{} h {m} min", s / 3600),
        },
        s => format!("{} day{}", s / 86_400, if s / 86_400 == 1 { "" } else { "s" }),
    }
}

/// "a", "a and b", "a, b and c".
fn list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).into(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_to_fix_with_the_worst_first() {
        let section = json!({ "findings": [
            { "level": "warn", "title": "No CAA record", "points": 10 },
            { "level": "fail", "title": "No HSTS", "detail": "Add it.", "points": 15 },
            { "level": "fail", "title": "Old TLS", "points": 20 },
            { "level": "info", "title": "A note" },
            { "level": "fail" },
        ] });
        let f = findings(&section);
        assert_eq!(
            f.iter().map(|f| f.title.as_str()).collect::<Vec<_>>(),
            ["Old TLS", "No HSTS", "No CAA record"]
        );
        assert_eq!(f[1].detail.as_deref(), Some("Add it."));
        assert!(findings(&json!({})).is_empty());
    }

    #[test]
    fn formats_durations_and_lists() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(240), "4 min");
        assert_eq!(duration(7200), "2 h");
        assert_eq!(duration(7500), "2 h 5 min");
        assert_eq!(duration(86_400 * 3), "3 days");
        assert_eq!(list(&["1.1.1.1"]), "1.1.1.1");
        assert_eq!(list(&["1.1.1.1", "8.8.8.8"]), "1.1.1.1 and 8.8.8.8");
        assert_eq!(list(&["a", "b", "c"]), "a, b and c");
    }

    fn tailnet() -> live::Tailscale {
        live::Tailscale {
            host: Some("ugreen-nas".into()),
            ip: Some("100.64.0.2".into()),
            peers: vec![
                live::TailscalePeer {
                    name: "mini".into(),
                    ip: Some("100.64.0.7".into()),
                    ..Default::default()
                },
                live::TailscalePeer { name: "phone".into(), ip: None, ..Default::default() },
            ],
            checked_at: Some(1),
            ..Default::default()
        }
    }

    #[test]
    fn finds_a_tailscale_machine_by_name() {
        let ts = tailnet();
        assert_eq!(tailscale_address(&ts, "mini").unwrap(), "100.64.0.7");
        assert_eq!(tailscale_address(&ts, "Mini.tail1234.ts.net").unwrap(), "100.64.0.7", "a MagicDNS name");
        assert_eq!(tailscale_address(&ts, "ugreen-nas").unwrap(), "100.64.0.2", "the probe's own machine");
        assert!(tailscale_address(&ts, "phone").unwrap_err().contains("no Tailscale address"));
        assert!(tailscale_address(&ts, "tv").unwrap_err().contains("No machine called tv"));
    }

    #[test]
    fn keeps_device_names_at_their_tailscale_address() {
        use httpmock::prelude::*;
        let server = MockServer::start();
        let ok = |r: Value| json!({ "success": true, "errors": [], "result": r }).to_string();
        server.mock(|when, then| {
            when.method(GET).path("/zones").query_param("name", "example.com");
            then.status(200).body(ok(json!([{ "id": "z1" }])));
        });
        server.mock(|when, then| {
            when.method(GET).path("/zones").query_param_exists("name");
            then.status(200).body(ok(json!([])));
        });
        for (name, content) in [("home.example.com", "203.0.113.7"), ("mini.example.com", "100.64.0.1")] {
            let id = name.split('.').next().unwrap().to_string();
            let body = ok(json!([{ "id": id, "content": content }]));
            server.mock(move |when, then| {
                when.method(GET)
                    .path("/zones/z1/dns_records")
                    .query_param("type", "A")
                    .query_param("name", name);
                then.status(200).body(body);
            });
        }
        let moved = server.mock(|when, then| {
            when.method(PATCH)
                .path("/zones/z1/dns_records/mini")
                .json_body(json!({ "content": "100.64.0.7" }));
            then.status(200).body(ok(json!({ "id": "mini" })));
        });
        let yaml = format!(
            "integrations: {{ tailscale: true }}\nddns:\n  cloudflare:\n    token: t\n    api: {}\n    ipv6: false\n    records:\n      - home.example.com\n      - {{ name: mini.example.com, tailscale: mini }}\n      - {{ name: tv.example.com, tailscale: tv }}\n",
            server.base_url()
        );
        let cfg = super::super::config::Config::parse(&yaml).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = Probe::new(cfg, dir.path(), super::super::store::Store::memory(), false);
        p.live.lock().unwrap().integrations.tailscale = Some(tailnet());
        let mut st = DdnsState::default();
        sync_ddns(&p, &mut st, Some("203.0.113.7".into()), None);
        moved.assert();
        let rows = p.live.lock().unwrap().ddns.clone().unwrap();
        let row = |n: &str| rows.iter().find(|r| r.name == n).unwrap().clone();
        assert_eq!(row("home.example.com A").content.as_deref(), Some("203.0.113.7"));
        assert_eq!(row("mini.example.com A").content.as_deref(), Some("100.64.0.7"));
        assert_eq!(row("mini.example.com A").tailscale.as_deref(), Some("mini"));
        assert!(row("tv.example.com A").error.unwrap().contains("No machine called tv"));
        let events = p.store.lock().unwrap().events(10, 0).unwrap();
        assert!(
            events.iter().any(|e| e["kind"] == "ddns_updated"
                && e["message"].as_str().unwrap_or("").contains("mini on Tailscale")),
            "{events:?}"
        );
    }

    #[test]
    fn follows_a_device_on_this_network_by_its_mac() {
        let seen = |mac: &str, ip: &str, name: Option<&str>, at: i64| live::LanDevice {
            ip: ip.into(),
            mac: mac.into(),
            name: name.map(Into::into),
            last_seen: at,
            ..Default::default()
        };
        let lan = live::Lan {
            subnet: "192.168.1.0/24".into(),
            devices: vec![
                seen("aa:bb:cc:00:11:22", "192.168.1.40", Some("Home Assistant"), 10),
                seen("aa:bb:cc:00:11:22", "192.168.1.41", Some("Home Assistant"), 20),
                seen("aa:bb:cc:00:33:44", "192.168.1.50", None, 20),
            ],
            checked_at: Some(20),
        };
        assert_eq!(
            local_address("AA-BB-CC-00-11-22", Some(&lan)).unwrap(),
            Some(("192.168.1.41".into(), "Home Assistant".into())),
            "the latest address, by a MAC written either way"
        );
        assert!(local_address("aa:bb:cc:99:99:99", Some(&lan)).unwrap_err().contains("hasn't seen"));
        assert_eq!(local_address("aa:bb:cc:00:11:22", None).unwrap(), None, "not looked yet");
        assert!(local_address("nas", Some(&lan)).unwrap_err().contains("isn't a MAC address"));
    }

    #[test]
    fn checks_names_for_devices_at_home() {
        use super::super::config::Config;
        let ddns = |r: &str, lan: bool| {
            Config::parse(&format!(
                "lan: {lan}\nddns:\n  cloudflare:\n    token: t\n    records:\n      - {r}\n"
            ))
        };
        assert!(
            ddns("{ name: nas.example.com, lan: probe }", false).is_ok(),
            "the probe's machine needs no scan"
        );
        assert!(ddns("{ name: tv.example.com, lan: 'aa:bb:cc:00:11:22' }", true).is_ok());
        let off = ddns("{ name: tv.example.com, lan: 'aa:bb:cc:00:11:22' }", false).unwrap_err().to_string();
        assert!(off.contains("lan: true"), "{off}");
        let bad = ddns("{ name: tv.example.com, lan: tv }", true).unwrap_err().to_string();
        assert!(bad.contains("isn't a MAC address"), "{bad}");
    }

    #[test]
    fn tells_public_addresses_apart() {
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["192.168.1.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "fd00::1", "fe80::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
