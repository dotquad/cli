//! The probe's own HTTP: a read-only status page, a JSON API and Prometheus metrics.
//!
//! The same routes are served two ways: plain HTTP on port 9330 for the LAN (tiny_http), and
//! HTTPS on port 8443 for paired devices (see `https`). Pairing and device tokens work only
//! over HTTPS, so a token never crosses the network in the clear.

use std::fmt::Write as _;
use std::io::Read;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use tiny_http::{Header, Response, Server};

use super::checks::duration;
use super::live::Live;
use super::pairing;
use super::store::{Device, Table};
use super::{Probe, log};

/// The largest request body read: a pairing request is a few dozen bytes.
pub const MAX_BODY: usize = 16 * 1024;

/// A request, from either port.
pub struct Req {
    pub method: String,
    /// The path and query.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether it came over HTTPS.
    pub secure: bool,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn bearer(&self) -> Option<&str> {
        self.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    fn with(mut self, name: &'static str, value: &str) -> Reply {
        self.headers.push((name, value.into()));
        self
    }
}

pub fn serve(p: Arc<Probe>, server: Server) {
    for mut req in server.incoming_requests() {
        let p = p.clone();
        // Requests are small and few; a thread each keeps a slow client from holding the others.
        std::thread::spawn(move || {
            let mut body = Vec::new();
            let _ = req.as_reader().take(MAX_BODY as u64).read_to_end(&mut body);
            let r = Req {
                method: req.method().as_str().to_uppercase(),
                url: req.url().to_string(),
                headers: req.headers().iter().map(|h| (h.field.to_string(), h.value.to_string())).collect(),
                body,
                secure: false,
            };
            let reply = route(&p, &r);
            let mut res = Response::from_data(reply.body).with_status_code(reply.status);
            for (k, v) in &reply.headers {
                res.add_header(header(k, v));
            }
            let _ = req.respond(res);
        });
    }
}

/// Who's asking.
enum Who {
    /// Plain HTTP with no token set: anyone on the LAN, as in probe 0.1.
    Open,
    /// The token from probe.yaml.
    Owner,
    Device(Device),
    Nobody,
}

fn who(p: &Probe, req: &Req) -> Who {
    let given = req.bearer();
    if let (Some(token), Some(given)) = (&p.cfg.token, given)
        && same(given.as_bytes(), token.as_bytes())
    {
        return Who::Owner;
    }
    if req.secure
        && let Some(given) = given.filter(|g| g.starts_with("dqp_"))
        && let Ok(Some(d)) = p.store.lock().unwrap().device_for(&pairing::hash(given), super::now())
    {
        return Who::Device(d);
    }
    if !req.secure && p.cfg.token.is_none() { Who::Open } else { Who::Nobody }
}

pub fn route(p: &Probe, req: &Req) -> Reply {
    let (path, query) = req.url.split_once('?').unwrap_or((&req.url, ""));
    let param = |name: &str| {
        query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| {
            percent_encoding::percent_decode_str(&v.replace('+', " ")).decode_utf8_lossy().into_owned()
        })
    };
    let method = req.method.as_str();
    match (method, path) {
        ("POST", "/api/v1/pair") if !req.secure => {
            return text(404, "Pairing works only over HTTPS: the https_listen port, 8443 unless changed.\n");
        }
        ("POST", "/api/v1/pair") => return pair(p, req),
        ("GET" | "HEAD" | "DELETE", "/api/v1/device") => {
            let Who::Device(d) = who(p, req) else { return unauthorized(req) };
            if method == "DELETE" {
                let _ = p.store.lock().unwrap().revoke(d.id);
                log(&format!("Unpaired {} at its own request.", d.name));
                return Reply {
                    status: 204,
                    headers: vec![("cache-control", "no-store".into())],
                    body: vec![],
                };
            }
            return json_reply(&json!({ "device": d, "probe": p.about() }));
        }
        ("GET" | "HEAD", _) => {}
        _ => return text(405, "Not supported.\n"),
    }
    let authorized = || !matches!(who(p, req), Who::Nobody);
    match path {
        "/" => {
            html(&page(&p.live.lock().unwrap(), &p.store.lock().unwrap().events(15, 0).unwrap_or_default()))
        }
        "/healthz" => text(200, "ok\n"),
        "/api/v1/status" | "/api/v1/events" | "/api/v1/history" if !authorized() => unauthorized(req),
        "/api/v1/status" => json_reply(&serde_json::to_value(&*p.live.lock().unwrap()).unwrap_or_default()),
        "/api/v1/events" => {
            let limit = param("limit").and_then(|l| l.parse().ok()).unwrap_or(100u32).min(1000);
            let since = param("since").and_then(|s| s.parse().ok()).unwrap_or(0i64);
            match p.store.lock().unwrap().events(limit, since) {
                Ok(e) => json_reply(&json!({ "events": e })),
                Err(_) => text(500, "Couldn't read the events.\n"),
            }
        }
        "/api/v1/history" => {
            let (Some(kind), Some(target)) = (param("kind"), param("target")) else {
                return text(400, "Give kind (latency or service) and target.\n");
            };
            let hours = param("hours").and_then(|h| h.parse().ok()).unwrap_or(24i64).clamp(1, 24 * 90);
            match p.store.lock().unwrap().summaries(&kind, &target, super::now() - hours * 3600) {
                Ok(s) => json_reply(&json!({ "kind": kind, "target": target, "minutes": s })),
                Err(_) => text(500, "Couldn't read the history.\n"),
            }
        }
        "/metrics" if !p.cfg.metrics => text(404, "Metrics are off. Set metrics: true in probe.yaml.\n"),
        "/metrics" if !authorized() => unauthorized(req),
        "/metrics" => {
            let events = p.store.lock().unwrap().export(Table::Events).map(|e| e.len()).unwrap_or(0);
            text(200, &metrics(&p.live.lock().unwrap(), events))
                .with("content-type", "text/plain; version=0.0.4; charset=utf-8")
        }
        _ => text(404, "Not found.\n"),
    }
}

#[derive(Deserialize)]
struct PairRequest {
    code: String,
    /// The device's name, such as "JJ's MacBook Pro", for `dotquad probe devices`.
    name: String,
}

/// Swaps a one-time code for a device token.
fn pair(p: &Probe, req: &Req) -> Reply {
    let Ok(body) = serde_json::from_slice::<PairRequest>(&req.body) else {
        return text(400, "Send JSON: {\"code\": \"K7QF-2M9P\", \"name\": \"this device's name\"}\n");
    };
    let name: String = body.name.trim().chars().filter(|c| !c.is_control()).take(80).collect();
    if name.is_empty() {
        return text(400, "Give the device's name.\n");
    }
    let store = p.store.lock().unwrap();
    let now = super::now();
    let role = match store.take_code(&pairing::hash(&pairing::normalize_code(&body.code)), now) {
        Ok(Some(role)) => role,
        Ok(None) => {
            let mut failures = p.pair_failures.lock().unwrap();
            *failures += 1;
            if *failures >= pairing::MAX_FAILURES {
                *failures = 0;
                let _ = store.clear_codes();
                log(
                    "Too many wrong pairing codes: every open code has stopped working. Make a new one with: dotquad probe pair",
                );
            }
            return text(
                403,
                "That code is wrong, used or expired. Make a new one with: dotquad probe pair\n",
            );
        }
        Err(_) => return text(500, "Couldn't check the code.\n"),
    };
    *p.pair_failures.lock().unwrap() = 0;
    let token = pairing::new_token();
    let Ok(id) = store.add_device(&name, role, &pairing::hash(&token), now) else {
        return text(500, "Couldn't store the device.\n");
    };
    log(&format!("Paired {name} ({} access).", role.as_str()));
    json_reply(&json!({
        "token": token,
        "device": { "id": id, "name": name, "role": role },
        "probe": p.about(),
    }))
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("valid header")
}

fn text(code: u16, body: &str) -> Reply {
    Reply {
        status: code,
        headers: vec![
            ("content-type", "text/plain; charset=utf-8".into()),
            ("cache-control", "no-store".into()),
        ],
        body: body.as_bytes().to_vec(),
    }
}

fn json_reply(v: &serde_json::Value) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", "application/json".into()), ("cache-control", "no-store".into())],
        body: serde_json::to_vec_pretty(v).unwrap_or_default(),
    }
}

fn html(body: &str) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("content-type", "text/html; charset=utf-8".into()),
            ("cache-control", "no-store".into()),
            ("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'".into()),
            ("x-content-type-options", "nosniff".into()),
        ],
        body: body.as_bytes().to_vec(),
    }
}

fn unauthorized(req: &Req) -> Reply {
    let msg = if req.secure {
        "This needs a paired device's token, or the token from probe.yaml: Authorization: Bearer <token>\n"
    } else {
        "This needs the token from probe.yaml: Authorization: Bearer <token>\n"
    };
    text(401, msg).with("www-authenticate", "Bearer")
}

/// Compares secrets in constant time.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------- metrics

/// Prometheus' text format.
pub fn metrics(l: &Live, events: usize) -> String {
    let mut out = String::new();
    let mut family = |name: &str, kind: &str, help: &str, rows: Vec<(String, f64)>| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, v) in rows {
            let _ = writeln!(out, "{name}{labels} {}", num(v));
        }
    };
    let method = serde_json::to_value(l.latency_method)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();
    family(
        "dotquad_probe_info",
        "gauge",
        "The probe's version and how it measures latency.",
        vec![(labels(&[("version", l.version), ("method", &method)]), 1.0)],
    );
    family(
        "dotquad_probe_link_up",
        "gauge",
        "1 when an internet anchor answers.",
        vec![(String::new(), f64::from(u8::from(l.link.up)))],
    );
    let per_anchor = |f: &dyn Fn(&super::store::Summary) -> Option<f64>| {
        l.anchors
            .iter()
            .filter_map(|a| a.last.as_ref().and_then(f).map(|v| (labels(&[("anchor", &a.name)]), v)))
            .collect::<Vec<_>>()
    };
    family(
        "dotquad_probe_latency_seconds",
        "gauge",
        "Average round-trip time to each anchor over the last minute.",
        per_anchor(&|s| s.avg_ms.map(|v| v / 1000.0)),
    );
    family(
        "dotquad_probe_jitter_seconds",
        "gauge",
        "How much latency to each anchor varied over the last minute.",
        per_anchor(&|s| s.jitter_ms.map(|v| v / 1000.0)),
    );
    family(
        "dotquad_probe_loss_ratio",
        "gauge",
        "Share of echoes to each anchor lost over the last minute.",
        per_anchor(&|s| (s.sent > 0).then(|| s.loss())),
    );
    let mut ips = Vec::new();
    if let Some(ip) = &l.public.ipv4 {
        ips.push((labels(&[("family", "4"), ("ip", ip)]), 1.0));
    }
    if let Some(ip) = &l.public.ipv6 {
        ips.push((labels(&[("family", "6"), ("ip", ip)]), 1.0));
    }
    family("dotquad_probe_public_ip_info", "gauge", "This network's public addresses.", ips);
    family(
        "dotquad_probe_service_up",
        "gauge",
        "1 when the service answers, 0 when it's down.",
        l.services
            .iter()
            .filter_map(|s| s.up.map(|u| (labels(&[("service", &s.name)]), f64::from(u8::from(u)))))
            .collect(),
    );
    family(
        "dotquad_probe_service_response_seconds",
        "gauge",
        "How long the service took to answer.",
        l.services
            .iter()
            .filter_map(|s| s.rtt_ms.map(|v| (labels(&[("service", &s.name)]), v / 1000.0)))
            .collect(),
    );
    family(
        "dotquad_probe_certificate_expiry_timestamp_seconds",
        "gauge",
        "When each certificate expires.",
        l.certificates
            .iter()
            .filter_map(|c| c.expires_at.map(|t| (labels(&[("host", &c.host)]), t as f64)))
            .collect(),
    );
    family(
        "dotquad_probe_dns_response_seconds",
        "gauge",
        "How long each resolver took to answer a name nobody has cached.",
        l.resolvers
            .iter()
            .filter_map(|r| r.ms.map(|v| (labels(&[("resolver", &r.address)]), v / 1000.0)))
            .collect(),
    );
    family(
        "dotquad_probe_provider_ok",
        "gauge",
        "1 when the provider's status page reports no problems.",
        l.status_pages
            .iter()
            .filter_map(|p| {
                p.indicator
                    .as_ref()
                    .map(|i| (labels(&[("provider", &p.name)]), f64::from(u8::from(i == "none"))))
            })
            .collect(),
    );
    family(
        "dotquad_probe_domain_score",
        "gauge",
        "Each domain's report card score, out of 100.",
        l.domains
            .iter()
            .filter_map(|d| d.score.map(|v| (labels(&[("domain", &d.domain)]), v as f64)))
            .collect(),
    );
    family(
        "dotquad_probe_ddns_updated_timestamp_seconds",
        "gauge",
        "When each DNS record was last changed by the probe.",
        l.ddns
            .iter()
            .flatten()
            .filter_map(|r| r.updated_at.map(|t| (labels(&[("record", &r.name)]), t as f64)))
            .collect(),
    );
    family(
        "dotquad_probe_events_stored",
        "gauge",
        "Events kept in the probe's history.",
        vec![(String::new(), events as f64)],
    );
    if let Some(u) = &l.usage {
        family(
            "dotquad_probe_api_requests_used",
            "gauge",
            "Dotquad API requests used this month, by every client of the key.",
            vec![(String::new(), u.requests_used as f64)],
        );
        family(
            "dotquad_probe_api_requests_quota",
            "gauge",
            "Dotquad API requests the key's plan allows each month.",
            vec![(String::new(), u.requests_quota as f64)],
        );
    }
    out
}

/// Six decimals at most: microseconds for times in seconds.
fn num(v: f64) -> String {
    let s = format!("{v:.6}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-" { "0".into() } else { s.into() }
}

fn labels(pairs: &[(&str, &str)]) -> String {
    let inner: Vec<String> = pairs
        .iter()
        .map(|(k, v)| {
            format!("{k}=\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
        })
        .collect();
    format!("{{{}}}", inner.join(","))
}

// ---------------------------------------------------------------- the status page

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn ago(t: i64) -> String {
    let s = super::now() - t;
    if s < 5 { "just now".into() } else { format!("{} ago", duration(s)) }
}

fn ms(v: Option<f64>) -> String {
    match v {
        Some(v) if v < 10.0 => format!("{v:.1} ms"),
        Some(v) => format!("{v:.0} ms"),
        None => "–".into(),
    }
}

pub fn page(l: &Live, events: &[serde_json::Value]) -> String {
    let mut b = String::new();
    let host = hostname();
    let _ = write!(
        b,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<title>Dotquad Probe · {host}</title><style>{CSS}</style></head><body><main>
<header><h1>Dotquad Probe</h1><p class="quiet">{host} · version {v} · running for {up}</p></header>"#,
        host = esc(&host),
        v = l.version,
        up = duration(super::now() - l.started_at),
    );

    // Connection
    let (word, class) = if l.link.up { ("Connected", "ok") } else { ("Down", "bad") };
    let _ = write!(
        b,
        r#"<section><h2>Connection <span class="pill {class}">{word}</span></h2><p class="quiet">For {since}. Latency by {how}.</p>
<table><thead><tr><th>Anchor</th><th>Latency</th><th>Usual</th><th>Jitter</th><th>Loss</th></tr></thead><tbody>"#,
        since = duration(super::now() - l.link.since),
        how = esc(l.latency_method.describe()),
    );
    for a in &l.anchors {
        let name = match (&a.ip, a.name == "router") {
            (Some(ip), true) => format!("Router <span class=\"quiet\">{}</span>", esc(ip)),
            _ => esc(&a.name),
        };
        if let Some(note) = &a.note {
            let _ = write!(b, r#"<tr><td>{name}</td><td colspan="4" class="quiet">{}</td></tr>"#, esc(note));
            continue;
        }
        let s = a.last.as_ref();
        let loss = s.map(|s| format!("{:.0}%", s.loss() * 100.0)).unwrap_or_else(|| "–".into());
        let flag = |on: bool| if on { r#" class="bad""# } else { "" };
        let _ = write!(
            b,
            "<tr><td>{name}</td><td{}>{}</td><td>{}</td><td>{}</td><td{}>{loss}</td></tr>",
            flag(a.latency_high),
            ms(s.and_then(|s| s.avg_ms)),
            ms(a.median_ms),
            ms(s.and_then(|s| s.jitter_ms)),
            flag(a.loss_high),
        );
    }
    if l.anchors.iter().all(|a| a.last.is_none() && a.note.is_none()) {
        b.push_str(r#"<tr><td colspan="5" class="quiet">The first minute's results show here after a minute.</td></tr>"#);
    }
    b.push_str("</tbody></table></section>");

    // Public IP
    let p = &l.public;
    let _ = write!(
        b,
        r#"<section><h2>Public IP</h2><dl><dt>IPv4</dt><dd class="mono">{}</dd><dt>IPv6</dt><dd class="mono">{}</dd>"#,
        esc(p.ipv4.as_deref().unwrap_or("–")),
        esc(p.ipv6.as_deref().unwrap_or("None")),
    );
    if let Some(n) = &p.network {
        let _ = write!(b, "<dt>Network</dt><dd>{}</dd>", esc(n));
    }
    b.push_str("</dl>");
    if let Some(e) = &p.error {
        let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
    }
    if let Some(t) = p.checked_at {
        let _ = write!(b, r#"<p class="quiet">Checked {}.</p>"#, ago(t));
    }
    b.push_str("</section>");

    // Dynamic DNS
    if let Some(records) = &l.ddns {
        b.push_str(r#"<section><h2>Dynamic DNS</h2><table><thead><tr><th>Record</th><th>Points at</th><th>Last changed</th></tr></thead><tbody>"#);
        for r in records {
            let changed = r.updated_at.map(ago).unwrap_or_else(|| "Not by this probe".into());
            match &r.error {
                Some(e) => {
                    let _ = write!(
                        b,
                        r#"<tr><td>{}</td><td colspan="2" class="bad">{}</td></tr>"#,
                        esc(&r.name),
                        esc(e)
                    );
                }
                None => {
                    let _ = write!(
                        b,
                        r#"<tr><td>{}</td><td class="mono">{}</td><td>{changed}</td></tr>"#,
                        esc(&r.name),
                        esc(r.content.as_deref().unwrap_or("–"))
                    );
                }
            }
        }
        b.push_str("</tbody></table></section>");
    }

    // Services
    if !l.services.is_empty() {
        b.push_str(r#"<section><h2>Services</h2><table><thead><tr><th>Service</th><th>State</th><th>Answer</th><th>Since</th></tr></thead><tbody>"#);
        for s in &l.services {
            let (state, class) = match s.up {
                Some(true) => ("Up", "ok"),
                Some(false) => ("Down", "bad"),
                None if s.failures > 0 => ("Not answering", "warn"),
                None => ("Checking", "quiet"),
            };
            let answer = match (s.rtt_ms, &s.detail) {
                (Some(_), Some(d)) => format!("{} · {}", ms(s.rtt_ms), esc(d)),
                (Some(_), None) => ms(s.rtt_ms),
                (None, Some(d)) => esc(d),
                (None, None) => "–".into(),
            };
            let _ = write!(
                b,
                r#"<tr><td>{}<br><span class="quiet mono small">{}</span></td><td><span class="pill {class}">{state}</span></td><td>{answer}</td><td>{}</td></tr>"#,
                esc(&s.name),
                esc(&s.target),
                s.since.map(ago).unwrap_or_else(|| "–".into()),
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // Certificates
    if !l.certificates.is_empty() {
        b.push_str(r#"<section><h2>Certificates</h2><table><thead><tr><th>Host</th><th>Expires</th><th>Issuer</th></tr></thead><tbody>"#);
        for c in &l.certificates {
            if let Some(e) = &c.error {
                let _ = write!(
                    b,
                    r#"<tr><td>{}</td><td colspan="2" class="bad">{}</td></tr>"#,
                    esc(&c.host),
                    esc(e)
                );
                continue;
            }
            let days = c.days_left.unwrap_or_default();
            let class = if days < 3 {
                "bad"
            } else if days < 14 {
                "warn"
            } else {
                ""
            };
            let when = match days {
                d if d < 0 => "Expired".to_string(),
                0 => "Today".into(),
                1 => "In 1 day".into(),
                d => format!("In {d} days"),
            };
            let trust = c
                .untrusted_reason
                .as_ref()
                .map(|r| format!(r#"<br><span class="warn small">{}</span>"#, esc(r)))
                .unwrap_or_default();
            let _ = write!(
                b,
                r#"<tr><td>{}</td><td class="{class}">{when}</td><td>{}{trust}</td></tr>"#,
                esc(&c.host),
                esc(c.issuer.as_deref().unwrap_or("–"))
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // DNS resolvers
    if !l.resolvers.is_empty() {
        b.push_str(r#"<section><h2>DNS resolvers</h2><table><thead><tr><th>Resolver</th><th>Answer</th><th>Missing names</th></tr></thead><tbody>"#);
        for r in &l.resolvers {
            let answer = match (&r.error, r.ms) {
                (Some(e), _) => format!(r#"<span class="bad">{}</span>"#, esc(e)),
                (None, Some(ms)) => {
                    format!("{} ms", if ms < 10.0 { format!("{ms:.1}") } else { format!("{ms:.0}") })
                }
                _ => "–".into(),
            };
            let missing = match r.rewrites_missing {
                Some(true) => r#"<span class="bad">Rewritten</span>"#,
                Some(false) => "Reported missing",
                None => "–",
            };
            let _ = write!(
                b,
                r#"<tr><td class="mono">{}</td><td>{answer}</td><td>{missing}</td></tr>"#,
                esc(&r.address)
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // Status pages
    if !l.status_pages.is_empty() {
        b.push_str(r#"<section><h2>Providers</h2><table><thead><tr><th>Provider</th><th>Status</th></tr></thead><tbody>"#);
        for p in &l.status_pages {
            let (class, text) = match (&p.error, p.indicator.as_deref()) {
                (Some(e), _) => ("bad", e.clone()),
                (None, Some("none")) => ("ok", p.description.clone().unwrap_or_default()),
                (None, Some("minor")) => ("warn", p.description.clone().unwrap_or_default()),
                (None, Some(_)) => ("bad", p.description.clone().unwrap_or_default()),
                _ => ("", "–".into()),
            };
            let _ = write!(
                b,
                r#"<tr><td><a href="{}">{}</a></td><td class="{class}">{}</td></tr>"#,
                esc(&p.url),
                esc(&p.name),
                esc(&text)
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // Domains
    if !l.domains.is_empty() {
        b.push_str(r#"<section><h2>Domains</h2><table><thead><tr><th>Domain</th><th>Grade</th><th>Points to</th></tr></thead><tbody>"#);
        for d in &l.domains {
            let grade = match (&d.error, &d.grade) {
                (Some(e), _) => format!(r#"<span class="bad">{}</span>"#, esc(e)),
                (None, Some(g)) => format!("{} ({} problems)", esc(g), d.problems.unwrap_or(0)),
                _ => "–".into(),
            };
            let _ = write!(
                b,
                r#"<tr><td>{}</td><td>{grade}</td><td class="mono">{}</td></tr>"#,
                esc(&d.domain),
                esc(d.points_to.as_deref().unwrap_or("–"))
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // Events
    b.push_str(r#"<section><h2>Recent events</h2>"#);
    if events.is_empty() {
        b.push_str(r#"<p class="quiet">Nothing yet. Changes and problems show here.</p>"#);
    } else {
        b.push_str("<ul class=\"events\">");
        for e in events {
            let at = e.get("at").and_then(|v| v.as_i64()).unwrap_or_default();
            let msg = e.get("message").and_then(|v| v.as_str()).unwrap_or_default();
            let _ = write!(b, r#"<li><span class="quiet">{}</span> {}</li>"#, ago(at), esc(msg));
        }
        b.push_str("</ul>");
    }
    b.push_str("</section>");

    // What's off
    if !l.off.is_empty() {
        b.push_str(r#"<section><h2>Turned off</h2><ul>"#);
        for o in &l.off {
            let _ = write!(b, "<li>{}</li>", esc(&o.reason));
        }
        b.push_str("</ul></section>");
    }

    if let Some(u) = &l.usage {
        let _ = write!(
            b,
            r#"<p class="quiet small">Dotquad API: {} plan, {} of {} requests used this month.</p>"#,
            esc(&u.plan),
            crate::render::thousands(u.requests_used),
            crate::render::thousands(u.requests_quota)
        );
    }
    b.push_str(r#"<footer class="quiet small">This page refreshes every 30 seconds. JSON at <a href="/api/v1/status">/api/v1/status</a>.</footer></main></body></html>"#);
    b
}

pub fn hostname() -> String {
    std::env::var("DOTQUAD_PROBE_NAME")
        .ok()
        .filter(|n| !n.trim().is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string()))
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "this probe".into())
}

/// Signal: Ink, Paper, the Signal accent and Flag, from the design language.
const CSS: &str = r#"
:root{--ink:#0B1220;--paper:#F7F8FA;--signal:#0F766E;--flag:#B45309;--bad:#B91C1C;--quiet:#4B5563;--line:#E5E7EB;--card:#fff;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--ink:#E5E7EB;--paper:#0B1220;--signal:#2DD4BF;--flag:#F59E0B;--bad:#F87171;--quiet:#94A3B8;--line:#1F2937;--card:#111827}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:760px;margin:0 auto;padding:24px 16px 48px}
h1{font:600 24px/1.2 "Space Grotesk",system-ui,sans-serif;margin:0}
h2{font:600 17px/1.3 "Space Grotesk",system-ui,sans-serif;margin:0 0 8px;display:flex;gap:8px;align-items:center}
header{margin-bottom:20px}header p{margin:4px 0 0}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:0 0 16px}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th{text-align:left;font-weight:500;color:var(--quiet);font-size:13px;border-bottom:1px solid var(--line);padding:4px 8px 6px 0}
td{padding:6px 8px 6px 0;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}dt{color:var(--quiet)}dd{margin:0}
.mono,td,dd{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px}
td:first-child{font-family:inherit;font-size:15px}
.quiet{color:var(--quiet)}.small{font-size:13px}.ok{color:var(--signal)}.warn{color:var(--flag)}.bad{color:var(--bad)}
.pill{font:500 12px/1 Inter,system-ui,sans-serif;padding:4px 8px;border-radius:999px;border:1px solid currentColor}
.events{list-style:none;margin:0;padding:0}.events li{padding:4px 0;border-bottom:1px solid var(--line)}.events li:last-child{border:0}
a{color:var(--signal)}footer{margin-top:8px}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::live;
    use crate::probe::ping::Method;
    use crate::probe::store::Summary;

    fn sample() -> Live {
        let mut l = Live::new(Method::Icmp);
        l.anchors.push(live::Anchor {
            name: "1.1.1.1".into(),
            ip: Some("1.1.1.1".into()),
            last: Some(Summary::from_samples(0, "latency", "1.1.1.1", &[Some(12.0), Some(14.0), None])),
            median_ms: Some(11.0),
            ..Default::default()
        });
        l.public.ipv4 = Some("203.0.113.7".into());
        l.services.push(live::Service {
            name: "NAS \"main\"".into(),
            target: "tcp nas.lan:22".into(),
            up: Some(false),
            rtt_ms: None,
            detail: Some("connection refused".into()),
            since: Some(0),
            checked_at: Some(0),
            failures: 2,
        });
        l
    }

    #[test]
    fn writes_prometheus_text() {
        let m = metrics(&sample(), 3);
        assert!(m.contains("# TYPE dotquad_probe_latency_seconds gauge"));
        assert!(m.contains("dotquad_probe_latency_seconds{anchor=\"1.1.1.1\"} 0.013"));
        assert!(m.contains("dotquad_probe_loss_ratio{anchor=\"1.1.1.1\"} 0.333333\n"));
        assert!(m.contains("dotquad_probe_service_up{service=\"NAS \\\"main\\\"\"} 0"));
        assert!(m.contains("dotquad_probe_public_ip_info{family=\"4\",ip=\"203.0.113.7\"} 1"));
        assert!(m.contains("dotquad_probe_link_up 1"));
        assert!(m.contains("dotquad_probe_events_stored 3"));
    }

    #[test]
    fn escapes_the_page() {
        let html = page(&sample(), &[serde_json::json!({ "at": 0, "message": "<b>x</b>" })]);
        assert!(html.contains("NAS &quot;main&quot;"));
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(!html.contains("<b>x</b>"));
        assert!(html.contains("203.0.113.7"));
    }

    #[test]
    fn compares_tokens_fully() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"abcd"));
    }
}
