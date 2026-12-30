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

/// The largest request body read: a pairing request is a few dozen bytes, the settings a few
/// kilobytes.
pub const MAX_BODY: usize = 256 * 1024;

/// A request, from either port.
pub struct Req {
    pub method: String,
    /// The path and query.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether it came over HTTPS.
    pub secure: bool,
    /// The address it came from, as the probe sees it: a proxy's, behind one.
    pub peer: Option<std::net::IpAddr>,
}

impl Req {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn bearer(&self) -> Option<&str> {
        self.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)
    }

    /// The password from HTTP Basic, which is how a browser sends the token for the page.
    fn basic_password(&self) -> Option<String> {
        let encoded = self.header("authorization")?.strip_prefix("Basic ")?.trim();
        let decoded = String::from_utf8(unbase64(encoded)?).ok()?;
        Some(decoded.split_once(':').map_or(decoded.clone(), |(_, pass)| pass.to_string()))
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub(super) fn with(mut self, name: &'static str, value: &str) -> Reply {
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
                peer: req.remote_addr().map(|a| a.ip()),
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
pub(super) enum Who {
    /// Plain HTTP with no token set: anyone on the LAN, as in probe 0.1.
    Open,
    /// The token from probe.yaml.
    Owner,
    Device(Device),
    /// A machine that joined only to report: it may send readings and nothing else.
    Reporter(Device),
    /// An AI app's key: it opens `/mcp` and nothing else.
    Ai,
    Nobody,
}

pub(super) fn who(p: &Probe, req: &Req) -> Who {
    let basic = req.basic_password();
    let given = req.bearer().or(basic.as_deref());
    if let (Some(token), Some(given)) = (&p.cfg.token, given)
        && same(given.as_bytes(), token.as_bytes())
    {
        return Who::Owner;
    }
    if req.secure
        && let Some(given) = given.filter(|g| g.starts_with(super::mcp::KEY_PREFIX))
        && let Ok(Some(d)) = p.store.lock().unwrap().device_for(&pairing::hash(given), super::now())
        && d.is_ai()
    {
        return Who::Ai;
    }
    if req.secure
        && let Some(given) = given.filter(|g| g.starts_with("dqp_"))
        && let Ok(Some(d)) = p.store.lock().unwrap().device_for(&pairing::hash(given), super::now())
    {
        return if d.role == super::store::Role::Report { Who::Reporter(d) } else { Who::Device(d) };
    }
    // A browser signed in before the pages were turned off gets nothing from them.
    if p.cfg.dashboard
        && given.is_none()
        && let Some(d) = super::signin::session(p, req)
    {
        return Who::Device(d);
    }
    if !req.secure && p.cfg.token.is_none() { Who::Open } else { Who::Nobody }
}

/// Whether `path` is for a browser: everything but the JSON API and metrics. The API's
/// `signin` routes only let browsers in.
fn is_page(path: &str) -> bool {
    path.starts_with("/api/v1/signin/")
        || !(path.starts_with("/api/") || matches!(path, "/mcp" | "/metrics" | "/healthz"))
}

pub fn route(p: &Probe, req: &Req) -> Reply {
    let (path, query) = req.url.split_once('?').unwrap_or((&req.url, ""));
    let param = |name: &str| {
        query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| {
            percent_encoding::percent_decode_str(&v.replace('+', " ")).decode_utf8_lossy().into_owned()
        })
    };
    let method = req.method.as_str();
    if !p.cfg.dashboard && is_page(path) {
        return text(
            404,
            "The web dashboard is off on this probe. Turn it on in Dotquad Net, or set dashboard: true in probe.yaml and restart the probe.\n",
        );
    }
    match (method, path) {
        (_, "/mcp") => return super::mcp::route(p, req),
        ("POST", "/api/v1/pair") if !req.secure => {
            return text(404, "Pairing works only over HTTPS: the https_listen port, 8443 unless changed.\n");
        }
        ("POST", "/api/v1/pair") => return pair(p, req),
        ("POST", "/api/v1/integrations/pause") => {
            let by = match who(p, req) {
                Who::Owner => "the probe's token".to_string(),
                Who::Device(d) if d.role == super::store::Role::Admin => d.name,
                Who::Device(_) => {
                    return text(
                        403,
                        "This device has read access. Pausing needs a device paired with an admin code: dotquad probe pair --admin\n",
                    );
                }
                _ => return unauthorized(req),
            };
            #[derive(Deserialize)]
            struct Pause {
                filter: String,
                minutes: u32,
            }
            let Ok(body) = serde_json::from_slice::<Pause>(&req.body) else {
                return text(
                    400,
                    "Send JSON: {\"filter\": \"pihole\" or \"adguard\", \"minutes\": 5, 15, 60 or 0}\n",
                );
            };
            return match super::integrations::pause(p, &body.filter, body.minutes, &by) {
                Ok(()) => {
                    json_reply(&json!({ "ok": true, "integrations": p.live.lock().unwrap().integrations }))
                }
                Err(e) => text(400, &format!("{e}\n")),
            };
        }
        ("GET" | "PUT", "/api/v1/config") if !req.secure => {
            return text(404, "Settings work only over HTTPS: the https_listen port, 8443 unless changed.\n");
        }
        ("GET" | "PUT", "/api/v1/config") => {
            let by = match who(p, req) {
                Who::Owner => "the probe's token".to_string(),
                Who::Device(d) if d.role == super::store::Role::Admin => d.name,
                Who::Device(_) => {
                    return text(
                        403,
                        "This device has read access. Settings need admin access: dotquad probe devices --admin <ID>\n",
                    );
                }
                _ => return unauthorized(req),
            };
            if method == "GET" {
                return match super::settings::read(p) {
                    Ok(v) => json_reply(&v),
                    Err(e) => text(500, &format!("{e:#}\n")),
                };
            }
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                return text(400, "Send JSON: {\"revision\": \"…\", \"settings\": {…}}\n");
            };
            return match super::settings::write(p, &body, &by) {
                Ok(w) => {
                    let restarting = !w.changed.is_empty();
                    // The HTTPS connection restarts the probe once this reply is sent.
                    p.restart.store(restarting, std::sync::atomic::Ordering::SeqCst);
                    json_reply(
                        &json!({ "revision": w.revision, "changed": w.changed, "restarting": restarting }),
                    )
                }
                Err((status, message)) => text(status, &format!("{message}\n")),
            };
        }
        ("GET" | "HEAD" | "DELETE", "/api/v1/device") => {
            let (Who::Device(d) | Who::Reporter(d)) = who(p, req) else { return unauthorized(req) };
            if method == "DELETE" {
                super::resources::forget(p, &format!("device-{}", d.id));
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
        (
            _,
            "/signin"
            | "/signin/request"
            | "/signin/finish"
            | "/signout"
            | "/api/v1/signin/scan"
            | "/api/v1/signin/approve"
            | "/api/v1/signin/cancel",
        ) => {
            return super::signin::route(p, req, path, &param);
        }
        (
            _,
            "/api/v1/invites"
            | "/api/v1/invites/accept"
            | "/api/v1/invites/mine"
            | "/api/v1/invites/approve"
            | "/api/v1/invites/cancel"
            | "/api/v1/ai-apps"
            | "/api/v1/devices"
            | "/api/v1/devices/role"
            | "/api/v1/devices/unpair",
        ) => return super::invites::route(p, req, path),
        ("GET" | "HEAD" | "POST", "/settings") => return super::settings_page::route(p, req),
        ("POST", "/settings/test") => return super::settings_page::test(p, req),
        ("GET" | "HEAD" | "POST", "/settings/devices") => return super::devices_page::route(p, req),
        ("POST", "/api/v1/resources") => return report(p, req),
        ("GET" | "HEAD", _) => {}
        _ => return text(405, "Not supported.\n"),
    }
    let authorized = || matches!(who(p, req), Who::Open | Who::Owner | Who::Device(_));
    match path {
        "/" if p.cfg.page_login && !authorized() => super::signin::ask(req, "/"),
        "/" if param("view").as_deref() == Some("simple") => {
            let events = p.store.lock().unwrap().events(15, 0).unwrap_or_default();
            let live = p.live.lock().unwrap();
            let name = super::naming::pick(&p.cfg, &super::naming::found(&live));
            html(&page(&live, &events, &name))
        }
        "/" => super::dashboard::page(p, super::signin::session(p, req).as_ref()),
        // The dashboard's data, for whoever may see the page.
        "/overview.json" if p.cfg.page_login && !authorized() => unauthorized(req),
        "/overview.json" => {
            let hours = param("hours").and_then(|h| h.parse().ok()).unwrap_or(24i64);
            json_reply(&super::dashboard::overview(p, param("history").is_some(), hours))
        }
        // One machine's last day, for its chart: asked for when its details are open.
        "/machine.json" if p.cfg.page_login && !authorized() => unauthorized(req),
        "/machine.json" => {
            json_reply(&super::dashboard::machine(p, &param("host").unwrap_or_else(|| "probe".into())))
        }
        "/favicon.ico" => super::dashboard::asset("favicon.ico").unwrap_or_else(|| text(404, "Not found.\n")),
        a if a.starts_with("/assets/") => {
            super::dashboard::asset(&a["/assets/".len()..]).unwrap_or_else(|| text(404, "Not found.\n"))
        }
        "/healthz" => text(200, "ok\n"),
        "/api/v1/status" | "/api/v1/events" | "/api/v1/history" if !authorized() => unauthorized(req),
        "/api/v1/status" => {
            let mut v = serde_json::to_value(&*p.live.lock().unwrap()).unwrap_or_default();
            v["web_port"] = json!(p.cfg.web_port());
            json_reply(&v)
        }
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
        "/api/v1/resources/history" if !authorized() => unauthorized(req),
        "/api/v1/resources/history" => {
            let host = param("host").unwrap_or_else(|| "probe".into());
            let hours = param("hours").and_then(|h| h.parse().ok()).unwrap_or(24i64).clamp(1, 24 * 90);
            match p.store.lock().unwrap().resource_minutes(&host, super::now() - hours * 3600) {
                Ok(m) => json_reply(&json!({ "host": host, "minutes": m.iter().map(|m| json!({
                    "minute": m.minute, "cpu": m.cpu, "memory": m.memory, "rx_per_sec": m.rx_per_sec,
                    "tx_per_sec": m.tx_per_sec, "disk": m.disk, "temperature": m.temperature,
                })).collect::<Vec<_>>() })),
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
        // A person who mistyped an address gets a way back; anything else, plain text.
        _ if req.header("accept").is_some_and(|a| a.contains("text/html")) => super::shell::page(
            404,
            "Not found",
            super::shell::Tab::None,
            &format!(
                r#"{}<section class="card prose"><p>There's no page at this address.</p><div class="buttons"><a class="btn primary" href="/">Go to the dashboard</a></div></section>"#,
                super::shell::heading("Not found", "", "")
            ),
            None,
        ),
        _ => text(404, "Not found.\n"),
    }
}

#[derive(Deserialize)]
struct Report {
    #[serde(default)]
    os: Option<String>,
    reading: super::resources::Reading,
    /// What the machine keeps to itself.
    #[serde(default)]
    withheld: Vec<String>,
}

/// A reading from a machine that reports to this probe: a report-only probe, or a Mac running
/// Dotquad Net. Each sends only its own, under its device's name.
fn report(p: &Probe, req: &Req) -> Reply {
    if !req.secure {
        return text(404, "Readings are sent over HTTPS: the https_listen port, 8443 unless changed.\n");
    }
    let (d, kind) = match who(p, req) {
        Who::Reporter(d) => (d, super::resources::Kind::Reporter),
        Who::Device(d) if !d.is_browser() => (d, super::resources::Kind::Mac),
        _ => return unauthorized(req),
    };
    if req.body.len() > 64 * 1024 {
        return text(413, "That reading is too big.\n");
    }
    let Ok(r) = serde_json::from_slice::<Report>(&req.body) else {
        return text(400, "Send JSON: {\"os\": \"…\", \"reading\": {\"cpu\": 0.12, …}}\n");
    };
    let mut reading = r.reading.trimmed();
    // The probe's clock, so a machine with the wrong time still lines up.
    reading.at = super::now();
    let os = r.os.map(|o| o.chars().take(80).collect());
    let withheld = super::resources::known_withheld(&r.withheld);
    super::resources::record(p, &format!("device-{}", d.id), kind, &d.name, os, reading, withheld);
    // What the machine's next readings should include: this probe's settings decide for all.
    json_reply(&json!({ "ok": true, "options": super::resources::Options::from(&p.cfg.resources) }))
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
            drop(store);
            wrong_code(p);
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

/// A wrong pairing code. After too many in a row, every open code stops working.
pub(super) fn wrong_code(p: &Probe) {
    let mut failures = p.pair_failures.lock().unwrap();
    *failures += 1;
    if *failures >= pairing::MAX_FAILURES {
        *failures = 0;
        let _ = p.store.lock().unwrap().clear_codes();
        log(
            "Too many wrong pairing codes: every open code has stopped working. Make a new one with: dotquad probe pair",
        );
    }
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("valid header")
}

pub(super) fn text(code: u16, body: &str) -> Reply {
    Reply {
        status: code,
        headers: vec![
            ("content-type", "text/plain; charset=utf-8".into()),
            ("cache-control", "no-store".into()),
        ],
        body: body.as_bytes().to_vec(),
    }
}

pub(super) fn json_reply(v: &serde_json::Value) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", "application/json".into()), ("cache-control", "no-store".into())],
        body: serde_json::to_vec_pretty(v).unwrap_or_default(),
    }
}

pub(super) fn html(body: &str) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("content-type", "text/html; charset=utf-8".into()),
            ("cache-control", "no-store".into()),
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'".into(),
            ),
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

/// Decodes standard base64, padded or not. None for anything else.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Compares secrets in constant time.
pub(super) fn same(a: &[u8], b: &[u8]) -> bool {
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
        "dotquad_probe_dns_known_response_seconds",
        "gauge",
        "How long each resolver took to answer a name it had just looked up.",
        l.resolvers
            .iter()
            .filter_map(|r| r.known_ms.map(|v| (labels(&[("resolver", &r.address)]), v / 1000.0)))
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
    if let Some(o) = &l.outside
        && o.error.is_none()
    {
        family(
            "dotquad_probe_outside_open_ports",
            "gauge",
            "Ports open to the internet on the public address, by risk.",
            ["high", "medium", "low"]
                .iter()
                .map(|r| (labels(&[("risk", r)]), o.open.iter().filter(|p| p.risk == *r).count() as f64))
                .collect(),
        );
        family(
            "dotquad_probe_exposed",
            "gauge",
            "1 when this probe's own ports can be reached from the internet.",
            vec![(String::new(), f64::from(u8::from(!o.exposed.is_empty())))],
        );
    }
    if let Some(lan) = &l.lan {
        family(
            "dotquad_probe_lan_devices",
            "gauge",
            "Devices seen on the LAN in the last hour.",
            vec![(String::new(), lan.devices.len() as f64)],
        );
    }
    if let Some(d) = &l.dhcp
        && d.error.is_none()
    {
        family(
            "dotquad_probe_dhcp_servers",
            "gauge",
            "DHCP servers answering, and how many aren't trusted.",
            vec![
                (labels(&[("trusted", "true")]), d.servers.iter().filter(|s| s.trusted).count() as f64),
                (labels(&[("trusted", "false")]), d.servers.iter().filter(|s| !s.trusted).count() as f64),
            ],
        );
    }
    family(
        "dotquad_probe_ct_certificates_seen",
        "counter",
        "Certificates seen in Certificate Transparency logs since the watch began.",
        l.ct.iter().map(|c| (labels(&[("domain", &c.domain)]), c.seen as f64)).collect(),
    );
    if let Some(t) = &l.integrations.tailscale {
        family(
            "dotquad_probe_tailscale_peers",
            "gauge",
            "Tailscale peers online, reached directly or through a relay.",
            vec![
                (labels(&[("path", "direct")]), t.peers.iter().filter(|p| p.direct).count() as f64),
                (
                    labels(&[("path", "relay")]),
                    t.peers.iter().filter(|p| p.online && !p.direct).count() as f64,
                ),
            ],
        );
    }
    family(
        "dotquad_probe_dns_filter_blocking",
        "gauge",
        "1 when the DNS filter is blocking.",
        l.integrations
            .dns_filters
            .iter()
            .filter_map(|f| f.blocking.map(|b| (labels(&[("filter", &f.name)]), f64::from(u8::from(b)))))
            .collect(),
    );
    family(
        "dotquad_probe_dns_filter_blocked_ratio",
        "gauge",
        "Share of queries the DNS filter blocked today.",
        l.integrations
            .dns_filters
            .iter()
            .filter_map(|f| f.blocked_share.map(|v| (labels(&[("filter", &f.name)]), v)))
            .collect(),
    );
    let routers = &l.integrations.routers;
    family(
        "dotquad_probe_gateway_up",
        "gauge",
        "1 when the router says the gateway is up.",
        routers
            .iter()
            .flat_map(|r| r.gateways.iter().map(move |g| (r, g)))
            .filter_map(|(r, g)| {
                g.up.map(|u| (labels(&[("router", &r.id), ("gateway", &g.name)]), f64::from(u8::from(u))))
            })
            .collect(),
    );
    family(
        "dotquad_probe_gateway_rtt_ms",
        "gauge",
        "The router's own latency to the gateway's monitor.",
        routers
            .iter()
            .flat_map(|r| r.gateways.iter().map(move |g| (r, g)))
            .filter_map(|(r, g)| g.rtt_ms.map(|v| (labels(&[("router", &r.id), ("gateway", &g.name)]), v)))
            .collect(),
    );
    family(
        "dotquad_probe_wan_bits_per_second",
        "gauge",
        "The WAN's rate, as the router counts it.",
        routers
            .iter()
            .flat_map(|r| {
                [("download", r.download_bps), ("upload", r.upload_bps)]
                    .into_iter()
                    .filter_map(move |(d, v)| v.map(|v| (labels(&[("router", &r.id), ("direction", d)]), v)))
            })
            .collect(),
    );
    family(
        "dotquad_probe_router_clients",
        "gauge",
        "Clients the router sees.",
        routers.iter().filter_map(|r| r.clients.map(|c| (labels(&[("router", &r.id)]), c as f64))).collect(),
    );
    if let Some(d) = &l.integrations.docker {
        family(
            "dotquad_probe_container_problem",
            "gauge",
            "1 when the container is unhealthy, restarting or stopped with an error.",
            d.containers
                .iter()
                .map(|c| (labels(&[("container", &c.name)]), f64::from(u8::from(c.problem))))
                .collect(),
        );
    }
    if let Some(n) = &l.integrations.nut {
        family(
            "dotquad_probe_ups_on_battery",
            "gauge",
            "1 when the UPS is running on battery.",
            n.ups.iter().map(|u| (labels(&[("ups", &u.name)]), f64::from(u8::from(u.on_battery)))).collect(),
        );
        family(
            "dotquad_probe_ups_charge_ratio",
            "gauge",
            "The UPS's battery charge, 0 to 1.",
            n.ups.iter().filter_map(|u| u.charge.map(|c| (labels(&[("ups", &u.name)]), c))).collect(),
        );
        family(
            "dotquad_probe_ups_runtime_seconds",
            "gauge",
            "The UPS's estimate of time left on battery.",
            n.ups
                .iter()
                .filter_map(|u| u.runtime_seconds.map(|r| (labels(&[("ups", &u.name)]), r as f64)))
                .collect(),
        );
    }
    let media = &l.integrations.media;
    if !media.is_empty() {
        family(
            "dotquad_probe_media_up",
            "gauge",
            "1 when the media server answers.",
            media.iter().map(|m| (labels(&[("server", &m.id)]), f64::from(u8::from(m.up)))).collect(),
        );
        family(
            "dotquad_probe_media_streams",
            "gauge",
            "Streams playing, by whether they're converted on the fly.",
            media
                .iter()
                .flat_map(|m| {
                    [("direct", false), ("transcode", true)].map(|(kind, t)| {
                        let n = m.streams.iter().filter(|x| x.transcode == t).count();
                        (labels(&[("server", &m.id), ("play", kind)]), n as f64)
                    })
                })
                .collect(),
        );
        family(
            "dotquad_probe_media_remote_access",
            "gauge",
            "1 when Plex can be reached from outside the home.",
            media
                .iter()
                .filter_map(|m| {
                    m.remote_access.map(|r| (labels(&[("server", &m.id)]), f64::from(u8::from(r))))
                })
                .collect(),
        );
    }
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
    let machines: Vec<(&str, &super::resources::Reading)> =
        l.resources.iter().filter_map(|m| m.reading.as_ref().map(|r| (m.name.as_str(), r))).collect();
    let per_host = |f: &dyn Fn(&super::resources::Reading) -> Option<f64>| {
        machines.iter().filter_map(|(h, r)| f(r).map(|v| (labels(&[("host", h)]), v))).collect::<Vec<_>>()
    };
    family(
        "dotquad_probe_host_cpu_ratio",
        "gauge",
        "Share of the machine's processor busy.",
        per_host(&|r| Some(r.cpu)),
    );
    family(
        "dotquad_probe_host_memory_ratio",
        "gauge",
        "Share of the machine's memory and swap used.",
        per_host(&|r| Some(r.pressure())),
    );
    family(
        "dotquad_probe_host_load1",
        "gauge",
        "The machine's load over the last minute.",
        per_host(&|r| r.load.map(|l| l[0])),
    );
    family(
        "dotquad_probe_host_network_receive_bytes_per_second",
        "gauge",
        "Bytes a second the machine received, tunnels left out.",
        per_host(&|r| Some(r.rx_per_sec)),
    );
    family(
        "dotquad_probe_host_network_transmit_bytes_per_second",
        "gauge",
        "Bytes a second the machine sent, tunnels left out.",
        per_host(&|r| Some(r.tx_per_sec)),
    );
    family(
        "dotquad_probe_host_disk_used_ratio",
        "gauge",
        "Share of each disk used.",
        machines
            .iter()
            .flat_map(|(h, r)| {
                r.disks.iter().map(move |d| (labels(&[("host", h), ("path", &d.mount)]), d.ratio()))
            })
            .collect(),
    );
    family(
        "dotquad_probe_host_temperature_celsius",
        "gauge",
        "Each sensor's temperature.",
        machines
            .iter()
            .flat_map(|(h, r)| {
                r.temperatures.iter().map(move |t| (labels(&[("host", h), ("sensor", &t.label)]), t.celsius))
            })
            .collect(),
    );
    family(
        "dotquad_probe_host_on_battery",
        "gauge",
        "1 when the machine has lost mains power and runs on battery.",
        per_host(&|r| r.power.as_ref().map(|p| if p.on_battery { 1.0 } else { 0.0 })),
    );
    family(
        "dotquad_probe_host_battery_ratio",
        "gauge",
        "Each battery's charge.",
        machines
            .iter()
            .flat_map(|(h, r)| {
                r.power
                    .iter()
                    .flat_map(|p| p.batteries.iter())
                    .map(move |b| (labels(&[("host", h), ("battery", &b.name)]), b.percent / 100.0))
            })
            .collect(),
    );
    family(
        "dotquad_probe_host_disk_days_left",
        "gauge",
        "Days until each filling disk is full, at the last day's pace.",
        machines
            .iter()
            .flat_map(|(h, r)| {
                r.disks
                    .iter()
                    .filter_map(move |d| d.days_left.map(|v| (labels(&[("host", h), ("path", &d.mount)]), v)))
            })
            .collect(),
    );
    family(
        "dotquad_probe_host_disk_busy_ratio",
        "gauge",
        "Share of time each disk was busy.",
        machines
            .iter()
            .flat_map(|(h, r)| {
                r.disk_io.iter().map(move |d| (labels(&[("host", h), ("disk", &d.name)]), d.busy))
            })
            .collect(),
    );
    family(
        "dotquad_probe_host_clock_offset_seconds",
        "gauge",
        "How far the clock is from the time server: positive when it's behind.",
        per_host(&|r| r.clock_offset_ms.map(|m| m / 1000.0)),
    );
    family(
        "dotquad_probe_host_restart_needed",
        "gauge",
        "1 when the machine needs a restart for its updates.",
        per_host(&|r| r.updates.as_ref().map(|u| if u.restart_needed { 1.0 } else { 0.0 })),
    );
    family(
        "dotquad_probe_host_listening_ports",
        "gauge",
        "Ports other devices on the network can reach.",
        per_host(&|r| {
            (!r.listening.is_empty()).then(|| r.listening.iter().filter(|l| !l.local_only).count() as f64)
        }),
    );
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

pub(super) fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn ago(t: i64) -> String {
    let s = super::now() - t;
    if s < 5 { "just now".into() } else { format!("{} ago", duration(s)) }
}

/// Bits a second, for people: "94 Mbps".
fn rate(bps: f64) -> String {
    match bps {
        b if b >= 1e9 => format!("{:.1} Gbps", b / 1e9),
        b if b >= 1e6 => format!("{:.0} Mbps", b / 1e6),
        b => format!("{:.0} kbps", b / 1e3),
    }
}

fn ms(v: Option<f64>) -> String {
    match v {
        Some(v) if v < 10.0 => format!("{v:.1} ms"),
        Some(v) => format!("{v:.0} ms"),
        None => "–".into(),
    }
}

pub fn page(l: &Live, events: &[serde_json::Value], host: &str) -> String {
    let mut b = String::new();
    let _ = write!(
        b,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<title>Dotquad Probe · {host}</title>{icons}<style>{CSS}</style></head><body><main>
<header><h1>Dotquad Probe</h1><p class="quiet">{host} · version {v} · running for {up}</p></header>"#,
        host = esc(host),
        icons = super::dashboard::ICON_LINKS,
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
                        r#"<tr><td>{}</td><td class="mono">{}{}</td><td>{changed}</td></tr>"#,
                        esc(&r.name),
                        esc(r.content.as_deref().unwrap_or("–")),
                        r.tailscale
                            .as_deref()
                            .map(|m| format!(r#" <span class="quiet small">{} on Tailscale</span>"#, esc(m)))
                            .or_else(|| r.local.as_deref().map(|d| format!(
                                r#" <span class="quiet small">{} on this network</span>"#,
                                esc(d)
                            )))
                            .unwrap_or_default()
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
                (None, Some(g)) => {
                    let n = d.problems.unwrap_or(0);
                    format!("{} ({n} problem{})", esc(g), if n == 1 { "" } else { "s" })
                }
                _ => "–".into(),
            };
            let _ = write!(
                b,
                r#"<tr><td>{}</td><td>{grade}</td><td class="mono">{}</td></tr>"#,
                esc(&d.domain),
                esc(d.points_to.as_deref().unwrap_or("–"))
            );
        }
        b.push_str("</tbody></table>");
        for d in &l.domains {
            let found: Vec<_> = d.sections.iter().flat_map(|s| &s.findings).collect();
            if found.is_empty() {
                continue;
            }
            let _ = write!(b, "<details><summary>What to fix on {}</summary><ul>", esc(&d.domain));
            for f in found {
                let _ = write!(
                    b,
                    "<li><b>{}</b><br>{}</li>",
                    esc(&f.title),
                    esc(f.detail.as_deref().unwrap_or_default())
                );
            }
            b.push_str("</ul></details>");
        }
        b.push_str("</section>");
    }

    // From outside
    if let Some(o) = &l.outside {
        b.push_str(r#"<section><h2>From outside</h2>"#);
        match &o.error {
            Some(e) => {
                let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
            }
            None => {
                if !o.exposed.is_empty() {
                    let ports = o.exposed.iter().map(u16::to_string).collect::<Vec<_>>().join(" and ");
                    let _ = write!(
                        b,
                        r#"<p class="bad">This probe can be reached from the internet on port {ports}. Remove the port forward on your router.</p>"#
                    );
                }
                if o.open.is_empty() {
                    let _ = write!(
                        b,
                        r#"<p class="ok">None of the {} ports checked are open on {}.</p>"#,
                        o.checked,
                        esc(o.ip.as_deref().unwrap_or("this address"))
                    );
                } else {
                    b.push_str(r#"<table><thead><tr><th>Port</th><th>Risk</th><th>Why it matters</th></tr></thead><tbody>"#);
                    for port in &o.open {
                        let class = match port.risk.as_str() {
                            "high" => "bad",
                            "medium" => "warn",
                            _ => "",
                        };
                        let _ = write!(
                            b,
                            r#"<tr><td>{} <span class="quiet">{}</span></td><td class="{class}">{}</td><td>{}</td></tr>"#,
                            port.port,
                            esc(&port.service),
                            esc(&port.risk),
                            esc(&port.why)
                        );
                    }
                    b.push_str("</tbody></table>");
                }
                if o.hosting {
                    b.push_str(r#"<p class="quiet small">This address belongs to a cloud provider, likely a VPN, so this checked the VPN's server.</p>"#);
                }
            }
        }
        if let Some(t) = o.checked_at {
            let _ = write!(b, r#"<p class="quiet small">Checked {} from Dotquad's server.</p>"#, ago(t));
        }
        b.push_str("</section>");
    }

    // LAN devices and DHCP
    if let Some(lan) = &l.lan {
        let _ = write!(
            b,
            r#"<section><h2>Devices</h2><p class="quiet">{} seen on {} in the last hour.</p><table><thead><tr><th>Device</th><th>Address</th><th>First seen</th></tr></thead><tbody>"#,
            lan.devices.len(),
            esc(&lan.subnet)
        );
        for d in &lan.devices {
            let who = d.name.clone().or_else(|| d.vendor.clone()).unwrap_or_else(|| "Unknown".into());
            let private =
                if d.private_mac { r#" <span class="quiet small">private address</span>"# } else { "" };
            let _ = write!(
                b,
                r#"<tr><td>{}{private}<br><span class="quiet mono small">{}</span></td><td class="mono">{}</td><td>{}</td></tr>"#,
                esc(&who),
                esc(&d.mac),
                esc(&d.ip),
                ago(d.first_seen)
            );
        }
        b.push_str("</tbody></table></section>");
    }
    if let Some(d) = &l.dhcp {
        b.push_str(r#"<section><h2>DHCP servers</h2>"#);
        match &d.error {
            Some(e) => {
                let _ = write!(b, r#"<p class="quiet">{}</p>"#, esc(e));
            }
            None if d.servers.is_empty() => b.push_str(r#"<p class="warn">No DHCP server answered.</p>"#),
            None => {
                b.push_str(r#"<table><thead><tr><th>Server</th><th>Router it gives</th><th>DNS it gives</th></tr></thead><tbody>"#);
                for s in &d.servers {
                    let tag = if s.trusted {
                        r#"<span class="pill ok">Yours</span>"#
                    } else {
                        r#"<span class="pill bad">Not yours</span>"#
                    };
                    let _ = write!(
                        b,
                        r#"<tr><td class="mono">{} {tag}</td><td class="mono">{}</td><td class="mono">{}</td></tr>"#,
                        esc(&s.server),
                        esc(s.router.as_deref().unwrap_or("–")),
                        esc(&s.dns.join(", "))
                    );
                }
                b.push_str("</tbody></table>");
            }
        }
        b.push_str("</section>");
    }

    // Certificate Transparency
    if !l.ct.is_empty() {
        b.push_str(r#"<section><h2>Certificate Transparency</h2><table><thead><tr><th>Names</th><th>Issuer</th><th>From</th></tr></thead><tbody>"#);
        for c in &l.ct {
            if let Some(e) = &c.error {
                let _ = write!(
                    b,
                    r#"<tr><td>{}</td><td colspan="2" class="bad">{}</td></tr>"#,
                    esc(&c.domain),
                    esc(e)
                );
            }
            for cert in c.recent.iter().take(5) {
                let class = if cert.expected { "" } else { "bad" };
                let _ = write!(
                    b,
                    r#"<tr><td>{}</td><td class="{class}">{}</td><td class="mono">{}</td></tr>"#,
                    esc(&cert.names.join(", ")),
                    esc(&cert.issuer),
                    esc(cert.not_before.as_deref().map(|d| &d[..d.len().min(10)]).unwrap_or("–"))
                );
            }
        }
        b.push_str(r#"</tbody></table><p class="quiet small">From Cert Spotter's search of the public logs, once a day.</p></section>"#);
    }

    // Integrations
    let i = &l.integrations;
    if let Some(t) = &i.tailscale {
        b.push_str(r#"<section><h2>Tailscale</h2>"#);
        if let Some(e) = &t.error {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
        } else {
            let _ = write!(
                b,
                r#"<p class="quiet">{} · {} on the tailnet{}</p><table><thead><tr><th>Peer</th><th>Path</th><th>Latency</th></tr></thead><tbody>"#,
                esc(t.state.as_deref().unwrap_or("–")),
                esc(t.host.as_deref().unwrap_or("This machine")),
                t.exit_node.as_ref().map(|e| format!(" · exit node {}", esc(e))).unwrap_or_default()
            );
            for peer in &t.peers {
                let path = match (peer.online, peer.direct, &peer.relay) {
                    (false, _, _) => r#"<span class="quiet">Offline</span>"#.to_string(),
                    (true, true, _) => r#"<span class="ok">Direct</span>"#.to_string(),
                    (true, false, Some(r)) => format!(r#"<span class="warn">Relay {}</span>"#, esc(r)),
                    (true, false, None) => r#"<span class="warn">Relayed</span>"#.to_string(),
                };
                let _ = write!(
                    b,
                    "<tr><td>{}</td><td>{path}</td><td>{}</td></tr>",
                    esc(&peer.name),
                    ms(peer.rtt_ms)
                );
            }
            b.push_str("</tbody></table>");
        }
        b.push_str("</section>");
    }
    for f in &i.dns_filters {
        let _ = write!(b, r#"<section><h2>{}</h2>"#, esc(&f.name));
        if let Some(e) = &f.error {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
        } else {
            let state = match (f.blocking, f.paused_until) {
                (Some(true), _) => r#"<span class="pill ok">Blocking</span>"#.to_string(),
                (Some(false), Some(t)) => format!(
                    r#"<span class="pill warn">Paused for {}</span>"#,
                    duration((t - super::now()).max(0))
                ),
                (Some(false), None) => r#"<span class="pill warn">Off</span>"#.to_string(),
                _ => String::new(),
            };
            let _ = write!(
                b,
                r#"<p>{state} {} queries today, {} blocked.</p>"#,
                f.queries.map(crate::render::thousands).unwrap_or_else(|| "–".into()),
                f.blocked_share.map(|v| format!("{:.0}%", v * 100.0)).unwrap_or_else(|| "–".into())
            );
        }
        b.push_str("</section>");
    }
    for r in &i.routers {
        let _ = write!(b, r#"<section><h2>{}</h2>"#, esc(&r.name));
        if let Some(e) = &r.error {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
        } else {
            let mut facts = Vec::new();
            if let (Some(d), Some(u)) = (r.download_bps, r.upload_bps) {
                facts.push(format!("{} down, {} up", rate(d), rate(u)));
            }
            if let Some(c) = r.clients {
                facts.push(format!("{c} clients"));
            }
            if let Some(n) = r.devices {
                facts.push(format!("{n} devices"));
            }
            if r.failover {
                facts.push(r#"<span class="pill warn">On a backup line</span>"#.into());
            }
            let _ = write!(b, r#"<p>{}</p>"#, if facts.is_empty() { "–".into() } else { facts.join(" · ") });
            if !r.devices_offline.is_empty() {
                let _ = write!(
                    b,
                    r#"<p class="bad">Offline: {}</p>"#,
                    r.devices_offline.iter().map(|d| esc(d)).collect::<Vec<_>>().join(", ")
                );
            }
            if !r.gateways.is_empty() {
                b.push_str(r#"<table><thead><tr><th>Gateway</th><th>State</th><th>Latency</th><th>Loss</th></tr></thead><tbody>"#);
                for g in &r.gateways {
                    let state = match g.state.as_str() {
                        "online" => r#"<span class="pill ok">Online</span>"#.to_string(),
                        "down" => r#"<span class="bad">Down</span>"#.to_string(),
                        "degraded" => format!(
                            r#"<span class="pill warn">{}</span>"#,
                            esc(g.detail.as_deref().unwrap_or("Struggling"))
                        ),
                        _ => "–".into(),
                    };
                    let _ = write!(
                        b,
                        "<tr><td>{}</td><td>{state}</td><td>{}</td><td>{}</td></tr>",
                        esc(&g.name),
                        ms(g.rtt_ms),
                        g.loss.map(|l| format!("{:.0}%", l * 100.0)).unwrap_or_else(|| "–".into())
                    );
                }
                b.push_str("</tbody></table>");
            }
        }
        b.push_str("</section>");
    }
    if let Some(d) = &i.docker {
        b.push_str(r#"<section><h2>Docker</h2>"#);
        if let Some(e) = &d.error {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
        } else {
            let running = d.containers.iter().filter(|c| c.state == "running").count();
            let _ = write!(b, r#"<p>{running} of {} containers running.</p>"#, d.containers.len());
            let trouble: Vec<_> = d.containers.iter().filter(|c| c.problem).collect();
            if !trouble.is_empty() {
                b.push_str(r#"<table><thead><tr><th>Container</th><th>State</th></tr></thead><tbody>"#);
                for c in trouble {
                    let _ = write!(
                        b,
                        r#"<tr><td>{}</td><td class="bad">{}</td></tr>"#,
                        esc(&c.name),
                        esc(&c.status)
                    );
                }
                b.push_str("</tbody></table>");
            }
        }
        b.push_str("</section>");
    }
    if let Some(n) = &i.nut {
        b.push_str(r#"<section><h2>UPS</h2>"#);
        if let Some(e) = &n.error {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
        }
        for u in &n.ups {
            let state = if u.on_battery {
                r#"<span class="bad">On battery</span>"#
            } else {
                r#"<span class="pill ok">On mains</span>"#
            };
            let _ = write!(
                b,
                r#"<p>{} {state} · battery {} · load {} · {} left{}</p>"#,
                esc(u.model.as_deref().unwrap_or(&u.name)),
                u.charge.map(|c| format!("{:.0}%", c * 100.0)).unwrap_or_else(|| "–".into()),
                u.load.map(|c| format!("{:.0}%", c * 100.0)).unwrap_or_else(|| "–".into()),
                u.runtime_seconds.map(duration).unwrap_or_else(|| "–".into()),
                if u.replace_battery { r#" · <span class="bad">Replace the battery</span>"# } else { "" }
            );
        }
        b.push_str("</section>");
    }
    for m in &i.media {
        let _ = write!(b, r#"<section><h2>{}</h2>"#, esc(&m.name));
        if !m.up {
            let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(m.error.as_deref().unwrap_or("Not reachable")));
        } else {
            let converting = m.streams.iter().filter(|x| x.transcode).count();
            let _ = write!(
                b,
                "<p>{}{}{}</p>",
                match m.streams.len() {
                    0 => "Nothing playing.".to_string(),
                    1 => "1 watching.".to_string(),
                    n => format!("{n} watching."),
                },
                if converting > 0 { format!(" {converting} converting.") } else { String::new() },
                match m.remote_access {
                    Some(true) => " Reachable away from home.",
                    Some(false) => r#" <span class="bad">Not reachable away from home.</span>"#,
                    None => "",
                }
            );
            for x in &m.streams {
                let _ = write!(
                    b,
                    "<p>{} · {} · {}{}</p>",
                    esc(&x.title),
                    esc(&x.user),
                    esc(&x.player),
                    if x.transcode { " · converting" } else { "" }
                );
            }
            if let Some(e) = &m.error {
                let _ = write!(b, r#"<p class="bad">{}</p>"#, esc(e));
            }
        }
        b.push_str("</section>");
    }
    if let Some(k) = &i.uptime_kuma {
        let line = match &k.error {
            Some(e) => format!(r#"<span class="bad">{}</span>"#, esc(e)),
            None => format!("{} monitors, {} down. They're listed with the services.", k.monitors, k.down),
        };
        let _ = write!(b, r#"<section><h2>Uptime Kuma</h2><p>{line}</p></section>"#);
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
    b.push_str(r#"<footer class="quiet small">This page refreshes every 30 seconds. JSON at <a href="/api/v1/status">/api/v1/status</a>. <a href="/settings">Settings</a>.</footer></main></body></html>"#);
    b
}

/// Signal: Ink, Paper, the Signal accent and Flag, from the design language.
pub(super) const CSS: &str = r#"
:root{--ink:#14213A;--paper:#E8F0EC;--signal:#0B5E57;--flag:#A1520B;--bad:#B42318;--quiet:#465561;--line:#B9CBC4;--card:#F3F8F5;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--ink:#EEF3F1;--paper:#17243A;--signal:#86CDBB;--flag:#E5A550;--bad:#F58A7E;--quiet:#ADBAC8;--line:#1F2937;--card:#111827}}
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

    fn get(p: &Probe, auth: Option<&str>) -> Reply {
        let headers = auth.map(|a| vec![("Authorization".to_string(), a.to_string())]).unwrap_or_default();
        route(
            p,
            &Req {
                method: "GET".into(),
                url: "/".into(),
                headers,
                body: Vec::new(),
                secure: false,
                peer: None,
            },
        )
    }

    #[test]
    fn the_page_asks_for_the_token_only_with_page_login() {
        let dir = std::env::temp_dir().join(format!("dq-page-login-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::probe::config::Config::parse("token: s3cret\n").unwrap();
        let open = Probe::new(cfg.clone(), &dir, crate::probe::store::Store::memory(), false);
        assert_eq!(get(&open, None).status, 200, "off by default: the page stays open to the LAN");

        cfg.page_login = true;
        let p = Probe::new(cfg, &dir, crate::probe::store::Store::memory(), false);
        let asked = get(&p, None);
        assert_eq!(asked.status, 401, "a script is told to sign in");
        let browser = route(
            &p,
            &Req {
                method: "GET".into(),
                url: "/".into(),
                headers: vec![("Accept".into(), "text/html,application/xhtml+xml".into())],
                body: Vec::new(),
                secure: false,
                peer: None,
            },
        );
        assert_eq!(browser.status, 303, "a browser goes to the sign-in page");
        assert!(browser.headers.iter().any(|(k, v)| *k == "location" && v == "/signin?next=%2F"));
        let basic =
            |user_pass: &str| format!("Basic {}", crate::probe::integrations::base64(user_pass.as_bytes()));
        assert_eq!(get(&p, Some(&basic(":s3cret"))).status, 200, "any user name, the token as password");
        assert_eq!(get(&p, Some(&basic("me:s3cret"))).status, 200);
        assert_eq!(get(&p, Some(&basic("me:wrong"))).status, 401);
        assert_eq!(get(&p, Some("Bearer s3cret")).status, 200);
        assert_eq!(get(&p, Some("Basic !!!")).status, 401);
    }

    #[test]
    fn with_the_dashboard_off_only_the_api_answers() {
        let dir = std::env::temp_dir().join(format!("dq-no-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = crate::probe::config::Config::parse("token: s3cret\ndashboard: false\n").unwrap();
        let p = Probe::new(cfg, &dir, crate::probe::store::Store::memory(), false);
        let at = |method: &str, url: &str| {
            route(
                &p,
                &Req {
                    method: method.into(),
                    url: url.into(),
                    headers: vec![("Authorization".into(), "Bearer s3cret".into())],
                    body: Vec::new(),
                    secure: true,
                    peer: None,
                },
            )
            .status
        };
        for page in [
            "/",
            "/?view=simple",
            "/overview.json",
            "/machine.json",
            "/favicon.ico",
            "/assets/dashboard.css",
            "/settings",
            "/settings/devices",
            "/signin",
            "/signin/finish?id=a&k=b",
            "/nowhere",
        ] {
            assert_eq!(at("GET", page), 404, "{page}");
        }
        for page in ["/signin", "/signin/request", "/signout", "/settings", "/api/v1/signin/approve"] {
            assert_eq!(at("POST", page), 404, "{page}");
        }
        for api in ["/api/v1/status", "/api/v1/events", "/healthz"] {
            assert_eq!(at("GET", api), 200, "{api}");
        }
    }

    #[test]
    fn serves_the_dashboard_its_data_and_the_simple_page() {
        let dir = std::env::temp_dir().join(format!("dq-dashboard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = |p: &Probe, url: &str, auth: Option<&str>| {
            let headers =
                auth.map(|a| vec![("Authorization".to_string(), a.to_string())]).unwrap_or_default();
            route(
                p,
                &Req {
                    method: "GET".into(),
                    url: url.into(),
                    headers,
                    body: Vec::new(),
                    secure: false,
                    peer: None,
                },
            )
        };
        let mut cfg = crate::probe::config::Config::parse("token: s3cret\nname: Shed NAS\n").unwrap();
        let p = Probe::new(cfg.clone(), &dir, crate::probe::store::Store::memory(), false);
        p.live.lock().unwrap().services = sample().services;
        p.live.lock().unwrap().services[0].detail = Some("</script><b>".into());
        let page = at(&p, "/", None);
        let html = String::from_utf8(page.body).unwrap();
        let csp = &page.headers.iter().find(|(k, _)| *k == "content-security-policy").unwrap().1;
        assert!(csp.contains("script-src 'sha256-") && csp.contains("connect-src 'self'"), "{csp}");
        assert!(html.contains(r#"<script type="application/json" id="dq-data">"#));
        assert!(html.contains("Shed NAS · Dotquad Probe"));
        assert!(!html.contains("</script><b>"), "a name with </script> in it can't end the data block");
        assert!(html.contains("/?view=simple"), "a way in without JavaScript");
        let simple = String::from_utf8(at(&p, "/?view=simple", None).body).unwrap();
        assert!(simple.contains("<h1>Dotquad Probe</h1>") && simple.contains("Shed NAS"));

        let data: serde_json::Value = serde_json::from_slice(&at(&p, "/overview.json", None).body).unwrap();
        assert_eq!(data["name"], "Shed NAS");
        assert_eq!(data["live"]["services"][0]["failures"], 2, "for the warning that one isn't answering");
        assert!(data["history"].is_null(), "history only when asked for");
        let data: serde_json::Value =
            serde_json::from_slice(&at(&p, "/overview.json?history=1&hours=6", None).body).unwrap();
        assert_eq!(data["history"]["hours"], 6);
        assert!(
            data["history"]["services"]["NAS \"main\""]["slots"].as_array().is_some_and(|s| s.len() == 48)
        );

        cfg.page_login = true;
        let locked = Probe::new(cfg, &dir, crate::probe::store::Store::memory(), false);
        assert_eq!(
            at(&locked, "/overview.json", None).status,
            401,
            "the data asks for what the page asks for"
        );
        assert_eq!(at(&locked, "/overview.json", Some("Bearer s3cret")).status, 200);
        assert_eq!(at(&locked, "/machine.json", None).status, 401, "so does a machine's history");
        assert_eq!(at(&locked, "/machine.json", Some("Bearer s3cret")).status, 200);
        let font = at(&locked, "/assets/inter.woff2", None);
        assert_eq!(font.status, 200, "the fonts are the brand's, not secrets");
        assert!(font.headers.iter().any(|(k, v)| *k == "content-type" && v == "font/woff2"));
        assert_eq!(at(&locked, "/assets/probe.db", None).status, 404);
    }

    #[test]
    fn decodes_base64() {
        assert_eq!(unbase64("Om0=").unwrap(), b":m");
        assert_eq!(unbase64("bWU6czNjcmV0").unwrap(), b"me:s3cret");
        assert!(unbase64("no!").is_none());
    }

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
            source: None,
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
        let html = page(&sample(), &[serde_json::json!({ "at": 0, "message": "<b>x</b>" })], "nas");
        assert!(html.contains("NAS &quot;main&quot;"));
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(!html.contains("<b>x</b>"));
        assert!(html.contains("203.0.113.7"));
    }

    #[test]
    fn the_simple_page_lists_what_to_fix() {
        let mut l = sample();
        l.domains.push(live::Domain {
            domain: "example.com".into(),
            grade: Some("B".into()),
            problems: Some(1),
            sections: vec![live::DomainSection {
                title: "HTTPS and headers".into(),
                findings: vec![live::Finding {
                    level: "fail".into(),
                    title: "No <HSTS>".into(),
                    detail: Some("Add the header.".into()),
                    points: 15,
                }],
                ..Default::default()
            }],
            ..Default::default()
        });
        let html = page(&l, &[], "nas");
        assert!(html.contains("B (1 problem)"));
        assert!(html.contains("What to fix on example.com"));
        assert!(html.contains("No &lt;HSTS&gt;</b><br>Add the header."));
    }

    #[test]
    fn compares_tokens_fully() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"abcd"));
    }
}
