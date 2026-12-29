//! Signing in to the probe's pages from a browser, in place of the browser's password pop-up.
//!
//! Two ways in. A QR code that Dotquad Net scans: the app, already paired, shows which browser
//! is asking and from where, the person picks its access and taps the two-digit number the
//! browser shows, and the waiting browser is signed in. Or a pairing code, or the probe's
//! token, typed in. Either way the browser becomes a device of its own, kind "browser", with a
//! token in an HttpOnly cookie: it's listed under Devices, can be signed out from there, and
//! expires after 12 hours, or 30 days with "Keep me signed in".
//!
//! Over plain HTTP the cookie is a different one and only ever gets read access, so a cookie
//! read off the network can't open Settings. Bearer tokens and HTTP Basic still work for
//! scripts and Prometheus.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex, OnceLock};

use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};

use super::server::{Reply, Req, Who, esc, text, who};
use super::settings_page::host_only;
use super::store::{Device, Role};
use super::{Probe, log, now, pairing};

/// The cookie over HTTPS. `__Host-` makes the browser keep it Secure, for this host and path /.
pub const COOKIE: &str = "__Host-dq";
/// The cookie over plain HTTP: read access only.
pub const COOKIE_HTTP: &str = "dq-view";
const KEEP: i64 = 30 * 86_400;
const SESSION: i64 = 12 * 3600;
/// How long a QR code waits to be scanned and approved.
pub const REQUEST_SECONDS: i64 = 60;
/// A scanned request gets this long, from the scan, for the number to be tapped.
const APPROVE_SECONDS: i64 = 120;
const MAX_WAITING: usize = 64;
/// Wrong codes or tokens allowed in a minute, from anywhere.
const MAX_TRIES: usize = 5;

const SCRIPT: &str = include_str!("assets/signin.js");
const STYLE: &str = include_str!("assets/signin.css");

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Waiting,
    Scanned,
    Approved,
    Denied,
    /// Approved in Dotquad Net on the same device: the session goes to whichever browser opens
    /// the one-time finish link Net opened, not to the one polling.
    Handed,
}

/// The one-time link Dotquad Net opens in the browser on its own device.
struct Finish {
    key_hash: String,
    role: Role,
    by: String,
    /// That device's ID, or 0 for the probe's token.
    by_id: i64,
    keep: bool,
}

/// A browser waiting at a QR code.
struct Waiting {
    poll: String,
    browser: String,
    peer: Option<IpAddr>,
    secure: bool,
    created: i64,
    state: State,
    number: u8,
    choices: [u8; 3],
    /// Who scanned it: a device's ID, or 0 for the probe's token.
    scanned_by: Option<i64>,
    scanned_at: i64,
    approved: Option<(Role, String)>,
    /// The address the browser opened the page at, for the finish link: the cookie belongs to it.
    host: String,
    finish: Option<Finish>,
}

static WAITING: LazyLock<Mutex<HashMap<String, Waiting>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static TRIES: LazyLock<Mutex<VecDeque<i64>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));

/// The session token a browser sent, from the cookie for this port.
pub(super) fn cookie(req: &Req) -> Option<&str> {
    let name = if req.secure { COOKIE } else { COOKIE_HTTP };
    req.header("cookie")?
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The browser signed in by its cookie: over HTTP, only one with read access.
pub(super) fn session(p: &Probe, req: &Req) -> Option<Device> {
    let token = cookie(req).filter(|t| t.starts_with("dqp_"))?;
    let d = p.store.lock().unwrap().device_for(&pairing::hash(token), now()).ok()??;
    (d.is_browser() && (req.secure || d.role == Role::Read)).then_some(d)
}

/// For a page that needs signing in: a browser is sent to the sign-in page, and comes back
/// to `path` after. Anything else gets a 401.
pub(super) fn ask(req: &Req, path: &str) -> Reply {
    let browser = matches!(req.method.as_str(), "GET" | "HEAD")
        && req.header("accept").is_some_and(|a| a.contains("text/html"));
    if browser {
        return redirect(&format!("/signin?next={}", encode(path)));
    }
    text(
        401,
        "This needs signing in at /signin, or a token: Authorization: Bearer <token>, a paired device's or the one in probe.yaml.\n",
    )
    .with("www-authenticate", "Bearer")
}

pub fn route(p: &Probe, req: &Req, path: &str, param: &dyn Fn(&str) -> Option<String>) -> Reply {
    match (req.method.as_str(), path) {
        ("GET" | "HEAD", "/signin") => {
            let next = safe_next(param("next").as_deref());
            if session(p, req).is_some() {
                return redirect(&next);
            }
            page(p, req, &next, None, 200)
        }
        ("POST", "/signin") => with_secret(p, req),
        ("POST", "/signin/request") => start_request(p, req),
        ("GET", "/signin/request") => {
            poll(p, req, param("id"), param("poll"), param("keep").as_deref() == Some("1"))
        }
        ("POST", "/signout") => sign_out(p, req),
        ("GET", "/signin/finish") => finish_here(p, req, param("id"), param("k")),
        ("POST", "/api/v1/signin/scan") => api(p, req, "scan"),
        ("POST", "/api/v1/signin/approve") => api(p, req, "approve"),
        ("POST", "/api/v1/signin/cancel") => api(p, req, "cancel"),
        _ => text(405, "Not supported.\n"),
    }
}

// ---------------------------------------------------------------- the page

fn page(p: &Probe, req: &Req, next: &str, error: Option<&str>, status: u16) -> Reply {
    let name = p.name();
    let https = https_url(p, req, "/signin");
    let place = super::place::here();
    // Nothing paired and no browser signed in: the first sign-in, which needs the log or the token.
    let first = p.store.lock().unwrap().devices().map(|d| d.iter().all(|d| d.is_ai())).unwrap_or(false);
    let data = json!({
        "name": name,
        "next": next,
        "secure": req.secure,
        "https": https,
        "qr": p.cfg.https().is_some(),
        "error": error,
        "seconds": REQUEST_SECONDS,
        "first": first,
    });
    let data = serde_json::to_string(&data).unwrap_or_default().replace('<', "\\u003c");
    let http_note = match (&https, req.secure) {
        (Some(url), false) => format!(
            r#"<div class="note" role="note"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17.5v.01"/></svg><div>This page isn't encrypted, so a token typed here could be read on the network, and this browser gets view access only. <a href="{u}">Sign in over HTTPS</a> instead.</div></div>"#,
            u = esc(url)
        ),
        _ => String::new(),
    };
    let first_note = if first && req.secure {
        format!(
            r#"<div class="note" role="note"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/></svg><div>Nothing is paired with this probe yet. The first time, {} Then pair your phone from <b>Devices</b>.</div></div>"#,
            place.first_code()
        )
    } else {
        String::new()
    };
    let error_html = error.map_or(String::new(), |e| {
        format!(
            r#"<p class="msg" id="err" role="alert"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16v.01"/></svg><span>{}</span></p>"#,
            esc(e)
        )
    });
    let codes = match (req.secure, first) {
        (true, true) => "A pairing code, or the probe's token.",
        (true, false) => "A pairing code from Devices, or the probe's token.",
        _ => "The probe's token.",
    };
    let body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="same-origin">
<title>Sign in · {name}</title>
{icons}<script>{theme}</script>
<link rel="preload" href="/assets/space-grotesk.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/assets/inter.woff2" as="font" type="font/woff2" crossorigin>
<style>{STYLE}</style>
<script type="application/json" id="dq-signin">{data}</script></head>
<body><main class="page">
<div class="card" id="card">
<button type="button" class="switch" id="switch" hidden></button>
<div class="brand">{mark}Dotquad Probe</div>
<h1>Sign in to {name}</h1>
<section id="scan" hidden aria-label="Scan with Dotquad Net">
<p class="sub" id="scansub">Scan with the camera on a phone that has Dotquad Net.</p>
<a class="go here" id="here" hidden>Open in Dotquad Net</a>
<div class="qrwrap"><div class="qr" id="qr" role="img" aria-label="Sign-in code for Dotquad Net"></div>
<svg class="ring" viewBox="0 0 246 246" preserveAspectRatio="none" aria-hidden="true"><rect id="ring" x="2" y="2" width="242" height="242" rx="21" pathLength="100"/></svg>
<div class="over" id="over" aria-live="polite"></div></div>
<p class="state" id="state" aria-live="polite"><span class="dot pulse"></span>Getting a code</p>
<p class="help" id="help">The phone needs Dotquad Net paired with this probe. You choose there what this browser can do.</p>
<p class="timer" id="timer"></p>
</section>
<section id="code" aria-label="Sign in with a code or token">
<p class="sub">{codes}</p>
{http_note}{first_note}
<form id="signin" method="post" action="/signin" novalidate>
<input type="hidden" name="next" value="{next}">
<label class="lbl" for="secret">{label}</label>
<div class="field{err_class}"><input id="secret" name="secret" type="password" placeholder="{placeholder}" autocomplete="current-password" spellcheck="false" autocapitalize="off" required{autofocus}><button type="button" class="eye" id="eye" aria-label="Show" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>
<p class="hint">{hint}</p>
{error_html}
<button class="go" type="submit">Sign in</button>
</form>
</section>
<label class="keep"><input type="checkbox" name="keep" value="1" form="signin" id="keep" checked><span>Keep me signed in <small>for 30 days</small></span></label>
<p class="alt" id="alt" hidden></p>
</div>
<p class="foot">Dotquad Probe {version}</p>
</main><script>{SCRIPT}</script></body></html>"#,
        name = esc(&name),
        icons = super::dashboard::ICON_LINKS,
        theme = super::shell::THEME,
        mark = MARK,
        next = esc(next),
        label = if req.secure { "Pairing code or token" } else { "Token" },
        placeholder = if req.secure { "K7QF-2M9P" } else { "The token from probe.yaml" },
        hint = match (req.secure, first) {
            // Devices can't be opened before the first sign-in.
            (true, true) => "A code works once, for an hour.".to_string(),
            (true, false) => format!(
                "On a browser that's signed in, make a code under Devices. Or run <code>{}</code> on the probe's machine. A code works once.",
                place.command("pair")
            ),
            _ => "The <code>token</code> in probe.yaml, or <code>DOTQUAD_PROBE_TOKEN</code>.".to_string(),
        },
        err_class = if error.is_some() { " err" } else { "" },
        autofocus = if error.is_some() { " autofocus" } else { "" },
        version = env!("CARGO_PKG_VERSION"),
    );
    Reply {
        status,
        headers: vec![
            ("content-type", "text/html; charset=utf-8".into()),
            ("cache-control", "no-store".into()),
            ("content-security-policy", csp().into()),
            ("x-content-type-options", "nosniff".into()),
            ("x-frame-options", "DENY".into()),
            ("referrer-policy", "same-origin".into()),
        ],
        body: body.into_bytes(),
    }
}

const MARK: &str = r#"<svg width="20" height="20" viewBox="0 0 100 100" aria-hidden="true"><circle cx="44" cy="62" r="23" fill="none" stroke="currentColor" stroke-width="12"/><path d="M73 14V85" stroke="currentColor" stroke-width="12" stroke-linecap="round"/><circle cx="44" cy="62" r="7.5" fill="var(--signal)"/></svg>"#;

fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let (theme, script) = (super::shell::hash(super::shell::THEME), super::shell::hash(SCRIPT));
        format!(
            "default-src 'none'; script-src {theme} {script}; style-src 'unsafe-inline'; connect-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
    })
}

// ---------------------------------------------------------------- a code or the token

fn with_secret(p: &Probe, req: &Req) -> Reply {
    if !same_site(req) {
        return super::settings_page::refused("/signin");
    }
    let form = super::settings_page::Form::parse(&req.body);
    let next = safe_next(form.get("next"));
    let keep = form.get("keep") == Some("1");
    let secret = form.get("secret").unwrap_or_default().trim().to_string();
    if too_many(now()) {
        return page(p, req, &next, Some("Too many tries. Wait a minute, then try again."), 429);
    }
    if secret.is_empty() {
        return page(p, req, &next, Some("Enter a pairing code or the probe's token."), 400);
    }
    if let Some(token) = &p.cfg.token
        && super::server::same(secret.as_bytes(), token.as_bytes())
    {
        return finish(p, req, Role::Admin, keep, "with the probe's token", &next);
    }
    if req.secure {
        let code = pairing::normalize_code(&secret);
        let store = p.store.lock().unwrap();
        let taken = if code.len() == 8 { store.take_code(&pairing::hash(&code), now()) } else { Ok(None) };
        drop(store);
        match taken {
            Ok(Some(role)) => {
                *p.pair_failures.lock().unwrap() = 0;
                return finish(p, req, role, keep, "with a pairing code", &next);
            }
            Ok(None) if code.len() == 8 => super::server::wrong_code(p),
            Ok(None) => {}
            Err(_) => return page(p, req, &next, Some("Couldn't check the code. Try again."), 500),
        }
    }
    TRIES.lock().unwrap().push_back(now());
    let why = if req.secure {
        "That code or token didn't work. A pairing code works once, for an hour."
    } else {
        "That isn't the probe's token. Pairing codes work only over HTTPS."
    };
    page(p, req, &next, Some(why), 401)
}

/// Whether the wrong tries in the last minute have reached the limit.
fn too_many(at: i64) -> bool {
    let mut tries = TRIES.lock().unwrap();
    while tries.front().is_some_and(|t| at - t >= 60) {
        tries.pop_front();
    }
    tries.len() >= MAX_TRIES
}

/// Signs the browser in and sends it on.
fn finish(p: &Probe, req: &Req, role: Role, keep: bool, how: &str, next: &str) -> Reply {
    match start_session(p, req, role, keep, how, None, None) {
        Ok(cookie) => redirect(next).with("set-cookie", &cookie),
        Err(e) => page(p, req, next, Some(&e), 500),
    }
}

/// A new browser device and the cookie that carries its token.
fn start_session(
    p: &Probe,
    req: &Req,
    role: Role,
    keep: bool,
    how: &str,
    name: Option<&str>,
    owner: Option<i64>,
) -> Result<String, String> {
    // Over plain HTTP the cookie could be read on the network: view only.
    let role = if req.secure { role } else { Role::Read };
    let token = pairing::new_token();
    let at = now();
    // A scanned sign-in keeps the name the phone was shown.
    let name =
        name.map_or_else(|| browser_name(req.header("user-agent").unwrap_or_default()), str::to_string);
    p.store
        .lock()
        .unwrap()
        .add_browser(
            &name,
            role,
            &pairing::hash(&token),
            at,
            at + if keep { KEEP } else { SESSION },
            (how, owner),
        )
        .map_err(|e| format!("Couldn't sign in ({e})."))?;
    log(&format!("{name} signed in to the page {how} ({} access).", role.as_str()));
    let age = if keep { format!("; Max-Age={KEEP}") } else { String::new() };
    Ok(if req.secure {
        format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax{age}")
    } else {
        format!("{COOKIE_HTTP}={token}; Path=/; HttpOnly; SameSite=Lax{age}")
    })
}

fn sign_out(p: &Probe, req: &Req) -> Reply {
    if !same_site(req) {
        return super::settings_page::refused("/signin");
    }
    if let Some(d) = session(p, req) {
        let _ = p.store.lock().unwrap().revoke(d.id);
        log(&format!("{} signed out of the page.", d.name));
    }
    let name = if req.secure { COOKIE } else { COOKIE_HTTP };
    let secure = if req.secure { "; Secure" } else { "" };
    // "Sign in again" comes back to the page it was on.
    let form = super::settings_page::Form::parse(&req.body);
    let to = match form.get("next").map(|n| safe_next(Some(n))) {
        Some(n) if n != "/" => format!("/signin?next={}", encode(&n)),
        _ => "/signin".to_string(),
    };
    redirect(&to).with("set-cookie", &format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"))
}

// ---------------------------------------------------------------- the QR code

fn start_request(p: &Probe, req: &Req) -> Reply {
    if !same_site(req) {
        return text(403, "Only the probe's own sign-in page can ask for a code.\n");
    }
    let Some(port) = https_port(p) else {
        return text(404, "Scanning needs HTTPS, and it's off on this probe (https_listen: off).\n");
    };
    let at = now();
    let mut waiting = WAITING.lock().unwrap();
    waiting.retain(|_, w| !expired(w, at));
    if waiting.len() >= MAX_WAITING {
        return text(503, "Too many browsers are waiting to sign in. Try again in a minute.\n");
    }
    let fingerprint = match pairing::identity(&p.data, &p.name()) {
        Ok(id) => id.fingerprint,
        Err(e) => return text(500, &format!("Couldn't read the probe's certificate ({e:#}).\n")),
    };
    let id = pairing::new_id();
    let poll = pairing::new_id();
    let number = two_digits(&[]);
    let mut choices = [number, two_digits(&[number]), 0];
    choices[2] = two_digits(&choices[..2]);
    // Shuffle, so the right one isn't always first.
    let r = random_byte() as usize;
    choices.swap(0, r % 3);
    let host = req.header("host").map(host_only).unwrap_or_default().trim_matches(['[', ']']).to_string();
    let link = signin_url(&host, port, &fingerprint, &id, &p.name());
    let qr = qrcode::QrCode::with_error_correction_level(&link, qrcode::EcLevel::M)
        .map(|q| {
            let svg = q
                .render::<qrcode::render::svg::Color>()
                .dark_color(qrcode::render::svg::Color("#0B1220"))
                .light_color(qrcode::render::svg::Color("#FFFFFF"))
                .quiet_zone(false)
                .build();
            svg.find("<svg").map(|i| svg[i..].to_string()).unwrap_or_default()
        })
        .unwrap_or_default();
    waiting.insert(
        id.clone(),
        Waiting {
            poll: poll.clone(),
            browser: browser_name(req.header("user-agent").unwrap_or_default()),
            peer: req.peer,
            secure: req.secure,
            created: at,
            state: State::Waiting,
            number,
            choices,
            scanned_by: None,
            scanned_at: 0,
            approved: None,
            host: host.clone(),
            finish: None,
        },
    );
    json(&json!({ "id": id, "poll": poll, "qr": qr, "link": link, "seconds": REQUEST_SECONDS }))
}

fn expired(w: &Waiting, at: i64) -> bool {
    match w.state {
        State::Waiting => at - w.created >= REQUEST_SECONDS,
        _ => at - w.scanned_at.max(w.created) >= APPROVE_SECONDS,
    }
}

/// What the waiting browser asks every second or two. Once approved, this signs it in.
fn poll(p: &Probe, req: &Req, id: Option<String>, poll: Option<String>, keep: bool) -> Reply {
    let (Some(id), Some(poll)) = (id, poll) else { return text(400, "Give id and poll.\n") };
    let at = now();
    let mut waiting = WAITING.lock().unwrap();
    let Some(w) = waiting.get(&id).filter(|w| super::server::same(w.poll.as_bytes(), poll.as_bytes())) else {
        return json(&json!({ "state": "expired" }));
    };
    if expired(w, at) {
        waiting.remove(&id);
        return json(&json!({ "state": "expired" }));
    }
    match w.state {
        State::Waiting => json(&json!({ "state": "waiting" })),
        // Signed in on the device that approved, in the browser Dotquad Net opened there.
        State::Handed => json(&json!({ "state": "elsewhere" })),
        State::Scanned => json(&json!({ "state": "scanned", "number": w.number })),
        State::Denied => {
            waiting.remove(&id);
            json(&json!({ "state": "denied" }))
        }
        State::Approved => {
            let w = waiting.remove(&id).expect("just found");
            drop(waiting);
            // The browser that asked for the code must be the one collecting it.
            if w.secure != req.secure {
                return json(&json!({ "state": "expired" }));
            }
            let (role, by) = w.approved.expect("approved");
            match start_session(
                p,
                req,
                role,
                keep,
                &format!("approved on {by}"),
                Some(&w.browser),
                w.scanned_by,
            ) {
                Ok(cookie) => json(&json!({ "state": "approved", "role": role })).with("set-cookie", &cookie),
                Err(e) => text(500, &format!("{e}\n")),
            }
        }
    }
}

#[derive(Deserialize)]
struct Ask {
    id: String,
    #[serde(default)]
    number: Option<u8>,
    #[serde(default)]
    role: Option<String>,
    /// Approve on this device: no number, and the session goes to the finish link Net opens.
    #[serde(default)]
    here: bool,
    #[serde(default)]
    keep: bool,
}

/// Dotquad Net's side: what's asking, then approve or cancel. A paired app's token or the
/// probe's own, over HTTPS; never a browser's.
fn api(p: &Probe, req: &Req, action: &str) -> Reply {
    if !req.secure {
        return text(404, "Approving a sign-in works only over HTTPS.\n");
    }
    let (by_id, by_name, most) = match who(p, req) {
        Who::Owner => (0, "the probe's token".to_string(), Role::Admin),
        Who::Device(d) if !d.is_browser() => (d.id, d.name, d.role),
        Who::Device(_) => return text(403, "A browser can't approve another browser. Use Dotquad Net.\n"),
        _ => {
            return text(401, "This needs a paired device's token: Authorization: Bearer <token>\n")
                .with("www-authenticate", "Bearer");
        }
    };
    let Ok(ask) = serde_json::from_slice::<Ask>(&req.body) else {
        return text(400, "Send JSON: {\"id\": \"…\"}, with \"number\" and \"role\" to approve.\n");
    };
    let at = now();
    let mut waiting = WAITING.lock().unwrap();
    let gone = || text(410, "That code has expired. The browser shows a new one: scan that.\n");
    let Some(w) = waiting.get_mut(&ask.id) else { return gone() };
    if expired(w, at) || matches!(w.state, State::Denied | State::Approved | State::Handed) {
        return gone();
    }
    if w.scanned_by.is_some_and(|s| s != by_id) {
        return text(409, "Another device already scanned this code.\n");
    }
    match action {
        "scan" => {
            if w.state == State::Waiting {
                w.state = State::Scanned;
                w.scanned_by = Some(by_id);
                w.scanned_at = at;
            }
            json(&json!({
                "probe": p.about(),
                "browser": w.browser,
                "address": w.peer.map(|ip| ip.to_canonical().to_string()),
                "network": network(w.peer),
                "secure": w.secure,
                "choices": w.choices,
                "most": if w.secure { most } else { Role::Read },
                "seconds": APPROVE_SECONDS - (at - w.scanned_at),
            }))
        }
        "approve" if w.state == State::Scanned && ask.here => {
            let asked = if ask.role.as_deref() == Some("admin") { Role::Admin } else { Role::Read };
            let role = if asked == Role::Admin && most == Role::Admin && w.secure {
                Role::Admin
            } else {
                Role::Read
            };
            // Only HTTPS has a finish link: a plain HTTP page approves with the number.
            let Some(port) = https_port(p).filter(|_| w.secure) else {
                return text(409, "Tap the number the browser shows.\n");
            };
            let key = pairing::new_id();
            w.state = State::Handed;
            w.finish =
                Some(Finish { key_hash: pairing::hash(&key), role, by: by_name, by_id, keep: ask.keep });
            let host = if w.host.contains(':') { format!("[{}]", w.host) } else { w.host.clone() };
            let link = format!("https://{host}:{port}/signin/finish?id={}&k={key}", ask.id);
            json(&json!({ "ok": true, "role": role, "finish": link }))
        }
        "approve" if w.state == State::Scanned => {
            if ask.number != Some(w.number) {
                w.state = State::Denied;
                log(&format!(
                    "A sign-in for {} was refused on {by_name}: the wrong number was tapped.",
                    w.browser
                ));
                return text(
                    403,
                    "That isn't the number on the browser, so nothing was approved. The browser shows a new code.\n",
                );
            }
            let asked = if ask.role.as_deref() == Some("admin") { Role::Admin } else { Role::Read };
            let role = if asked == Role::Admin && most == Role::Admin && w.secure {
                Role::Admin
            } else {
                Role::Read
            };
            w.state = State::Approved;
            w.approved = Some((role, by_name));
            json(&json!({ "ok": true, "role": role }))
        }
        "approve" => text(409, "Scan the code first.\n"),
        _ => {
            w.state = State::Denied;
            Reply { status: 204, headers: vec![("cache-control", "no-store".into())], body: vec![] }
        }
    }
}

/// The browser on Dotquad Net's own device, opened by Net after approving: it gets the session.
/// The link works once and only for that approval, so a sign-in code someone else sent can't
/// sign their browser in: the session lands in this device's own browser.
fn finish_here(p: &Probe, req: &Req, id: Option<String>, key: Option<String>) -> Reply {
    let used = |p: &Probe| {
        page(p, req, "/", Some("That sign-in link was already used or has expired. Sign in again."), 410)
    };
    if !req.secure {
        return used(p);
    }
    let (Some(id), Some(key)) = (id, key) else { return used(p) };
    let at = now();
    let mut waiting = WAITING.lock().unwrap();
    let Some(w) = waiting.get_mut(&id) else {
        drop(waiting);
        return used(p);
    };
    let matches = w
        .finish
        .as_ref()
        .is_some_and(|f| super::server::same(f.key_hash.as_bytes(), pairing::hash(&key).as_bytes()));
    if w.state != State::Handed || expired(w, at) || !matches {
        drop(waiting);
        return used(p);
    }
    let f = w.finish.take().expect("checked");
    let browser = w.browser.clone();
    drop(waiting);
    match start_session(
        p,
        req,
        f.role,
        f.keep,
        &format!("approved on {}, on the same device", f.by),
        Some(&browser),
        Some(f.by_id),
    ) {
        Ok(cookie) => redirect("/").with("set-cookie", &cookie),
        Err(e) => page(p, req, "/", Some(&e), 500),
    }
}

/// What the sign-in QR code holds. The app knows the probe by its certificate's fingerprint;
/// the address is for one it hasn't seen there yet.
pub fn signin_url(host: &str, port: u16, fingerprint: &str, id: &str, name: &str) -> String {
    const KEEP_CHARS: &percent_encoding::AsciiSet =
        &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_').remove(b':');
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, KEEP_CHARS).to_string();
    format!(
        "dotquad-probe://signin?v=1&host={}&port={port}&fp={fingerprint}&id={id}&name={}",
        enc(host),
        enc(name)
    )
}

// ---------------------------------------------------------------- helpers

/// "home" for the LAN, "tailnet" for Tailscale's addresses, else "elsewhere".
pub(super) fn network(ip: Option<IpAddr>) -> &'static str {
    let Some(ip) = ip.map(|ip| ip.to_canonical()) else { return "elsewhere" };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if a == 100 && (64..128).contains(&b) {
                "tailnet"
            } else if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                "home"
            } else {
                "elsewhere"
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                "tailnet"
            } else if v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 {
                "home"
            } else {
                "elsewhere"
            }
        }
    }
}

/// "Safari on Mac", from the User-Agent.
pub(super) fn browser_name(ua: &str) -> String {
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") {
        "Opera"
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        "A browser"
    };
    let os = if ua.contains("iPhone") {
        Some("iPhone")
    } else if ua.contains("iPad") {
        Some("iPad")
    } else if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("CrOS") {
        Some("ChromeOS")
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        Some("Mac")
    } else if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    match os {
        Some(os) => format!("{browser} on {os}"),
        None => browser.to_string(),
    }
}

/// Only a path on this probe, never another site: "/settings", not "//evil.example".
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if n.starts_with('/')
                && !n.starts_with("//")
                && !n.starts_with("/\\")
                && !n.starts_with("/signin")
                && !n.chars().any(|c| c.is_control() || c == '\\') =>
        {
            n.to_string()
        }
        _ => "/".to_string(),
    }
}

/// A post from this probe's own page, on either port.
fn same_site(req: &Req) -> bool {
    if let Some(site) = req.header("sec-fetch-site") {
        return site == "same-origin";
    }
    let (Some(origin), Some(host)) = (req.header("origin"), req.header("host")) else { return false };
    let scheme = if req.secure { "https://" } else { "http://" };
    origin.strip_prefix(scheme).is_some_and(|o| o.eq_ignore_ascii_case(host))
}

pub(super) fn https_port(p: &Probe) -> Option<u16> {
    p.cfg.https().and_then(|l| l.rsplit_once(':')).and_then(|(_, port)| port.parse().ok())
}

/// The same page over HTTPS, for one opened over plain HTTP.
fn https_url(p: &Probe, req: &Req, path: &str) -> Option<String> {
    let port = https_port(p)?;
    let host = req.header("host").map(host_only).unwrap_or("this-probe");
    Some(format!("https://{host}:{port}{path}"))
}

fn redirect(to: &str) -> Reply {
    Reply {
        status: 303,
        headers: vec![("location", to.into()), ("cache-control", "no-store".into())],
        body: vec![],
    }
}

fn json(v: &Value) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", "application/json".into()), ("cache-control", "no-store".into())],
        body: serde_json::to_vec(v).unwrap_or_default(),
    }
}

fn encode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn random_byte() -> u8 {
    let mut b = [0u8; 1];
    SystemRandom::new().fill(&mut b).expect("the system's random numbers");
    b[0]
}

/// 10 to 99, not one of `not`.
fn two_digits(not: &[u8]) -> u8 {
    loop {
        let n = 10 + random_byte() % 90;
        if !not.contains(&n) {
            return n;
        }
    }
}

#[cfg(test)]
pub(super) fn clear() {
    WAITING.lock().unwrap().clear();
    TRIES.lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_browser_and_its_network() {
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15";
        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
        let edge = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0";
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 Version/19.0 Mobile/15E148 Safari/604.1";
        assert_eq!(browser_name(safari), "Safari on Mac");
        assert_eq!(browser_name(chrome), "Chrome on Windows");
        assert_eq!(browser_name(edge), "Edge on Windows");
        assert_eq!(browser_name(iphone), "Safari on iPhone");
        assert_eq!(browser_name("curl/8.0"), "A browser");
        let ip = |s: &str| Some(s.parse().unwrap());
        assert_eq!(network(ip("192.168.1.23")), "home");
        assert_eq!(network(ip("100.101.7.3")), "tailnet");
        assert_eq!(network(ip("fd7a:115c:a1e0::5")), "tailnet");
        assert_eq!(network(ip("::ffff:10.0.0.2")), "home");
        assert_eq!(network(ip("203.0.113.42")), "elsewhere");
        assert_eq!(network(None), "elsewhere");
    }

    use crate::probe::config::Config;
    use crate::probe::server::route as serve;
    use crate::probe::store::Store;

    fn probe() -> (Probe, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "token: s3cret\n";
        std::fs::write(dir.path().join("probe.yaml"), yaml).unwrap();
        (Probe::new(Config::parse(yaml).unwrap(), dir.path(), Store::memory(), false), dir)
    }

    const SAFARI: &str =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/19.0 Safari/605.1.15";

    fn req(method: &str, url: &str, secure: bool, extra: &[(&str, &str)], body: &str) -> Req {
        let mut headers = vec![
            ("Host".to_string(), if secure { "nas.local:8443" } else { "nas.local:9330" }.to_string()),
            ("User-Agent".into(), SAFARI.into()),
            ("Sec-Fetch-Site".into(), "same-origin".into()),
        ];
        for (k, v) in extra {
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case(k));
            headers.push((k.to_string(), v.to_string()));
        }
        Req {
            method: method.into(),
            url: url.into(),
            headers,
            body: body.as_bytes().to_vec(),
            secure,
            peer: Some("192.168.1.23".parse().unwrap()),
        }
    }

    fn header<'a>(r: &'a Reply, name: &str) -> Option<&'a str> {
        r.headers.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str())
    }

    /// `__Host-dq=dqp_…; Path=/; …` → `__Host-dq=dqp_…`, as the browser sends it back.
    fn jar(r: &Reply) -> String {
        header(r, "set-cookie").unwrap().split(';').next().unwrap().to_string()
    }

    /// The tests that clear the waiting sign-ins and the try counter take turns: they share
    /// them, and one's clear() would wipe another's sign-in midway.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn turn() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn body(r: &Reply) -> Value {
        serde_json::from_slice(&r.body).unwrap()
    }

    #[test]
    fn the_first_sign_in_says_where_the_code_is() {
        // No clear(): it shares the try counter with tests that count tries.
        let (p, _dir) = probe();
        let page =
            |p: &Probe| String::from_utf8(serve(p, &req("GET", "/signin", true, &[], "")).body).unwrap();
        let first = page(&p);
        assert!(
            first.contains("Nothing is paired with this probe yet")
                && first.contains(super::super::place::here().first_code())
                && !first.contains("under Devices"),
            "{first}"
        );
        assert!(first.contains(r#""first":true"#));
        p.store.lock().unwrap().add_device("iPhone", Role::Admin, "t1", 1).unwrap();
        let later = page(&p);
        assert!(!later.contains("Nothing is paired") && later.contains(r#""first":false"#));
    }

    #[test]
    fn signs_in_with_the_token_or_a_scan_and_signs_out() {
        let _turn = turn();
        clear();
        let (p, _dir) = probe();

        // The token, over HTTPS: admin, kept for 30 days, then back where it was going.
        let r = serve(&p, &req("POST", "/signin", true, &[], "secret=s3cret&keep=1&next=%2Fsettings"));
        assert_eq!((r.status, header(&r, "location")), (303, Some("/settings")));
        let set = header(&r, "set-cookie").unwrap();
        assert!(
            set.starts_with("__Host-dq=dqp_")
                && set.contains("Secure; HttpOnly; SameSite=Lax; Max-Age=2592000"),
            "{set}"
        );
        let cookie = jar(&r);
        let d = session(&p, &req("GET", "/", true, &[("Cookie", &cookie)], "")).unwrap();
        assert_eq!((d.name.as_str(), d.role, d.kind.as_str()), ("Safari on Mac", Role::Admin, "browser"));
        assert_eq!(d.approved_by.as_deref(), Some("with the probe's token"));
        assert!(
            session(&p, &req("GET", "/", false, &[("Cookie", &cookie)], "")).is_none(),
            "not sent to plain HTTP"
        );

        // Over plain HTTP: its own cookie, view only, and gone when the browser closes.
        let r = serve(&p, &req("POST", "/signin", false, &[], "secret=s3cret&next=%2F"));
        let set = header(&r, "set-cookie").unwrap();
        assert!(
            set.starts_with("dq-view=dqp_") && !set.contains("Secure") && !set.contains("Max-Age"),
            "{set}"
        );
        let view = session(&p, &req("GET", "/", false, &[("Cookie", &jar(&r))], "")).unwrap();
        assert_eq!(view.role, Role::Read);

        // Another site can't post the form, and wrong tries run out.
        let r =
            serve(&p, &req("POST", "/signin", true, &[("Sec-Fetch-Site", "cross-site")], "secret=s3cret"));
        assert_eq!(r.status, 403);
        for _ in 0..MAX_TRIES {
            assert_eq!(serve(&p, &req("POST", "/signin", true, &[], "secret=nope")).status, 401);
        }
        assert_eq!(serve(&p, &req("POST", "/signin", true, &[], "secret=s3cret")).status, 429);
        TRIES.lock().unwrap().clear();

        // The QR code, approved by a paired iPhone with read access.
        p.store
            .lock()
            .unwrap()
            .add_device("JJ's iPhone", Role::Read, &pairing::hash("dqp_phone"), now())
            .unwrap();
        let phone = [("Authorization", "Bearer dqp_phone")];
        let start = |p: &Probe| body(&serve(p, &req("POST", "/signin/request", true, &[], "{}")));
        let poll = |p: &Probe, w: &Value| {
            serve(
                p,
                &req(
                    "GET",
                    &format!(
                        "/signin/request?id={}&poll={}&keep=0",
                        w["id"].as_str().unwrap(),
                        w["poll"].as_str().unwrap()
                    ),
                    true,
                    &[],
                    "",
                ),
            )
        };
        let net = |p: &Probe, action: &str, json: Value| {
            serve(p, &req("POST", &format!("/api/v1/signin/{action}"), true, &phone, &json.to_string()))
        };
        let w = start(&p);
        assert!(w["qr"].as_str().unwrap().starts_with("<svg"));
        assert!(
            w["link"]
                .as_str()
                .unwrap()
                .starts_with("dotquad-probe://signin?v=1&host=nas.local&port=8443&fp=")
        );
        assert_eq!(body(&poll(&p, &w))["state"], "waiting");

        // A wrong number refuses it.
        let seen = body(&net(&p, "scan", json!({ "id": w["id"] })));
        assert_eq!(
            (seen["browser"].as_str(), seen["network"].as_str(), seen["most"].as_str()),
            (Some("Safari on Mac"), Some("home"), Some("read"))
        );
        let number = body(&poll(&p, &w))["number"].as_u64().unwrap() as u8;
        let wrong = seen["choices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_u64().unwrap() as u8)
            .find(|c| *c != number)
            .unwrap();
        assert_eq!(net(&p, "approve", json!({ "id": w["id"], "number": wrong })).status, 403);
        assert_eq!(body(&poll(&p, &w))["state"], "denied");

        // The right one signs the browser in, with no more access than the phone has.
        let w = start(&p);
        net(&p, "scan", json!({ "id": w["id"] }));
        let number = body(&poll(&p, &w))["number"].clone();
        let ok = net(&p, "approve", json!({ "id": w["id"], "number": number, "role": "admin" }));
        assert_eq!(body(&ok)["role"], "read");
        let r = poll(&p, &w);
        assert_eq!(body(&r)["state"], "approved");
        let set = header(&r, "set-cookie").unwrap();
        assert!(!set.contains("Max-Age"), "not kept: {set}");
        let scanned = session(&p, &req("GET", "/", true, &[("Cookie", &jar(&r))], "")).unwrap();
        assert_eq!(scanned.approved_by.as_deref(), Some("approved on JJ's iPhone"));
        let owner = |p: &Probe, id: Option<i64>| {
            let all = p.store.lock().unwrap().devices().unwrap();
            all.into_iter().find(|d| Some(d.id) == id).map(|d| d.name)
        };
        assert_eq!(owner(&p, scanned.owner).as_deref(), Some("JJ's iPhone"));
        assert_eq!(d.owner, None, "the token is nobody's device");
        assert_eq!(body(&poll(&p, &w))["state"], "expired", "collected once");

        // A browser can't approve another browser.
        let w = start(&p);
        let by_browser = serve(
            &p,
            &req(
                "POST",
                "/api/v1/signin/scan",
                true,
                &[("Cookie", &cookie)],
                &json!({ "id": w["id"] }).to_string(),
            ),
        );
        assert_eq!(by_browser.status, 403);

        // Sign out: the browser's device goes, and so does its cookie.
        let r = serve(&p, &req("POST", "/signout", true, &[("Cookie", &cookie)], ""));
        assert_eq!((r.status, header(&r, "location")), (303, Some("/signin")));
        assert!(header(&r, "set-cookie").unwrap().contains("Max-Age=0"));
        assert!(session(&p, &req("GET", "/", true, &[("Cookie", &cookie)], "")).is_none());
        assert!(p.store.lock().unwrap().devices().unwrap().iter().all(|x| x.id != d.id));

        // "Sign in again" comes back to the page it was on, and only to the probe's own.
        let again = serve(&p, &req("POST", "/signout", true, &[], "next=%2Fsettings"));
        assert_eq!(header(&again, "location"), Some("/signin?next=%2Fsettings"));
        let away = serve(&p, &req("POST", "/signout", true, &[], "next=%2F%2Fevil.example"));
        assert_eq!(header(&away, "location"), Some("/signin"));
    }

    #[test]
    fn the_page_allows_its_own_script_and_works_without_it() {
        let (p, _dir) = probe();
        let r = serve(&p, &req("GET", "/signin?next=%2Fsettings", true, &[], ""));
        assert_eq!(r.status, 200);
        let html = String::from_utf8(r.body.clone()).unwrap();
        assert!(html.contains(r#"<form id="signin" method="post" action="/signin""#));
        assert!(html.contains(r#"name="next" value="/settings""#));
        assert!(header(&r, "content-security-policy").unwrap().contains("script-src 'sha256-"));
        let plain = String::from_utf8(serve(&p, &req("GET", "/signin", false, &[], "")).body).unwrap();
        assert!(plain.contains("https://nas.local:8443/signin"), "points plain HTTP to HTTPS");
    }

    #[test]
    fn sends_back_only_to_its_own_pages() {
        assert_eq!(safe_next(Some("/settings")), "/settings");
        assert_eq!(safe_next(Some("/settings/devices?x=1")), "/settings/devices?x=1");
        for bad in ["//evil.example", "/\\evil.example", "https://evil.example", "/signin", "", "/a\nb"] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn approving_on_the_same_device_signs_in_the_browser_net_opens() {
        let _turn = turn();
        clear();
        let (p, _dir) = probe();
        p.store
            .lock()
            .unwrap()
            .add_device("JJ's iPhone", Role::Admin, &pairing::hash("dqp_here"), now())
            .unwrap();
        let phone = [("Authorization", "Bearer dqp_here")];
        let net = |action: &str, v: Value| {
            serve(&p, &req("POST", &format!("/api/v1/signin/{action}"), true, &phone, &v.to_string()))
        };
        let w = body(&serve(&p, &req("POST", "/signin/request", true, &[], "{}")));
        let poll_url = format!(
            "/signin/request?id={}&poll={}&keep=0",
            w["id"].as_str().unwrap(),
            w["poll"].as_str().unwrap()
        );
        net("scan", json!({ "id": w["id"] }));
        // No number: Net gets a one-time link for the browser on its own device.
        let ok = body(&net("approve", json!({ "id": w["id"], "here": true, "role": "admin", "keep": true })));
        assert_eq!(ok["role"], "admin");
        let link = ok["finish"].as_str().unwrap();
        assert!(
            link.starts_with(&format!(
                "https://nas.local:8443/signin/finish?id={}&k=",
                w["id"].as_str().unwrap()
            )),
            "{link}"
        );

        // The browser that asked doesn't get the session: it's told to look again.
        let r = serve(&p, &req("GET", &poll_url, true, &[], ""));
        assert_eq!(body(&r)["state"], "elsewhere");
        assert!(header(&r, "set-cookie").is_none());

        // The link Net opens signs that browser in, kept, once.
        let path = &link["https://nas.local:8443".len()..];
        let wrong = path.replace("&k=", "&k=0");
        assert_eq!(serve(&p, &req("GET", &wrong, true, &[], "")).status, 410);
        let r = serve(&p, &req("GET", path, true, &[("Sec-Fetch-Site", "none")], ""));
        assert_eq!((r.status, header(&r, "location")), (303, Some("/")));
        assert!(header(&r, "set-cookie").unwrap().contains("Max-Age=2592000"));
        let d = session(&p, &req("GET", "/", true, &[("Cookie", &jar(&r))], "")).unwrap();
        assert_eq!(
            (d.role, d.approved_by.as_deref()),
            (Role::Admin, Some("approved on JJ's iPhone, on the same device"))
        );
        assert!(d.owner.is_some());
        assert_eq!(serve(&p, &req("GET", path, true, &[], "")).status, 410, "works once");
        let mut plain = req("GET", path, false, &[], "");
        plain.secure = false;
        assert_eq!(serve(&p, &plain).status, 410);

        // A page opened over plain HTTP can't be approved this way.
        let w = body(&serve(&p, &req("POST", "/signin/request", false, &[], "{}")));
        net("scan", json!({ "id": w["id"] }));
        assert_eq!(net("approve", json!({ "id": w["id"], "here": true })).status, 409);
    }
}
