//! Devices on the status page: pair Dotquad Net with a code and a QR code, see the paired
//! devices, switch one between read and admin access, and unpair one. The same as
//! `dotquad probe pair` and `dotquad probe devices`, behind the same login and paid key as
//! the settings page.

use std::fmt::Write;

use super::server::{Reply, Req, esc};
use super::settings_page::{Form, gate, host_only, same_origin};
use super::shell::{self, Tab, icon};
use super::store::{Device, Role};
use super::{Probe, now, pairing, timestamp};

pub fn route(p: &Probe, req: &Req) -> Reply {
    let login = match gate(p, req, "/settings/devices") {
        Ok(login) => login,
        Err(reply) => return reply,
    };
    if req.method != "POST" {
        return list(p, req, login.device, None, Made::Nothing, None);
    }
    if !same_origin(req) {
        return super::settings_page::refused("/settings/devices");
    }
    let form = Form::parse(&req.body);
    let id = form.get("id").and_then(|i| i.parse::<i64>().ok());
    let role = |r: Option<&str>| if r == Some("admin") { Role::Admin } else { Role::Read };
    let store = || p.store.lock().unwrap();
    match form.get("action") {
        Some("pair") => {
            let role = role(form.get("role"));
            let code = pairing::new_code();
            let expires = now() + pairing::CODE_SECONDS;
            if let Err(e) = store().add_code(&pairing::hash(&pairing::normalize_code(&code)), role, expires) {
                return list(
                    p,
                    req,
                    login.device,
                    Some(&format!("Couldn't make a code ({e}).")),
                    Made::Nothing,
                    None,
                );
            }
            list(p, req, login.device, None, Made::Code(code, role), None)
        }
        Some("ai_key") => {
            let made = super::mcp::new_key(&store(), form.get("name").unwrap_or(""));
            match made {
                Ok(key) => list(p, req, login.device, None, Made::Key(key), None),
                Err(e) => list(p, req, login.device, Some(&format!("{e}")), Made::Nothing, None),
            }
        }
        Some("role") if id.is_some() && id != login.device => {
            let (id, role) = (id.unwrap(), role(form.get("role")));
            let name = store().devices().unwrap_or_default().into_iter().find(|d| d.id == id).map(|d| d.name);
            let Some(name) = name else {
                return list(
                    p,
                    req,
                    login.device,
                    Some("That device isn't paired any more."),
                    Made::Nothing,
                    None,
                );
            };
            let note = match store().set_role(id, role) {
                Ok(false) => format!("{name} is an AI app, which can only read."),
                Ok(_) if role == Role::Admin => format!(
                    "{name} now has admin access: it can change the settings and pause DNS filtering. Reopen Lab in Dotquad Net on it to see Settings."
                ),
                Ok(_) => format!("{name} now has view-only access."),
                Err(e) => format!("Couldn't change {name} ({e})."),
            };
            list(p, req, login.device, Some(&note), Made::Nothing, None)
        }
        Some("unpair") if id.is_some() && id != login.device => {
            let id = id.unwrap();
            let devices = store().devices().unwrap_or_default();
            let Some(d) = devices.iter().find(|d| d.id == id) else {
                return list(
                    p,
                    req,
                    login.device,
                    Some("That device isn't paired any more."),
                    Made::Nothing,
                    None,
                );
            };
            // Signing a browser out costs little: it signs in again. Unpairing asks first.
            if form.get("sure") != Some("yes") && !d.is_browser() {
                return list(p, req, login.device, None, Made::Nothing, Some(d.id));
            }
            super::resources::forget(p, &format!("device-{id}"));
            let note = match store().revoke(id) {
                Ok(_) if d.is_browser() => format!("Signed out {}.", d.name),
                Ok(_) if d.is_ai() => format!("Removed {}'s key. It can't read the probe any more.", d.name),
                Ok(_) => format!("Unpaired {}. It must pair again to read the probe.", d.name),
                Err(e) => format!("Couldn't unpair {} ({e}).", d.name),
            };
            list(p, req, login.device, Some(&note), Made::Nothing, None)
        }
        Some("cancel_invite") if id.is_some() => {
            let invite = store().invite(id.unwrap(), now()).ok().flatten();
            let note = match invite {
                Some(i) => {
                    let _ = store().remove_invite(i.id);
                    let what = if i.accepted_at.is_some() { "Declined" } else { "Cancelled" };
                    super::log(&format!("{what} the invite for {} on the devices page.", i.name));
                    format!("{what} the invite for {}. Its link no longer works.", i.name)
                }
                None => "That invite was already used, cancelled or has expired.".to_string(),
            };
            list(p, req, login.device, Some(&note), Made::Nothing, None)
        }
        Some("role" | "unpair") => list(
            p,
            req,
            login.device,
            Some(
                "You can't change or unpair the device you're signed in with here. Sign in with the probe's token, or use another admin device.",
            ),
            Made::Nothing,
            None,
        ),
        _ => list(p, req, login.device, Some("The form was incomplete. Try again."), Made::Nothing, None),
    }
}

/// What was just made, to show once.
enum Made {
    Nothing,
    Code(String, Role),
    /// An AI app's key.
    Key(String),
}

/// The page: pairing on the left, with the new code when one was just made; the paired apps
/// and the signed-in browsers on the right. `confirm` asks before unpairing that device.
fn list(
    p: &Probe,
    req: &Req,
    me: Option<i64>,
    note: Option<&str>,
    made: Made,
    confirm: Option<i64>,
) -> Reply {
    let name = super::naming::current();
    let mut b = shell::heading(
        "Devices",
        &format!(
            "Everything that can read {}: Dotquad Net on your devices, browsers signed in to these pages, and AI apps you gave a key.",
            esc(&name)
        ),
        "",
    );
    if let Some(n) = note {
        let _ = write!(b, r#"<p class="banner" role="status">{}</p>"#, esc(n));
    }
    b.push_str(r#"<div class="dev"><section class="card pair"><div class="head"><h2>Pair a device</h2>"#);
    match made {
        Made::Code(ref code, role) => {
            b.push_str(r#"<span class="tag ok">Code ready</span></div>"#);
            b.push_str(&pairing_panel(p, req, code, role));
        }
        _ => b.push_str(
            r#"</div><form method="post" action="/settings/devices"><input type="hidden" name="action" value="pair">
<p class="desc">Make a one-time code for Dotquad Net on an iPhone, iPad or Mac.</p>
<div class="seg pick" role="radiogroup" aria-label="Access"><label><input type="radio" name="role" value="read" checked>View only</label><label><input type="radio" name="role" value="admin">Admin</label></div>
<p class="what"><span class="o-read">Sees the probe's checks in Dotquad Net. Can't change anything.</span><span class="o-admin">Can also change the settings and pause DNS filtering.</span></p>
<button type="submit" class="btn primary">Make a pairing code</button></form>
<p class="note">The same as <code>dotquad probe pair</code> on the probe's host. A code works once, for an hour. To add someone who isn't here, invite them from Dotquad Net: Lab › People › Invite Someone.</p>"#,
        ),
    }
    b.push_str("</section><div class=\"stack\">");
    let devices = p.store.lock().unwrap().devices().unwrap_or_default();
    let at = now();
    let (ai, people): (Vec<&Device>, Vec<&Device>) = devices.iter().partition(|d| d.is_ai());
    let (browsers, apps): (Vec<&Device>, Vec<&Device>) = people.into_iter().partition(|d| d.is_browser());
    // A key just made comes first, so it isn't missed below the fold.
    let new_key = matches!(made, Made::Key(_));
    let mut ai_card = String::new();
    let _ = write!(
        ai_card,
        r#"<section class="card"><div class="head"><h2>AI apps</h2><span class="tag{}">{}</span></div>"#,
        if p.cfg.mcp { " ok" } else { "" },
        if p.cfg.mcp { "On" } else { "Off" }
    );
    // First, so nobody makes a key and wonders why it does nothing.
    if !p.cfg.mcp {
        ai_card.push_str(r#"<p class="banner warn"><span><b>AI apps are off,</b> so a key does nothing yet. Turn on <b>AI apps can read this probe</b> in <a href="/settings#s-access">Settings › Access</a>.</span></p>"#);
    }
    if let Made::Key(key) = &made {
        ai_card.push_str(&key_panel(p, req, key));
    }
    for d in &ai {
        ai_card.push_str(&row(d, false, confirm == Some(d.id), at));
    }
    ai_card.push_str(r#"<form method="post" action="/settings/devices" class="buttons"><input type="hidden" name="action" value="ai_key"><input type="text" name="name" required maxlength="60" placeholder="Claude" aria-label="The AI app's name"><button type="submit" class="btn sm">Make a key</button></form>"#);
    let _ = write!(
        ai_card,
        r#"<p class="note">{}An AI app with a key can read what this probe sees, through MCP. It can't change anything, or see who is watching what on Plex or Jellyfin. Keep the probe off the internet: AI apps reach it at home or over Tailscale. <a href="https://github.com/dotquad/cli/blob/main/docs/probe.md#ai-apps">How to set up each app</a></p></section>"#,
        if p.cfg.mcp {
            r#"To turn AI apps off, use <a href="/settings#s-access">Settings › Access</a>. "#
        } else {
            ""
        },
    );
    if new_key {
        b.push_str(&ai_card);
    }
    let _ = write!(
        b,
        r#"<section class="card"><div class="head"><h2>Paired devices</h2><span class="tag">{} paired</span></div>"#,
        apps.len()
    );
    if apps.is_empty() {
        b.push_str(r#"<p class="empty">No devices are paired yet. Make a pairing code to add one.</p>"#);
    }
    // Each with the browsers it let in.
    for d in &apps {
        b.push_str(&row(d, me == Some(d.id), confirm == Some(d.id), at));
        for browser in browsers.iter().filter(|x| x.owner == Some(d.id)) {
            b.push_str(&row(browser, me == Some(browser.id), false, at));
        }
    }
    const LASTS: &str = r#"<p class="note">A browser stays signed in for 12 hours, or 30 days with Keep me signed in. Signing one out ends it right away.</p>"#;
    let grouped = browsers.iter().any(|x| x.owner.is_some());
    if grouped {
        b.push_str(LASTS);
    }
    b.push_str("</section>");
    let invites = p.store.lock().unwrap().invites(at).unwrap_or_default();
    if !invites.is_empty() {
        let _ = write!(
            b,
            r#"<section class="card"><div class="head"><h2>Invites</h2><span class="tag">{}</span></div>"#,
            invites.len()
        );
        for i in &invites {
            b.push_str(&invite_row(i, at));
        }
        b.push_str(r#"<p class="note">Approve people in Dotquad Net, which asks Face ID. An invite's link works once.</p></section>"#);
    }
    let others: Vec<&&Device> = browsers.iter().filter(|x| x.owner.is_none()).collect();
    if !others.is_empty() {
        let _ = write!(
            b,
            r#"<section class="card"><div class="head"><h2>Other signed-in browsers</h2><span class="tag">{}</span></div><p class="desc">Signed in with a code or the probe's token, or by a device the probe can't identify.</p>"#,
            others.len()
        );
        for d in &others {
            b.push_str(&row(d, me == Some(d.id), false, at));
        }
        if !grouped {
            b.push_str(LASTS);
        }
        b.push_str("</section>");
    }
    if !new_key {
        b.push_str(&ai_card);
    }
    b.push_str("</div></div>");
    shell::page(200, "Devices", Tab::Devices, &b, new_key.then_some(COPY)).with("cache-control", "no-store")
}

/// An invite: who it's for, and whether someone took it and waits for approval. Laid out as a
/// device row; approving is in Dotquad Net, which asks Face ID.
fn invite_row(i: &super::store::Invite, at: i64) -> String {
    let access = if i.role == Role::Admin { "Admin" } else { "View only" };
    let (about, seen, class, button) = match (&i.device_name, i.accepted_at) {
        (Some(device), Some(when)) => (
            format!("{} wants to join · check words: {}", esc(device), esc(i.words.as_deref().unwrap_or(""))),
            format!("Waiting, {}", ago(when, at).to_lowercase()),
            "now",
            "Decline",
        ),
        _ => (
            format!("Invited by {} · expires {}", esc(&i.invited_by), until(i.expires_at, at)),
            "Not used yet".to_string(),
            "old",
            "Cancel",
        ),
    };
    format!(
        r#"<div class="drow"><div class="av">{icon}</div><div><div class="nm">{name} <span class="tag">{access}</span></div><div class="mt">{about}</div></div><div class="seen {class}"><span class="dot" aria-hidden="true"></span>{seen}</div><form method="post" action="/settings/devices"><input type="hidden" name="action" value="cancel_invite"><input type="hidden" name="id" value="{id}"><button type="submit" class="btn sm danger" aria-label="{button} the invite for {name}">{button}</button></form></div>"#,
        icon = icon("phone"),
        name = esc(&i.name),
        id = i.id,
    )
}

/// "in 24 hours", "in 40 minutes", "in 6 days".
fn until(t: i64, now: i64) -> String {
    let s = (t - now).max(0);
    let plural = |n: i64, unit: &str| format!("in {n} {unit}{}", if n == 1 { "" } else { "s" });
    match s {
        0..3600 => plural((s / 60).max(1), "minute"),
        3600..=86_400 => plural(s / 3600, "hour"),
        _ => plural(s / 86_400, "day"),
    }
}

/// The Copy buttons beside a new key, hidden until this runs.
const COPY: &str = r#"for (const b of document.querySelectorAll('[data-copy]')) {
  b.hidden = false;
  b.addEventListener('click', async () => {
    const text = document.getElementById(b.dataset.copy), say = document.getElementById('dq-copied');
    try {
      await navigator.clipboard.writeText(text.textContent);
      b.textContent = 'Copied'; say.textContent = 'Copied';
      setTimeout(() => { b.textContent = 'Copy'; say.textContent = ''; }, 2000);
    } catch {
      getSelection().selectAllChildren(text);
      b.textContent = 'Selected: press copy';
    }
  });
}"#;

/// A new key and what to paste into the AI app. Shown once.
fn key_panel(p: &Probe, req: &Req, key: &str) -> String {
    let (host, port) = reached_at(p, req);
    match pairing::identity(&p.data, &p.name()) {
        Ok(id) => format!(
            r#"<p class="banner" role="status">Copy this now: the key isn't shown again.</p><p class="desc">On the AI app's computer, <a href="https://github.com/dotquad/cli#install">install dotquad</a>, then add this to the app's MCP settings:</p><div class="copyrow"><button type="button" class="btn sm" data-copy="dq-key-json" hidden>Copy</button></div><pre class="snippet" id="dq-key-json" tabindex="0">{}</pre><p class="desc">For Claude Code, run this instead:</p><div class="copyrow"><button type="button" class="btn sm" data-copy="dq-key-cc" hidden>Copy</button></div><pre class="snippet" id="dq-key-cc" tabindex="0">{}</pre><p class="sr" id="dq-copied" role="status"></p>"#,
            esc(&super::mcp::setup(&host, port, &id.fingerprint, key)),
            esc(&super::mcp::claude_code(&host, port, &id.fingerprint, key))
        ),
        Err(e) => {
            format!(
                r#"<p class="banner warn">Couldn't read the probe's certificate ({}).</p>"#,
                esc(&format!("{e:#}"))
            )
        }
    }
}

/// The address this page was opened at, and the HTTPS port: the other device is usually on the
/// same network.
fn reached_at(p: &Probe, req: &Req) -> (String, u16) {
    let host = req.header("host").map(host_only).unwrap_or_default().trim_matches(['[', ']']).to_string();
    let port = p
        .cfg
        .https()
        .and_then(|l| l.rsplit_once(':'))
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(8443);
    (host, port)
}

/// One device: what it is, when it was last seen, its access as a View only | Admin switch,
/// and Unpair, or Sign out for a browser.
fn row(d: &Device, me: bool, confirm: bool, at: i64) -> String {
    let name = esc(&d.name);
    let id = d.id;
    let role_name = |r: Role| if r == Role::Admin { "Admin" } else { "View only" };
    let verb = if d.is_browser() {
        "Sign out"
    } else if d.is_ai() {
        "Remove"
    } else {
        "Unpair"
    };
    let (access, action) = if me {
        (
            format!(r#"<span class="tag">{}</span>"#, role_name(d.role)),
            format!(r#"<span class="me">This {}</span>"#, if d.is_browser() { "browser" } else { "device" }),
        )
    } else {
        let option = |role: Role| {
            if d.role == role {
                format!(r#"<button type="submit" disabled aria-pressed="true">{}</button>"#, role_name(role))
            } else {
                format!(
                    r#"<button type="submit" name="role" value="{}" aria-pressed="false">{}</button>"#,
                    role.as_str(),
                    role_name(role)
                )
            }
        };
        (
            if d.is_ai() {
                r#"<span class="tag">View only</span>"#.to_string()
            } else {
                format!(
                    r#"<form method="post" action="/settings/devices" class="seg" role="group" aria-label="Access for {name}"><input type="hidden" name="action" value="role"><input type="hidden" name="id" value="{id}">{}{}</form>"#,
                    option(Role::Read),
                    option(Role::Admin),
                )
            },
            format!(
                r#"<form method="post" action="/settings/devices"><input type="hidden" name="action" value="unpair"><input type="hidden" name="id" value="{id}"><button type="submit" class="btn sm danger" aria-label="{verb} {name}">{verb}</button></form>"#,
            ),
        )
    };
    let lower = d.name.to_lowercase();
    let kind = if d.is_browser() {
        "globe"
    } else if d.is_ai() {
        "ai"
    } else if lower.contains("iphone") || lower.contains("ipad") || lower.contains("phone") {
        "phone"
    } else {
        "laptop"
    };
    let (seen, seen_class) = match d.last_seen_at {
        Some(t) => (ago(t, at), if at - t < 300 { "now" } else { "old" }),
        None => ("Never".to_string(), "old"),
    };
    let ask = if confirm {
        format!(
            r#"<div class="confirm" role="alert"><span>{verb} <b>{name}</b>? {stops}</span><div class="acts"><a class="btn sm" href="/settings/devices">Keep it</a><form method="post" action="/settings/devices"><input type="hidden" name="action" value="unpair"><input type="hidden" name="id" value="{id}"><input type="hidden" name="sure" value="yes"><button type="submit" class="btn sm solid-danger">{verb}</button></form></div></div>"#,
            stops = if d.is_ai() {
                "Its key stops working, and it needs a new one to read the probe."
            } else {
                "It stops reading the probe until it pairs again with a new code, and the browsers it signed in are signed out."
            },
        )
    } else {
        String::new()
    };
    format!(
        r#"<div class="drow{under}"><div class="av">{icon}</div><div><div class="nm">{name}{you}</div><div class="mt" title="{added}">{about}</div></div><div class="seen {seen_class}"{seen_title}><span class="dot" aria-hidden="true"></span>{seen}</div>{access}{action}{ask}</div>"#,
        under = if d.owner.is_some() { " under" } else { "" },
        icon = icon(kind),
        you = if me { r#" <span class="tag ok">You</span>"# } else { "" },
        added = esc(&timestamp(d.created_at)),
        about = about(d),
        seen_title = d
            .last_seen_at
            .map(|t| format!(r#" title="Last seen {}""#, esc(&timestamp(t))))
            .unwrap_or_default(),
        seen = esc(&seen),
    )
}

/// Under a device's name: how it was added, and for a browser, until when.
fn about(d: &Device) -> String {
    if d.is_ai() {
        return format!("Key made {}", esc(&day(d.created_at)));
    }
    if !d.is_browser() {
        return format!("Dotquad Net · paired {}", esc(&day(d.created_at)));
    }
    let mut parts: Vec<String> = Vec::new();
    // Under the device that let it in, its name is already there.
    if d.owner.is_some() {
        parts.push(format!("Signed in {}", day(d.created_at)));
    } else if let Some(h) = d.approved_by.as_deref() {
        let mut c = h.chars();
        parts.push(c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default());
    }
    if let Some(t) = d.expires_at {
        parts.push(format!("until {}", day(t)));
    }
    if parts.is_empty() {
        parts.push(format!("Signed in {}", day(d.created_at)));
    }
    esc(&parts.join(" · "))
}

/// "Dec 23, 2026", in UTC.
fn day(t: i64) -> String {
    const MONTHS: [&str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let s = timestamp(t);
    let (y, m, d) = (&s[0..4], s[5..7].parse::<usize>().unwrap_or(1), s[8..10].trim_start_matches('0'));
    format!("{} {d}, {y}", MONTHS[m.clamp(1, 12) - 1])
}

/// "Just now", "5 minutes ago", "3 hours ago", "2 days ago", or the day.
fn ago(t: i64, now: i64) -> String {
    let s = (now - t).max(0);
    let plural = |n: i64, unit: &str| format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" });
    match s {
        0..120 => "Just now".into(),
        120..3600 => plural(s / 60, "minute"),
        3600..86_400 => plural(s / 3600, "hour"),
        86_400..604_800 => plural(s / 86_400, "day"),
        _ => day(t),
    }
}

/// The code, its QR code for Dotquad Net, and what to check before scanning.
fn pairing_panel(p: &Probe, req: &Req, code: &str, role: Role) -> String {
    let (host, port) = reached_at(p, req);
    let id = match pairing::identity(&p.data, &p.name()) {
        Ok(id) => id,
        Err(e) => {
            return format!(
                r#"<p class="banner warn">Couldn't read the probe's certificate ({}).</p>"#,
                esc(&format!("{e:#}"))
            );
        }
    };
    let url = pairing::pairing_url(&host, port, &id.fingerprint, code, &p.name());
    let qr = qrcode::QrCode::with_error_correction_level(&url, qrcode::EcLevel::L)
        .map(|q| {
            let svg =
                q.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).quiet_zone(true).build();
            // Inline, without the XML declaration.
            svg.find("<svg").map(|i| svg[i..].to_string()).unwrap_or_default()
        })
        .unwrap_or_default();
    format!(
        r#"<div class="code" role="group" aria-label="Pairing code"><div class="qr">{qr}</div><div>
<div class="left"><span class="dot" aria-hidden="true"></span>Works once · for {minutes} minutes</div>
<div class="big">{code}</div>
<ol><li>On iPhone or iPad: in Dotquad Net, open <b>Lab</b>, tap <b>Scan Pairing Code</b>, and scan this.</li><li>On a Mac: in Lab, choose <b>Pair…</b> beside the probe, or <b>Pair by Address…</b>, and type the code.</li></ol></div></div>
<dl class="meta-grid"><dt>Gives</dt><dd>{access}</dd><dt>Address</dt><dd>{host}:{port}</dd><dt>Certificate</dt><dd>{fp}</dd></dl>
<div class="buttons"><form method="post" action="/settings/devices"><input type="hidden" name="action" value="pair"><input type="hidden" name="role" value="{role}"><button type="submit" class="btn sm">{refresh} New code</button></form><a class="btn sm ghost" href="/settings/devices">Done</a></div>"#,
        code = esc(code),
        minutes = pairing::CODE_SECONDS / 60,
        access = if role == Role::Admin { "Admin access" } else { "View-only access" },
        role = role.as_str(),
        refresh = icon("refresh"),
        host = esc(&host),
        fp = esc(&id.fingerprint_display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::Config;
    use crate::probe::store::Store;

    fn probe(name: &str) -> Probe {
        let dir = std::env::temp_dir().join(format!("dq-devices-page-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yaml = "token: s3cret\n";
        std::fs::write(dir.join("probe.yaml"), yaml).unwrap();
        let p = Probe::new(Config::parse(yaml).unwrap(), &dir, Store::memory(), false);
        *p.plan.lock().unwrap() = Some((true, now()));
        p
    }

    fn req(method: &str, origin: Option<&str>, body: &str) -> Req {
        let auth = format!("Basic {}", crate::probe::integrations::base64(b":s3cret"));
        let mut headers =
            vec![("Host".to_string(), "192.168.1.20:8443".to_string()), ("Authorization".into(), auth)];
        if let Some(o) = origin {
            headers.push(("Origin".into(), o.into()));
        }
        Req {
            method: method.into(),
            url: "/settings/devices".into(),
            headers,
            body: body.as_bytes().to_vec(),
            secure: true,
            peer: None,
        }
    }

    fn body(r: &Reply) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    const HERE: Option<&str> = Some("https://192.168.1.20:8443");

    #[test]
    fn pairs_with_a_code_and_qr_code() {
        let p = probe("pair");
        let page = body(&route(&p, &req("POST", HERE, "action=pair&role=admin")));
        assert!(page.contains("<svg") && page.contains("<dd>Admin access</dd>"), "{page}");
        assert!(page.contains("<dd>192.168.1.20:8443</dd>"), "{page}");
        let code = page.split(r#"<div class="big">"#).nth(1).unwrap().split('<').next().unwrap();
        let role =
            p.store.lock().unwrap().take_code(&pairing::hash(&pairing::normalize_code(code)), now()).unwrap();
        assert_eq!(role, Some(Role::Admin));

        assert_eq!(route(&p, &req("POST", Some("https://evil.example"), "action=pair")).status, 403);

        // As a browser sends the page's own form: `Origin: null` under no-referrer, and where it came from.
        let mut own = req("POST", Some("null"), "action=pair&role=read");
        own.headers.push(("Sec-Fetch-Site".into(), "same-origin".into()));
        assert!(body(&route(&p, &own)).contains("<dd>View-only access</dd>"));
        let mut cross = req("POST", Some("null"), "action=pair");
        cross.headers.push(("Sec-Fetch-Site".into(), "cross-site".into()));
        assert_eq!(route(&p, &cross).status, 403);
        assert_eq!(
            route(&p, &req("POST", Some("null"), "action=pair")).status,
            403,
            "null alone isn't enough"
        );
    }

    #[test]
    fn changes_access_and_unpairs_after_asking() {
        let p = probe("access");
        let id = p.store.lock().unwrap().add_device("Brother's Mac mini", Role::Read, "h", now()).unwrap();
        let listed = body(&route(&p, &req("GET", None, "")));
        assert!(
            listed.contains("Brother&#39;s Mac mini") || listed.contains("Brother's Mac mini"),
            "{listed}"
        );

        route(&p, &req("POST", HERE, &format!("action=role&id={id}&role=admin")));
        assert_eq!(p.store.lock().unwrap().devices().unwrap()[0].role, Role::Admin);

        let asked = body(&route(&p, &req("POST", HERE, &format!("action=unpair&id={id}"))));
        assert!(asked.contains(r#"class="confirm""#) && asked.contains("sure"), "{asked}");
        assert_eq!(p.store.lock().unwrap().devices().unwrap().len(), 1, "asking unpairs nothing");
        route(&p, &req("POST", HERE, &format!("action=unpair&id={id}&sure=yes")));
        assert!(p.store.lock().unwrap().devices().unwrap().is_empty());
    }

    #[test]
    fn browsers_are_listed_under_the_device_that_let_them_in() {
        let p = probe("owners");
        {
            let db = p.store.lock().unwrap();
            let kai = db.add_device("Kai's iPhone", Role::Admin, "a", now()).unwrap();
            db.add_device("Sam's iPhone", Role::Read, "b", now()).unwrap();
            let add = |name: &str, hash: &str, how: &str, owner| {
                db.add_browser(name, Role::Read, hash, now(), now() + 900, (how, owner)).unwrap()
            };
            add("Safari on Mac", "c", "approved on Kai's iPhone", Some(kai));
            add("Firefox on Linux", "d", "with the probe's token", None);
        }
        let page = body(&route(&p, &req("GET", None, "")));
        let place = |what: &str| page.find(what).unwrap_or_else(|| panic!("no {what} in {page}"));
        assert!(place("Kai") < place("Safari on Mac") && place("Safari on Mac") < place("Sam"));
        assert!(place("Sam") < place("Other signed-in browsers"));
        assert!(place("Other signed-in browsers") < place("Firefox on Linux"));
        assert!(page.contains("With the probe&#39;s token") || page.contains("With the probe's token"));
    }

    #[test]
    fn dates_read_plainly() {
        let t = 1_798_054_542; // 2026-12-23 19:35:42 UTC
        assert_eq!(day(t), "Dec 23, 2026");
        assert_eq!(ago(t, t + 30), "Just now");
        assert_eq!(ago(t, t + 3 * 3600 + 5), "3 hours ago");
        assert_eq!(ago(t, t + 86_400), "1 day ago");
        assert_eq!(ago(t, t + 30 * 86_400), "Dec 23, 2026");
    }

    #[test]
    fn an_admin_device_cant_lock_itself_out() {
        let p = probe("self");
        let token = pairing::new_token();
        let id =
            p.store.lock().unwrap().add_device("Phone", Role::Admin, &pairing::hash(&token), now()).unwrap();
        let mut r = req("POST", HERE, &format!("action=unpair&id={id}&sure=yes"));
        r.headers[1].1 =
            format!("Basic {}", crate::probe::integrations::base64(format!(":{token}").as_bytes()));
        assert!(body(&route(&p, &r)).contains("can't change or unpair"));
        assert_eq!(p.store.lock().unwrap().devices().unwrap().len(), 1);
    }

    #[test]
    fn lists_invites_and_cancels_or_declines_them() {
        let p = probe("invites");
        let at = now();
        let (open, waiting) = {
            let db = p.store.lock().unwrap();
            let open = db.add_invite("h1", "Kai", Role::Read, "Jordan's iPhone", at, at + 86_400).unwrap();
            let waiting =
                db.add_invite("h2", "Alex", Role::Admin, "Jordan's iPhone", at, at + 86_400).unwrap();
            db.accept_invite(waiting, "Alex (iPhone)", "t2", at, "tailnet", "maple tiger").unwrap();
            (open, waiting)
        };
        let page = body(&route(&p, &req("GET", None, "")));
        assert!(
            page.contains("<h2>Invites</h2>")
                && page.contains("Not used yet")
                && page.contains("expires in 24 hours"),
            "{page}"
        );
        assert!(
            page.contains("Alex (iPhone) wants to join · check words: maple tiger")
                && page.contains(">Decline<"),
            "{page}"
        );
        let page = body(&route(&p, &req("POST", HERE, &format!("action=cancel_invite&id={waiting}"))));
        assert!(page.contains("Declined the invite for Alex. Its link no longer works."), "{page}");
        let page = body(&route(&p, &req("POST", HERE, &format!("action=cancel_invite&id={open}"))));
        assert!(
            page.contains("Cancelled the invite for Kai.") && !page.contains("<h2>Invites</h2>"),
            "{page}"
        );
    }

    #[test]
    fn an_ai_apps_key_shows_once_and_can_be_removed() {
        let p = probe("ai");
        let from = Some("https://192.168.1.20:8443");
        let page = |body: &str| String::from_utf8(route(&p, &req("POST", from, body)).body).unwrap();
        let made = page("action=ai_key&name=Claude");
        assert!(made.contains("dqa_") && made.contains("https://192.168.1.20:8443"), "{made}");
        assert!(made.contains("AI apps are off,"));
        let id = p.store.lock().unwrap().devices().unwrap()[0].id;
        let list = String::from_utf8(route(&p, &req("GET", None, "")).body).unwrap();
        assert!(list.contains("Claude") && !list.contains("dqa_"), "the key isn't shown again");
        assert!(list.contains("0 paired"), "an AI app isn't a paired device");
        page(&format!("action=role&id={id}&role=admin"));
        assert_eq!(p.store.lock().unwrap().devices().unwrap()[0].role, Role::Read);
        assert!(page(&format!("action=unpair&id={id}")).contains("Its key stops working"));
        assert!(page(&format!("action=unpair&id={id}&sure=yes")).contains("Removed Claude"));
        assert!(p.store.lock().unwrap().devices().unwrap().is_empty());
        assert!(!page("action=ai_key&name=+").contains("dqa_"));
    }
}
