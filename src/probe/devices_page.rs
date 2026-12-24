//! Devices on the status page: pair Dotquad Net with a code and a QR code, see the paired
//! devices, switch one between read and admin access, and unpair one. The same as
//! `dotquad probe pair` and `dotquad probe devices`, behind the same login and paid key as
//! the settings page.

use std::fmt::Write;

use super::server::{Reply, Req, esc, text};
use super::settings_page::{Form, gate, host_only, page, same_origin};
use super::store::{Device, Role};
use super::{Probe, now, pairing, timestamp};

pub fn route(p: &Probe, req: &Req) -> Reply {
    let login = match gate(p, req, "/settings/devices") {
        Ok(login) => login,
        Err(reply) => return reply,
    };
    if req.method != "POST" {
        return list(p, req, login.device, None, None);
    }
    if !same_origin(req) {
        return text(403, "This form only works from the probe's own devices page.\n");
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
                return list(p, req, login.device, Some(&format!("Couldn't make a code ({e}).")), None);
            }
            list(p, req, login.device, None, Some((code, role)))
        }
        Some("role") if id.is_some() && id != login.device => {
            let (id, role) = (id.unwrap(), role(form.get("role")));
            let name = store().devices().unwrap_or_default().into_iter().find(|d| d.id == id).map(|d| d.name);
            let Some(name) = name else {
                return list(p, req, login.device, Some("That device isn't paired any more."), None);
            };
            let note = match store().set_role(id, role) {
                Ok(_) if role == Role::Admin => format!(
                    "{name} now has admin access: it can change the settings and pause DNS filtering. Reopen Lab in Dotquad Net on it to see Settings."
                ),
                Ok(_) => format!("{name} now has read access."),
                Err(e) => format!("Couldn't change {name} ({e})."),
            };
            list(p, req, login.device, Some(&note), None)
        }
        Some("unpair") if id.is_some() && id != login.device => {
            let id = id.unwrap();
            let devices = store().devices().unwrap_or_default();
            let Some(d) = devices.iter().find(|d| d.id == id) else {
                return list(p, req, login.device, Some("That device isn't paired any more."), None);
            };
            // Signing a browser out costs little: it signs in again. Unpairing asks first.
            if form.get("sure") != Some("yes") && !d.is_browser() {
                return confirm(d);
            }
            let note = match store().revoke(id) {
                Ok(_) if d.is_browser() => format!("Signed out {}.", d.name),
                Ok(_) => format!("Unpaired {}. It must pair again to read the probe.", d.name),
                Err(e) => format!("Couldn't unpair {} ({e}).", d.name),
            };
            list(p, req, login.device, Some(&note), None)
        }
        Some("role" | "unpair") => list(
            p,
            req,
            login.device,
            Some(
                "You can't change or unpair the device you're signed in with here. Sign in with the probe's token, or use another admin device.",
            ),
            None,
        ),
        _ => list(p, req, login.device, Some("The form was incomplete. Try again."), None),
    }
}

/// The page: a new code when one was just made, the paired devices, and the pairing form.
fn list(p: &Probe, req: &Req, me: Option<i64>, note: Option<&str>, made: Option<(String, Role)>) -> Reply {
    let mut b = String::new();
    if let Some(n) = note {
        let _ = write!(b, r#"<p class="note" role="status">{}</p>"#, esc(n));
    }
    if let Some((code, role)) = made {
        b.push_str(&pairing_panel(p, req, &code, role));
    }
    let devices = p.store.lock().unwrap().devices().unwrap_or_default();
    if devices.is_empty() {
        b.push_str(r#"<p>No devices are paired yet.</p>"#);
    } else {
        b.push_str(r#"<table class="devices"><thead><tr><th>Device</th><th>Access</th><th>Added</th><th>Last seen</th><th><span class="sr">Unpair</span></th></tr></thead><tbody>"#);
        let at = now();
        for d in &devices {
            b.push_str(&row(d, me == Some(d.id), at));
        }
        b.push_str("</tbody></table>");
    }
    b.push_str(
        r#"<h2>Pair a device</h2><form method="post" action="/settings/devices"><input type="hidden" name="action" value="pair">
<label><input type="radio" name="role" value="read" checked> Read: sees the probe's checks in Dotquad Net.</label>
<label><input type="radio" name="role" value="admin"> Admin: can also change the settings and pause DNS filtering.</label>
<p><button type="submit">Make a pairing code</button></p></form>
<p class="quiet small">The same as <code>dotquad probe pair</code> on the probe's host. A code works once, for an hour.</p>"#,
    );
    page(200, "Devices", &b).with("cache-control", "no-store")
}

/// One device: its access as a Read | Admin switch, and Unpair.
fn row(d: &Device, me: bool, at: i64) -> String {
    let name = esc(&d.name);
    let id = d.id;
    let (access, unpair) = if me {
        (
            format!(
                r#"<span class="role-text">{}</span>"#,
                if d.role == Role::Admin { "Admin" } else { "Read" }
            ),
            format!(
                r#"<span class="quiet small">This {}</span>"#,
                if d.is_browser() { "browser" } else { "device" }
            ),
        )
    } else {
        let option = |role: Role, label: &str| {
            if d.role == role {
                format!(r#"<button type="submit" class="on" disabled aria-pressed="true">{label}</button>"#)
            } else {
                format!(
                    r#"<button type="submit" name="role" value="{}" aria-pressed="false">{label}</button>"#,
                    role.as_str()
                )
            }
        };
        (
            format!(
                r#"<form method="post" action="/settings/devices" class="seg" role="group" aria-label="Access for {name}"><input type="hidden" name="action" value="role"><input type="hidden" name="id" value="{id}">{}{}</form>"#,
                option(Role::Read, "Read"),
                option(Role::Admin, "Admin"),
            ),
            format!(
                r#"<form method="post" action="/settings/devices"><input type="hidden" name="action" value="unpair"><input type="hidden" name="id" value="{id}"><button type="submit" class="link-danger" aria-label="{verb} {name}">{verb}</button></form>"#,
                verb = if d.is_browser() { "Sign out" } else { "Unpair" },
            ),
        )
    };
    format!(
        r#"<tr><td class="name">{name}{about}</td><td>{access}</td><td class="when" title="{}">{}</td><td class="when"{}>{}</td><td class="end">{unpair}</td></tr>"#,
        esc(&timestamp(d.created_at)),
        esc(&day(d.created_at)),
        d.last_seen_at.map(|t| format!(r#" title="{}""#, esc(&timestamp(t)))).unwrap_or_default(),
        esc(&d.last_seen_at.map(|t| ago(t, at)).unwrap_or_else(|| "Never".into())),
        about = about(d),
    )
}

/// Under a browser's name: how it signed in, and until when.
fn about(d: &Device) -> String {
    if !d.is_browser() {
        return String::new();
    }
    let how = d.approved_by.as_deref().map(|h| format!(", {h}")).unwrap_or_default();
    let until = d.expires_at.map(|t| format!(", until {}", day(t))).unwrap_or_default();
    format!(r#"<br><span class="quiet small">Browser{}{}</span>"#, esc(&how), esc(&until))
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

fn confirm(d: &Device) -> Reply {
    page(
        200,
        "Unpair a device",
        &format!(
            r#"<p>Unpair {name}? It stops reading the probe until it pairs again with a new code.</p>
<div class="row"><form method="post" action="/settings/devices"><input type="hidden" name="action" value="unpair"><input type="hidden" name="id" value="{id}"><input type="hidden" name="sure" value="yes"><button type="submit" class="danger">Unpair {name}</button></form>
<form method="get" action="/settings/devices"><button type="submit" class="plain">Keep it</button></form></div>"#,
            name = esc(&d.name),
            id = d.id
        ),
    )
}

/// The code, its QR code for Dotquad Net, and what to check before scanning.
fn pairing_panel(p: &Probe, req: &Req, code: &str, role: Role) -> String {
    // The address this page was opened at: the phone is usually on the same network.
    let host = req.header("host").map(host_only).unwrap_or_default().trim_matches(['[', ']']).to_string();
    let port = p
        .cfg
        .https()
        .and_then(|l| l.rsplit_once(':'))
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(8443);
    let id = match pairing::identity(&p.data, &p.name()) {
        Ok(id) => id,
        Err(e) => {
            return format!(
                r#"<p class="warn">Couldn't read the probe's certificate ({}).</p>"#,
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
        r#"<div class="pairing" role="group" aria-label="Pairing code">{qr}<div>
<p>On iPhone or iPad: in Dotquad Net, open Lab, tap Scan Pairing Code and scan this. On a Mac: in Lab, choose Pair… beside the probe, or Pair by Address…, and enter the code:</p>
<p class="code">{code}</p>
<p class="quiet small">Works once, for {minutes} minutes. {access}<br>Address: {host}:{port}<br>Certificate: {fp}</p></div></div>"#,
        code = esc(code),
        minutes = pairing::CODE_SECONDS / 60,
        access = if role == Role::Admin { "Gives admin access." } else { "Gives read access." },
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
        assert!(page.contains("<svg") && page.contains("Gives admin access"), "{page}");
        assert!(page.contains("Address: 192.168.1.20:8443"), "{page}");
        let code = page.split(r#"<p class="code">"#).nth(1).unwrap().split('<').next().unwrap();
        let role =
            p.store.lock().unwrap().take_code(&pairing::hash(&pairing::normalize_code(code)), now()).unwrap();
        assert_eq!(role, Some(Role::Admin));

        assert_eq!(route(&p, &req("POST", Some("https://evil.example"), "action=pair")).status, 403);

        // As a browser sends the page's own form: `Origin: null` under no-referrer, and where it came from.
        let mut own = req("POST", Some("null"), "action=pair&role=read");
        own.headers.push(("Sec-Fetch-Site".into(), "same-origin".into()));
        assert!(body(&route(&p, &own)).contains("Gives read access"));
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
        assert!(asked.contains("sure"), "{asked}");
        assert_eq!(p.store.lock().unwrap().devices().unwrap().len(), 1, "asking unpairs nothing");
        route(&p, &req("POST", HERE, &format!("action=unpair&id={id}&sure=yes")));
        assert!(p.store.lock().unwrap().devices().unwrap().is_empty());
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
}
