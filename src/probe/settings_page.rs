//! Settings on the status page: `probe.yaml` in a form, over HTTPS only, for the probe's token
//! or an admin device's, when `key` is on a paid Dotquad API plan. The same checks as
//! `/api/v1/config`: secrets are write-only, a stale revision is refused, every save is
//! reviewed first, and the probe restarts in place with the new settings.

use serde_json::{Value, json};
use std::fmt::Write;

use super::server::{Reply, Req, Who, esc, who};
use super::shell::{self, Tab};
use super::store::Role;
use super::{Probe, now};

/// How long a plan answer is used before asking again.
const PLAN_FRESH: i64 = 3600;
/// How long an old answer stands in when Dotquad's server can't be reached.
const PLAN_STALE: i64 = 24 * 3600;

/// Who is signed in to the settings pages.
pub(super) struct Login {
    /// For `config-history/`.
    pub by: String,
    /// The paired device signed in, when it isn't the probe's token.
    pub device: Option<i64>,
}

/// HTTPS, the probe's token or an admin device's, and a paid key: for every settings page.
pub(super) fn gate(p: &Probe, req: &Req, path: &str) -> Result<Login, Reply> {
    let tab = if path.starts_with("/settings/devices") { Tab::Devices } else { Tab::Settings };
    let page = |status, title: &str, body: &str| page_in(status, title, tab, body);
    let place = super::place::here();
    // The page that was asked for, so Devices never calls itself Settings.
    let (what, needs) = if tab == Tab::Devices { ("Devices", "needs") } else { ("Settings", "need") };
    if !req.secure {
        return Err(over_http(p, req, path, tab, what));
    }
    let login = match who(p, req) {
        Who::Owner => Login { by: "the probe's token".to_string(), device: None },
        Who::Device(d) if d.role == Role::Admin => Login { by: d.name, device: Some(d.id) },
        Who::Device(d) if d.is_browser() => {
            return Err(page(
                403,
                &format!("{what} {needs} admin access"),
                &format!(
                    r#"<p>This browser, {name}, is signed in with view-only access: it can see the dashboard, but not change anything.</p>
<p>To change settings, sign in again with admin access. When Dotquad Net asks you to approve the sign-in, choose <strong>Admin</strong> before you tap the number. That needs an iPhone or Mac with admin access itself, and the page opened over HTTPS. Or choose <strong>Use a code or token</strong> and enter the probe's token.</p>
<form method="post" action="/signout" class="buttons"><input type="hidden" name="next" value="{next}"><button type="submit" class="btn primary">Sign in again</button><a class="btn ghost" href="/">Back to the dashboard</a></form>
<p class="quiet small">Or, on the probe's host: <code>{command}</code>, then reload this page.</p>"#,
                    name = esc(&d.name),
                    next = esc(path),
                    command = place.command(&format!("devices --admin {}", d.id)),
                ),
            ));
        }
        Who::Device(d) => {
            return Err(page(
                403,
                &format!("{what} {needs} admin access"),
                &format!(
                    "<p>{} has view-only access. To give it admin access, run this on the probe's host, or change it under Devices while signed in with the token:</p><pre>{}</pre>",
                    esc(&d.name),
                    place.command(&format!("devices --admin {}", d.id))
                ),
            ));
        }
        _ => return Err(super::signin::ask(req, path)),
    };
    if let Err(why) = paid(p) {
        return Err(page(
            402,
            &if place == super::place::Place::Net {
                format!("{what} {needs} Dotquad Pro")
            } else {
                format!("{what} {needs} a paid API plan")
            },
            &format!(
                "<p>{}</p><p>{}</p>{}",
                esc(&why),
                if tab == Tab::Devices {
                    "The probe keeps working without one. In Dotquad Net, Lab › People shows the same devices."
                } else {
                    "The probe keeps working without one. You can edit <code>probe.yaml</code> in the probe's data folder for free, or use the probe's settings in Dotquad Net with Dotquad Pro."
                },
                if place == super::place::Place::Net {
                    r#"<div class="buttons"><a class="btn ghost" href="/">Back to the dashboard</a></div>"#
                } else {
                    r#"<div class="buttons"><a class="btn primary" href="https://dotquad.app/pricing/">See the plans</a><a class="btn ghost" href="/">Back to the dashboard</a></div>"#
                },
            ),
        ));
    }
    Ok(login)
}

/// Settings' Test button: `{"what": "plex", "value": {…}}` in, `{"ok", "message"}` out.
pub fn test(p: &Probe, req: &Req) -> Reply {
    let answer = |ok: bool, message: &str| {
        let mut r = super::server::json_reply(&json!({ "ok": ok, "message": message }));
        if !ok && message.starts_with("Sign in") {
            r.status = 403;
        }
        r
    };
    if gate(p, req, "/settings").is_err() {
        return answer(false, "Sign in again with admin access to test.");
    }
    if !same_origin(req) {
        return answer(false, "Sign in again: this only works from the probe's own settings page.");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
        return answer(false, "The page sent something the probe couldn't read. Reload it and try again.");
    };
    let what = body.get("what").and_then(Value::as_str).unwrap_or("");
    let value = body.get("value").cloned().unwrap_or(Value::Null);
    match super::trial::run(p, what, value) {
        Ok(m) => answer(true, &m),
        Err(e) => answer(false, &e),
    }
}

pub fn route(p: &Probe, req: &Req) -> Reply {
    let by = match gate(p, req, "/settings") {
        Ok(login) => login.by,
        Err(reply) => return reply,
    };
    if req.method != "POST" {
        if req.url.split_once('?').is_some_and(|(_, q)| q.split('&').any(|kv| kv == "view=yaml")) {
            return editor(p, None, None);
        }
        return form_view(p, None, None, None);
    }
    if !same_origin(req) {
        return refused("/settings");
    }
    let form = Form::parse(&req.body);
    // The form sends its settings as JSON in the same field, which YAML reads too.
    let from_form = form.get("from") == Some("form");
    let (Some(revision), Some(yaml)) = (form.get("revision"), form.get("yaml")) else {
        return editor(p, None, Some("The form was incomplete. Try again."));
    };
    let settings: Value = match serde_yaml_ng::from_str(yaml) {
        Ok(Value::Object(o)) => Value::Object(o),
        Ok(_) if from_form => return form_view(p, None, None, Some("The form sent nothing. Try again.")),
        Ok(_) => {
            return editor(p, Some(yaml), Some("The settings must be a YAML mapping, as probe.yaml is."));
        }
        Err(e) if from_form => {
            return form_view(
                p,
                None,
                None,
                Some(&format!("The form sent settings the probe couldn't read ({e}). Try again.")),
            );
        }
        Err(e) => return editor(p, Some(yaml), Some(&format!("That isn't valid YAML: {e}"))),
    };
    let body = json!({ "revision": revision, "settings": settings });
    // Back to the form with the person's edits, or to the YAML editor.
    let again = |note: Option<&str>| {
        if from_form {
            form_view(p, Some(revision), Some(&settings), note)
        } else {
            editor_with(p, revision, yaml, note)
        }
    };
    match form.get("step") {
        Some("save") => match super::settings::write(p, &body, &by) {
            Ok(w) if w.changed.is_empty() => {
                if from_form {
                    form_view(p, None, None, Some("Nothing changed."))
                } else {
                    editor(p, None, Some("Nothing changed."))
                }
            }
            Ok(w) => {
                p.restart.store(true, std::sync::atomic::Ordering::SeqCst);
                page(
                    200,
                    "Saved",
                    &format!(
                        "<p>Changed: {}. The probe is restarting with the new settings and is back in a few seconds.</p><p><a href=\"/settings\">Back to settings</a></p>",
                        esc(&w.changed.join(", "))
                    ),
                )
                .with("refresh", "5; url=/settings")
            }
            Err((_, message)) => again(Some(&message)),
        },
        Some("edit") => again(None),
        _ => match super::settings::preview(p, &body) {
            Ok(changes) if changes.is_empty() => again(Some("Nothing changed.")),
            Ok(changes) => review(revision, yaml, &changes, from_form),
            Err((_, message)) => again(Some(&message)),
        },
    }
}

/// The settings as a form: as the file is, or as the person left them (`shown`).
fn form_view(p: &Probe, revision: Option<&str>, shown: Option<&Value>, note: Option<&str>) -> Reply {
    let read = match super::settings::read(p) {
        Ok(v) => v,
        Err(e) => return page(500, "Settings", &format!("<p>{}</p>", esc(&format!("{e:#}")))),
    };
    let current = &read["settings"];
    let env = read["env"].as_object().cloned().unwrap_or_default();
    // Devices seen on this network, for a name at a device's address: "NAS · 192.168.1.199".
    let mut devices: Vec<(String, String)> = p
        .live
        .lock()
        .unwrap()
        .lan
        .as_ref()
        .map(|l| {
            l.devices
                .iter()
                .map(|d| {
                    let called =
                        d.name.clone().or_else(|| d.vendor.clone()).unwrap_or_else(|| "A device".into());
                    (d.mac.clone(), format!("{called} · {} · {}", d.ip, d.mac))
                })
                .collect()
        })
        .unwrap_or_default();
    devices.sort_by_key(|a| a.1.to_lowercase());
    // The tailnet's machines, to choose from for a device's name.
    let machines: Vec<String> = p
        .live
        .lock()
        .unwrap()
        .integrations
        .tailscale
        .as_ref()
        .map(|t| t.host.iter().cloned().chain(t.peers.iter().map(|p| p.name.clone())).collect())
        .unwrap_or_default();
    super::settings_form::render(
        revision.unwrap_or(read["revision"].as_str().unwrap_or_default()),
        current,
        shown.unwrap_or(current),
        &env,
        super::settings_form::Found {
            names: &super::naming::found(&p.live.lock().unwrap()),
            machines: &machines,
            devices: &devices,
            place: super::place::here(),
        },
        p.cfg.config_writes,
        note,
    )
}

/// Plain HTTP: a link to the same page over HTTPS.
fn over_http(p: &Probe, req: &Req, path: &str, tab: Tab, what: &str) -> Reply {
    let Some(port) = p.cfg.https().and_then(|l| l.rsplit_once(':')).map(|(_, port)| port.to_string()) else {
        return page_in(
            404,
            what,
            tab,
            &format!(
                "<p>The {what} page opens only over HTTPS, and HTTPS is off on this probe (<code>https_listen: off</code>). Edit <code>probe.yaml</code> instead.</p>"
            ),
        );
    };
    let host = req.header("host").map(host_only).unwrap_or("this-probe");
    let url = format!("https://{host}:{port}{path}");
    let log = match super::place::here() {
        super::place::Place::Docker => "the probe's log (<code>docker logs dotquad-probe</code>)",
        _ => "the probe's log",
    };
    page_in(
        200,
        what,
        tab,
        &format!(
            "<p>The {what} page opens over HTTPS, so the token and secrets never cross the network in the clear: <a href=\"{u}\">{u}</a></p>\
<p class=\"quiet\">The probe's certificate is its own, so the browser warns about it the first time. Check that the fingerprint matches the one in {log} or <code>dotquad probe pair</code> before you go on.</p>",
            u = esc(&url)
        ),
    )
}

/// A form that didn't come from the probe's own page, with a way back.
pub(super) fn refused(back: &str) -> Reply {
    page(
        403,
        "That didn't come from this page",
        &format!(
            r#"<p>The probe only takes changes sent from its own pages. Nothing changed. Open the page again and try once more.</p><div class="buttons"><a class="btn primary" href="{back}">Open it again</a></div>"#
        ),
    )
}

/// `nas.local:9330` → `nas.local`, `[fd00::1]:9330` → `[fd00::1]`.
pub(super) fn host_only(h: &str) -> &str {
    if h.starts_with('[') {
        return h.split_once(']').map_or(h, |(a, _)| &h[..a.len() + 1]);
    }
    h.rsplit_once(':').map_or(h, |(a, _)| a)
}

/// A form post from another site would carry the browser's saved password: refuse it.
/// Browsers say where a post came from in `Sec-Fetch-Site`; older ones only by `Origin`.
pub(super) fn same_origin(req: &Req) -> bool {
    if let Some(site) = req.header("sec-fetch-site") {
        return site == "same-origin";
    }
    let (Some(origin), Some(host)) = (req.header("origin"), req.header("host")) else { return false };
    origin.strip_prefix("https://").is_some_and(|o| o.eq_ignore_ascii_case(host))
}

/// Whether `key` is on a paid plan, asked of Dotquad's server at most once an hour.
pub(super) fn paid(p: &Probe) -> Result<(), String> {
    const NOT_PAID: &str =
        "This probe's DOTQUAD_KEY is on the Free plan. This page needs a key on Starter, Pro or Business.";
    let at = now();
    if let Some(pro) = super::net_app::pro(&p.data, at) {
        return if pro {
            Ok(())
        } else {
            Err("This page comes with Dotquad Pro. See it in Dotquad Net on this Mac, under Settings.".into())
        };
    }
    let cached = *p.plan.lock().unwrap();
    if let Some((paid, asked)) = cached
        && at - asked < PLAN_FRESH
    {
        return if paid { Ok(()) } else { Err(NOT_PAID.into()) };
    }
    let Some(api) = &p.api else {
        return Err("This page needs a Dotquad API key on a paid plan (Starter, Pro or Business), set as DOTQUAD_KEY.".into());
    };
    match api.v1("/probe/plan") {
        Ok(v) => {
            let paid = v.get("paid").and_then(Value::as_bool).unwrap_or(false);
            *p.plan.lock().unwrap() = Some((paid, at));
            if paid { Ok(()) } else { Err(NOT_PAID.into()) }
        }
        Err(e) if e.code == "invalid_key" => {
            *p.plan.lock().unwrap() = None;
            Err(format!("Dotquad's server refused this probe's DOTQUAD_KEY: {}", e.message))
        }
        Err(e) => match cached {
            Some((true, asked)) if at - asked < PLAN_STALE => Ok(()),
            _ => Err(format!(
                "Couldn't check the key's plan with Dotquad's server ({}). Try again in a minute.",
                e.message
            )),
        },
    }
}

/// The editor, with the file as it is now, or `yaml` as the person left it.
fn editor(p: &Probe, yaml: Option<&str>, note: Option<&str>) -> Reply {
    let read = match super::settings::read(p) {
        Ok(v) => v,
        Err(e) => return page(500, "Settings", &format!("<p>{}</p>", esc(&format!("{e:#}")))),
    };
    let revision = read["revision"].as_str().unwrap_or_default().to_string();
    let shown = match yaml {
        Some(y) => y.to_string(),
        None => match super::settings::as_yaml(p, &read["settings"]) {
            Ok(y) => y,
            Err(e) => return page(500, "Settings", &format!("<p>{}</p>", esc(&format!("{e:#}")))),
        },
    };
    editor_with(p, &revision, &shown, note)
}

fn editor_with(p: &Probe, revision: &str, yaml: &str, note: Option<&str>) -> Reply {
    let writable = p.cfg.config_writes;
    let mut b = String::new();
    if let Some(n) = note {
        let _ = write!(b, r#"<p class="banner warn" role="alert">{}</p>"#, esc(n));
    }
    if !writable {
        b.push_str(r#"<p class="banner warn">Settings are locked on this probe (<code>config_writes: false</code>), so this page only shows them.</p>"#);
    }
    b.push_str(r#"<section class="card">"#);
    b.push_str(
        r#"<p class="quiet small" style="margin:0 0 12px">The same settings as <code>probe.yaml</code>. A secret shows as <code>{set: true, …}</code>: leave it to keep it, put the new value in its place, or delete the line to remove it. <code>listen</code>, <code>https_listen</code>, <code>bonjour</code> and <code>config_writes</code> can only be changed in the file.</p>"#,
    );
    let env = super::settings::read(p).ok().and_then(|r| r["env"].as_object().cloned()).unwrap_or_default();
    if !env.is_empty() {
        let list: Vec<String> = env
            .iter()
            .map(|(k, v)| format!("<code>{}</code> ({})", esc(k), esc(v.as_str().unwrap_or(""))))
            .collect();
        let _ = write!(
            b,
            r#"<p class="quiet small" style="margin:0 0 12px">Set by the container, which wins over the file: {}.</p>"#,
            list.join(", ")
        );
    }
    let _ = write!(
        b,
        r#"<form method="post" action="/settings"><input type="hidden" name="revision" value="{rev}"><input type="hidden" name="step" value="review">
<textarea name="yaml" rows="30" spellcheck="false" autocomplete="off" aria-label="probe.yaml"{ro}>{yaml}</textarea>
{button}</form></section>"#,
        rev = esc(revision),
        yaml = esc(yaml),
        ro = if writable { "" } else { " readonly" },
        button = if writable {
            r#"<div class="buttons"><button type="submit" class="btn primary">Review changes</button><a class="btn ghost" href="/settings">Discard</a></div>"#
        } else {
            ""
        },
    );
    let head = shell::heading(
        "Edit as YAML",
        "All of <code>probe.yaml</code> in one box, for pasting or many changes at once.",
        &format!(r#"<a class="btn" href="/settings">{} Back to the form</a>"#, shell::icon("settings")),
    );
    shell::page(200, "Settings", Tab::Settings, &format!("{head}{b}"), None)
}

/// The confirmation before a save: each setting that changes, as it is and as it will be.
fn review(revision: &str, yaml: &str, changes: &[super::settings::Change], from_form: bool) -> Reply {
    // Sections in the order they're found, each with its settings.
    let title = |key: &str| {
        super::settings_form::SECTIONS
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(key.to_string(), |(_, n)| n.to_string())
    };
    let mut groups: Vec<(String, String)> = Vec::new();
    for c in changes {
        let section = title(&c.section);
        let row = format!(
            "<div><dt>{}</dt><dd><small>Now</small>{}</dd><dd><small>After saving</small>{}</dd></div>",
            esc(&c.what),
            esc(&c.old),
            esc(&c.new)
        );
        match groups.iter_mut().find(|(s, _)| *s == section) {
            Some((_, rows)) => rows.push_str(&row),
            None => groups.push((section, row)),
        }
    }
    let items: String = groups
        .iter()
        .map(|(s, rows)| format!(r#"<h2 class="diff">{}</h2><dl class="chg">{rows}</dl>"#, esc(s)))
        .collect();
    let from = if from_form { r#"<input type="hidden" name="from" value="form">"# } else { "" };
    let hidden = |step: &str| {
        format!(
            r#"<form method="post" action="/settings"><input type="hidden" name="revision" value="{}"><input type="hidden" name="step" value="{step}">{from}<textarea name="yaml" hidden>{}</textarea>"#,
            esc(revision),
            esc(yaml)
        )
    };
    let body = format!(
        "<p>Check these before you save:</p>{items}<p class=\"quiet small\" style=\"margin-top:18px\">The probe restarts in place to use them. Its checks start again in a few seconds, and the old file is kept in <code>config-history/</code>.</p>\
<div class=\"buttons\">{save}<button type=\"submit\" class=\"btn primary\">Save and restart</button></form>{edit}<button type=\"submit\" class=\"btn ghost\">Back to editing</button></form></div>",
        save = hidden("save"),
        edit = hidden("edit"),
    );
    page(200, "Review changes", &body)
}

/// A page of text in the frame: its title, and the body in a card.
pub(super) fn page(status: u16, title: &str, body: &str) -> Reply {
    page_in(status, title, Tab::Settings, body)
}

pub(super) fn page_in(status: u16, title: &str, tab: Tab, body: &str) -> Reply {
    shell::page(
        status,
        title,
        tab,
        &format!(r#"{}<section class="card prose">{body}</section>"#, shell::heading(title, "", "")),
        None,
    )
}

/// An `application/x-www-form-urlencoded` body.
pub(super) struct Form(Vec<(String, String)>);

impl Form {
    pub(super) fn parse(body: &[u8]) -> Form {
        let decode = |s: &str| {
            percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned()
        };
        Form(
            String::from_utf8_lossy(body)
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (decode(k), decode(v)))
                .collect(),
        )
    }

    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::Config;
    use crate::probe::store::Store;

    fn probe(name: &str, yaml: &str) -> Probe {
        let dir = std::env::temp_dir().join(format!("dq-settings-page-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("probe.yaml"), yaml).unwrap();
        Probe::new(Config::parse(yaml).unwrap(), &dir, Store::memory(), false)
    }

    fn basic(pass: &str) -> String {
        format!("Basic {}", crate::probe::integrations::base64(format!(":{pass}").as_bytes()))
    }

    fn req(method: &str, secure: bool, auth: Option<&str>, origin: Option<&str>, body: &str) -> Req {
        let mut headers = vec![("Host".to_string(), "nas.local:8443".to_string())];
        if let Some(a) = auth {
            headers.push(("Authorization".into(), a.into()));
        }
        if let Some(o) = origin {
            headers.push(("Origin".into(), o.into()));
        }
        Req {
            method: method.into(),
            url: "/settings".into(),
            headers,
            body: body.as_bytes().to_vec(),
            secure,
            peer: None,
        }
    }

    fn form(fields: &[(&str, &str)]) -> String {
        fields
            .iter()
            .map(|(k, v)| {
                format!(
                    "{k}={}",
                    percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC)
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    fn body(r: &Reply) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn plain_http_links_to_https_and_needs_a_login_then_a_paid_key() {
        let p = probe("gate", "token: s3cret\n");
        let plain = route(&p, &req("GET", false, None, None, ""));
        assert!(body(&plain).contains("https://nas.local:8443/settings"), "{}", body(&plain));

        let asked = route(&p, &req("GET", true, None, None, ""));
        assert_eq!(asked.status, 401);
        let mut browser = req("GET", true, None, None, "");
        browser.headers.push(("Accept".into(), "text/html".into()));
        let sent = route(&p, &browser);
        assert_eq!(sent.status, 303);
        assert!(sent.headers.iter().any(|(k, v)| *k == "location" && v == "/signin?next=%2Fsettings"));

        let no_key = route(&p, &req("GET", true, Some(&basic("s3cret")), None, ""));
        assert_eq!(no_key.status, 402);
        assert!(body(&no_key).contains("DOTQUAD_KEY"));

        *p.plan.lock().unwrap() = Some((false, now()));
        assert!(body(&route(&p, &req("GET", true, Some(&basic("s3cret")), None, ""))).contains("Free plan"));
    }

    #[test]
    fn reviews_then_saves_and_keeps_secrets() {
        let yaml = "token: s3cret\nkey: dq_live_abcdefghijklmnop\nservices:\n  - name: NAS\n    url: http://nas.local\n";
        let p = probe("save", yaml);
        *p.plan.lock().unwrap() = Some((true, now()));
        let auth = basic("s3cret");

        let mut yaml_view = req("GET", true, Some(&auth), None, "");
        yaml_view.url = "/settings?view=yaml".into();
        let shown = body(&route(&p, &yaml_view));
        assert!(shown.contains("…mnop") && !shown.contains("abcdefghijklmnop"), "{shown}");
        let yaml = shown.split("<textarea").nth(1).unwrap();
        assert!(yaml.find("token").unwrap() < yaml.find("services").unwrap(), "in probe.yaml's order");

        let revision = super::super::settings::read(&p).unwrap()["revision"].as_str().unwrap().to_string();
        let current =
            super::super::settings::as_yaml(&p, &super::super::settings::read(&p).unwrap()["settings"])
                .unwrap();
        let edited = current.replace("name: NAS", "name: Storage");
        let origin = Some("https://nas.local:8443");

        let foreign = route(
            &p,
            &req(
                "POST",
                true,
                Some(&auth),
                Some("https://evil.example"),
                &form(&[("revision", &revision), ("yaml", &edited)]),
            ),
        );
        assert_eq!(foreign.status, 403);

        let review = body(&route(
            &p,
            &req(
                "POST",
                true,
                Some(&auth),
                origin,
                &form(&[("revision", &revision), ("yaml", &edited), ("step", "review")]),
            ),
        ));
        assert!(
            review.contains(r#"<h2 class="diff">Services</h2>"#)
                && review.contains("NAS › Name")
                && review.contains("Storage"),
            "{review}"
        );
        assert!(
            std::fs::read_to_string(p.data.join("probe.yaml")).unwrap().contains("name: NAS"),
            "review writes nothing"
        );

        let saved = route(
            &p,
            &req(
                "POST",
                true,
                Some(&auth),
                origin,
                &form(&[("revision", &revision), ("yaml", &edited), ("step", "save")]),
            ),
        );
        assert!(body(&saved).contains("Changed: services"), "{}", body(&saved));
        assert!(p.restart.load(std::sync::atomic::Ordering::SeqCst));
        let file = std::fs::read_to_string(p.data.join("probe.yaml")).unwrap();
        assert!(file.contains("name: Storage") && file.contains("dq_live_abcdefghijklmnop"), "{file}");

        let stale = body(&route(
            &p,
            &req(
                "POST",
                true,
                Some(&auth),
                origin,
                &form(&[("revision", &revision), ("yaml", &edited), ("step", "save")]),
            ),
        ));
        assert!(stale.contains("changed since you opened them"), "{stale}");
    }

    #[test]
    fn the_form_shows_every_setting_and_comes_back_from_the_review() {
        let yaml = "token: s3cret\nkey: dq_live_abcdefghijklmnop\nservices:\n  - name: NAS\n    url: http://nas.local\n";
        let p = probe("form", yaml);
        *p.plan.lock().unwrap() = Some((true, now()));
        let auth = basic("s3cret");

        let page = route(&p, &req("GET", true, Some(&auth), None, ""));
        let html = body(&page);
        assert!(html.contains(r#"id="dq-form""#) && html.contains("Set · ends in mnop"), "{html}");
        assert!(!html.contains("abcdefghijklmnop"), "a secret never reaches the page");
        for section in [
            "This probe",
            r#"data-path="name""#,
            "Services",
            "Network checks",
            "Integrations",
            "Dynamic DNS",
            "Notifications",
            r#"class="evpick""#,
            "Plex",
            "Jellyfin",
            "Thresholds",
            "Only in probe.yaml",
            r#"data-path="resources.power""#,
            r#"data-path="resources.connected""#,
            r#"data-path="resources.clock_server""#,
            r#"data-array="resources.exporters""#,
            r#"<template id="dq-exporter">"#,
        ] {
            assert!(html.contains(section), "{section}");
        }
        let csp = &page.headers.iter().find(|(k, _)| *k == "content-security-policy").unwrap().1;
        let hash = crate::probe::integrations::base64(
            ring::digest::digest(&ring::digest::SHA256, super::super::settings_form::SCRIPT.as_bytes())
                .as_ref(),
        );
        assert!(csp.contains(&format!("'sha256-{hash}'")), "{csp}");
        assert!(html.contains(&format!("<script>{}</script>", super::super::settings_form::SCRIPT)));

        // What the script sends: the settings as JSON, with the secrets as they came.
        let read = super::super::settings::read(&p).unwrap();
        let mut settings = read["settings"].clone();
        settings["thresholds"]["latency_floor_ms"] = serde_json::json!(25);
        let revision = read["revision"].as_str().unwrap().to_string();
        let sent = serde_json::to_string(&settings).unwrap();
        let post = |step: &str| {
            let mut r = req(
                "POST",
                true,
                Some(&auth),
                None,
                &form(&[("revision", &revision), ("yaml", &sent), ("step", step), ("from", "form")]),
            );
            r.headers.push(("Sec-Fetch-Site".into(), "same-origin".into()));
            body(&route(&p, &r))
        };
        let review = post("review");
        assert!(
            review.contains(r#"<h2 class="diff">Thresholds</h2>"#)
                && review.contains("And by at least (ms)")
                && review.contains(r#"name="from" value="form""#),
            "{review}"
        );
        let back = post("edit");
        assert!(
            back.contains(r#"id="dq-form""#) && back.contains(r#"value="25""#),
            "back to the form, as left"
        );
        let saved = post("save");
        assert!(saved.contains("Changed: thresholds"), "{saved}");
        let file = std::fs::read_to_string(p.data.join("probe.yaml")).unwrap();
        assert!(file.contains("latency_floor_ms: 25") && file.contains("dq_live_abcdefghijklmnop"), "{file}");
    }

    #[test]
    fn a_view_only_browser_is_offered_to_sign_in_again() {
        let p = probe("viewonly", "token: s3cret\n");
        *p.plan.lock().unwrap() = Some((true, now()));
        let token = crate::probe::pairing::new_token();
        p.store
            .lock()
            .unwrap()
            .add_browser(
                "Safari on Mac",
                Role::Read,
                &crate::probe::pairing::hash(&token),
                now(),
                now() + 3600,
                ("approved on iPhone", None),
            )
            .unwrap();
        let r = route(&p, &req("GET", true, Some(&format!("Bearer {token}")), None, ""));
        assert_eq!(r.status, 403);
        let html = body(&r);
        assert!(
            html.contains("Sign in again") && html.contains(r#"name="next" value="/settings""#),
            "{html}"
        );
    }

    #[test]
    fn hosts_without_their_port() {
        assert_eq!(host_only("nas.local:9330"), "nas.local");
        assert_eq!(host_only("[fd00::1]:9330"), "[fd00::1]");
        assert_eq!(host_only("192.168.1.10"), "192.168.1.10");
    }

    #[test]
    fn tests_an_integration_and_a_notification_before_saving() {
        use httpmock::prelude::*;
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/identity");
            then.status(200).json_body(serde_json::json!({ "MediaContainer": { "version": "1.41" } }));
        });
        let saved_token = server.mock(|when, then| {
            when.method(GET).path("/").header("x-plex-token", "saved-plex-token");
            then.status(200).json_body(serde_json::json!({ "MediaContainer": { "friendlyName": "NAS" } }));
        });
        server.mock(|when, then| {
            when.method(GET).path("/status/sessions");
            then.status(200).json_body(serde_json::json!({ "MediaContainer": {} }));
        });
        let ntfy = server.mock(|when, then| {
            when.method(POST).path("/topic").header("title", "Test from Dotquad Probe");
            then.status(200);
        });
        let yaml = "token: s3cret\nkey: dq_live_abcdefghijklmnop\nintegrations:\n  plex: { url: 'http://x', token: saved-plex-token }\n";
        let p = probe("trial", yaml);
        *p.plan.lock().unwrap() = Some((true, now()));
        let post = |body: serde_json::Value| {
            let mut r =
                req("POST", true, Some(&basic("s3cret")), Some("https://nas.local:8443"), &body.to_string());
            r.url = "/settings/test".into();
            let reply = crate::probe::server::route(&p, &r);
            serde_json::from_slice::<Value>(&reply.body).unwrap()
        };
        // The address changed in the form; the token is the saved one.
        let r = post(serde_json::json!({ "what": "plex", "value": {
            "url": server.url(""), "token": { "set": true, "ref": "integrations.plex.token", "hint": "…oken" } } }));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["message"], "NAS answered (1.41): nothing playing.");
        saved_token.assert();
        let r = post(
            serde_json::json!({ "what": "webhook", "value": { "ntfy": server.url("/topic"), "events": ["service_down"] } }),
        );
        assert_eq!(r["ok"], true, "{r}");
        ntfy.assert();
        let r = post(serde_json::json!({ "what": "jellyfin", "value": { "url": "not an address" } }));
        assert_eq!(r["ok"], false);
        assert!(r["message"].as_str().unwrap().contains("http://"), "{r}");
        // Not from the page: refused.
        let mut r = req("POST", true, Some(&basic("s3cret")), None, "{}");
        r.url = "/settings/test".into();
        assert_eq!(crate::probe::server::route(&p, &r).status, 403);
    }
}
