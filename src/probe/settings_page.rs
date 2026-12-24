//! Settings on the status page: `probe.yaml` in a form, over HTTPS only, for the probe's token
//! or an admin device's, when `key` is on a paid Dotquad API plan. The same checks as
//! `/api/v1/config`: secrets are write-only, a stale revision is refused, every save is
//! reviewed first, and the probe restarts in place with the new settings.

use serde_json::{Value, json};
use std::fmt::Write;

use super::server::{CSS, Reply, Req, Who, esc, html, text, who};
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
    if !req.secure {
        return Err(over_http(p, req, path));
    }
    let login = match who(p, req) {
        Who::Owner => Login { by: "the probe's token".to_string(), device: None },
        Who::Device(d) if d.role == Role::Admin => Login { by: d.name, device: Some(d.id) },
        Who::Device(d) => {
            return Err(page(
                403,
                "Settings need admin access",
                &format!(
                    "<p>{} has read access. To give it admin access, run this on the probe's host:</p><pre>docker exec dotquad-probe dotquad probe devices --admin {}</pre>",
                    esc(&d.name),
                    d.id
                ),
            ));
        }
        _ => return Err(super::signin::ask(req, path)),
    };
    if let Err(why) = paid(p) {
        return Err(page(
            402,
            "Settings need a paid API plan",
            &format!(
                "<p>{}</p><p>You can still edit <code>probe.yaml</code> in the probe's data folder, or use Settings in Dotquad Net with Dotquad Pro.</p>",
                esc(&why)
            ),
        ));
    }
    Ok(login)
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
        return text(403, "This form only works from the probe's own settings page.\n");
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
            Ok(changed) if changed.is_empty() => again(Some("Nothing changed.")),
            Ok(changed) => review(revision, yaml, &changed, from_form),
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
        },
        p.cfg.config_writes,
        note,
    )
}

/// Plain HTTP: a link to the same page over HTTPS.
fn over_http(p: &Probe, req: &Req, path: &str) -> Reply {
    let Some(port) = p.cfg.https().and_then(|l| l.rsplit_once(':')).map(|(_, port)| port.to_string()) else {
        return page(
            404,
            "Settings",
            "<p>Settings work only over HTTPS, and HTTPS is off on this probe (<code>https_listen: off</code>). Edit <code>probe.yaml</code> instead.</p>",
        );
    };
    let host = req.header("host").map(host_only).unwrap_or("this-probe");
    let url = format!("https://{host}:{port}{path}");
    page(
        200,
        "Settings",
        &format!(
            "<p>Settings open over HTTPS, so the token and secrets never cross the network in the clear: <a href=\"{u}\">{u}</a></p>\
<p class=\"quiet\">The probe's certificate is its own, so the browser warns about it the first time. Check that the fingerprint matches the one in the probe's log (<code>docker logs dotquad-probe</code>) or <code>dotquad probe pair</code> before you go on.</p>",
            u = esc(&url)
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
    const NOT_PAID: &str = "This probe's DOTQUAD_KEY is on the Free plan. Settings on this page need a key on Starter, Pro or Business.";
    let at = now();
    let cached = *p.plan.lock().unwrap();
    if let Some((paid, asked)) = cached
        && at - asked < PLAN_FRESH
    {
        return if paid { Ok(()) } else { Err(NOT_PAID.into()) };
    }
    let Some(api) = &p.api else {
        return Err("Settings on this page need a Dotquad API key on a paid plan (Starter, Pro or Business), set as DOTQUAD_KEY.".into());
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
        let _ = write!(b, r#"<p class="warn">{}</p>"#, esc(n));
    }
    if !writable {
        b.push_str(r#"<p class="warn">Settings are locked on this probe (<code>config_writes: false</code>), so this page only shows them.</p>"#);
    }
    b.push_str(
        r#"<p class="quiet small">The same settings as <code>probe.yaml</code>. A secret shows as <code>{set: true, …}</code>: leave it to keep it, put the new value in its place, or delete the line to remove it. <code>listen</code>, <code>https_listen</code>, <code>bonjour</code> and <code>config_writes</code> can only be changed in the file.</p>"#,
    );
    let env = super::settings::read(p).ok().and_then(|r| r["env"].as_object().cloned()).unwrap_or_default();
    if !env.is_empty() {
        let list: Vec<String> = env
            .iter()
            .map(|(k, v)| format!("<code>{}</code> ({})", esc(k), esc(v.as_str().unwrap_or(""))))
            .collect();
        let _ = write!(
            b,
            r#"<p class="quiet small">Set by the container, which wins over the file: {}.</p>"#,
            list.join(", ")
        );
    }
    let _ = write!(
        b,
        r#"<form method="post" action="/settings"><input type="hidden" name="revision" value="{rev}"><input type="hidden" name="step" value="review">
<textarea name="yaml" rows="30" spellcheck="false" autocomplete="off"{ro}>{yaml}</textarea>
{button}</form>"#,
        rev = esc(revision),
        yaml = esc(yaml),
        ro = if writable { "" } else { " readonly" },
        button = if writable { r#"<p><button type="submit">Review changes</button></p>"# } else { "" },
    );
    page(200, "Settings", &b)
}

/// The confirmation before a save: which sections change.
fn review(revision: &str, yaml: &str, changed: &[String], from_form: bool) -> Reply {
    let mut names: Vec<&str> = Vec::new();
    for c in changed {
        let name = super::settings_form::SECTIONS.iter().find(|(k, _)| k == c).map_or(c.as_str(), |(_, n)| n);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let items: String = names.iter().map(|c| format!("<li>{}</li>", esc(c))).collect();
    let from = if from_form { r#"<input type="hidden" name="from" value="form">"# } else { "" };
    let hidden = |step: &str| {
        format!(
            r#"<form method="post" action="/settings"><input type="hidden" name="revision" value="{}"><input type="hidden" name="step" value="{step}">{from}<textarea name="yaml" hidden>{}</textarea>"#,
            esc(revision),
            esc(yaml)
        )
    };
    page(
        200,
        "Review changes",
        &format!(
            "<p>Saving changes these sections:</p><ul>{items}</ul><p class=\"quiet small\">The probe restarts in place to use them; its checks start again, and the old file is kept in <code>config-history/</code>.</p>\
<div class=\"row\">{save}<button type=\"submit\">Save and restart</button></form>{edit}<button type=\"submit\" class=\"plain\">Back to editing</button></form></div>",
            save = hidden("save"),
            edit = hidden("edit"),
        ),
    )
}

pub(super) fn page(status: u16, title: &str, body: &str) -> Reply {
    page_full(status, title, body, None)
}

/// A page with one script of its own, allowed by its hash and nothing else.
pub(super) fn page_with_script(status: u16, title: &str, body: &str, script: &str) -> Reply {
    page_full(status, title, body, Some(script))
}

fn page_full(status: u16, title: &str, body: &str, script: Option<&str>) -> Reply {
    let host = super::naming::current();
    let (tag, allow) = match script {
        Some(js) => {
            let hash = super::integrations::base64(
                ring::digest::digest(&ring::digest::SHA256, js.as_bytes()).as_ref(),
            );
            (format!("<script>{js}</script>"), format!("; script-src 'sha256-{hash}'"))
        }
        None => (String::new(), String::new()),
    };
    let mut r = html(&format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Dotquad Probe · {host}</title><style>{CSS}{EXTRA}.signout{{display:inline;margin:0}}.signout button{{border:0;background:none;padding:0;margin:0;color:inherit;font:inherit;text-decoration:underline;cursor:pointer;min-height:0;box-shadow:none}}</style></head><body><main>
<header><h1>{title}</h1><p class="quiet">{host} · <a href="/">Status</a> · <a href="/settings">Settings</a> · <a href="/settings/devices">Devices</a> · <form class="signout" method="post" action="/signout"><button type="submit">Sign out</button></form></p></header>{body}</main>{tag}</body></html>"#,
        title = esc(title),
        host = esc(&host),
        // A page with a script lays out its own sections.
        body = if script.is_some() { body.to_string() } else { format!("<section>{body}</section>") },
    ));
    r.status = status;
    r.headers.retain(|(k, _)| *k != "content-security-policy");
    r.with(
        "content-security-policy",
        &format!(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'{allow}"
        ),
    )
    .with("x-frame-options", "DENY")
    // Not no-referrer: under it, browsers send `Origin: null` with the page's own forms.
    .with("referrer-policy", "same-origin")
}

const EXTRA: &str = r#"
textarea{width:100%;font:13px/1.5 "JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--paper);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:12px}
button{font:500 14px/1 Inter,system-ui,sans-serif;padding:10px 16px;border-radius:8px;border:1px solid var(--signal);background:var(--signal);color:var(--paper);cursor:pointer}
button.plain{background:transparent;color:var(--signal)}
.row{display:flex;gap:8px;flex-wrap:wrap}pre,code{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
pre{background:var(--paper);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-weight:500}td form{display:inline}button.danger{border-color:var(--bad,#b42318);color:var(--bad,#b42318);background:transparent}
.pairing{display:flex;gap:24px;flex-wrap:wrap;align-items:center;border:1px solid var(--line);border-radius:12px;padding:16px;margin:0 0 24px}
.pairing svg{width:220px;height:220px;background:#fff;border-radius:8px}.code{font:600 28px/1.2 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.08em}
label{display:block;margin:6px 0}h2{font-size:16px;margin:28px 0 8px}
.note{border:1px solid var(--line);border-left:3px solid var(--signal);border-radius:8px;padding:10px 12px;margin:0 0 16px}
table.devices td{padding:10px 8px}table.devices td.name{font-weight:500}td.when{white-space:nowrap;color:var(--quiet);font:13px Inter,system-ui,sans-serif}td.end{text-align:right;white-space:nowrap}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden;vertical-align:middle}
.seg button{font:500 13px/1 Inter,system-ui,sans-serif;padding:7px 12px;border:0;border-radius:0;background:transparent;color:var(--quiet);cursor:pointer}
.seg button+button{border-left:1px solid var(--line)}.seg button:hover:not(:disabled){color:var(--ink)}
.seg button.on{background:var(--signal);color:var(--paper);cursor:default}
.role-text{font-size:13px}
button.link-danger{font:500 13px/1 Inter,system-ui,sans-serif;padding:7px 4px;border:0;background:transparent;color:var(--bad);cursor:pointer}
button.link-danger:hover{text-decoration:underline}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
button:focus-visible{outline:2px solid var(--signal);outline-offset:2px}
[hidden]{display:none!important}
.index{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 16px}
.index a{font-size:13px;padding:5px 10px;border:1px solid var(--line);border-radius:999px;color:var(--ink);text-decoration:none;background:var(--card)}
.index a:hover{border-color:var(--signal)}
section h2 .dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--signal)}
.help{color:var(--quiet);font-size:13px;margin:0 0 8px}
.field{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:10px 0;border-top:1px solid var(--line)}
section>.field:first-of-type,h2+.field{border-top:0}
.field .label{flex:1}.field .label small{display:block;color:var(--quiet);font-size:13px}
.field.off .label,.field.off .ctl{opacity:.65}
.field.wide{display:grid;grid-template-columns:220px 1fr;align-items:start}.field.wide .label{margin-top:4px}
.changed{box-shadow:inset 3px 0 0 var(--signal);padding-left:10px}
.badge{font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);color:var(--quiet);white-space:nowrap}
.switch{position:relative;display:inline-block;width:42px;height:24px;flex:none;margin:0}.switch input{position:absolute;opacity:0;width:100%;height:100%;margin:0;cursor:pointer}
.switch span{position:absolute;inset:0;background:var(--line);border-radius:999px;transition:.15s;pointer-events:none}
.switch span:before{content:"";position:absolute;width:18px;height:18px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.15s}
.switch input:checked+span{background:var(--signal)}.switch input:checked+span:before{transform:translateX(18px)}
.switch input:focus-visible+span{outline:2px solid var(--signal);outline-offset:2px}
.field input[type=text],.field input[type=password],.field input[type=number],.item input,.item select,.secret input{font:14px Inter,system-ui,sans-serif;background:var(--paper);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.field input[type=text]{width:min(340px,100%)}
input[type=number]{width:90px;text-align:right}.unit{color:var(--quiet);font-size:13px;margin-left:8px;display:inline-block;min-width:84px}
.tags{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.tag{display:inline-flex;align-items:center;gap:2px;font:13px "JetBrains Mono",ui-monospace,monospace;padding:4px 4px 4px 10px;border:1px solid var(--line);border-radius:999px;background:var(--paper)}
.tx,.x{border:0;background:transparent;color:var(--quiet);cursor:pointer;font-size:16px;line-height:1;padding:2px 6px}.tx:hover,.x:hover{color:var(--bad)}
.tagadd{display:inline-flex;gap:6px}.tagadd input{width:170px;font:13px Inter,system-ui,sans-serif;background:var(--paper);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 10px}
.mini{display:inline-block;font:500 13px/1 Inter,system-ui,sans-serif;padding:7px 10px;border-radius:8px;border:1px solid var(--line);background:transparent;color:var(--ink);cursor:pointer;text-decoration:none}
.mini.danger{color:var(--bad)}
.add{border:1px dashed var(--line);background:transparent;color:var(--signal);font:500 13px Inter,system-ui,sans-serif;padding:8px 12px;border-radius:8px;cursor:pointer;margin-top:8px}
.items{display:flex;flex-direction:column;gap:8px}
.item.service{display:grid;grid-template-columns:1fr 110px 2fr auto;gap:8px;align-items:center}.item.service .insecure{grid-column:1/-1}
.item.record{display:grid;grid-template-columns:1.3fr 1.3fr 1fr auto;gap:8px;align-items:center}
.item.webhook{display:grid;grid-template-columns:150px 1fr auto;gap:8px;align-items:center;border:1px solid var(--line);border-radius:8px;padding:10px}
.item.webhook .events{grid-column:1/-1;display:flex;gap:8px;align-items:center}
.t-pushover{display:flex;flex-direction:column;gap:6px}
.secret{display:inline-flex;align-items:center;gap:8px}.secret .set{font:13px "JetBrains Mono",ui-monospace,monospace;color:var(--quiet)}
.secret>span{display:none;align-items:center;gap:8px}
.secret[data-state=keep] .s-keep,.secret[data-state=new] .s-new,.secret[data-state=gone] .s-gone{display:inline-flex}
.opt{border-top:1px solid var(--line)}.opt>.field{border-top:0}.opt-body{margin:0 0 10px 16px;padding-left:12px;border-left:2px solid var(--line)}
.yaml{display:flex;justify-content:space-between;align-items:center;gap:12px}
.bar{position:sticky;bottom:12px;display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--card);border:1px solid var(--signal);border-radius:12px;padding:12px 16px;box-shadow:0 8px 24px rgba(0,0,0,.35);margin-top:8px}
.bar[hidden]{display:none}.bar .what small{display:block;color:var(--quiet);font-size:13px}.bar .buttons{display:flex;gap:8px}
.btn{display:inline-block;font:500 14px/1 Inter,system-ui,sans-serif;padding:10px 16px;border-radius:8px;border:1px solid var(--signal);background:var(--signal);color:var(--paper);cursor:pointer;text-decoration:none}
.btn.plain{background:transparent;color:var(--signal)}
@media (prefers-reduced-motion:reduce){.switch span,.switch span:before{transition:none}}
details.about{margin:0 0 8px}details.about summary{cursor:pointer;color:var(--signal);font-size:13px}details.about p{font-size:13px;color:var(--quiet);margin:6px 0}
@media (max-width:640px){.field.wide{grid-template-columns:1fr}.item.service{grid-template-columns:1fr 1fr}.item.service input[data-key=target]{grid-column:1/-1}}
"#;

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
        assert!(shown.find("token").unwrap() < shown.find("services").unwrap(), "in probe.yaml's order");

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
        assert!(review.contains("<li>Services</li>"), "{review}");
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
            "Webhooks",
            "Thresholds",
            "Only in probe.yaml",
        ] {
            assert!(html.contains(section), "{section}");
        }
        let csp = &page.headers.iter().find(|(k, _)| *k == "content-security-policy").unwrap().1;
        let hash = crate::probe::integrations::base64(
            ring::digest::digest(&ring::digest::SHA256, super::super::settings_form::SCRIPT.as_bytes())
                .as_ref(),
        );
        assert!(csp.contains(&format!("script-src 'sha256-{hash}'")), "{csp}");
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
            review.contains("<li>Thresholds</li>") && review.contains(r#"name="from" value="form""#),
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
    fn hosts_without_their_port() {
        assert_eq!(host_only("nas.local:9330"), "nas.local");
        assert_eq!(host_only("[fd00::1]:9330"), "[fd00::1]");
        assert_eq!(host_only("192.168.1.10"), "192.168.1.10");
    }
}
