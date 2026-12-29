//! Settings from the app: `probe.yaml` as JSON for admin devices, with every secret
//! write-only, and writes that are checked with the same parser the probe starts with, kept in
//! `config-history/`, and applied by the probe restarting itself in place.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use super::config::{self, Config};
use super::events::Event;
use super::{Probe, log, now};

pub const HISTORY_DIR: &str = "config-history";
/// Old versions of `probe.yaml` kept.
const KEEP: usize = 10;
/// The state key for the `config_changed` event, raised once the probe is back up.
const PENDING: &str = "pending_config_changed";

/// Settings that are secrets: never sent back, only replaced. `*` is each item of a list.
const SECRETS: &[&str] = &[
    "key",
    "token",
    "integrations.pihole.password",
    "integrations.adguard.password",
    "integrations.uptime_kuma.api_key",
    "integrations.unifi.api_key",
    "integrations.opnsense.key",
    "integrations.opnsense.secret",
    "integrations.pfsense.api_key",
    "integrations.nut.password",
    "integrations.plex.token",
    "integrations.jellyfin.api_key",
    "ddns.cloudflare.token",
    "webhooks.*.ntfy",
    "webhooks.*.discord",
    "webhooks.*.slack",
    "webhooks.*.json",
    "webhooks.*.pushover.token",
    "webhooks.*.pushover.user",
    "webhooks.*.telegram.token",
    "webhooks.*.teams",
    "webhooks.*.gotify.token",
    "webhooks.*.home_assistant.token",
];

/// Settings an environment variable can set. The variable wins over the file.
const ENV: &[(&str, &str)] = &[
    ("name", "DOTQUAD_PROBE_NAME"),
    ("key", "DOTQUAD_KEY"),
    ("token", "DOTQUAD_PROBE_TOKEN"),
    ("page_login", "DOTQUAD_PROBE_PAGE_LOGIN"),
    ("mcp", "DOTQUAD_PROBE_MCP"),
    ("listen", "DOTQUAD_PROBE_LISTEN"),
    ("https_listen", "DOTQUAD_PROBE_HTTPS_LISTEN"),
    ("config_writes", "DOTQUAD_PROBE_CONFIG_WRITES"),
    ("integrations.pihole.password", "PIHOLE_PASSWORD"),
    ("integrations.adguard.password", "ADGUARD_PASSWORD"),
    ("integrations.uptime_kuma.api_key", "UPTIME_KUMA_API_KEY"),
    ("integrations.unifi.api_key", "UNIFI_API_KEY"),
    ("integrations.opnsense.key", "OPNSENSE_KEY"),
    ("integrations.opnsense.secret", "OPNSENSE_SECRET"),
    ("integrations.pfsense.api_key", "PFSENSE_API_KEY"),
    ("integrations.nut.password", "NUT_PASSWORD"),
    ("integrations.plex.token", "PLEX_TOKEN"),
    ("integrations.jellyfin.api_key", "JELLYFIN_API_KEY"),
    ("ddns.cloudflare.token", "CLOUDFLARE_API_TOKEN"),
];

/// Settings only `probe.yaml` changes. A wrong port would stop the probe starting, with no
/// way back from the app; `config_writes` is the owner's lock.
pub const LOCKED: &[&str] = &["listen", "https_listen", "bonjour", "config_writes"];

const HEADER: &str = "# Dotquad Probe settings. See https://github.com/dotquad/cli/blob/main/docs/probe.md\n\
# Written by Dotquad Net. The versions before it are in config-history/, beside this file.\n\
# You can still edit it by hand, then restart the probe.\n";

fn path(data: &Path) -> std::path::PathBuf {
    data.join(config::FILE_NAME)
}

/// A file's revision: its SHA-256, so two devices can't overwrite each other.
pub fn revision(text: &str) -> String {
    super::pairing::hash(text)
}

/// The settings for the app: the file's own values, not the environment's, with secrets
/// replaced by `{"set": true, "ref", "hint"}`.
pub fn read(p: &Probe) -> Result<Value> {
    let text = fs::read_to_string(path(&p.data)).context("Couldn't read probe.yaml")?;
    let file = Config::parse(&text)?;
    let mut settings = serde_json::to_value(&file)?;
    for pattern in SECRETS {
        visit(&mut settings, &split(pattern), String::new(), &mut |v, at| {
            if let Value::String(s) = v
                && !s.is_empty()
            {
                *v = json!({ "set": true, "ref": at, "hint": hint(s) });
            }
        });
    }
    let env: Map<String, Value> = ENV
        .iter()
        .filter(|(_, var)| std::env::var(var).is_ok_and(|v| !v.trim().is_empty()))
        .map(|(field, var)| ((*field).to_string(), json!(var)))
        .collect();
    Ok(json!({
        "revision": revision(&text),
        "settings": settings,
        "env": env,
        "locked": LOCKED,
        "writable": p.cfg.config_writes,
        // Where the probe runs, so the app leaves out settings that are only for Docker.
        "place": super::place::here().name(),
    }))
}

/// What a write changed: the top-level sections, such as "services" or "integrations".
pub struct Written {
    pub revision: String,
    pub changed: Vec<String>,
}

/// New settings, checked and not yet written.
struct Checked {
    text: String,
    new_text: String,
    changed: Vec<String>,
    changes: Vec<Change>,
}

/// One setting a save would change, in words. A secret says only that it changes.
#[derive(Debug, PartialEq)]
pub struct Change {
    /// The top-level key, such as "thresholds".
    pub section: String,
    pub what: String,
    pub old: String,
    pub new: String,
}

/// What new settings would change, without writing them, for the page's review step.
pub fn preview(p: &Probe, body: &Value) -> Result<Vec<Change>, (u16, String)> {
    check(p, body).map(|c| c.changes)
}

/// Checks and writes new settings from a device. `by` names it, for the event.
pub fn write(p: &Probe, body: &Value, by: &str) -> Result<Written, (u16, String)> {
    let Checked { text, new_text, changed, .. } = check(p, body)?;
    if changed.is_empty() {
        return Ok(Written { revision: revision(&text), changed });
    }
    let bad = |e: anyhow::Error| (500, format!("{e:#}"));
    keep_old(&p.data, &text).map_err(bad)?;
    replace(&path(&p.data), &new_text).map_err(bad)?;
    let note = json!({ "by": by, "sections": changed });
    let _ = p.store.lock().unwrap().set_state(PENDING, &note.to_string());
    log(&format!("{by} changed the settings: {}.", changed.join(", ")));
    Ok(Written { revision: revision(&new_text), changed })
}

/// The settings for one integration or one notification, as the form has them, with saved
/// secrets filled in and the container's variables applied: for Settings' Test button.
/// Only that part is checked, so an unfinished row elsewhere doesn't stop the test.
pub fn trial(p: &Probe, part: Value) -> Result<Config, String> {
    let text = fs::read_to_string(path(&p.data)).map_err(|e| format!("Couldn't read probe.yaml ({e})"))?;
    let old = serde_json::to_value(Config::parse(&text).map_err(|e| format!("{e:#}"))?)
        .map_err(|e| e.to_string())?;
    let mut part = part;
    keep_secrets(&mut part, &old);
    strip_json_nulls(&mut part);
    let mut cfg =
        Config::parse(&to_yaml(&part).map_err(|e| format!("{e:#}"))?).map_err(|e| format!("{e:#}"))?;
    cfg.apply_env();
    Ok(cfg)
}

fn check(p: &Probe, body: &Value) -> Result<Checked, (u16, String)> {
    if !p.cfg.config_writes {
        return Err((
            403,
            "Settings are locked on this probe (config_writes: false in probe.yaml). Edit probe.yaml instead.".into(),
        ));
    }
    let bad = |e: anyhow::Error| (500, format!("{e:#}"));
    let file = path(&p.data);
    let text = fs::read_to_string(&file).map_err(|e| (500, format!("Couldn't read probe.yaml ({e})")))?;
    if body.get("revision").and_then(Value::as_str) != Some(revision(&text).as_str()) {
        return Err((
            409,
            "The settings changed since you opened them, on the probe or another device. Open them again."
                .into(),
        ));
    }
    let Some(mut wanted) = body.get("settings").cloned().filter(Value::is_object) else {
        return Err((400, "Send JSON: {\"revision\": \"…\", \"settings\": {…}}".into()));
    };
    let old = serde_json::to_value(Config::parse(&text).map_err(bad)?).map_err(|e| bad(e.into()))?;
    keep_secrets(&mut wanted, &old);
    for field in LOCKED {
        match old.get(*field) {
            Some(v) => wanted[*field] = v.clone(),
            None => {
                wanted.as_object_mut().map(|o| o.remove(*field));
            }
        }
    }
    let new_text = to_yaml(&wanted).map_err(|e| (400, format!("{e:#}")))?;
    let new = Config::parse(&new_text).map_err(|e| (400, format!("{e:#}")))?;
    let new_json = serde_json::to_value(&new).map_err(|e| bad(e.into()))?;
    let changed: Vec<String> = sections(&old, &new_json);
    let mut changes = Vec::new();
    for key in &changed {
        compare(
            &old[key.as_str()],
            &new_json[key.as_str()],
            &mut vec![key.clone()],
            &mut Vec::new(),
            &mut changes,
        );
    }
    Ok(Checked { text, new_text, changed, changes })
}

/// The settings `read` gives, as YAML for the page: in the order of `probe.yaml`, with each
/// secret as `{set: true, ref, hint}` and unset settings left out.
pub fn as_yaml(p: &Probe, shown: &Value) -> Result<String> {
    let text = fs::read_to_string(path(&p.data)).context("Couldn't read probe.yaml")?;
    let mut order = serde_yaml_ng::to_value(Config::parse(&text)?)?;
    strip_nulls(&mut order);
    let mut yaml = ordered(shown, &order);
    strip_nulls(&mut yaml);
    Ok(serde_yaml_ng::to_string(&yaml)?)
}

/// `v` as YAML, its keys in `order`'s order where `order` has them, then the rest.
fn ordered(v: &Value, order: &serde_yaml_ng::Value) -> serde_yaml_ng::Value {
    use serde_yaml_ng::{Mapping, Value as Y};
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = Vec::new();
            if let Y::Mapping(m) = order {
                keys.extend(
                    m.keys().filter_map(Y::as_str).filter_map(|k| o.get_key_value(k).map(|(k, _)| k)),
                );
            }
            keys.extend(o.keys().filter(|k| !keys.contains(k)).collect::<Vec<_>>());
            let mut out = Mapping::new();
            for k in keys {
                let inner = order.get(k.as_str()).unwrap_or(&Y::Null);
                out.insert(Y::String(k.clone()), ordered(&o[k], inner));
            }
            Y::Mapping(out)
        }
        Value::Array(a) => {
            let inner = match order {
                Y::Sequence(s) => s.first().cloned().unwrap_or(Y::Null),
                _ => Y::Null,
            };
            Y::Sequence(a.iter().map(|x| ordered(x, &inner)).collect())
        }
        _ => serde_yaml_ng::to_value(v).unwrap_or(Y::Null),
    }
}

/// Raises `config_changed` once the probe has restarted with new settings.
pub fn announce(p: &Probe) {
    let note = p.store.lock().unwrap().state(PENDING).ok().flatten();
    let Some(note) = note.and_then(|n| serde_json::from_str::<Value>(&n).ok()) else { return };
    let _ = p.store.lock().unwrap().set_state(PENDING, "");
    let by = note["by"].as_str().unwrap_or("a device").to_string();
    let sections: Vec<&str> =
        note["sections"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    p.emit(
        Event::new("config_changed", &by, format!("{by} changed the settings: {}.", sections.join(", ")))
            .with(note.clone()),
    );
}

/// Starts the probe again with the same arguments, in the same process, so the container,
/// or the service manager, sees nothing stop. The store is held so no check is mid-write.
pub fn restart(p: &Probe) -> ! {
    log("Restarting to apply the new settings.");
    let _hold = p.store.lock().unwrap();
    let exe = std::env::current_exe().unwrap_or_else(|_| "dotquad".into());
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&exe).args(&args).exec();
        log(&format!("Couldn't restart ({err}). Stopping, so Docker starts the probe again."));
        std::process::exit(1);
    }
    #[cfg(not(unix))]
    {
        let _ = std::process::Command::new(&exe).args(&args).spawn();
        std::process::exit(0);
    }
}

/// Puts back each secret the app sent as `{"set": true, "ref": …}`: the value at `ref` in the
/// old settings. `{"set": false}` removes it. Anything else is taken as sent.
fn keep_secrets(v: &mut Value, old: &Value) {
    match v {
        Value::Object(o) if o.get("set").is_some_and(Value::is_boolean) && o.len() <= 3 => {
            let kept = match (o.get("set"), o.get("ref").and_then(Value::as_str)) {
                (Some(Value::Bool(true)), Some(at)) => lookup(old, at).filter(|v| v.is_string()).cloned(),
                _ => None,
            };
            *v = kept.unwrap_or(Value::Null);
        }
        Value::Object(o) => o.values_mut().for_each(|x| keep_secrets(x, old)),
        Value::Array(a) => a.iter_mut().for_each(|x| keep_secrets(x, old)),
        _ => {}
    }
}

fn lookup<'a>(v: &'a Value, at: &str) -> Option<&'a Value> {
    at.split('.').try_fold(v, |v, key| match v {
        Value::Array(a) => a.get(key.parse::<usize>().ok()?),
        _ => v.get(key),
    })
}

fn split(pattern: &str) -> Vec<&str> {
    pattern.split('.').collect()
}

/// Calls `f` on each value at `pattern`, with its concrete path.
fn visit(v: &mut Value, pattern: &[&str], at: String, f: &mut impl FnMut(&mut Value, String)) {
    let Some((first, rest)) = pattern.split_first() else {
        f(v, at);
        return;
    };
    let join = |key: &str| if at.is_empty() { key.to_string() } else { format!("{at}.{key}") };
    match (first, v) {
        (&"*", Value::Array(items)) => {
            for (i, item) in items.iter_mut().enumerate() {
                visit(item, rest, join(&i.to_string()), f);
            }
        }
        (key, Value::Object(o)) => {
            if let Some(next) = o.get_mut(*key) {
                visit(next, rest, join(key), f);
            }
        }
        _ => {}
    }
}

/// A hint at a secret: a URL's host, or the last four characters of a long key.
fn hint(secret: &str) -> Option<String> {
    if let Some(rest) = secret.split_once("://").map(|(_, r)| r) {
        return rest.split(['/', '?']).next().map(|h| h.rsplit('@').next().unwrap_or(h).to_string());
    }
    let n = secret.chars().count();
    (n >= 16).then(|| format!("…{}", secret.chars().skip(n - 4).collect::<String>()))
}

/// The sections that differ.
fn sections(old: &Value, new: &Value) -> Vec<String> {
    let empty = Map::new();
    let (a, b) = (old.as_object().unwrap_or(&empty), new.as_object().unwrap_or(&empty));
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter().filter(|k| a.get(*k) != b.get(*k)).cloned().collect()
}

/// Settings whose key alone doesn't say what they are, as the form names them.
const WORDS: &[(&str, &str)] = &[
    ("thresholds.latency_factor", "Slower than usual by (times)"),
    ("thresholds.latency_floor_ms", "And by at least (ms)"),
    ("thresholds.loss", "Data lost, over"),
    ("thresholds.minutes", "Minutes in a row before an alert"),
    ("thresholds.cert_days", "Certificate warnings (days before)"),
    ("thresholds.service_failures", "Failed checks before a service is down"),
    ("key", "Dotquad API key"),
    ("mcp", "AI apps can read this probe"),
    ("page_login", "Status page needs signing in"),
    ("dashboard", "Web dashboard"),
    ("metrics", "Prometheus metrics"),
    ("density", "Layout"),
    ("ct_watch", "Domains watched for new certificates"),
    ("ct_issuers", "Expected issuers"),
    ("rogue_dhcp", "Watch for a second DHCP server"),
];

/// Every setting that differs between `old` and `new`, at `path`; `names` is how to say where.
fn compare(old: &Value, new: &Value, path: &mut Vec<String>, names: &mut Vec<String>, out: &mut Vec<Change>) {
    if old == new {
        return;
    }
    let secret = SECRETS.iter().any(|s| {
        let s = split(s);
        s.len() == path.len() && s.iter().zip(path.iter()).all(|(p, k)| *p == "*" || *p == k.as_str())
    });
    let null = Value::Null;
    let mut inside = |a: &Value, b: &Value, key: String, name: String, out: &mut Vec<Change>| {
        path.push(key);
        names.push(name);
        compare(a, b, path, names, out);
        path.pop();
        names.pop();
    };
    let object = |v: &Value| v.is_object() || v.is_null();
    let things = |v: &Value| v.as_array().is_some_and(|a| a.iter().any(Value::is_object));
    if !secret && object(old) && object(new) {
        let empty = Map::new();
        let (a, b) = (old.as_object().unwrap_or(&empty), new.as_object().unwrap_or(&empty));
        let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            inside(a.get(k).unwrap_or(&null), b.get(k).unwrap_or(&null), k.clone(), words(k), out);
        }
        return;
    }
    if !secret && (things(old) || things(new)) {
        let none = Vec::new();
        let (a, b) = (old.as_array().unwrap_or(&none), new.as_array().unwrap_or(&none));
        for i in 0..a.len().max(b.len()) {
            let (x, y) = (a.get(i).unwrap_or(&null), b.get(i).unwrap_or(&null));
            // By the name it had, so a new name reads as "NAS › Name: NAS, Storage".
            let called = [x, y]
                .into_iter()
                .find_map(|v| v.as_str().or_else(|| v["name"].as_str()).filter(|n| !n.is_empty()))
                .map_or_else(|| format!("Number {}", i + 1), str::to_string);
            inside(x, y, i.to_string(), called, out);
        }
        return;
    }
    let at = path.join(".");
    let what = match WORDS.iter().find(|(k, _)| *k == at) {
        Some((_, w)) => (*w).to_string(),
        None if names.is_empty() => words(&path[0]),
        None => names.join(" › "),
    };
    let (old, new) = if secret {
        let set = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
        let old_word = if set(old) { "Set" } else { "Not set" };
        (old_word.to_string(), if set(new) { "Changed" } else { "Removed" }.to_string())
    } else {
        (shown(old, &at), shown(new, &at))
    };
    out.push(Change { section: path[0].clone(), what, old, new });
}

/// `latency_floor_ms` → "Latency floor ms", `api_key` → "API key".
fn words(key: &str) -> String {
    let s =
        key.split('_')
            .map(|w| {
                if matches!(w, "url" | "api" | "dns" | "ip" | "tcp") {
                    w.to_uppercase()
                } else {
                    w.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().collect::<String>() + c.as_str())
}

fn shown(v: &Value, at: &str) -> String {
    match v {
        Value::Null => "Not set".into(),
        Value::Bool(b) => if *b { "On" } else { "Off" }.into(),
        Value::String(s) if s.is_empty() => "Not set".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) if at == "thresholds.loss" => {
            format!("{}%", (n.as_f64().unwrap_or(0.0) * 1000.0).round() / 10.0)
        }
        Value::Array(a) if a.is_empty() => "None".into(),
        Value::Array(a) => a.iter().map(|x| shown(x, at)).collect::<Vec<_>>().join(", "),
        Value::Object(o) => o
            .iter()
            .filter(|(_, x)| !x.is_null())
            .map(|(k, x)| format!("{} {}", words(k), shown(x, at)))
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

/// YAML in the order of `Config`, with unset settings left out.
fn to_yaml(settings: &Value) -> Result<String> {
    // An empty field is unset, so it takes its default, such as Docker's socket path.
    let mut settings = settings.clone();
    strip_json_nulls(&mut settings);
    let cfg: Config = serde_json::from_value(settings).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut yaml = serde_yaml_ng::to_value(&cfg)?;
    strip_nulls(&mut yaml);
    Ok(format!("{HEADER}\n{}", serde_yaml_ng::to_string(&yaml)?))
}

fn strip_json_nulls(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|_, x| !x.is_null());
            m.values_mut().for_each(strip_json_nulls);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_json_nulls),
        _ => {}
    }
}

fn strip_nulls(v: &mut serde_yaml_ng::Value) {
    match v {
        serde_yaml_ng::Value::Mapping(m) => {
            m.retain(|_, x| !x.is_null());
            m.values_mut().for_each(strip_nulls);
        }
        serde_yaml_ng::Value::Sequence(s) => s.iter_mut().for_each(strip_nulls),
        _ => {}
    }
}

/// Copies the file being replaced into `config-history/`, keeping the last ten.
fn keep_old(data: &Path, text: &str) -> Result<()> {
    let dir = data.join(HISTORY_DIR);
    config::write_private(&dir.join(format!("probe-{}.yaml", now())), text)?;
    let mut old: Vec<_> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    old.sort();
    let extra = old.len().saturating_sub(KEEP);
    for p in &old[..extra] {
        let _ = fs::remove_file(p);
    }
    Ok(())
}

/// Writes beside the file, then renames over it, so a half-written file is never read.
fn replace(file: &Path, text: &str) -> Result<()> {
    let tmp = file.with_extension("yaml.new");
    config::write_private(&tmp, text)?;
    fs::rename(&tmp, file).with_context(|| format!("Couldn't replace {}", file.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(yaml: &str) -> Value {
        serde_json::to_value(Config::parse(yaml).unwrap()).unwrap()
    }

    #[test]
    fn a_review_says_what_was_and_what_will_be() {
        let old = settings(
            "key: dq_live_abcdefghijklmnop\nservices:\n  - name: NAS\n    url: http://nas.local\nthresholds:\n  minutes: 3\n",
        );
        let new = settings(
            "key: dq_live_zyxwvutsrqponmlk\nservices:\n  - name: NAS\n    url: http://nas.lan\n  - name: Printer\n    ping: 192.168.1.9\nthresholds:\n  minutes: 30\n",
        );
        let mut out = Vec::new();
        for key in sections(&old, &new) {
            compare(
                &old[key.as_str()],
                &new[key.as_str()],
                &mut vec![key.clone()],
                &mut Vec::new(),
                &mut out,
            );
        }
        let said: Vec<String> = out.iter().map(|c| format!("{}: {} > {}", c.what, c.old, c.new)).collect();
        assert!(said.contains(&"Dotquad API key: Set > Changed".to_string()), "{said:?}");
        assert!(said.contains(&"NAS › URL: http://nas.local > http://nas.lan".to_string()), "{said:?}");
        assert!(said.contains(&"Printer › Ping: Not set > 192.168.1.9".to_string()), "{said:?}");
        assert!(said.contains(&"Minutes in a row before an alert: 3 > 30".to_string()), "{said:?}");
        assert!(!said.iter().any(|s| s.contains("dq_live")), "a secret never shows: {said:?}");
    }

    #[test]
    fn secrets_are_hidden_and_kept() {
        let old = settings(
            "key: dq_live_abcdefghijklmnop\nwebhooks:\n  - ntfy: https://ntfy.sh/secret-topic\n  - discord: https://discord.com/api/webhooks/1/x\n",
        );
        let mut shown = old.clone();
        for pattern in SECRETS {
            visit(&mut shown, &split(pattern), String::new(), &mut |v, at| {
                if let Value::String(s) = v {
                    *v = json!({ "set": true, "ref": at, "hint": hint(s) });
                }
            });
        }
        assert_eq!(shown["key"]["hint"], "…mnop");
        assert_eq!(shown["webhooks"][0]["ntfy"]["hint"], "ntfy.sh");
        assert!(!shown.to_string().contains("secret-topic"));
        // The app reorders the webhooks and drops the key.
        let mut sent = shown.clone();
        sent["webhooks"].as_array_mut().unwrap().reverse();
        sent["key"] = json!({ "set": false });
        keep_secrets(&mut sent, &old);
        assert_eq!(sent["webhooks"][0]["discord"], "https://discord.com/api/webhooks/1/x");
        assert_eq!(sent["webhooks"][1]["ntfy"], "https://ntfy.sh/secret-topic");
        assert_eq!(sent["key"], Value::Null);
    }

    #[test]
    fn a_ref_to_nothing_is_no_secret() {
        let old = settings("");
        let mut sent = json!({ "key": { "set": true, "ref": "webhooks.4.ntfy" } });
        keep_secrets(&mut sent, &old);
        assert_eq!(sent["key"], Value::Null);
    }

    #[test]
    fn written_yaml_parses_back_and_says_what_changed() {
        let old = settings("services:\n  - name: NAS\n    tcp: nas.lan:22\n");
        let mut new = old.clone();
        new["domains"] = json!(["example.com"]);
        let text = to_yaml(&new).unwrap();
        assert!(text.starts_with("# Dotquad Probe settings"));
        assert!(!text.contains("null"));
        let back = serde_json::to_value(Config::parse(&text).unwrap()).unwrap();
        assert_eq!(back, new);
        assert_eq!(sections(&old, &back), vec!["domains".to_string()]);
    }

    #[test]
    fn bad_settings_are_refused_with_the_reason() {
        let mut s = settings("");
        s["services"] = json!([{ "name": "A", "tcp": "a:1" }, { "name": "A", "tcp": "b:2" }]);
        let err = to_yaml(&s).and_then(|t| Config::parse(&t)).unwrap_err();
        assert!(err.to_string().contains("Two services are named"));
        s["services"] = json!([]);
        s["nonsense"] = json!(true);
        assert!(to_yaml(&s).is_err());
    }

    #[test]
    fn an_empty_field_takes_its_default() {
        // The page sends an empty field as null, such as Docker's socket beside a proxy's address.
        let mut s = settings("");
        s["integrations"]["docker"] = json!({ "url": "http://127.0.0.1:2375", "socket": null });
        let cfg = Config::parse(&to_yaml(&s).unwrap()).unwrap();
        let docker = cfg.integrations.docker.unwrap();
        assert_eq!(docker.url.as_deref(), Some("http://127.0.0.1:2375"));
        assert_eq!(docker.socket, "/var/run/docker.sock");
    }
}
