//! The settings page as a form: every setting with its own control, in the same sections as
//! Settings in Dotquad Net. One script, allowed by its hash and nothing else, turns the form
//! back into the settings JSON, which goes through the same review and save as the YAML editor.

use serde_json::{Map, Value};
use std::fmt::Write;

use super::server::{Reply, esc};
use super::settings_page::page_with_script;

/// Settings by top-level key, for the change bar and the review.
pub const SECTIONS: &[(&str, &str)] = &[
    ("name", "This probe"),
    ("services", "Services"),
    ("certificates", "Certificates"),
    ("domains", "Domains"),
    ("status_pages", "Status pages"),
    ("ct_watch", "Certificate Transparency"),
    ("ct_issuers", "Certificate Transparency"),
    ("latency", "Network checks"),
    ("dns", "Network checks"),
    ("outside", "Network checks"),
    ("lan", "Network checks"),
    ("rogue_dhcp", "Network checks"),
    ("dhcp_servers", "Network checks"),
    ("integrations", "Integrations"),
    ("ddns", "Dynamic DNS"),
    ("webhooks", "Webhooks"),
    ("key", "Access"),
    ("token", "Access"),
    ("page_login", "Access"),
    ("metrics", "Access"),
    ("thresholds", "Thresholds"),
    ("retention", "History"),
];

/// What the probe found for the form to offer: its machine's names and the tailnet's machines.
pub struct Found<'a> {
    pub names: &'a [super::naming::Found],
    pub machines: &'a [String],
}

/// The form. `current` is the file as it is, for what changed; `shown` is what the controls
/// hold, the same unless the person is coming back from the review.
pub fn render(
    revision: &str,
    current: &Value,
    shown: &Value,
    env: &Map<String, Value>,
    found: Found,
    writable: bool,
    note: Option<&str>,
) -> Reply {
    let Found { names, machines } = found;
    let f = Form { s: shown, env };
    let mut b = String::new();
    if let Some(n) = note {
        let _ = write!(b, r#"<p class="note warn" role="alert">{}</p>"#, esc(n));
    }
    if !writable {
        b.push_str(r#"<p class="note warn">Settings are locked on this probe (<code>config_writes: false</code>), so this page only shows them.</p>"#);
    }
    b.push_str(r#"<noscript><p class="note warn">This page needs JavaScript to save. Use <a href="/settings?view=yaml">Edit as YAML</a> instead.</p></noscript>"#);
    let sections = [
        ("probe", "This probe", f.probe(names)),
        ("services", "Services", f.services()),
        ("domains", "Certificates and domains", f.domains()),
        ("ct", "Certificate Transparency", f.ct()),
        ("network", "Network checks", f.network()),
        ("integrations", "Integrations", f.integrations()),
        ("ddns", "Dynamic DNS", f.ddns()),
        ("webhooks", "Webhooks", f.webhooks()),
        ("access", "Access", f.access()),
        ("thresholds", "Thresholds", f.thresholds()),
        ("history", "History kept on the probe", f.history()),
    ];
    b.push_str(r#"<nav class="index" aria-label="Sections">"#);
    for (id, title, _) in &sections {
        let _ = write!(b, r##"<a href="#s-{id}">{title}</a>"##);
    }
    b.push_str(r##"<a href="#s-locked">Only in probe.yaml</a></nav>"##);
    let _ = write!(
        b,
        r#"<form method="post" action="/settings" id="dq-form" novalidate{}><input type="hidden" name="revision" value="{}"><input type="hidden" name="step" value="review"><input type="hidden" name="from" value="form"><textarea name="yaml" hidden></textarea>"#,
        if writable { "" } else { r#" data-readonly="1""# },
        esc(revision)
    );
    for (id, title, body) in &sections {
        let about = HELP.iter().find(|(k, _)| k == id).map(|(_, h)| *h).unwrap_or_default();
        let about = if about.is_empty() {
            String::new()
        } else {
            format!(
                r#"<details class="about"><summary>About {}</summary>{about}</details>"#,
                title.to_lowercase()
            )
        };
        let _ = write!(
            b,
            r#"<section id="s-{id}" data-section="{title}"><h2>{title}<span class="dot" hidden aria-label="Changed"></span></h2>{about}{body}</section>"#
        );
    }
    b.push_str(&f.locked());
    b.push_str(
        r#"<section><div class="yaml"><div><strong>Edit as YAML</strong><div class="help">The whole of <code>probe.yaml</code> in a text box, for pasting or bulk changes.</div></div><a class="mini" href="/settings?view=yaml">Open the YAML editor</a></div></section>"#,
    );
    b.push_str(r#"<div class="bar" id="dq-bar" hidden role="status"><div class="what"><span id="dq-count"></span><small id="dq-list"></small></div><div class="buttons"><a class="btn plain" href="/settings">Discard</a><button type="submit" class="btn">Review changes</button></div></div></form>"#);
    // The file as it is, for what changed. A data block, so it never runs.
    let data = serde_json::to_string(current).unwrap_or_default().replace("</", "<\\/");
    let _ = write!(b, r#"<script type="application/json" id="dq-current">{data}</script>"#);
    let names: Map<String, Value> =
        SECTIONS.iter().map(|(k, v)| ((*k).to_string(), Value::from(*v))).collect();
    let _ =
        write!(b, r#"<script type="application/json" id="dq-sections">{}</script>"#, Value::Object(names));
    let kinds: String = super::events::KINDS.iter().map(|k| format!(r#"<option value="{k}">"#)).collect();
    let _ = write!(b, r#"<datalist id="dq-kinds">{kinds}</datalist>"#);
    let machines: String = machines.iter().map(|m| format!(r#"<option value="{}">"#, esc(m))).collect();
    let _ = write!(b, r#"<datalist id="dq-machines">{machines}</datalist>"#);
    b.push_str(&templates());
    page_with_script(200, "Settings", &b, SCRIPT)
}

/// Help for each section, in plain words: what it does, and when you'd change it. Keep it in
/// step with the controls and with docs/probe.md.
const HELP: &[(&str, &str)] = &[
    (
        "probe",
        "<p>The name shows at the top of the probe's pages, in Dotquad Net and when the app looks for probes on your network. Leave it empty and the probe uses the best name it can find for the machine it runs on: the host's name from Docker, then its name on Tailscale, then its own host name. Inside a container that last one is a random ID, so it's skipped.</p><p>For the host's name from Docker through a socket proxy, give the proxy <code>INFO=1</code> as well as <code>CONTAINERS=1</code>.</p>",
    ),
    (
        "services",
        "<p>Things on your network you want to know are working, such as a media server or the NAS's own page. The probe tries each one every minute and tells you when one stops answering.</p><p><strong>URL</strong> opens a web address, <strong>Port</strong> checks that something is listening (like <code>192.168.1.5:22</code>), and <strong>Ping</strong> checks that a device answers at all. If a page uses its own certificate, as many home apps do, tick <em>Accept a self-signed certificate</em>.</p>",
    ),
    (
        "domains",
        "<p><strong>Certificates:</strong> the probe warns you before a site's security certificate runs out, so it doesn't stop working by surprise.</p><p><strong>Domains:</strong> a daily check-up of a domain you own: its records, mail settings and security.</p><p><strong>Status pages:</strong> the probe follows services you depend on, such as GitHub or Cloudflare, so you know when a problem is theirs and not yours.</p>",
    ),
    (
        "ct",
        "<p>Every public security certificate is written in public logs. The probe watches them for your domains, so you hear about a certificate you didn't ask for, which can be a sign that someone is pretending to be your site.</p><p>List the companies that normally issue your certificates. Leave the list empty if you only want to hear about new certificates, whoever issued them.</p>",
    ),
    (
        "network",
        "<p><strong>Latency anchors</strong> are the places the probe keeps pinging to measure your connection: your router, and a couple of well-known servers. If your internet feels slow, these show whether it's your network or beyond it.</p><p>The switches turn on checks of your DNS, of what the outside world can reach, of new devices joining, and of a second router handing out addresses (a <em>rogue DHCP</em> server), which can break a network or be an attack.</p>",
    ),
    (
        "integrations",
        "<p>Connect the probe to things you already run, so their state shows up beside its own checks. Turn one on and fill in its address and password or key. Passwords are kept on the probe only, and never shown again.</p><p><strong>Docker</strong> works best through a read-only socket proxy, so the probe can look at containers but not change them. Give the proxy <code>CONTAINERS=1</code>, and <code>INFO=1</code> for the host's name, processors and memory. With a paid key, the status page shows each container's CPU, memory and network as well.</p>",
    ),
    (
        "ddns",
        "<p>Keeps names you own in Cloudflare pointing at the right place, even when addresses change.</p><p><strong>This network's public address</strong> is your home's address on the internet, which your provider can change. Every device at home shares it, so a name like this reaches your router.</p><p><strong>A Tailscale machine</strong> gives one device its own name, such as <code>mini.example.com</code> for a Mac mini. It works from anywhere you're signed in to Tailscale, and nowhere else, so the device stays private. Turn on Tailscale under Integrations first.</p><p>A device that doesn't run Tailscale, such as a router, can still be reached from away through a machine on your home network that's a Tailscale <em>subnet router</em>. Give that device a normal name in Cloudflare with its home address.</p><p>Make each name once in Cloudflare first (any address will do), with the proxy off (the grey cloud) for Tailscale names. The token needs permission to edit DNS for that domain.</p>",
    ),
    (
        "webhooks",
        "<p>Where the probe sends alerts: a phone app like ntfy or Pushover, a chat like Discord or Slack, or any address that takes JSON. Add as many as you like.</p><p>Pick which events each one gets, or leave the list empty for all of them. The addresses are kept secret once saved.</p>",
    ),
    (
        "access",
        "<p>The <strong>Dotquad API key</strong> lets the probe use Dotquad's online checks. A paid plan also opens this page.</p><p>The <strong>token</strong> is the probe's master password: it opens this page and the probe's data for scripts. Keep it private. Each device you pair gets its own key, so you never need to share this one.</p><p><strong>Status page needs signing in</strong> puts the dashboard behind the sign-in page too. Settings and Devices always need it. To sign in, scan the code on the sign-in page with Dotquad Net and tap the number it shows, or type a pairing code or the token. Each signed-in browser is listed under Devices, where you can sign it out.</p>",
    ),
    (
        "thresholds",
        "<p>When the probe raises an alert. The defaults suit most homes: change them if you get alerts you don't care about, or miss ones you do.</p><p>Latency alerts need both: slower than usual by the factor, and slower than the floor, for the minutes in a row.</p>",
    ),
    (
        "history",
        "<p>How long the probe keeps its measurements. Longer history uses more space on the NAS; the defaults use very little.</p>",
    ),
];

struct Form<'a> {
    s: &'a Value,
    env: &'a Map<String, Value>,
}

/// The value at a dotted path, or null.
fn at<'v>(v: &'v Value, path: &str) -> &'v Value {
    path.split('.').fold(v, |v, k| match k.parse::<usize>() {
        Ok(i) if v.is_array() => v.get(i).unwrap_or(&Value::Null),
        _ => v.get(k).unwrap_or(&Value::Null),
    })
}

fn label(title: &str, help: &str) -> String {
    if help.is_empty() {
        format!(r#"<div class="label">{title}</div>"#)
    } else {
        format!(r#"<div class="label">{title}<small>{help}</small></div>"#)
    }
}

fn field(title: &str, help: &str, ctl: &str) -> String {
    format!(r#"<div class="field">{}<div class="ctl">{ctl}</div></div>"#, label(title, help))
}

fn wide(title: &str, help: &str, ctl: &str) -> String {
    format!(r#"<div class="field wide">{}<div class="ctl">{ctl}</div></div>"#, label(title, help))
}

fn switch(attrs: &str, on: bool, title: &str) -> String {
    format!(
        r#"<label class="switch"><input type="checkbox" {attrs}{} aria-label="{}"><span></span></label>"#,
        if on { " checked" } else { "" },
        esc(title)
    )
}

fn tags(attrs: &str, items: &Value, placeholder: &str, title: &str) -> String {
    let mut out = format!(r#"<div class="tags" {attrs}>"#);
    for item in items.as_array().into_iter().flatten() {
        let v = match item {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let _ = write!(
            out,
            r#"<span class="tag" data-v="{v}">{v}<button type="button" class="tx" aria-label="Remove {v}">×</button></span>"#,
            v = esc(&v)
        );
    }
    let _ = write!(
        out,
        r#"<span class="tagadd"><input type="text" placeholder="{}" aria-label="Add to {}"><button type="button" class="mini">Add</button></span></div>"#,
        esc(placeholder),
        esc(title)
    );
    out
}

/// A secret: "Set · ends in …" with Replace and Remove, or a box for a new one.
fn secret(attrs: &str, value: &Value, env: Option<&str>, title: &str) -> String {
    if let Some(var) = env {
        return format!(
            r#"<span class="badge">Set by the container</span> <span class="mono small quiet">{}</span>"#,
            esc(var)
        );
    }
    let orig = serde_json::to_string(value).unwrap_or_else(|_| "null".into());
    let set = value.get("set").and_then(Value::as_bool) == Some(true);
    let hint = value.get("hint").and_then(Value::as_str).unwrap_or("");
    // A value typed before the review comes back as text, to keep.
    let typed = value.as_str().unwrap_or("");
    let state = if set { "keep" } else { "new" };
    format!(
        r#"<div class="secret" {attrs} data-type="secret" data-orig="{orig}" data-state="{state}">
<span class="s-keep"><span class="set">{hint}</span><button type="button" class="mini" data-do="replace">Replace</button><button type="button" class="mini danger" data-do="remove">Remove</button></span>
<span class="s-new"><input type="password" autocomplete="off" aria-label="{title}" value="{typed}" placeholder="{ph}">{undo}</span>
<span class="s-gone"><span class="set">Removed when you save</span><button type="button" class="mini" data-do="undo">Undo</button></span></div>"#,
        orig = esc(&orig),
        // "…mnop" for a key, the host for an address.
        hint = esc(&match hint.strip_prefix('…') {
            Some(end) => format!("Set · ends in {end}"),
            None if hint.is_empty() => "Set".to_string(),
            None => format!("Set · {hint}"),
        }),
        title = esc(title),
        typed = esc(typed),
        ph = if set { "New value" } else { "Not set" },
        undo = if set {
            r#"<button type="button" class="mini" data-do="undo">Keep the old one</button>"#
        } else {
            ""
        },
    )
}

fn number(attrs: &str, value: &Value, unit: &str, scale: f64, step: &str, title: &str) -> String {
    let shown = value.as_f64().map(|n| {
        let n = (n * scale * 10_000.0).round() / 10_000.0;
        if n.fract() == 0.0 { format!("{}", n as i64) } else { format!("{n}") }
    });
    format!(
        r#"<input type="number" {attrs} data-scale="{scale}" step="{step}" min="0" value="{}" aria-label="{}"><span class="unit">{unit}</span>"#,
        shown.unwrap_or_default(),
        esc(title)
    )
}

fn text(attrs: &str, value: &Value, placeholder: &str, required: bool, title: &str) -> String {
    format!(
        r#"<input type="text" {attrs}{} value="{}" placeholder="{}" aria-label="{}">"#,
        if required { " required" } else { "" },
        esc(value.as_str().unwrap_or("")),
        esc(placeholder),
        esc(title)
    )
}

impl Form<'_> {
    fn env(&self, path: &str) -> Option<&str> {
        self.env.get(path).and_then(Value::as_str)
    }

    fn toggle(&self, title: &str, help: &str, path: &str, default: bool) -> String {
        let on = at(self.s, path).as_bool().unwrap_or(default);
        let attrs = format!(r#"data-path="{path}" data-type="bool""#);
        match self.env(path) {
            Some(var) => format!(
                r#"<div class="field off">{}<div class="ctl"><span class="badge">Set by the container</span> <span class="mono small quiet">{}</span></div></div>"#,
                label(title, help),
                esc(var)
            ),
            None => field(title, help, &switch(&attrs, on, title)),
        }
    }

    fn list(&self, title: &str, help: &str, path: &str, placeholder: &str, numbers: bool) -> String {
        let kind = if numbers { "numlist" } else { "list" };
        wide(
            title,
            help,
            &tags(&format!(r#"data-path="{path}" data-type="{kind}""#), at(self.s, path), placeholder, title),
        )
    }

    fn num(&self, title: &str, help: &str, path: &str, unit: &str) -> String {
        field(
            title,
            help,
            &number(
                &format!(r#"data-path="{path}" data-type="number""#),
                at(self.s, path),
                unit,
                1.0,
                "any",
                title,
            ),
        )
    }

    fn secret(&self, title: &str, help: &str, path: &str) -> String {
        field(
            title,
            help,
            &secret(&format!(r#"data-path="{path}""#), at(self.s, path), self.env(path), title),
        )
    }

    fn text(&self, title: &str, help: &str, path: &str, placeholder: &str, required: bool) -> String {
        field(
            title,
            help,
            &text(
                &format!(r#"data-path="{path}" data-type="text""#),
                at(self.s, path),
                placeholder,
                required,
                title,
            ),
        )
    }

    fn probe(&self, names: &[super::naming::Found]) -> String {
        let help = "Shown on its pages and in Dotquad Net.";
        if let Some(var) = self.env("name") {
            return format!(
                r#"<div class="field off">{}<div class="ctl"><span class="badge">Set by the container</span> <span class="mono small quiet">{}</span> {}</div></div>"#,
                label("Name", help),
                esc(var),
                esc(at(self.s, "name").as_str().unwrap_or(""))
            );
        }
        let auto = names.first().map(|f| f.name.as_str()).unwrap_or("Dotquad Probe");
        let mut b = field(
            "Name",
            help,
            &format!(
                r#"<input type="text" data-path="name" data-type="text" list="dq-names" maxlength="60" value="{}" placeholder="{} (automatic)" aria-label="Name">"#,
                esc(at(self.s, "name").as_str().unwrap_or("")),
                esc(auto)
            ),
        );
        b.push_str(r#"<datalist id="dq-names">"#);
        for f in names {
            let _ = write!(b, r#"<option value="{}">{}</option>"#, esc(&f.name), esc(f.from));
        }
        b.push_str("</datalist>");
        if !names.is_empty() {
            b.push_str(r#"<p class="help">Names it found: "#);
            let list: Vec<String> = names
                .iter()
                .map(|f| format!("<strong>{}</strong> ({})", esc(&f.name), esc(&f.from.to_lowercase())))
                .collect();
            b.push_str(&list.join(", "));
            b.push_str(". Empty uses the first.</p>");
        }
        b
    }

    fn services(&self) -> String {
        let mut b = String::from(
            r#"<p class="help">Each is checked every minute: a URL answering below 400, a port that accepts a connection, or a ping.</p><div class="items" data-array="services" data-template="dq-service">"#,
        );
        for (i, s) in self.s["services"].as_array().into_iter().flatten().enumerate() {
            b.push_str(&service_row(Some(i), s));
        }
        b.push_str(r#"</div><button type="button" class="add" data-add="services">+ Add a service</button>"#);
        b
    }

    fn domains(&self) -> String {
        self.list("Certificates", "Warned before they expire. A host, or host:port.", "certificates", "example.com", false)
            + &self.list("Domains", "A daily report card. Needs the Dotquad API key.", "domains", "example.com", false)
            + &self.list(
                "Status pages",
                "github, cloudflare, discord, tailscale, vercel, digitalocean, dropbox, reddit, 1password, or a Statuspage https:// address.",
                "status_pages",
                "github",
                false,
            )
    }

    fn ct(&self) -> String {
        String::from(
            r#"<p class="help">A certificate for a watched domain from an issuer not listed raises an event. Leave the issuers empty to accept any.</p>"#,
        ) + &self.list("Domains to watch", "", "ct_watch", "example.com", false)
            + &self.list("Expected issuers", "", "ct_issuers", "Let's Encrypt", false)
    }

    fn network(&self) -> String {
        self.list(
            "Latency anchors",
            "Pinged all the time. <code>router</code> is your gateway.",
            "latency.anchors",
            "1.1.1.1",
            false,
        ) + &self.toggle("DNS resolvers", "This machine's resolvers, every 15 minutes.", "dns", true)
            + &self.toggle(
                "From outside",
                "Your public address's open ports, daily. Needs the API key.",
                "outside",
                true,
            )
            + &self.toggle("Devices on the network", "Every 5 minutes.", "lan", true)
            + &self.toggle("Rogue DHCP", "Needs the probe to run as root (user 0).", "rogue_dhcp", false)
            + &self.list(
                "Your DHCP servers",
                "Empty trusts the first one heard.",
                "dhcp_servers",
                "192.168.1.1",
                false,
            )
    }

    /// An integration that's off until set up: a switch, and its settings when on.
    fn optional(&self, title: &str, help: &str, path: &str, body: &str) -> String {
        let on = !at(self.s, path).is_null();
        format!(
            r#"<div class="opt" data-present="{path}"><div class="field">{}<div class="ctl">{}</div></div><div class="opt-body"{}>{body}</div></div>"#,
            label(title, help),
            switch(r#"data-type="present""#, on, title),
            if on { "" } else { " hidden" }
        )
    }

    fn integrations(&self) -> String {
        let i = "integrations";
        let mut b = self.toggle(
            "Tailscale",
            "Needs its socket mounted into the container.",
            "integrations.tailscale",
            false,
        );
        b += &self.optional(
            "Pi-hole",
            "Blocking, and a pause button in Dotquad Net.",
            &format!("{i}.pihole"),
            &(self.text("Address", "", "integrations.pihole.url", "http://192.168.1.2", true)
                + &self.secret(
                    "Password",
                    "An app password, or the web password.",
                    "integrations.pihole.password",
                )),
        );
        b += &self.optional(
            "AdGuard Home",
            "Blocking, and a pause button in Dotquad Net.",
            &format!("{i}.adguard"),
            &(self.text("Address", "", "integrations.adguard.url", "http://192.168.1.2:3000", true)
                + &self.text("User name", "", "integrations.adguard.username", "admin", false)
                + &self.secret("Password", "", "integrations.adguard.password")),
        );
        b += &self.optional(
            "Uptime Kuma",
            "Its monitors, beside the probe's own.",
            &format!("{i}.uptime_kuma"),
            &(self.text("Address", "", "integrations.uptime_kuma.url", "http://192.168.1.2:3001", true)
                + &self.secret("API key", "From Settings › API Keys.", "integrations.uptime_kuma.api_key")),
        );
        b += &self.optional(
            "UniFi",
            "Clients and devices from the console.",
            &format!("{i}.unifi"),
            &(self.text("Console", "", "integrations.unifi.url", "https://192.168.1.1", true)
                + &self.secret(
                    "API key",
                    "From Settings › Control Plane › Integrations.",
                    "integrations.unifi.api_key",
                )
                + &self.text(
                    "Site",
                    "The first site when left empty.",
                    "integrations.unifi.site",
                    "default",
                    false,
                )),
        );
        b += &self.optional(
            "OPNsense",
            "Gateways and WAN traffic.",
            &format!("{i}.opnsense"),
            &(self.text("Address", "", "integrations.opnsense.url", "https://192.168.1.1", true)
                + &self.secret("Key", "", "integrations.opnsense.key")
                + &self.secret("Secret", "", "integrations.opnsense.secret")
                + &self.list(
                    "WAN interfaces",
                    "By name or description.",
                    "integrations.opnsense.wan",
                    "wan",
                    false,
                )),
        );
        b += &self.optional(
            "pfSense",
            "Gateways and WAN traffic, with the REST API package.",
            &format!("{i}.pfsense"),
            &(self.text("Address", "", "integrations.pfsense.url", "https://192.168.1.1", true)
                + &self.secret("API key", "", "integrations.pfsense.api_key")
                + &self.list("WAN interfaces", "", "integrations.pfsense.wan", "wan", false)),
        );
        b += &self.optional(
            "Docker",
            "Containers going down and up. A read-only socket proxy is safest.",
            &format!("{i}.docker"),
            &(self.text(
                "Docker API address",
                "Used instead of the socket when set.",
                "integrations.docker.url",
                "http://127.0.0.1:2375",
                false,
            ) + &self.text("Socket", "", "integrations.docker.socket", "/var/run/docker.sock", false)),
        );
        b += &self.optional(
            "UPS (NUT)",
            "Battery, load and power events from a NUT server.",
            &format!("{i}.nut"),
            &(self.text("Host", "", "integrations.nut.host", "192.168.1.2", true)
                + &self.num("Port", "", "integrations.nut.port", "")
                + &self.text(
                    "UPS",
                    "Every UPS the server knows when left empty.",
                    "integrations.nut.ups",
                    "ups",
                    false,
                )
                + &self.text("User name", "", "integrations.nut.username", "", false)
                + &self.secret("Password", "", "integrations.nut.password")),
        );
        b
    }

    fn ddns(&self) -> String {
        let on = !self.s["ddns"].is_null();
        let ipv6 = at(self.s, "ddns.cloudflare.ipv6").as_bool().unwrap_or(true);
        format!(
            r#"<div class="opt" data-present="ddns"><div class="field">{}<div class="ctl">{}</div></div><div class="opt-body"{}>{}{}{}</div></div>"#,
            label("Keep Cloudflare records current", "When the public address changes."),
            switch(r#"data-type="present""#, on, "Keep Cloudflare records current"),
            if on { "" } else { " hidden" },
            wide(
                "Names",
                "Each points at this network's public address, or at a machine on your tailnet. Create each once in Cloudflare: the probe only updates names that exist.",
                &self.records()
            ),
            field(
                "IPv6 too (AAAA)",
                "For names at the public address.",
                &switch(r#"data-path="ddns.cloudflare.ipv6" data-type="bool""#, ipv6, "IPv6 too")
            ),
            self.secret("Cloudflare token", "With Edit zone DNS for the domain.", "ddns.cloudflare.token"),
        )
    }

    fn records(&self) -> String {
        let mut b = String::from(
            r#"<div class="items" data-array="ddns.cloudflare.records" data-builder="record" data-template="dq-record">"#,
        );
        for (i, r) in at(self.s, "ddns.cloudflare.records").as_array().into_iter().flatten().enumerate() {
            b.push_str(&record_row(Some(i), r));
        }
        b.push_str(r#"</div><button type="button" class="add" data-add="ddns.cloudflare.records">+ Add a name</button>"#);
        b
    }

    fn webhooks(&self) -> String {
        let mut b = String::from(
            r#"<p class="help">Leave the events empty to send every kind. Webhook addresses are secrets: they're never shown again once saved.</p><div class="items" data-array="webhooks" data-template="dq-webhook">"#,
        );
        for (i, w) in self.s["webhooks"].as_array().into_iter().flatten().enumerate() {
            b.push_str(&webhook_row(Some(i), w));
        }
        b.push_str(r#"</div><button type="button" class="add" data-add="webhooks">+ Add a webhook</button>"#);
        b
    }

    fn access(&self) -> String {
        self.secret(
            "Dotquad API key",
            "For domains, From outside and network names. A paid plan opens this page.",
            "key",
        ) + &self.secret("Token", "The password for this page, the JSON API and metrics.", "token")
            + &self.toggle("Status page needs signing in", "", "page_login", false)
            + &self.toggle("Prometheus metrics", "At /metrics on port 9330.", "metrics", false)
    }

    fn thresholds(&self) -> String {
        let t = |k: &str| format!("thresholds.{k}");
        self.num("Latency over", "times its normal (the 24-hour median)", &t("latency_factor"), "×")
            + &self.num("…and over", "so a 2 ms router doesn't alert at 7 ms", &t("latency_floor_ms"), "ms")
            + &field(
                "Loss over",
                "",
                &number(
                    r#"data-path="thresholds.loss" data-type="number""#,
                    at(self.s, "thresholds.loss"),
                    "%",
                    100.0,
                    "any",
                    "Loss over",
                ),
            )
            + &self.num("For", "in a row", &t("minutes"), "minutes")
            + &self.list(
                "Certificate warnings",
                "Days before a certificate expires.",
                &t("cert_days"),
                "7",
                true,
            )
            + &self.num("A service is down after", "", &t("service_failures"), "failed checks")
    }

    fn history(&self) -> String {
        self.num("Raw samples", "", "retention.samples_hours", "hours")
            + &self.num("1-minute summaries", "", "retention.summaries_days", "days")
            + &self.num("Events", "", "retention.events_days", "days")
    }

    fn locked(&self) -> String {
        let show = |k: &str| match at(self.s, k) {
            Value::Bool(true) => "on".to_string(),
            Value::Bool(false) => "off".to_string(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let row = |title: &str, k: &str| {
            format!(
                r#"<div class="field off">{}<div class="ctl mono">{}</div></div>"#,
                label(title, ""),
                esc(&show(k))
            )
        };
        format!(
            r#"<section id="s-locked"><h2>Only in probe.yaml</h2><p class="help">A wrong port would stop the probe starting, with no way to fix it from here, so these change only in the file.</p>{}{}{}{}</section>"#,
            row("Status page address", "listen"),
            row("HTTPS address", "https_listen"),
            row("Bonjour", "bonjour"),
            row("Changes from Dotquad Net and this page", "config_writes"),
        )
    }
}

fn service_row(index: Option<usize>, s: &Value) -> String {
    let kind = ["url", "tcp", "ping"].into_iter().find(|k| !s[*k].is_null()).unwrap_or("url");
    let option = |k: &str, label: &str| {
        format!(r#"<option value="{k}"{}>{label}</option>"#, if k == kind { " selected" } else { "" })
    };
    let insecure = s["insecure"].as_bool().unwrap_or(false);
    format!(
        r#"<div class="item service" data-item{orig}><input type="text" data-key="name" required value="{name}" placeholder="Jellyfin" aria-label="Name"><select data-key="kind" aria-label="Check by">{u}{t}{p}</select><input type="text" data-key="target" required value="{target}" placeholder="http://192.168.1.2:8096/health" aria-label="Address"><button type="button" class="x" data-remove aria-label="Remove this service">×</button>
<label class="insecure small quiet"{hide}><input type="checkbox" data-key="insecure"{checked}> Accept a self-signed certificate</label></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        name = esc(s["name"].as_str().unwrap_or("")),
        target = esc(s[kind].as_str().unwrap_or("")),
        u = option("url", "URL"),
        t = option("tcp", "Port"),
        p = option("ping", "Ping"),
        hide = if kind == "url" { "" } else { " hidden" },
        checked = if insecure { " checked" } else { "" },
    )
}

/// One name: at the public address, or following a Tailscale machine.
fn record_row(index: Option<usize>, r: &Value) -> String {
    let (name, machine) = match r {
        Value::String(n) => (n.as_str(), None),
        v => (v["name"].as_str().unwrap_or(""), v["tailscale"].as_str()),
    };
    let option = |k: &str, label: &str, on: bool| {
        format!(r#"<option value="{k}"{}>{label}</option>"#, if on { " selected" } else { "" })
    };
    format!(
        r#"<div class="item record" data-item{orig}><input type="text" data-key="name" required value="{name}" placeholder="mini.example.com" aria-label="Name"><select data-key="to" aria-label="Points at">{public}{ts}</select><input type="text" data-key="machine" list="dq-machines" value="{machine}" placeholder="Tailscale machine" aria-label="Tailscale machine"{hide}><button type="button" class="x" data-remove aria-label="Remove this name">×</button></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        name = esc(name),
        public = option("public", "This network's public address", machine.is_none()),
        ts = option("tailscale", "A Tailscale machine", machine.is_some()),
        machine = esc(machine.unwrap_or("")),
        hide = if machine.is_some() { " required" } else { " hidden" },
    )
}

const HOOK_KINDS: &[(&str, &str)] = &[
    ("ntfy", "ntfy"),
    ("discord", "Discord"),
    ("slack", "Slack"),
    ("pushover", "Pushover"),
    ("json", "Any URL (JSON)"),
];

fn webhook_row(index: Option<usize>, w: &Value) -> String {
    let kind = HOOK_KINDS.iter().map(|(k, _)| *k).find(|k| !w[*k].is_null()).unwrap_or("ntfy");
    let options: String = HOOK_KINDS
        .iter()
        .map(|(k, label)| {
            format!(r#"<option value="{k}"{}>{label}</option>"#, if *k == kind { " selected" } else { "" })
        })
        .collect();
    let target = if kind == "pushover" { &Value::Null } else { &w[kind] };
    format!(
        r#"<div class="item webhook" data-item{orig} data-kind="{kind}"><select data-key="kind" aria-label="Send to">{options}</select>
<div class="targets"><div class="t-one"{one}>{t}</div><div class="t-pushover"{po}><span class="small quiet">Token</span>{pt}<span class="small quiet">User</span>{pu}</div></div>
<button type="button" class="x" data-remove aria-label="Remove this webhook">×</button>
<div class="events"><span class="small quiet">Events</span>{events}</div></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        one = if kind == "pushover" { " hidden" } else { "" },
        po = if kind == "pushover" { "" } else { " hidden" },
        t = secret(r#"data-key="target""#, target, None, "Address"),
        pt = secret(r#"data-key="token""#, &w["pushover"]["token"], None, "Pushover token"),
        pu = secret(r#"data-key="user""#, &w["pushover"]["user"], None, "Pushover user"),
        events = tags(
            r#"data-key="events" data-type="list" data-list="dq-kinds""#,
            &w["events"],
            "service_down",
            "events"
        ),
    )
}

/// New rows, cloned by the script.
fn templates() -> String {
    format!(
        r#"<template id="dq-service">{}</template><template id="dq-webhook">{}</template><template id="dq-record">{}</template>"#,
        service_row(None, &Value::Null),
        webhook_row(None, &Value::Null),
        record_row(None, &Value::Null)
    )
}

/// Builds the settings from the form, shows what changed, and sends them for review.
pub const SCRIPT: &str = r#"
(() => {
  const form = document.getElementById('dq-form');
  if (!form) return;
  const current = JSON.parse(document.getElementById('dq-current').textContent);
  const SECTION_NAMES = JSON.parse(document.getElementById('dq-sections').textContent);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  const SKIP = Symbol('skip');
  const keys = (path) => path.split('.').map((k) => (/^\d+$/.test(k) ? Number(k) : k));
  const get = (o, path) => keys(path).reduce((v, k) => (v == null ? undefined : v[k]), o);
  const set = (o, path, value) => {
    const ks = keys(path);
    let v = o;
    ks.slice(0, -1).forEach((k) => { if (v[k] == null || typeof v[k] !== 'object') v[k] = {}; v = v[k]; });
    v[ks[ks.length - 1]] = value;
  };

  const secretValue = (el, keepable = true) => {
    const orig = JSON.parse(el.dataset.orig || 'null');
    const state = el.dataset.state;
    if (state === 'gone') return { set: false };
    const typed = el.querySelector('input').value;
    if (state === 'new' && typed !== '') return typed;
    if (orig && typeof orig === 'object' && orig.set && keepable) return orig;
    if (typeof orig === 'string' && orig !== '') return orig;
    return null;
  };
  const tagValues = (el, numbers) => [...el.querySelectorAll('.tag')].map((t) => (numbers ? Number(t.dataset.v) : t.dataset.v));
  const read = (el) => {
    switch (el.dataset.type) {
      case 'bool': return el.checked;
      case 'number': {
        if (el.value === '') return SKIP;
        const n = Number(el.value) / Number(el.dataset.scale || 1);
        return Math.round(n * 1e6) / 1e6;
      }
      case 'text': return el.value.trim() === '' ? (el.required ? '' : null) : el.value.trim();
      case 'list': return tagValues(el, false);
      case 'numlist': return tagValues(el, true);
      case 'secret': return secretValue(el);
    }
    return SKIP;
  };
  const inArray = (el) => el.closest('[data-array]');

  const service = (row, orig) => {
    const o = orig ? copy(orig) : { insecure: false };
    const kind = row.querySelector('[data-key=kind]').value;
    for (const k of ['url', 'tcp', 'ping']) o[k] = null;
    o.name = row.querySelector('[data-key=name]').value.trim();
    o[kind] = row.querySelector('[data-key=target]').value.trim();
    o.insecure = kind === 'url' && row.querySelector('[data-key=insecure]').checked;
    return o;
  };
  const webhook = (row, orig) => {
    const o = orig ? copy(orig) : {};
    const kind = row.querySelector('[data-key=kind]').value;
    const was = row.dataset.kind;
    for (const k of ['ntfy', 'discord', 'slack', 'pushover', 'json']) o[k] = null;
    if (kind === 'pushover') {
      o.pushover = {
        token: secretValue(row.querySelector('[data-key=token]'), was === 'pushover') ?? '',
        user: secretValue(row.querySelector('[data-key=user]'), was === 'pushover') ?? '',
      };
    } else {
      o[kind] = secretValue(row.querySelector('[data-key=target]'), was === kind) ?? '';
    }
    o.events = tagValues(row.querySelector('[data-key=events]'), false);
    return o;
  };
  const record = (row) => {
    const name = row.querySelector('[data-key=name]').value.trim();
    if (row.querySelector('[data-key=to]').value !== 'tailscale') return name;
    return { name, tailscale: row.querySelector('[data-key=machine]').value.trim() };
  };
  const builders = { services: service, webhooks: webhook, record };
  const builder = (list) => builders[list.dataset.builder || list.dataset.array];
  const origOf = (list, row) => {
    const i = row.dataset.orig;
    return i === undefined ? null : (get(current, list.dataset.array) || [])[Number(i)];
  };

  const build = () => {
    const next = copy(current);
    for (const el of form.querySelectorAll('[data-path][data-type]')) {
      if (inArray(el) || el.disabled) continue;
      const box = el.closest('[data-present]');
      if (box && !box.querySelector('[data-type=present]').checked) continue;
      const v = read(el);
      if (v !== SKIP) set(next, el.dataset.path, v);
    }
    for (const list of form.querySelectorAll('[data-array]')) {
      set(next, list.dataset.array, [...list.querySelectorAll(':scope > [data-item]')].map((row) => builder(list)(row, origOf(list, row))));
    }
    for (const box of form.querySelectorAll('[data-present]')) {
      if (!box.querySelector('[data-type=present]').checked) set(next, box.dataset.present, null);
    }
    return next;
  };
  form.dqBuild = build;

  const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  const bar = document.getElementById('dq-bar');
  const refresh = () => {
    const next = build();
    const changed = Object.keys(next).filter((k) => !same(next[k], current[k]));
    for (const section of form.querySelectorAll('section[data-section]')) {
      const dot = section.querySelector('.dot');
      const mine = [...section.querySelectorAll('[data-path],[data-array],[data-present]')]
        .map((el) => (el.dataset.path || el.dataset.array || el.dataset.present).split('.')[0]);
      if (dot) dot.hidden = !changed.some((k) => mine.includes(k));
    }
    for (const el of form.querySelectorAll('.field')) {
      const c = el.querySelector('[data-path][data-type]');
      if (!c || inArray(c)) continue;
      const v = read(c);
      el.classList.toggle('changed', v !== SKIP && !same(v, get(current, c.dataset.path)));
    }
    for (const list of form.querySelectorAll('[data-array]')) {
      for (const row of list.querySelectorAll(':scope > [data-item]')) {
        const orig = origOf(list, row);
        row.classList.toggle('changed', !orig || !same(builder(list)(row, orig), orig));
      }
    }
    const names = [...new Set(changed.map((k) => SECTION_NAMES[k] || k))];
    bar.hidden = names.length === 0 || !!form.dataset.readonly;
    document.getElementById('dq-count').textContent =
      names.length === 1 ? '1 section changed' : `${names.length} sections changed`;
    document.getElementById('dq-list').textContent = names.join(' · ');
    return names.length;
  };

  const addTag = (box) => {
    const input = box.querySelector('.tagadd input');
    for (const v of input.value.split(/[\s,]+/).filter(Boolean)) {
      if (box.dataset.type === 'numlist' && Number.isNaN(Number(v))) continue;
      if ([...box.querySelectorAll('.tag')].some((t) => t.dataset.v === v)) continue;
      const tag = document.createElement('span');
      tag.className = 'tag';
      tag.dataset.v = v;
      tag.textContent = v;
      const x = document.createElement('button');
      x.type = 'button'; x.className = 'tx'; x.textContent = '×'; x.setAttribute('aria-label', `Remove ${v}`);
      tag.append(x);
      box.querySelector('.tagadd').before(tag);
    }
    input.value = '';
  };

  for (const list of form.querySelectorAll('.tags[data-list]')) {
    list.querySelector('.tagadd input').setAttribute('list', list.dataset.list);
  }
  form.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.classList.contains('tx')) { b.closest('.tag').remove(); }
    else if (b.closest('.tagadd')) { addTag(b.closest('.tags')); }
    else if (b.dataset.remove !== undefined) { b.closest('[data-item]').remove(); }
    else if (b.dataset.add) {
      const list = form.querySelector(`[data-array="${b.dataset.add}"]`);
      const row = document.getElementById(list.dataset.template).content.firstElementChild.cloneNode(true);
      list.append(row);
      wire(row);
      row.querySelector('input,select').focus();
    } else if (b.dataset.do) {
      const s = b.closest('.secret');
      s.dataset.state = { replace: 'new', remove: 'gone', undo: 'keep' }[b.dataset.do];
      if (b.dataset.do === 'undo') s.querySelector('input').value = '';
      if (b.dataset.do === 'replace') s.querySelector('input').focus();
    } else return;
    refresh();
  });
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.closest('.tagadd')) { e.preventDefault(); addTag(e.target.closest('.tags')); refresh(); }
  });
  const wire = (root) => {
    for (const sel of root.querySelectorAll('.record [data-key=to]')) {
      sel.addEventListener('change', () => {
        const m = sel.closest('.record').querySelector('[data-key=machine]');
        m.hidden = sel.value !== 'tailscale';
        m.required = sel.value === 'tailscale';
      });
    }
    for (const sel of root.querySelectorAll('.service [data-key=kind]')) {
      sel.addEventListener('change', () => { sel.closest('.service').querySelector('.insecure').hidden = sel.value !== 'url'; });
    }
    for (const sel of root.querySelectorAll('.webhook [data-key=kind]')) {
      sel.addEventListener('change', () => {
        const row = sel.closest('.webhook');
        row.querySelector('.t-one').hidden = sel.value === 'pushover';
        row.querySelector('.t-pushover').hidden = sel.value !== 'pushover';
        // A secret saved for another kind of webhook can't be kept: ask for the new address.
        const was = row.dataset.kind;
        for (const s of row.querySelectorAll('.secret')) {
          if (!JSON.parse(s.dataset.orig || 'null')?.set) continue;
          const keepable = s.closest('.t-pushover') ? was === 'pushover' : sel.value === was;
          s.dataset.state = keepable ? 'keep' : 'new';
        }
      });
    }
  };
  wire(form);
  for (const box of form.querySelectorAll('[data-present]')) {
    const sw = box.querySelector('[data-type=present]');
    const body = box.querySelector('.opt-body');
    const sync = () => {
      body.hidden = !sw.checked;
      for (const el of body.querySelectorAll('input,select,button')) el.disabled = !sw.checked;
    };
    sw.addEventListener('change', sync);
    sync();
  }
  if (form.dataset.readonly) {
    for (const el of form.querySelectorAll('input,select,button')) el.disabled = true;
  }
  form.addEventListener('input', refresh);
  form.addEventListener('change', refresh);
  form.addEventListener('submit', (e) => {
    for (const box of form.querySelectorAll('.tags')) if (box.querySelector('.tagadd input').value.trim()) addTag(box);
    if (!form.reportValidity()) { e.preventDefault(); return; }
    form.querySelector('textarea[name=yaml]').value = JSON.stringify(build());
    window.removeEventListener('beforeunload', warn);
  });
  const warn = (e) => { if (!bar.hidden) { e.preventDefault(); e.returnValue = ''; } };
  window.addEventListener('beforeunload', warn);
  refresh();
})();
"#;
