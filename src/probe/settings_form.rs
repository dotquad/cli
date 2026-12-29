//! The settings page as a form: every setting with its own control, in the same sections as
//! Settings in Dotquad Net. One script, allowed by its hash and nothing else, turns the form
//! back into the settings JSON, which goes through the same review and save as the YAML editor.

use serde_json::{Map, Value};
use std::fmt::Write;

use super::place::Place;
use super::server::{Reply, esc};
use super::shell::{self, Tab, icon};

/// Settings by top-level key, for the change bar and the review.
pub const SECTIONS: &[(&str, &str)] = &[
    ("name", "This probe"),
    ("services", "Services"),
    ("certificates", "Certificates"),
    ("domains", "Domains"),
    ("status_pages", "Providers"),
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
    ("webhooks", "Notifications"),
    ("key", "Access"),
    ("token", "Access"),
    ("page_login", "Access"),
    ("dashboard", "Access"),
    ("density", "This probe"),
    ("metrics", "Access"),
    ("mcp", "Access"),
    ("thresholds", "Thresholds"),
    ("retention", "History"),
    ("resources", "Machines"),
];

/// What the probe found for the form to offer: its machine's names and the tailnet's machines.
pub struct Found<'a> {
    pub names: &'a [super::naming::Found],
    pub machines: &'a [String],
    /// Devices seen on this network, for a name at a device's address: MAC and what it's called.
    pub devices: &'a [(String, String)],
    /// Where the probe runs: settings only for Docker are left out elsewhere.
    pub place: Place,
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
    let Found { names, machines, devices, place } = found;
    let f = Form { s: shown, file: current, env, devices, place };
    let mut b = shell::heading(
        "Settings",
        "Saved to <code>probe.yaml</code>. The probe restarts in place to use them.",
        &format!(
            r#"<a class="btn" href="/settings?view=yaml">{} Edit as YAML</a>{}"#,
            icon("yaml"),
            if writable {
                r#"<button type="submit" form="dq-form" class="btn primary" id="dq-review" disabled>Review changes</button>"#
            } else {
                ""
            }
        ),
    );
    if let Some(n) = note {
        let _ = write!(b, r#"<p class="banner warn" role="alert">{}</p>"#, esc(n));
    }
    if !writable {
        b.push_str(r#"<p class="banner warn">Settings are locked on this probe (<code>config_writes: false</code>), so this page only shows them.</p>"#);
    }
    b.push_str(r#"<noscript><p class="banner warn">This page needs JavaScript to save. Use <a href="/settings?view=yaml">Edit as YAML</a> instead.</p></noscript>"#);
    // id, title, its short name in the index, icon, body.
    let sections = [
        ("probe", "This probe", "This probe", f.probe(names)),
        ("services", "Services", "Services", f.services()),
        ("domains", "Certificates and domains", "Certificates and domains", f.domains()),
        ("ct", "Certificate Transparency", "Certificate Transparency", f.ct()),
        ("network", "Network checks", "Network checks", f.network()),
        ("integrations", "Integrations", "Integrations", f.integrations()),
        ("ddns", "Dynamic DNS", "Dynamic DNS", f.ddns()),
        ("webhooks", "Notifications", "Notifications", f.webhooks()),
        ("access", "Access", "Access", f.access()),
        ("machines", "Machines", "Machines", f.machines()),
        ("thresholds", "Thresholds", "Thresholds", f.thresholds()),
        ("history", "History kept on the probe", "History", f.history()),
    ];
    b.push_str(r#"<div class="set"><nav class="toc" aria-label="Sections">"#);
    for (id, _, short, _) in &sections {
        let _ = write!(
            b,
            r##"<a href="#s-{id}">{}{short}<span class="ch" aria-hidden="true"></span></a>"##,
            icon(id)
        );
    }
    let _ = write!(
        b,
        r##"<div class="sep"></div><a href="#s-locked">{}Only in probe.yaml</a><a href="/settings?view=yaml">{}Edit as YAML</a></nav>"##,
        icon("lock"),
        icon("yaml")
    );
    let _ = write!(
        b,
        r#"<form method="post" action="/settings" id="dq-form" class="sections" novalidate{}><input type="hidden" name="revision" value="{}"><input type="hidden" name="step" value="review"><input type="hidden" name="from" value="form"><textarea name="yaml" hidden></textarea>"#,
        if writable { "" } else { r#" data-readonly="1""# },
        esc(revision)
    );
    for (id, title, _, body) in &sections {
        let about = HELP.iter().find(|(k, _)| k == id).map(|(_, h)| *h).unwrap_or_default();
        let (button, callout) = if about.is_empty() {
            (String::new(), String::new())
        } else {
            (
                format!(
                    r#"<button type="button" class="about" aria-expanded="false" aria-controls="a-{id}" aria-label="About {}">{} About</button>"#,
                    title.to_lowercase(),
                    icon("info")
                ),
                format!(r#"<div class="callout" id="a-{id}">{about}</div>"#),
            )
        };
        let _ = write!(
            b,
            r#"<section id="s-{id}" class="card sec" data-section="{title}"><div class="head"><h2>{title}</h2>{button}</div>{callout}{body}</section>"#
        );
    }
    b.push_str(&f.locked());
    b.push_str(r#"<div class="changes" id="dq-bar" role="status" aria-live="polite"><span class="dot" aria-hidden="true"></span><div class="t"><span id="dq-count"></span><small id="dq-list"></small></div><div class="acts"><a class="btn ghost" href="/settings">Discard</a><button type="submit" class="btn primary">Review changes</button></div></div></form></div>"#);
    // The file as it is, for what changed. A data block, so it never runs.
    let data = serde_json::to_string(current).unwrap_or_default().replace("</", "<\\/");
    let _ = write!(b, r#"<script type="application/json" id="dq-current">{data}</script>"#);
    let names: Map<String, Value> =
        SECTIONS.iter().map(|(k, v)| ((*k).to_string(), Value::from(*v))).collect();
    let _ =
        write!(b, r#"<script type="application/json" id="dq-sections">{}</script>"#, Value::Object(names));
    let machines: String = machines.iter().map(|m| format!(r#"<option value="{}">"#, esc(m))).collect();
    let _ = write!(b, r#"<datalist id="dq-machines">{machines}</datalist>"#);
    b.push_str(&templates(devices));
    shell::page(200, "Settings", Tab::Settings, &b, Some(SCRIPT))
}

/// Help for each section, in plain words: what it does, and when you'd change it. Keep it in
/// step with the controls and with docs/probe.md.
const HELP: &[(&str, &str)] = &[
    (
        "probe",
        "<p><strong>Layout</strong> is how the probe's pages look, for everyone who opens them: <strong>Roomy</strong>, with big cards and the pages in the top bar, or <strong>Dense</strong>, with more on screen and the pages in a sidebar.</p><p>On the dashboard, click anything to open its details: what's wrong, what to do about it, and every reading the probe has.</p><p>The name shows at the top of the probe's pages, in Dotquad Net and when the app looks for probes on your network. Leave it empty and the probe uses the best name it can find for the machine it runs on: the host's name from Docker, then its name on Tailscale, then its own host name. Inside a container that last one is a random ID, so it's skipped.</p><p>For the host's name from Docker through a socket proxy, give the proxy <code>INFO=1</code> as well as <code>CONTAINERS=1</code>.</p>",
    ),
    (
        "services",
        "<p>Things on your network you want to know are working, such as a media server or the NAS's own page. The probe tries each one every minute and tells you when one stops answering.</p><p><strong>URL</strong> opens a web address, <strong>Port</strong> checks that something is listening (like <code>192.168.1.5:22</code>), and <strong>Ping</strong> checks that a device answers at all. If a page uses its own certificate, as many home apps do, tick <em>Accept a self-signed certificate</em>.</p>",
    ),
    (
        "domains",
        "<p><strong>Certificates:</strong> the probe warns you before a site's security certificate runs out, so it doesn't stop working by surprise.</p><p><strong>Domains:</strong> a daily check-up of a domain you own: its records, mail settings and security. Click the domain on the dashboard to see each problem and how to fix it.</p><p><strong>Providers:</strong> the probe reads the status pages of services you depend on, such as GitHub or Cloudflare, so you know when a problem is theirs and not yours.</p>",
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
        "<p>Connect the probe to things you already run, so their state shows up beside its own checks. Turn one on and fill in its address and password or key, then press <strong>Test</strong>: the probe tries it at once with what you've filled in, before you save, and says what it found or what went wrong. Passwords are kept on the probe only, and never shown again.</p><p><strong>Docker</strong> works best through a read-only socket proxy, so the probe can look at containers but not change them. Give the proxy <code>CONTAINERS=1</code>, and <code>INFO=1</code> for the host's name, processors and memory. With a paid key, the status page shows each container's CPU, memory and network as well.</p><p><strong>Plex and Jellyfin</strong> show whether the server is up, who's watching what, and whether each stream plays as it is or is <em>converted</em> on the fly, which works the server hard and is the usual reason playback stutters. Plex also shows whether people away from home can reach it, with an alert when that stops. On the same machine as the probe, the address is <code>http://127.0.0.1:32400</code> for Plex or <code>http://127.0.0.1:8096</code> for Jellyfin.</p><p>Plex needs its token: Plex's help article <em>Finding an authentication token / X-Plex-Token</em> shows where it is. Jellyfin needs an API key: in Jellyfin, open Dashboard › API Keys and add one for Dotquad.</p>",
    ),
    (
        "ddns",
        "<p>Keeps names you own in Cloudflare pointing at the right place, even when addresses change.</p><p><strong>This network's public address</strong> is your home's address on the internet, which your provider can change. Every device at home shares it, so a name like this reaches your router.</p><p><strong>A device on this network</strong> gives a device at home a name, such as <code>nas.example.com</code>, that points at its address on your network, so you never need to know it. When the router gives the device a new address, the probe moves the name too. Choose the device from the ones the probe has seen, or <strong>This probe's machine</strong> for the computer or NAS the probe runs on. Its name only works at home, and the device is followed by its hardware (MAC) address: a phone or laptop with a private Wi-Fi address keeps one per network, so pick it while it's connected here.</p><p><strong>A Tailscale machine</strong> gives one device its own name, such as <code>mini.example.com</code> for a Mac mini. It works from anywhere you're signed in to Tailscale, and nowhere else, so the device stays private. Turn on Tailscale under Integrations first.</p><p>A device that doesn't run Tailscale, such as a router, can still be reached from away through a machine on your home network that's a Tailscale <em>subnet router</em>. Give that device a normal name in Cloudflare with its home address.</p><p>Make each name once in Cloudflare first (any address will do), with the proxy off (the grey cloud) for Tailscale names and names at home. The token needs permission to edit DNS for that domain.</p>",
    ),
    (
        "webhooks",
        "<p>Where the probe sends alerts: a phone app like ntfy, Pushover or Gotify, a chat like Telegram, Discord, Slack or Microsoft Teams, Home Assistant, or any address that takes JSON. Add as many as you like, such as one Pushover for each person.</p><p><strong>Sends</strong> picks which events each one gets: every event, or only the ones you tick, grouped by topic. <em>Every event</em> also sends kinds added in later versions.</p><p><strong>Pushover:</strong> the token is your application's, from pushover.net; the user key is on your Pushover dashboard. <em>Problems</em> sets how loudly problems ring: <em>High</em> sounds even during quiet hours. Good news, like a service coming back, always rings normally. <em>Device</em> sends to one of your devices only.</p><p><strong>Telegram:</strong> make a bot with @BotFather for its token, send it a message, then give your chat's ID (a bot such as @userinfobot shows it).</p><p><strong>Microsoft Teams:</strong> in the channel, add the Workflows template <em>Post to a channel when a webhook request is received</em>, and give its address.</p><p><strong>Gotify:</strong> make an application under Apps for its token. <strong>Home Assistant:</strong> a long-lived access token from your profile's Security tab, and the notify action to send with, such as <code>mobile_app_iphone</code>; <code>notify</code> sends to every device.</p><p><strong>Send a test</strong> sends a test message there at once, with what you've filled in, before you save.</p><p>Addresses, tokens and keys are kept secret once saved.</p>",
    ),
    (
        "access",
        "<p>The <strong>Dotquad API key</strong> lets the probe use Dotquad's online checks. A paid plan also opens this page. When the probe runs in Dotquad Net on a Mac, Dotquad Pro opens it instead, with no key.</p><p>The <strong>token</strong> is the probe's master password: it opens this page and the probe's data for scripts. Keep it private. Each device you pair gets its own key, so you never need to share this one.</p><p><strong>Status page needs signing in</strong> puts the dashboard behind the sign-in page too. Settings and Devices always need it. To sign in, scan the code on the sign-in page with Dotquad Net and tap the number it shows, or type a pairing code or the token. On a phone or Mac with Dotquad Net, tap Open in Dotquad Net instead and confirm with Face ID. Each signed-in browser is listed under Devices, where you can sign it out.</p><p>To add someone who isn't here, <strong>invite them from Dotquad Net</strong>: Lab › People › Invite Someone. They join with the link, and you approve their device by name, with Face ID. The link alone lets no one in. Open and waiting invites are listed under Devices.</p>",
    ),
    (
        "machines",
        "<p>Each machine's processor, memory, disks, network and temperatures, every 10 seconds: the one the probe runs on, other machines that join it only to report, and Macs running Dotquad Net that send their own. They show on the Dashboard under <strong>Machines</strong>, and in Lab in Dotquad Net.</p><p><strong>Busiest apps</strong> lists the apps using the most processor and memory, with how much each reads from and writes to disk. In Docker the probe sees the host's apps only with <code>--pid host</code>. <strong>Who's signed in</strong> lists the people signed in, at the machine or remotely; in Docker it needs the host's <code>/var/run/utmp</code>, mounted read-only. Machines that report to this probe follow these settings too, less what each keeps to itself with <code>DOTQUAD_SHARE</code>, such as <code>-apps,-signed_in</code>. To change only what you see, use <strong>Show</strong> on the Dashboard's Machines card: it's kept in each browser.</p><p><strong>To add a machine that only reports,</strong> invite it from Dotquad Net with <em>Reports Only</em> access (Lab › People › Invite Someone), then run the probe there with the link: <code>DOTQUAD_JOIN=&lt;link&gt;</code> with Docker, or <code>dotquad probe report --join &lt;link&gt;</code>. It shows the same two words as Dotquad Net, and you approve it there.</p><p><strong>Also shown, each with its own switch:</strong> mains or battery and every battery's charge, including a UPS on USB and devices such as a mouse; each disk's speed and when it'll be full; each connection's speed, Wi‑Fi signal and errors; how long work waits for the processor, memory and disks; graphics cards; waiting updates and restarts; the ports other devices can reach, and the devices connected to them, with the service each uses; and how far the clock is off. On the probe's own machine, it says how many of its Docker containers are running.</p><p><strong>Machines that can't run the probe,</strong> such as a Windows PC or a Raspberry Pi with node-exporter, are read from their Prometheus exporter: add it under <em>Exporters</em>. A smartctl_exporter adds each disk's own health.</p><p>Alerts: processor or memory over 90% for 10 minutes, a disk over 90% full or filling fast, a disk failing, a sensor running hot, losing mains power, a low battery, a restart needed, a wrong clock, a new port open, and a machine that stops reporting.</p>",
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
    /// The file as it is, when `s` is coming back from the review.
    file: &'a Value,
    env: &'a Map<String, Value>,
    devices: &'a [(String, String)],
    place: Place,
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
        format!(r#"<div class="l"><b>{title}</b></div>"#)
    } else {
        format!(r#"<div class="l"><b>{title}</b><span>{help}</span></div>"#)
    }
}

fn field(title: &str, help: &str, ctl: &str) -> String {
    format!(r#"<div class="f">{}<div class="c">{ctl}</div></div>"#, label(title, help))
}

fn wide(title: &str, help: &str, ctl: &str) -> String {
    format!(r#"<div class="f wide">{}<div class="c">{ctl}</div></div>"#, label(title, help))
}

fn switch(attrs: &str, on: bool, title: &str) -> String {
    format!(
        r#"<span class="switch"><input type="checkbox" role="switch" {attrs}{} aria-label="{}"><span></span></span>"#,
        if on { " checked" } else { "" },
        esc(title)
    )
}

/// Set by the container, which wins over the file.
fn from_env(var: &str) -> String {
    format!(
        r#"<span class="badge">{} Set by the container</span> <span class="var">{}</span>"#,
        icon("lock"),
        esc(var)
    )
}

fn tags(attrs: &str, items: &Value, placeholder: &str, title: &str) -> String {
    let mut out = format!(r#"<div class="chips" {attrs}>"#);
    for item in items.as_array().into_iter().flatten() {
        let v = match item {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let _ = write!(
            out,
            r#"<span class="chip" data-v="{v}">{v}<button type="button" class="tx" aria-label="Remove {v}">×</button></span>"#,
            v = esc(&v)
        );
    }
    let _ = write!(
        out,
        r#"<span class="chip add"><input type="text" placeholder="{}" aria-label="Add to {}"><button type="button" aria-label="Add">{}</button></span></div>"#,
        esc(placeholder),
        esc(title),
        icon("plus")
    );
    out
}

/// A secret: "Set · ends in …" with Replace and Remove, or a box for a new one.
fn secret(attrs: &str, value: &Value, env: Option<&str>, title: &str) -> String {
    if let Some(var) = env {
        return from_env(var);
    }
    let orig = serde_json::to_string(value).unwrap_or_else(|_| "null".into());
    let set = value.get("set").and_then(Value::as_bool) == Some(true);
    let hint = value.get("hint").and_then(Value::as_str).unwrap_or("");
    // A value typed before the review comes back as text, to keep.
    let typed = value.as_str().unwrap_or("");
    let state = if set { "keep" } else { "new" };
    format!(
        r#"<div class="secret" {attrs} data-type="secret" data-orig="{orig}" data-state="{state}">
<span class="s-keep"><span class="set">{lock}{hint}</span><button type="button" class="btn sm" data-do="replace">Replace</button><button type="button" class="btn sm danger" data-do="remove">Remove</button></span>
<span class="s-new"><input type="password" autocomplete="off" aria-label="{title}" value="{typed}" placeholder="{ph}">{undo}</span>
<span class="s-gone"><span class="set">Removed when you save</span><button type="button" class="btn sm" data-do="undo">Undo</button></span></div>"#,
        orig = esc(&orig),
        lock = icon("lock"),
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
            r#"<button type="button" class="btn sm ghost" data-do="undo">Keep the old one</button>"#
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
        r#"<span class="unit"><input type="number" {attrs} data-scale="{scale}" step="{step}" min="0" value="{}" aria-label="{}"><span>{unit}</span></span>"#,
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
    /// `help`, and what it takes in Docker when the probe runs there.
    fn with_docker(&self, help: &str, docker: &str) -> String {
        if self.place == Place::Docker {
            format!("{help} {docker}").trim().to_string()
        } else {
            help.to_string()
        }
    }

    /// Whether a setting only for Docker shows: in Docker, or when it has a value. The probe
    /// can't tell every kind of container, and a value in use is never hidden.
    fn docker_only(&self, path: &str) -> bool {
        let set = |v: &Value| at(v, path).as_str().is_some_and(|s| !s.trim().is_empty());
        self.place == Place::Docker || set(self.s) || set(self.file)
    }

    fn env(&self, path: &str) -> Option<&str> {
        self.env.get(path).and_then(Value::as_str)
    }

    fn toggle(&self, title: &str, help: &str, path: &str, default: bool) -> String {
        let on = at(self.s, path).as_bool().unwrap_or(default);
        let attrs = format!(r#"data-path="{path}" data-type="bool""#);
        match self.env(path) {
            Some(var) => format!(
                r#"<div class="f off">{}<div class="c">{}</div></div>"#,
                label(title, help),
                from_env(var)
            ),
            None => field(title, help, &switch(&attrs, on, title)),
        }
    }

    fn list(&self, title: &str, help: &str, path: &str, placeholder: &str, numbers: bool) -> String {
        let kind = if numbers { "numlist" } else { "list" };
        field(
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
        let help = "Shown in the top bar, the tab and Dotquad Net.";
        let mut b = if let Some(var) = self.env("name") {
            format!(
                r#"<div class="f off">{}<div class="c">{} <span class="mono small">{}</span></div></div>"#,
                label("Name", help),
                from_env(var),
                esc(at(self.s, "name").as_str().unwrap_or(""))
            )
        } else {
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
            b
        };
        if !names.is_empty() && self.env("name").is_none() {
            let list: String = names
                .iter()
                .map(|f| format!(r#"<span class="badge" title="{}">{}</span>"#, esc(f.from), esc(&f.name)))
                .collect();
            b += &field("Names it found", "Used when the name is empty, in this order.", &list);
        }
        let dense = at(self.s, "density").as_str() == Some("dense");
        let option = |value: &str, title: &str, on: bool| {
            format!(
                r#"<label><input type="radio" name="dq-density" value="{value}"{}>{title}</label>"#,
                if on { " checked" } else { "" }
            )
        };
        b += &field(
            "Layout",
            "How these pages look, for everyone who opens them.",
            &format!(
                r#"<div class="seg pick" role="radiogroup" aria-label="Layout" data-path="density" data-type="choice">{}{}</div>"#,
                option("roomy", "Roomy", !dense),
                option("dense", "Dense", dense)
            ),
        );
        b
    }

    fn services(&self) -> String {
        let mut b = String::from(
            r#"<p class="desc">Each is checked every minute: a web page that loads, a port that accepts a connection, or a device that answers a ping.</p><div class="list" data-array="services" data-template="dq-service">"#,
        );
        for (i, s) in self.s["services"].as_array().into_iter().flatten().enumerate() {
            b.push_str(&service_row(Some(i), s));
        }
        let _ = write!(
            b,
            r#"</div><button type="button" class="add" data-add="services">{} Add a service</button>"#,
            icon("plus")
        );
        b
    }

    fn domains(&self) -> String {
        self.list("Certificates", "Warned before they expire. A host, or host:port.", "certificates", "example.com", false)
            + &self.list("Domains", "A daily report card. Needs the Dotquad API key.", "domains", "example.com", false)
            + &self.list(
                "Providers",
                &format!(
                    "Their status pages, so you know when a problem is theirs: {}. For one AWS region, add it: aws:us-east-1. Any other Statuspage works by its https:// address.",
                    super::providers::names()
                ),
                "status_pages",
                "github",
                false,
            )
    }

    fn ct(&self) -> String {
        String::from(
            r#"<p class="desc">A certificate for a watched domain from an issuer not listed raises an event. Leave the issuers empty to accept any.</p>"#,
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
        let what = path.rsplit('.').next().unwrap_or(path);
        format!(
            r#"<div class="opt" data-present="{path}"><div class="f">{}<div class="c">{}</div></div><div class="opt-body"{}>{body}{}</div></div>"#,
            label(title, help),
            switch(r#"data-type="present""#, on, title),
            if on { "" } else { " hidden" },
            test_row(what, title),
        )
    }

    fn integrations(&self) -> String {
        let i = "integrations";
        let mut b = String::from(r#"<div class="opts"><div class="opt">"#);
        b += &self.toggle(
            "Tailscale",
            &self.with_docker("", "Needs its socket mounted into the container."),
            "integrations.tailscale",
            false,
        );
        b += &test_row("tailscale", "Tailscale").replacen(
            r#"<div class="test-row">"#,
            r#"<div class="test-row" data-when="integrations.tailscale">"#,
            1,
        );
        b += "</div>";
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
        // Dotquad Net's sandbox can't open the socket, so only an address works there. The probe
        // fills in the default socket, which isn't one somebody chose.
        let socket = "integrations.docker.socket";
        let chosen = |v: &Value| at(v, socket).as_str().is_some_and(|s| s != "/var/run/docker.sock");
        let with_socket = self.place != Place::Net || chosen(self.s) || chosen(self.file);
        let mut docker = self.text(
            "Docker API address",
            if with_socket {
                "Used instead of the socket when set."
            } else {
                "Empty looks for the helper on this computer. Fill it in only for a proxy of your own."
            },
            "integrations.docker.url",
            "http://127.0.0.1:2375",
            false,
        );
        if self.place == Place::Net {
            docker = format!(
                r#"<p class="desc">Paste this into Terminal once, on the computer this probe runs on. It runs a small helper in Docker that lets the probe see your containers but not change them. Other apps on that computer could read container details through it too, passwords in environment variables included.</p><pre class="snippet">{}</pre>{docker}"#,
                esc(super::docker::HELPER_COMMAND)
            );
        }
        if with_socket {
            docker += &self.text(
                "Socket",
                "Empty uses <code>/var/run/docker.sock</code>.",
                socket,
                "/var/run/docker.sock",
                false,
            );
        }
        b += &self.optional(
            "Docker",
            "Containers going down and up. A read-only socket proxy is safest.",
            &format!("{i}.docker"),
            &docker,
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
        b += &self.optional(
            "Plex",
            "Whether it's up, who's watching, and whether it can be reached away from home.",
            &format!("{i}.plex"),
            &(self.text("Address", "", "integrations.plex.url", "http://127.0.0.1:32400", true)
                + &self.secret("Token", "Plex's X-Plex-Token.", "integrations.plex.token")),
        );
        b += &self.optional(
            "Jellyfin",
            "Whether it's up, who's watching, and updates.",
            &format!("{i}.jellyfin"),
            &(self.text("Address", "", "integrations.jellyfin.url", "http://127.0.0.1:8096", true)
                + &self.secret("API key", "From Dashboard › API Keys.", "integrations.jellyfin.api_key")),
        );
        b + "</div>"
    }

    fn ddns(&self) -> String {
        let on = !self.s["ddns"].is_null();
        let ipv6 = at(self.s, "ddns.cloudflare.ipv6").as_bool().unwrap_or(true);
        format!(
            r#"<div class="opts"><div class="opt" data-present="ddns"><div class="f">{}<div class="c">{}</div></div><div class="opt-body"{}>{}{}{}</div></div></div>"#,
            label("Keep Cloudflare records current", "When the public address changes."),
            switch(r#"data-type="present""#, on, "Keep Cloudflare records current"),
            if on { "" } else { " hidden" },
            wide(
                "Names",
                "Each points at this network's public address, at a machine on your tailnet, or at a device's address at home, which it follows when the router gives the device a new one. Create each once in Cloudflare: the probe only updates names that exist.",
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
            r#"<div class="list" data-array="ddns.cloudflare.records" data-builder="record" data-template="dq-record">"#,
        );
        for (i, r) in at(self.s, "ddns.cloudflare.records").as_array().into_iter().flatten().enumerate() {
            b.push_str(&record_row(Some(i), r, self.devices));
        }
        let _ = write!(
            b,
            r#"</div><button type="button" class="add" data-add="ddns.cloudflare.records">{} Add a name</button>"#,
            icon("plus")
        );
        b
    }

    fn webhooks(&self) -> String {
        let mut b = String::from(
            r#"<p class="desc">Each one sends every event, or only the ones you pick. Addresses, tokens and keys are secrets: they're never shown again once saved.</p><div class="list" data-array="webhooks" data-template="dq-webhook">"#,
        );
        for (i, w) in self.s["webhooks"].as_array().into_iter().flatten().enumerate() {
            b.push_str(&webhook_row(Some(i), w));
        }
        let _ = write!(
            b,
            r#"</div><button type="button" class="add" data-add="webhooks">{} Add a notification</button>"#,
            icon("plus")
        );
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
            + &self.toggle(
                "AI apps can read this probe",
                "Claude and others can ask what's down, through MCP. Read only. Give each app a key under Devices.",
                "mcp",
                false,
            )
    }

    fn thresholds(&self) -> String {
        let t = |k: &str| format!("thresholds.{k}");
        self.num(
            "Slower than usual by",
            "Usual is the middle of the last 24 hours.",
            &t("latency_factor"),
            "×",
        ) + &self.num(
            "And by at least",
            "So a router that usually takes 2 ms doesn't alert at 7 ms.",
            &t("latency_floor_ms"),
            "ms",
        ) + &field(
            "Data lost, over",
            "The share that never arrives.",
            &number(
                r#"data-path="thresholds.loss" data-type="number""#,
                at(self.s, "thresholds.loss"),
                "%",
                100.0,
                "any",
                "Data lost, over",
            ),
        ) + &self.num("Minutes in a row before an alert", "", &t("minutes"), "minutes")
            + &self.list(
                "Certificate warnings",
                "Days before a certificate expires.",
                &t("cert_days"),
                "7",
                true,
            )
            + &self.num("A service is down after", "", &t("service_failures"), "failed checks")
    }

    fn machines(&self) -> String {
        let host_files = if self.docker_only("resources.host_root") {
            self.text(
                "Host's files",
                "Where the host's <code>/</code> is mounted in the container. Empty uses <code>/host</code>.",
                "resources.host_root",
                "/host",
                false,
            )
        } else {
            String::new()
        };
        self.num(
            "Busiest apps",
            "How many to list by processor, and by memory, for each machine. 0 lists none; at most 25.",
            "resources.top_apps",
            "apps",
        ) + &self.toggle(
            "Who's signed in",
            "List the people signed in to each machine, and where from.",
            "resources.signed_in",
            true,
        ) + &self.toggle(
            "Power and batteries",
            "Mains or battery, and each battery's charge: the machine's own, a UPS on USB, and devices such as a mouse.",
            "resources.power",
            true,
        ) + &self.num(
            "Battery low at",
            "A warning when a battery falls this low and isn't charging. 0 for none.",
            "resources.battery_low",
            "%",
        ) + &self.toggle(
            "Disk speed",
            "How fast each disk reads and writes, and how busy it is.",
            "resources.disk_io",
            true,
        ) + &self.num(
            "Disk filling",
            "A warning when a disk will be full within this many days, at the last day's pace. 0 for none.",
            "resources.filling_days",
            "days",
        ) + &self.toggle(
            "Network health",
            "Each connection's speed, Wi‑Fi signal, errors and dropped packets.",
            "resources.network_health",
            true,
        ) + &self.toggle(
            "Waiting",
            "How long work waits for the processor, memory and disks: the best sign a machine feels slow.",
            "resources.strain",
            true,
        ) + &self.toggle(
            "Graphics cards",
            &self.with_docker(
                "Each card's load, memory and temperature.",
                "NVIDIA cards need <code>--gpus all</code>; AMD cards are read from the system.",
            ),
            "resources.gpu",
            true,
        ) + &self.toggle(
            "Updates and restarts",
            &self.with_docker(
                "Waiting updates, and a warning when the machine needs a restart.",
                "Needs the host's files: add <code>-v /:/host:ro</code> to the container.",
            ),
            "resources.updates",
            true,
        ) + &host_files + &self.toggle(
            "Listening ports",
            &self.with_docker("The ports other devices on the network can reach.", "Needs host networking."),
            "resources.listening",
            true,
        ) + &self.toggle(
            "Connected devices",
            &self.with_docker("The devices connected to each machine, and the service each uses, such as file sharing. On Linux and macOS.", "Needs host networking."),
            "resources.connected",
            true,
        ) + &self.toggle(
            "New port alerts",
            "An event when something new starts listening to the network.",
            "resources.new_port_alerts",
            true,
        ) + &self.toggle(
            "Clock check",
            "Compares the clock with a time server every 10 minutes. A wrong clock breaks sign-ins and certificates.",
            "resources.clock",
            true,
        ) + &self.text(
            "Time server",
            "Empty uses pool.ntp.org.",
            "resources.clock_server",
            "pool.ntp.org",
            false,
        ) + &self.num(
            "Clock off by",
            "A warning when the clock is further off than this.",
            "resources.clock_max_ms",
            "ms",
        ) + &self.exporters()
    }

    fn exporters(&self) -> String {
        let mut b = String::from(
            r#"<h3 class="sub">Exporters</h3><p class="desc">Machines that can't run the probe, read every 30 seconds from their Prometheus exporter: node-exporter (port 9100), windows_exporter (9182) or smartctl_exporter (9633) for disks' health. Give a smartctl_exporter the machine it belongs to, such as <code>probe</code> for this one, to add its disks there.</p><div class="list" data-array="resources.exporters" data-template="dq-exporter">"#,
        );
        for (i, e) in self.s["resources"]["exporters"].as_array().into_iter().flatten().enumerate() {
            b.push_str(&exporter_row(Some(i), e));
        }
        let _ = write!(
            b,
            r#"</div><button type="button" class="add" data-add="resources.exporters">{} Add an exporter</button>"#,
            icon("plus")
        );
        b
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
                r#"<div class="f off">{}<div class="c"><code>{}</code></div></div>"#,
                label(title, ""),
                esc(&show(k))
            )
        };
        format!(
            r#"<section id="s-locked" class="card sec"><div class="head"><h2>Only in probe.yaml</h2><span class="badge">{lock} Locked</span></div><p class="desc">A wrong port would stop the probe starting, with no way to fix it from here, so these change only in the file.</p>{}{}{}{}</section>"#,
            row("Status page address", "listen"),
            row("HTTPS address", "https_listen"),
            row("Bonjour", "bonjour"),
            row("Changes from Dotquad Net and this page", "config_writes"),
            lock = icon("lock"),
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
        r#"<div class="li service" data-item{orig}><input type="text" data-key="name" required value="{name}" placeholder="Jellyfin" aria-label="Name"><select data-key="kind" aria-label="Check by">{u}{t}{p}</select><input type="text" data-key="target" required value="{target}" placeholder="http://192.168.1.2:8096/health" aria-label="Address"><label class="opt-in insecure" title="Accept a self-signed certificate"{hide}><span class="switch sm"><input type="checkbox" data-key="insecure"{checked}><span></span></span>Self-signed</label><button type="button" class="icon-btn" data-remove aria-label="Remove this service">{x}</button></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        name = esc(s["name"].as_str().unwrap_or("")),
        target = esc(s[kind].as_str().unwrap_or("")),
        u = option("url", "URL"),
        t = option("tcp", "Port"),
        p = option("ping", "Ping"),
        hide = if kind == "url" { "" } else { " hidden" },
        checked = if insecure { " checked" } else { "" },
        x = icon("x"),
    )
}

fn exporter_row(index: Option<usize>, e: &Value) -> String {
    format!(
        r#"<div class="li service" data-item{orig}><input type="text" data-key="name" required value="{name}" placeholder="Gaming PC" aria-label="Name"><input type="text" data-key="machine" value="{machine}" placeholder="Its own machine" aria-label="Add to machine" title="Add its disks' health to this machine instead, such as probe"><input type="text" data-key="url" required value="{url}" placeholder="http://192.168.1.20:9100/metrics" aria-label="Metrics address"><span></span><button type="button" class="icon-btn" data-remove aria-label="Remove this exporter">{x}</button></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        name = esc(e["name"].as_str().unwrap_or("")),
        machine = esc(e["machine"].as_str().unwrap_or("")),
        url = esc(e["url"].as_str().unwrap_or("")),
        x = icon("x"),
    )
}

/// One name: at the public address, following a Tailscale machine, or following a device on
/// this network. `devices` are the ones the probe has seen, to choose from.
fn record_row(index: Option<usize>, r: &Value, devices: &[(String, String)]) -> String {
    let (name, machine, local) = match r {
        Value::String(n) => (n.as_str(), None, None),
        v => (v["name"].as_str().unwrap_or(""), v["tailscale"].as_str(), v["lan"].as_str()),
    };
    let option = |k: &str, label: &str, on: bool| {
        format!(r#"<option value="{k}"{}>{}</option>"#, if on { " selected" } else { "" }, esc(label))
    };
    // The probe's own machine first, then what it's seen, then the one set if it's gone quiet.
    let chosen = local.map(|l| super::lan::normalize_mac(l).unwrap_or_else(|| l.trim().to_string()));
    let mut list =
        option(super::config::THIS_PROBE, "This probe's machine", chosen.as_deref() == Some("probe"));
    for (mac, called) in devices {
        list += &option(mac, called, chosen.as_deref() == Some(mac.as_str()));
    }
    if let Some(c) = chosen.as_deref().filter(|c| *c != "probe" && !devices.iter().any(|(m, _)| m == c)) {
        list += &option(c, &format!("{c} (not seen lately)"), true);
    }
    format!(
        r#"<div class="li record" data-item{orig}><input type="text" data-key="name" required value="{name}" placeholder="nas.example.com" aria-label="Name"><select data-key="to" aria-label="Points at">{public}{ts}{lan}</select><input type="text" data-key="machine" list="dq-machines" value="{machine}" placeholder="Tailscale machine" aria-label="Tailscale machine"{hide_ts}><select data-key="device" aria-label="Device on this network"{hide_lan}>{list}</select><button type="button" class="icon-btn" data-remove aria-label="Remove this name">{x}</button></div>"#,
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        name = esc(name),
        public = option("public", "The public address", machine.is_none() && local.is_none()),
        ts = option("tailscale", "A Tailscale machine", machine.is_some()),
        lan = option("lan", "A device on this network", local.is_some()),
        machine = esc(machine.unwrap_or("")),
        hide_ts = if machine.is_some() { " required" } else { " hidden" },
        hide_lan = if local.is_some() { "" } else { " hidden" },
        x = icon("x"),
    )
}

const HOOK_KINDS: &[(&str, &str)] = &[
    ("ntfy", "ntfy"),
    ("pushover", "Pushover"),
    ("telegram", "Telegram"),
    ("discord", "Discord"),
    ("slack", "Slack"),
    ("teams", "Microsoft Teams"),
    ("gotify", "Gotify"),
    ("home_assistant", "Home Assistant"),
    ("json", "Any address (JSON)"),
];

/// The kinds that are one secret address.
const ONE_ADDRESS: &[&str] = &["ntfy", "discord", "slack", "teams", "json"];

fn plain(key: &str, value: &Value, placeholder: &str, title: &str) -> String {
    format!(
        r#"<input type="text" data-key="{key}" value="{}" placeholder="{}" aria-label="{}">"#,
        esc(value.as_str().unwrap_or("")),
        esc(placeholder),
        esc(title)
    )
}

fn webhook_row(index: Option<usize>, w: &Value) -> String {
    let kind = HOOK_KINDS.iter().map(|(k, _)| *k).find(|k| !w[*k].is_null()).unwrap_or("ntfy");
    let one = ONE_ADDRESS.contains(&kind);
    let options: String = HOOK_KINDS
        .iter()
        .map(|(k, label)| {
            format!(r#"<option value="{k}"{}>{label}</option>"#, if *k == kind { " selected" } else { "" })
        })
        .collect();
    let panel = |k: &str, body: String| {
        let shown = if k == "one" { one } else { k == kind };
        format!(r#"<div class="t-panel" data-for="{k}"{}>{body}</div>"#, if shown { "" } else { " hidden" })
    };
    // A div, not a label: a label would press the first button inside, such as Replace.
    let pair =
        |t: &str, field: String| format!(r#"<div class="labeled"><span class="lbl">{t}</span>{field}</div>"#);
    let (po, tg, go, ha) = (&w["pushover"], &w["telegram"], &w["gotify"], &w["home_assistant"]);
    let priority = po["priority"].as_i64();
    let prio: String = [("", "Normal"), ("-1", "Quiet"), ("1", "High, even in quiet hours")]
        .iter()
        .map(|(v, t)| {
            let sel = match priority {
                None | Some(0) => v.is_empty(),
                Some(p) => *v == p.to_string(),
            };
            format!(r#"<option value="{v}"{}>{t}</option>"#, if sel { " selected" } else { "" })
        })
        .collect();
    let sound = po["sound"].as_str().unwrap_or("");
    let sounds: String = std::iter::once(("", "Pushover's own".to_string()))
        .chain(super::config::PUSHOVER_SOUNDS.iter().map(|s| (*s, sound_name(s))))
        .map(|(v, t)| {
            format!(
                r#"<option value="{v}"{}>{}</option>"#,
                if v == sound { " selected" } else { "" },
                esc(&t)
            )
        })
        .collect();
    let targets = panel(
        "one",
        secret(r#"data-key="target""#, if one { &w[kind] } else { &Value::Null }, None, "Address"),
    ) + &panel(
        "pushover",
        pair("Token", secret(r#"data-key="token""#, &po["token"], None, "Pushover app token"))
            + &pair("User", secret(r#"data-key="user""#, &po["user"], None, "Pushover user key"))
            + &pair(
                "Problems",
                format!(r#"<select data-key="priority" aria-label="Priority for problems">{prio}</select>"#),
            )
            + &pair("Sound", format!(r#"<select data-key="sound" aria-label="Sound">{sounds}</select>"#))
            + &pair("Device", plain("device", &po["device"], "Every device", "Only this device")),
    ) + &panel(
        "telegram",
        pair("Bot token", secret(r#"data-key="token""#, &tg["token"], None, "Telegram bot token"))
            + &pair("Chat ID", plain("chat", &tg["chat"], "123456789", "Chat ID")),
    ) + &panel(
        "gotify",
        pair("Address", plain("url", &go["url"], "http://192.168.1.2:8080", "Gotify address"))
            + &pair("App token", secret(r#"data-key="token""#, &go["token"], None, "Gotify app token")),
    ) + &panel(
        "home_assistant",
        pair(
            "Address",
            plain("url", &ha["url"], "http://homeassistant.local:8123", "Home Assistant address"),
        ) + &pair("Token", secret(r#"data-key="token""#, &ha["token"], None, "Home Assistant token"))
            + &pair(
                "Send with",
                plain("notify", &ha["notify"], "notify", "Notify action, such as mobile_app_iphone"),
            ),
    );
    format!(
        r#"<div class="li webhook" data-item{orig} data-kind="{kind}"><select data-key="kind" aria-label="Send to">{options}</select>
<div class="targets">{targets}</div>
<button type="button" class="icon-btn" data-remove aria-label="Remove this notification">{x}</button>
<div class="hook-foot">{events}<div class="test-row"><button type="button" class="btn sm" data-test="webhook">{send} Send a test</button><span class="test-out" role="status" aria-live="polite"></span></div></div></div>"#,
        send = icon("refresh"),
        orig = index.map(|i| format!(r#" data-orig="{i}""#)).unwrap_or_default(),
        events = events_picker(&w["events"]),
        x = icon("x"),
    )
}

/// A Test button and the place for its answer.
fn test_row(what: &str, title: &str) -> String {
    format!(
        r#"<div class="test-row"><button type="button" class="btn sm" data-test="{what}">{} Test</button><span class="test-out" role="status" aria-live="polite"></span><span class="sr">Tests {} with what's filled in here, without saving.</span></div>"#,
        icon("refresh"),
        esc(title)
    )
}

/// A Pushover sound's name, as Pushover's app shows it.
fn sound_name(s: &str) -> String {
    match s {
        "cashregister" => "Cash register".into(),
        "pianobar" => "Piano bar".into(),
        "spacealarm" => "Space alarm".into(),
        "updown" => "Up down".into(),
        "persistent" => "Persistent (long)".into(),
        "echo" => "Pushover echo (long)".into(),
        "climb" => "Climb (long)".into(),
        "alien" => "Alien alarm (long)".into(),
        "vibrate" => "Vibrate only".into(),
        "none" => "Silent".into(),
        _ => s[..1].to_uppercase() + &s[1..],
    }
}

/// Which events a notification sends, as a dropdown of checkboxes by topic. None ticked in
/// `probe.yaml` means every event, new ones included.
fn events_picker(chosen: &Value) -> String {
    let chosen: Vec<&str> = chosen.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let every = chosen.is_empty();
    let mut groups = String::new();
    for (topic, kinds) in super::events::GROUPS {
        let boxes: String = kinds
            .iter()
            .map(|k| {
                format!(
                    r#"<label><input type="checkbox" value="{k}"{}> {}</label>"#,
                    if every || chosen.contains(k) { " checked" } else { "" },
                    esc(super::events::title_for(k))
                )
            })
            .collect();
        let _ = write!(
            groups,
            r#"<fieldset><legend><label><input type="checkbox" data-ev-group> {}</label></legend>{boxes}</fieldset>"#,
            esc(topic)
        );
    }
    let summary = if every { "Every event".to_string() } else { format!("{} events", chosen.len()) };
    format!(
        r#"<details class="evpick" data-key="events"><summary><span class="lbl">Sends</span><span class="ev-sum">{summary}</span></summary><div class="ev-menu"><label class="ev-all"><input type="checkbox" data-ev-all{}> Every event, and new ones as they're added</label><div class="ev-groups">{groups}</div></div></details>"#,
        if every { " checked" } else { "" },
    )
}

/// New rows, cloned by the script.
fn templates(devices: &[(String, String)]) -> String {
    format!(
        r#"<template id="dq-service">{}</template><template id="dq-webhook">{}</template><template id="dq-record">{}</template><template id="dq-exporter">{}</template>"#,
        service_row(None, &Value::Null),
        webhook_row(None, &Value::Null),
        record_row(None, &Value::Null, devices),
        exporter_row(None, &Value::Null)
    )
}

/// Builds the settings from the form, shows what changed, and sends them for review.
pub const SCRIPT: &str = r##"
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
  const tagValues = (el, numbers) => [...el.querySelectorAll('.chip[data-v]')].map((t) => (numbers ? Number(t.dataset.v) : t.dataset.v));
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
      case 'choice': { const c = el.querySelector('input:checked'); return c ? c.value : SKIP; }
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
  const HOOKS = ['ntfy', 'discord', 'slack', 'pushover', 'telegram', 'teams', 'gotify', 'home_assistant', 'json'];
  const ONE = ['ntfy', 'discord', 'slack', 'teams', 'json'];
  const panelOf = (row, kind) => row.querySelector(`.t-panel[data-for="${ONE.includes(kind) ? 'one' : kind}"]`);
  // Every event, or the ticked ones.
  const evValues = (pick) => pick.querySelector('[data-ev-all]').checked ? [] : [...pick.querySelectorAll('.ev-groups fieldset > label input:checked')].map((c) => c.value);
  const webhook = (row, orig) => {
    const o = orig ? copy(orig) : {};
    const kind = row.querySelector('[data-key=kind]').value;
    const was = row.dataset.kind;
    const p = panelOf(row, kind);
    const sec = (key) => secretValue(p.querySelector(`[data-key=${key}]`), was === kind) ?? '';
    const txt = (key) => p.querySelector(`[data-key=${key}]`).value.trim();
    const before = orig && orig[kind];
    for (const k of HOOKS) o[k] = null;
    if (kind === 'pushover') {
      o.pushover = { token: sec('token'), user: sec('user') };
      if (txt('device')) o.pushover.device = txt('device');
      const pr = p.querySelector('[data-key=priority]').value;
      if (pr !== '') o.pushover.priority = Number(pr);
      else if (before && before.priority === 0) o.pushover.priority = 0;
      const snd = p.querySelector('[data-key=sound]').value;
      if (snd) o.pushover.sound = snd;
    } else if (kind === 'telegram') {
      o.telegram = { token: sec('token'), chat: txt('chat') };
    } else if (kind === 'gotify') {
      o.gotify = { url: txt('url'), token: sec('token') };
    } else if (kind === 'home_assistant') {
      o.home_assistant = { url: txt('url'), token: sec('token'), notify: txt('notify') || 'notify' };
    } else {
      o[kind] = secretValue(p.querySelector('[data-key=target]'), was === kind) ?? '';
    }
    o.events = evValues(row.querySelector('.evpick'));
    return o;
  };
  const record = (row) => {
    const name = row.querySelector('[data-key=name]').value.trim();
    const to = row.querySelector('[data-key=to]').value;
    if (to === 'tailscale') return { name, tailscale: row.querySelector('[data-key=machine]').value.trim() };
    if (to === 'lan') return { name, lan: row.querySelector('[data-key=device]').value };
    return name;
  };
  const exporter = (row) => {
    const v = (k) => row.querySelector(`[data-key=${k}]`).value.trim();
    const o = { name: v('name'), url: v('url') };
    if (v('machine')) o.machine = v('machine');
    return o;
  };
  const builders = { services: service, webhooks: webhook, record, 'resources.exporters': exporter };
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

  // Settings are the same whatever order their keys come in.
  const canon = (v) => JSON.stringify(v ?? null, (k, x) => (x && typeof x === 'object' && !Array.isArray(x)
    ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x));
  const same = (a, b) => canon(a) === canon(b);
  const bar = document.getElementById('dq-bar');
  const refresh = () => {
    const next = build();
    const changed = Object.keys(next).filter((k) => !same(next[k], current[k]));
    for (const section of form.querySelectorAll('section[data-section]')) {
      const link = document.querySelector(`.toc a[href="#${section.id}"]`);
      const mine = [...section.querySelectorAll('[data-path],[data-array],[data-present]')]
        .map((el) => (el.dataset.path || el.dataset.array || el.dataset.present).split('.')[0]);
      if (link) link.classList.toggle('changed', changed.some((k) => mine.includes(k)));
    }
    for (const el of form.querySelectorAll('.f')) {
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
    const show = names.length > 0 && !form.dataset.readonly;
    bar.classList.toggle('on', show);
    const top = document.getElementById('dq-review');
    if (top) top.disabled = !show;
    document.getElementById('dq-count').textContent =
      names.length === 1 ? '1 section changed' : `${names.length} sections changed`;
    document.getElementById('dq-list').textContent = names.join(', ');
    return names.length;
  };

  const addTag = (box) => {
    const input = box.querySelector('.chip.add input');
    for (const v of input.value.split(/[\s,]+/).filter(Boolean)) {
      if (box.dataset.type === 'numlist' && Number.isNaN(Number(v))) continue;
      if ([...box.querySelectorAll('.chip[data-v]')].some((t) => t.dataset.v === v)) continue;
      const tag = document.createElement('span');
      tag.className = 'chip';
      tag.dataset.v = v;
      tag.textContent = v;
      const x = document.createElement('button');
      x.type = 'button'; x.className = 'tx'; x.textContent = '×'; x.setAttribute('aria-label', `Remove ${v}`);
      tag.append(x);
      box.querySelector('.chip.add').before(tag);
    }
    input.value = '';
  };

  for (const list of form.querySelectorAll('.chips[data-list]')) {
    list.querySelector('.chip.add input').setAttribute('list', list.dataset.list);
  }
  form.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.classList.contains('about')) {
      const open = b.closest('.sec').classList.toggle('open');
      b.setAttribute('aria-expanded', String(open));
      return;
    }
    if (b.classList.contains('tx')) { b.closest('.chip').remove(); }
    else if (b.closest('.chip.add')) { addTag(b.closest('.chips')); }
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
  // A Test button that only means something while its switch is on.
  for (const t of form.querySelectorAll('[data-when]')) {
    const sw = form.querySelector(`[data-path="${t.dataset.when}"]`);
    const show = () => { t.hidden = !sw.checked; };
    sw.addEventListener('change', show);
    show();
  }
  // Test: reads an integration, or sends a notification, with what's filled in, before saving.
  form.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-test]');
    if (!b || b.disabled) return;
    const what = b.dataset.test;
    const out = b.parentElement.querySelector('.test-out');
    let value;
    if (what === 'webhook') {
      const row = b.closest('[data-item]');
      const list = row.closest('[data-array]');
      value = webhook(row, origOf(list, row));
    } else {
      value = get(build(), `integrations.${what}`);
    }
    const label = b.innerHTML;
    b.disabled = true;
    b.textContent = what === 'webhook' ? 'Sending…' : 'Testing…';
    out.className = 'test-out';
    out.textContent = '';
    try {
      const res = await fetch('/settings/test', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ what, value }),
      });
      const r = await res.json().catch(() => ({ ok: false, message: `The probe answered ${res.status}.` }));
      out.className = 'test-out ' + (r.ok ? 'ok' : 'bad');
      out.textContent = r.message;
    } catch {
      out.className = 'test-out bad';
      out.textContent = "Couldn't reach the probe. Check it's running, then try again.";
    } finally {
      b.disabled = !!form.dataset.readonly;
      b.innerHTML = label;
    }
  });
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.closest('.chip.add')) { e.preventDefault(); addTag(e.target.closest('.chips')); refresh(); }
  });
  // The events dropdown: "Every event" ticks and locks the rest; a topic ticks its events.
  const evSync = (pick) => {
    const all = pick.querySelector('[data-ev-all]').checked;
    const boxes = [...pick.querySelectorAll('.ev-groups fieldset > label input')];
    for (const f of pick.querySelectorAll('.ev-groups fieldset')) {
      const mine = [...f.querySelectorAll(':scope > label input')];
      const g = f.querySelector('[data-ev-group]');
      const on = mine.filter((c) => c.checked).length;
      g.checked = all || on === mine.length;
      g.indeterminate = !all && on > 0 && on < mine.length;
      for (const c of [g, ...mine]) c.disabled = all || !!form.dataset.readonly;
      if (all) for (const c of mine) c.checked = true;
    }
    const picked = boxes.filter((c) => c.checked);
    const name = (c) => c.parentElement.textContent.trim();
    pick.querySelector('.ev-sum').textContent = all ? 'Every event'
      : !picked.length ? 'Nothing yet: tick at least one'
      : picked.length <= 2 ? picked.map(name).join(', ')
      : `${picked.length} events: ${name(picked[0])}, ${name(picked[1])} and more`;
    pick.classList.toggle('empty', !all && !picked.length);
    boxes[0].setCustomValidity(!all && !picked.length ? 'Tick at least one event, or Every event.' : '');
  };
  form.addEventListener('change', (e) => {
    const pick = e.target.closest('.evpick');
    if (!pick) return;
    if (e.target.matches('[data-ev-group]')) {
      for (const c of e.target.closest('fieldset').querySelectorAll(':scope > label input')) c.checked = e.target.checked;
    }
    if (e.target.matches('[data-ev-all]') && !e.target.checked) {
      // From every event to picking: start with nothing ticked, so a few are quick to choose.
      for (const c of pick.querySelectorAll('.ev-groups input')) c.checked = false;
    }
    evSync(pick);
  }, true);
  const wire = (root) => {
    for (const sel of root.querySelectorAll('.record [data-key=to]')) {
      sel.addEventListener('change', () => {
        const row = sel.closest('.record');
        const m = row.querySelector('[data-key=machine]');
        m.hidden = sel.value !== 'tailscale';
        m.required = sel.value === 'tailscale';
        row.querySelector('[data-key=device]').hidden = sel.value !== 'lan';
      });
    }
    for (const sel of root.querySelectorAll('.service [data-key=kind]')) {
      sel.addEventListener('change', () => { sel.closest('.service').querySelector('.insecure').hidden = sel.value !== 'url'; });
    }
    for (const sel of root.querySelectorAll('.webhook [data-key=kind]')) {
      sel.addEventListener('change', () => {
        const row = sel.closest('.webhook');
        const shown = panelOf(row, sel.value);
        for (const p of row.querySelectorAll('.t-panel')) p.hidden = p !== shown;
        // A secret saved for another kind can't be kept: ask for the new one.
        const was = row.dataset.kind;
        for (const s of shown.querySelectorAll('.secret')) {
          if (!JSON.parse(s.dataset.orig || 'null')?.set) continue;
          s.dataset.state = sel.value === was ? 'keep' : 'new';
        }
      });
    }
    for (const pick of root.querySelectorAll('.evpick')) evSync(pick);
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
    for (const box of form.querySelectorAll('.chips')) if (box.querySelector('.chip.add input').value.trim()) addTag(box);
    for (const pick of form.querySelectorAll('.evpick.empty')) pick.open = true;
    if (!form.reportValidity()) { e.preventDefault(); return; }
    form.querySelector('textarea[name=yaml]').value = JSON.stringify(build());
    window.removeEventListener('beforeunload', warn);
  });
  const warn = (e) => { if (bar.classList.contains('on')) { e.preventDefault(); e.returnValue = ''; } };
  window.addEventListener('beforeunload', warn);

  // The index marks the section in view.
  const links = new Map([...document.querySelectorAll('.toc a[href^="#"]')].map((a) => [a.getAttribute('href').slice(1), a]));
  const mark = (id) => { for (const [k, a] of links) if (k === id) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); };
  if ('IntersectionObserver' in window) {
    const seen = new Map();
    const watch = new IntersectionObserver((entries) => {
      for (const e of entries) seen.set(e.target.id, e.isIntersecting);
      const first = [...links.keys()].find((id) => seen.get(id));
      if (first) mark(first);
    }, { rootMargin: '-80px 0px -55% 0px' });
    for (const id of links.keys()) { const s = document.getElementById(id); if (s) watch.observe(s); }
  }
  mark(location.hash.slice(1) || links.keys().next().value);
  refresh();
})();
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn forms(place: Place, shown: &Value, file: &Value) -> (String, String) {
        let env = Map::new();
        let f = Form { s: shown, file, env: &env, devices: &[], place };
        (f.machines(), f.integrations())
    }

    #[test]
    fn docker_only_settings_show_only_in_docker() {
        let none = json!({ "integrations": { "docker": { "socket": "/var/run/docker.sock" } } });
        let (machines, integrations) = forms(Place::Docker, &none, &none);
        for s in ["resources.host_root", "/:/host:ro", "--gpus all", "host networking"] {
            assert!(machines.contains(s), "{s}");
        }
        assert!(integrations.contains("into the container") && integrations.contains("docker.socket"));

        for place in [Place::Plain, Place::Net] {
            let (machines, integrations) = forms(place, &none, &none);
            for s in ["host_root", "/host", "--gpus", "host networking", "Docker"] {
                assert!(!machines.contains(s), "{s} in {place:?}");
            }
            assert!(machines.contains("resources.updates") && machines.contains("resources.gpu"));
            assert!(!integrations.contains("into the container"));
            assert!(integrations.contains("integrations.docker.url"), "Docker can still be watched");
            // The helper's command names the socket too, so look for the setting itself.
            assert_eq!(integrations.contains("integrations.docker.socket"), place == Place::Plain);
            assert_eq!(integrations.contains("dotquad-docker-proxy"), place == Place::Net);
        }
    }

    #[test]
    fn a_docker_only_setting_in_use_is_never_hidden() {
        let none = json!({});
        let set = json!({
            "resources": { "host_root": "/mnt/host" },
            "integrations": { "docker": { "socket": "/run/user/501/docker.sock" } },
        });
        // Set in the file, and still there to put back when it was cleared before the review.
        for shown in [&set, &none] {
            let (machines, integrations) = forms(Place::Net, shown, &set);
            assert!(machines.contains("resources.host_root"));
            assert!(integrations.contains("integrations.docker.socket"));
        }
    }
}
