//! The frame the probe's pages share with the dashboard: its top bar, the sidebar in the
//! dense layout, its footer and its stylesheet, so Settings and Devices sit in the same app.
//! The layout is `density` in probe.yaml, the same for everyone who opens the pages.

use std::sync::atomic::{AtomicBool, Ordering};

use super::config::Density;
use super::server::{Reply, esc, html};

/// Applies each person's theme before the page is drawn: on every page, in the head.
pub const THEME: &str = include_str!("assets/theme.js");

/// A script's hash, for the page's content security policy.
pub fn hash(js: &str) -> String {
    format!(
        "'sha256-{}'",
        super::integrations::base64(ring::digest::digest(&ring::digest::SHA256, js.as_bytes()).as_ref())
    )
}

/// System, Light and Dark, for the top bar. `theme.js` marks the one chosen.
pub const THEME_SWITCH: &str = r#"<button type="button" class="theme-btn" data-theme-cycle data-mode="system" title="Theme: match the system. Click for light." aria-label="Theme: match the system. Click for light."><svg class="i-system" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg><svg class="i-light" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4L6 18M18 6l1.4-1.4"/></svg><svg class="i-dark" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/></svg></button>"#;

/// The page's own styles, after the dashboard's.
const STYLE: &str = include_str!("assets/pages.css");

static DENSE: AtomicBool = AtomicBool::new(false);

/// Set when the probe starts with its settings.
pub fn set_density(d: Density) {
    DENSE.store(d == Density::Dense, Ordering::Relaxed);
}

pub fn density() -> Density {
    if DENSE.load(Ordering::Relaxed) { Density::Dense } else { Density::Roomy }
}

/// Which page the top bar and sidebar mark as open.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// A page of none of them, such as Not found.
    None,
    Dashboard,
    Settings,
    Devices,
}

/// The logo's mark, Beads, on its own: the dense layout's sidebar.
pub const MARK: &str = r#"<svg class="mark" width="18" height="20" viewBox="0 0 13 14" aria-hidden="true"><g fill="currentColor" stroke="none"><circle cx="4" cy="10" r="4"/><circle cx="11" cy="2" r="2"/><circle cx="11" cy="7" r="2"/><circle cx="11" cy="12" r="2" fill="var(--logo-bead)"/></g></svg>"#;

/// The logo and the product's name. The mark is the "d" of the word, so it never sits beside
/// the whole word.
pub fn logo() -> String {
    format!(
        r#"<span class="logo"><span class="word" role="img" aria-label="Dotquad">{MARK}<span aria-hidden="true">otquad</span></span> Probe</span>"#
    )
}

/// Line icons on a 24-point grid, drawn with the text colour.
pub fn icon(name: &str) -> String {
    let paths = match name {
        "dashboard" => {
            r#"<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>"#
        }
        "settings" => {
            r#"<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>"#
        }
        "devices" => {
            r#"<rect x="3" y="5" width="13" height="9" rx="1.5"/><path d="M7 18h5"/><rect x="17.5" y="9" width="4" height="10" rx="1"/>"#
        }
        "probe" => r#"<rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="12" cy="12" r="3"/>"#,
        "services" => r#"<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="1.5"/>"#,
        "domains" => {
            r#"<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/>"#
        }
        "ct" => r#"<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>"#,
        "network" => {
            r#"<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5.5M12 12l6 5.5"/>"#
        }
        "integrations" => r#"<path d="M9 3v4M15 3v4M7 7h10v4a5 5 0 0 1-10 0V7zM12 16v5"/>"#,
        "ddns" | "globe" => {
            r#"<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/>"#
        }
        "webhooks" => r#"<path d="M10 14a3.5 3.5 0 1 1 2-6.3M14 10a3.5 3.5 0 1 1-2 6.3M8 17h8"/>"#,
        "ai" => {
            r#"<path d="M11 4l1.8 5.2L18 11l-5.2 1.8L11 18l-1.8-5.2L4 11l5.2-1.8L11 4z"/><path d="M18.5 15.5v5M16 18h5"/>"#
        }
        "access" | "lock" => {
            r#"<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#
        }
        "thresholds" => r#"<path d="M4 18h16M6 14l4-4 3 3 5-6"/>"#,
        "history" => r#"<circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/>"#,
        "machines" => {
            r#"<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4M7 12l3-3 2 2 4-4"/>"#
        }
        "yaml" => r#"<path d="M8 6l-5 6 5 6M16 6l5 6-5 6"/>"#,
        "info" => r#"<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/>"#,
        "x" => r#"<path d="M6 6l12 12M18 6L6 18"/>"#,
        "menu" => r#"<path d="M4 7h16M4 12h16M4 17h16"/>"#,
        "plus" => r#"<path d="M12 5v14M5 12h14"/>"#,
        "phone" => r#"<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>"#,
        "laptop" => r#"<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>"#,
        "refresh" => r#"<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>"#,
        _ => "",
    };
    format!(r#"<svg viewBox="0 0 24 24" aria-hidden="true">{paths}</svg>"#)
}

/// The sidebar and the top bar, open around the page's own content.
fn frame_start(tab: Tab, dense: bool, name: &str) -> String {
    let pages = [
        (Tab::Dashboard, "/", "Dashboard", "dashboard"),
        (Tab::Settings, "/settings", "Settings", "settings"),
        (Tab::Devices, "/settings/devices", "Devices", "devices"),
    ];
    let current = |t: Tab| if t == tab { r#" aria-current="page""# } else { "" };
    let side: String = pages
        .iter()
        .map(|(t, href, label, ic)| {
            format!(
                r#"<a href="{href}" title="{label}" aria-label="{label}"{}>{}</a>"#,
                current(*t),
                icon(ic)
            )
        })
        .collect();
    // On a phone the tabs and the sidebar give way to a menu button, opening the same pages.
    let menu: String = pages
        .iter()
        .map(|(t, href, label, ic)| format!(r#"<a href="{href}"{}>{}{label}</a>"#, current(*t), icon(ic)))
        .collect();
    let tabs: String = pages
        .iter()
        .map(|(t, href, label, _)| format!(r#"<a href="{href}"{}>{label}</a>"#, current(*t)))
        .collect();
    format!(
        r#"<div class="app"><nav class="side" aria-label="Pages">{MARK}{side}</nav><div>
<header class="top"><div class="in"><details class="menu"><summary aria-label="Pages">{burger}{close}</summary><nav aria-label="Pages">{menu}</nav></details><div class="brand">{logo}<small>{name}</small></div>
<nav class="tabs" aria-label="Pages">{tabs}</nav><span class="grow"></span>{THEME_SWITCH}
<form method="post" action="/signout" class="out"><button type="submit">Sign out</button></form></div></header>"#,
        logo = if dense { "<span>Dotquad Probe</span>".to_string() } else { logo() },
        burger = icon("menu").replace("<svg ", r#"<svg class="i-open" "#),
        close = icon("x").replace("<svg ", r#"<svg class="i-close" "#),
        name = esc(name),
    )
}

/// A page in the frame. `body` lays itself out; `script` is its one script, allowed by its
/// hash and nothing else.
pub fn page(status: u16, title: &str, tab: Tab, body: &str, script: Option<&str>) -> Reply {
    let name = super::naming::current();
    let d = density();
    let (tag, allow) = match script {
        Some(js) => (format!("<script>{js}</script>"), format!("; script-src {} {}", hash(THEME), hash(js))),
        None => (String::new(), format!("; script-src {}", hash(THEME))),
    };
    let mut r = html(&format!(
        r#"<!doctype html><html lang="en" data-density="{density}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{title} · {host} · Dotquad Probe</title>
{icons}<script>{THEME}</script>
<link rel="preload" href="/assets/space-grotesk.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/assets/inter.woff2" as="font" type="font/woff2" crossorigin>
<style>{DASHBOARD}{STYLE}</style></head><body>
{frame}<main class="page">{body}</main>
<footer><span>Dotquad Probe {version}</span><a href="/?view=simple">Simple page</a><a href="/assets/OFL.txt">Fonts</a></footer></div></div>{tag}</body></html>"#,
        density = d.as_str(),
        title = esc(title),
        host = esc(&name),
        DASHBOARD = super::dashboard::STYLE,
        icons = super::dashboard::ICON_LINKS,
        frame = frame_start(tab, d == Density::Dense, &name),
        version = env!("CARGO_PKG_VERSION"),
    ));
    r.status = status;
    r.headers.retain(|(k, _)| *k != "content-security-policy");
    r.with(
        "content-security-policy",
        &format!(
            "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'{allow}"
        ),
    )
    .with("x-frame-options", "DENY")
    // Not no-referrer: under it, browsers send `Origin: null` with the page's own forms.
    .with("referrer-policy", "same-origin")
}

/// The page's title, a line under it, and buttons on the right.
pub fn heading(title: &str, lead: &str, actions: &str) -> String {
    format!(
        r#"<div class="ph"><div><h1>{}</h1>{}</div>{}</div>"#,
        esc(title),
        if lead.is_empty() { String::new() } else { format!("<p>{lead}</p>") },
        if actions.is_empty() { String::new() } else { format!(r#"<div class="acts">{actions}</div>"#) },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_the_open_page_and_lays_out_as_set() {
        set_density(Density::Dense);
        let r = page(200, "Devices", Tab::Devices, "<p>hi</p>", None);
        let body = String::from_utf8_lossy(&r.body).into_owned();
        assert!(body.contains(r#"data-density="dense""#));
        assert!(body.contains(r#"<a href="/settings/devices" aria-current="page">Devices</a>"#), "{body}");
        assert!(body.contains(r#"<a href="/">Dashboard</a>"#));
        assert!(!body.contains("Overview"));
        let csp = &r.headers.iter().find(|(k, _)| *k == "content-security-policy").unwrap().1;
        assert!(
            csp.contains("font-src 'self'") && csp.contains(&format!("script-src {}", hash(THEME))),
            "{csp}"
        );
        assert!(body.contains("data-theme-cycle") && body.contains(r#"class="i-dark""#));
        set_density(Density::Roomy);
    }
}
