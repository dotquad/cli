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
pub const MARK: &str = r#"<svg class="mark" width="21" height="20" viewBox="0 0 14.6 14" aria-hidden="true"><g fill="currentColor" stroke="none"><circle cx="4.8" cy="9.2" r="4.8"/><circle cx="12.6" cy="2" r="2"/><circle cx="12.6" cy="7" r="2"/><circle cx="12.6" cy="12" r="2" fill="var(--logo-bead)"/></g></svg>"#;

/// The logo, letters included, as one drawing. The mark is the "d", so it never sits beside
/// the whole word.
const WORD: &str = r#"<svg class="word" viewBox="0 0 76.96 17.65" role="img" aria-label="Dotquad"><g fill="currentColor"><circle cx="4.8" cy="9.2" r="4.8"/><circle cx="12.6" cy="2" r="2"/><circle cx="12.6" cy="7" r="2"/><path d="M21.21 14Q19.87 14 18.78 13.36Q17.68 12.72 17.04 11.62Q16.4 10.53 16.4 9.19Q16.4 7.84 17.04 6.77Q17.68 5.7 18.78 5.05Q19.87 4.41 21.21 4.41Q22.58 4.41 23.67 5.04Q24.76 5.68 25.4 6.76Q26.05 7.84 26.05 9.19Q26.05 10.53 25.4 11.62Q24.76 12.72 23.67 13.36Q22.58 14 21.21 14ZM21.21 11.97Q22 11.97 22.6 11.61Q23.21 11.26 23.54 10.62Q23.88 9.99 23.88 9.19Q23.88 8.38 23.53 7.77Q23.19 7.15 22.59 6.8Q22 6.44 21.21 6.44Q20.45 6.44 19.84 6.8Q19.24 7.15 18.9 7.77Q18.57 8.38 18.57 9.19Q18.57 9.99 18.9 10.62Q19.24 11.26 19.84 11.61Q20.45 11.97 21.21 11.97ZM29.5 13.81V0.77H31.61V13.81ZM27.3 6.52V4.6H33.82V6.52ZM39.5 14Q38.25 14 37.24 13.37Q36.24 12.73 35.65 11.65Q35.07 10.57 35.07 9.22Q35.07 7.86 35.65 6.78Q36.24 5.7 37.24 5.05Q38.25 4.41 39.5 4.41Q40.55 4.41 41.37 4.86Q42.18 5.31 42.66 6.1Q43.14 6.88 43.14 7.88V10.53Q43.14 11.53 42.67 12.31Q42.2 13.1 41.38 13.55Q40.55 14 39.5 14ZM39.84 12.01Q41.01 12.01 41.73 11.22Q42.45 10.43 42.45 9.21Q42.45 8.38 42.12 7.75Q41.8 7.12 41.21 6.76Q40.63 6.41 39.84 6.41Q39.08 6.41 38.49 6.76Q37.91 7.12 37.57 7.75Q37.23 8.38 37.23 9.21Q37.23 10.03 37.57 10.66Q37.91 11.3 38.49 11.65Q39.08 12.01 39.84 12.01ZM42.32 17.64V11.55L42.68 9.32L42.32 7.08V4.6H44.43V17.64ZM50.63 14Q49.46 14 48.55 13.48Q47.64 12.96 47.13 12.05Q46.63 11.14 46.63 9.95V4.6H48.74V9.86Q48.74 10.53 48.96 11Q49.18 11.47 49.61 11.72Q50.04 11.97 50.63 11.97Q51.55 11.97 52.04 11.42Q52.53 10.87 52.53 9.86V4.6H54.64V9.95Q54.64 11.16 54.13 12.07Q53.63 12.98 52.72 13.49Q51.82 14 50.63 14ZM60.82 14Q59.58 14 58.57 13.37Q57.56 12.73 56.98 11.65Q56.39 10.57 56.39 9.22Q56.39 7.86 56.98 6.78Q57.56 5.7 58.57 5.05Q59.58 4.41 60.82 4.41Q61.88 4.41 62.69 4.86Q63.51 5.31 63.99 6.1Q64.47 6.88 64.47 7.88V10.53Q64.47 11.53 64 12.31Q63.53 13.1 62.7 13.55Q61.88 14 60.82 14ZM61.17 12.01Q62.34 12.01 63.06 11.22Q63.78 10.43 63.78 9.21Q63.78 8.38 63.45 7.75Q63.12 7.12 62.54 6.76Q61.95 6.41 61.17 6.41Q60.4 6.41 59.82 6.76Q59.23 7.12 58.9 7.75Q58.56 8.38 58.56 9.21Q58.56 10.03 58.9 10.66Q59.23 11.3 59.82 11.65Q60.4 12.01 61.17 12.01ZM63.64 13.81V11.33L64.01 9.09L63.64 6.87V4.6H65.75V13.81ZM72.03 14Q70.78 14 69.78 13.37Q68.77 12.73 68.19 11.65Q67.6 10.57 67.6 9.22Q67.6 7.86 68.19 6.78Q68.77 5.7 69.78 5.05Q70.78 4.41 72.03 4.41Q73.09 4.41 73.9 4.86Q74.72 5.31 75.2 6.1Q75.68 6.88 75.68 7.88V10.53Q75.68 11.53 75.21 12.31Q74.74 13.1 73.91 13.55Q73.09 14 72.03 14ZM72.38 12.01Q73.16 12.01 73.75 11.65Q74.33 11.3 74.66 10.66Q74.98 10.03 74.98 9.21Q74.98 8.38 74.66 7.75Q74.33 7.12 73.75 6.76Q73.16 6.41 72.4 6.41Q71.61 6.41 71.02 6.76Q70.44 7.12 70.1 7.75Q69.77 8.38 69.77 9.21Q69.77 10.03 70.1 10.66Q70.44 11.3 71.02 11.65Q71.61 12.01 72.38 12.01ZM76.96 13.81H74.85V11.33L75.22 9.09L74.85 6.87V0H76.96Z"/><circle cx="12.6" cy="12" r="2" fill="var(--logo-bead)"/></g></svg>"#;

/// The logo and the product's name.
pub fn logo() -> String {
    format!(r#"<span class="logo">{WORD} Probe</span>"#)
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
