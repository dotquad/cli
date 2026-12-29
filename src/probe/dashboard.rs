//! The status page: a dashboard drawn in the browser from `/overview.json`, which it asks for
//! again every few seconds. One script, allowed by its hash and nothing else. The fonts are
//! the brand's, served by the probe, so the page needs nothing from the internet. Without
//! JavaScript the page points to the plain one at `/?view=simple`.

use std::sync::OnceLock;

use serde_json::{Value, json};

use super::server::{Reply, esc};
use super::store::{Device, Summary};
use super::{Probe, naming, now};

const SCRIPT: &str = include_str!("assets/dashboard.js");
pub(super) const STYLE: &str = include_str!("assets/dashboard.css");

/// The brand's icon for the tab, on every page: the SVG follows light and dark mode.
pub(super) const ICON_LINKS: &str = r#"<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">"#;

/// Points on the latency chart, whatever the range.
const POINTS: i64 = 180;

/// `session` is the browser signed in, for Sign out.
pub fn page(p: &Probe, session: Option<&Device>) -> Reply {
    let mut data = overview(p, true, 24);
    data["session"] = session.map_or(Value::Null, |d| json!({ "name": d.name, "role": d.role }));
    let density = super::shell::density().as_str();
    data["density"] = json!(density);
    data["theme_switch"] = json!(super::shell::THEME_SWITCH);
    let name = data["name"].as_str().unwrap_or_default().to_string();
    // `</script>` can't end the block early: every `<` in the JSON is escaped.
    let data = serde_json::to_string(&data).unwrap_or_default().replace('<', "\\u003c");
    let body = format!(
        r#"<!doctype html><html lang="en" data-density="{density}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{name} · Dotquad Probe</title>
{ICON_LINKS}<script>{THEME}</script>
<link rel="preload" href="/assets/space-grotesk.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/assets/inter.woff2" as="font" type="font/woff2" crossorigin>
<style>{STYLE}</style>
<script type="application/json" id="dq-data">{data}</script></head>
<body><noscript><p class="noscript">This page draws itself with JavaScript. <a href="/?view=simple">Open the simple page</a>, which doesn't need it.</p></noscript>
<div id="app" aria-live="off"></div><script>{SCRIPT}</script></body></html>"#,
        name = esc(&name),
        THEME = super::shell::THEME,
    );
    Reply {
        status: 200,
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

fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let (theme, script) = (super::shell::hash(super::shell::THEME), super::shell::hash(SCRIPT));
        format!(
            "default-src 'none'; script-src {theme} {script}; style-src 'unsafe-inline'; connect-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
    })
}

/// The page's fonts.
pub fn asset(name: &str) -> Option<Reply> {
    let bytes: &'static [u8] = match name {
        "inter.woff2" => include_bytes!("assets/fonts/inter.woff2"),
        "space-grotesk.woff2" => include_bytes!("assets/fonts/space-grotesk.woff2"),
        "jetbrains-mono.woff2" => include_bytes!("assets/fonts/jetbrains-mono.woff2"),
        "OFL.txt" => include_bytes!("assets/fonts/OFL.txt"),
        "favicon.svg" => include_bytes!("assets/favicon.svg"),
        "favicon.ico" => include_bytes!("assets/favicon.ico"),
        _ => return None,
    };
    let kind = match name.rsplit('.').next() {
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        _ => "font/woff2",
    };
    Some(Reply {
        status: 200,
        headers: vec![
            ("content-type", kind.into()),
            ("cache-control", "public, max-age=604800".into()),
            ("x-content-type-options", "nosniff".into()),
        ],
        body: bytes.to_vec(),
    })
}

/// Everything the page shows. `history` adds the charts' readings over `hours`, which the page
/// asks for once a minute, not with every update.
pub fn overview(p: &Probe, history: bool, hours: i64) -> Value {
    // The live state first, then the store: never both locks at once.
    let (live, names, name) = {
        let l = p.live.lock().unwrap();
        let names = Names {
            anchors: l.anchors.iter().map(|a| a.name.clone()).collect(),
            services: l.services.iter().map(|s| s.name.clone()).collect(),
            main: l.anchors.iter().find(|a| a.name != "router" && a.note.is_none()).map(|a| a.name.clone()),
        };
        let name = naming::pick(&p.cfg, &naming::found(&l));
        (serde_json::to_value(&*l).unwrap_or_default(), names, name)
    };
    let store = p.store.lock().unwrap();
    let mut events = store.events(50, 0).unwrap_or_default();
    for e in &mut events {
        e["title"] = json!(super::events::title_for(e["kind"].as_str().unwrap_or_default()));
    }
    let ip_since = store.last_event_at("ip_changed").ok().flatten();
    let mut v = json!({
        "name": name,
        "now": now(),
        "live": live,
        "events": events,
        "ip_since": ip_since,
        "history_days": p.cfg.retention.summaries_days,
    });
    if history {
        let hours = hours.clamp(1, 24 * i64::from(p.cfg.retention.summaries_days.clamp(1, 90)));
        v["history"] = charts(&store, &names, hours);
    }
    v
}

/// A machine's last 24 hours in 10-minute steps, for the chart in its details:
/// [start, processor, memory], each a share, or null where there were no readings.
pub fn machine(p: &Probe, host: &str) -> Value {
    let since = now() - 86_400;
    let rows = p.store.lock().unwrap().resource_minutes(host, since).unwrap_or_default();
    json!({ "host": host, "step": MACHINE_STEP, "points": machine_points(&rows, since, now()) })
}

const MACHINE_STEP: i64 = 600;

fn machine_points(rows: &[super::resources::Minute], since: i64, end: i64) -> Vec<Value> {
    let from = since - since.rem_euclid(MACHINE_STEP);
    let mut sums = vec![(0u32, 0.0, 0.0); ((end - from) / MACHINE_STEP + 1).max(0) as usize];
    for r in rows {
        if let Some(s) = usize::try_from((r.minute - from) / MACHINE_STEP).ok().and_then(|i| sums.get_mut(i))
        {
            *s = (s.0 + 1, s.1 + r.cpu, s.2 + r.memory);
        }
    }
    sums.iter()
        .enumerate()
        .map(|(i, &(n, cpu, memory))| {
            let mean = |v: f64| (n > 0).then(|| (v / f64::from(n) * 1e4).round() / 1e4);
            json!([from + i as i64 * MACHINE_STEP, mean(cpu), mean(memory)])
        })
        .collect()
}

/// What the charts are of. `main` is the anchor the page leads with: the first on the internet.
struct Names {
    anchors: Vec<String>,
    services: Vec<String>,
    main: Option<String>,
}

fn charts(store: &super::store::Store, names: &Names, hours: i64) -> Value {
    let at = now();
    let Names { anchors, services, main } = names;

    let step = ((hours * 3600 / POINTS) / 60).max(1) * 60;
    let since = at - hours * 3600;
    let mut latency = serde_json::Map::new();
    let mut recent = serde_json::Map::new();
    for a in anchors {
        let rows = store.summaries("latency", a, since.min(at - 3600)).unwrap_or_default();
        let last_hour: Vec<&Summary> = rows.iter().filter(|s| s.minute >= at - 3600).collect();
        recent.insert(
            a.clone(),
            last_hour
                .iter()
                .map(|s| json!([s.minute, round(s.avg_ms), round(s.jitter_ms), loss(s.sent, s.lost)]))
                .collect(),
        );
        let rows: Vec<&Summary> = rows.iter().filter(|s| s.minute >= since).collect();
        latency.insert(a.clone(), buckets(&rows, since, step).into());
    }

    // Services: 48 half hours, each the share of checks answered and the average answer.
    let mut svc = serde_json::Map::new();
    for name in services {
        let rows = store.summaries("service", name, at - 86_400).unwrap_or_default();
        let (mut sent, mut lost) = (0u32, 0u32);
        let mut slots = Vec::with_capacity(48);
        for i in 0..48 {
            let from = at - 86_400 + i * 1800;
            let in_slot: Vec<&Summary> =
                rows.iter().filter(|s| s.minute >= from && s.minute < from + 1800).collect();
            let (s, l) = in_slot.iter().fold((0, 0), |(s, l), r| (s + r.sent, l + r.lost));
            sent += s;
            lost += l;
            let avg = mean(in_slot.iter().filter_map(|r| r.avg_ms));
            slots.push(if s == 0 {
                Value::Null
            } else {
                json!([round(Some(f64::from(s - l) / f64::from(s))), round(avg)])
            });
        }
        svc.insert(
            name.clone(),
            json!({
                "slots": slots,
                "up": (sent > 0).then(|| f64::from(sent - lost) / f64::from(sent)),
            }),
        );
    }

    // The main anchor by hour, for the week's heatmap.
    let hourly: Vec<Value> = main
        .as_ref()
        .map(|m| {
            let start = (at - 7 * 86_400).div_euclid(3600) * 3600;
            let rows = store.summaries("latency", m, start).unwrap_or_default();
            (0..=7 * 24)
                .map(|h| {
                    let from = start + h * 3600;
                    let avg = mean(
                        rows.iter()
                            .filter(|s| s.minute >= from && s.minute < from + 3600)
                            .filter_map(|s| s.avg_ms),
                    );
                    json!([from, round(avg)])
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "hours": hours,
        "step": step,
        "main": main,
        "latency": latency,
        "recent": recent,
        "services": svc,
        "hourly": hourly,
    })
}

/// Minutes grouped into steps: [start, average, highest, share lost, jitter].
fn buckets(rows: &[&Summary], since: i64, step: i64) -> Vec<Value> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut from = since - since.rem_euclid(step);
    let end = now();
    while from < end {
        let mut group = Vec::new();
        while i < rows.len() && rows[i].minute < from + step {
            if rows[i].minute >= from {
                group.push(rows[i]);
            }
            i += 1;
        }
        if group.is_empty() {
            out.push(json!([from, null, null, null, null]));
        } else {
            let (sent, lost) = group.iter().fold((0, 0), |(s, l), r| (s + r.sent, l + r.lost));
            out.push(json!([
                from,
                round(mean(group.iter().filter_map(|r| r.avg_ms))),
                round(group.iter().filter_map(|r| r.max_ms).reduce(f64::max)),
                loss(sent, lost),
                round(mean(group.iter().filter_map(|r| r.jitter_ms))),
            ]));
        }
        from += step;
    }
    out
}

fn mean(v: impl Iterator<Item = f64>) -> Option<f64> {
    let (n, sum) = v.fold((0usize, 0.0), |(n, s), x| (n + 1, s + x));
    (n > 0).then_some(sum / n as f64)
}

fn loss(sent: u32, lost: u32) -> Option<f64> {
    (sent > 0).then(|| (f64::from(lost) / f64::from(sent) * 1000.0).round() / 1000.0)
}

fn round(v: Option<f64>) -> Option<f64> {
    v.map(|v| (v * 100.0).round() / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machines_day_is_averaged_and_keeps_its_gaps() {
        let m = |minute, cpu, memory| crate::probe::resources::Minute {
            minute,
            cpu,
            memory,
            ..Default::default()
        };
        let points = machine_points(&[m(6000, 0.2, 0.5), m(6060, 0.4, 0.5), m(7260, 1.0, 0.6)], 6000, 7500);
        assert_eq!(points, [json!([6000, 0.3, 0.5]), json!([6600, null, null]), json!([7200, 1.0, 0.6])]);
        assert!(machine_points(&[], 6000, 7500).iter().all(|p| p[1].is_null()));
    }

    fn minute(m: i64, avg: f64, lost: u32) -> Summary {
        Summary {
            minute: m,
            kind: "latency".into(),
            target: "1.1.1.1".into(),
            sent: 10,
            lost,
            min_ms: Some(avg - 1.0),
            avg_ms: Some(avg),
            max_ms: Some(avg + 4.0),
            jitter_ms: Some(1.0),
        }
    }

    #[test]
    fn groups_minutes_into_steps() {
        let start = now() - 600;
        let start = start - start.rem_euclid(300);
        let rows = [minute(start, 10.0, 0), minute(start + 60, 20.0, 5), minute(start + 300, 12.0, 0)];
        let refs: Vec<&Summary> = rows.iter().collect();
        let b = buckets(&refs, start, 300);
        assert_eq!(b[0], json!([start, 15.0, 24.0, 0.25, 1.0]));
        assert_eq!(b[1][1], json!(12.0));
        assert!(b.last().unwrap()[1].is_null() || b.len() == 2, "a step with nothing in it is empty");
    }

    #[test]
    fn the_page_allows_its_own_script_and_nothing_else() {
        let csp = csp();
        assert!(csp.contains("script-src 'sha256-"));
        assert!(!csp.contains("unsafe-eval"));
        assert!(csp.contains("connect-src 'self'"));
        assert!(asset("inter.woff2").is_some_and(|r| r.body.len() > 10_000));
        assert!(asset("../probe.yaml").is_none());
        let icon = asset("favicon.svg").unwrap();
        assert!(icon.headers.iter().any(|(k, v)| *k == "content-type" && v == "image/svg+xml"));
    }
}
