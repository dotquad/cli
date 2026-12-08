//! Status pages: the providers the user picks, read from their own status JSON (Statuspage's
//! `/api/v2/status.json`), so "Is it me or them?" can say when a provider has an incident.
//! Only the providers in the settings are asked, straight from the probe.

use serde_json::Value;

use super::events::Event;
use super::{Probe, live, now};

/// Providers known by a short name, the same list as `/app/status-pages` on the API. Any
/// other Statuspage URL works too.
pub const KNOWN: &[(&str, &str, &str)] = &[
    ("github", "GitHub", "https://www.githubstatus.com"),
    ("cloudflare", "Cloudflare", "https://www.cloudflarestatus.com"),
    ("discord", "Discord", "https://discordstatus.com"),
    ("tailscale", "Tailscale", "https://status.tailscale.com"),
    ("vercel", "Vercel", "https://www.vercel-status.com"),
    ("digitalocean", "DigitalOcean", "https://status.digitalocean.com"),
    ("dropbox", "Dropbox", "https://status.dropbox.com"),
    ("reddit", "Reddit", "https://www.redditstatus.com"),
    ("1password", "1Password", "https://status.1password.com"),
];

/// "github" or "https://status.example.com" into an ID, a name and the page's base URL.
pub fn resolve(entry: &str) -> Option<(String, String, String)> {
    let e = entry.trim();
    if let Some((id, name, url)) = KNOWN.iter().find(|(id, _, _)| id.eq_ignore_ascii_case(e)) {
        return Some(((*id).into(), (*name).into(), (*url).into()));
    }
    let url = e.trim_end_matches('/').trim_end_matches("/api/v2/status.json").to_string();
    if !url.starts_with("https://") {
        return None;
    }
    let host = url.trim_start_matches("https://").split('/').next().unwrap_or(&url).to_string();
    Some((host.clone(), host, url))
}

/// Reads each page, and raises `provider_incident` when one starts and `provider_ok` when it ends.
pub fn check(p: &Probe) {
    let at = now();
    let rows: Vec<live::StatusPage> = std::thread::scope(|s| {
        let handles: Vec<_> = p
            .cfg
            .status_pages
            .iter()
            .filter_map(|e| resolve(e))
            .map(|(id, name, url)| {
                s.spawn(move || {
                    let mut row = live::StatusPage {
                        id,
                        name,
                        url: url.clone(),
                        checked_at: Some(at),
                        ..Default::default()
                    };
                    match fetch(p, &url) {
                        Ok((indicator, description)) => {
                            row.indicator = Some(indicator);
                            row.description = Some(description);
                        }
                        Err(e) => row.error = Some(e),
                    }
                    row
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for row in &rows {
        let Some(indicator) = &row.indicator else { continue };
        let key = format!("provider:{}", row.id);
        let st = p.store.lock().unwrap();
        let was = st.state(&key).ok().flatten().unwrap_or_else(|| "none".into());
        if *indicator == was {
            continue;
        }
        let _ = st.set_state(&key, indicator);
        drop(st);
        let description = row.description.clone().unwrap_or_default();
        if was == "none" {
            p.emit(Event::new(
                "provider_incident",
                row.name.clone(),
                format!("{} reports a problem: {description}.", row.name),
            ));
        } else if indicator == "none" {
            p.emit(Event::new(
                "provider_ok",
                row.name.clone(),
                format!("{} reports no problems again.", row.name),
            ));
        }
    }
    p.live.lock().unwrap().status_pages = rows;
}

fn fetch(p: &Probe, base: &str) -> Result<(String, String), String> {
    let url = format!("{base}/api/v2/status.json");
    let mut res = p.http.get(&url).call().map_err(|e| e.to_string())?;
    if res.status() != 200 {
        return Err(format!("it answered {}", res.status()));
    }
    let text = res.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|_| "it didn't send status JSON".to_string())?;
    parse(&v).ok_or_else(|| "it didn't send status JSON".into())
}

/// "none", "minor", "major" or "critical", and the page's own words.
fn parse(v: &Value) -> Option<(String, String)> {
    let status = v.get("status")?;
    Some((
        status.get("indicator")?.as_str()?.to_string(),
        status.get("description").and_then(Value::as_str).unwrap_or("").to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_names_and_urls() {
        assert_eq!(resolve("GitHub").unwrap().2, "https://www.githubstatus.com");
        let (id, _, url) = resolve("https://status.example.com/api/v2/status.json").unwrap();
        assert_eq!((id.as_str(), url.as_str()), ("status.example.com", "https://status.example.com"));
        assert!(resolve("http://insecure.example").is_none());
        assert!(resolve("nonsense").is_none());
    }

    #[test]
    fn reads_statuspage_json() {
        let v = serde_json::json!({"page": {"name": "GitHub"}, "status": {"indicator": "minor", "description": "Partial outage"}});
        assert_eq!(parse(&v), Some(("minor".into(), "Partial outage".into())));
        assert_eq!(parse(&serde_json::json!({"x": 1})), None);
    }
}
