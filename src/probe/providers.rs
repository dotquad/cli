//! Status pages: the providers the user picks, so "Is it me or them?" can say when a provider
//! has an incident. Most serve Statuspage's `/api/v2/status.json`; AWS, Apple, Gemini and Grok
//! have formats of their own. Only the providers in the settings are asked, straight from the probe.

use serde_json::Value;

use super::events::Event;
use super::{Probe, live, now};

/// Where a provider's status comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Source {
    /// Statuspage's JSON, under the page's own address.
    Statuspage,
    /// AWS's open events. `aws:us-east-1` reads one region.
    Aws,
    /// Apple's services, all of them or only what iCloud needs.
    Apple { icloud: bool },
    /// Google Workspace's incidents, for one product.
    Google(&'static str),
    /// xAI's incident feed: Grok and its API.
    Grok,
}
use Source::*;

/// A provider known by a short name.
pub struct Known {
    pub id: &'static str,
    pub name: &'static str,
    /// The page to open, and for Statuspage the address the JSON is under.
    pub url: &'static str,
    source: Source,
}

const fn known(id: &'static str, name: &'static str, url: &'static str, source: Source) -> Known {
    Known { id, name, url, source }
}

/// Dotquad Net has the same names (`ProbeProviders` in DotquadKit), and `/app/status-pages` on
/// the API lists the Statuspage ones. Any other Statuspage URL works too.
pub const KNOWN: &[Known] = &[
    known("1password", "1Password", "https://status.1password.com", Statuspage),
    known("apple", "Apple", "https://www.apple.com/support/systemstatus/", Apple { icloud: false }),
    known("aws", "AWS", "https://health.aws.amazon.com/health/status", Aws),
    known("claude", "Claude", "https://status.claude.com", Statuspage),
    known("cloudflare", "Cloudflare", "https://www.cloudflarestatus.com", Statuspage),
    known("cohere", "Cohere", "https://status.cohere.com", Statuspage),
    known("digitalocean", "DigitalOcean", "https://status.digitalocean.com", Statuspage),
    known("discord", "Discord", "https://discordstatus.com", Statuspage),
    known("dropbox", "Dropbox", "https://status.dropbox.com", Statuspage),
    known("elevenlabs", "ElevenLabs", "https://status.elevenlabs.io", Statuspage),
    known("gemini", "Gemini", "https://www.google.com/appsstatus/dashboard/", Google("Gemini")),
    known("github", "GitHub", "https://www.githubstatus.com", Statuspage),
    known("grok", "Grok", "https://status.x.ai", Grok),
    known("groq", "Groq", "https://groqstatus.com", Statuspage),
    known("icloud", "iCloud", "https://www.apple.com/support/systemstatus/", Apple { icloud: true }),
    known("mistral", "Mistral", "https://status.mistral.ai", Statuspage),
    known("openai", "OpenAI", "https://status.openai.com", Statuspage),
    known("perplexity", "Perplexity", "https://status.perplexity.com", Statuspage),
    known("reddit", "Reddit", "https://www.redditstatus.com", Statuspage),
    known("tailscale", "Tailscale", "https://status.tailscale.com", Statuspage),
    known("vercel", "Vercel", "https://www.vercel-status.com", Statuspage),
];

/// Every short name, for help and errors.
pub fn names() -> String {
    KNOWN.iter().map(|k| k.id).collect::<Vec<_>>().join(", ")
}

/// One entry of `status_pages`, worked out.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub id: String,
    pub name: String,
    pub url: String,
    source: Source,
    /// The one AWS region to read; every region without it.
    region: Option<String>,
}

/// "github", "aws:us-east-1" or "https://status.example.com" into the page to read.
pub fn resolve(entry: &str) -> Option<Page> {
    let e = entry.trim();
    let page = |k: &Known| Page {
        id: k.id.into(),
        name: k.name.into(),
        url: k.url.into(),
        source: k.source,
        region: None,
    };
    if let Some(k) = KNOWN.iter().find(|k| k.id.eq_ignore_ascii_case(e)) {
        return Some(page(k));
    }
    if let Some(region) = e.to_ascii_lowercase().strip_prefix("aws:").map(str::trim) {
        // "us-east-1", "us-gov-west-1", "me-central-1"
        let shaped = region.split('-').count() >= 3
            && region.ends_with(|c: char| c.is_ascii_digit())
            && region.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        let aws = KNOWN.iter().find(|k| k.source == Aws)?;
        return shaped.then(|| Page {
            id: format!("aws:{region}"),
            name: format!("AWS {region}"),
            region: Some(region.to_string()),
            ..page(aws)
        });
    }
    let url = e.trim_end_matches('/').trim_end_matches("/api/v2/status.json").to_string();
    if !url.starts_with("https://") {
        return None;
    }
    let host = url.trim_start_matches("https://").split('/').next().unwrap_or(&url).to_string();
    Some(Page { id: host.clone(), name: host, url, source: Statuspage, region: None })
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
            .map(|page| {
                s.spawn(move || {
                    let mut row = live::StatusPage {
                        id: page.id.clone(),
                        name: page.name.clone(),
                        url: page.url.clone(),
                        checked_at: Some(at),
                        ..Default::default()
                    };
                    match fetch(p, &page, at) {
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
                format!("{} reports a problem: {}.", row.name, description.trim_end_matches('.')),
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

fn fetch(p: &Probe, page: &Page, at: i64) -> Result<(String, String), String> {
    let statuspage;
    let url = match page.source {
        Statuspage => {
            statuspage = format!("{}/api/v2/status.json", page.url);
            &statuspage
        }
        Aws => "https://health.aws.amazon.com/public/currentevents",
        Apple { .. } => "https://www.apple.com/support/systemstatus/data/system_status_en_US.js",
        Google(_) => "https://www.google.com/appsstatus/dashboard/incidents.json",
        Grok => "https://status.x.ai/feed.xml",
    };
    let mut res = p.http.get(url).call().map_err(|e| e.to_string())?;
    if res.status() != 200 {
        return Err(format!("it answered {}", res.status()));
    }
    let text = decode(&res.body_mut().read_to_vec().map_err(|e| e.to_string())?);
    read(page, &text, at).ok_or_else(|| "it didn't send a status the probe can read".into())
}

/// UTF-8, or the UTF-16 with a byte order mark that AWS sends.
fn decode(bytes: &[u8]) -> String {
    let unit: fn([u8; 2]) -> u16 = match bytes {
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        _ => return String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}').to_string(),
    };
    let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| unit([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

/// The provider's answer as an indicator and words. `None` when it isn't in the format expected.
fn read(page: &Page, text: &str, at: i64) -> Option<(String, String)> {
    let problems = match page.source {
        Statuspage => return parse(&serde_json::from_str(text).ok()?),
        Aws => aws(&serde_json::from_str(text).ok()?, page.region.as_deref(), at)?,
        Apple { icloud } => apple(&serde_json::from_str(text).ok()?, icloud, at)?,
        Google(product) => google(&serde_json::from_str(text).ok()?, product)?,
        Grok => grok(text)?,
    };
    Some(sum_up(&problems))
}

/// An open problem: whether it's a major one, and what it is.
type Problem = (bool, String);

fn sum_up(problems: &[Problem]) -> (String, String) {
    let Some(worst) = problems.iter().find(|p| p.0).or(problems.first()) else {
        return ("none".into(), "No problems listed".into());
    };
    let words = match problems.len() {
        1 => worst.1.clone(),
        n => format!("{}, and {} more", worst.1, n - 1),
    };
    (if worst.0 { "major" } else { "minor" }.into(), words)
}

/// Without a region, an event open for over a week is left out: some stay open for months, and
/// a region far away would hold the provider at "has a problem" the whole time.
const AWS_OLD: i64 = 7 * 86_400;

fn aws(v: &Value, region: Option<&str>, at: i64) -> Option<Vec<Problem>> {
    let mut out = Vec::new();
    for e in v.as_array()? {
        let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("");
        // 0 is over, 1 is a note, 2 is degraded and 3 is a disruption.
        let level: i64 = text("status").parse().unwrap_or(0);
        if level == 0 {
            continue;
        }
        // arn:aws:health:us-east-1::event/…, or "global".
        let of = text("arn").split(':').nth(3).unwrap_or("");
        let wanted = match region {
            Some(r) => of == r || of == "global",
            None => at - text("date").parse::<i64>().unwrap_or(at) < AWS_OLD,
        };
        if wanted {
            let place = Some(text("region_name")).filter(|r| !r.is_empty()).unwrap_or(of);
            out.push((level >= 3, format!("{} in {place}: {}", text("service_name"), text("summary"))));
        }
    }
    Some(out)
}

/// What iCloud needs besides the services with its name.
const ICLOUD: &[&str] = &["Apple Account", "Find My", "Mail Drop", "Photos", "iWork for iCloud"];

fn apple(v: &Value, icloud: bool, at: i64) -> Option<Vec<Problem>> {
    let mut out = Vec::new();
    for s in v.get("services")?.as_array()? {
        let name = s.get("serviceName").and_then(Value::as_str).unwrap_or("");
        if icloud && !name.starts_with("iCloud") && !ICLOUD.contains(&name) {
            continue;
        }
        for e in s.get("events").and_then(Value::as_array).into_iter().flatten() {
            let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("");
            // Past events stay listed for a while, and planned work is listed ahead.
            let over = matches!(text("eventStatus"), "resolved" | "completed" | "upcoming")
                || e.get("epochEndDate").and_then(Value::as_i64).is_some_and(|t| t / 1000 <= at);
            if over || text("statusType") == "Maintenance" {
                continue;
            }
            let who = Some(text("usersAffected")).filter(|w| !w.is_empty()).unwrap_or("Has a problem");
            out.push((text("statusType") == "Outage", format!("{name}: {who}")));
        }
    }
    Some(out)
}

fn google(v: &Value, product: &str) -> Option<Vec<Problem>> {
    let mut out = Vec::new();
    for i in v.as_array()? {
        let open = i.get("end").is_none_or(Value::is_null);
        let hit = i
            .get("affected_products")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|p| p.get("title").and_then(Value::as_str) == Some(product)));
        if !open || !hit {
            continue;
        }
        // "**Title**", the title, then a long description.
        let words = i
            .get("external_desc")
            .and_then(Value::as_str)
            .unwrap_or("")
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("**"))
            .unwrap_or("An incident is open");
        let major = i.get("status_impact").and_then(Value::as_str) == Some("SERVICE_OUTAGE");
        out.push((major, words.to_string()));
    }
    Some(out)
}

/// Items are titled "[Grok: iOS] What's wrong", with "outage" or "disruption" and, once it's
/// over, "resolved" as categories. The feed also covers Cursor, which isn't Grok.
fn grok(xml: &str) -> Option<Vec<Problem>> {
    if !xml.contains("<rss") {
        return None;
    }
    let mut out = Vec::new();
    for item in xml.split("<item>").skip(1) {
        let item = item.split("</item>").next().unwrap_or(item);
        let title = item.split("<title>").nth(1)?.split("</title>").next()?.trim();
        let title = title.trim_start_matches("<![CDATA[").trim_end_matches("]]>").trim();
        let has = |c: &str| item.contains(&format!("<category>{c}</category>"));
        if has("resolved") || has("info") || !(title.starts_with("[Grok:") || title.starts_with("[Grok API:"))
        {
            continue;
        }
        let words = title.trim_start_matches('[').replacen("] ", ": ", 1);
        let words = words.replace("&apos;", "'").replace("&quot;", "\"").replace("&amp;", "&");
        out.push((has("outage"), words));
    }
    Some(out)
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
        assert_eq!(resolve("GitHub").unwrap().url, "https://www.githubstatus.com");
        let page = resolve("https://status.example.com/api/v2/status.json").unwrap();
        assert_eq!(
            (page.id.as_str(), page.url.as_str()),
            ("status.example.com", "https://status.example.com")
        );
        let aws = resolve("AWS:us-east-1").unwrap();
        assert_eq!((aws.id.as_str(), aws.name.as_str()), ("aws:us-east-1", "AWS us-east-1"));
        assert!(resolve("aws:virginia").is_none());
        assert!(resolve("http://insecure.example").is_none());
        assert!(resolve("nonsense").is_none());
    }

    #[test]
    fn reads_statuspage_json() {
        let v = serde_json::json!({"page": {"name": "GitHub"}, "status": {"indicator": "minor", "description": "Partial outage"}});
        assert_eq!(parse(&v), Some(("minor".into(), "Partial outage".into())));
        assert_eq!(parse(&serde_json::json!({"x": 1})), None);
    }

    fn of(entry: &str, v: Value) -> (String, String) {
        read(&resolve(entry).unwrap(), &v.to_string(), 1_000_000).unwrap()
    }

    const QUIET: (&str, &str) = ("none", "No problems listed");

    fn is(got: (String, String), want: (&str, &str)) {
        assert_eq!((got.0.as_str(), got.1.as_str()), want);
    }

    #[test]
    fn reads_aws_by_region() {
        let v = serde_json::json!([
            { "date": "100000", "arn": "arn:aws:health:me-south-1::event/X", "region_name": "Bahrain", "status": "3",
              "service_name": "Multiple services", "summary": "Region Availability" },
            { "date": "999000", "arn": "arn:aws:health:us-east-1::event/Y", "region_name": "N. Virginia", "status": "2",
              "service_name": "Amazon S3", "summary": "Increased Error Rates" },
            { "date": "999000", "arn": "arn:aws:health:us-west-2::event/Z", "region_name": "Oregon", "status": "0",
              "service_name": "Amazon EC2", "summary": "Over" },
        ]);
        // The old one far away doesn't count, unless its region was picked.
        is(of("aws", v.clone()), ("minor", "Amazon S3 in N. Virginia: Increased Error Rates"));
        is(of("aws:me-south-1", v.clone()), ("major", "Multiple services in Bahrain: Region Availability"));
        is(of("aws:us-west-2", v), QUIET);
        // It comes as UTF-16.
        let utf16: Vec<u8> =
            [0xff, 0xfe].into_iter().chain("[]é".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decode(&utf16), "[]é");
        assert_eq!(decode("[]é".as_bytes()), "[]é");
    }

    #[test]
    fn reads_apple_and_icloud() {
        let v = serde_json::json!({ "services": [
            { "serviceName": "Apple Music", "events": [{ "statusType": "Outage", "eventStatus": "ongoing", "usersAffected": "All users are affected" }] },
            { "serviceName": "iCloud Mail", "events": [
                { "statusType": "Issue", "eventStatus": "ongoing", "usersAffected": "Some users are affected", "epochEndDate": null },
                { "statusType": "Outage", "eventStatus": "resolved", "epochEndDate": 5000 },
            ] },
            { "serviceName": "iCloud Drive", "events": [{ "statusType": "Maintenance", "eventStatus": "ongoing" }] },
        ] });
        is(of("icloud", v.clone()), ("minor", "iCloud Mail: Some users are affected"));
        is(of("apple", v), ("major", "Apple Music: All users are affected, and 1 more"));
        is(
            of("icloud", serde_json::json!({ "services": [{ "serviceName": "Photos", "events": [] }] })),
            QUIET,
        );
    }

    #[test]
    fn reads_gemini() {
        let one = |end: Value, product: &str| {
            serde_json::json!([{ "end": end, "status_impact": "SERVICE_DISRUPTION",
                "external_desc": "**Title**\nGemini is slow to answer\n**Description**\nMore",
                "affected_products": [{ "title": product }] }])
        };
        is(of("gemini", one(Value::Null, "Gemini")), ("minor", "Gemini is slow to answer"));
        is(of("gemini", one(Value::Null, "Gmail")), QUIET);
        is(of("gemini", one("2026-12-09T06:09:00+00:00".into(), "Gemini")), QUIET);
    }

    #[test]
    fn reads_grok_without_cursor() {
        let item = |title: &str, cats: &str| format!("<item><title>{title}</title>{cats}</item>");
        let page = resolve("grok").unwrap();
        let of = |items: String| read(&page, &format!("<rss>{items}</rss>"), 0).unwrap();
        let outage = "<category>outage</category>";
        is(of(item("[Grok: iOS] Chats don't load", outage)), ("major", "Grok: iOS: Chats don't load"));
        is(of(item("[Grok: iOS] Over", &format!("{outage}<category>resolved</category>"))), QUIET);
        is(of(item("[Grok Build: Cloud Agents] Slow", outage)), QUIET);
        assert!(read(&page, "<html>", 0).is_none());
    }

    #[test]
    fn unexpected_answers_are_errors_not_all_clear() {
        for id in ["aws", "apple", "icloud", "gemini", "grok", "openai"] {
            assert!(read(&resolve(id).unwrap(), "{}", 0).is_none(), "{id}");
        }
    }

    /// Asks every known provider, to see that each still answers in the format expected:
    /// `cargo test providers_live -- --ignored --nocapture`.
    #[test]
    #[ignore = "asks the real status pages"]
    fn providers_live() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::probe::store::Store::memory();
        let p = Probe::new(crate::probe::config::Config::default(), dir.path(), store, false);
        for id in KNOWN.iter().map(|k| k.id).chain(["aws:me-south-1", "aws:us-east-1"]) {
            let got = fetch(&p, &resolve(id).unwrap(), now());
            println!("{id}: {got:?}");
            assert!(got.is_ok(), "{id}");
        }
    }
}
