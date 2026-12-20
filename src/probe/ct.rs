//! Certificate Transparency watch: every certificate a public authority issues is logged in
//! public CT logs. Once a day the probe asks Cert Spotter's free search (SSLMate) for new
//! certificates for each watched domain and its subdomains, straight from the probe, so the
//! domains never pass through Dotquad. A new certificate raises `cert_issued`, or
//! `cert_unexpected` when its issuer isn't one listed in `ct_issuers`: the sign of a
//! certificate someone else got for your name.
//!
//! The first check only learns what's already logged, so it raises nothing.

use serde_json::{Value, json};

use super::events::Event;
use super::{Probe, live, now};

/// Pages read on the first check, at most. Each holds up to about 100 certificates.
const FIRST_PAGES: usize = 20;
/// Pages read on later checks: a day's new certificates fit in one.
const LATER_PAGES: usize = 5;
/// Events raised one by one in a check; more than this become one summary event.
const EVENTS_AT_ONCE: usize = 5;
const RECENT: usize = 10;

pub fn check(p: &Probe) {
    for domain in &p.cfg.ct_watch {
        let domain = domain.trim().trim_end_matches('.').to_lowercase();
        let row = watch(p, &domain);
        let mut l = p.live.lock().unwrap();
        match l.ct.iter_mut().find(|d| d.domain == domain) {
            Some(d) => *d = row,
            None => l.ct.push(row),
        }
    }
}

fn watch(p: &Probe, domain: &str) -> live::CtDomain {
    let at = now();
    let st = p.store.lock().unwrap();
    let last = st.state(&format!("ct_last:{domain}")).ok().flatten();
    let seen: u64 =
        st.state(&format!("ct_seen:{domain}")).ok().flatten().and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut recent: Vec<live::CtCertificate> = st
        .state(&format!("ct_recent:{domain}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .map(|v| v.iter().filter_map(from_stored).collect())
        .unwrap_or_default();
    drop(st);
    let first = last.is_none();
    let mut after = last.clone();
    let mut new: Vec<live::CtCertificate> = Vec::new();
    let mut error = None;
    for _ in 0..if first { FIRST_PAGES } else { LATER_PAGES } {
        match page(p, domain, after.as_deref()) {
            Ok(list) if list.is_empty() => break,
            Ok(list) => {
                after = list.last().map(|c| c.id.clone());
                new.extend(list);
            }
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    for c in &mut new {
        c.expected = expected(&p.cfg.ct_issuers, &c.issuer);
    }
    let total = seen + new.len() as u64;
    if !new.is_empty() {
        recent = new.iter().rev().chain(recent.iter()).take(RECENT).cloned().collect();
        let st = p.store.lock().unwrap();
        let _ = st.set_state(&format!("ct_last:{domain}"), after.as_deref().unwrap_or(""));
        let _ = st.set_state(&format!("ct_seen:{domain}"), &total.to_string());
        let stored: Vec<Value> = recent.iter().map(to_stored).collect();
        let _ = st.set_state(&format!("ct_recent:{domain}"), &Value::Array(stored).to_string());
    }
    if !first {
        raise(p, domain, &new);
    }
    live::CtDomain { domain: domain.into(), recent, seen: total, error, checked_at: Some(at) }
}

fn raise(p: &Probe, domain: &str, new: &[live::CtCertificate]) {
    let (unexpected, expected): (Vec<_>, Vec<_>) = new.iter().partition(|c| !c.expected);
    for c in unexpected.iter().take(EVENTS_AT_ONCE) {
        p.emit(
            Event::new(
                "cert_unexpected",
                domain,
                format!(
                    "{} issued a certificate for {}, and it isn't an issuer you listed. If you didn't ask for it, someone else may have.",
                    c.issuer,
                    names(c)
                ),
            )
            .with(json!({ "id": c.id, "names": c.names, "issuer": c.issuer, "not_before": c.not_before })),
        );
    }
    if expected.len() > EVENTS_AT_ONCE {
        p.emit(
            Event::new(
                "cert_issued",
                domain,
                format!("{} new certificates were issued for {domain}.", expected.len()),
            )
            .with(json!({ "count": expected.len() })),
        );
        return;
    }
    for c in expected {
        p.emit(
            Event::new("cert_issued", domain, format!("{} issued a certificate for {}.", c.issuer, names(c)))
                .with(
                    json!({ "id": c.id, "names": c.names, "issuer": c.issuer, "not_before": c.not_before }),
                ),
        );
    }
}

fn names(c: &live::CtCertificate) -> String {
    match c.names.len() {
        0 => "an unnamed host".into(),
        1..=3 => c.names.join(", "),
        n => format!("{} and {} more", c.names[..2].join(", "), n - 2),
    }
}

/// Whether the issuer matches one listed, by any part of its name. Every issuer is expected
/// when none are listed.
pub fn expected(listed: &[String], issuer: &str) -> bool {
    listed.is_empty() || listed.iter().any(|l| issuer.to_lowercase().contains(&l.trim().to_lowercase()))
}

fn page(p: &Probe, domain: &str, after: Option<&str>) -> Result<Vec<live::CtCertificate>, String> {
    let mut url = format!(
        "{}?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer",
        p.cfg.endpoints.certspotter
    );
    if let Some(a) = after {
        url.push_str(&format!("&after={a}"));
    }
    let mut res = p.http.get(&url).call().map_err(|e| e.to_string())?;
    match res.status().as_u16() {
        200 => {}
        429 => return Err("Cert Spotter is limiting requests; the next check tries again.".into()),
        s => return Err(format!("Cert Spotter answered {s}.")),
    }
    let text = res.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let v: Value =
        serde_json::from_str(&text).map_err(|_| "Cert Spotter sent something unexpected.".to_string())?;
    Ok(parse(&v))
}

/// Cert Spotter's issuances, oldest first.
pub fn parse(v: &Value) -> Vec<live::CtCertificate> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let issuer = c.get("issuer");
            let issuer = issuer
                .and_then(|i| i.get("friendly_name"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| issuer.and_then(|i| i.get("name")).and_then(Value::as_str).map(organization))
                .unwrap_or_else(|| "An unknown issuer".into());
            Some(live::CtCertificate {
                id: c.get("id")?.as_str()?.to_string(),
                names: c
                    .get("dns_names")
                    .and_then(Value::as_array)
                    .map(|n| n.iter().filter_map(Value::as_str).map(String::from).collect())
                    .unwrap_or_default(),
                issuer,
                not_before: c.get("not_before").and_then(Value::as_str).map(String::from),
                not_after: c.get("not_after").and_then(Value::as_str).map(String::from),
                expected: true,
            })
        })
        .collect()
}

/// "C=US, O=Let's Encrypt, CN=R11" into "Let's Encrypt".
fn organization(dn: &str) -> String {
    dn.split(',')
        .find_map(|part| part.trim().strip_prefix("O=").map(|o| o.trim().to_string()))
        .unwrap_or_else(|| dn.to_string())
}

fn to_stored(c: &live::CtCertificate) -> Value {
    json!({ "id": c.id, "names": c.names, "issuer": c.issuer, "not_before": c.not_before, "not_after": c.not_after, "expected": c.expected })
}

fn from_stored(v: &Value) -> Option<live::CtCertificate> {
    Some(live::CtCertificate {
        id: v.get("id")?.as_str()?.into(),
        names: v
            .get("names")
            .and_then(Value::as_array)
            .map(|n| n.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default(),
        issuer: v.get("issuer").and_then(Value::as_str).unwrap_or("").into(),
        not_before: v.get("not_before").and_then(Value::as_str).map(String::from),
        not_after: v.get("not_after").and_then(Value::as_str).map(String::from),
        expected: v.get("expected").and_then(Value::as_bool).unwrap_or(true),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_issuances() {
        let v = json!([
            { "id": "100", "dns_names": ["example.com", "www.example.com"], "issuer": { "friendly_name": "Let's Encrypt", "name": "C=US, O=Let's Encrypt, CN=R11" }, "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-03-01T00:00:00Z" },
            { "id": "101", "dns_names": ["mail.example.com"], "issuer": { "name": "C=US, O=Some CA, CN=X" } }
        ]);
        let c = parse(&v);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].issuer, "Let's Encrypt");
        assert_eq!(c[1].issuer, "Some CA");
        assert_eq!(c[0].names.len(), 2);
    }

    #[test]
    fn matches_listed_issuers() {
        assert!(expected(&[], "Anyone"));
        let listed = vec!["let's encrypt".to_string(), "Google Trust".to_string()];
        assert!(expected(&listed, "Let's Encrypt"));
        assert!(expected(&listed, "Google Trust Services"));
        assert!(!expected(&listed, "Sectigo"));
    }
}
