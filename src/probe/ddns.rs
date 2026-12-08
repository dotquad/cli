//! Keeps Cloudflare DNS records pointed at the public IP. It only edits records that already
//! exist, writes only when the address differs, and keeps each record's proxy setting and TTL.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use super::config::Cloudflare;

pub struct Updater {
    agent: ureq::Agent,
    api: String,
    token: String,
    /// Zone IDs by record name.
    zones: HashMap<String, String>,
}

/// What happened to one record.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// It already held this address.
    Current,
    /// It held `from`, and now holds the new address.
    Updated { from: String },
    /// There's no record of this type, which is fine for AAAA.
    Missing,
}

impl Updater {
    pub fn new(cf: &Cloudflare) -> Result<Updater> {
        let Some(token) = cf.token.clone().filter(|t| !t.trim().is_empty()) else {
            bail!("No Cloudflare token. Set ddns.cloudflare.token or CLOUDFLARE_API_TOKEN.");
        };
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .user_agent(super::USER_AGENT)
            .build()
            .into();
        Ok(Updater { agent, api: cf.api.trim_end_matches('/').into(), token, zones: HashMap::new() })
    }

    /// Points `name`'s A (`ip` is IPv4) or AAAA record at `ip`.
    pub fn sync(&mut self, name: &str, ip: &str) -> Result<Outcome> {
        let kind = if ip.contains(':') { "AAAA" } else { "A" };
        let zone = self.zone(name)?;
        let found = self.call("GET", &format!("/zones/{zone}/dns_records?type={kind}&name={name}"), None)?;
        let Some(record) = found.as_array().and_then(|a| a.first()) else {
            return Ok(Outcome::Missing);
        };
        let current = record.get("content").and_then(Value::as_str).unwrap_or_default().to_string();
        if current == ip {
            return Ok(Outcome::Current);
        }
        let id = record
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Cloudflare sent a record with no ID"))?;
        self.call("PATCH", &format!("/zones/{zone}/dns_records/{id}"), Some(json!({ "content": ip })))?;
        Ok(Outcome::Updated { from: current })
    }

    /// The zone a record is in: the longest of its parent names that Cloudflare has.
    fn zone(&mut self, name: &str) -> Result<String> {
        if let Some(z) = self.zones.get(name) {
            return Ok(z.clone());
        }
        let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let candidate = labels[i..].join(".");
            let found = self.call("GET", &format!("/zones?name={candidate}"), None)?;
            if let Some(id) =
                found.as_array().and_then(|a| a.first()).and_then(|z| z.get("id")).and_then(Value::as_str)
            {
                self.zones.insert(name.into(), id.into());
                return Ok(id.into());
            }
        }
        bail!("The token can't see a Cloudflare zone for {name}. Check the domain and the token's zone.")
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{path}", self.api);
        let auth = format!("Bearer {}", self.token);
        let res = match (method, body) {
            ("PATCH", Some(b)) => self
                .agent
                .patch(&url)
                .header("authorization", &auth)
                .header("content-type", "application/json")
                .send(b.to_string()),
            _ => self.agent.get(&url).header("authorization", &auth).call(),
        };
        let mut res = res.map_err(|e| anyhow!("Couldn't reach Cloudflare ({e})"))?;
        let status = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        let v: Value =
            serde_json::from_str(&text).map_err(|_| anyhow!("Cloudflare answered {status} with no JSON"))?;
        if v.get("success").and_then(Value::as_bool) != Some(true) {
            let msg = v
                .get("errors")
                .and_then(Value::as_array)
                .and_then(|e| e.first())
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("no reason given");
            bail!("Cloudflare refused ({status}): {msg}");
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::*;

    fn updater(server: &MockServer) -> Updater {
        Updater::new(&Cloudflare {
            token: Some("t".into()),
            records: vec!["home.example.com".into()],
            ipv6: true,
            api: server.base_url(),
        })
        .unwrap()
    }

    fn ok(result: Value) -> String {
        json!({ "success": true, "errors": [], "result": result }).to_string()
    }

    #[test]
    fn updates_only_when_the_address_differs() {
        let server = MockServer::start();
        let no_zone = server.mock(|when, then| {
            when.method(GET).path("/zones").query_param("name", "home.example.com");
            then.status(200).body(ok(json!([])));
        });
        let zone = server.mock(|when, then| {
            when.method(GET)
                .path("/zones")
                .query_param("name", "example.com")
                .header("authorization", "Bearer t");
            then.status(200).body(ok(json!([{ "id": "z1" }])));
        });
        let record = server.mock(|when, then| {
            when.method(GET)
                .path("/zones/z1/dns_records")
                .query_param("type", "A")
                .query_param("name", "home.example.com");
            then.status(200).body(ok(json!([{ "id": "r1", "content": "198.51.100.4", "proxied": false }])));
        });
        let patch = server.mock(|when, then| {
            when.method(PATCH)
                .path("/zones/z1/dns_records/r1")
                .json_body(json!({ "content": "203.0.113.7" }));
            then.status(200).body(ok(json!({ "id": "r1" })));
        });
        let mut u = updater(&server);
        assert_eq!(u.sync("home.example.com", "198.51.100.4").unwrap(), Outcome::Current);
        assert_eq!(
            u.sync("home.example.com", "203.0.113.7").unwrap(),
            Outcome::Updated { from: "198.51.100.4".into() }
        );
        no_zone.assert_calls(1);
        zone.assert_calls(1);
        record.assert_calls(2);
        patch.assert_calls(1);
    }

    #[test]
    fn says_why_cloudflare_refused() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/zones");
            then.status(403).body(
                json!({ "success": false, "errors": [{ "code": 9109, "message": "Invalid access token" }] })
                    .to_string(),
            );
        });
        let err = updater(&server).sync("home.example.com", "203.0.113.7").unwrap_err();
        assert_eq!(err.to_string(), "Cloudflare refused (403): Invalid access token");
    }

    #[test]
    fn a_missing_aaaa_record_is_not_an_error() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/zones");
            then.status(200).body(ok(json!([{ "id": "z1" }])));
        });
        server.mock(|when, then| {
            when.method(GET).path("/zones/z1/dns_records").query_param("type", "AAAA");
            then.status(200).body(ok(json!([])));
        });
        assert_eq!(updater(&server).sync("home.example.com", "2001:db8::1").unwrap(), Outcome::Missing);
    }
}
