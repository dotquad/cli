//! Sends events to ntfy, Discord, Slack, Pushover or any URL that takes JSON.

use std::time::Duration;

use anyhow::{Result, anyhow};
use serde_json::json;

use super::config::Webhook;
use super::events::Event;

pub struct Sender {
    agent: ureq::Agent,
    hooks: Vec<Webhook>,
}

impl Sender {
    pub fn new(hooks: Vec<Webhook>) -> Sender {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .user_agent(super::USER_AGENT)
            .build()
            .into();
        Sender { agent, hooks }
    }

    /// Sends one event to every webhook that wants it, trying each a second time after a
    /// pause. Failures are logged, not raised: one dead webhook mustn't stop the others.
    pub fn send(&self, e: &Event) {
        for hook in self.hooks.iter().filter(|h| wants(h, e)) {
            let result = self.deliver(hook, e).or_else(|_| {
                std::thread::sleep(Duration::from_secs(5));
                self.deliver(hook, e)
            });
            if let Err(err) = result {
                super::log(&format!("Webhook {} didn't take the {} event: {err}", name(hook), e.kind));
            }
        }
    }

    fn deliver(&self, hook: &Webhook, e: &Event) -> Result<()> {
        let res = if let Some(url) = &hook.ntfy {
            self.agent
                .post(url)
                .header("title", e.title())
                .header("tags", if e.is_bad() { "warning" } else { "white_check_mark" })
                .header("priority", if e.is_bad() { "4" } else { "3" })
                .send(e.message.as_str())
        } else if let Some(url) = &hook.discord {
            self.post_json(url, json!({ "content": format!("**{}**: {}", e.title(), e.message) }))
        } else if let Some(url) = &hook.slack {
            self.post_json(url, json!({ "text": format!("*{}*: {}", e.title(), e.message) }))
        } else if let Some(p) = &hook.pushover {
            self.agent.post(&p.api).send_form([
                ("token", p.token.as_str()),
                ("user", p.user.as_str()),
                ("title", e.title()),
                ("message", e.message.as_str()),
            ])
        } else if let Some(url) = &hook.json {
            self.post_json(url, serde_json::to_value(e)?)
        } else {
            return Ok(());
        };
        let res = res.map_err(|err| anyhow!("{err}"))?;
        let status = res.status().as_u16();
        if (200..300).contains(&status) { Ok(()) } else { Err(anyhow!("it answered {status}")) }
    }

    fn post_json(
        &self,
        url: &str,
        body: serde_json::Value,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        self.agent.post(url).header("content-type", "application/json").send(body.to_string())
    }
}

fn wants(hook: &Webhook, e: &Event) -> bool {
    hook.events.is_empty() || hook.events.iter().any(|k| k == e.kind)
}

/// Which webhook, for the log, without its secret path.
fn name(hook: &Webhook) -> String {
    let host = |u: &str| u.split('/').nth(2).unwrap_or(u).to_string();
    if let Some(u) = &hook.ntfy {
        format!("ntfy ({})", host(u))
    } else if hook.discord.is_some() {
        "Discord".into()
    } else if hook.slack.is_some() {
        "Slack".into()
    } else if hook.pushover.is_some() {
        "Pushover".into()
    } else if let Some(u) = &hook.json {
        format!("JSON ({})", host(u))
    } else {
        "?".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::Pushover;
    use httpmock::prelude::*;

    fn event() -> Event {
        Event::new("service_down", "NAS", "NAS isn't answering: connection refused.")
    }

    #[test]
    fn formats_each_kind() {
        let server = MockServer::start();
        let ntfy = server.mock(|when, then| {
            when.method(POST)
                .path("/topic")
                .header("title", "Service down")
                .header("tags", "warning")
                .body("NAS isn't answering: connection refused.");
            then.status(200);
        });
        let discord = server.mock(|when, then| {
            when.method(POST).path("/discord").json_body(
                json!({ "content": "**Service down**: NAS isn't answering: connection refused." }),
            );
            then.status(204);
        });
        let slack = server.mock(|when, then| {
            when.method(POST)
                .path("/slack")
                .json_body(json!({ "text": "*Service down*: NAS isn't answering: connection refused." }));
            then.status(200);
        });
        let pushover = server.mock(|when, then| {
            when.method(POST)
                .path("/pushover")
                .form_urlencoded_tuple("user", "u")
                .form_urlencoded_tuple("title", "Service down");
            then.status(200);
        });
        let raw = server.mock(|when, then| {
            when.method(POST)
                .path("/json")
                .json_body_includes(r#"{ "kind": "service_down", "target": "NAS" }"#);
            then.status(200);
        });
        let url = |p: &str| Some(server.url(p));
        let hooks = vec![
            Webhook { ntfy: url("/topic"), ..Default::default() },
            Webhook { discord: url("/discord"), ..Default::default() },
            Webhook { slack: url("/slack"), ..Default::default() },
            Webhook {
                pushover: Some(Pushover {
                    token: "t".into(),
                    user: "u".into(),
                    api: server.url("/pushover"),
                }),
                ..Default::default()
            },
            Webhook { json: url("/json"), ..Default::default() },
            // Filtered out.
            Webhook { json: url("/json"), events: vec!["ip_changed".into()], ..Default::default() },
        ];
        Sender::new(hooks).send(&event());
        ntfy.assert();
        discord.assert();
        slack.assert();
        pushover.assert();
        raw.assert_calls(1);
    }

    #[test]
    fn names_hooks_without_their_secrets() {
        let h = Webhook {
            discord: Some("https://discord.com/api/webhooks/1/secret".into()),
            ..Default::default()
        };
        assert_eq!(name(&h), "Discord");
        let h = Webhook { ntfy: Some("https://ntfy.sh/private-topic".into()), ..Default::default() };
        assert_eq!(name(&h), "ntfy (ntfy.sh)");
    }
}
