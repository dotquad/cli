//! Sends events to ntfy, Discord, Slack, Pushover, Telegram, Microsoft Teams, Gotify, Home
//! Assistant or any URL that takes JSON.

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

    /// One try at one notification, for Settings' Test button.
    pub fn try_one(&self, hook: &Webhook, e: &Event) -> Result<()> {
        self.deliver(hook, e)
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
            // Problems get the chosen priority; good news never rings louder than normal.
            let chosen = p.priority.unwrap_or(0);
            let priority = if e.is_bad() { chosen } else { chosen.min(0) }.to_string();
            let mut form = vec![
                ("token", p.token.as_str()),
                ("user", p.user.as_str()),
                ("title", e.title()),
                ("message", e.message.as_str()),
                ("priority", priority.as_str()),
            ];
            if let Some(d) = p.device.as_deref().filter(|d| !d.is_empty()) {
                form.push(("device", d));
            }
            if let Some(snd) = p.sound.as_deref().filter(|s| !s.is_empty()) {
                form.push(("sound", snd));
            }
            self.agent.post(&p.api).send_form(form)
        } else if let Some(t) = &hook.telegram {
            let url = format!("{}/bot{}/sendMessage", t.api.trim_end_matches('/'), t.token);
            self.post_json(
                &url,
                json!({ "chat_id": t.chat, "text": format!("{}\n{}", e.title(), e.message) }),
            )
        } else if let Some(url) = &hook.teams {
            self.post_json(url, teams_card(e))
        } else if let Some(g) = &hook.gotify {
            let url = format!("{}/message", g.url.trim_end_matches('/'));
            self.agent.post(&url).header("x-gotify-key", &g.token).header("content-type", "application/json").send(
                json!({ "title": e.title(), "message": e.message, "priority": if e.is_bad() { 8 } else { 4 } })
                    .to_string(),
            )
        } else if let Some(h) = &hook.home_assistant {
            let url = format!("{}/api/services/notify/{}", h.url.trim_end_matches('/'), h.notify.trim());
            self.agent
                .post(&url)
                .header("authorization", &format!("Bearer {}", h.token))
                .header("content-type", "application/json")
                .send(json!({ "title": e.title(), "message": e.message }).to_string())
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

/// An Adaptive Card, which a Teams Workflows webhook posts to its channel.
fn teams_card(e: &Event) -> serde_json::Value {
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    { "type": "TextBlock", "text": e.title(), "weight": "Bolder", "size": "Medium", "wrap": true,
                      "color": if e.is_bad() { "Attention" } else { "Default" } },
                    { "type": "TextBlock", "text": e.message, "wrap": true }
                ]
            }
        }]
    })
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
    } else if hook.telegram.is_some() {
        "Telegram".into()
    } else if hook.teams.is_some() {
        "Microsoft Teams".into()
    } else if let Some(g) = &hook.gotify {
        format!("Gotify ({})", host(&g.url))
    } else if let Some(h) = &hook.home_assistant {
        format!("Home Assistant ({})", host(&h.url))
    } else if let Some(u) = &hook.json {
        format!("JSON ({})", host(u))
    } else {
        "?".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::{Gotify, HomeAssistant, Pushover, Telegram};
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
                .form_urlencoded_tuple("title", "Service down")
                .form_urlencoded_tuple("priority", "1")
                .form_urlencoded_tuple("sound", "siren")
                .form_urlencoded_tuple("device", "phone");
            then.status(200);
        });
        let raw = server.mock(|when, then| {
            when.method(POST)
                .path("/json")
                .json_body_includes(r#"{ "kind": "service_down", "target": "NAS" }"#);
            then.status(200);
        });
        let telegram = server.mock(|when, then| {
            when.method(POST).path("/botT0K/sendMessage").json_body(
                json!({ "chat_id": "42", "text": "Service down\nNAS isn't answering: connection refused." }),
            );
            then.status(200);
        });
        let teams = server.mock(|when, then| {
            when.method(POST).path("/teams").json_body_includes(r#"{ "type": "message" }"#);
            then.status(202);
        });
        let gotify = server.mock(|when, then| {
            when.method(POST)
                .path("/gotify/message")
                .header("x-gotify-key", "g")
                .json_body(json!({ "title": "Service down", "message": "NAS isn't answering: connection refused.", "priority": 8 }));
            then.status(200);
        });
        let ha = server.mock(|when, then| {
            when.method(POST)
                .path("/ha/api/services/notify/mobile_app_phone")
                .header("authorization", "Bearer h")
                .json_body(
                    json!({ "title": "Service down", "message": "NAS isn't answering: connection refused." }),
                );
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
                    device: Some("phone".into()),
                    priority: Some(1),
                    sound: Some("siren".into()),
                    api: server.url("/pushover"),
                }),
                ..Default::default()
            },
            Webhook { json: url("/json"), ..Default::default() },
            Webhook {
                telegram: Some(Telegram { token: "T0K".into(), chat: "42".into(), api: server.url("") }),
                ..Default::default()
            },
            Webhook { teams: url("/teams"), ..Default::default() },
            Webhook {
                gotify: Some(Gotify { url: server.url("/gotify"), token: "g".into() }),
                ..Default::default()
            },
            Webhook {
                home_assistant: Some(HomeAssistant {
                    url: server.url("/ha"),
                    token: "h".into(),
                    notify: "mobile_app_phone".into(),
                }),
                ..Default::default()
            },
            // Filtered out.
            Webhook { json: url("/json"), events: vec!["ip_changed".into()], ..Default::default() },
        ];
        Sender::new(hooks).send(&event());
        ntfy.assert();
        discord.assert();
        slack.assert();
        pushover.assert();
        telegram.assert();
        teams.assert();
        gotify.assert();
        ha.assert();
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
