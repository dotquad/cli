//! Docker: the containers on the probe's host and their health, read every minute. Off by
//! default, since it needs the Docker socket, which gives full control of the host. A read-only
//! socket proxy (such as tecnativa/docker-socket-proxy with CONTAINERS=1) is the better way in:
//! give its address as `url`.
//!
//! A container is a problem when its health check fails, it keeps restarting, or it stopped
//! with an error. One stopped cleanly isn't. `container_down` and `container_up` follow the
//! change from a known state.

use serde_json::{Value, json};

use super::config::Docker;
use super::events::Event;
use super::{Probe, live, now};

pub fn check(p: &Probe, cfg: &Docker) -> live::Docker {
    let at = now();
    let got = match &cfg.url {
        Some(u) => {
            let url = format!("{}/containers/json?all=true", u.trim_end_matches('/'));
            p.http.get(&url).call().map_err(|e| e.to_string()).and_then(|mut res| {
                let text = res.body_mut().read_to_string().unwrap_or_default();
                serde_json::from_str::<Value>(&text).map_err(|_| "Docker didn't send JSON.".to_string())
            })
        }
        None => super::integrations::unix_get(&cfg.socket, "docker", "/containers/json?all=true").map_err(|e| {
            format!("Couldn't read Docker ({e}). Mount its socket read-only: -v /var/run/docker.sock:/var/run/docker.sock:ro")
        }),
    };
    let mut d = match got {
        Ok(v) => live::Docker { containers: read(&v), checked_at: Some(at), ..Default::default() },
        Err(e) => live::Docker { error: Some(e), checked_at: Some(at), ..Default::default() },
    };
    let before = p.live.lock().unwrap().integrations.docker.clone();
    if let Some(b) = &before {
        for c in &mut d.containers {
            if let Some(o) = b.containers.iter().find(|o| o.name == c.name) {
                c.since = if o.problem == c.problem { o.since } else { Some(at) };
            }
        }
        for e in changes(b, &d) {
            p.emit(e);
        }
    }
    d
}

/// `/containers/json?all=true`: names, images, states and the health in the status text.
pub fn read(v: &Value) -> Vec<live::Container> {
    let mut out: Vec<live::Container> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let name = c
                .get("Names")
                .and_then(Value::as_array)
                .and_then(|n| n.first())
                .and_then(Value::as_str)?
                .trim_start_matches('/')
                .to_string();
            let state = c.get("State").and_then(Value::as_str).unwrap_or("").to_string();
            let status = c.get("Status").and_then(Value::as_str).unwrap_or("").to_string();
            let health = if status.contains("(unhealthy)") {
                Some("unhealthy")
            } else if status.contains("(healthy)") {
                Some("healthy")
            } else if status.contains("(health: starting)") {
                Some("starting")
            } else {
                None
            };
            let crashed = state == "exited" && !status.starts_with("Exited (0)");
            let problem =
                health == Some("unhealthy") || crashed || matches!(state.as_str(), "restarting" | "dead");
            Some(live::Container {
                name,
                image: c.get("Image").and_then(Value::as_str).unwrap_or("").to_string(),
                state,
                health: health.map(String::from),
                status,
                problem,
                since: None,
            })
        })
        .collect();
    out.sort_by(|a, b| b.problem.cmp(&a.problem).then(a.name.cmp(&b.name)));
    out
}

pub fn changes(before: &live::Docker, now_: &live::Docker) -> Vec<Event> {
    if before.error.is_some() || now_.error.is_some() {
        return Vec::new();
    }
    let mut events = Vec::new();
    for c in &now_.containers {
        let Some(o) = before.containers.iter().find(|o| o.name == c.name) else { continue };
        if c.problem && !o.problem {
            let why = match (c.health.as_deref(), c.state.as_str()) {
                (Some("unhealthy"), _) => "its health check is failing".to_string(),
                (_, "restarting") => "it keeps restarting".to_string(),
                _ => format!("it stopped: {}", c.status),
            };
            events.push(
                Event::new("container_down", &c.name, format!("Container {} is in trouble: {why}.", c.name))
                    .with(json!({ "state": c.state, "health": c.health, "image": c.image })),
            );
        } else if !c.problem && o.problem {
            events.push(
                Event::new("container_up", &c.name, format!("Container {} is running again.", c.name))
                    .with(json!({ "state": c.state, "health": c.health })),
            );
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_containers_and_their_health() {
        let v = json!([
            { "Names": ["/jellyfin"], "Image": "jellyfin/jellyfin", "State": "running", "Status": "Up 2 hours (healthy)" },
            { "Names": ["/db"], "Image": "postgres:17", "State": "running", "Status": "Up 5 minutes (unhealthy)" },
            { "Names": ["/backup"], "Image": "restic", "State": "exited", "Status": "Exited (0) 3 hours ago" },
            { "Names": ["/app"], "Image": "app", "State": "exited", "Status": "Exited (137) 1 minute ago" }
        ]);
        let c = read(&v);
        let problems: Vec<_> = c.iter().filter(|c| c.problem).map(|c| c.name.as_str()).collect();
        assert_eq!(problems, vec!["app", "db"]);
        assert_eq!(c.iter().find(|c| c.name == "jellyfin").unwrap().health.as_deref(), Some("healthy"));
        assert!(!c.iter().find(|c| c.name == "backup").unwrap().problem);
    }

    #[test]
    fn raises_container_events() {
        let one = |problem: bool, health: Option<&str>| live::Docker {
            containers: vec![live::Container {
                name: "db".into(),
                state: "running".into(),
                health: health.map(String::from),
                problem,
                ..Default::default()
            }],
            ..Default::default()
        };
        let e = changes(&one(false, Some("healthy")), &one(true, Some("unhealthy")));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "container_down");
        assert!(e[0].message.contains("health check"));
        assert_eq!(changes(&one(true, None), &one(false, None))[0].kind, "container_up");
    }
}
