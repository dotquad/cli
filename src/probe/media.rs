//! Plex and Jellyfin, read every minute: whether the server answers, who's watching what, and
//! whether each stream plays as it is or is converted on the fly, which is what slows a NAS
//! down. For Plex, whether it's reachable from outside the home; for Jellyfin, whether an update
//! is waiting.
//!
//! `media_down` and `media_up` follow the server, and `remote_access_down` and
//! `remote_access_up` Plex's remote access, each from a known state.

use std::net::IpAddr;

use serde_json::{Value, json};

use super::config::{Jellyfin, Plex};
use super::events::Event;
use super::{Probe, live, now};

pub fn check(p: &Probe) -> Vec<live::MediaServer> {
    let i = &p.cfg.integrations;
    let mut out = Vec::new();
    if let Some(cfg) = &i.plex {
        out.push(plex(p, cfg));
    }
    if let Some(cfg) = &i.jellyfin {
        out.push(jellyfin(p, cfg));
    }
    let before = p.live.lock().unwrap().integrations.media.clone();
    for e in changes(&before, &out) {
        p.emit(e);
    }
    out
}

/// One GET, as JSON. `Ok(None)` when the server answered but refused the key.
fn get(p: &Probe, url: &str, headers: &[(&str, String)]) -> Result<Option<Value>, String> {
    let mut r = p.http_insecure.get(url).header("accept", "application/json");
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    let mut res = r.call().map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let text = res.body_mut().read_to_string().unwrap_or_default();
    match status {
        200..=299 => serde_json::from_str(&text).map(Some).map_err(|_| "It didn't send JSON.".to_string()),
        401 | 403 => Ok(None),
        s => Err(format!("It answered {s}.")),
    }
}

// ---------------------------------------------------------------- Plex

pub(super) fn plex(p: &Probe, cfg: &Plex) -> live::MediaServer {
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut s = live::MediaServer {
        id: "plex".into(),
        name: "Plex".into(),
        url: base.clone(),
        checked_at: Some(now()),
        ..Default::default()
    };
    // /identity needs no token: it says whether the server is there at all.
    match get(p, &format!("{base}/identity"), &[]) {
        Ok(v) => {
            s.up = true;
            s.version = v.as_ref().and_then(|v| str_at(v, "/MediaContainer/version"));
        }
        Err(e) => {
            s.error = Some(format!("Plex isn't answering at {base}: {e}"));
            return s;
        }
    }
    let Some(token) = cfg.token.as_deref().filter(|t| !t.is_empty()) else {
        s.error = Some("Give Plex's token in Settings › Integrations › Plex to see who's watching.".into());
        return s;
    };
    let auth = [("x-plex-token", token.to_string())];
    let refused =
        || "Plex didn't accept the token. Find it again: Plex's help calls it the X-Plex-Token.".to_string();
    match get(p, &format!("{base}/"), &auth) {
        Ok(Some(v)) => {
            if let Some(n) = str_at(&v, "/MediaContainer/friendlyName") {
                s.name = n;
            }
        }
        Ok(None) => {
            s.error = Some(refused());
            return s;
        }
        Err(e) => {
            s.error = Some(format!("Couldn't read Plex: {e}"));
            return s;
        }
    }
    match get(p, &format!("{base}/status/sessions"), &auth) {
        Ok(Some(v)) => s.streams = read_plex_sessions(&v),
        Ok(None) => s.error = Some(refused()),
        Err(e) => s.error = Some(format!("Couldn't read what's playing: {e}")),
    }
    if let Ok(Some(v)) = get(p, &format!("{base}/myplex/account"), &auth) {
        (s.remote_access, s.remote_error) = read_plex_remote(&v);
    }
    s
}

/// `/status/sessions`: one entry for each stream.
pub fn read_plex_sessions(v: &Value) -> Vec<live::Stream> {
    let items = v.pointer("/MediaContainer/Metadata").and_then(Value::as_array).cloned().unwrap_or_default();
    items
        .iter()
        .map(|m| {
            let decision = |k: &str| m.pointer(&format!("/TranscodeSession/{k}")).and_then(Value::as_str);
            let transcode = decision("videoDecision") == Some("transcode")
                || decision("audioDecision") == Some("transcode");
            let title = what(
                str_at(m, "/type").as_deref().unwrap_or(""),
                str_at(m, "/title"),
                str_at(m, "/grandparentTitle"),
                m.get("parentIndex").and_then(Value::as_u64),
                m.get("index").and_then(Value::as_u64),
            );
            live::Stream {
                user: str_at(m, "/User/title").unwrap_or_default(),
                title,
                player: str_at(m, "/Player/title")
                    .or_else(|| str_at(m, "/Player/product"))
                    .unwrap_or_default(),
                state: str_at(m, "/Player/state").unwrap_or_else(|| "playing".into()),
                transcode,
                bandwidth_kbps: m.pointer("/Session/bandwidth").and_then(Value::as_u64),
                away: str_at(m, "/Session/location").as_deref() == Some("wan"),
            }
        })
        .collect()
}

/// `/myplex/account`: whether Plex can be reached from outside. None when it isn't signed in
/// to a Plex account, or remote access is off or still being checked.
pub fn read_plex_remote(v: &Value) -> (Option<bool>, Option<String>) {
    let a = v.get("MyPlex").unwrap_or(v);
    if a.get("signInState").and_then(Value::as_str) != Some("ok") {
        return (None, None);
    }
    let error = a.get("mappingError").and_then(Value::as_str).filter(|e| !e.is_empty()).map(String::from);
    match a.get("mappingState").and_then(Value::as_str) {
        Some("mapped") if error.is_none() => (Some(true), None),
        Some("failed" | "unreachable") => (Some(false), error),
        _ if error.is_some() => (Some(false), error),
        _ => (None, None),
    }
}

// ---------------------------------------------------------------- Jellyfin

pub(super) fn jellyfin(p: &Probe, cfg: &Jellyfin) -> live::MediaServer {
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut s = live::MediaServer {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: base.clone(),
        checked_at: Some(now()),
        ..Default::default()
    };
    match get(p, &format!("{base}/System/Info/Public"), &[]) {
        Ok(v) => {
            s.up = true;
            if let Some(v) = &v {
                s.version = str_at(v, "/Version");
                if let Some(n) = str_at(v, "/ServerName") {
                    s.name = n;
                }
            }
        }
        Err(e) => {
            s.error = Some(format!("Jellyfin isn't answering at {base}: {e}"));
            return s;
        }
    }
    let Some(key) = cfg.api_key.as_deref().filter(|k| !k.is_empty()) else {
        s.error = Some(
            "Give a Jellyfin API key in Settings › Integrations › Jellyfin to see who's watching.".into(),
        );
        return s;
    };
    // The newer header, and the older one for servers before 10.9.
    let auth =
        [("authorization", format!("MediaBrowser Token=\"{key}\"")), ("x-emby-token", key.to_string())];
    let refused = || "Jellyfin didn't accept the API key. Make one under Dashboard › API Keys.".to_string();
    match get(p, &format!("{base}/System/Info"), &auth) {
        Ok(Some(v)) => {
            s.update_available = v.get("HasUpdateAvailable").and_then(Value::as_bool).unwrap_or(false)
        }
        Ok(None) => {
            s.error = Some(refused());
            return s;
        }
        Err(e) => {
            s.error = Some(format!("Couldn't read Jellyfin: {e}"));
            return s;
        }
    }
    match get(p, &format!("{base}/Sessions?activeWithinSeconds=960"), &auth) {
        Ok(Some(v)) => s.streams = read_jellyfin_sessions(&v),
        Ok(None) => s.error = Some(refused()),
        Err(e) => s.error = Some(format!("Couldn't read what's playing: {e}")),
    }
    s
}

/// `/Sessions`: the ones playing something.
pub fn read_jellyfin_sessions(v: &Value) -> Vec<live::Stream> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            let item = x.get("NowPlayingItem")?;
            let kind = match item.get("Type").and_then(Value::as_str).unwrap_or("") {
                "Episode" => "episode",
                "Audio" => "track",
                "Movie" => "movie",
                _ => "",
            };
            let artist = item
                .get("Artists")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(String::from);
            let title = what(
                kind,
                str_at(item, "/Name"),
                if kind == "track" { artist } else { str_at(item, "/SeriesName") },
                item.get("ParentIndexNumber").and_then(Value::as_u64),
                item.get("IndexNumber").and_then(Value::as_u64),
            );
            let paused = x.pointer("/PlayState/IsPaused").and_then(Value::as_bool).unwrap_or(false);
            let away = str_at(x, "/RemoteEndPoint")
                .and_then(|a| a.parse::<IpAddr>().ok())
                .is_some_and(|ip| !at_home(ip));
            Some(live::Stream {
                user: str_at(x, "/UserName").unwrap_or_default(),
                title,
                player: str_at(x, "/DeviceName").or_else(|| str_at(x, "/Client")).unwrap_or_default(),
                state: if paused { "paused" } else { "playing" }.into(),
                transcode: str_at(x, "/PlayState/PlayMethod").as_deref() == Some("Transcode"),
                bandwidth_kbps: x
                    .pointer("/TranscodingInfo/Bitrate")
                    .and_then(Value::as_u64)
                    .map(|b| b / 1000),
                away,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- both

/// A private, link-local or loopback address: someone at home.
pub(super) fn at_home(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64
        }
        IpAddr::V6(a) => {
            a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn str_at(v: &Value, path: &str) -> Option<String> {
    v.pointer(path).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from)
}

/// What's playing, in words: "Severance · S2 E4", "Artist · Song" or the film's title.
fn what(
    kind: &str,
    title: Option<String>,
    parent: Option<String>,
    season: Option<u64>,
    episode: Option<u64>,
) -> String {
    let title = title.unwrap_or_default();
    match (kind, parent) {
        ("episode", Some(show)) => match (season, episode) {
            (Some(s), Some(e)) => format!("{show} · S{s} E{e}"),
            _ => format!("{show} · {title}"),
        },
        ("track", Some(artist)) => format!("{artist} · {title}"),
        _ => title,
    }
}

pub fn changes(before: &[live::MediaServer], now_: &[live::MediaServer]) -> Vec<Event> {
    let mut events = Vec::new();
    for s in now_ {
        let Some(o) = before.iter().find(|o| o.id == s.id) else { continue };
        if o.up && !s.up {
            events.push(
                Event::new(
                    "media_down",
                    &s.name,
                    format!("{} isn't answering. Nothing can play until it's back.", o.name),
                )
                .with(json!({ "server": s.id, "error": s.error })),
            );
        } else if !o.up && s.up {
            events.push(
                Event::new("media_up", &s.name, format!("{} is answering again.", s.name))
                    .with(json!({ "server": s.id })),
            );
        }
        match (o.remote_access, s.remote_access) {
            (Some(true), Some(false)) => events.push(
                Event::new(
                    "remote_access_down",
                    &s.name,
                    format!(
                        "{} can't be reached from outside your home{}. People away can't watch until it's fixed: check Remote Access in Plex's settings, and the router.",
                        s.name,
                        s.remote_error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default()
                    ),
                )
                .with(json!({ "server": s.id, "error": s.remote_error })),
            ),
            (Some(false), Some(true)) => events.push(
                Event::new("remote_access_up", &s.name, format!("{} can be reached from outside your home again.", s.name))
                    .with(json!({ "server": s.id })),
            ),
            _ => {}
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::Config;
    use crate::probe::store::Store;
    use httpmock::prelude::*;

    #[test]
    fn asks_each_server_with_its_key() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/plex/identity");
            then.status(200).json_body(json!({ "MediaContainer": { "version": "1.41.3" } }));
        });
        server.mock(|when, then| {
            when.method(GET).path("/plex/").header("x-plex-token", "PT");
            then.status(200).json_body(json!({ "MediaContainer": { "friendlyName": "UGREEN NAS" } }));
        });
        let sessions = server.mock(|when, then| {
            when.method(GET).path("/plex/status/sessions").header("x-plex-token", "PT");
            then.status(200).json_body(json!({ "MediaContainer": { "Metadata": [
                { "type": "movie", "title": "Arrival", "User": { "title": "Sam" }, "Player": { "title": "TV", "state": "playing" } }
            ] } }));
        });
        server.mock(|when, then| {
            when.method(GET).path("/plex/myplex/account").header("x-plex-token", "PT");
            then.status(200)
                .json_body(json!({ "MyPlex": { "signInState": "ok", "mappingState": "mapped" } }));
        });
        server.mock(|when, then| {
            when.method(GET).path("/jf/System/Info/Public");
            then.status(200).json_body(json!({ "ServerName": "Den", "Version": "10.10.3" }));
        });
        server.mock(|when, then| {
            when.method(GET).path("/jf/System/Info").header("authorization", "MediaBrowser Token=\"JK\"");
            then.status(401);
        });
        let yaml = format!(
            "integrations:\n  plex: {{ url: '{}', token: PT }}\n  jellyfin: {{ url: '{}', api_key: JK }}\n",
            server.url("/plex"),
            server.url("/jf")
        );
        let dir = std::env::temp_dir().join(format!("dq-media-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = Probe::new(Config::parse(&yaml).unwrap(), &dir, Store::memory(), false);
        let got = check(&p);
        sessions.assert();
        assert_eq!(got[0].name, "UGREEN NAS");
        assert_eq!(got[0].version.as_deref(), Some("1.41.3"));
        assert_eq!(got[0].streams[0].title, "Arrival");
        assert_eq!(got[0].remote_access, Some(true));
        assert!(got[1].up, "it answered, even if it refused the key");
        assert_eq!(got[1].name, "Den");
        assert!(got[1].error.as_deref().unwrap().contains("didn't accept the API key"));
    }

    #[test]
    fn reads_plex_streams() {
        let v = json!({ "MediaContainer": { "size": 2, "Metadata": [
            { "type": "episode", "title": "Chikhai Bardo", "grandparentTitle": "Severance", "parentIndex": 2, "index": 4,
              "User": { "title": "Sam" }, "Player": { "title": "Living Room TV", "state": "playing" },
              "Session": { "bandwidth": 12000, "location": "lan" },
              "TranscodeSession": { "videoDecision": "transcode", "audioDecision": "copy" } },
            { "type": "movie", "title": "Arrival", "User": { "title": "Alex" },
              "Player": { "product": "Plex for iOS", "state": "paused" }, "Session": { "location": "wan" } }
        ] } });
        let s = read_plex_sessions(&v);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].title, "Severance · S2 E4");
        assert!(s[0].transcode);
        assert_eq!(s[0].bandwidth_kbps, Some(12000));
        assert!(!s[0].away);
        assert_eq!(s[1].player, "Plex for iOS");
        assert_eq!(s[1].state, "paused");
        assert!(!s[1].transcode);
        assert!(s[1].away);
    }

    #[test]
    fn reads_plex_remote_access() {
        let ok = json!({ "MyPlex": { "signInState": "ok", "mappingState": "mapped", "mappingError": "" } });
        assert_eq!(read_plex_remote(&ok), (Some(true), None));
        let bad = json!({ "MyPlex": { "signInState": "ok", "mappingState": "failed", "mappingError": "unreachable" } });
        assert_eq!(read_plex_remote(&bad), (Some(false), Some("unreachable".into())));
        let off = json!({ "MyPlex": { "signInState": "none" } });
        assert_eq!(read_plex_remote(&off), (None, None));
    }

    #[test]
    fn reads_jellyfin_streams() {
        let v = json!([
            { "UserName": "Sam", "DeviceName": "Shield", "RemoteEndPoint": "192.168.1.40",
              "NowPlayingItem": { "Type": "Audio", "Name": "Teardrop", "Artists": ["Massive Attack"] },
              "PlayState": { "IsPaused": false, "PlayMethod": "DirectPlay" } },
            { "UserName": "Alex", "Client": "Jellyfin Web", "RemoteEndPoint": "203.0.113.9",
              "NowPlayingItem": { "Type": "Movie", "Name": "Arrival" },
              "PlayState": { "IsPaused": true, "PlayMethod": "Transcode" }, "TranscodingInfo": { "Bitrate": 8000000 } },
            { "UserName": "Idle", "PlayState": {} }
        ]);
        let s = read_jellyfin_sessions(&v);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].title, "Massive Attack · Teardrop");
        assert!(!s[0].transcode && !s[0].away);
        assert_eq!(s[1].player, "Jellyfin Web");
        assert!(s[1].transcode && s[1].away);
        assert_eq!(s[1].state, "paused");
        assert_eq!(s[1].bandwidth_kbps, Some(8000));
    }

    #[test]
    fn raises_media_events_from_a_known_state() {
        let srv = |up: bool, remote: Option<bool>| live::MediaServer {
            id: "plex".into(),
            name: "NAS".into(),
            up,
            remote_access: remote,
            ..Default::default()
        };
        assert!(changes(&[], &[srv(false, None)]).is_empty(), "the first reading is the starting point");
        let e = changes(&[srv(true, Some(true))], &[srv(false, Some(true))]);
        assert_eq!(e.iter().map(|e| e.kind).collect::<Vec<_>>(), vec!["media_down"]);
        assert_eq!(changes(&[srv(false, None)], &[srv(true, None)])[0].kind, "media_up");
        let e = changes(&[srv(true, Some(true))], &[srv(true, Some(false))]);
        assert_eq!(e[0].kind, "remote_access_down");
        assert!(e[0].message.contains("outside your home"));
        assert_eq!(changes(&[srv(true, Some(false))], &[srv(true, Some(true))])[0].kind, "remote_access_up");
        assert!(changes(&[srv(true, None)], &[srv(true, Some(false))]).is_empty());
    }
}
