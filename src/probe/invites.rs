//! Inviting a person: an admin's Dotquad Net makes an invite link, the person's Net accepts it,
//! and an admin approves the device by name before it can read anything.
//!
//! The link carries a 128-bit secret after its `#`, so it never reaches a web server or a chat
//! app's link preview; only Net sends it, to the probe, over HTTPS, pinned to the probe's
//! certificate. The secret is stored hashed and works once. Accepting gives the person's
//! device its token at once, but the token reads nothing until an admin approves it, so a
//! forwarded or stolen link alone gets no one in.

use serde::Deserialize;
use serde_json::{Value, json};

use super::events::Event;
use super::pairing;
use super::server::{Reply, Req, Who, json_reply, text, who};
use super::store::{Invite, Role};
use super::{Probe, log, now};

/// How long an invite can be: one hour, a day or a week.
pub const HOURS: [i64; 3] = [1, 24, 168];
/// Open invites at once, so a stolen admin device can't flood the list.
const MAX_OPEN: usize = 20;

/// Short, plain words for the optional check on a call: both screens show the same two.
const WORDS: &[&str] = &[
    "amber", "anchor", "apple", "arrow", "badger", "bamboo", "basil", "beacon", "birch", "bison", "breeze",
    "brook", "cactus", "canyon", "cedar", "cherry", "cloud", "clover", "comet", "coral", "cotton", "crane",
    "daisy", "delta", "desert", "dolphin", "ember", "falcon", "fern", "fig", "forest", "fox", "garnet",
    "ginger", "glacier", "harbor", "hazel", "heron", "honey", "island", "ivy", "jade", "jasmine", "kettle",
    "koala", "lagoon", "lantern", "lemon", "lily", "lotus", "maple", "meadow", "mango", "marble", "meteor",
    "mint", "moss", "nectar", "oak", "ocean", "olive", "orbit", "otter", "panda", "pebble", "pepper", "pine",
    "planet", "plum", "pony", "quartz", "rain", "raven", "reef", "river", "robin", "rocket", "rose",
    "saffron", "sage", "sail", "salmon", "sky", "snow", "sparrow", "spruce", "star", "stone", "summit",
    "sunset", "thistle", "thunder", "tiger", "tulip", "valley", "velvet", "violet", "walnut", "willow",
    "wolf", "zebra",
];

pub fn route(p: &Probe, req: &Req, path: &str) -> Reply {
    if !req.secure {
        return text(404, "Invites work only over HTTPS: the https_listen port, 8443 unless changed.\n");
    }
    match (req.method.as_str(), path) {
        ("POST", "/api/v1/invites/accept") => accept(p, req),
        ("GET", "/api/v1/invites/mine") => mine(p, req),
        ("GET", "/api/v1/invites") => admin(p, req).map_or_else(|r| r, |_| list(p)),
        ("POST", "/api/v1/invites") => admin(p, req).map_or_else(|r| r, |by| create(p, req, &by)),
        ("POST", "/api/v1/invites/approve") => admin(p, req).map_or_else(|r| r, |by| approve(p, req, &by)),
        ("POST", "/api/v1/invites/cancel") => admin(p, req).map_or_else(|r| r, |by| cancel(p, req, &by)),
        ("GET", "/api/v1/devices") => admin(p, req).map_or_else(|r| r, |_| people(p, req)),
        ("POST", "/api/v1/ai-apps") => admin(p, req).map_or_else(|r| r, |by| add_ai(p, req, &by)),
        ("POST", "/api/v1/devices/role" | "/api/v1/devices/unpair") => {
            admin(p, req).map_or_else(|r| r, |by| change(p, req, path, &by))
        }
        _ => text(405, "Not supported.\n"),
    }
}

/// Who may invite and approve: a paired app with admin access, or the probe's token. A browser
/// can't: approving asks Face ID, in Dotquad Net.
fn admin(p: &Probe, req: &Req) -> Result<String, Reply> {
    match who(p, req) {
        Who::Owner => Ok("the probe's token".into()),
        Who::Device(d) if d.is_browser() => {
            Err(text(403, "Invite and approve people in Dotquad Net, which asks Face ID.\n"))
        }
        Who::Device(d) if d.role == Role::Admin => Ok(d.name),
        Who::Device(_) => Err(text(403, "Only a device with admin access can invite people.\n")),
        _ => Err(text(401, "This needs a paired device's token: Authorization: Bearer <token>\n")
            .with("www-authenticate", "Bearer")),
    }
}

#[derive(Deserialize)]
struct New {
    name: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    hours: Option<i64>,
    /// Who it's from, as the person knows them: "Jordan". Without it, the admin device's name.
    #[serde(default)]
    from: Option<String>,
}

fn create(p: &Probe, req: &Req, by: &str) -> Reply {
    let Ok(new) = serde_json::from_slice::<New>(&req.body) else {
        return text(400, "Send JSON: {\"name\": \"Alex\", \"role\": \"read\", \"hours\": 24}\n");
    };
    let name = clean(&new.name, 40);
    if name.is_empty() {
        return text(400, "Give the person's name.\n");
    }
    let role = match new.role.as_deref() {
        Some("admin") => Role::Admin,
        Some("report") => Role::Report,
        _ => Role::Read,
    };
    let device = by;
    let from = new.from.as_deref().map(|f| clean(f, 40)).filter(|f| !f.is_empty());
    let by = from.as_deref().unwrap_or(device);
    let hours = new.hours.unwrap_or(24);
    if !HOURS.contains(&hours) {
        return text(400, "An invite lasts 1, 24 or 168 hours.\n");
    }
    let Some(port) = super::signin::https_port(p) else {
        return text(404, "Invites need HTTPS, and it's off on this probe (https_listen: off).\n");
    };
    let fingerprint = match pairing::identity(&p.data, &p.name()) {
        Ok(id) => id.fingerprint,
        Err(e) => return text(500, &format!("Couldn't read the probe's certificate ({e:#}).\n")),
    };
    let at = now();
    let store = p.store.lock().unwrap();
    if store.invites(at).map(|i| i.len()).unwrap_or(0) >= MAX_OPEN {
        return text(429, "There are too many open invites. Cancel some first.\n");
    }
    let secret = format!("dqi_{}", pairing::new_id());
    let expires_at = at + hours * 3600;
    let id = match store.add_invite(&pairing::hash(&secret), &name, role, by, at, expires_at) {
        Ok(id) => id,
        Err(e) => return text(500, &format!("Couldn't store the invite ({e}).\n")),
    };
    drop(store);
    log(&format!("{by} invited {name} on {device} ({} access, for {hours} h).", role.as_str()));
    let hosts = hosts(p, req);
    let link = invite_url(&hosts, port, &fingerprint, &secret, &p.name(), &name, role, by, expires_at);
    json_reply(&json!({
        "invite": { "id": id, "name": name, "role": role, "invited_by": by, "created_at": at,
                    "expires_at": expires_at, "state": "open" },
        "link": link,
        "hosts": hosts,
    }))
}

fn list(p: &Probe) -> Reply {
    match p.store.lock().unwrap().invites(now()) {
        Ok(all) => json_reply(&json!({ "invites": all.iter().map(describe).collect::<Vec<_>>() })),
        Err(e) => text(500, &format!("Couldn't read the invites ({e}).\n")),
    }
}

fn describe(i: &Invite) -> Value {
    json!({
        "id": i.id,
        "name": i.name,
        "role": i.role,
        "invited_by": i.invited_by,
        "created_at": i.created_at,
        "expires_at": i.expires_at,
        "state": if i.accepted_at.is_some() { "waiting" } else { "open" },
        "device": i.device_name,
        "accepted_at": i.accepted_at,
        "network": i.network,
        "words": i.words,
    })
}

#[derive(Deserialize)]
struct Accept {
    secret: String,
    name: String,
}

fn accept(p: &Probe, req: &Req) -> Reply {
    let Ok(a) = serde_json::from_slice::<Accept>(&req.body) else {
        return text(400, "Send JSON: {\"secret\": \"dqi_…\", \"name\": \"this device's name\"}\n");
    };
    let device = clean(&a.name, 40);
    if device.is_empty() {
        return text(400, "Give the device's name.\n");
    }
    let at = now();
    let store = p.store.lock().unwrap();
    let invite = match store.invite_by_secret(&pairing::hash(a.secret.trim()), at) {
        Ok(Some(i)) => i,
        Ok(None) => {
            drop(store);
            // A wrong secret counts with wrong pairing codes.
            super::server::wrong_code(p);
            return text(403, "That invite is wrong, cancelled or expired. Ask for a new one.\n");
        }
        Err(_) => return text(500, "Couldn't check the invite.\n"),
    };
    if invite.accepted_at.is_some() {
        return text(409, "This invite was already used. Ask for a new one.\n");
    }
    *p.pair_failures.lock().unwrap() = 0;
    let token = pairing::new_token();
    let words = two_words();
    // The person's name first: iPhone and iPad tell apps only the model.
    let device_name = format!("{} ({device})", invite.name);
    let network = super::signin::network(req.peer);
    if let Err(e) = store.accept_invite(invite.id, &device_name, &pairing::hash(&token), at, network, &words)
    {
        return text(500, &format!("Couldn't accept the invite ({e}).\n"));
    }
    drop(store);
    let access = access(invite.role);
    let from = match network {
        "home" => "the home network",
        "tailnet" => "the tailnet",
        _ => "outside the home network",
    };
    p.emit(Event::new(
        "invite_accepted",
        invite.name.clone(),
        format!(
            "{device_name} accepted {}'s invite from {from} and is waiting for an admin to approve it in Dotquad Net ({access} access).",
            invite.invited_by
        ),
    ));
    json_reply(&json!({
        "token": token,
        "words": words,
        "invite": describe(&Invite { accepted_at: Some(at), device_name: Some(device_name.clone()),
                                     network: Some(network.into()), words: Some(words.clone()), ..invite }),
        "probe": p.about(),
    }))
}

/// An access level as people read it.
fn access(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::Report => "reports-only",
        Role::Read => "view-only",
    }
}

/// Raises `invite_expired` for each invite that ran out, open or waiting. Every minute.
pub fn expire(p: &Probe) {
    let gone = p.store.lock().unwrap().take_expired(now());
    for i in gone {
        let message = match &i.device_name {
            Some(device) => format!(
                "{}'s invite from {} ran out before anyone approved {device}. Invite them again if they should join.",
                i.name, i.invited_by
            ),
            None => format!("{}'s invite from {} ran out without being used.", i.name, i.invited_by),
        };
        p.emit(Event::new("invite_expired", i.name.clone(), message));
    }
}

/// The person's device, waiting: whether it's been approved yet.
fn mine(p: &Probe, req: &Req) -> Reply {
    let Some(token) = req.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)
    else {
        return text(401, "Send the token the invite gave: Authorization: Bearer <token>\n");
    };
    let hash = pairing::hash(token);
    let at = now();
    let store = p.store.lock().unwrap();
    if let Ok(Some(d)) = store.device_for(&hash, at) {
        return json_reply(&json!({ "state": "approved", "device": d, "probe": p.about() }));
    }
    match store.invite_by_token(&hash, at) {
        Ok(Some(i)) => json_reply(&json!({ "state": "waiting", "invite": describe(&i), "probe": p.about() })),
        _ => text(404, "This invite was declined, cancelled or has expired. Ask for a new one.\n"),
    }
}

#[derive(Deserialize)]
struct Pick {
    id: i64,
}

fn approve(p: &Probe, req: &Req, by: &str) -> Reply {
    let Ok(pick) = serde_json::from_slice::<Pick>(&req.body) else {
        return text(400, "Send JSON: {\"id\": 3}\n");
    };
    let at = now();
    let store = p.store.lock().unwrap();
    let invite = match store.invite(pick.id, at) {
        Ok(Some(i)) => i,
        _ => return text(410, "That invite was cancelled or has expired.\n"),
    };
    let (Some(token_hash), Some(device)) = (&invite.token_hash, &invite.device_name) else {
        return text(409, "No one has accepted this invite yet.\n");
    };
    let how = format!("invited by {}, approved on {by}", invite.invited_by);
    let id = match store.join(&invite, token_hash, device, &how, at) {
        Ok(id) => id,
        Err(e) => return text(500, &format!("Couldn't add the device ({e}).\n")),
    };
    drop(store);
    log(&format!("{by} approved {device} ({} access).", invite.role.as_str()));
    p.emit(Event::new(
        "invite_approved",
        invite.name.clone(),
        format!("{by} approved {device} for {}, with {} access.", invite.name, access(invite.role)),
    ));
    json_reply(&json!({ "device": { "id": id, "name": device, "role": invite.role } }))
}

/// Cancels an open invite, or declines one that's waiting.
fn cancel(p: &Probe, req: &Req, by: &str) -> Reply {
    let Ok(pick) = serde_json::from_slice::<Pick>(&req.body) else {
        return text(400, "Send JSON: {\"id\": 3}\n");
    };
    let store = p.store.lock().unwrap();
    let invite = store.invite(pick.id, now()).ok().flatten();
    let _ = store.remove_invite(pick.id);
    drop(store);
    if let Some(i) = invite {
        let what = if i.accepted_at.is_some() { "declined" } else { "cancelled" };
        log(&format!("{by} {what} the invite for {}.", i.name));
        let (kind, message) = match &i.device_name {
            Some(device) if i.accepted_at.is_some() => {
                ("invite_declined", format!("{by} declined {device}, which took {}'s invite.", i.name))
            }
            _ => (
                "invite_cancelled",
                format!("{by} cancelled the invite for {}. Its link no longer works.", i.name),
            ),
        };
        p.emit(Event::new(kind, i.name.clone(), message));
    }
    json_reply(&json!({ "ok": true }))
}

/// Everything paired, for Lab's People: apps and signed-in browsers, with which one is asking.
fn people(p: &Probe, req: &Req) -> Reply {
    let me = match who(p, req) {
        Who::Device(d) => Some(d.id),
        _ => None,
    };
    match p.store.lock().unwrap().devices() {
        // AI apps' keys apart: an app from before them would show one as a person.
        Ok(all) => {
            let (ai, devices): (Vec<_>, Vec<_>) = all.into_iter().partition(|d| d.is_ai());
            json_reply(
                &json!({ "devices": devices, "ai_apps": ai, "ai_enabled": p.cfg.mcp, "me": me, "browser_owners": true }),
            )
        }
        Err(e) => text(500, &format!("Couldn't read the devices ({e}).\n")),
    }
}

#[derive(Deserialize)]
struct Change {
    id: i64,
    #[serde(default)]
    role: Option<String>,
}

/// A key for an AI app, for Dotquad Net to show once with how to set the app up.
fn add_ai(p: &Probe, req: &Req, by: &str) -> Reply {
    let name = serde_json::from_slice::<serde_json::Value>(&req.body)
        .ok()
        .and_then(|b| b["name"].as_str().map(str::to_string))
        .unwrap_or_default();
    let id = match super::pairing::identity(&p.data, &p.name()) {
        Ok(id) => id,
        Err(e) => return text(500, &format!("{e:#}\n")),
    };
    let made = super::mcp::new_key(&p.store.lock().unwrap(), &name);
    match made {
        Ok(key) => {
            log(&format!("{by} made a key for the AI app {}.", name.trim()));
            json_reply(&json!({ "key": key, "fingerprint": id.fingerprint, "enabled": p.cfg.mcp }))
        }
        Err(e) => text(400, &format!("{e}\n")),
    }
}

/// Changes another device's access, or unpairs it. Not the one asking: another admin does that.
fn change(p: &Probe, req: &Req, path: &str, by: &str) -> Reply {
    let Ok(c) = serde_json::from_slice::<Change>(&req.body) else {
        return text(400, "Send JSON: {\"id\": 3}, with \"role\" to change access.\n");
    };
    if let Who::Device(me) = who(p, req)
        && me.id == c.id
    {
        return text(409, "This device can't change or unpair itself here. Use another admin device.\n");
    }
    let store = p.store.lock().unwrap();
    let Some(d) = store.devices().unwrap_or_default().into_iter().find(|d| d.id == c.id) else {
        return text(410, "That device isn't paired any more.\n");
    };
    let unpair = path.ends_with("/unpair");
    let done = if unpair {
        store.revoke(d.id).map(|_| format!("{by} unpaired {}.", d.name))
    } else if d.is_ai() {
        return text(409, "An AI app can only read. Remove its key to stop it.\n");
    } else if d.role == Role::Report {
        return text(409, "A machine that only reports keeps that access. Unpair it to stop it.\n");
    } else {
        let role = if c.role.as_deref() == Some("admin") { Role::Admin } else { Role::Read };
        store.set_role(d.id, role).map(|_| format!("{by} gave {} {} access.", d.name, role.as_str()))
    };
    drop(store);
    if unpair && done.is_ok() {
        // After the store is let go: forget saves to it.
        super::resources::forget(p, &format!("device-{}", d.id));
    }
    match done {
        Ok(line) => {
            log(&line);
            json_reply(&json!({ "ok": true }))
        }
        Err(e) => text(500, &format!("Couldn't change {} ({e}).\n", d.name)),
    }
}

/// Where the person's device can reach the probe, in the order to try: the address the admin
/// used, the probe's own on the LAN, its names at home that point at it, and its tailnet name.
/// Never a public name: 8443 isn't forwarded to the internet.
fn hosts(p: &Probe, req: &Req) -> Vec<String> {
    let mut all = Vec::new();
    if let Some(h) = req.header("host").map(super::settings_page::host_only) {
        all.push(h.trim_matches(['[', ']']).to_string());
    }
    all.extend(pairing::lan_address());
    if let Some(ddns) = &p.cfg.ddns {
        for r in &ddns.cloudflare.records {
            if let super::config::Record::Local(l) = r
                && l.lan == super::config::THIS_PROBE
            {
                all.push(l.name.clone());
            }
        }
    }
    if let Some(ts) = &p.live.lock().unwrap().integrations.tailscale {
        all.extend(ts.host.clone().map(|h| h.trim_end_matches('.').to_string()));
        all.extend(ts.ip.clone());
    }
    let mut seen = std::collections::HashSet::new();
    all.retain(|h| !h.is_empty() && seen.insert(h.to_lowercase()));
    all.truncate(6);
    all
}

/// The invite link. Everything is after the `#`, which browsers never send to dotquad.app.
#[allow(clippy::too_many_arguments)]
pub fn invite_url(
    hosts: &[String],
    port: u16,
    fingerprint: &str,
    secret: &str,
    probe: &str,
    to: &str,
    role: Role,
    by: &str,
    expires_at: i64,
) -> String {
    const KEEP: &percent_encoding::AsciiSet =
        &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_').remove(b':');
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, KEEP).to_string();
    let hosts = hosts.iter().map(|h| enc(h)).collect::<Vec<_>>().join(",");
    format!(
        "https://dotquad.app/invite/#v=1&h={hosts}&p={port}&fp={fingerprint}&s={secret}&n={}&to={}&r={}&by={}&x={expires_at}",
        enc(probe),
        enc(to),
        role.as_str(),
        enc(by)
    )
}

fn clean(s: &str, max: usize) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(max).collect()
}

fn two_words() -> String {
    let mut b = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).expect("random numbers");
    format!("{} {}", WORDS[usize::from(b[0]) % WORDS.len()], WORDS[usize::from(b[1]) % WORDS.len()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::config::Config;
    use crate::probe::server::route as serve;
    use crate::probe::store::Store;

    fn probe() -> (Probe, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "token: s3cret\nhttps_listen: 0.0.0.0:8443\n";
        std::fs::write(dir.path().join("probe.yaml"), yaml).unwrap();
        (Probe::new(Config::parse(yaml).unwrap(), dir.path(), Store::memory(), false), dir)
    }

    fn req(method: &str, url: &str, bearer: Option<&str>, body: Value, peer: &str) -> Req {
        let mut headers = vec![("Host".to_string(), "192.168.1.20:8443".to_string())];
        if let Some(b) = bearer {
            headers.push(("Authorization".into(), format!("Bearer {b}")));
        }
        Req {
            method: method.into(),
            url: url.into(),
            headers,
            body: serde_json::to_vec(&body).unwrap(),
            secure: true,
            peer: Some(peer.parse().unwrap()),
        }
    }

    fn body(r: &Reply) -> Value {
        serde_json::from_slice(&r.body).unwrap_or(Value::Null)
    }

    /// "…#v=1&…&s=dqi_…&…" → the secret.
    fn secret(link: &str) -> String {
        let frag = link.split_once('#').unwrap().1;
        frag.split('&').find_map(|kv| kv.strip_prefix("s=")).unwrap().to_string()
    }

    fn admin_phone(p: &Probe) -> &'static str {
        p.store
            .lock()
            .unwrap()
            .add_device("Jordan's iPhone", Role::Admin, &pairing::hash("dqp_admin"), now())
            .unwrap();
        "dqp_admin"
    }

    #[test]
    fn a_person_joins_only_once_an_admin_approves() {
        let (p, _dir) = probe();
        let admin = admin_phone(&p);
        let r = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites",
                Some(admin),
                json!({"name": "Alex", "hours": 24, "from": "Jordan"}),
                "192.168.1.5",
            ),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let made = body(&r);
        let link = made["link"].as_str().unwrap();
        assert!(link.starts_with("https://dotquad.app/invite/#v=1&h=192.168.1.20"), "{link}");
        assert!(
            link.contains("&r=read&") && link.contains("&to=Alex&") && link.contains("&by=Jordan&"),
            "{link}"
        );
        assert!(!link.split('#').next().unwrap().contains("dqi_"), "the secret stays after the #");
        let secret = secret(link);

        // Accepting gives a token that reads nothing yet.
        let r = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites/accept",
                None,
                json!({"secret": secret, "name": "iPhone"}),
                "100.101.7.3",
            ),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let accepted = body(&r);
        let token = accepted["token"].as_str().unwrap().to_string();
        assert_eq!(accepted["invite"]["device"], "Alex (iPhone)");
        assert_eq!(accepted["invite"]["network"], "tailnet");
        assert_eq!(
            serve(&p, &req("GET", "/api/v1/status", Some(&token), Value::Null, "100.101.7.3")).status,
            401
        );
        let waiting =
            body(&serve(&p, &req("GET", "/api/v1/invites/mine", Some(&token), Value::Null, "100.101.7.3")));
        assert_eq!(waiting["state"], "waiting");
        assert_eq!(waiting["invite"]["words"], accepted["words"]);

        // Once used, the link is spent.
        let again = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites/accept",
                None,
                json!({"secret": secret, "name": "iPad"}),
                "203.0.113.9",
            ),
        );
        assert_eq!(again.status, 409);

        // The admin sees who's waiting, and approves.
        let list = body(&serve(&p, &req("GET", "/api/v1/invites", Some(admin), Value::Null, "192.168.1.5")));
        assert_eq!(list["invites"][0]["state"], "waiting");
        let id = list["invites"][0]["id"].as_i64().unwrap();
        let r =
            serve(&p, &req("POST", "/api/v1/invites/approve", Some(admin), json!({"id": id}), "192.168.1.5"));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let mine =
            body(&serve(&p, &req("GET", "/api/v1/invites/mine", Some(&token), Value::Null, "100.101.7.3")));
        assert_eq!(
            (mine["state"].as_str(), mine["device"]["role"].as_str()),
            (Some("approved"), Some("read"))
        );
        assert_eq!(mine["device"]["approved_by"], "invited by Jordan, approved on Jordan's iPhone");
        let events = p.store.lock().unwrap().events(50, 0).unwrap();
        assert!(
            events.iter().any(
                |e| e["kind"] == "invite_approved" && e["message"].as_str().unwrap().contains("approved")
            )
        );
        assert_eq!(
            serve(&p, &req("GET", "/api/v1/status", Some(&token), Value::Null, "100.101.7.3")).status,
            200
        );
        assert!(body(&serve(&p, &req("GET", "/api/v1/invites", Some(admin), Value::Null, "192.168.1.5")))["invites"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_declined_or_expired_invite_gets_no_one_in() {
        let (p, _dir) = probe();
        let admin = admin_phone(&p);
        let made = body(&serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites",
                Some(admin),
                json!({"name": "Sam", "role": "admin"}),
                "192.168.1.5",
            ),
        ));
        let accepted = body(&serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites/accept",
                None,
                json!({"secret": secret(made["link"].as_str().unwrap()), "name": "Mac"}),
                "203.0.113.9",
            ),
        ));
        let token = accepted["token"].as_str().unwrap().to_string();
        assert_eq!(accepted["invite"]["network"], "elsewhere");
        let id = made["invite"]["id"].as_i64().unwrap();
        assert_eq!(
            serve(&p, &req("POST", "/api/v1/invites/cancel", Some(admin), json!({"id": id}), "192.168.1.5"))
                .status,
            200
        );
        assert_eq!(
            serve(&p, &req("GET", "/api/v1/invites/mine", Some(&token), Value::Null, "203.0.113.9")).status,
            404
        );
        assert_eq!(
            serve(&p, &req("POST", "/api/v1/invites/approve", Some(admin), json!({"id": id}), "192.168.1.5"))
                .status,
            410
        );
        assert_eq!(
            serve(&p, &req("GET", "/api/v1/status", Some(&token), Value::Null, "203.0.113.9")).status,
            401
        );

        // An expired one can't be accepted.
        let made = body(&serve(
            &p,
            &req("POST", "/api/v1/invites", Some(admin), json!({"name": "Kai", "hours": 1}), "192.168.1.5"),
        ));
        p.store.lock().unwrap().expire_invites_for_test();
        let r = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites/accept",
                None,
                json!({"secret": secret(made["link"].as_str().unwrap()), "name": "iPad"}),
                "192.168.1.9",
            ),
        );
        assert_eq!(r.status, 403);

        // Each end is an event, once: declined, and ran out, with the expiry check after a
        // request already cleared it.
        expire(&p);
        expire(&p);
        let kinds: Vec<String> = p
            .store
            .lock()
            .unwrap()
            .events(50, 0)
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(kinds.iter().filter(|k| *k == "invite_declined").count(), 1);
        assert_eq!(kinds.iter().filter(|k| *k == "invite_expired").count(), 1);
        assert!(!kinds.contains(&"invite_cancelled".to_string()));
    }

    #[test]
    fn an_admin_lists_changes_and_unpairs_people_but_not_itself() {
        let (p, _dir) = probe();
        let admin = admin_phone(&p);
        let kid = p
            .store
            .lock()
            .unwrap()
            .add_device("Kid's iPad", Role::Read, &pairing::hash("dqp_kid"), now())
            .unwrap();
        let list = body(&serve(&p, &req("GET", "/api/v1/devices", Some(admin), Value::Null, "192.168.1.5")));
        assert_eq!(list["devices"].as_array().unwrap().len(), 2);
        let me = list["me"].as_i64().unwrap();
        let post = |path: &str, v: Value| serve(&p, &req("POST", path, Some(admin), v, "192.168.1.5")).status;
        assert_eq!(post("/api/v1/devices/unpair", json!({"id": me})), 409);
        assert_eq!(post("/api/v1/devices/role", json!({"id": kid, "role": "admin"})), 200);
        assert_eq!(p.store.lock().unwrap().devices().unwrap()[1].role, Role::Admin);
        assert_eq!(post("/api/v1/devices/unpair", json!({"id": kid})), 200);
        assert_eq!(post("/api/v1/devices/unpair", json!({"id": kid})), 410);
        assert_eq!(
            serve(&p, &req("GET", "/api/v1/devices", Some("dqp_kid"), Value::Null, "192.168.1.5")).status,
            401
        );
    }

    #[test]
    fn only_an_admin_app_invites_and_approves() {
        let (p, _dir) = probe();
        p.store
            .lock()
            .unwrap()
            .add_device("Kid's iPad", Role::Read, &pairing::hash("dqp_read"), now())
            .unwrap();
        let ask = |token: Option<&str>| {
            serve(&p, &req("POST", "/api/v1/invites", token, json!({"name": "Alex"}), "192.168.1.5")).status
        };
        assert_eq!(ask(Some("dqp_read")), 403, "view-only can't invite");
        assert_eq!(ask(None), 401);
        assert_eq!(ask(Some("s3cret")), 200, "the probe's token can");
        let bad = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites",
                Some("s3cret"),
                json!({"name": "Alex", "hours": 5}),
                "192.168.1.5",
            ),
        );
        assert_eq!(bad.status, 400);
        let mut plain =
            req("POST", "/api/v1/invites/accept", None, json!({"secret": "x", "name": "y"}), "192.168.1.5");
        plain.secure = false;
        assert_eq!(serve(&p, &plain).status, 404, "never over plain HTTP");
        let wrong = serve(
            &p,
            &req(
                "POST",
                "/api/v1/invites/accept",
                None,
                json!({"secret": "dqi_nope", "name": "y"}),
                "192.168.1.5",
            ),
        );
        assert_eq!(wrong.status, 403);
    }
}
