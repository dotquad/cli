//! Dotquad Probe: watches a home or office connection around the clock, from a machine that's
//! always on. See docs/probe.md for running it, and the Command Center spec for where it's going.

pub mod checks;
pub mod config;
mod ct;
mod dashboard;
mod ddns;
mod devices_page;
mod dhcp;
pub mod dnscheck;
mod docker;
pub mod events;
pub mod exporters;
pub mod host;
mod https;
mod integrations;
mod invites;
mod lan;
mod live;
mod mcp;
mod media;
mod naming;
mod net_app;
mod outside;
mod pairing;
pub mod ping;
mod place;
mod providers;
mod report;
pub mod resources;
mod routers;
mod server;
mod settings;
mod settings_form;
mod settings_page;
mod shell;
mod signin;
mod status;
pub mod store;
mod tls;
mod trial;
mod ups;
mod webhooks;

use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anstream::{eprintln, println};
use anyhow::{Result, anyhow, bail};
use serde_json::Value;

use crate::api::Client;
use crate::cli::{ExportFormat, ProbeAction};
use config::Config;
use events::Event;
use live::Live;
use ping::Method;
use store::{Store, Table};

pub const USER_AGENT: &str = concat!("DotquadProbe/", env!("CARGO_PKG_VERSION"));

pub struct Probe {
    pub cfg: Config,
    /// The data folder, for files the checks keep, such as the list of device makers.
    pub data: PathBuf,
    pub store: Mutex<Store>,
    pub live: Mutex<Live>,
    pub method: Method,
    /// The Dotquad API, when there's a key.
    pub api: Option<Client>,
    /// Inside Dotquad Net on a Mac: the Apple app's keyless routes, for when there's no key.
    app_api: Option<Client>,
    /// For the public address.
    http: ureq::Agent,
    /// For services: no redirects followed, so a 302 to a login page still counts as up.
    http_service: ureq::Agent,
    /// The same, accepting any certificate.
    http_insecure: ureq::Agent,
    hooks: Hooks,
    /// A stable ID, so the app knows this probe at a new address.
    pub id: String,
    /// Wrong pairing codes in a row.
    pub pair_failures: Mutex<u32>,
    /// Set when the settings were changed from the app, to restart once the reply is sent.
    pub restart: std::sync::atomic::AtomicBool,
    /// Whether `key` is on a paid plan, and when that was asked, for the settings page.
    pub plan: Mutex<Option<(bool, i64)>>,
    /// Every machine's minutes and warnings.
    pub resources: Mutex<resources::Book>,
}

enum Hooks {
    None,
    /// Sent from a thread of their own, so a slow webhook doesn't hold up the checks.
    Thread(mpsc::Sender<Event>),
    /// Sent before returning, for `--once`.
    Inline(webhooks::Sender),
}

impl Probe {
    fn new(cfg: Config, data: &std::path::Path, store: Store, background_hooks: bool) -> Probe {
        let method = Method::detect();
        let mut live = Live::new(method);
        for s in &cfg.services {
            live.services.push(live::Service {
                name: s.name.clone(),
                target: match s.target() {
                    Ok(config::Target::Http(u)) => u,
                    Ok(config::Target::Tcp(t)) => format!("tcp {t}"),
                    Ok(config::Target::Ping(h)) => format!("ping {h}"),
                    Err(_) => String::new(),
                },
                up: None,
                rtt_ms: None,
                detail: None,
                since: None,
                checked_at: None,
                source: None,
                failures: 0,
            });
        }
        let api = cfg.key.clone().map(|k| Client::with_user_agent(&cfg.endpoints.api, Some(k), USER_AGENT));
        let app_api =
            net_app::inside().then(|| Client::with_user_agent(&cfg.endpoints.api, None, USER_AGENT));
        // Inside Dotquad Net, the app's routes name the network, and there's no plan to show.
        if api.is_none() && app_api.is_none() {
            live.set_off(
                "api",
                "No API key, so the public IP's network name and API usage aren't shown. A free key: https://dotquad.app/signup/?ref=probe",
            );
        }
        let agent = |redirects: u32, insecure: bool| -> ureq::Agent {
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .http_status_as_error(false)
                .max_redirects(redirects)
                .tls_config(ureq::tls::TlsConfig::builder().disable_verification(insecure).build())
                .user_agent(USER_AGENT)
                .build()
                .into()
        };
        let hooks = if cfg.webhooks.is_empty() {
            Hooks::None
        } else if background_hooks {
            let (tx, rx) = mpsc::channel::<Event>();
            let sender = webhooks::Sender::new(cfg.webhooks.clone());
            std::thread::spawn(move || {
                for e in rx {
                    sender.send(&e);
                }
            });
            Hooks::Thread(tx)
        } else {
            Hooks::Inline(webhooks::Sender::new(cfg.webhooks.clone()))
        };
        let id = probe_id(&store);
        naming::refresh(&cfg, &live);
        shell::set_density(cfg.density);
        Probe {
            data: data.to_path_buf(),
            id,
            pair_failures: Mutex::new(0),
            restart: std::sync::atomic::AtomicBool::new(false),
            plan: Mutex::new(None),
            resources: Mutex::new(resources::Book::load(&store)),
            store: Mutex::new(store),
            live: Mutex::new(live),
            method,
            api,
            app_api,
            http: agent(5, false),
            http_service: agent(0, false),
            http_insecure: agent(0, true),
            hooks,
            cfg,
        }
    }

    /// Who this probe is, for the app.
    /// What this probe is called now: its setting, or the best name found for its machine.
    /// Whether the probe can ask Dotquad's server: with a key, or inside Dotquad Net on a Mac.
    pub fn reaches_server(&self) -> bool {
        self.api.is_some() || self.app_api.is_some()
    }

    /// `GET {path}` on Dotquad's server: `/v1` with the key, or inside Dotquad Net with no key,
    /// the app's `/app` route with Net Pro's pass when there is one. `None` when neither.
    #[allow(clippy::result_large_err)]
    pub fn server(&self, path: &str) -> Option<Result<serde_json::Value, crate::api::ApiError>> {
        if let Some(api) = &self.api {
            return Some(api.v1(path));
        }
        let app = self.app_api.as_ref()?;
        Some(app.app(path, net_app::pass(&self.data, now()).as_deref()))
    }

    /// Whether Net Pro's pass is there, inside Dotquad Net with no key.
    pub fn net_pro(&self) -> bool {
        self.api.is_none() && net_app::pass(&self.data, now()).is_some()
    }

    pub fn name(&self) -> String {
        naming::pick(&self.cfg, &naming::found(&self.live.lock().unwrap()))
    }

    pub fn about(&self) -> Value {
        serde_json::json!({ "id": self.id, "name": self.name(), "version": env!("CARGO_PKG_VERSION") })
    }

    /// Stores an event, logs it and sends it to the webhooks.
    pub fn emit(&self, mut e: Event) {
        if let Err(err) = self.store.lock().unwrap().add_event(&mut e) {
            log(&format!("Couldn't store an event: {err}"));
        }
        log(&e.message);
        match &self.hooks {
            Hooks::None => {}
            Hooks::Thread(tx) => {
                let _ = tx.send(e);
            }
            Hooks::Inline(sender) => sender.send(&e),
        }
    }
}

/// This probe's ID, made once and kept in the history's state.
fn probe_id(store: &Store) -> String {
    if let Ok(Some(id)) = store.state("probe_id") {
        return id;
    }
    let id = pairing::new_id();
    let _ = store.set_state("probe_id", &id);
    id
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One line to stderr, which `docker logs` shows.
pub fn log(msg: &str) {
    eprintln!("{} {msg}", timestamp(now()));
}

/// "2026-12-07 14:03:11Z".
pub fn timestamp(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// Sleeps until the next multiple of `every` seconds, plus `offset`.
fn sleep_to_tick(every: i64, offset: i64) {
    let t = now();
    let next = t - t.rem_euclid(every) + every + offset;
    std::thread::sleep(Duration::from_secs((next - t).max(1) as u64));
}

// ---------------------------------------------------------------- commands

/// Runs a probe command. False when a check it was asked for failed.
pub fn command(action: ProbeAction, json: bool) -> Result<bool> {
    match action {
        ProbeAction::Run { data, once } => {
            let data = config::data_dir(data)?;
            // The same image reports only when given an invite link, or once it has joined.
            let join = std::env::var("DOTQUAD_JOIN").ok().filter(|j| !j.trim().is_empty());
            if !once && (join.is_some() || data.join("report.json").exists()) {
                return report::run(&data, join, std::env::var("DOTQUAD_SHARE").ok()).map(|()| true);
            }
            if once { run_once(&data, json) } else { run(&data) }
        }
        ProbeAction::Report { data, join, share } => report::run(&config::data_dir(data)?, join, share),
        ProbeAction::Status { data, url, check } => return status(data, url, check, json),
        ProbeAction::Events { data, url, limit, follow } => {
            status::events(&status::Remote::new(data, url)?, limit, follow, json)
        }
        ProbeAction::Export { data, table, format } => export(data, table, format),
        ProbeAction::Pair { data, admin } => pair(&config::data_dir(data)?, admin, json),
        ProbeAction::Mcp { data, url, fingerprint, new_key } => match new_key {
            Some(name) => mcp::make_key(data, &name, json),
            None => mcp::stdio(data, url, fingerprint),
        },
        ProbeAction::Devices { data, revoke, admin, read } => {
            devices(&config::data_dir(data)?, revoke, admin, read, json)
        }
    }?;
    Ok(true)
}

fn open(data: &std::path::Path) -> Result<(Config, bool, Store)> {
    let (cfg, created) = Config::load_or_create(data)?;
    let store = Store::open(&data.join(store::FILE_NAME))?;
    Ok((cfg, created, store))
}

fn run(data: &std::path::Path) -> Result<()> {
    net_app::stop_with_helper();
    let (cfg, created, store) = open(data)?;
    // The plain port is the dashboard's: closed when that's off.
    let server = if cfg.dashboard {
        Some(tiny_http::Server::http(&cfg.listen).map_err(|e| {
            anyhow!("Couldn't listen on {} ({e}). Set listen in probe.yaml to another port.", cfg.listen)
        })?)
    } else {
        None
    };
    let p = Arc::new(Probe::new(cfg, data, store, true));
    // HTTPS for paired devices: bound now, so a taken port stops the start with a clear message.
    let secure = match p.cfg.https() {
        None => None,
        Some(addr) => {
            let listener = std::net::TcpListener::bind(addr).map_err(|e| {
                anyhow!(
                    "Couldn't listen on {addr} ({e}). Set https_listen in probe.yaml to another port, or off."
                )
            })?;
            let id = pairing::identity(data, &p.name())?;
            Some((listener, id))
        }
    };

    // Docker sends SIGTERM to stop; as PID 1, nothing ends the process unless it's handled.
    let _ = ctrlc::set_handler(|| {
        log("Stopping.");
        std::process::exit(0);
    });

    log(&format!("Dotquad Probe {} started. Data: {}", env!("CARGO_PKG_VERSION"), data.display()));
    if created {
        log(&format!(
            "Wrote the starter settings to {}. Edit it, then restart.",
            data.join(config::FILE_NAME).display()
        ));
    }
    if p.cfg.dashboard {
        let port = p.cfg.listen.rsplit_once(':').map(|(_, port)| port).unwrap_or("9330");
        log(&format!(
            "Status page: http://<this machine's address>:{port}/. Never forward this port to the internet."
        ));
    } else {
        log(
            "The web dashboard is off (dashboard: false). Only paired devices and AI apps can read this probe.",
        );
    }
    log(&format!("Latency by {}.", p.method.describe()));
    settings::announce(&p);
    if !p.cfg.config_writes {
        log("config_writes is false: Dotquad Net shows the settings but can't change them.");
    }
    if p.cfg.mcp {
        log("AI apps with a key can read this probe through MCP, at /mcp.");
    }
    // Docker knows the host's name, for Bonjour and the pages, before the first round of checks.
    if let Some(d) = &p.cfg.integrations.docker {
        let docker = docker::check(&p, d);
        p.live.lock().unwrap().integrations.docker = Some(docker);
        naming::refresh(&p.cfg, &p.live.lock().unwrap());
    }
    // Kept for as long as the probe runs: dropping it ends the Bonjour announcement.
    let mut _bonjour = None;
    if let Some((listener, id)) = secure {
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(8443);
        log(&format!("HTTPS for Dotquad Net on port {port}. Certificate fingerprint (SHA-256):"));
        log(&format!("  {}", id.fingerprint_display()));
        if p.cfg.bonjour {
            match advertise(&p, port, &id.fingerprint) {
                Ok(d) => _bonjour = Some(d),
                Err(e) => log(&format!(
                    "Couldn't announce the probe with Bonjour ({e}). Dotquad Net can still pair by address."
                )),
            }
        }
        let paired =
            p.store.lock().unwrap().devices().map(|d| d.iter().filter(|d| !d.is_ai()).count()).unwrap_or(0);
        if paired == 0 {
            // Nothing is paired: a code for the owner, who can read this log, with admin
            // access. It lasts until a device is paired, so the log always has one that works;
            // a new start makes a new one and stops the last.
            let code = pairing::new_code();
            let db = p.store.lock().unwrap();
            db.clear_first_code()?;
            db.add_code(
                &pairing::hash(&pairing::normalize_code(&code)),
                store::Role::Admin,
                store::Store::UNTIL_PAIRED,
            )?;
            drop(db);
            print_pairing(&p.name(), port, &id.fingerprint, &code, true);
        } else {
            log(&format!(
                "{paired} device{} paired. To pair another: dotquad probe pair (with Docker: docker exec dotquad-probe dotquad probe pair).",
                if paired == 1 { "" } else { "s" }
            ));
        }
        let config = Arc::new(pairing::server_config(&id)?);
        let p = p.clone();
        std::thread::Builder::new()
            .name("https".into())
            .spawn(move || https::serve(p, listener, config))
            .expect("a thread");
    }

    spawn(&p, "latency", |p| {
        let mut anchors = checks::resolve_anchors(p);
        let mut resolved = now();
        let mut link = checks::LinkState::default();
        loop {
            if now() - resolved >= 600 {
                anchors = checks::resolve_anchors(p);
                resolved = now();
            }
            checks::latency_round(p, &anchors, &mut link);
            sleep_to_tick(10, 0);
        }
    });
    spawn(&p, "minute", |p| {
        let mut pruned = 0;
        let mut usage = now();
        loop {
            sleep_to_tick(60, 5);
            let at = now();
            if let Err(e) = p.store.lock().unwrap().roll_up(at) {
                log(&format!("Couldn't summarise the last minute: {e}"));
            }
            checks::latency_minute(p, at);
            if at - pruned >= 3600 {
                let _ = p.store.lock().unwrap().prune(&p.cfg.retention, at);
                pruned = at;
            }
            if at - usage >= 86_400 {
                checks::usage(p);
                usage = at;
            }
        }
    });
    spawn(&p, "invites", |p| {
        loop {
            sleep_to_tick(60, 7);
            invites::expire(p);
        }
    });
    spawn(&p, "resources", |p| {
        let mut reader = resources::Reader::new();
        let os = resources::os();
        loop {
            sleep_to_tick(10, 3);
            let at = now();
            let reading = reader.read(at, &resources::Options::from(&p.cfg.resources));
            resources::record(p, "probe", resources::Kind::Probe, &p.name(), os.clone(), reading, Vec::new());
            resources::check_quiet(p, at);
        }
    });
    spawn(&p, "exporters", |p| {
        let mut states = std::collections::HashMap::new();
        loop {
            sleep_to_tick(30, 5);
            if !p.cfg.resources.exporters.is_empty() {
                exporters::run(p, &mut states);
            }
        }
    });
    spawn(&p, "public-ip", |p| {
        checks::usage(p);
        let mut ddns = checks::DdnsState::default();
        loop {
            checks::public_ip(p, &mut ddns);
            sleep_to_tick(120, 0);
        }
    });
    if !p.cfg.services.is_empty() {
        spawn(&p, "services", |p| {
            loop {
                checks::services_round(p);
                sleep_to_tick(60, 30);
            }
        });
    }
    if p.cfg.dns {
        spawn(&p, "dns", |p| {
            loop {
                dnscheck::check(p);
                sleep_to_tick(900, 45);
            }
        });
    }
    if !p.cfg.status_pages.is_empty() {
        spawn(&p, "status-pages", |p| {
            loop {
                providers::check(p);
                sleep_to_tick(300, 20);
            }
        });
    }
    if !p.cfg.domains.is_empty() {
        spawn(&p, "domains", |p| {
            loop {
                checks::domains(p);
                std::thread::sleep(Duration::from_secs(86_400));
            }
        });
    }
    if !p.cfg.certificates.is_empty() {
        spawn(&p, "certificates", |p| {
            loop {
                checks::certificates(p);
                std::thread::sleep(Duration::from_secs(86_400));
            }
        });
    }
    if p.cfg.outside {
        spawn(&p, "outside", |p| {
            // After the first public address, so the check has one to describe.
            std::thread::sleep(Duration::from_secs(20));
            loop {
                outside::check(p);
                std::thread::sleep(Duration::from_secs(86_400));
            }
        });
    }
    if p.cfg.lan {
        spawn(&p, "lan", |p| {
            loop {
                lan::check(p);
                sleep_to_tick(300, 50);
            }
        });
    }
    if p.cfg.rogue_dhcp {
        spawn(&p, "dhcp", |p| {
            loop {
                dhcp::check(p);
                sleep_to_tick(900, 40);
            }
        });
    }
    if !p.cfg.ct_watch.is_empty() {
        spawn(&p, "ct", |p| {
            loop {
                ct::check(p);
                std::thread::sleep(Duration::from_secs(86_400));
            }
        });
    }
    if p.cfg.integrations.tailscale {
        spawn(&p, "tailscale", integrations::watch_tailscale);
    }
    if p.cfg.integrations.any() {
        spawn(&p, "integrations", |p| {
            loop {
                integrations::check(p);
                sleep_to_tick(60, 15);
            }
        });
    }
    match server {
        Some(server) => server::serve(p, server),
        // The checks and HTTPS run on their own threads: this one only keeps the probe going.
        None => loop {
            std::thread::park();
        },
    }
    Ok(())
}

/// Announces the probe as `_dotquad-probe._tcp`, with its version, ID and certificate
/// fingerprint, so the app can show which probe it found before pairing.
fn advertise(p: &Probe, port: u16, fingerprint: &str) -> Result<mdns_sd::ServiceDaemon> {
    let daemon = mdns_sd::ServiceDaemon::new()?;
    let name = p.name();
    let host: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let props = [("v", env!("CARGO_PKG_VERSION")), ("id", p.id.as_str()), ("fp", fingerprint)];
    let info = mdns_sd::ServiceInfo::new(
        "_dotquad-probe._tcp.local.",
        &name,
        &format!("{host}.local."),
        "",
        port,
        &props[..],
    )?
    .enable_addr_auto();
    daemon.register(info)?;
    Ok(daemon)
}

/// The pairing code, the QR code and where to enter them, to stderr (the log).
fn print_pairing(name: &str, port: u16, fingerprint: &str, code: &str, at_start: bool) {
    let host = pairing::lan_address().unwrap_or_else(|| "<this machine's address>".into());
    let url = pairing::pairing_url(&host, port, fingerprint, code, name);
    let minutes = pairing::CODE_SECONDS / 60;
    if at_start {
        log(
            "Nothing is paired yet. To pair Dotquad Net, scan this QR code with Scan Code in Lab, or enter the code. It also signs a browser in, at the probe's /signin page:",
        );
    }
    match pairing::qr(&url) {
        Ok(q) => eprintln!("\n{q}"),
        Err(e) => log(&format!("{e}")),
    }
    if at_start {
        eprintln!("  Code: {code}   (admin access; works once, until something is paired)");
    } else {
        eprintln!("  Code: {code}   (works once, for {minutes} minutes)");
    }
    eprintln!("  Address: {host}:{port}");
    eprintln!();
}

fn pair(data: &std::path::Path, admin: bool, json: bool) -> Result<()> {
    let (cfg, _, store) = open(data)?;
    let Some(listen) = cfg.https() else {
        bail!("HTTPS is off (https_listen: off in probe.yaml). Turn it on and restart the probe to pair.");
    };
    let port = listen.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(8443);
    let name = naming::offline(&cfg);
    let id = pairing::identity(data, &name)?;
    let code = pairing::new_code();
    let expires = now() + pairing::CODE_SECONDS;
    let role = if admin { store::Role::Admin } else { store::Role::Read };
    store.add_code(&pairing::hash(&pairing::normalize_code(&code)), role, expires)?;
    if json {
        let host = pairing::lan_address();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "code": code,
                "role": role,
                "expires_at": expires,
                "host": host,
                "port": port,
                "fingerprint": id.fingerprint,
                "url": pairing::pairing_url(host.as_deref().unwrap_or(""), port, &id.fingerprint, &code, &name),
            }))?
        );
        return Ok(());
    }
    eprintln!("Scan this in Dotquad Net, or enter the code. The probe must be running.");
    print_pairing(&name, port, &id.fingerprint, &code, false);
    eprintln!("  Certificate: {}", id.fingerprint_display());
    if admin {
        eprintln!("  This code gives admin access.");
    }
    Ok(())
}

fn devices(
    data: &std::path::Path,
    revoke: Option<i64>,
    admin: Option<i64>,
    read: Option<i64>,
    json: bool,
) -> Result<()> {
    let (_, _, store) = open(data)?;
    for (id, role) in [(admin, store::Role::Admin), (read, store::Role::Read)] {
        let Some(id) = id else { continue };
        if !store.set_role(id, role)? {
            bail!(
                "No paired device has ID {id}, or it's an AI app, which only reads. See them with: dotquad probe devices"
            );
        }
        eprintln!(
            "Device {id} now has {} access.{}",
            role.as_str(),
            if role == store::Role::Admin {
                " It can change the settings and pause DNS filtering. Reopen Lab in Dotquad Net to see Settings."
            } else {
                ""
            }
        );
        return Ok(());
    }
    if let Some(id) = revoke {
        if !store.revoke(id)? {
            bail!("No paired device has ID {id}. See them with: dotquad probe devices");
        }
        eprintln!("Unpaired device {id}. It must pair again to read the probe.");
        return Ok(());
    }
    let list = store.devices()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    if list.is_empty() {
        println!("No devices are paired. Pair one with: dotquad probe pair");
        return Ok(());
    }
    let width = list.iter().map(|d| d.name.chars().count()).max().unwrap_or(4).max(4);
    println!("{:>4}  {:<width$}  {:<6}  {:<20}  LAST SEEN", "ID", "NAME", "ACCESS", "PAIRED");
    for d in list {
        println!(
            "{:>4}  {:<width$}  {:<6}  {:<20}  {}",
            d.id,
            d.name,
            if d.is_ai() { "ai" } else { d.role.as_str() },
            timestamp(d.created_at),
            d.last_seen_at.map(timestamp).unwrap_or_else(|| "never".into())
        );
    }
    Ok(())
}

fn spawn(p: &Arc<Probe>, name: &str, f: fn(&Probe)) {
    let p = p.clone();
    std::thread::Builder::new().name(name.into()).spawn(move || f(&p)).expect("a thread");
}

/// Every check once, then the results. For trying the settings.
fn run_once(data: &std::path::Path, json: bool) -> Result<()> {
    let (cfg, created, store) = open(data)?;
    if created {
        eprintln!("Wrote the starter settings to {}.", data.join(config::FILE_NAME).display());
    }
    let p = Probe::new(cfg, data, store, false);
    let anchors = checks::resolve_anchors(&p);
    let started = now();
    std::thread::scope(|s| {
        s.spawn(|| checks::latency_round(&p, &anchors, &mut checks::LinkState::default()));
        s.spawn(|| checks::public_ip(&p, &mut checks::DdnsState::default()));
        s.spawn(|| checks::services_round(&p));
        s.spawn(|| checks::certificates(&p));
        s.spawn(|| checks::usage(&p));
        if p.cfg.dns {
            s.spawn(|| dnscheck::check(&p));
        }
        s.spawn(|| providers::check(&p));
        s.spawn(|| checks::domains(&p));
        s.spawn(|| outside::check(&p));
        s.spawn(|| lan::check(&p));
        s.spawn(|| dhcp::check(&p));
        s.spawn(|| ct::check(&p));
        s.spawn(|| integrations::check(&p));
        if p.cfg.integrations.tailscale {
            s.spawn(|| integrations::check_tailscale(&p));
        }
    });
    // A round isn't a whole minute, so summarise it here without storing the summary.
    {
        let st = p.store.lock().unwrap();
        let mut live = p.live.lock().unwrap();
        for a in &mut live.anchors {
            a.last = st.recent("latency", &a.name, started).ok().flatten();
        }
    }
    let v = serde_json::to_value(&*p.live.lock().unwrap())?;
    print_status(&v, json)
}

/// False when `check` is on and something is down.
fn status(data: Option<PathBuf>, url: Option<String>, check: bool, json: bool) -> Result<bool> {
    let v = status::Remote::new(data, url)?.get("/api/v1/status")?;
    if check {
        return status::check(&v, json);
    }
    print_status(&v, json)?;
    Ok(true)
}

fn print_status(v: &Value, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(v)?);
        return Ok(());
    }
    use crate::style::{dim, flag, ok};
    let s = |v: &Value, k: &str| v.pointer(k).and_then(Value::as_str).map(String::from);
    let f = |v: &Value, k: &str| v.pointer(k).and_then(Value::as_f64);
    let msf = |x: Option<f64>| {
        x.map(|v| if v < 10.0 { format!("{v:.1} ms") } else { format!("{v:.0} ms") })
            .unwrap_or_else(|| "–".into())
    };

    let names = |key: &str, field: &str| -> usize {
        v.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|x| x.get(field).and_then(Value::as_str))
            .map(|n| n.chars().count())
            .max()
            .unwrap_or(0)
    };
    let w =
        14.max(names("anchors", "name")).max(names("services", "name")).max(names("certificates", "host"))
            + 2;
    let up = v.pointer("/link/up").and_then(Value::as_bool).unwrap_or(true);
    println!("Connection  {}", if up { ok("Connected") } else { flag("Down") });
    for a in v.get("anchors").and_then(Value::as_array).into_iter().flatten() {
        let name = s(a, "/name").unwrap_or_default();
        if let Some(note) = s(a, "/note") {
            println!("  {name:<w$}{}", dim(&note));
            continue;
        }
        let sent = f(a, "/last/sent").unwrap_or(0.0);
        let lost = f(a, "/last/lost").unwrap_or(0.0);
        let loss = if sent > 0.0 { format!("{:.0}% loss", lost / sent * 100.0) } else { String::new() };
        println!(
            "  {name:<w$}{:<10}{}  {}",
            msf(f(a, "/last/avg_ms")),
            // Padded before it's styled: the escape codes would count as width.
            dim(&format!("{:<14}", format!("jitter {}", msf(f(a, "/last/jitter_ms"))))),
            loss
        );
    }
    println!("Public IPv4 {}", s(v, "/public/ipv4").unwrap_or_else(|| "–".into()));
    println!("Public IPv6 {}", s(v, "/public/ipv6").unwrap_or_else(|| "None".into()));
    if let Some(n) = s(v, "/public/network") {
        println!("Network     {n}");
    }
    if let Some(e) = s(v, "/public/error") {
        println!("            {}", flag(&e));
    }
    let services = v.get("services").and_then(Value::as_array).cloned().unwrap_or_default();
    if !services.is_empty() {
        println!("Services");
        for sv in &services {
            let name = s(sv, "/name").unwrap_or_default();
            let (word, style): (&str, fn(&str) -> String) = match sv.get("up").and_then(Value::as_bool) {
                Some(true) => ("Up", ok),
                Some(false) => ("Down", flag),
                None if sv.get("detail").is_some_and(|d| !d.is_null()) => ("Not answering", flag),
                None => ("–", dim),
            };
            // Styles add escape codes, so pad the word before styling it.
            let state = style(&format!("{word:<14}"));
            let detail = s(sv, "/detail").unwrap_or_default();
            println!("  {name:<w$}{state}{:<9}{}", msf(f(sv, "/rtt_ms")), dim(&detail));
        }
    }
    let certs = v.get("certificates").and_then(Value::as_array).cloned().unwrap_or_default();
    if !certs.is_empty() {
        println!("Certificates");
        for c in &certs {
            let host = s(c, "/host").unwrap_or_default();
            let line = match (s(c, "/error"), c.get("days_left").and_then(Value::as_i64)) {
                (Some(e), _) => flag(&e),
                (None, Some(d)) if d < 0 => flag("expired"),
                (None, Some(0)) => flag("expires today"),
                (None, Some(d)) if d < 14 => {
                    flag(&format!("expires in {d} day{}", if d == 1 { "" } else { "s" }))
                }
                (None, Some(d)) => {
                    format!("expires in {d} days  {}", dim(&s(c, "/issuer").unwrap_or_default()))
                }
                _ => "–".into(),
            };
            println!("  {host:<w$}{line}");
            if let Some(r) = s(c, "/untrusted_reason") {
                println!("  {:<w$}{}", "", dim(&r));
            }
        }
    }
    for line in status::providers(v).into_iter().chain(status::machines(v, now())) {
        println!("{line}");
    }
    if let Some(records) = v.get("ddns").and_then(Value::as_array) {
        println!("Dynamic DNS");
        for r in records {
            let name = s(r, "/name").unwrap_or_default();
            match s(r, "/error") {
                Some(e) => println!("  {name:<24}{}", flag(&e)),
                None => println!(
                    "  {name:<24}{}{}",
                    s(r, "/content").unwrap_or_default(),
                    s(r, "/tailscale")
                        .map(|m| dim(&format!("  ({m} on Tailscale)")))
                        .or_else(|| s(r, "/local").map(|d| dim(&format!("  ({d} on this network)"))))
                        .unwrap_or_default()
                ),
            }
        }
    }
    if let Some(o) = v.get("outside").filter(|o| !o.is_null()) {
        match s(o, "/error") {
            Some(e) => println!("From outside  {}", flag(&e)),
            None => {
                let open = o.get("open").and_then(Value::as_array).cloned().unwrap_or_default();
                if open.is_empty() {
                    println!("From outside  {}", ok("Nothing open"));
                } else {
                    let ports: Vec<String> = open
                        .iter()
                        .map(|p| {
                            format!(
                                "{} {}",
                                f(p, "/port").unwrap_or(0.0),
                                s(p, "/service").unwrap_or_default()
                            )
                        })
                        .collect();
                    println!("From outside  {}", flag(&format!("Open: {}", ports.join(", "))));
                }
                if o.get("exposed").and_then(Value::as_array).is_some_and(|e| !e.is_empty()) {
                    println!(
                        "              {}",
                        flag("This probe can be reached from the internet. Remove the port forward.")
                    );
                }
            }
        }
    }
    if let Some(lan) = v.get("lan").filter(|l| !l.is_null()) {
        let n = lan.get("devices").and_then(Value::as_array).map_or(0, Vec::len);
        println!("Devices     {n} on {}", s(lan, "/subnet").unwrap_or_default());
    }
    if let Some(d) = v.get("dhcp").filter(|d| !d.is_null()) {
        let servers = d.get("servers").and_then(Value::as_array).cloned().unwrap_or_default();
        let rogue: Vec<String> = servers
            .iter()
            .filter(|x| x.get("trusted").and_then(Value::as_bool) == Some(false))
            .filter_map(|x| s(x, "/server"))
            .collect();
        match (s(d, "/error"), rogue.is_empty()) {
            (Some(e), _) => println!("DHCP        {}", dim(&e)),
            (None, true) => println!(
                "DHCP        {}",
                ok(&format!(
                    "{} server{}, all yours",
                    servers.len(),
                    if servers.len() == 1 { "" } else { "s" }
                ))
            ),
            (None, false) => println!("DHCP        {}", flag(&format!("Not yours: {}", rogue.join(", ")))),
        }
    }
    for c in v.get("ct").and_then(Value::as_array).into_iter().flatten() {
        let domain = s(c, "/domain").unwrap_or_default();
        match s(c, "/error") {
            Some(e) => println!("CT          {domain}  {}", flag(&e)),
            None => println!(
                "CT          {domain}  {} certificates seen",
                c.get("seen").and_then(Value::as_u64).unwrap_or(0)
            ),
        }
    }
    if let Some(t) = v.pointer("/integrations/tailscale").filter(|t| !t.is_null()) {
        match s(t, "/error") {
            Some(e) => println!("Tailscale   {}", flag(&e)),
            None => {
                let peers = t.get("peers").and_then(Value::as_array).cloned().unwrap_or_default();
                let online =
                    peers.iter().filter(|p| p.get("online").and_then(Value::as_bool) == Some(true)).count();
                let direct =
                    peers.iter().filter(|p| p.get("direct").and_then(Value::as_bool) == Some(true)).count();
                println!("Tailscale   {online} peers online, {direct} direct");
            }
        }
    }
    for fl in v.pointer("/integrations/dns_filters").and_then(Value::as_array).into_iter().flatten() {
        let name = s(fl, "/name").unwrap_or_default();
        match (s(fl, "/error"), fl.get("blocking").and_then(Value::as_bool)) {
            (Some(e), _) => println!("{name:<13}{}", flag(&e)),
            (None, Some(false)) => println!("{name:<13}{}", flag("Blocking paused")),
            (None, _) => println!(
                "{name:<13}{}  {:.0}% blocked",
                ok("Blocking"),
                f(fl, "/blocked_share").unwrap_or(0.0) * 100.0
            ),
        }
    }
    for r in v.pointer("/integrations/routers").and_then(Value::as_array).into_iter().flatten() {
        let name = s(r, "/name").unwrap_or_default();
        if let Some(e) = s(r, "/error") {
            println!("{name:<12}{}", flag(&e));
            continue;
        }
        let gws = r.get("gateways").and_then(Value::as_array).cloned().unwrap_or_default();
        let down: Vec<String> = gws
            .iter()
            .filter(|g| g.get("up").and_then(Value::as_bool) == Some(false))
            .filter_map(|g| s(g, "/name"))
            .collect();
        let offline = r.get("devices_offline").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
        let clients =
            r.get("clients").and_then(Value::as_u64).map(|c| format!("  {c} clients")).unwrap_or_default();
        if !down.is_empty() {
            println!("{name:<12}{}{clients}", flag(&format!("{} down", down.join(", "))));
        } else if offline > 0 {
            println!("{name:<12}{}{clients}", flag(&format!("{offline} devices offline")));
        } else {
            println!("{name:<12}{}{clients}", ok("Online"));
        }
    }
    if let Some(d) = v.pointer("/integrations/docker").filter(|d| !d.is_null()) {
        match s(d, "/error") {
            Some(e) => println!("Docker      {}", flag(&e)),
            None => {
                let c = d.get("containers").and_then(Value::as_array).cloned().unwrap_or_default();
                let bad =
                    c.iter().filter(|c| c.get("problem").and_then(Value::as_bool) == Some(true)).count();
                if bad > 0 {
                    println!("Docker      {}", flag(&format!("{bad} of {} containers in trouble", c.len())));
                } else {
                    println!("Docker      {}", ok(&format!("{} containers", c.len())));
                }
            }
        }
    }
    if let Some(n) = v.pointer("/integrations/nut").filter(|n| !n.is_null()) {
        if let Some(e) = s(n, "/error") {
            println!("UPS         {}", flag(&e));
        }
        for u in n.get("ups").and_then(Value::as_array).into_iter().flatten() {
            let charge = f(u, "/charge").map(|c| format!("  battery {:.0}%", c * 100.0)).unwrap_or_default();
            if u.get("on_battery").and_then(Value::as_bool) == Some(true) {
                println!("UPS         {}{charge}", flag("On battery"));
            } else {
                println!("UPS         {}{charge}", ok("On mains"));
            }
        }
    }
    for m in v.pointer("/integrations/media").and_then(Value::as_array).into_iter().flatten() {
        let name = s(m, "/name").unwrap_or_default();
        let label =
            format!("{:<12}", if name.chars().count() > 11 { s(m, "/id").unwrap_or_default() } else { name });
        if m.get("up").and_then(Value::as_bool) != Some(true) {
            println!("{label}{}", flag(&s(m, "/error").unwrap_or_else(|| "Not reachable".into())));
            continue;
        }
        let streams = m.get("streams").and_then(Value::as_array).cloned().unwrap_or_default();
        let converting =
            streams.iter().filter(|x| x.get("transcode").and_then(Value::as_bool) == Some(true)).count();
        let mut line = match streams.len() {
            0 => "Nothing playing".to_string(),
            n => format!(
                "{n} watching{}",
                if converting > 0 { format!(", {converting} converting") } else { String::new() }
            ),
        };
        if m.get("remote_access").and_then(Value::as_bool) == Some(false) {
            line.push_str(", not reachable away from home");
            println!("{label}{}", flag(&line));
        } else {
            println!("{label}{}", ok(&line));
        }
    }
    for o in v.get("off").and_then(Value::as_array).into_iter().flatten() {
        println!("{}", dim(&s(o, "/reason").unwrap_or_default()));
    }
    Ok(())
}

fn export(data: Option<PathBuf>, table: Table, format: ExportFormat) -> Result<()> {
    let data = config::data_dir(data)?;
    let path = data.join(store::FILE_NAME);
    if !path.exists() {
        bail!("No probe data at {}.", path.display());
    }
    let rows = Store::open(&path)?.export(table)?;
    let mut out = std::io::stdout().lock();
    use std::io::Write;
    match format {
        ExportFormat::Json => writeln!(out, "{}", serde_json::to_string_pretty(&rows)?)?,
        ExportFormat::Csv => {
            let cols: &[&str] = match table {
                Table::Events => &["id", "at", "kind", "target", "message", "data"],
                Table::Summaries => {
                    &["minute", "kind", "target", "sent", "lost", "min_ms", "avg_ms", "max_ms", "jitter_ms"]
                }
                Table::Samples => &["at", "kind", "target", "rtt_ms"],
            };
            writeln!(out, "{}", cols.join(","))?;
            for r in &rows {
                let line: Vec<String> = cols.iter().map(|c| csv(r.get(*c).unwrap_or(&Value::Null))).collect();
                writeln!(out, "{}", line.join(","))?;
            }
        }
    }
    Ok(())
}

fn csv(v: &Value) -> String {
    let s = match v {
        Value::Null => return String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_timestamps() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(timestamp(1_796_652_191), "2026-12-07 14:03:11Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29 00:00:00Z");
    }

    #[test]
    fn quotes_csv() {
        assert_eq!(csv(&Value::String("a,b".into())), "\"a,b\"");
        assert_eq!(csv(&Value::String("say \"hi\"".into())), "\"say \"\"hi\"\"\"");
        assert_eq!(csv(&serde_json::json!(1.5)), "1.5");
        assert_eq!(csv(&Value::Null), "");
    }
}
