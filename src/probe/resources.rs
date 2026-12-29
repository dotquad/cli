//! The machines themselves: CPU, memory, disks, network and temperatures. This probe reads its
//! own machine every 10 seconds; machines that join only to report, and Macs running Dotquad
//! Net, send theirs. `Live` keeps each machine's last reading; the store keeps minutes.
//!
//! In a container these are the host's: `/proc` and `/sys` show the whole machine, with no
//! extra mounts or privileges. Disks show what's mounted into the container, so the
//! container's root (the host's Docker disk) and the volumes passed in.

use std::collections::HashMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sysinfo::{
    Components, Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users,
};

use super::Probe;
use super::events::Event;
pub use super::host::{Battery, Connected, DiskHealth, DiskIo, Gpu, Listener, Power, Strain, Updates};

/// Readings stop counting as live after this long, for a machine that sends them.
pub const QUIET_SECS: i64 = 120;
/// At most this many of each, so a busy host doesn't fill the page.
const MAX_DISKS: usize = 8;
const MAX_INTERFACES: usize = 8;
const MAX_TEMPERATURES: usize = 12;
const MAX_SESSIONS: usize = 20;

/// One reading of one machine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Reading {
    /// Unix seconds.
    pub at: i64,
    /// Share of all cores busy, 0 to 1.
    pub cpu: f64,
    pub cores: u32,
    pub memory_used: u64,
    pub memory_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    /// 1, 5 and 15 minutes; none on Windows.
    pub load: Option<[f64; 3]>,
    pub uptime_secs: u64,
    /// Bytes a second over the network, leaving out tunnels, which also cross a real interface.
    pub rx_per_sec: f64,
    pub tx_per_sec: f64,
    pub interfaces: Vec<Interface>,
    pub disks: Vec<Disk>,
    pub temperatures: Vec<Temperature>,
    /// The busiest apps, by processor and by memory, when the probe's settings ask for them.
    pub apps: Vec<App>,
    /// Who's signed in, when the settings ask.
    pub signed_in: Vec<Session>,
    /// Mains or battery, and each battery's charge.
    pub power: Option<Power>,
    /// Each disk's speed.
    pub disk_io: Vec<DiskIo>,
    /// How long work waited for the processor, memory or disks.
    pub strain: Option<Strain>,
    pub gpus: Vec<Gpu>,
    /// Waiting updates, and whether it needs a restart.
    pub updates: Option<Updates>,
    /// TCP ports something listens on.
    pub listening: Vec<Listener>,
    /// Other devices connected to those ports.
    pub connected: Vec<Connected>,
    /// How far the clock is from a time server, in milliseconds: positive when it's behind.
    pub clock_offset_ms: Option<f64>,
    /// Each disk's own health, from SMART.
    pub disk_health: Vec<DiskHealth>,
}

/// One app: its processes added together, such as every Chrome helper.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct App {
    pub name: String,
    /// Whose it is: a user name, or a number when the probe can't look the name up.
    pub user: Option<String>,
    pub processes: u32,
    /// Share of the whole machine's processor, 0 to 1.
    pub cpu: f64,
    pub memory: u64,
    pub disk_read_per_sec: f64,
    pub disk_write_per_sec: f64,
}

/// Someone signed in: at the machine, over SSH or by screen sharing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Session {
    pub user: String,
    /// Where: a terminal such as `pts/0` or `console`.
    pub line: String,
    /// The address or name they came from, for a remote session.
    pub from: Option<String>,
    /// Unix seconds: the earliest of their sessions.
    pub since: i64,
    /// Sessions with the same person and place, such as terminal windows.
    pub sessions: u32,
}

/// What a reading includes besides the machine's totals. The probe sends its own to each
/// machine that reports to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// The busiest apps to list, by processor and by memory. 0 for none.
    pub top_apps: usize,
    pub signed_in: bool,
    pub power: bool,
    pub disk_io: bool,
    pub network_health: bool,
    pub strain: bool,
    pub gpu: bool,
    pub updates: bool,
    pub listening: bool,
    pub connected: bool,
    /// The time server to check the clock against; empty for none.
    pub clock_server: String,
    /// Where the host's files are mounted, for updates; this probe's own setting only.
    #[serde(skip)]
    pub host_root: String,
}

impl Default for Options {
    fn default() -> Self {
        Options::from(&super::config::Resources::default())
    }
}

impl Options {
    pub fn from(c: &super::config::Resources) -> Options {
        Options {
            top_apps: c.top(),
            signed_in: c.signed_in,
            power: c.power,
            disk_io: c.disk_io,
            network_health: c.network_health,
            strain: c.strain,
            gpu: c.gpu,
            updates: c.updates,
            listening: c.listening,
            connected: c.connected,
            clock_server: if c.clock { c.clock_server.trim().to_string() } else { String::new() },
            host_root: c.host_root.as_deref().unwrap_or("").trim().to_string(),
        }
    }

    fn wanted(&self) -> super::host::Wanted {
        super::host::Wanted {
            power: self.power,
            disk_io: self.disk_io,
            network_health: self.network_health,
            strain: self.strain,
            gpu: self.gpu,
            updates: self.updates,
            listening: self.listening,
            connected: self.connected,
            clock_server: self.clock_server.clone(),
            host_root: self.host_root.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Interface {
    pub name: String,
    pub rx_per_sec: f64,
    pub tx_per_sec: f64,
    /// The link's speed, such as 1000 for gigabit.
    pub speed_mbps: Option<u32>,
    /// Wi‑Fi signal, in dBm.
    pub signal_dbm: Option<i32>,
    /// Errors and dropped packets since the last reading.
    pub errors: u64,
    pub drops: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Disk {
    /// Where it's mounted, such as `/` or `/host/volume1`.
    pub mount: String,
    pub used: u64,
    pub total: u64,
    /// Days until it's full at the last day's pace, worked out on the probe; none when it
    /// isn't filling.
    pub days_left: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Temperature {
    pub label: String,
    pub celsius: f64,
    /// The sensor's own critical mark, when it has one.
    pub critical: Option<f64>,
}

impl Reading {
    /// Memory and swap together: a machine deep in swap is out of memory, whatever RAM says.
    pub fn pressure(&self) -> f64 {
        ratio(self.memory_used + self.swap_used, self.memory_total + self.swap_total)
    }

    /// The fullest disk's share used.
    pub fn fullest_disk(&self) -> Option<&Disk> {
        self.disks.iter().max_by(|a, b| a.ratio().total_cmp(&b.ratio()))
    }

    pub fn hottest(&self) -> Option<&Temperature> {
        self.temperatures.iter().max_by(|a, b| a.celsius.total_cmp(&b.celsius))
    }

    /// Keeps a reading another machine sent to sizes this probe would read itself.
    pub fn trimmed(mut self) -> Reading {
        self.cpu = self.cpu.clamp(0.0, 1.0);
        self.interfaces.truncate(MAX_INTERFACES);
        self.disks.truncate(MAX_DISKS);
        self.temperatures.truncate(MAX_TEMPERATURES);
        self.apps.truncate(2 * super::config::Resources::MAX_TOP_APPS as usize);
        self.signed_in.truncate(MAX_SESSIONS);
        self.disk_io.truncate(MAX_DISKS);
        self.gpus.truncate(4);
        self.listening.truncate(60);
        self.connected.truncate(super::host::MAX_CONNECTED);
        self.disk_health.truncate(16);
        if let Some(p) = &mut self.power {
            p.batteries.truncate(12);
            for b in &mut p.batteries {
                b.name.truncate(64);
                b.percent = b.percent.clamp(0.0, 100.0);
            }
        }
        for d in &mut self.disk_io {
            d.name.truncate(32);
            d.busy = d.busy.clamp(0.0, 1.0);
        }
        for g in &mut self.gpus {
            g.name.truncate(64);
            g.busy = g.busy.clamp(0.0, 1.0);
        }
        for h in &mut self.disk_health {
            h.name.truncate(64);
            if let Some(m) = &mut h.model {
                m.truncate(64);
            }
        }
        for l in &mut self.listening {
            l.address.truncate(46);
            if let Some(s) = &mut l.service {
                s.truncate(32);
            }
        }
        for c in &mut self.connected {
            c.address.truncate(46);
            if let Some(s) = &mut c.service {
                s.truncate(32);
            }
        }
        if let Some(s) = &mut self.strain {
            for t in [&mut s.thermal, &mut s.memory_level].into_iter().flatten() {
                t.truncate(16);
            }
        }
        for a in &mut self.apps {
            a.name.truncate(64);
            a.cpu = a.cpu.clamp(0.0, 1.0);
            if let Some(u) = &mut a.user {
                u.truncate(32);
            }
        }
        for s in &mut self.signed_in {
            s.user.truncate(32);
            s.line.truncate(32);
            if let Some(f) = &mut s.from {
                f.truncate(64);
            }
        }
        for i in &mut self.interfaces {
            i.name.truncate(32);
        }
        for d in &mut self.disks {
            d.mount.truncate(120);
        }
        for t in &mut self.temperatures {
            t.label.truncate(64);
        }
        self
    }
}

impl Disk {
    pub fn ratio(&self) -> f64 {
        ratio(self.used, self.total)
    }

    pub fn free(&self) -> u64 {
        self.total.saturating_sub(self.used)
    }
}

fn ratio(used: u64, total: u64) -> f64 {
    if total == 0 { 0.0 } else { (used as f64 / total as f64).clamp(0.0, 1.0) }
}

/// The parts of a reading a machine can keep to itself. Processor, memory, disk space,
/// network traffic, load and uptime are always shared: they're what a machine is.
pub const SHAREABLE: &[(&str, &str)] = &[
    ("apps", "Busiest apps"),
    ("signed_in", "Who's signed in"),
    ("temperatures", "Temperatures"),
    ("power", "Power and batteries"),
    ("disk_io", "Disk speed"),
    ("disk_health", "Disk health"),
    ("network_health", "Network health"),
    ("strain", "Waiting"),
    ("gpu", "Graphics cards"),
    ("updates", "Updates and restarts"),
    ("listening", "Listening ports"),
    ("connected", "Connected devices"),
    ("clock", "Clock"),
];

/// What a reporting machine keeps to itself, from `DOTQUAD_SHARE` or `--share`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Share {
    pub withheld: std::collections::BTreeSet<&'static str>,
}

impl Share {
    /// Empty or `all` shares everything. `-apps,-signed_in` keeps those back; `power,clock`
    /// shares only those, of the parts that can be kept back.
    pub fn parse(text: &str) -> Result<Share, String> {
        let items: Vec<&str> = text.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).collect();
        if items.is_empty() || items == ["all"] {
            return Ok(Share::default());
        }
        let name = |s: &str| {
            SHAREABLE.iter().map(|(k, _)| *k).find(|k| *k == s).ok_or_else(|| {
                let all: Vec<&str> = SHAREABLE.iter().map(|(k, _)| *k).collect();
                format!("\"{s}\" isn't something a machine shares. Choose from: {}.", all.join(", "))
            })
        };
        let leaving: Vec<&str> = items.iter().filter_map(|i| i.strip_prefix('-')).collect();
        if !leaving.is_empty() && leaving.len() != items.len() {
            return Err("Either list what to keep back, each with a minus (-apps,-signed_in), or only what to share (power,clock): not both.".into());
        }
        let mut withheld = std::collections::BTreeSet::new();
        if leaving.is_empty() {
            let keep = items.iter().map(|i| name(i)).collect::<Result<Vec<_>, _>>()?;
            withheld.extend(SHAREABLE.iter().map(|(k, _)| *k).filter(|k| !keep.contains(k)));
        } else {
            for l in leaving {
                withheld.insert(name(l)?);
            }
        }
        Ok(Share { withheld })
    }

    pub fn keeps(&self, part: &str) -> bool {
        self.withheld.contains(part)
    }

    /// What the probe asks for, less what this machine keeps back, so it isn't even read.
    pub fn limit(&self, o: &Options) -> Options {
        let mut o = o.clone();
        if self.keeps("apps") {
            o.top_apps = 0;
        }
        o.signed_in &= !self.keeps("signed_in");
        o.power &= !self.keeps("power");
        o.disk_io &= !self.keeps("disk_io");
        o.network_health &= !self.keeps("network_health");
        o.strain &= !self.keeps("strain");
        o.gpu &= !self.keeps("gpu");
        o.updates &= !self.keeps("updates");
        o.listening &= !self.keeps("listening");
        o.connected &= !self.keeps("connected");
        if self.keeps("clock") {
            o.clock_server.clear();
        }
        o
    }

    /// Takes out what's kept back, whatever was read.
    pub fn apply(&self, r: &mut Reading) {
        if self.keeps("apps") {
            r.apps.clear();
        }
        if self.keeps("signed_in") {
            r.signed_in.clear();
        }
        if self.keeps("temperatures") {
            r.temperatures.clear();
        }
        if self.keeps("power") {
            r.power = None;
        }
        if self.keeps("disk_io") {
            r.disk_io.clear();
        }
        if self.keeps("disk_health") {
            r.disk_health.clear();
        }
        if self.keeps("network_health") {
            for i in &mut r.interfaces {
                (i.speed_mbps, i.signal_dbm, i.errors, i.drops) = (None, None, 0, 0);
            }
        }
        if self.keeps("strain") {
            r.strain = None;
        }
        if self.keeps("gpu") {
            r.gpus.clear();
        }
        if self.keeps("updates") {
            r.updates = None;
        }
        if self.keeps("listening") {
            r.listening.clear();
        }
        if self.keeps("connected") {
            r.connected.clear();
        }
        if self.keeps("clock") {
            r.clock_offset_ms = None;
        }
    }

    pub fn names(&self) -> Vec<String> {
        self.withheld.iter().map(|s| s.to_string()).collect()
    }
}

/// Only the names a machine can keep back, from what it says it keeps.
pub fn known_withheld(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> =
        list.iter().filter(|w| SHAREABLE.iter().any(|(k, _)| k == w)).cloned().collect();
    out.sort();
    out.dedup();
    out
}

/// Where a machine's readings come from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The machine this probe runs on.
    Probe,
    /// A probe that joined only to report its machine.
    Reporter,
    /// A Mac running Dotquad Net.
    Mac,
    /// A machine read from its Prometheus exporter.
    Exporter,
}

/// A machine and its last reading.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Machine {
    /// `probe` for this probe's machine; otherwise the paired device's ID.
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// The operating system, such as "Linux 6.1 Debian 12".
    pub os: Option<String>,
    pub reading: Option<Reading>,
    /// What the machine keeps to itself, so the page says "not shared" rather than nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub withheld: Vec<String>,
}

impl Machine {
    /// Whether its readings are recent. This probe's own always are.
    pub fn live(&self, now: i64) -> bool {
        self.kind == Kind::Probe || self.reading.as_ref().is_some_and(|r| now - r.at <= QUIET_SECS)
    }
}

/// Reads this machine. Rates are over the time since the last reading.
pub struct Reader {
    sys: System,
    nets: Networks,
    disks: Disks,
    components: Components,
    users: Users,
    host: super::host::Host,
    last: Instant,
    reads: u32,
}

impl Default for Reader {
    fn default() -> Self {
        Self::new()
    }
}

impl Reader {
    pub fn new() -> Reader {
        let mut sys = System::new();
        // CPU use is a difference between two readings: this is the first.
        sys.refresh_cpu_usage();
        Reader {
            sys,
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            components: Components::new_with_refreshed_list(),
            users: Users::new(),
            host: super::host::Host::default(),
            last: Instant::now(),
            reads: 0,
        }
    }

    pub fn read(&mut self, at: i64, options: &Options) -> Reading {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let secs = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = Instant::now();
        // Disks and sensors come and go rarely: listed again every 10 minutes.
        self.reads += 1;
        if self.reads % 60 == 0 {
            self.disks = Disks::new_with_refreshed_list();
            self.components = Components::new_with_refreshed_list();
            self.users.refresh();
        } else {
            self.disks.refresh(false);
            self.components.refresh(false);
        }
        self.nets.refresh(true);

        let mut interfaces: Vec<Interface> = self
            .nets
            .iter()
            .filter(|(name, _)| counts(name))
            .map(|(name, n)| Interface {
                name: name.clone(),
                rx_per_sec: n.received() as f64 / secs,
                tx_per_sec: n.transmitted() as f64 / secs,
                ..Interface::default()
            })
            .collect();
        interfaces.sort_by(|a, b| (b.rx_per_sec + b.tx_per_sec).total_cmp(&(a.rx_per_sec + a.tx_per_sec)));
        let real = interfaces.iter().filter(|i| !tunnel(&i.name));
        let (rx, tx) = real.fold((0.0, 0.0), |(r, t), i| (r + i.rx_per_sec, t + i.tx_per_sec));
        interfaces.truncate(MAX_INTERFACES);

        let disks = disks(self.disks.iter().map(|d| {
            let total = d.total_space();
            (
                d.mount_point().to_string_lossy().into_owned(),
                d.file_system().to_string_lossy().into_owned(),
                total.saturating_sub(d.available_space()),
                total,
            )
        }));

        let mut temperatures: Vec<Temperature> = self
            .components
            .iter()
            .filter_map(|c| {
                let celsius = f64::from(c.temperature()?);
                // Unplugged sensors read 0 or nonsense.
                (1.0..150.0).contains(&celsius).then(|| Temperature {
                    label: c.label().to_string(),
                    celsius,
                    critical: c.critical().map(f64::from).filter(|c| (40.0..150.0).contains(c)),
                })
            })
            .collect();
        temperatures.sort_by(|a, b| b.celsius.total_cmp(&a.celsius));
        temperatures.truncate(MAX_TEMPERATURES);

        let extra = self.host.read(&options.wanted());
        for i in &mut interfaces {
            if let Some(h) = extra.links.get(&i.name) {
                i.speed_mbps = h.speed_mbps;
                i.signal_dbm = h.signal_dbm;
                i.errors = h.errors;
                i.drops = h.drops;
            }
        }
        let apps = if options.top_apps > 0 { self.apps(secs, options.top_apps) } else { Vec::new() };
        let signed_in = if options.signed_in { sessions() } else { Vec::new() };
        let load = System::load_average();
        Reading {
            at,
            cpu: (f64::from(self.sys.global_cpu_usage()) / 100.0).clamp(0.0, 1.0),
            cores: self.sys.cpus().len() as u32,
            memory_used: self.sys.used_memory(),
            memory_total: self.sys.total_memory(),
            swap_used: self.sys.used_swap(),
            swap_total: self.sys.total_swap(),
            load: if cfg!(windows) { None } else { Some([load.one, load.five, load.fifteen]) },
            uptime_secs: System::uptime(),
            rx_per_sec: rx,
            tx_per_sec: tx,
            interfaces,
            disks,
            temperatures,
            apps,
            signed_in,
            power: extra.power,
            disk_io: extra.disk_io,
            strain: extra.strain,
            gpus: extra.gpus,
            updates: extra.updates,
            listening: extra.listening,
            connected: extra.connected,
            clock_offset_ms: extra.clock_offset_ms,
            disk_health: Vec::new(),
        }
    }

    /// The busiest apps: processes with the same name and owner added together, then the top
    /// `n` by processor and the top `n` by memory.
    fn apps(&mut self, secs: f64, n: usize) -> Vec<App> {
        if self.users.list().is_empty() {
            self.users.refresh();
        }
        // An app seen for the first time gives all it ever read and wrote, not a speed: on the
        // first reading that's every app.
        let first = self.sys.processes().is_empty();
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_user(UpdateKind::OnlyIfNotSet),
        );
        let cores = self.sys.cpus().len().max(1) as f64;
        let users = &self.users;
        let rows = self.sys.processes().values().map(|p| {
            let user = p.user_id().map(|u| {
                users.get_user_by_id(u).map(|u| u.name().to_string()).unwrap_or_else(|| u.to_string())
            });
            let disk = p.disk_usage();
            let speed = |bytes: u64| if first { 0.0 } else { bytes as f64 / secs };
            (
                p.name().to_string_lossy().into_owned(),
                user,
                f64::from(p.cpu_usage()) / 100.0 / cores,
                p.memory(),
                speed(disk.read_bytes),
                speed(disk.written_bytes),
            )
        });
        top_apps(rows, n)
    }
}

/// Adds processes up into apps and keeps the busiest.
fn top_apps(rows: impl Iterator<Item = (String, Option<String>, f64, u64, f64, f64)>, n: usize) -> Vec<App> {
    let mut by: HashMap<(String, Option<String>), App> = HashMap::new();
    for (name, user, cpu, memory, read, write) in rows {
        if name.is_empty() {
            continue;
        }
        let a =
            by.entry((name.clone(), user.clone())).or_insert_with(|| App { name, user, ..App::default() });
        a.processes += 1;
        a.cpu += cpu;
        a.memory += memory;
        a.disk_read_per_sec += read;
        a.disk_write_per_sec += write;
    }
    let mut all: Vec<App> = by.into_values().collect();
    all.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)));
    let mut keep: Vec<App> = all.iter().take(n).cloned().collect();
    let mut by_memory = all;
    by_memory.sort_by_key(|a| std::cmp::Reverse(a.memory));
    for a in by_memory.into_iter().take(n) {
        if !keep.iter().any(|k| k.name == a.name && k.user == a.user) {
            keep.push(a);
        }
    }
    for a in &mut keep {
        a.cpu = a.cpu.clamp(0.0, 1.0);
    }
    keep
}

/// Who's signed in, from the system's login records (utmp). In Docker this needs the host's
/// `/var/run/utmp` mounted read-only, or it lists only the container's, which is no one.
#[cfg(unix)]
fn sessions() -> Vec<Session> {
    let mut out = Vec::new();
    let text = |chars: &[libc::c_char]| -> String {
        let bytes: Vec<u8> = chars.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
        String::from_utf8_lossy(&bytes).trim().to_string()
    };
    // getutxent walks a process-wide cursor: one reader at a time.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: setutxent, getutxent and endutxent are used as the C library documents, under
    // a lock; each entry is copied out before the next call can overwrite it.
    unsafe {
        libc::setutxent();
        loop {
            let e = libc::getutxent();
            if e.is_null() {
                break;
            }
            let e = &*e;
            if e.ut_type != libc::USER_PROCESS {
                continue;
            }
            let user = text(&e.ut_user);
            if user.is_empty() {
                continue;
            }
            let from = text(&e.ut_host);
            let from = (!from.is_empty()).then_some(from);
            // time_t is i64 on some systems and narrower on others.
            #[allow(clippy::useless_conversion)]
            let since = i64::from(e.ut_tv.tv_sec);
            let line = text(&e.ut_line);
            let full = out.len() >= MAX_SESSIONS;
            match out.iter_mut().find(|s: &&mut Session| s.user == user && s.from == from) {
                Some(s) => {
                    s.sessions += 1;
                    // The console says more than the twelfth terminal window.
                    if line == "console" {
                        s.line = line;
                    }
                    s.since = s.since.min(since);
                }
                None if !full => out.push(Session { user, line, from, since, sessions: 1 }),
                None => {}
            }
        }
        libc::endutxent();
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.since));
    out
}

#[cfg(not(unix))]
fn sessions() -> Vec<Session> {
    Vec::new()
}

/// This machine's name and system, for its row.
pub fn os() -> Option<String> {
    System::long_os_version()
}

/// Whether an interface's traffic is worth showing: not loopback, nor the virtual ones that
/// containers, VMs and macOS's own services make, which repeat traffic already counted.
pub(super) fn counts(name: &str) -> bool {
    const SKIP: &[&str] = &[
        "lo",
        "docker",
        "veth",
        "br-",
        "virbr",
        "cni",
        "flannel",
        "cali",
        "vxlan",
        "kube",
        "awdl",
        "llw",
        "anpi",
        "bridge",
        "gif",
        "stf",
        "ap",
        "utun",
        "ipsec",
        "dummy",
        "sit",
        "tunl",
        "ip6tnl",
        "bonding_masters",
        "ip_vti",
        "ip6_vti",
        "ip6gre",
        "gre",
        "erspan",
        "nlmon",
    ];
    !SKIP.iter().any(|p| name.starts_with(p))
}

/// Tailscale and WireGuard: shown, but not added to the total, since what they carry also
/// crosses the real interface.
pub(super) fn tunnel(name: &str) -> bool {
    ["tailscale", "wg", "tun", "zt"].iter().any(|p| name.starts_with(p))
}

/// The disks worth showing: real file systems, each once (bind mounts and APFS volumes of one
/// container repeat the same space), the biggest first.
/// Disks from an exporter, left out and limited as this machine's are.
pub(super) fn exported_disks(all: impl Iterator<Item = (String, String, u64, u64)>) -> Vec<Disk> {
    disks(all)
}

fn disks(all: impl Iterator<Item = (String, String, u64, u64)>) -> Vec<Disk> {
    const PSEUDO: &[&str] = &[
        "tmpfs",
        "devtmpfs",
        "proc",
        "sysfs",
        "squashfs",
        "nsfs",
        "autofs",
        "efivarfs",
        "ramfs",
        "cgroup",
        "cgroup2",
        "devpts",
        "mqueue",
        "debugfs",
        "tracefs",
        "fusectl",
        "configfs",
        "securityfs",
        "pstore",
        "bpf",
        "binfmt_misc",
        "hugetlbfs",
        "devfs",
        "nullfs",
    ];
    let mut seen: HashMap<(u64, u64), usize> = HashMap::new();
    let mut out: Vec<Disk> = Vec::new();
    for (mount, fs, used, total) in all {
        if total < 1 << 30 || PSEUDO.contains(&fs.as_str()) {
            continue;
        }
        // macOS's system volumes share the data volume's container, and the data volume is
        // what people know as the Mac's disk: it's called /, so it keeps one name.
        if mount.starts_with("/System/Volumes/") && mount != "/System/Volumes/Data" {
            continue;
        }
        let mount = if mount == "/System/Volumes/Data" { "/".to_string() } else { mount };
        if mount.starts_with("/etc/") || mount.starts_with("/boot") || mount.starts_with("/snap/") {
            continue;
        }
        match seen.get(&(used, total)) {
            // Keep the shorter path: `/` over `/data`, `/System/Volumes/Data` over nothing.
            Some(&i) => {
                if mount.len() < out[i].mount.len() {
                    out[i].mount = mount;
                }
            }
            None => {
                seen.insert((used, total), out.len());
                out.push(Disk { mount, used, total, days_left: None });
            }
        }
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.total));
    out.truncate(MAX_DISKS);
    out
}

/// One machine's minute, from its 10-second readings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Minute {
    pub minute: i64,
    pub readings: u32,
    pub cpu: f64,
    pub memory: f64,
    pub rx_per_sec: f64,
    pub tx_per_sec: f64,
    /// The fullest disk's share used.
    pub disk: Option<f64>,
    pub temperature: Option<f64>,
}

/// Adds readings up into minutes, one machine at a time.
#[derive(Debug, Default)]
pub struct Minutes {
    open: HashMap<String, Minute>,
}

impl Minutes {
    /// Adds a reading. When it's the first of a new minute, returns the finished one.
    pub fn add(&mut self, host: &str, r: &Reading) -> Option<Minute> {
        let minute = r.at - r.at.rem_euclid(60);
        let done = match self.open.get(host) {
            Some(m) if m.minute != minute => self.open.remove(host).map(finish),
            _ => None,
        };
        let m = self.open.entry(host.to_string()).or_insert_with(|| Minute { minute, ..Minute::default() });
        m.readings += 1;
        m.cpu += r.cpu;
        m.rx_per_sec += r.rx_per_sec;
        m.tx_per_sec += r.tx_per_sec;
        m.memory = r.pressure();
        m.disk = r.fullest_disk().map(Disk::ratio);
        m.temperature = match (m.temperature, r.hottest()) {
            (Some(a), Some(t)) => Some(a.max(t.celsius)),
            (a, t) => a.or(t.map(|t| t.celsius)),
        };
        done
    }
}

fn finish(mut m: Minute) -> Minute {
    let n = f64::from(m.readings.max(1));
    m.cpu /= n;
    m.rx_per_sec /= n;
    m.tx_per_sec /= n;
    m
}

/// How long CPU or memory must stay high before it's an event, in minutes.
const HIGH_MINUTES: u32 = 10;
const HIGH: f64 = 0.9;
/// A disk is low under 10% free, or under 20 GB free on a disk over 200 GB.
const LOW_SHARE: f64 = 0.1;
const LOW_BYTES: u64 = 20 << 30;
const HOT_CELSIUS: f64 = 85.0;

/// What each machine has already been warned about, so each problem is one event until it's
/// over.
#[derive(Debug, Default)]
pub struct Alerts {
    cpu_minutes: HashMap<String, u32>,
    memory_minutes: HashMap<String, u32>,
    warned: std::collections::HashSet<(String, &'static str, String)>,
    /// Set when `warned` changes, so the probe keeps it across a restart.
    changed: bool,
    /// Each machine's ports open to the network, so a new one is noticed.
    ports: HashMap<String, std::collections::BTreeSet<u16>>,
    /// Each disk's use, an hour apart, for when it'll be full.
    filling: HashMap<(String, String), std::collections::VecDeque<(i64, u64)>>,
    /// Whether each machine was on battery.
    on_battery: HashMap<String, bool>,
    pub limits: Limits,
}

/// When the extra warnings are raised, from `resources:`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// A battery's share, 0 to 100; 0 for none.
    pub battery_low: f64,
    /// Days; 0 for none.
    pub filling_days: f64,
    pub clock_max_ms: f64,
    pub new_ports: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits::from(&super::config::Resources::default())
    }
}

impl Limits {
    pub fn from(c: &super::config::Resources) -> Limits {
        Limits {
            battery_low: f64::from(c.battery_low.min(99)),
            filling_days: f64::from(c.filling_days),
            clock_max_ms: f64::from(c.clock_max_ms.max(50)),
            new_ports: c.new_port_alerts && c.listening,
        }
    }
}

/// Disk use is sampled this far apart for the forecast, kept for a day, and trusted after 6
/// hours.
const FILL_SAMPLE_SECS: i64 = 3600;
const FILL_KEEP: usize = 25;
const FILL_TRUST_SECS: i64 = 6 * 3600;

const WARNED_KEY: &str = "resources_warned";
const PORTS_KEY: &str = "resources_ports";

impl Alerts {
    /// The events one machine's latest minute and reading raise.
    pub fn check(&mut self, host: &str, name: &str, m: &Minute, r: &Reading) -> Vec<Event> {
        let mut out = Vec::new();
        let cpu = self.cpu_minutes.entry(host.into()).or_default();
        *cpu = if m.cpu > HIGH { *cpu + 1 } else { 0 };
        if *cpu == HIGH_MINUTES {
            out.push(
                Event::new(
                    "cpu_high",
                    name,
                    format!(
                        "{name}'s processor has been over 90% busy for 10 minutes ({:.0}% now).",
                        m.cpu * 100.0
                    ),
                )
                .with(serde_json::json!({ "host": host, "cpu": m.cpu })),
            );
        }
        let memory = self.memory_minutes.entry(host.into()).or_default();
        *memory = if m.memory > HIGH { *memory + 1 } else { 0 };
        if *memory == HIGH_MINUTES {
            out.push(
                Event::new(
                    "memory_high",
                    name,
                    format!(
                        "{name} has used over 90% of its memory for 10 minutes ({:.0}% now).",
                        m.memory * 100.0
                    ),
                )
                .with(serde_json::json!({ "host": host, "memory": m.memory })),
            );
        }
        for d in &r.disks {
            let low = d.ratio() > 1.0 - LOW_SHARE || (d.total > 200 * (1 << 30) && d.free() < LOW_BYTES);
            let key = (host.to_string(), "disk_low", d.mount.clone());
            if low && self.warned.insert(key.clone()) {
                self.changed = true;
                out.push(
                    Event::new(
                        "disk_low",
                        name,
                        format!("{name}'s disk {} is nearly full: {} free of {}.", d.mount, size(d.free()), size(d.total)),
                    )
                    .with(serde_json::json!({ "host": host, "mount": d.mount, "used": d.used, "total": d.total })),
                );
            } else if !low && d.ratio() < 1.0 - LOW_SHARE - 0.02 {
                self.changed |= self.warned.remove(&key);
            }
        }
        for t in &r.temperatures {
            let limit = t.critical.unwrap_or(HOT_CELSIUS).min(HOT_CELSIUS + 15.0);
            let key = (host.to_string(), "temperature_high", t.label.clone());
            if t.celsius >= limit && self.warned.insert(key.clone()) {
                self.changed = true;
                out.push(
                    Event::new(
                        "temperature_high",
                        name,
                        format!("{name} is running hot: {} at {:.0} °C.", t.label, t.celsius),
                    )
                    .with(serde_json::json!({ "host": host, "sensor": t.label, "celsius": t.celsius })),
                );
            } else if t.celsius < limit - 5.0 {
                self.changed |= self.warned.remove(&key);
            }
        }
        out.extend(self.check_more(host, name, r));
        out
    }

    /// A warning that's raised once, until `over` says it's over.
    fn once(&mut self, key: (String, &'static str, String), now: bool, over: bool) -> bool {
        if now {
            let new = self.warned.insert(key);
            self.changed |= new;
            new
        } else {
            if over {
                self.changed |= self.warned.remove(&key);
            }
            false
        }
    }

    /// Power, batteries, a disk filling or failing, a restart, the clock and new ports.
    fn check_more(&mut self, host: &str, name: &str, r: &Reading) -> Vec<Event> {
        let mut out = Vec::new();
        let l = self.limits;
        let j = |v: serde_json::Value| v;
        if let Some(p) = &r.power {
            // A machine with only devices' batteries never runs on battery.
            if p.batteries.iter().any(|b| !b.device) {
                let was = self.on_battery.insert(host.to_string(), p.on_battery);
                if was == Some(!p.on_battery) {
                    let own = p.batteries.iter().find(|b| !b.device);
                    out.push(
                        if p.on_battery {
                            let pct = own.map(|b| format!(" ({:.0}% left)", b.percent)).unwrap_or_default();
                            Event::new(
                                "power_battery",
                                name,
                                format!("{name} lost mains power and is running on battery{pct}."),
                            )
                        } else {
                            Event::new("power_mains", name, format!("{name} is back on mains power."))
                        }
                        .with(j(serde_json::json!({ "host": host, "on_battery": p.on_battery }))),
                    );
                }
            }
            if l.battery_low > 0.0 {
                for b in &p.batteries {
                    let low = b.percent <= l.battery_low && !b.charging;
                    let key = (host.to_string(), "battery_low", b.name.clone());
                    if self.once(key, low, b.percent > l.battery_low + 5.0 || b.charging) {
                        let left = b
                            .minutes_left
                            .map(|m| format!(", about {} left", minutes(m)))
                            .unwrap_or_default();
                        out.push(
                            Event::new(
                                "battery_low",
                                name,
                                format!("{name}: {} is down to {:.0}%{left}.", b.name, b.percent),
                            )
                            .with(j(
                                serde_json::json!({ "host": host, "battery": b.name, "percent": b.percent }),
                            )),
                        );
                    }
                }
            }
        }
        if l.filling_days > 0.0 {
            for d in &r.disks {
                let Some(days) = d.days_left else { continue };
                let key = (host.to_string(), "disk_filling", d.mount.clone());
                if self.once(key, days <= l.filling_days, days > l.filling_days * 2.0) {
                    out.push(
                        Event::new(
                            "disk_filling",
                            name,
                            format!(
                                "{name}'s disk {} will be full in about {} at the last day's pace ({} free).",
                                d.mount,
                                plural_days(days),
                                size(d.free())
                            ),
                        )
                        .with(j(serde_json::json!({ "host": host, "mount": d.mount, "days_left": days }))),
                    );
                }
            }
        }
        for h in &r.disk_health {
            let key = (host.to_string(), "disk_failing", h.name.clone());
            if self.once(key, !h.ok, h.ok) {
                let model = h.model.as_ref().map(|m| format!(" ({m})")).unwrap_or_default();
                out.push(
                    Event::new(
                        "disk_failing",
                        name,
                        format!("{name}'s disk {}{model} reports it's failing. Copy what's on it somewhere safe and replace it.", h.name),
                    )
                    .with(j(serde_json::json!({ "host": host, "disk": h.name }))),
                );
            }
        }
        if let Some(st) = &r.strain {
            // macOS's own levels: a Mac slowed down to cool, or short of memory, says so
            // whatever its sensors read (many can't be read on Apple silicon).
            if let Some(t) = st.thermal.as_deref() {
                let key = (host.to_string(), "temperature_high", "macOS".to_string());
                let hot = matches!(t, "serious" | "critical");
                if self.once(key, hot, t == "nominal") {
                    out.push(
                        Event::new(
                            "temperature_high",
                            name,
                            format!("{name} is running hot, and macOS has slowed it down to cool it."),
                        )
                        .with(j(serde_json::json!({ "host": host, "thermal": t }))),
                    );
                }
            }
            if let Some(level) = st.memory_level.as_deref() {
                let key = (host.to_string(), "memory_high", "macOS".to_string());
                if self.once(key, level == "critical", level == "normal") {
                    out.push(
                        Event::new(
                            "memory_high",
                            name,
                            format!("{name} is very short of memory. Quit apps you aren't using."),
                        )
                        .with(j(serde_json::json!({ "host": host, "memory_level": level }))),
                    );
                }
            }
        }
        if let Some(u) = &r.updates {
            let key = (host.to_string(), "restart_needed", String::new());
            if self.once(key, u.restart_needed, !u.restart_needed) {
                out.push(
                    Event::new(
                        "restart_needed",
                        name,
                        format!("{name} installed updates that need a restart."),
                    )
                    .with(j(serde_json::json!({ "host": host }))),
                );
            }
        }
        if let Some(off) = r.clock_offset_ms {
            let key = (host.to_string(), "clock_off", String::new());
            if self.once(key, off.abs() > l.clock_max_ms, off.abs() < l.clock_max_ms / 2.0) {
                let way = if off > 0.0 { "behind" } else { "ahead" };
                out.push(
                    Event::new(
                        "clock_off",
                        name,
                        format!("{name}'s clock is {} {way}.", duration_ms(off.abs())),
                    )
                    .with(j(serde_json::json!({ "host": host, "offset_ms": off }))),
                );
            }
        }
        if !r.listening.is_empty() {
            let announced = |p: &Listener| !p.local_only && !p.temporary;
            let open: std::collections::BTreeSet<u16> =
                r.listening.iter().filter(|p| announced(p)).map(|p| p.port).collect();
            let known = self.ports.get(host);
            let new: Vec<&Listener> = match known {
                // The first time, everything is new: kept, not announced.
                None => Vec::new(),
                Some(k) => r.listening.iter().filter(|p| announced(p) && !k.contains(&p.port)).collect(),
            };
            if l.new_ports {
                for p in new {
                    let what = p.service.as_ref().map(|s| format!(" ({s})")).unwrap_or_default();
                    out.push(
                        Event::new(
                            "listening_new",
                            name,
                            format!("Something new on {name} is listening on port {}{what}. If you didn't start it, find out what did.", p.port),
                        )
                        .with(j(serde_json::json!({ "host": host, "port": p.port }))),
                    );
                }
            }
            if known != Some(&open) {
                // Ports that closed are forgotten after they've stayed closed, so a restart
                // isn't announced as new.
                let entry = self.ports.entry(host.to_string()).or_default();
                entry.extend(open.iter().copied());
                self.changed = true;
            }
        }
        out
    }

    /// Works out when each disk will be full, from its use an hour apart over the last day.
    pub fn forecast(&mut self, host: &str, r: &mut Reading) {
        for d in &mut r.disks {
            let key = (host.to_string(), d.mount.clone());
            let samples = self.filling.entry(key).or_default();
            if samples.back().is_none_or(|(at, _)| r.at - at >= FILL_SAMPLE_SECS) {
                samples.push_back((r.at, d.used));
                if samples.len() > FILL_KEEP {
                    samples.pop_front();
                }
            }
            d.days_left = days_left(samples, r.at, d.used, d.total);
        }
    }
}

/// Days until full, at the pace from the oldest sample to now. None until it's been watched
/// 6 hours, or when it isn't filling.
fn days_left(
    samples: &std::collections::VecDeque<(i64, u64)>,
    now: i64,
    used: u64,
    total: u64,
) -> Option<f64> {
    let (at, then) = *samples.front()?;
    let secs = now - at;
    if secs < FILL_TRUST_SECS || used <= then {
        return None;
    }
    let per_sec = (used - then) as f64 / secs as f64;
    let days = total.saturating_sub(used) as f64 / per_sec / 86_400.0;
    (days < 3650.0).then_some(days)
}

fn plural_days(days: f64) -> String {
    if days < 1.0 {
        let h = (days * 24.0).round().max(1.0);
        return format!("{h:.0} hour{}", if h == 1.0 { "" } else { "s" });
    }
    let d = days.round();
    format!("{d:.0} day{}", if d == 1.0 { "" } else { "s" })
}

fn minutes(m: u32) -> String {
    if m >= 60 { format!("{} h {} min", m / 60, m % 60) } else { format!("{m} min") }
}

fn duration_ms(ms: f64) -> String {
    if ms >= 60_000.0 {
        format!("{:.0} minutes", ms / 60_000.0)
    } else if ms >= 1000.0 {
        format!("{:.1} seconds", ms / 1000.0)
    } else {
        format!("{ms:.0} ms")
    }
}

/// Minutes and warnings for every machine, kept on the probe.
#[derive(Debug, Default)]
pub struct Book {
    minutes: Minutes,
    alerts: Alerts,
    /// Report-only machines already said to be quiet, so `host_down` is raised once.
    quiet: std::collections::HashSet<String>,
    /// Disks' health from exporters, by the machine they belong to.
    health: HashMap<String, Vec<DiskHealth>>,
}

impl Book {
    /// The warnings already sent, from before a restart, so a full disk isn't announced again.
    pub fn load(store: &super::store::Store) -> Book {
        let mut book = Book::default();
        if let Ok(Some(saved)) = store.state(WARNED_KEY)
            && let Ok(list) = serde_json::from_str::<Vec<(String, String, String)>>(&saved)
        {
            for (host, kind, what) in list {
                let kind = match kind.as_str() {
                    "disk_low" => "disk_low",
                    "temperature_high" => "temperature_high",
                    "battery_low" => "battery_low",
                    "disk_filling" => "disk_filling",
                    "disk_failing" => "disk_failing",
                    "restart_needed" => "restart_needed",
                    "clock_off" => "clock_off",
                    _ => continue,
                };
                book.alerts.warned.insert((host, kind, what));
            }
        }
        if let Ok(Some(saved)) = store.state(PORTS_KEY)
            && let Ok(ports) = serde_json::from_str(&saved)
        {
            book.alerts.ports = ports;
        }
        book
    }

    fn save_warned(&mut self, store: &super::store::Store) {
        if !std::mem::take(&mut self.alerts.changed) {
            return;
        }
        let list: Vec<(&str, &str, &str)> =
            self.alerts.warned.iter().map(|(h, k, w)| (h.as_str(), *k, w.as_str())).collect();
        let _ = store.set_state(WARNED_KEY, &serde_json::to_string(&list).unwrap_or_default());
        let _ = store.set_state(PORTS_KEY, &serde_json::to_string(&self.alerts.ports).unwrap_or_default());
    }

    /// Disks' health from a smartctl_exporter, for a machine that doesn't read its own.
    pub fn set_health(&mut self, machine: &str, health: Vec<DiskHealth>) {
        self.health.insert(machine.to_string(), health);
    }
}

/// Records a machine's reading: its row in the live view, its minute once that's over, and
/// any warning it earns.
pub fn record(
    p: &Probe,
    id: &str,
    kind: Kind,
    name: &str,
    os: Option<String>,
    mut reading: Reading,
    withheld: Vec<String>,
) {
    let mut events = Vec::new();
    {
        let mut book = p.resources.lock().unwrap();
        book.alerts.limits = Limits::from(&p.cfg.resources);
        book.alerts.forecast(id, &mut reading);
        if reading.disk_health.is_empty()
            && let Some(h) = book.health.get(id)
        {
            reading.disk_health = h.clone();
        }
        if let Some(m) = book.minutes.add(id, &reading) {
            if let Err(e) = p.store.lock().unwrap().add_resource_minute(id, &m) {
                super::log(&format!("Couldn't keep {name}'s minute: {e}"));
            }
            events = book.alerts.check(id, name, &m, &reading);
            book.save_warned(&p.store.lock().unwrap());
        }
        if book.quiet.remove(id) {
            events.push(
                Event::new("host_up", name, format!("{name} is reporting again."))
                    .with(serde_json::json!({ "host": id })),
            );
        }
    }
    let machine =
        Machine { id: id.to_string(), name: name.to_string(), kind, os, reading: Some(reading), withheld };
    {
        let mut live = p.live.lock().unwrap();
        match live.resources.iter_mut().find(|m| m.id == id) {
            Some(m) => *m = machine,
            None => {
                live.resources.push(machine);
                // This probe's machine first, then by name.
                live.resources
                    .sort_by(|a, b| (a.kind != Kind::Probe, &a.name).cmp(&(b.kind != Kind::Probe, &b.name)));
            }
        }
    }
    for e in events {
        p.emit(e);
    }
}

/// Raises `host_down` for a report-only machine that went quiet. A Mac going quiet is only
/// Dotquad Net quitting, so it's shown as away, with no event.
pub fn check_quiet(p: &Probe, now: i64) {
    let quiet: Vec<(String, String)> = p
        .live
        .lock()
        .unwrap()
        .resources
        .iter()
        .filter(|m| matches!(m.kind, Kind::Reporter | Kind::Exporter) && !m.live(now))
        .map(|m| (m.id.clone(), m.name.clone()))
        .collect();
    let mut events = Vec::new();
    {
        let mut book = p.resources.lock().unwrap();
        for (id, name) in quiet {
            if book.quiet.insert(id.clone()) {
                events.push(
                    Event::new("host_down", &name, format!("{name} stopped reporting 2 minutes ago."))
                        .with(serde_json::json!({ "host": id })),
                );
            }
        }
    }
    for e in events {
        p.emit(e);
    }
}

/// Forgets a machine, when its device is unpaired.
pub fn forget(p: &Probe, id: &str) {
    p.live.lock().unwrap().resources.retain(|m| m.id != id);
    let mut book = p.resources.lock().unwrap();
    book.quiet.remove(id);
    book.alerts.warned.retain(|(h, _, _)| h != id);
    book.alerts.ports.remove(id);
    book.alerts.on_battery.remove(id);
    book.alerts.filling.retain(|(h, _), _| h != id);
    book.health.remove(id);
    book.alerts.changed = true;
    book.save_warned(&p.store.lock().unwrap());
}

/// Bytes as people read them: "12 GB", "1.4 TB".
pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    let gb = b / f64::from(1u32 << 30);
    if gb >= 1000.0 {
        format!("{:.1} TB", gb / 1024.0)
    } else if gb >= 10.0 {
        format!("{gb:.0} GB")
    } else if gb >= 1.0 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", b / f64::from(1u32 << 20))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(at: i64, cpu: f64) -> Reading {
        Reading { at, cpu, memory_used: 4, memory_total: 8, ..Reading::default() }
    }

    #[test]
    fn reads_this_machine() {
        let mut r = Reader::new();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let now = r.read(1_000, &Options { top_apps: 3, signed_in: true, ..Options::default() });
        assert!(now.cores > 0 && now.memory_total > 0, "{now:?}");
        assert!((0.0..=1.0).contains(&now.cpu));
        assert!(now.interfaces.iter().all(|i| counts(&i.name)));
    }

    #[test]
    fn adds_processes_into_apps_and_keeps_the_busiest() {
        let row =
            |name: &str, cpu: f64, mem: u64| (name.to_string(), Some("jay".to_string()), cpu, mem, 0.0, 0.0);
        let apps = top_apps(
            [
                row("chrome", 0.10, 100),
                row("chrome", 0.15, 200),
                row("plex", 0.40, 50),
                row("idle", 0.0, 10),
                row("java", 0.01, 5000),
            ]
            .into_iter(),
            2,
        );
        let names: Vec<(&str, u32)> = apps.iter().map(|a| (a.name.as_str(), a.processes)).collect();
        // The top 2 by processor, then the top by memory not already there.
        assert_eq!(names, [("plex", 1), ("chrome", 2), ("java", 1)]);
        assert!((apps[1].cpu - 0.25).abs() < 1e-9);
        assert_eq!(apps[1].memory, 300);
    }

    #[test]
    fn shows_each_disk_once_and_skips_pseudo_file_systems() {
        let gb = 1u64 << 30;
        let d = disks(
            [
                ("/".into(), "overlay".into(), 40 * gb, 100 * gb),
                ("/data".into(), "ext4".into(), 40 * gb, 100 * gb),
                ("/dev/shm".into(), "tmpfs".into(), 0, 2 * gb),
                ("/host/volume1".into(), "btrfs".into(), 3000 * gb, 8000 * gb),
                ("/System/Volumes/VM".into(), "apfs".into(), gb, 500 * gb),
                ("/etc/hosts".into(), "ext4".into(), gb, 50 * gb),
            ]
            .into_iter(),
        );
        let mounts: Vec<&str> = d.iter().map(|d| d.mount.as_str()).collect();
        assert_eq!(mounts, ["/host/volume1", "/"]);
    }

    #[test]
    fn skips_virtual_interfaces_and_keeps_tunnels_out_of_the_total() {
        for name in ["lo", "lo0", "docker0", "veth12ab", "br-1234", "utun3", "awdl0"] {
            assert!(!counts(name), "{name}");
        }
        for name in ["eth0", "en0", "wlan0", "tailscale0", "bond0"] {
            assert!(counts(name), "{name}");
        }
        assert!(tunnel("tailscale0") && tunnel("wg0") && !tunnel("eth0"));
    }

    #[test]
    fn adds_readings_into_minutes() {
        let mut m = Minutes::default();
        assert_eq!(m.add("probe", &reading(600, 0.2)), None);
        assert_eq!(m.add("probe", &reading(610, 0.4)), None);
        let done = m.add("probe", &reading(660, 0.9)).unwrap();
        assert_eq!(done.minute, 600);
        assert_eq!(done.readings, 2);
        assert!((done.cpu - 0.3).abs() < 1e-9);
        assert_eq!(done.memory, 0.5);
        // Each machine has its own minute.
        assert_eq!(m.add("mac", &reading(665, 0.1)), None);
    }

    #[test]
    fn warns_once_when_busy_for_10_minutes() {
        let mut a = Alerts::default();
        let r = reading(0, 0.95);
        let busy = Minute { cpu: 0.95, memory: 0.5, ..Minute::default() };
        let raised: Vec<usize> = (0..12).map(|_| a.check("probe", "NAS", &busy, &r).len()).collect();
        assert_eq!(raised, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
        // A quiet minute starts the count again.
        a.check("probe", "NAS", &Minute { cpu: 0.1, ..busy.clone() }, &r);
        let again: usize = (0..10).map(|_| a.check("probe", "NAS", &busy, &r).len()).sum();
        assert_eq!(again, 1);
    }

    #[test]
    fn warns_once_about_a_full_disk_until_it_has_room() {
        let gb = 1u64 << 30;
        let mut a = Alerts::default();
        let m = Minute::default();
        let full = Reading {
            disks: vec![Disk { mount: "/".into(), used: 95 * gb, total: 100 * gb, ..Disk::default() }],
            ..Reading::default()
        };
        let e = a.check("probe", "NAS", &m, &full);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "disk_low");
        assert!(e[0].message.contains("5.0 GB free of 100 GB"), "{}", e[0].message);
        assert!(a.check("probe", "NAS", &m, &full).is_empty());
        let roomy = Reading {
            disks: vec![Disk { mount: "/".into(), used: 50 * gb, total: 100 * gb, ..Disk::default() }],
            ..Reading::default()
        };
        assert!(a.check("probe", "NAS", &m, &roomy).is_empty());
        assert_eq!(a.check("probe", "NAS", &m, &full).len(), 1);
        // 20 GB free on a 4 TB disk is low too.
        let big = Reading {
            disks: vec![Disk { mount: "/v".into(), used: 4080 * gb, total: 4096 * gb, ..Disk::default() }],
            ..Reading::default()
        };
        assert_eq!(a.check("probe", "NAS", &m, &big).len(), 1);
    }

    #[test]
    fn warns_when_a_sensor_runs_hot() {
        let mut a = Alerts::default();
        let hot = Reading {
            temperatures: vec![Temperature { label: "CPU".into(), celsius: 88.0, critical: None }],
            ..Reading::default()
        };
        assert_eq!(a.check("probe", "NAS", &Minute::default(), &hot)[0].kind, "temperature_high");
        assert!(a.check("probe", "NAS", &Minute::default(), &hot).is_empty());
    }

    #[test]
    fn trims_readings_sent_by_other_machines() {
        let r = Reading {
            cpu: 4.0,
            disks: (0..20).map(|i| Disk { mount: format!("/d{i}"), ..Disk::default() }).collect(),
            ..Reading::default()
        }
        .trimmed();
        assert_eq!(r.cpu, 1.0);
        assert_eq!(r.disks.len(), MAX_DISKS);
    }

    #[test]
    fn sizes_read_plainly() {
        assert_eq!(size(512 << 20), "512 MB");
        assert_eq!(size(5 << 30), "5.0 GB");
        assert_eq!(size(120 << 30), "120 GB");
        assert_eq!(size(4096 << 30), "4.0 TB");
    }
}

#[cfg(test)]
mod restart_tests {
    use super::*;

    #[test]
    fn remembers_warnings_across_a_restart() {
        let gb = 1u64 << 30;
        let store = crate::probe::store::Store::memory();
        let full = Reading {
            disks: vec![Disk { mount: "/".into(), used: 95 * gb, total: 100 * gb, ..Disk::default() }],
            ..Reading::default()
        };
        let mut first = Book::load(&store);
        assert_eq!(first.alerts.check("probe", "NAS", &Minute::default(), &full).len(), 1);
        first.save_warned(&store);
        let mut again = Book::load(&store);
        assert!(again.alerts.check("probe", "NAS", &Minute::default(), &full).is_empty());
    }

    #[test]
    fn warns_about_power_clock_restarts_and_ports() {
        let mut a = Alerts::default();
        let batt = |on: bool, pct: f64| Reading {
            power: Some(Power {
                on_battery: on,
                batteries: vec![Battery {
                    name: "UPS".into(),
                    percent: pct,
                    ups: true,
                    ..Battery::default()
                }],
            }),
            ..Reading::default()
        };
        let kinds = |e: Vec<Event>| e.into_iter().map(|e| e.kind).collect::<Vec<_>>();
        let m = Minute::default();
        assert!(kinds(a.check("h", "NAS", &m, &batt(false, 100.0))).is_empty());
        assert_eq!(kinds(a.check("h", "NAS", &m, &batt(true, 90.0))), ["power_battery"]);
        assert_eq!(kinds(a.check("h", "NAS", &m, &batt(true, 15.0))), ["battery_low"]);
        assert!(kinds(a.check("h", "NAS", &m, &batt(true, 12.0))).is_empty());
        assert_eq!(kinds(a.check("h", "NAS", &m, &batt(false, 30.0))), ["power_mains"]);

        let clock = |ms: f64| Reading { clock_offset_ms: Some(ms), ..Reading::default() };
        assert_eq!(kinds(a.check("h", "NAS", &m, &clock(-4000.0))), ["clock_off"]);
        assert!(kinds(a.check("h", "NAS", &m, &clock(-4000.0))).is_empty());
        assert!(kinds(a.check("h", "NAS", &m, &clock(20.0))).is_empty());
        assert_eq!(kinds(a.check("h", "NAS", &m, &clock(5000.0))), ["clock_off"]);

        let restart = Reading {
            updates: Some(Updates { restart_needed: true, ..Updates::default() }),
            ..Reading::default()
        };
        assert_eq!(kinds(a.check("h", "NAS", &m, &restart)), ["restart_needed"]);
        let level = |thermal: &str, memory: &str| Reading {
            strain: Some(Strain {
                thermal: Some(thermal.into()),
                memory_level: Some(memory.into()),
                ..Strain::default()
            }),
            ..Reading::default()
        };
        // Hot and short of memory once each; fair isn't over yet, nominal is.
        assert_eq!(
            kinds(a.check("mac", "Mac", &m, &level("serious", "critical"))),
            ["temperature_high", "memory_high"]
        );
        assert!(kinds(a.check("mac", "Mac", &m, &level("fair", "warning"))).is_empty());
        assert!(kinds(a.check("mac", "Mac", &m, &level("critical", "critical"))).is_empty());
        assert!(kinds(a.check("mac", "Mac", &m, &level("nominal", "normal"))).is_empty());
        assert_eq!(
            kinds(a.check("mac", "Mac", &m, &level("critical", "critical"))),
            ["temperature_high", "memory_high"]
        );
        assert!(kinds(a.check("h", "NAS", &m, &restart)).is_empty());

        let ports = |list: &[(u16, bool)]| Reading {
            listening: list
                .iter()
                .map(|(p, local)| Listener { port: *p, local_only: *local, ..Listener::default() })
                .collect(),
            ..Reading::default()
        };
        assert!(
            kinds(a.check("h", "NAS", &m, &ports(&[(22, false), (631, true)]))).is_empty(),
            "the first look"
        );
        assert!(
            kinds(a.check("h", "NAS", &m, &ports(&[(22, false), (8080, true)]))).is_empty(),
            "local only"
        );
        assert_eq!(kinds(a.check("h", "NAS", &m, &ports(&[(22, false), (3389, false)]))), ["listening_new"]);
        let mut changing = ports(&[(22, false), (3389, false), (58955, false)]);
        changing.listening[2].temporary = true;
        assert!(a.check("h", "NAS", &m, &changing).is_empty(), "a port that changes each time isn't news");
        assert!(kinds(a.check("h", "NAS", &m, &ports(&[(22, false)]))).is_empty());
        assert!(kinds(a.check("h", "NAS", &m, &ports(&[(22, false), (3389, false)]))).is_empty(), "known");

        let failing = Reading {
            disk_health: vec![DiskHealth { name: "sda".into(), ok: false, ..DiskHealth::default() }],
            ..Reading::default()
        };
        assert_eq!(kinds(a.check("h", "NAS", &m, &failing)), ["disk_failing"]);
    }

    #[test]
    fn forecasts_a_disk_filling() {
        let gb = 1u64 << 30;
        let mut a = Alerts::default();
        let at = |hour: i64, used: u64| Reading {
            at: hour * 3600,
            disks: vec![Disk { mount: "/".into(), used: used * gb, total: 100 * gb, ..Disk::default() }],
            ..Reading::default()
        };
        // 2 GB an hour: after 6 hours, 88 GB used, 12 left, 6 hours to go.
        for h in 0..6 {
            let mut r = at(h, 76 + 2 * h as u64);
            a.forecast("h", &mut r);
            assert!(r.disks[0].days_left.is_none(), "not trusted yet");
        }
        let mut r = at(6, 88);
        a.forecast("h", &mut r);
        let days = r.disks[0].days_left.unwrap();
        assert!((days - 0.25).abs() < 0.01, "{days}");
        let e = a.check("h", "NAS", &Minute::default(), &r);
        assert_eq!(e[0].kind, "disk_filling");
        assert!(e[0].message.contains("6 hours"), "{}", e[0].message);
        // A disk that isn't filling has no forecast.
        let mut steady = Alerts::default();
        for h in 0..10 {
            let mut r = at(h, 50);
            steady.forecast("h", &mut r);
            assert!(r.disks[0].days_left.is_none());
        }
    }

    #[test]
    fn a_machine_keeps_back_what_it_chooses() {
        assert!(Share::parse("").unwrap().withheld.is_empty());
        assert!(Share::parse("all").unwrap().withheld.is_empty());
        let s = Share::parse("-apps, -signed_in").unwrap();
        assert_eq!(s.names(), ["apps", "signed_in"]);
        let only = Share::parse("power,clock").unwrap();
        assert!(
            !only.keeps("power") && !only.keeps("clock") && only.keeps("apps") && only.keeps("listening")
        );
        assert!(Share::parse("-apps,power").unwrap_err().contains("not both"));
        assert!(Share::parse("-passwords").unwrap_err().contains("Choose from"));

        let o = s.limit(&Options::default());
        assert_eq!(o.top_apps, 0);
        assert!(!o.signed_in && o.power && o.connected);
        assert!(!only.limit(&Options::default()).connected);
        assert!(only.limit(&Options::default()).clock_server == "pool.ntp.org");
        assert!(Share::parse("-clock").unwrap().limit(&Options::default()).clock_server.is_empty());

        let mut r = Reading {
            apps: vec![App { name: "plex".into(), ..App::default() }],
            listening: vec![Listener { port: 22, ..Listener::default() }],
            connected: vec![Connected { port: 22, ..Connected::default() }],
            clock_offset_ms: Some(3.0),
            power: Some(Power::default()),
            ..Reading::default()
        };
        only.apply(&mut r);
        assert!(r.apps.is_empty() && r.listening.is_empty() && r.connected.is_empty());
        assert!(r.power.is_some() && r.clock_offset_ms.is_some());
        assert_eq!(known_withheld(&["apps".into(), "nonsense".into(), "apps".into()]), ["apps"]);
    }
}
