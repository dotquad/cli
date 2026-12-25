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

/// What a reading includes besides the machine's totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    /// The busiest apps to list, by processor and by memory. 0 for none.
    pub top_apps: usize,
    pub signed_in: bool,
}

impl Options {
    pub fn from(c: &super::config::Resources) -> Options {
        Options { top_apps: c.top(), signed_in: c.signed_in }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Interface {
    pub name: String,
    pub rx_per_sec: f64,
    pub tx_per_sec: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Disk {
    /// Where it's mounted, such as `/` or `/host/volume1`.
    pub mount: String,
    pub used: u64,
    pub total: u64,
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
            last: Instant::now(),
            reads: 0,
        }
    }

    pub fn read(&mut self, at: i64, options: Options) -> Reading {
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
        }
    }

    /// The busiest apps: processes with the same name and owner added together, then the top
    /// `n` by processor and the top `n` by memory.
    fn apps(&mut self, secs: f64, n: usize) -> Vec<App> {
        if self.users.list().is_empty() {
            self.users.refresh();
        }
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
            (
                p.name().to_string_lossy().into_owned(),
                user,
                f64::from(p.cpu_usage()) / 100.0 / cores,
                p.memory(),
                disk.read_bytes as f64 / secs,
                disk.written_bytes as f64 / secs,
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
fn counts(name: &str) -> bool {
    const SKIP: &[&str] = &[
        "lo", "docker", "veth", "br-", "virbr", "cni", "flannel", "cali", "vxlan", "kube", "awdl", "llw",
        "anpi", "bridge", "gif", "stf", "ap", "utun", "ipsec", "dummy", "sit", "tunl", "ip6tnl",
    ];
    !SKIP.iter().any(|p| name.starts_with(p))
}

/// Tailscale and WireGuard: shown, but not added to the total, since what they carry also
/// crosses the real interface.
fn tunnel(name: &str) -> bool {
    ["tailscale", "wg", "tun", "zt"].iter().any(|p| name.starts_with(p))
}

/// The disks worth showing: real file systems, each once (bind mounts and APFS volumes of one
/// container repeat the same space), the biggest first.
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
                out.push(Disk { mount, used, total });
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
}

const WARNED_KEY: &str = "resources_warned";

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
        out
    }
}

/// Minutes and warnings for every machine, kept on the probe.
#[derive(Debug, Default)]
pub struct Book {
    minutes: Minutes,
    alerts: Alerts,
    /// Report-only machines already said to be quiet, so `host_down` is raised once.
    quiet: std::collections::HashSet<String>,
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
                    _ => continue,
                };
                book.alerts.warned.insert((host, kind, what));
            }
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
    }
}

/// Records a machine's reading: its row in the live view, its minute once that's over, and
/// any warning it earns.
pub fn record(p: &Probe, id: &str, kind: Kind, name: &str, os: Option<String>, reading: Reading) {
    let mut events = Vec::new();
    {
        let mut book = p.resources.lock().unwrap();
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
    let machine = Machine { id: id.to_string(), name: name.to_string(), kind, os, reading: Some(reading) };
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
        .filter(|m| m.kind == Kind::Reporter && !m.live(now))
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
        let now = r.read(1_000, Options { top_apps: 3, signed_in: true });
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
            disks: vec![Disk { mount: "/".into(), used: 95 * gb, total: 100 * gb }],
            ..Reading::default()
        };
        let e = a.check("probe", "NAS", &m, &full);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "disk_low");
        assert!(e[0].message.contains("5.0 GB free of 100 GB"), "{}", e[0].message);
        assert!(a.check("probe", "NAS", &m, &full).is_empty());
        let roomy = Reading {
            disks: vec![Disk { mount: "/".into(), used: 50 * gb, total: 100 * gb }],
            ..Reading::default()
        };
        assert!(a.check("probe", "NAS", &m, &roomy).is_empty());
        assert_eq!(a.check("probe", "NAS", &m, &full).len(), 1);
        // 20 GB free on a 4 TB disk is low too.
        let big = Reading {
            disks: vec![Disk { mount: "/v".into(), used: 4080 * gb, total: 4096 * gb }],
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
            disks: vec![Disk { mount: "/".into(), used: 95 * gb, total: 100 * gb }],
            ..Reading::default()
        };
        let mut first = Book::load(&store);
        assert_eq!(first.alerts.check("probe", "NAS", &Minute::default(), &full).len(), 1);
        first.save_warned(&store);
        let mut again = Book::load(&store);
        assert!(again.alerts.check("probe", "NAS", &Minute::default(), &full).is_empty());
    }
}
