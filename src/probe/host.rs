//! More of a machine than sysinfo reads: power and batteries, each disk's speed, network
//! health, strain, graphics cards, updates and restarts, listening ports, who's connected to
//! them and the clock. Each is read where the system has it (most on Linux, from `/proc` and `/sys`, which in a
//! container with `--network host` are the host's) and left out where it doesn't, and each is
//! turned off in `resources:`. Slow ones are read less often than every 10 seconds.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX_DISK_IO: usize = 8;
const MAX_GPUS: usize = 4;
const MAX_LISTENERS: usize = 60;
pub(super) const MAX_CONNECTED: usize = 100;
const MAX_BATTERIES: usize = 12;

/// Mains or battery, and every battery the system lists: the machine's own, a UPS on USB,
/// and devices such as a mouse or headphones where the system reports them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Power {
    /// Running on battery: no mains, and a battery of its own discharging.
    pub on_battery: bool,
    pub batteries: Vec<Battery>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Battery {
    pub name: String,
    /// 0 to 100.
    pub percent: f64,
    pub charging: bool,
    /// Minutes left on this charge, when it's discharging and the system says.
    pub minutes_left: Option<u32>,
    /// A device's battery, such as a mouse's, not the machine's own or a UPS.
    pub device: bool,
    /// A UPS.
    pub ups: bool,
}

/// One disk's speed: bytes a second read and written, and the share of time it was busy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiskIo {
    pub name: String,
    pub read_per_sec: f64,
    pub write_per_sec: f64,
    /// 0 to 1.
    pub busy: f64,
}

/// How long work waited for the processor, memory or disks (Linux's pressure stall
/// information, the last 10 seconds, 0 to 1), and macOS's own levels.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Strain {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub io: Option<f64>,
    /// macOS: "nominal", "fair", "serious" or "critical".
    pub thermal: Option<String>,
    /// macOS: "normal", "warning" or "critical".
    pub memory_level: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Gpu {
    pub name: String,
    /// 0 to 1.
    pub busy: f64,
    pub memory_used: u64,
    pub memory_total: u64,
    pub celsius: Option<f64>,
}

/// Waiting updates, and whether the system asks for a restart.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Updates {
    pub restart_needed: bool,
    pub pending: Option<u32>,
    pub security: Option<u32>,
}

/// A TCP port something listens on.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Listener {
    pub port: u16,
    /// The address it listens on: `*` for every address.
    pub address: String,
    /// Only this machine can reach it (localhost).
    pub local_only: bool,
    /// What usually listens there, such as "SSH".
    pub service: Option<String>,
    /// Picked by the system for an app that didn't ask for one, so it changes each time the
    /// app starts. It raises no alert.
    pub temporary: bool,
}

/// Another device connected to a port something listens on here: its open connections to that
/// port, added together.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Connected {
    /// The device's address.
    pub address: String,
    /// The port here it's connected to.
    pub port: u16,
    /// What usually listens there, such as "File sharing (SMB)".
    pub service: Option<String>,
    pub connections: u32,
}

/// A disk's own health, from SMART through smartctl_exporter.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiskHealth {
    pub name: String,
    pub model: Option<String>,
    /// SMART's overall verdict.
    pub ok: bool,
    pub celsius: Option<f64>,
    /// An SSD's wear, 0 to 100.
    pub worn_percent: Option<f64>,
}

/// An interface's health, added to its traffic: link speed, Wi‑Fi signal, and errors and
/// drops since the last reading.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LinkHealth {
    pub speed_mbps: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub errors: u64,
    pub drops: u64,
}

/// What the extra readings include, from `resources:`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Wanted {
    pub power: bool,
    pub disk_io: bool,
    pub network_health: bool,
    pub strain: bool,
    pub gpu: bool,
    pub updates: bool,
    pub listening: bool,
    pub connected: bool,
    pub clock_server: String,
    /// Where the host's own files are mounted; empty to find them. See `host_root`.
    pub host_root: String,
}

/// The extra readings, with what's needed for rates and the slow ones' last answers.
#[derive(Default)]
pub struct Host {
    reads: u64,
    disks: HashMap<String, (u64, u64, u64)>,
    disks_at: Option<Instant>,
    links: HashMap<String, (u64, u64)>,
    gpus: Vec<Gpu>,
    updates: Option<Updates>,
    listening: Vec<Listener>,
    connected: Vec<Connected>,
    clock: Option<f64>,
    power: Option<Power>,
}

/// What `Host::read` found, for the reading.
#[derive(Debug, Default)]
pub struct Extra {
    pub power: Option<Power>,
    pub disk_io: Vec<DiskIo>,
    pub links: HashMap<String, LinkHealth>,
    pub strain: Option<Strain>,
    pub gpus: Vec<Gpu>,
    pub updates: Option<Updates>,
    pub listening: Vec<Listener>,
    pub connected: Vec<Connected>,
    pub clock_offset_ms: Option<f64>,
}

impl Host {
    pub fn read(&mut self, w: &Wanted) -> Extra {
        let first = self.reads == 0;
        self.reads += 1;
        // Every 30 seconds, every minute, every 10 minutes.
        let reads = self.reads;
        let every = |n: u64| first || reads % n == 0;
        let mut x = Extra::default();
        if w.power {
            if every(3) {
                self.power = power();
            }
            x.power = self.power.clone();
        }
        if w.disk_io {
            x.disk_io = self.disk_io();
        }
        if w.network_health {
            x.links = self.links();
        }
        if w.strain {
            x.strain = strain();
        }
        if w.gpu {
            if every(3) {
                self.gpus = gpus();
            }
            x.gpus = self.gpus.clone();
        }
        if w.updates {
            if every(60) {
                self.updates = updates(&host_root(&w.host_root));
            }
            x.updates = self.updates.clone();
        }
        if w.listening {
            if every(6) {
                self.listening = listening();
            }
            x.listening = self.listening.clone();
        }
        if w.connected {
            if every(3) {
                self.connected = parse_connected(&sockets());
            }
            x.connected = self.connected.clone();
        }
        if !w.clock_server.is_empty() {
            if every(60) {
                self.clock = clock_offset_ms(&w.clock_server);
            }
            x.clock_offset_ms = self.clock;
        } else {
            self.clock = None;
        }
        x
    }

    /// Linux's `/proc/diskstats`, whole disks only.
    fn disk_io(&mut self) -> Vec<DiskIo> {
        let Ok(text) = std::fs::read_to_string("/proc/diskstats") else { return Vec::new() };
        let secs = self.disks_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
        self.disks_at = Some(Instant::now());
        let mut out = Vec::new();
        let mut seen = HashMap::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 14 || !whole_disk(f[2]) {
                continue;
            }
            let num = |i: usize| f[i].parse::<u64>().unwrap_or(0);
            let now = (num(5) * 512, num(9) * 512, num(12));
            if let Some(old) = self.disks.get(f[2])
                && secs > 0.0
            {
                let d = |a: u64, b: u64| a.saturating_sub(b) as f64;
                out.push(DiskIo {
                    name: f[2].to_string(),
                    read_per_sec: d(now.0, old.0) / secs,
                    write_per_sec: d(now.1, old.1) / secs,
                    busy: (d(now.2, old.2) / (secs * 1000.0)).clamp(0.0, 1.0),
                });
            }
            seen.insert(f[2].to_string(), now);
        }
        self.disks = seen;
        out.sort_by(|a, b| (b.read_per_sec + b.write_per_sec).total_cmp(&(a.read_per_sec + a.write_per_sec)));
        out.truncate(MAX_DISK_IO);
        out
    }

    /// Linux's `/sys/class/net`: each interface's link speed, errors and drops, and Wi‑Fi
    /// signal from `/proc/net/wireless`.
    fn links(&mut self) -> HashMap<String, LinkHealth> {
        let mut out = HashMap::new();
        let Ok(dir) = std::fs::read_dir("/sys/class/net") else { return out };
        let signals = wireless();
        let mut seen = HashMap::new();
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let base = entry.path();
            let stat = |f: &str| read_u64(&base.join("statistics").join(f)).unwrap_or(0);
            let errors = stat("rx_errors") + stat("tx_errors");
            let drops = stat("rx_dropped") + stat("tx_dropped");
            let (old_e, old_d) = self.links.get(&name).copied().unwrap_or((errors, drops));
            let speed = read_text(&base.join("speed"))
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|s| *s > 0 && *s < 1_000_000)
                .map(|s| s as u32);
            out.insert(
                name.clone(),
                LinkHealth {
                    speed_mbps: speed,
                    signal_dbm: signals.get(&name).copied(),
                    errors: errors.saturating_sub(old_e),
                    drops: drops.saturating_sub(old_d),
                },
            );
            seen.insert(name, (errors, drops));
        }
        self.links = seen;
        out
    }
}

fn read_text(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn read_u64(p: &Path) -> Option<u64> {
    read_text(p)?.trim().parse().ok()
}

/// A whole disk, not a partition, a loop device or a RAM disk.
pub fn whole_disk(name: &str) -> bool {
    let tail_digits = |prefix: &str| {
        name.strip_prefix(prefix).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_lowercase()))
    };
    if ["sd", "hd", "vd", "xvd"].iter().any(|p| tail_digits(p)) {
        return true;
    }
    // nvme0n1, not nvme0n1p1; mmcblk0, not mmcblk0p1; md0.
    let nvme = name.strip_prefix("nvme").is_some_and(|r| {
        let mut parts = r.splitn(2, 'n');
        let a = parts.next().unwrap_or("");
        let b = parts.next().unwrap_or("");
        !a.is_empty()
            && a.chars().all(|c| c.is_ascii_digit())
            && !b.is_empty()
            && b.chars().all(|c| c.is_ascii_digit())
    });
    let numbered = |p: &str| {
        name.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
    };
    nvme || numbered("mmcblk") || numbered("md")
}

/// Wi‑Fi signal in dBm, by interface, from `/proc/net/wireless`.
fn wireless() -> HashMap<String, i32> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/wireless") else { return out };
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if let Some(level) = f.get(2).and_then(|l| l.trim_end_matches('.').parse::<f64>().ok())
            && level < 0.0
        {
            out.insert(name.trim().to_string(), level as i32);
        }
    }
    out
}

// ------------------------------------------------------------------ power

/// The machine's power: Linux's `/sys/class/power_supply`, or `pmset` and the devices'
/// batteries on macOS.
pub fn power() -> Option<Power> {
    if cfg!(target_os = "linux") {
        return linux_power(Path::new("/sys/class/power_supply"));
    }
    if cfg!(target_os = "macos") {
        return mac_power();
    }
    None
}

pub fn linux_power(root: &Path) -> Option<Power> {
    let dir = std::fs::read_dir(root).ok()?;
    let mut mains: Option<bool> = None;
    let mut batteries = Vec::new();
    let mut discharging = false;
    let mut entries: Vec<PathBuf> = dir.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let kind = read_text(&p.join("type")).unwrap_or_default();
        match kind.trim() {
            "Mains" | "USB" | "USB_C" | "USB_PD" => {
                let on = read_u64(&p.join("online")) == Some(1);
                mains = Some(mains.unwrap_or(false) || on);
            }
            "Battery" | "UPS" => {
                let Some(percent) = read_u64(&p.join("capacity")) else { continue };
                let status = read_text(&p.join("status")).unwrap_or_default();
                let device = read_text(&p.join("scope")).is_some_and(|s| s.trim() == "Device");
                let charging = status.trim() == "Charging";
                let dis = status.trim() == "Discharging";
                if dis && !device {
                    discharging = true;
                }
                // Energy and power, or charge and current: either gives the time left.
                let left = match (read_u64(&p.join("energy_now")), read_u64(&p.join("power_now"))) {
                    (Some(e), Some(w)) if w > 0 => Some(e * 60 / w),
                    _ => match (read_u64(&p.join("charge_now")), read_u64(&p.join("current_now"))) {
                        (Some(c), Some(a)) if a > 0 => Some(c * 60 / a),
                        _ => None,
                    },
                };
                let name = read_text(&p.join("model_name"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| p.file_name().unwrap_or_default().to_string_lossy().into_owned());
                batteries.push(Battery {
                    name,
                    percent: percent.min(100) as f64,
                    charging,
                    minutes_left: if dis { left.map(|m| m.min(100_000) as u32) } else { None },
                    device,
                    ups: kind.trim() == "UPS",
                });
            }
            _ => {}
        }
    }
    if batteries.is_empty() && mains.is_none() {
        return None;
    }
    batteries.truncate(MAX_BATTERIES);
    Some(Power { on_battery: mains != Some(true) && discharging, batteries })
}

fn mac_power() -> Option<Power> {
    let out = std::process::Command::new("/usr/bin/pmset").args(["-g", "batt"]).output().ok()?;
    let mut power = parse_pmset(&String::from_utf8_lossy(&out.stdout))?;
    // Devices such as a Magic Mouse or AirPods, as the system lists them.
    if let Ok(out) =
        std::process::Command::new("/usr/sbin/ioreg").args(["-r", "-k", "BatteryPercent", "-l"]).output()
    {
        power.batteries.extend(parse_ioreg_batteries(&String::from_utf8_lossy(&out.stdout)));
    }
    power.batteries.truncate(MAX_BATTERIES);
    Some(power)
}

/// `pmset -g batt`: "Now drawing from 'AC Power'", then a line for each battery or UPS.
pub fn parse_pmset(text: &str) -> Option<Power> {
    let mut lines = text.lines();
    let head = lines.next()?;
    let on_battery = head.contains("'Battery Power'");
    let mut batteries = Vec::new();
    for line in lines {
        let line = line.trim();
        let Some(rest) = line.strip_prefix('-') else { continue };
        let name = rest.split(" (id=").next().unwrap_or(rest).trim().to_string();
        let Some(pct) = line
            .split('\t')
            .nth(1)
            .and_then(|s| s.split('%').next())
            .and_then(|s| s.trim().parse::<f64>().ok())
        else {
            continue;
        };
        let charging = line.contains("; charging") || line.contains("; charged");
        let left = line.split("; ").nth(2).and_then(|s| {
            let t = s.split_whitespace().next()?;
            let (h, m) = t.split_once(':')?;
            Some(h.parse::<u32>().ok()? * 60 + m.parse::<u32>().ok()?)
        });
        let ups = !name.starts_with("InternalBattery");
        batteries.push(Battery {
            name: if ups { name } else { "Internal battery".into() },
            percent: pct.clamp(0.0, 100.0),
            charging,
            minutes_left: if on_battery { left } else { None },
            device: false,
            ups,
        });
    }
    Some(Power { on_battery, batteries })
}

/// `ioreg -r -k BatteryPercent -l`: each device with a battery, its "Product" and
/// "BatteryPercent".
pub fn parse_ioreg_batteries(text: &str) -> Vec<Battery> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('|').trim();
        if line.starts_with("+-o") {
            name = None;
        }
        if let Some(v) = line.strip_prefix("\"Product\" = ") {
            name = Some(v.trim_matches('"').to_string());
        }
        if let Some(v) = line.strip_prefix("\"BatteryPercent\" = ")
            && let Ok(pct) = v.trim().parse::<f64>()
        {
            let n = name.clone().unwrap_or_else(|| "Device".into());
            if !out.iter().any(|b: &Battery| b.name == n) {
                out.push(Battery {
                    name: n,
                    percent: pct.clamp(0.0, 100.0),
                    device: true,
                    ..Battery::default()
                });
            }
        }
    }
    out
}

// ------------------------------------------------------------------ strain

/// Linux's pressure stall information: the share of the last 10 seconds that some work
/// waited. On a Mac, its memory level, as Dotquad Net reads it.
pub fn strain() -> Option<Strain> {
    let read = |what: &str| -> Option<f64> {
        let text = std::fs::read_to_string(format!("/proc/pressure/{what}")).ok()?;
        psi_some_avg10(&text)
    };
    let s = Strain {
        cpu: read("cpu"),
        memory: read("memory"),
        io: read("io"),
        memory_level: mac_memory_level(),
        thermal: mac_thermal(),
    };
    (s.cpu.is_some()
        || s.memory.is_some()
        || s.io.is_some()
        || s.memory_level.is_some()
        || s.thermal.is_some())
    .then_some(s)
}

/// macOS's heat level, as `ProcessInfo.thermalState` gives it to apps: "nominal", "fair",
/// "serious" or "critical". Through the Objective-C runtime, which every Mac process has.
#[cfg(target_os = "macos")]
fn mac_thermal() -> Option<String> {
    use std::ffi::{c_char, c_void};
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }
    // SAFETY: objc_msgSend is called through the exact types of the two methods: `+processInfo`
    // returns an object, `-thermalState` an NSInteger; neither takes arguments.
    unsafe {
        let class = objc_getClass(c"NSProcessInfo".as_ptr());
        if class.is_null() {
            return None;
        }
        let send_object: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let send_integer: extern "C" fn(*mut c_void, *mut c_void) -> isize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let info = send_object(class, sel_registerName(c"processInfo".as_ptr()));
        if info.is_null() {
            return None;
        }
        thermal_name(send_integer(info, sel_registerName(c"thermalState".as_ptr()))).map(str::to_string)
    }
}

#[cfg(not(target_os = "macos"))]
fn mac_thermal() -> Option<String> {
    None
}

/// `NSProcessInfoThermalState`, in the words Dotquad Net uses.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn thermal_name(state: isize) -> Option<&'static str> {
    match state {
        0 => Some("nominal"),
        1 => Some("fair"),
        2 => Some("serious"),
        3 => Some("critical"),
        _ => None,
    }
}

/// macOS's memory pressure: "normal", "warning" or "critical".
#[cfg(target_os = "macos")]
fn mac_memory_level() -> Option<String> {
    let mut level: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: a fixed name, and an int-sized buffer with its size.
    let r = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&mut level as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 {
        return None;
    }
    memory_level_name(level).map(str::to_string)
}

#[cfg(not(target_os = "macos"))]
fn mac_memory_level() -> Option<String> {
    None
}

/// The kernel's memory pressure level, as macOS's `memory_pressure` names it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn memory_level_name(level: i32) -> Option<&'static str> {
    match level {
        1 => Some("normal"),
        2 => Some("warning"),
        4 => Some("critical"),
        _ => None,
    }
}

pub fn psi_some_avg10(text: &str) -> Option<f64> {
    let line = text.lines().find(|l| l.starts_with("some"))?;
    let v = line.split_whitespace().find_map(|f| f.strip_prefix("avg10="))?;
    Some((v.parse::<f64>().ok()? / 100.0).clamp(0.0, 1.0))
}

// ------------------------------------------------------------------ graphics cards

/// NVIDIA cards through `nvidia-smi`, which Docker's NVIDIA runtime puts in the container
/// with `--gpus all`, and AMD cards from `/sys/class/drm`.
pub fn gpus() -> Vec<Gpu> {
    let mut out = nvidia();
    out.extend(amd(Path::new("/sys/class/drm")));
    out.truncate(MAX_GPUS);
    out
}

fn nvidia() -> Vec<Gpu> {
    let bin =
        ["/usr/bin/nvidia-smi", "/usr/local/bin/nvidia-smi"].into_iter().find(|p| Path::new(p).exists());
    let Some(bin) = bin else { return Vec::new() };
    let mut child = match std::process::Command::new(bin)
        .args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                return Vec::new();
            }
        }
    }
    let mut text = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut text);
    }
    parse_nvidia(&text)
}

pub fn parse_nvidia(text: &str) -> Vec<Gpu> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').map(str::trim).collect();
            if f.len() < 5 {
                return None;
            }
            let mib = |s: &str| s.parse::<u64>().ok().map(|v| v << 20);
            Some(Gpu {
                name: f[0].to_string(),
                busy: (f[1].parse::<f64>().ok()? / 100.0).clamp(0.0, 1.0),
                memory_used: mib(f[2]).unwrap_or(0),
                memory_total: mib(f[3]).unwrap_or(0),
                celsius: f[4].parse().ok(),
            })
        })
        .collect()
}

pub fn amd(drm: &Path) -> Vec<Gpu> {
    let Ok(dir) = std::fs::read_dir(drm) else { return Vec::new() };
    let mut cards: Vec<PathBuf> = dir
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("card") && !n.contains('-'))
        })
        .collect();
    cards.sort();
    cards
        .into_iter()
        .filter_map(|card| {
            let dev = card.join("device");
            let busy = read_u64(&dev.join("gpu_busy_percent"))?;
            let celsius = std::fs::read_dir(dev.join("hwmon"))
                .ok()
                .and_then(|mut d| d.next())
                .and_then(|e| e.ok())
                .and_then(|e| read_u64(&e.path().join("temp1_input")))
                .map(|m| m as f64 / 1000.0);
            Some(Gpu {
                name: format!("AMD {}", card.file_name().unwrap_or_default().to_string_lossy()),
                busy: (busy as f64 / 100.0).clamp(0.0, 1.0),
                memory_used: read_u64(&dev.join("mem_info_vram_used")).unwrap_or(0),
                memory_total: read_u64(&dev.join("mem_info_vram_total")).unwrap_or(0),
                celsius,
            })
        })
        .collect()
}

// ------------------------------------------------------------------ updates

/// Where the host's own files are, for updates and restarts: `resources.host_root` or
/// `DOTQUAD_HOST_ROOT` when the host's `/` is mounted read-only into the container, such as
/// `-v /:/host:ro`. Without either, `/host` in Docker when the host is mounted there, or this
/// system's own `/`, which is the host's only outside Docker.
fn host_root(set: &str) -> PathBuf {
    if !set.is_empty() {
        return PathBuf::from(set);
    }
    std::env::var("DOTQUAD_HOST_ROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| found_root(super::place::here(), Path::new("/host")))
}

/// `mount` in Docker when the host's whole `/` is there, and not only a disk mounted under it,
/// such as `/host/volume1`; `/` otherwise.
fn found_root(place: super::place::Place, mount: &Path) -> PathBuf {
    if place == super::place::Place::Docker && mount.join("etc").is_dir() {
        mount.to_path_buf()
    } else {
        PathBuf::from("/")
    }
}

/// Debian and Ubuntu's restart flag, and Ubuntu's count of waiting updates.
pub fn updates(root: &Path) -> Option<Updates> {
    let restart = ["var/run/reboot-required", "run/reboot-required"].iter().any(|f| root.join(f).exists());
    let notes = read_text(&root.join("var/lib/update-notifier/updates-available"));
    let (pending, security) = notes.as_deref().map(parse_update_notes).unwrap_or((None, None));
    let known = restart
        || pending.is_some()
        || root.join("var/lib/dpkg").exists()
        || root.join("var/lib/update-notifier").exists();
    known.then_some(Updates { restart_needed: restart, pending, security })
}

pub fn parse_update_notes(text: &str) -> (Option<u32>, Option<u32>) {
    let mut pending = None;
    let mut security = None;
    for line in text.lines() {
        let first = line.split_whitespace().next().and_then(|n| n.parse::<u32>().ok());
        if line.contains("can be applied") || line.contains("can be installed") {
            pending = first;
        } else if line.contains("security update") {
            security = first;
        }
    }
    if text.contains("0 updates can be applied") || text.contains("0 packages can be updated") {
        pending = Some(0);
    }
    (pending, security)
}

// ------------------------------------------------------------------ listening

/// The first port macOS gives an app that doesn't ask for one, a new one each time it starts.
const FIRST_TEMPORARY: u16 = 49_152;

/// A TCP socket that listens, or is connected to another.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Socket {
    local: (IpAddr, u16),
    /// The other end, once connected.
    remote: Option<IpAddr>,
}

/// TCP ports listening: on Linux with `--network host`, the host's.
pub fn listening() -> Vec<Listener> {
    let mut all = parse_listening(&sockets());
    if cfg!(target_os = "macos") {
        for l in &mut all {
            l.temporary = l.port >= FIRST_TEMPORARY && l.service.is_none();
        }
    }
    all
}

/// Every TCP socket, from `/proc`. Empty where there's none.
#[cfg(not(target_os = "macos"))]
fn sockets() -> Vec<Socket> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|t| proc_sockets(&t))
        .collect()
}

/// Every TCP socket, from nettop, which needs no admin rights. Not netstat: since macOS 27 it
/// lists nothing, with no error, for an ad hoc signed program, as our releases are. Not
/// inside Dotquad Net, whose sandbox hides other apps' ports.
#[cfg(target_os = "macos")]
fn sockets() -> Vec<Socket> {
    if super::net_app::inside() {
        return Vec::new();
    }
    // One reading, as CSV, with numbers for addresses and only the state column.
    std::process::Command::new("/usr/bin/nettop")
        .args(["-L", "1", "-n", "-x", "-m", "tcp", "-J", "state"])
        .output()
        .map(|o| nettop_sockets(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn proc_sockets(text: &str) -> Vec<Socket> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let remote = match *f.get(3)? {
                "0A" => None,
                "01" => Some(hex_socket(f[2])?.0),
                _ => return None,
            };
            Some(Socket { local: hex_socket(f[1])?, remote })
        })
        .collect()
}

/// Lines such as `tcp4 192.168.1.10:445<->192.168.1.20:50000,Established,`, between lines
/// that name each process.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn nettop_sockets(text: &str) -> Vec<Socket> {
    // The port follows a colon in IPv4 and a dot in IPv6: `*:445`, `fe80::1%en0.445`.
    let end = |s: &str, v6: bool| -> Option<(IpAddr, u16)> {
        let (ip, port) = s.rsplit_once(if v6 { '.' } else { ':' })?;
        let ip = match ip.split('%').next()? {
            "*" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ip => ip.parse::<IpAddr>().ok()?.to_canonical(),
        };
        Some((ip, port.parse().ok()?))
    };
    text.lines()
        .filter_map(|line| {
            let (kind, rest) = line.split_once(' ')?;
            let v6 = match kind {
                "tcp4" => false,
                "tcp6" => true,
                _ => return None,
            };
            let mut cells = rest.split(',');
            let (local, remote) = cells.next()?.split_once("<->")?;
            let remote = match cells.next()? {
                "Listen" => None,
                "Established" => Some(end(remote, v6)?.0),
                _ => return None,
            };
            Some(Socket { local: end(local, v6)?, remote })
        })
        .collect()
}

fn parse_listening(sockets: &[Socket]) -> Vec<Listener> {
    let mut by_port: HashMap<u16, Listener> = HashMap::new();
    for s in sockets.iter().filter(|s| s.remote.is_none()) {
        let (ip, port) = s.local;
        let (any, local) = (ip.is_unspecified(), ip.is_loopback());
        let address = if any { "*".to_string() } else { ip.to_string() };
        let l = by_port.entry(port).or_insert_with(|| Listener {
            port,
            address: address.clone(),
            local_only: local,
            service: service(port).map(String::from),
            temporary: false,
        });
        // Listening anywhere beats listening on localhost.
        if (!local && l.local_only) || any {
            l.local_only = false;
            l.address = address;
        }
    }
    let mut out: Vec<Listener> = by_port.into_values().collect();
    out.sort_by_key(|l| (l.local_only, l.port));
    out.truncate(MAX_LISTENERS);
    out
}

/// Other devices with a connection open to a port that listens here. Leaves out this machine
/// talking to itself, and the connections it opened to others. Devices at home come first, so
/// a busy public server's visitors don't push them out.
fn parse_connected(sockets: &[Socket]) -> Vec<Connected> {
    let listens: HashSet<(IpAddr, u16)> =
        sockets.iter().filter(|s| s.remote.is_none()).map(|s| s.local).collect();
    // On every address, or on the one the connection came to: a port only this machine can
    // reach may have the same number as a connection it opened.
    let served = |here: IpAddr, port: u16| {
        [here, Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()]
            .iter()
            .any(|ip| listens.contains(&(*ip, port)))
    };
    let mut found: HashMap<(IpAddr, u16), u32> = HashMap::new();
    for s in sockets {
        let (Some(there), (here, port)) = (s.remote, s.local) else { continue };
        if served(here, port) && !there.is_loopback() && there != here {
            *found.entry((there, port)).or_default() += 1;
        }
    }
    let mut out: Vec<((IpAddr, u16), u32)> = found.into_iter().collect();
    out.sort_by_key(|((ip, port), _)| (!super::media::at_home(*ip), *ip, *port));
    out.truncate(MAX_CONNECTED);
    out.into_iter()
        .map(|((ip, port), connections)| Connected {
            address: ip.to_string(),
            port,
            service: service(port).map(String::from),
            connections,
        })
        .collect()
}

/// `address:port` as `/proc/net/tcp` writes it. An IPv4 address in an IPv6 socket is IPv4.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn hex_socket(s: &str) -> Option<(IpAddr, u16)> {
    let (h, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| u32::from_str_radix(h.get(i..i + 8)?, 16).ok().map(u32::swap_bytes);
    let ip = match h.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(i * 8)?.to_be_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

/// What usually listens on a port, in plain names.
pub fn service(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "Mail (SMTP)",
        53 => "DNS",
        80 => "Web (HTTP)",
        111 => "RPC",
        139 | 445 => "File sharing (SMB)",
        143 => "Mail (IMAP)",
        443 => "Web (HTTPS)",
        548 => "File sharing (AFP)",
        631 => "Printing",
        873 => "rsync",
        1883 => "MQTT",
        2049 => "File sharing (NFS)",
        2375 | 2376 => "Docker",
        3000 => "Web app",
        3306 => "MySQL",
        3389 => "Remote Desktop",
        5000 | 5001 => "NAS web page",
        5432 => "PostgreSQL",
        5900 => "Screen sharing (VNC)",
        6379 => "Redis",
        8080 | 8081 | 8443 => "Web app",
        8096 => "Jellyfin",
        8123 => "Home Assistant",
        9000 | 9443 => "Portainer",
        9090 => "Prometheus",
        9100 => "node-exporter",
        9330 => "Dotquad Probe",
        32400 => "Plex",
        51820 => "WireGuard",
        _ => return None,
    })
}

// ------------------------------------------------------------------ clock

/// How far this machine's clock is from `server`'s, by SNTP: positive when it's behind.
/// Nil when the server doesn't answer in 2 seconds.
pub fn clock_offset_ms(server: &str) -> Option<f64> {
    let addr = if server.contains(':') && !server.starts_with('[') {
        server.to_string()
    } else {
        format!("{server}:123")
    };
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    sock.connect(&addr).ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x23; // version 4, client
    let t0 = ntp_now();
    req[40..48].copy_from_slice(&t0.to_be_bytes());
    sock.send(&req).ok()?;
    let mut buf = [0u8; 48];
    let n = sock.recv(&mut buf).ok()?;
    let t3 = ntp_now();
    if n < 48 {
        return None;
    }
    let read = |i: usize| u64::from_be_bytes(buf[i..i + 8].try_into().unwrap());
    let (t1, t2) = (read(32), read(40));
    if t1 == 0 || t2 == 0 {
        return None;
    }
    Some(offset_ms(t0, t1, t2, t3))
}

/// NTP's offset from its four times, in NTP's 32.32 fixed point.
pub fn offset_ms(t0: u64, t1: u64, t2: u64, t3: u64) -> f64 {
    let s = |t: u64| (t >> 32) as f64 + (t & 0xFFFF_FFFF) as f64 / 4_294_967_296.0;
    ((s(t1) - s(t0)) + (s(t2) - s(t3))) / 2.0 * 1000.0
}

fn ntp_now() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() + 2_208_988_800;
    let frac = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
    (secs << 32) | frac
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_whole_disks_from_partitions() {
        for d in ["sda", "sdab", "nvme0n1", "mmcblk0", "md0", "vda", "xvdb"] {
            assert!(whole_disk(d), "{d}");
        }
        for d in ["sda1", "nvme0n1p2", "mmcblk0p1", "loop0", "ram1", "dm-0", "sr0", "zram0"] {
            assert!(!whole_disk(d), "{d}");
        }
    }

    #[test]
    fn finds_the_hosts_files_in_docker() {
        use crate::probe::place::Place;
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path();
        std::fs::create_dir_all(host.join("volume1")).unwrap();
        assert_eq!(found_root(Place::Docker, host), Path::new("/"), "only a disk is mounted there");
        std::fs::create_dir_all(host.join("etc")).unwrap();
        assert_eq!(found_root(Place::Docker, host), host);
        assert_eq!(found_root(Place::Plain, host), Path::new("/"));
        assert_eq!(found_root(Place::Net, host), Path::new("/"));
        assert_eq!(host_root("/mnt/host"), Path::new("/mnt/host"), "a set folder wins");
    }

    #[test]
    fn reads_linux_power() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |name: &str, files: &[(&str, &str)]| {
            let p = dir.path().join(name);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in files {
                std::fs::write(p.join(f), v).unwrap();
            }
        };
        mk("AC", &[("type", "Mains\n"), ("online", "0\n")]);
        mk(
            "BAT0",
            &[
                ("type", "Battery\n"),
                ("capacity", "42\n"),
                ("status", "Discharging\n"),
                ("energy_now", "20000000\n"),
                ("power_now", "10000000\n"),
            ],
        );
        mk(
            "hidpp_battery_0",
            &[
                ("type", "Battery\n"),
                ("capacity", "80\n"),
                ("status", "Discharging\n"),
                ("scope", "Device\n"),
                ("model_name", "MX Master 3\n"),
            ],
        );
        let p = linux_power(dir.path()).unwrap();
        assert!(p.on_battery);
        assert_eq!(p.batteries.len(), 2);
        assert_eq!(p.batteries[0].minutes_left, Some(120));
        assert!(p.batteries[1].device && p.batteries[1].name == "MX Master 3");
        std::fs::write(dir.path().join("AC/online"), "1\n").unwrap();
        assert!(!linux_power(dir.path()).unwrap().on_battery);
    }

    #[test]
    fn reads_pmset_and_ioreg() {
        let p = parse_pmset(
            "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=4653155)\t85%; discharging; 3:25 remaining present: true\n -Back-UPS ES 700 (id=1)\t100%; charged; 0:00 remaining present: true\n",
        )
        .unwrap();
        assert!(p.on_battery);
        assert_eq!(p.batteries[0].name, "Internal battery");
        assert_eq!(p.batteries[0].minutes_left, Some(205));
        assert!(p.batteries[1].ups && p.batteries[1].charging);
        let devices = parse_ioreg_batteries(
            "+-o AppleDeviceManagementHIDEventService\n  | \"Product\" = \"Magic Mouse\"\n  | \"BatteryPercent\" = 64\n+-o Other\n  | \"Product\" = \"Magic Keyboard\"\n  | \"BatteryPercent\" = 91\n",
        );
        assert_eq!(
            devices.iter().map(|b| (b.name.as_str(), b.percent)).collect::<Vec<_>>(),
            [("Magic Mouse", 64.0), ("Magic Keyboard", 91.0)]
        );
    }

    #[test]
    fn reads_pressure_gpus_and_updates() {
        assert_eq!(
            psi_some_avg10("some avg10=12.50 avg60=1.00 avg300=0.00 total=1\nfull avg10=0.00"),
            Some(0.125)
        );
        assert_eq!(memory_level_name(1), Some("normal"));
        assert_eq!(memory_level_name(4), Some("critical"));
        assert_eq!(memory_level_name(0), None);
        assert_eq!(thermal_name(0), Some("nominal"));
        assert_eq!(thermal_name(3), Some("critical"));
        assert_eq!(thermal_name(9), None);
        #[cfg(target_os = "macos")]
        assert!(mac_thermal().is_some(), "every Mac has a heat level");
        let g = parse_nvidia("NVIDIA GeForce RTX 3060, 37, 1024, 12288, 61\n");
        assert_eq!(g[0].busy, 0.37);
        assert_eq!(g[0].memory_total, 12288 << 20);
        assert_eq!(g[0].celsius, Some(61.0));
        assert_eq!(
            parse_update_notes(
                "\n12 updates can be applied immediately.\n5 of these updates are standard security updates.\n"
            ),
            (Some(12), Some(5))
        );
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("var/run")).unwrap();
        std::fs::write(root.path().join("var/run/reboot-required"), "*** System restart required ***\n")
            .unwrap();
        assert!(updates(root.path()).unwrap().restart_needed);
        assert!(updates(tempfile::tempdir().unwrap().path()).is_none());
    }

    #[test]
    fn reads_listening_ports() {
        let text = "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 0\n   1: 0100007F:1F90 00000000:0000 0A 0\n   2: 0100007F:0016 00000000:0000 0A 0\n   3: 0A01A8C0:01BB 00000000:0000 01 0\n   4: 00000000000000000000000000000000:7E90 00000000000000000000000000000000:0000 0A 0\n";
        let l = parse_listening(&proc_sockets(text));
        let ssh = l.iter().find(|l| l.port == 22).unwrap();
        assert!(!ssh.local_only && ssh.address == "*" && ssh.service.as_deref() == Some("SSH"));
        assert!(l.iter().find(|l| l.port == 8080).unwrap().local_only);
        assert!(l.iter().any(|l| l.port == 32400));
        assert!(!l.iter().any(|l| l.port == 443), "not listening, connected");
    }

    #[test]
    fn lists_devices_connected_to_what_listens_here() {
        // This machine is 192.168.1.10. SMB, NFS and Plex (on IPv6) listen.
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:01BD 00000000:0000 0A 0 0
   1: 00000000:0801 00000000:0000 0A 0 0
   2: 0A01A8C0:01BD 1401A8C0:C350 01 0 0
   3: 0A01A8C0:01BD 1401A8C0:C351 01 0 0
   4: 0A01A8C0:0801 1501A8C0:03E1 01 0 0
   5: 0100007F:01BD 0100007F:C352 01 0 0
   6: 0A01A8C0:01BD 0A01A8C0:C353 01 0 0
   7: 0A01A8C0:C354 08080808:01BB 01 0 0
   8: 0A01A8C0:01BD 1601A8C0:C355 06 0 0
   9: 0A01A8C0:01BD 08080808:C356 01 0 0
   0: 00000000000000000000000000000000:7E90 00000000000000000000000000000000:0000 0A 0 0
   1: 0000000000000000FFFF00000A01A8C0:7E90 0000000000000000FFFF00001401A8C0:C357 01 0 0
   2: 000080FE000000000000000001000000:7E90 000080FE000000000000000002000000:C358 01 0 0
";
        let found = parse_connected(&proc_sockets(text));
        let got: Vec<(&str, u16, u32)> =
            found.iter().map(|c| (c.address.as_str(), c.port, c.connections)).collect();
        assert_eq!(
            got,
            [
                ("192.168.1.20", 445, 2),
                ("192.168.1.20", 32400, 1),
                ("192.168.1.21", 2049, 1),
                ("fe80::2", 32400, 1),
                ("8.8.8.8", 445, 1),
            ],
            "not itself, what it opened, or a closed connection"
        );
        assert_eq!(found[0].service.as_deref(), Some("File sharing (SMB)"));
        assert!(proc_sockets("").is_empty() && proc_sockets("0: zz:1 é:2 01").is_empty());
    }

    #[test]
    fn reads_macos_nettop() {
        let text = "\
,state,
launchd.1,,
tcp4 *:445<->*:*,Listen,
tcp6 *.445<->*.*,Listen,
tcp6 ::1.631<->*.*,Listen,
tcp4 192.168.1.10:445<->192.168.1.20:50000,Established,
tcp4 192.168.1.10:445<->192.168.1.21:50004,CloseWait,
Some App.42,,
tcp4 127.0.0.1:8021<->*:*,Listen,
tcp4 127.0.0.1:8021<->127.0.0.1:50003,Established,
tcp4 192.168.1.10:8021<->8.8.4.4:443,Established,
tcp6 *.5900<->*.*,Listen,
tcp6 fe80::1%en0.5900<->fe80::2%en0.50001,Established,
tcp4 192.168.1.10:50002<->8.8.8.8:443,Established,
";
        let all = nettop_sockets(text);
        let ports: Vec<(u16, &str, bool)> = parse_listening(&all)
            .iter()
            .map(|l| (l.port, if l.address == "*" { "*" } else { "one" }, l.local_only))
            .collect();
        assert_eq!(ports, [(445, "*", false), (5900, "*", false), (631, "one", true), (8021, "one", true)]);
        let found = parse_connected(&all);
        let got: Vec<(&str, u16)> = found.iter().map(|c| (c.address.as_str(), c.port)).collect();
        assert_eq!(got, [("192.168.1.20", 445), ("fe80::2", 5900)]);
    }

    /// The system's own answer, not a sample: macOS 27 gives some programs an empty list.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn finds_a_port_open_on_this_machine() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = open.local_addr().unwrap().port();
        assert!(sockets().iter().any(|s| s.remote.is_none() && s.local.1 == port), "{port}");
    }

    #[test]
    fn works_out_the_clock_offset() {
        let t = |s: f64| ((s.trunc() as u64) << 32) | ((s.fract() * 4_294_967_296.0) as u64);
        // The server is 1.5 s ahead, with 100 ms of round trip.
        let off = offset_ms(t(1000.0), t(1001.55), t(1001.55), t(1000.1));
        assert!((off - 1500.0).abs() < 1.0, "{off}");
    }
}
