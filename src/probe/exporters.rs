//! Machines that can't run the probe, read from their Prometheus exporters every 30 seconds:
//! node-exporter on Linux, windows_exporter on Windows, and smartctl_exporter for disks'
//! health. Each exporter in `resources.exporters` is a machine, unless it names one to add
//! its disks' health to.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use super::Probe;
use super::host::whole_disk;
use super::resources::{
    self, Battery, DiskHealth, DiskIo, Interface, Kind, Power, Reading, Strain, Temperature, Updates,
};

/// One sample: its name, labels and value.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: HashMap<String, String>,
    pub value: f64,
}

/// Prometheus's text format: comments skipped, one sample a line.
pub fn parse(text: &str) -> Vec<Sample> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, labels, rest) = match line.find('{') {
            Some(i) => {
                let Some(end) = line[i..].rfind('}') else { continue };
                (&line[..i], labels(&line[i + 1..i + end]), &line[i + end + 1..])
            }
            None => match line.split_once(' ') {
                Some((n, r)) => (n, HashMap::new(), r),
                None => continue,
            },
        };
        let Some(v) = rest.split_whitespace().next() else { continue };
        let value = match v {
            "+Inf" => f64::INFINITY,
            "-Inf" => f64::NEG_INFINITY,
            v => match v.parse::<f64>() {
                Ok(v) => v,
                Err(_) => continue,
            },
        };
        out.push(Sample { name: name.to_string(), labels, value });
    }
    out
}

fn labels(s: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = s;
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].trim().trim_start_matches(',').trim().to_string();
        let after = &rest[eq + 1..];
        let Some(after) = after.strip_prefix('"') else { break };
        let mut value = String::new();
        let mut chars = after.char_indices();
        let mut end = after.len();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    if let Some((_, n)) = chars.next() {
                        value.push(if n == 'n' { '\n' } else { n });
                    }
                }
                '"' => {
                    end = i + 1;
                    break;
                }
                c => value.push(c),
            }
        }
        out.insert(key, value);
        rest = &after[end..];
    }
    out
}

/// Counters from the last read, for rates.
#[derive(Default)]
pub struct State {
    at: Option<Instant>,
    counters: HashMap<String, f64>,
}

impl State {
    /// The rate a second since the last read, or none the first time and after a reset.
    fn rate(&self, key: &str, now: f64, secs: Option<f64>) -> Option<f64> {
        let old = *self.counters.get(key)?;
        let secs = secs.filter(|s| *s > 0.0)?;
        (now >= old).then_some((now - old) / secs)
    }
}

/// What an exporter's page says about its machine.
#[derive(Debug, Default)]
pub struct Found {
    pub reading: Reading,
    pub os: Option<String>,
    pub host: Option<String>,
    /// It has a machine's readings, not only disks' health.
    pub machine: bool,
}

/// Reads a node-exporter's, windows_exporter's or smartctl_exporter's page.
pub fn read(samples: &[Sample], state: &mut State, at: i64) -> Found {
    let secs = state.at.map(|t| t.elapsed().as_secs_f64());
    state.at = Some(Instant::now());
    let mut counters = HashMap::new();
    let mut f = Found { reading: Reading { at, ..Reading::default() }, ..Found::default() };
    let one = |name: &str| samples.iter().find(|s| s.name == name).map(|s| s.value);
    let l = |s: &Sample, k: &str| s.labels.get(k).cloned().unwrap_or_default();
    let mut rate = |key: String, v: f64| -> Option<f64> {
        let r = state.rate(&key, v, secs);
        counters.insert(key, v);
        r
    };
    let r = &mut f.reading;

    // ---- Processor
    let mut cpu_total = 0.0;
    let mut cpu_idle = 0.0;
    let mut cores = HashSet::new();
    for s in
        samples.iter().filter(|s| s.name == "node_cpu_seconds_total" || s.name == "windows_cpu_time_total")
    {
        let mode = l(s, "mode");
        cpu_total += s.value;
        if mode == "idle" || mode == "iowait" {
            cpu_idle += s.value;
        }
        cores.insert(s.labels.get("cpu").or_else(|| s.labels.get("core")).cloned().unwrap_or_default());
    }
    if cpu_total > 0.0 {
        f.machine = true;
        let total = rate("cpu.total".into(), cpu_total);
        let idle = rate("cpu.idle".into(), cpu_idle);
        if let (Some(t), Some(i)) = (total, idle)
            && t > 0.0
        {
            r.cpu = (1.0 - i / t).clamp(0.0, 1.0);
        }
        r.cores = one("windows_cs_logical_processors").map(|c| c as u32).unwrap_or(cores.len() as u32);
    }

    // ---- Memory
    if let Some(total) = one("node_memory_MemTotal_bytes") {
        f.machine = true;
        r.memory_total = total as u64;
        r.memory_used = (total - one("node_memory_MemAvailable_bytes").unwrap_or(total)).max(0.0) as u64;
        let swap = one("node_memory_SwapTotal_bytes").unwrap_or(0.0);
        r.swap_total = swap as u64;
        r.swap_used = (swap - one("node_memory_SwapFree_bytes").unwrap_or(swap)).max(0.0) as u64;
    } else if let Some(total) =
        one("windows_memory_physical_total_bytes").or_else(|| one("windows_cs_physical_memory_bytes"))
    {
        f.machine = true;
        r.memory_total = total as u64;
        let free = one("windows_memory_available_bytes")
            .or_else(|| one("windows_memory_physical_free_bytes"))
            .or_else(|| one("windows_os_physical_memory_free_bytes"))
            .unwrap_or(total);
        r.memory_used = (total - free).max(0.0) as u64;
    }

    // ---- Load, uptime, clock
    if let (Some(a), Some(b), Some(c)) = (one("node_load1"), one("node_load5"), one("node_load15")) {
        r.load = Some([a, b, c]);
    }
    let boot = one("node_boot_time_seconds")
        .or_else(|| one("windows_system_boot_time_timestamp_seconds"))
        .or_else(|| one("windows_system_system_up_time"));
    if let Some(b) = boot
        && b > 0.0
    {
        let now = one("node_time_seconds").unwrap_or(at as f64);
        r.uptime_secs = (now - b).max(0.0) as u64;
    }
    if let Some(off) = one("node_timex_offset_seconds") {
        r.clock_offset_ms = Some(-off * 1000.0);
    }

    // ---- Name and system
    if let Some(u) = samples.iter().find(|s| s.name == "node_uname_info") {
        f.host = u.labels.get("nodename").cloned();
        f.os = Some(
            format!("{} {}", l(u, "sysname"), l(u, "release").split('-').next().unwrap_or(""))
                .trim()
                .to_string(),
        );
    }
    if let Some(o) = samples.iter().find(|s| s.name == "node_os_info")
        && let Some(n) = o.labels.get("pretty_name").or_else(|| o.labels.get("name"))
    {
        f.os = Some(match &f.os {
            Some(k) => format!("{k} {n}"),
            None => n.clone(),
        });
    }
    if let Some(o) = samples.iter().find(|s| s.name == "windows_os_info") {
        f.os = Some(format!("{} {}", l(o, "product"), l(o, "version")).trim().to_string());
        f.host = samples
            .iter()
            .find(|s| s.name == "windows_cs_hostname")
            .and_then(|s| s.labels.get("hostname").cloned());
    }

    // ---- Disks
    let mut sizes: HashMap<String, (String, f64, f64)> = HashMap::new();
    for s in samples {
        let (mount, fs, which) = match s.name.as_str() {
            "node_filesystem_size_bytes" => (l(s, "mountpoint"), l(s, "fstype"), 0),
            "node_filesystem_avail_bytes" => (l(s, "mountpoint"), l(s, "fstype"), 1),
            "windows_logical_disk_size_bytes" => (l(s, "volume"), "ntfs".to_string(), 0),
            "windows_logical_disk_free_bytes" => (l(s, "volume"), "ntfs".to_string(), 1),
            _ => continue,
        };
        if mount.starts_with("HarddiskVolume") {
            continue;
        }
        let e = sizes.entry(mount).or_insert((fs, 0.0, 0.0));
        if which == 0 { e.1 = s.value } else { e.2 = s.value }
    }
    r.disks = resources::exported_disks(
        sizes.into_iter().map(|(m, (fs, size, free))| (m, fs, (size - free).max(0.0) as u64, size as u64)),
    );

    // ---- Disks' speed
    let mut io: HashMap<String, DiskIo> = HashMap::new();
    for s in samples {
        let (dev, what) = match s.name.as_str() {
            "node_disk_read_bytes_total" => (l(s, "device"), "r"),
            "node_disk_written_bytes_total" => (l(s, "device"), "w"),
            "node_disk_io_time_seconds_total" => (l(s, "device"), "b"),
            "windows_logical_disk_read_bytes_total" => (l(s, "volume"), "r"),
            "windows_logical_disk_write_bytes_total" => (l(s, "volume"), "w"),
            "windows_logical_disk_idle_seconds_total" => (l(s, "volume"), "i"),
            _ => continue,
        };
        if s.name.starts_with("node_") && !whole_disk(&dev) || dev.starts_with("HarddiskVolume") {
            continue;
        }
        let Some(v) = rate(format!("io.{what}.{dev}"), s.value) else { continue };
        let d = io.entry(dev.clone()).or_insert_with(|| DiskIo { name: dev, ..DiskIo::default() });
        match what {
            "r" => d.read_per_sec = v,
            "w" => d.write_per_sec = v,
            "b" => d.busy = v.clamp(0.0, 1.0),
            _ => d.busy = (1.0 - v).clamp(0.0, 1.0),
        }
    }
    r.disk_io = io.into_values().collect();
    r.disk_io
        .sort_by(|a, b| (b.read_per_sec + b.write_per_sec).total_cmp(&(a.read_per_sec + a.write_per_sec)));

    // ---- Network
    let mut nics: HashMap<String, Interface> = HashMap::new();
    for s in samples {
        let (nic, what) = match s.name.as_str() {
            "node_network_receive_bytes_total" => (l(s, "device"), "rx"),
            "node_network_transmit_bytes_total" => (l(s, "device"), "tx"),
            "node_network_receive_errs_total" | "node_network_transmit_errs_total" => (l(s, "device"), "err"),
            "node_network_receive_drop_total" | "node_network_transmit_drop_total" => {
                (l(s, "device"), "drop")
            }
            "node_network_speed_bytes" => (l(s, "device"), "speed"),
            "windows_net_bytes_received_total" => (l(s, "nic"), "rx"),
            "windows_net_bytes_sent_total" => (l(s, "nic"), "tx"),
            "windows_net_packets_received_errors_total" | "windows_net_packets_outbound_errors_total" => {
                (l(s, "nic"), "err")
            }
            "windows_net_packets_received_discarded_total"
            | "windows_net_packets_outbound_discarded_total" => (l(s, "nic"), "drop"),
            "windows_net_current_bandwidth_bytes" => (l(s, "nic"), "speed"),
            _ => continue,
        };
        if !resources::counts(&nic) || nic.contains("isatap") || nic.contains("Loopback") {
            continue;
        }
        let i = nics
            .entry(nic.clone())
            .or_insert_with(|| Interface { name: nic.clone(), ..Interface::default() });
        match what {
            "speed" => {
                if s.value > 0.0 {
                    i.speed_mbps = Some((s.value * 8.0 / 1e6) as u32);
                }
            }
            _ => {
                let Some(v) = rate(format!("net.{}.{nic}", s.name), s.value) else { continue };
                let secs = secs.unwrap_or(0.0);
                match what {
                    "rx" => i.rx_per_sec = v,
                    "tx" => i.tx_per_sec = v,
                    "err" => i.errors += (v * secs) as u64,
                    _ => i.drops += (v * secs) as u64,
                }
            }
        }
    }
    let mut interfaces: Vec<Interface> = nics.into_values().collect();
    interfaces.sort_by(|a, b| (b.rx_per_sec + b.tx_per_sec).total_cmp(&(a.rx_per_sec + a.tx_per_sec)));
    let real = interfaces.iter().filter(|i| !resources::tunnel(&i.name));
    (r.rx_per_sec, r.tx_per_sec) = real.fold((0.0, 0.0), |(a, b), i| (a + i.rx_per_sec, b + i.tx_per_sec));
    r.interfaces = interfaces;

    // ---- Temperatures
    r.temperatures = samples
        .iter()
        .filter(|s| s.name == "node_hwmon_temp_celsius" || s.name == "node_thermal_zone_temp")
        .filter(|s| (1.0..150.0).contains(&s.value))
        .map(|s| Temperature {
            label: [l(s, "chip"), l(s, "sensor"), l(s, "type"), l(s, "zone")]
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
            celsius: s.value,
            critical: None,
        })
        .collect();
    r.temperatures.sort_by(|a, b| b.celsius.total_cmp(&a.celsius));

    // ---- Strain: the share of time something waited
    let mut strain = Strain::default();
    for (name, slot) in [
        ("node_pressure_cpu_waiting_seconds_total", 0),
        ("node_pressure_memory_waiting_seconds_total", 1),
        ("node_pressure_io_waiting_seconds_total", 2),
    ] {
        if let Some(v) = one(name)
            && let Some(rt) = rate(format!("psi.{name}"), v)
        {
            let v = Some(rt.clamp(0.0, 1.0));
            match slot {
                0 => strain.cpu = v,
                1 => strain.memory = v,
                _ => strain.io = v,
            }
        }
    }
    if strain.cpu.is_some() || strain.memory.is_some() || strain.io.is_some() {
        r.strain = Some(strain);
    }

    // ---- Power
    let mut online: Option<bool> = None;
    let mut batteries = Vec::new();
    for s in samples.iter().filter(|s| s.name == "node_power_supply_online") {
        online = Some(online.unwrap_or(false) || s.value == 1.0);
    }
    for s in samples.iter().filter(|s| s.name == "node_power_supply_capacity") {
        let name = l(s, "power_supply");
        let status = samples
            .iter()
            .find(|i| i.name == "node_power_supply_info" && l(i, "power_supply") == name)
            .map(|i| l(i, "status"))
            .unwrap_or_default();
        batteries.push(Battery {
            name,
            percent: s.value.clamp(0.0, 100.0),
            charging: status == "Charging",
            ..Battery::default()
        });
    }
    if online.is_some() || !batteries.is_empty() {
        r.power = Some(Power { on_battery: online == Some(false) && !batteries.is_empty(), batteries });
    }

    // ---- Restart, from a textfile collector
    if let Some(v) = one("node_reboot_required") {
        r.updates = Some(Updates { restart_needed: v > 0.0, ..Updates::default() });
    }

    // ---- Disks' health, from smartctl_exporter
    let mut health: HashMap<String, DiskHealth> = HashMap::new();
    for s in samples {
        let dev = l(s, "device");
        if dev.is_empty() || !s.name.starts_with("smartctl_device") {
            continue;
        }
        let h = health.entry(dev.clone()).or_insert_with(|| DiskHealth {
            name: dev,
            ok: true,
            ..DiskHealth::default()
        });
        match s.name.as_str() {
            "smartctl_device" => h.model = s.labels.get("model_name").cloned().filter(|m| !m.is_empty()),
            "smartctl_device_smart_status" => h.ok = s.value == 1.0,
            "smartctl_device_temperature" if l(s, "temperature_type") == "current" => {
                h.celsius = Some(s.value)
            }
            "smartctl_device_percentage_used" => h.worn_percent = Some(s.value),
            _ => {}
        }
    }
    let mut health: Vec<DiskHealth> = health.into_values().collect();
    health.sort_by(|a, b| a.name.cmp(&b.name));
    r.disk_health = health;

    state.counters = counters;
    f.reading = f.reading.trimmed();
    f
}

/// Reads every exporter, every 30 seconds.
pub fn run(p: &Probe, states: &mut HashMap<String, State>) {
    let list = &p.cfg.resources.exporters;
    states.retain(|k, _| list.iter().any(|e| &e.name == k));
    for e in list {
        let text = match p.http_insecure.get(&e.url).call() {
            Ok(mut res) if res.status().as_u16() == 200 => {
                res.body_mut().read_to_string().unwrap_or_default()
            }
            Ok(res) => {
                super::log(&format!("The exporter {} answered {}.", e.name, res.status().as_u16()));
                continue;
            }
            Err(err) => {
                super::log(&format!(
                    "Couldn't read the exporter {}: {}",
                    e.name,
                    super::checks::describe(&err)
                ));
                continue;
            }
        };
        let state = states.entry(e.name.clone()).or_default();
        let found = read(&parse(&text), state, super::now());
        match &e.machine {
            Some(m) => {
                let id = if m == "probe" || m.is_empty() { "probe".to_string() } else { m.clone() };
                p.resources.lock().unwrap().set_health(&id, found.reading.disk_health);
            }
            None if found.machine => {
                let id = id(&e.name);
                resources::record(p, &id, Kind::Exporter, &e.name, found.os, found.reading, Vec::new());
            }
            None => p.resources.lock().unwrap().set_health("probe", found.reading.disk_health),
        }
    }
}

/// The machine ID an exporter's readings are kept under.
pub fn id(name: &str) -> String {
    let slug: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    format!("exporter-{slug}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = r#"
# HELP node_cpu_seconds_total Seconds the CPUs spent in each mode.
# TYPE node_cpu_seconds_total counter
node_cpu_seconds_total{cpu="0",mode="idle"} 100
node_cpu_seconds_total{cpu="0",mode="user"} 50
node_cpu_seconds_total{cpu="1",mode="idle"} 100
node_cpu_seconds_total{cpu="1",mode="user"} 50
node_memory_MemTotal_bytes 8e+09
node_memory_MemAvailable_bytes 2e+09
node_load1 0.5
node_load5 0.4
node_load15 0.3
node_boot_time_seconds 1000
node_time_seconds 4600
node_filesystem_size_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/"} 1e+11
node_filesystem_avail_bytes{device="/dev/sda1",fstype="ext4",mountpoint="/"} 4e+10
node_filesystem_size_bytes{device="tmpfs",fstype="tmpfs",mountpoint="/run"} 1e+09
node_network_receive_bytes_total{device="eth0"} 1000
node_network_transmit_bytes_total{device="eth0"} 500
node_network_receive_bytes_total{device="lo"} 99999
node_network_speed_bytes{device="eth0"} 1.25e+08
node_uname_info{nodename="pi",release="6.1.0-rpi7",sysname="Linux"} 1
node_os_info{pretty_name="Debian GNU/Linux 12 (bookworm)"} 1
node_hwmon_temp_celsius{chip="cpu_thermal",sensor="temp1"} 51.5
node_power_supply_online{power_supply="AC"} 0
node_power_supply_capacity{power_supply="BAT0"} 64
node_reboot_required 1
"#;

    #[test]
    fn parses_the_text_format() {
        let s = parse("a 1\nb{x=\"y\\\"z\",w=\"v\"} 2.5 1700000000\n# c 3\nd{} +Inf\n");
        assert_eq!(s.len(), 3);
        assert_eq!(s[1].labels["x"], "y\"z");
        assert_eq!(s[1].labels["w"], "v");
        assert_eq!(s[1].value, 2.5);
        assert!(s[2].value.is_infinite());
    }

    #[test]
    fn reads_node_exporter() {
        let mut st = State::default();
        let f = read(&parse(NODE), &mut st, 5000);
        assert!(f.machine);
        assert_eq!(f.host.as_deref(), Some("pi"));
        assert_eq!(f.os.as_deref(), Some("Linux 6.1.0 Debian GNU/Linux 12 (bookworm)"));
        let r = &f.reading;
        assert_eq!(r.cores, 2);
        assert_eq!(r.memory_used, 6_000_000_000);
        assert_eq!(r.uptime_secs, 3600);
        assert_eq!(r.disks.len(), 1, "tmpfs left out");
        assert_eq!(r.disks[0].used, 60_000_000_000);
        assert_eq!(r.interfaces.len(), 1, "loopback left out");
        assert_eq!(r.interfaces[0].speed_mbps, Some(1000));
        assert!(r.power.as_ref().unwrap().on_battery);
        assert!(r.updates.as_ref().unwrap().restart_needed);
        // Rates need a second reading.
        st.at = Some(Instant::now() - std::time::Duration::from_secs(10));
        let busy =
            NODE.replace("mode=\"user\"} 50", "mode=\"user\"} 60").replace("eth0\"} 1000", "eth0\"} 11000");
        let r = read(&parse(&busy), &mut st, 5010).reading;
        assert!((r.cpu - 1.0).abs() < 0.01, "{}", r.cpu);
        assert!((r.rx_per_sec - 1000.0).abs() < 50.0, "{}", r.rx_per_sec);
    }

    #[test]
    fn reads_windows_and_smart() {
        let win = r#"
windows_cpu_time_total{core="0,0",mode="idle"} 10
windows_cpu_time_total{core="0,0",mode="user"} 10
windows_cs_logical_processors 8
windows_cs_physical_memory_bytes 1.6e+10
windows_os_physical_memory_free_bytes 4e+09
windows_logical_disk_size_bytes{volume="C:"} 5e+11
windows_logical_disk_free_bytes{volume="C:"} 1e+11
windows_logical_disk_size_bytes{volume="HarddiskVolume1"} 1e+08
windows_os_info{product="Microsoft Windows 11 Pro",version="10.0.22631"} 1
"#;
        let f = read(&parse(win), &mut State::default(), 1);
        assert_eq!(f.reading.cores, 8);
        assert_eq!(f.reading.memory_used, 12_000_000_000);
        assert_eq!(f.reading.disks.len(), 1);
        assert_eq!(f.reading.disks[0].mount, "C:");
        assert_eq!(f.os.as_deref(), Some("Microsoft Windows 11 Pro 10.0.22631"));
        let smart = r#"
smartctl_device{device="sda",model_name="WDC WD40EFRX"} 1
smartctl_device_smart_status{device="sda"} 0
smartctl_device_temperature{device="sda",temperature_type="current"} 38
smartctl_device_percentage_used{device="nvme0"} 7
"#;
        let f = read(&parse(smart), &mut State::default(), 1);
        assert!(!f.machine);
        let h = &f.reading.disk_health;
        assert_eq!(h[0].name, "nvme0");
        assert_eq!(h[0].worn_percent, Some(7.0));
        assert!(!h[1].ok && h[1].model.as_deref() == Some("WDC WD40EFRX") && h[1].celsius == Some(38.0));
    }
}
