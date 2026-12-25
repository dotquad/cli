//! LAN devices: what's on this network, every 5 minutes. The probe nudges every address in
//! its /24 with one UDP packet to the discard port, so the system learns each device's MAC
//! address, then reads the ARP table. Bonjour adds names. A device seen for the first time
//! raises `new_device`, except on the first sweep, which only learns what's already there.
//!
//! Makers come from the IEEE's list of MAC address blocks (`oui.csv`), fetched once a month
//! into the data folder. Nothing about the devices leaves the probe.

use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;

use super::events::Event;
use super::{Probe, live, log, now, pairing};

const OUI_FILE: &str = "oui.csv";
/// Fetch the IEEE's list again after this long.
const OUI_MAX_AGE: Duration = Duration::from_secs(30 * 86_400);
/// Bonjour types browsed for names.
const BONJOUR: &[&str] = &[
    "_device-info._tcp.local.",
    "_workstation._tcp.local.",
    "_http._tcp.local.",
    "_ssh._tcp.local.",
    "_smb._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_googlecast._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_hap._tcp.local.",
    "_matter._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_sonos._tcp.local.",
    "_companion-link._tcp.local.",
    "_dotquad-probe._tcp.local.",
];

/// Makers by the MAC address's first three bytes, read from `oui.csv` once.
static VENDORS: Mutex<Option<HashMap<[u8; 3], String>>> = Mutex::new(None);

/// One sweep: nudge, Bonjour, the ARP table, then `record`.
pub fn check(p: &Probe) {
    if !p.cfg.lan {
        return;
    }
    let Some(own) = pairing::lan_address().and_then(|a| a.parse::<Ipv4Addr>().ok()) else {
        p.live.lock().unwrap().set_off("lan", "Couldn't find this machine's address on the LAN.");
        return;
    };
    p.live.lock().unwrap().clear_off("lan");
    let base = u32::from(own) & 0xFFFF_FF00;
    let subnet = format!("{}/24", Ipv4Addr::from(base));
    nudge(base, own);
    let names = bonjour_names(Duration::from_secs(3));
    let mut table = arp_table();
    // Inside an app sandbox, as in Dotquad Net on a Mac, the ARP table is hidden: the devices
    // that answer a ping instead, by address.
    if table.is_empty() && p.method != super::ping::Method::Tcp {
        table = swept(p.method, base, own);
    }
    let vendors = vendors(&p.data, &p.cfg.endpoints.oui);
    let at = now();
    let mut seen = Vec::new();
    for (ip, mac) in table {
        let Ok(addr) = ip.parse::<Ipv4Addr>() else { continue };
        if u32::from(addr) & 0xFFFF_FF00 != base || addr == own {
            continue;
        }
        let prefix = if mac.starts_with(BY_ADDRESS) { None } else { mac_prefix(&mac) };
        let device = live::LanDevice {
            name: names.get(&ip).cloned(),
            vendor: prefix.and_then(|p| vendors.as_ref().and_then(|v| v.get(&p).cloned())),
            private_mac: prefix.is_some_and(|p| p[0] & 0x02 != 0),
            first_seen: at,
            last_seen: at,
            ip,
            mac,
        };
        seen.push(device);
    }
    record(p, seen, subnet, at);
}

/// Stores the sweep, raises `new_device` for each MAC address never seen before, and updates
/// the live view with what was seen in the last hour.
pub fn record(p: &Probe, seen: Vec<live::LanDevice>, subnet: String, at: i64) {
    let st = p.store.lock().unwrap();
    let first_sweep = st.state("lan_baseline").ok().flatten().is_none();
    let mut new = Vec::new();
    for d in &seen {
        match st.lan_upsert(d, at) {
            Ok(true) if !first_sweep => new.push(d.clone()),
            _ => {}
        }
    }
    if first_sweep {
        let _ = st.set_state("lan_baseline", &at.to_string());
    }
    let devices = st.lan_devices(at - 3600).unwrap_or_default();
    drop(st);
    p.live.lock().unwrap().lan = Some(live::Lan { subnet, devices, checked_at: Some(at) });
    for d in new {
        let who = d.name.clone().or_else(|| d.vendor.clone()).unwrap_or_else(|| "A device".into());
        let private = if d.private_mac {
            " It uses a private address, as phones and laptops do on Wi-Fi, so it may be a device you know with a new address."
        } else {
            ""
        };
        p.emit(
            Event::new(
                "new_device",
                d.mac.clone(),
                if d.mac.starts_with(BY_ADDRESS) {
                    format!("New device on the network: {who} at {}.", d.ip)
                } else {
                    format!("New device on the network: {who} ({}) at {}.{private}", d.mac, d.ip)
                },
            )
            .with(json!({ "ip": d.ip, "mac": d.mac, "name": d.name, "vendor": d.vendor, "private_mac": d.private_mac })),
        );
    }
}

/// What stands in for the MAC address of a device found by its address alone.
pub const BY_ADDRESS: &str = "ip:";

/// Every other address in the /24 that answers a ping, 64 at a time, as (address, "ip:address").
fn swept(method: super::ping::Method, base: u32, own: Ipv4Addr) -> Vec<(String, String)> {
    let hosts: Vec<Ipv4Addr> =
        (1..255u32).map(|h| Ipv4Addr::from(base | h)).filter(|ip| *ip != own).collect();
    let found = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for chunk in hosts.chunks(hosts.len().div_ceil(64).max(1)) {
            let found = &found;
            s.spawn(move || {
                for ip in chunk {
                    if super::ping::once(method, std::net::IpAddr::V4(*ip), 0).is_some() {
                        found.lock().unwrap().push((ip.to_string(), format!("{BY_ADDRESS}{ip}")));
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}

/// One small UDP packet to the discard port of every other address in the /24, so the system
/// resolves each one's MAC address. Nothing listens on port 9; the packets are dropped.
fn nudge(base: u32, own: Ipv4Addr) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
    let _ = sock.set_nonblocking(true);
    for host in 1..255u32 {
        let ip = Ipv4Addr::from(base | host);
        if ip != own {
            let _ = sock.send_to(&[0], (ip, 9));
        }
        if host % 32 == 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    std::thread::sleep(Duration::from_secs(2));
}

/// The system's ARP table: (IPv4 address, MAC address) for complete entries.
fn arp_table() -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        return std::fs::read_to_string("/proc/net/arp").map(|t| parse_proc_arp(&t)).unwrap_or_default();
    }
    #[allow(unreachable_code)]
    std::process::Command::new("arp")
        .arg("-an")
        .output()
        .map(|o| parse_arp_an(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// `/proc/net/arp`: "IP address  HW type  Flags  HW address  Mask  Device". Flags 0x2 is complete.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_proc_arp(text: &str) -> Vec<(String, String)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(2)?.trim_start_matches("0x"), 16).ok()?;
            let mac = normalize_mac(f.get(3)?)?;
            (flags & 0x2 != 0).then(|| (f[0].to_string(), mac))
        })
        .collect()
}

/// `arp -an` on macOS and BSD: "? (192.168.1.1) at a:b:c:d:e:f on en0 ifscope [ethernet]".
pub fn parse_arp_an(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let ip = l.split_once('(')?.1.split_once(')')?.0.to_string();
            let mac = normalize_mac(l.split_once(" at ")?.1.split_whitespace().next()?)?;
            Some((ip, mac))
        })
        .collect()
}

/// "a:b:c:d:e:f" into "0a:0b:0c:0d:0e:0f". None for incomplete, broadcast or zero addresses.
pub fn normalize_mac(s: &str) -> Option<String> {
    // aa:bb:cc:dd:ee:ff, or AA-BB-CC-DD-EE-FF as Windows writes it.
    let parts: Vec<u8> =
        s.trim().split([':', '-']).map(|p| u8::from_str_radix(p, 16)).collect::<Result<_, _>>().ok()?;
    if parts.len() != 6
        || parts.iter().all(|b| *b == 0)
        || parts.iter().all(|b| *b == 0xff)
        || parts[0] & 1 == 1
    {
        return None;
    }
    Some(parts.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}

fn mac_prefix(mac: &str) -> Option<[u8; 3]> {
    let b: Vec<u8> = mac.split(':').take(3).filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
    (b.len() == 3).then(|| [b[0], b[1], b[2]])
}

/// Names from Bonjour, by IPv4 address: the host name without ".local.", or the instance name.
fn bonjour_names(wait: Duration) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let Ok(daemon) = mdns_sd::ServiceDaemon::new() else { return names };
    let receivers: Vec<_> = BONJOUR.iter().filter_map(|t| daemon.browse(t).ok()).collect();
    let end = Instant::now() + wait;
    while Instant::now() < end {
        let mut got = false;
        for r in &receivers {
            while let Ok(event) = r.try_recv() {
                got = true;
                if let mdns_sd::ServiceEvent::ServiceResolved(info) = event {
                    let host = info.host.trim_end_matches('.').trim_end_matches(".local").to_string();
                    let instance = info.fullname.split("._").next().unwrap_or("").replace("\\.", ".");
                    let name = if instance.is_empty() || info.ty_domain.starts_with("_device-info") {
                        host
                    } else {
                        instance
                    };
                    for a in &info.addresses {
                        if let std::net::IpAddr::V4(v4) = a.to_ip_addr() {
                            names.entry(v4.to_string()).or_insert_with(|| name.clone());
                        }
                    }
                }
            }
        }
        if !got {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    for t in BONJOUR {
        let _ = daemon.stop_browse(t);
    }
    let _ = daemon.shutdown();
    names
}

/// The IEEE's list, fetched when it's missing or a month old. A failed fetch keeps the old one.
fn vendors(data: &Path, url: &str) -> Option<HashMap<[u8; 3], String>> {
    let path = data.join(OUI_FILE);
    let stale = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .map(|t| t.elapsed().unwrap_or_default() > OUI_MAX_AGE)
        .unwrap_or(true);
    let mut cached = VENDORS.lock().unwrap();
    if stale {
        match fetch(url) {
            Ok(text) => {
                let _ = std::fs::write(&path, &text);
                *cached = Some(parse_oui(&text));
                return cached.clone();
            }
            Err(e) => log(&format!(
                "Couldn't fetch the list of device makers ({e}). Makers aren't shown until it's fetched."
            )),
        }
    }
    if cached.is_none() {
        *cached = std::fs::read_to_string(&path).ok().map(|t| parse_oui(&t));
    }
    cached.clone()
}

fn fetch(url: &str) -> Result<String, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .user_agent(super::USER_AGENT)
        .build()
        .into();
    let mut res = agent.get(url).call().map_err(|e| e.to_string())?;
    if res.status() != 200 {
        return Err(format!("it answered {}", res.status()));
    }
    res.body_mut().with_config().limit(16 * 1024 * 1024).read_to_string().map_err(|e| e.to_string())
}

/// `Registry,Assignment,Organization Name,Organization Address`, quoted where needed.
pub fn parse_oui(text: &str) -> HashMap<[u8; 3], String> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let fields = csv_fields(line);
        let (Some(reg), Some(hex), Some(org)) = (fields.first(), fields.get(1), fields.get(2)) else {
            continue;
        };
        if reg != "MA-L" || hex.len() != 6 {
            continue;
        }
        let Ok(n) = u32::from_str_radix(hex, 16) else { continue };
        let b = n.to_be_bytes();
        out.insert([b[1], b[2], b[3]], short_org(org));
    }
    out
}

fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

/// "Raspberry Pi Trading Ltd" stays; "Espressif Inc." becomes "Espressif".
fn short_org(org: &str) -> String {
    let mut s = org.trim().to_string();
    for suffix in [
        ", Inc.",
        " Inc.",
        " Inc",
        ", Ltd.",
        " Ltd.",
        " Co.,Ltd.",
        " Co., Ltd.",
        " Co.,Ltd",
        " Corporation",
        " Corp.",
        " GmbH",
        " LLC",
        " Limited",
        " B.V.",
        " S.A.",
        " AG",
    ] {
        if let Some(t) = s.strip_suffix(suffix) {
            s = t.trim_end_matches(',').trim().to_string();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_arp_tables() {
        let proc = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.1.1      0x1         0x2         aa:bb:cc:00:11:22     *        eth0\n\
                    192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        assert_eq!(parse_proc_arp(proc), [("192.168.1.1".to_string(), "aa:bb:cc:00:11:22".to_string())]);
        let mac = "? (192.168.1.47) at 24:a:c4:1:2:3 on en0 ifscope [ethernet]\n\
                   ? (192.168.1.50) at (incomplete) on en0 ifscope [ethernet]\n\
                   ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
        assert_eq!(parse_arp_an(mac), [("192.168.1.47".to_string(), "24:0a:c4:01:02:03".to_string())]);
    }

    #[test]
    fn reads_the_ieee_list() {
        let csv = "Registry,Assignment,Organization Name,Organization Address\n\
                   MA-L,B827EB,Raspberry Pi Foundation,Mount Pleasant House Cambridge GB\n\
                   MA-L,240AC4,Espressif Inc.,\"Shanghai, CN\"\n\
                   MA-M,ABCDEF1,Small Co,Somewhere\n";
        let v = parse_oui(csv);
        assert_eq!(v.get(&[0xb8, 0x27, 0xeb]).map(String::as_str), Some("Raspberry Pi Foundation"));
        assert_eq!(v.get(&[0x24, 0x0a, 0xc4]).map(String::as_str), Some("Espressif"));
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn spots_private_addresses() {
        assert_eq!(mac_prefix("da:a1:19:00:00:01").map(|p| p[0] & 2 != 0), Some(true));
        assert_eq!(mac_prefix("b8:27:eb:00:00:01").map(|p| p[0] & 2 != 0), Some(false));
        assert_eq!(normalize_mac("ff:ff:ff:ff:ff:ff"), None);
    }
}
