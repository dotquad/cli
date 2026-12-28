//! Round-trip times: ICMP echo when the system allows it, TCP connects when it doesn't.
//!
//! Unprivileged ICMP ("ping sockets") works on macOS and on Linux where
//! `net.ipv4.ping_group_range` allows it, which Docker does by default. Raw sockets need
//! `NET_RAW`. Without either, a TCP connect stands in: a refused connection still answers,
//! so it measures the round trip as well as an accepted one.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

pub const TIMEOUT: Duration = Duration::from_secs(2);

/// How latency is measured on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// ICMP through an unprivileged ping socket.
    Icmp,
    /// ICMP through a raw socket (`NET_RAW`).
    IcmpRaw,
    /// TCP connects.
    Tcp,
}

impl Method {
    /// The best this host allows, found by opening a socket.
    pub fn detect() -> Method {
        if Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).is_ok() {
            Method::Icmp
        } else if Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).is_ok() {
            Method::IcmpRaw
        } else {
            Method::Tcp
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Method::Icmp | Method::IcmpRaw => "ICMP echo",
            Method::Tcp => {
                "TCP connects, because this system doesn't allow ICMP. Run the container with --cap-add NET_RAW to use ICMP"
            }
        }
    }
}

/// Ports tried, in order, when measuring with TCP connects.
pub const TCP_PORTS: [u16; 3] = [443, 80, 53];

static SEQ: AtomicU16 = AtomicU16::new(1);

/// One round trip to `ip`, in milliseconds. None when nothing answered in time.
pub fn once(method: Method, ip: IpAddr, tcp_port: u16) -> Option<f64> {
    match method {
        Method::Icmp => icmp(ip, Type::DGRAM).ok().flatten(),
        Method::IcmpRaw => icmp(ip, Type::RAW).ok().flatten(),
        Method::Tcp => tcp(SocketAddr::new(ip, tcp_port), TIMEOUT),
    }
}

/// The first port in [TCP_PORTS] that answers, accepted or refused.
pub fn tcp_port_for(ip: IpAddr) -> Option<u16> {
    TCP_PORTS.into_iter().find(|p| tcp(SocketAddr::new(ip, *p), TIMEOUT).is_some())
}

/// A TCP connect's round trip. Refused counts as an answer.
pub fn tcp(addr: SocketAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => Some(ms(start.elapsed())),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(ms(start.elapsed())),
        Err(_) => None,
    }
}

/// The first address a host name resolves to, or the address itself.
pub fn resolve(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    (host, 0).to_socket_addrs().ok()?.map(|a| a.ip()).next()
}

fn icmp(ip: IpAddr, kind: Type) -> std::io::Result<Option<f64>> {
    let (domain, proto) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    let socket = Socket::new(domain, kind, Some(proto))?;
    let socket: UdpSocket = socket.into();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let id = std::process::id() as u16;
    let packet = echo_request(ip.is_ipv6(), id, seq);
    let start = Instant::now();
    socket.send_to(&packet, SocketAddr::new(ip, 0))?;
    let mut buf = [0u8; 1500];
    loop {
        let left = TIMEOUT.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(left))?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Ok(None),
            Err(e) => return Err(e),
        };
        if from.ip() == ip && is_reply_to(&buf[..n], ip.is_ipv6(), seq) {
            return Ok(Some(ms(start.elapsed())));
        }
    }
}

/// Payload that marks our own echoes.
const MARK: &[u8; 8] = b"dotquad.";

/// An ICMP or ICMPv6 echo request. The kernel fills in the ICMPv6 checksum, and a ping
/// socket replaces the identifier with its own.
pub fn echo_request(v6: bool, id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(MARK);
    if !v6 {
        let sum = checksum(&p);
        p[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    p
}

/// Whether a received packet is the echo reply to `seq`. Raw IPv4 sockets, and ping
/// sockets on macOS, hand over the IP header too, so it's skipped when present.
pub fn is_reply_to(packet: &[u8], v6: bool, seq: u16) -> bool {
    let icmp = if !v6 && packet.first().is_some_and(|b| b >> 4 == 4) {
        let header = usize::from(packet[0] & 0x0f) * 4;
        match packet.get(header..) {
            Some(rest) => rest,
            None => return false,
        }
    } else {
        packet
    };
    let reply = if v6 { 129 } else { 0 };
    icmp.len() >= 16 && icmp[0] == reply && icmp[6..8] == seq.to_be_bytes() && &icmp[8..16] == MARK
}

/// The Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 =
        data.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The default gateway's address, where the system says.
pub fn default_gateway() -> Option<IpAddr> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        return gateway_from_proc(&text);
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        return text
            .lines()
            .find_map(|l| l.trim().strip_prefix("gateway:"))
            .and_then(|g| g.trim().parse().ok());
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("route").args(["print", "-4", "0.0.0.0"]).output().ok()?;
        return gateway_from_route_print(&String::from_utf8_lossy(&out.stdout));
    }
    #[allow(unreachable_code)]
    None
}

/// Reads the default route from `/proc/net/route`, where addresses are little-endian hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn gateway_from_proc(text: &str) -> Option<IpAddr> {
    text.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            return None;
        }
        let raw = u32::from_str_radix(f[2], 16).ok()?;
        (raw != 0).then(|| IpAddr::from(raw.to_le_bytes()))
    })
}

/// Reads the default route from Windows' `route print`, whose headings are in its own
/// language: destination, netmask, gateway, interface and metric. The lowest metric is used.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn gateway_from_route_print(text: &str) -> Option<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [dest, mask, gateway, _, metric] = f[..] else { return None };
            if dest != "0.0.0.0" || mask != "0.0.0.0" {
                return None;
            }
            Some((metric.parse::<u32>().ok()?, gateway.parse::<IpAddr>().ok()?))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, ip)| ip)
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_like_rfc_1071() {
        // An echo request whose checksum is zero-filled sums to 0xffff once it's set.
        let p = echo_request(false, 0x1234, 7);
        assert_eq!(checksum(&p), 0);
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
    }

    #[test]
    fn recognises_replies() {
        let mut reply = echo_request(false, 1, 42);
        reply[0] = 0;
        assert!(is_reply_to(&reply, false, 42));
        assert!(!is_reply_to(&reply, false, 43));
        // With a 20-byte IPv4 header in front, as raw sockets deliver it.
        let mut with_ip = vec![0x45; 1];
        with_ip.extend_from_slice(&[0; 19]);
        with_ip.extend_from_slice(&reply);
        assert!(is_reply_to(&with_ip, false, 42));
        let mut v6 = echo_request(true, 1, 9);
        v6[0] = 129;
        assert!(is_reply_to(&v6, true, 9));
        assert!(!is_reply_to(&echo_request(true, 1, 9), true, 9));
    }

    #[test]
    fn reads_the_default_route() {
        let text = "Iface\tDestination\tGateway \tFlags\n\
                    eth0\t0001A8C0\t00000000\t0001\n\
                    eth0\t00000000\t0101A8C0\t0003\n";
        assert_eq!(gateway_from_proc(text), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(gateway_from_proc("Iface\tDestination\tGateway\n"), None);
    }

    #[test]
    fn reads_the_default_route_on_windows() {
        let text = "Aktive Routen:\r\n\
                    Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik\r\n\
                    0.0.0.0          0.0.0.0      192.168.1.254    192.168.1.30     50\r\n\
                    0.0.0.0          0.0.0.0      192.168.1.1      192.168.1.20     25\r\n\
                    127.0.0.0        255.0.0.0    Auf Verbindung   127.0.0.1       331\r\n";
        assert_eq!(gateway_from_route_print(text), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(gateway_from_route_print(""), None);
    }

    // Windows retries a refused connection for about 2 s before reporting it, which runs
    // into the timeout. The probe supports Linux; on Windows it may work, slowly.
    #[cfg(not(windows))]
    #[test]
    fn refused_connects_count_as_answers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(tcp(SocketAddr::from(([127, 0, 0, 1], port)), TIMEOUT).is_some());
    }
}
