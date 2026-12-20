//! Rogue DHCP: every 15 minutes the probe broadcasts a DHCP discover and listens for offers,
//! never requesting the address offered, so it takes no lease. More than one server answering,
//! or one that isn't the user's, raises `rogue_dhcp`: a second router plugged in by mistake, or
//! someone handing out their own gateway to read traffic.
//!
//! Offers come to UDP port 68, which needs root, and broadcasts need host networking.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};

use super::events::Event;
use super::{Probe, live, now};

const MAGIC: [u8; 4] = [99, 130, 83, 99];
const LISTEN: Duration = Duration::from_secs(4);

pub fn check(p: &Probe) {
    if !p.cfg.rogue_dhcp {
        return;
    }
    let at = now();
    let mut xid = [0u8; 4];
    let mut mac = [0u8; 6];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut xid);
    let _ = rng.fill(&mut mac);
    // A locally administered, unicast address, so it never matches a real device's.
    mac[0] = (mac[0] | 0x02) & 0xFE;
    let servers = match ask(u32::from_be_bytes(xid), mac) {
        Ok(s) => {
            p.live.lock().unwrap().clear_off("dhcp");
            s
        }
        Err(e) => {
            let reason = if e.kind() == std::io::ErrorKind::PermissionDenied {
                "Rogue DHCP needs root to hear DHCP answers on port 68. Run the container with --user 0, or set rogue_dhcp: false.".to_string()
            } else {
                format!(
                    "Rogue DHCP couldn't listen on port 68 ({e}). Something else on this machine may be using it."
                )
            };
            p.live.lock().unwrap().set_off("dhcp", reason.clone());
            p.live.lock().unwrap().dhcp =
                Some(live::Dhcp { error: Some(reason), checked_at: Some(at), ..Default::default() });
            return;
        }
    };
    judge(p, servers, at);
}

/// Marks each server trusted or not, keeps the first one seen as the user's when the settings
/// name none, and raises `rogue_dhcp` once for each server that isn't trusted.
pub fn judge(p: &Probe, mut servers: Vec<live::DhcpServer>, at: i64) {
    let st = p.store.lock().unwrap();
    let mut trusted: Vec<String> = p.cfg.dhcp_servers.clone();
    if trusted.is_empty() {
        match st.state("dhcp_trusted").ok().flatten() {
            Some(s) => trusted = vec![s],
            None => {
                if let Some(first) = servers.first() {
                    let _ = st.set_state("dhcp_trusted", &first.server);
                    trusted = vec![first.server.clone()];
                }
            }
        }
    }
    let mut raise = Vec::new();
    for s in &mut servers {
        s.trusted = trusted.contains(&s.server);
        if !s.trusted {
            let key = format!("dhcp_rogue:{}", s.server);
            if st.state(&key).ok().flatten().is_none() {
                let _ = st.set_state(&key, &at.to_string());
                raise.push(s.clone());
            }
        }
    }
    drop(st);
    for s in &raise {
        let what = match &s.router {
            Some(r) => format!(" It hands out {r} as the router"),
            None => String::new(),
        };
        let dns = if s.dns.is_empty() { String::new() } else { format!(" and {} for DNS", s.dns.join(", ")) };
        p.emit(
            Event::new(
                "rogue_dhcp",
                s.server.clone(),
                format!(
                    "Another DHCP server answered: {}.{what}{dns}. Find it and unplug it, unless it's yours: devices that take its answer send their traffic its way.",
                    s.server
                ),
            )
            .with(json!({ "server": s.server, "router": s.router, "dns": s.dns, "offered": s.offered })),
        );
    }
    p.live.lock().unwrap().dhcp = Some(live::Dhcp { servers, trusted, error: None, checked_at: Some(at) });
}

/// Broadcasts one discover and collects the offers for a few seconds.
fn ask(xid: u32, mac: [u8; 6]) -> std::io::Result<Vec<live::DhcpServer>> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 68)).into())?;
    let sock: UdpSocket = sock.into();
    sock.set_read_timeout(Some(Duration::from_millis(250)))?;
    sock.send_to(&discover(xid, mac), (Ipv4Addr::BROADCAST, 67))?;
    let end = Instant::now() + LISTEN;
    let mut out: Vec<live::DhcpServer> = Vec::new();
    let mut buf = [0u8; 1500];
    while Instant::now() < end {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        if let Some(mut offer) = parse_offer(&buf[..n], xid) {
            if offer.server.is_empty() {
                offer.server = from.ip().to_string();
            }
            if !out.iter().any(|o| o.server == offer.server) {
                out.push(offer);
            }
        }
    }
    Ok(out)
}

/// A DHCPDISCOVER with the broadcast flag, so the offer comes back as a broadcast.
pub fn discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = 1; // BOOTREQUEST
    m[1] = 1; // Ethernet
    m[2] = 6;
    m[4..8].copy_from_slice(&xid.to_be_bytes());
    m[10] = 0x80; // broadcast
    m[28..34].copy_from_slice(&mac);
    m[236..240].copy_from_slice(&MAGIC);
    m.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    m.extend_from_slice(&[55, 3, 1, 3, 6]); // ask for netmask, router, DNS
    m.push(255);
    m
}

/// An offer for our transaction: who sent it, what it offered, its router and DNS.
pub fn parse_offer(m: &[u8], xid: u32) -> Option<live::DhcpServer> {
    if m.len() < 240 || m[0] != 2 || m[4..8] != xid.to_be_bytes() || m[236..240] != MAGIC {
        return None;
    }
    let ip = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
    let offered = Some(ip(&m[16..20])).filter(|a| a != "0.0.0.0");
    let mut kind = 0;
    let mut server = String::new();
    let mut router = None;
    let mut dns = Vec::new();
    let mut i = 240;
    while i < m.len() {
        let code = m[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *m.get(i + 1)? as usize;
        let v = m.get(i + 2..i + 2 + len)?;
        match code {
            53 if len == 1 => kind = v[0],
            54 if len == 4 => server = ip(v),
            3 if len >= 4 => router = Some(ip(&v[..4])),
            6 => dns = v.chunks_exact(4).map(ip).collect(),
            _ => {}
        }
        i += 2 + len;
    }
    (kind == 2).then_some(live::DhcpServer { server, offered, router, dns, trusted: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(xid: u32, server: [u8; 4]) -> Vec<u8> {
        let mut m = discover(xid, [2, 0, 0, 0, 0, 1]);
        m[0] = 2;
        m[16..20].copy_from_slice(&[192, 168, 1, 77]);
        m.truncate(240);
        m.extend_from_slice(&[53, 1, 2, 54, 4]);
        m.extend_from_slice(&server);
        m.extend_from_slice(&[3, 4, 192, 168, 1, 1, 6, 8, 1, 1, 1, 1, 8, 8, 8, 8, 255]);
        m
    }

    #[test]
    fn reads_an_offer_for_our_transaction_only() {
        let o = parse_offer(&offer(7, [192, 168, 1, 1]), 7).unwrap();
        assert_eq!(o.server, "192.168.1.1");
        assert_eq!(o.offered.as_deref(), Some("192.168.1.77"));
        assert_eq!(o.router.as_deref(), Some("192.168.1.1"));
        assert_eq!(o.dns, ["1.1.1.1", "8.8.8.8"]);
        assert!(parse_offer(&offer(7, [192, 168, 1, 1]), 8).is_none());
        let d = discover(7, [2, 0, 0, 0, 0, 1]);
        assert!(parse_offer(&d, 7).is_none(), "a discover isn't an offer");
        assert_eq!(&d[240..243], &[53, 1, 1]);
    }
}
