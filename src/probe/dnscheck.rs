//! The DNS resolver check: how fast each of the machine's resolvers answers a name nobody has
//! cached, and whether it rewrites names that don't exist, as the app's checkup does. A
//! resolver that returns an address for a made-up name is sending failed lookups somewhere,
//! usually a search page.
//!
//! The readings also say where a slow answer comes from. A name the resolver has just looked up
//! needs only the resolver, so a quick answer there puts the wait past it. A slow resolver, or
//! one that doesn't answer, is compared with a public one, so nobody is told to switch to a
//! server that's no quicker on their connection.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use ring::rand::{SecureRandom, SystemRandom};

use super::events::Event;
use super::{Probe, live, now};

/// Each try's wait, and how many tries: as stub resolvers do, so a dropped first query shows
/// as the delay apps feel, not a failure.
const TRY: Duration = Duration::from_secs(2);
const TRIES: u32 = 3;

/// Lookups of a new name in each check. One lost message then doesn't make the resolver slow.
const LOOKUPS: usize = 3;

/// Slower than this, in milliseconds, is slow, as Lab and the dashboard say it.
const SLOW: f64 = 300.0;

/// Readings kept for the usual time: a day's, at one every 15 minutes.
const KEPT: usize = 96;

/// The public resolver a slow one is compared with.
const PUBLIC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));

/// A name that exists, to ask for twice.
const KNOWN: &str = "dotquad.app";

/// What one query got back.
#[derive(Debug, PartialEq)]
pub struct Answer {
    pub ms: f64,
    /// DNS response code: 0 NOERROR, 3 NXDOMAIN.
    pub rcode: u8,
    /// A records in the answer.
    pub addresses: usize,
}

/// The resolvers this machine uses, from /etc/resolv.conf. Docker with `--network host` sees
/// the host's.
pub fn resolvers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&text)
}

fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().split('%').next()?.parse().ok())
        .take(3)
        .collect()
}

/// Asks `server` for the A records of `name`, over UDP.
pub fn query(server: IpAddr, name: &str) -> Result<Answer> {
    ask(SocketAddr::new(server, 53), name)
}

fn ask(server: SocketAddr, name: &str) -> Result<Answer> {
    let mut id = [0u8; 2];
    SystemRandom::new().fill(&mut id).map_err(|_| anyhow!("no random numbers"))?;
    let packet = build(u16::from_be_bytes(id), name)?;
    let local: SocketAddr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?;
    let sock = UdpSocket::bind(local)?;
    sock.connect(server)?;
    let started = Instant::now();
    let mut buf = [0u8; 1500];
    for attempt in 1..=TRIES {
        sock.send(&packet)?;
        let deadline = started + TRY * attempt;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    break;
                }
                Err(e) => return Err(anyhow!("{e}")),
            };
            // Not ours: a stray packet.
            if n < 12 || buf[..2] != id {
                continue;
            }
            let ms = (started.elapsed().as_secs_f64() * 100_000.0).round() / 100.0;
            let (rcode, addresses) = parse(&buf[..n])?;
            return Ok(Answer { ms, rcode, addresses });
        }
    }
    bail!("no answer in {} s", (TRY * TRIES).as_secs())
}

fn build(id: u16, name: &str) -> Result<Vec<u8>> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("{name} isn't a host name");
        }
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]); // root, type A, class IN
    Ok(p)
}

/// The response code and how many A records the answer holds.
fn parse(m: &[u8]) -> Result<(u8, usize)> {
    let rcode = m[3] & 0x0f;
    let questions = u16::from_be_bytes([m[4], m[5]]);
    let answers = u16::from_be_bytes([m[6], m[7]]);
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(m, i)? + 4;
    }
    let mut a = 0;
    for _ in 0..answers {
        i = skip_name(m, i)?;
        let field = m.get(i..i + 10).ok_or_else(|| anyhow!("short answer"))?;
        let kind = u16::from_be_bytes([field[0], field[1]]);
        let len = usize::from(u16::from_be_bytes([field[8], field[9]]));
        if kind == 1 {
            a += 1;
        }
        i += 10 + len;
    }
    Ok((rcode, a))
}

fn skip_name(m: &[u8], mut i: usize) -> Result<usize> {
    loop {
        let len = *m.get(i).ok_or_else(|| anyhow!("short answer"))?;
        if len == 0 {
            return Ok(i + 1);
        }
        // A pointer ends the name.
        if len & 0xc0 == 0xc0 {
            return Ok(i + 2);
        }
        i += 1 + usize::from(len);
    }
}

/// A name nobody has looked up, under dotquad.app: its nameservers say it doesn't exist.
pub fn made_up_name() -> String {
    let mut b = [0u8; 6];
    let _ = SystemRandom::new().fill(&mut b);
    format!("dq-{}.dotquad.app", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[n / 2]),
        n => Some(((v[n / 2 - 1] + v[n / 2]) * 50.0).round() / 100.0),
    }
}

/// Everything read from one resolver in a check, one lookup at a time. `public` is the server a
/// slow one is compared with.
fn read(server: SocketAddr, public: SocketAddr, at: i64) -> live::Resolver {
    let mut row =
        live::Resolver { address: server.ip().to_string(), checked_at: Some(at), ..Default::default() };
    let mut times = Vec::new();
    for _ in 0..LOOKUPS {
        match ask(server, &made_up_name()) {
            Ok(a) => {
                *row.rewrites_missing.get_or_insert(false) |= a.addresses > 0;
                times.push(a.ms);
            }
            Err(e) => {
                row.error = Some(e.to_string());
                // Silent from the start: more tries would only make the check take longer.
                if times.is_empty() {
                    break;
                }
            }
        }
    }
    if !times.is_empty() {
        row.error = None;
    }
    row.ms = median(times);
    // The first lookup puts it in the resolver's memory. The middle of the next three counts.
    if row.ms.is_some() && ask(server, KNOWN).is_ok_and(|a| a.addresses > 0) {
        row.known_ms = median((0..LOOKUPS).map_while(|_| ask(server, KNOWN).ok()).map(|a| a.ms).collect());
    }
    if server != public && row.ms.is_none_or(|ms| ms > SLOW) {
        let ms =
            median((0..LOOKUPS).map_while(|_| ask(public, &made_up_name()).ok()).map(|a| a.ms).collect());
        row.compared = Some(live::Compared { address: public.ip().to_string(), ms });
    }
    row
}

/// What the readings before this one add: the usual time, and since when it's been slow.
fn remember(row: &mut live::Resolver, before: Option<&live::Resolver>, at: i64) {
    let mut readings = before.map(|b| b.readings.clone()).unwrap_or_default();
    row.usual_ms = (readings.len() >= 4).then(|| median(readings.clone())).flatten();
    if row.ms.is_some_and(|ms| ms > SLOW) {
        row.slow_since = before.and_then(|b| b.slow_since).or(Some(at));
    }
    readings.extend(row.ms);
    if readings.len() > KEPT {
        readings.remove(0);
    }
    row.readings = readings;
}

/// Checks every resolver, and raises `resolver_changed` and `dns_tampering`.
pub fn check(p: &Probe) {
    let servers = resolvers();
    if servers.is_empty() {
        p.live.lock().unwrap().set_off("dns", "No resolvers in /etc/resolv.conf, so the DNS check is off.");
        return;
    }
    p.live.lock().unwrap().clear_off("dns");
    let list = servers.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
    {
        let st = p.store.lock().unwrap();
        let before = st.state("dns:resolvers").ok().flatten();
        if let Some(before) = before.filter(|b| *b != list) {
            drop(st);
            p.emit(Event::new(
                "resolver_changed",
                list.clone(),
                format!("This network's DNS resolvers changed from {before} to {list}."),
            ));
            let _ = p.store.lock().unwrap().set_state("dns:resolvers", &list);
        } else {
            let _ = st.set_state("dns:resolvers", &list);
        }
    }
    let at = now();
    let mut rows: Vec<live::Resolver> = std::thread::scope(|s| {
        let public = SocketAddr::new(PUBLIC, 53);
        let handles: Vec<_> = servers
            .iter()
            .map(|&server| s.spawn(move || read(SocketAddr::new(server, 53), public, at)))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    {
        let l = p.live.lock().unwrap();
        for row in &mut rows {
            let before = l.resolvers.iter().find(|r| r.address == row.address);
            remember(row, before, at);
        }
    }
    for row in &rows {
        let key = format!("dns:tampering:{}", row.address);
        let st = p.store.lock().unwrap();
        let was = st.state(&key).ok().flatten().is_some();
        match row.rewrites_missing {
            Some(true) if !was => {
                let _ = st.set_state(&key, "seen");
                drop(st);
                p.emit(Event::new(
                    "dns_tampering",
                    row.address.clone(),
                    format!(
                        "The resolver {} returned an address for a name that doesn't exist. It's rewriting failed lookups, usually to show a search page.",
                        row.address
                    ),
                ));
            }
            Some(false) if was => {
                let _ = st.delete_state(&key);
            }
            _ => {}
        }
    }
    p.live.lock().unwrap().resolvers = rows;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_resolv_conf() {
        let text = "# by systemd\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n";
        assert_eq!(
            parse_resolv_conf(text),
            ["127.0.0.53".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap(), "1.1.1.1".parse().unwrap()]
        );
    }

    #[test]
    fn builds_and_reads_messages() {
        let q = build(0xabcd, "dq-1.dotquad.app").unwrap();
        assert_eq!(&q[..2], &[0xab, 0xcd]);
        assert_eq!(&q[12..17], b"\x04dq-1");
        assert!(build(1, "a..b").is_err());
        // An answer: the question, then one A record whose name points back to it.
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(parse(&r).unwrap(), (0, 1));
        // NXDOMAIN, no answers.
        let mut nx = q;
        nx[3] = 0x83;
        assert_eq!(parse(&nx).unwrap(), (3, 0));
    }

    /// A DNS server on this machine: new names take `new` ms and `KNOWN` takes `known`, and the
    /// first `drop` messages get no answer.
    fn server(new: u64, known: u64, drop: usize) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let mut seen = 0;
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                seen += 1;
                if seen <= drop {
                    continue;
                }
                let mut r = buf[..n].to_vec();
                let exists = !r[12..].starts_with(b"\x0fdq-");
                std::thread::sleep(Duration::from_millis(if exists { known } else { new }));
                r[2] = 0x81;
                r[3] = if exists { 0x80 } else { 0x83 };
                if exists {
                    r[7] = 1;
                    r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
                }
                let _ = sock.send_to(&r, from);
            }
        });
        at
    }

    #[test]
    fn a_slow_answer_only_for_new_names_is_past_the_server() {
        let row = read(server(320, 0, 0), server(5, 0, 0), 100);
        assert!(row.ms.unwrap() > SLOW && row.known_ms.unwrap() < 100.0, "{row:?}");
        assert!(row.compared.as_ref().unwrap().ms.unwrap() < 100.0, "a public one is quicker");
        assert_eq!(row.rewrites_missing, Some(false));
    }

    #[test]
    fn a_lost_message_does_not_make_it_slow() {
        let row = read(server(2, 0, 1), server(5, 0, 0), 100);
        assert!(row.ms.unwrap() < SLOW, "{row:?}");
        assert_eq!(row.compared, None, "nothing to compare while it's quick");
    }

    #[test]
    fn a_silent_server_is_compared_too() {
        let row = read(server(0, 0, usize::MAX), server(5, 0, 0), 100);
        assert!(row.error.is_some() && row.ms.is_none() && row.known_ms.is_none());
        assert!(row.compared.unwrap().ms.is_some());
    }

    #[test]
    fn remembers_the_usual_time_and_when_it_became_slow() {
        let reading = |ms| live::Resolver { ms: Some(ms), ..Default::default() };
        let mut last: Option<live::Resolver> = None;
        for (at, ms) in [(1, 20.0), (2, 22.0), (3, 24.0), (4, 22.0), (5, 640.0), (6, 700.0)] {
            let mut row = reading(ms);
            remember(&mut row, last.as_ref(), at);
            last = Some(row);
        }
        let row = last.unwrap();
        assert_eq!((row.usual_ms, row.slow_since), (Some(22.0), Some(5)));
        let mut quick = reading(21.0);
        remember(&mut quick, Some(&row), 7);
        assert_eq!(quick.slow_since, None);
        assert_eq!(quick.readings.len(), 7);
    }
}

#[cfg(test)]
mod live_tests {
    #[test]
    #[ignore]
    fn live_query() {
        for s in ["1.1.1.1", "100.100.100.100"] {
            let t = std::time::Instant::now();
            let r = super::query(s.parse().unwrap(), &super::made_up_name());
            eprintln!("{s}: {r:?} in {:?}", t.elapsed());
        }
    }
}
