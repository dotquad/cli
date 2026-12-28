//! `dotquad doctor`: is it me or them? Checks the router, the internet past it, DNS and the
//! web once, with the probe's own checks, then says in plain words where the problem is.

use std::io::{IsTerminal, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anstream::{println, stderr};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::api::Client;
use crate::probe::ping::{self, Method};
use crate::probe::{checks, dnscheck};
use crate::style::{bold, dim, flag, ok};

/// Two addresses run by different companies, so one of them being down isn't "the internet".
const ANCHORS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// Names nearly always up, looked up the way apps do it.
const NAMES: [&str; 2] = ["dotquad.app", "cloudflare.com"];
/// Answers 204 and nothing else, so any other answer came from something on the way: the
/// sign-in page of a hotel or airport Wi-Fi.
const SIGN_IN_CHECK: &str = "http://cp.cloudflare.com/generate_204";
const ECHOES: usize = 10;
const GAP: Duration = Duration::from_millis(200);

/// A share of lost packets people notice.
const LOSSY: f64 = 0.2;
/// The router is in the building: more than this and the home network is busy or weak.
const SLOW_ROUTER_MS: f64 = 50.0;
const SLOW_INTERNET_MS: f64 = 150.0;
/// The dashboard's line for slow DNS.
const SLOW_DNS_MS: f64 = 300.0;

#[derive(Debug, Clone, Serialize, Default)]
struct Echoes {
    address: String,
    sent: usize,
    lost: usize,
    /// The median.
    rtt_ms: Option<f64>,
}

impl Echoes {
    fn answers(&self) -> bool {
        self.lost < self.sent
    }

    fn loss(&self) -> f64 {
        if self.sent == 0 { 0.0 } else { self.lost as f64 / self.sent as f64 }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
struct Dns {
    /// Whether this computer can look names up, as its apps do.
    works: bool,
    servers: Vec<DnsServer>,
    /// Whether 1.1.1.1 answers, asked directly. Only checked when lookups fail.
    public_works: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct DnsServer {
    address: String,
    ms: Option<f64>,
    /// It gives an address for names that don't exist.
    rewrites_missing: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Web {
    Works,
    /// Something on the way answered instead.
    SignIn,
    #[default]
    Fails,
}

#[derive(Debug, Clone, Serialize, Default)]
struct Findings {
    router: Option<Echoes>,
    internet: Vec<Echoes>,
    dns: Dns,
    web: Web,
    /// Who runs the connection, from its public address.
    provider: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Level {
    Ok,
    /// Slow or odd, but working.
    Warning,
    Problem,
}

#[derive(Debug, Clone, Serialize)]
struct Verdict {
    /// Where the problem is: `none`, `computer`, `sign_in`, `router`, `provider`, `dns` or `web`.
    place: &'static str,
    level: Level,
    title: String,
    detail: String,
}

/// Where the problem is, worst first. Every rule names a next step.
fn verdict(f: &Findings) -> Verdict {
    let say = |place, level, title: &str, detail: &str| Verdict {
        place,
        level,
        title: title.into(),
        detail: detail.into(),
    };
    let anchors = f.internet.iter().any(Echoes::answers);
    let router = f.router.as_ref();
    let them = match &f.provider {
        Some(p) => format!("your provider ({p})"),
        None => "your provider".to_string(),
    };

    if f.web == Web::SignIn {
        return say(
            "sign_in",
            Level::Problem,
            "This network wants you to sign in",
            "Open a web browser and go to any page. Its sign-in page should appear, as on hotel and airport Wi-Fi.",
        );
    }
    if !anchors && f.web == Web::Fails {
        return match router {
            None => say(
                "computer",
                Level::Problem,
                "It's here: this computer isn't connected",
                "Check that Wi-Fi is on, or that the network cable is in. If you use a VPN, turn it off and try again.",
            ),
            Some(r) if r.answers() => say(
                "provider",
                Level::Problem,
                "It's not you: your internet is down",
                "Your router answers, so the problem is past it. Unplug the modem for 30 seconds and plug it back in. If that doesn't help, call your internet provider or check their status page on your phone.",
            ),
            Some(_) => say(
                "router",
                Level::Problem,
                "It's here: your router isn't answering",
                "Check that the router is on and that you're on your own Wi-Fi. Then unplug the router for 30 seconds and plug it back in.",
            ),
        };
    }
    if !f.dns.works {
        return if f.dns.public_works == Some(true) {
            say(
                "dns",
                Level::Problem,
                "Your DNS isn't answering",
                "The connection works, but the service that finds websites by name doesn't. Restart your router. If that doesn't help, set your DNS server to 1.1.1.1 in this computer's network settings.",
            )
        } else {
            say(
                "dns",
                Level::Problem,
                "Names can't be looked up",
                "The connection answers, but websites can't be found by name. Restart your router. If you use a VPN or a firewall, turn it off and try again.",
            )
        };
    }
    if f.web == Web::Fails {
        return say(
            "web",
            Level::Problem,
            "Websites aren't loading",
            "The connection and DNS work, but web pages don't come through. A VPN, a firewall or security software on this computer may be stopping them. Turn it off and try again.",
        );
    }

    // It works. From here on, how well.
    let router_loss = router.filter(|r| r.answers()).map_or(0.0, Echoes::loss);
    let answering: Vec<&Echoes> = f.internet.iter().filter(|a| a.answers()).collect();
    let lossy = !answering.is_empty() && answering.iter().all(|a| a.loss() >= LOSSY);
    if lossy && router_loss >= LOSSY {
        return say(
            "router",
            Level::Warning,
            "Your home network is dropping data",
            "Some of it gets lost before it leaves home. Move closer to the router, or use a cable, and run this again.",
        );
    }
    if lossy {
        return say(
            "provider",
            Level::Warning,
            "Your connection is dropping data",
            &format!(
                "Your router is fine, so it's likely {them}. If it lasts, call them and say you see packet loss."
            ),
        );
    }
    let router_ms = router.and_then(|r| r.rtt_ms).unwrap_or(0.0);
    let internet_ms = answering.iter().filter_map(|a| a.rtt_ms).reduce(f64::min).unwrap_or(0.0);
    if router_ms > SLOW_ROUTER_MS {
        return say(
            "router",
            Level::Warning,
            "Your home network is slow",
            "Your router takes long to answer. Something may be busy, such as a big download, or the Wi-Fi may be weak. Move closer to the router, or use a cable, and run this again.",
        );
    }
    if internet_ms > SLOW_INTERNET_MS {
        return say(
            "provider",
            Level::Warning,
            "Your connection is slow to answer",
            &format!(
                "Your home network is quick, so the delay is past it: likely {them}, or a VPN if you use one. Satellite internet is always this slow to answer."
            ),
        );
    }
    if f.dns.servers.iter().any(|s| s.rewrites_missing == Some(true)) {
        return say(
            "dns",
            Level::Warning,
            "Your DNS answers are being changed",
            "Names that don't exist get an answer anyway. Usually your provider sends them to a search page. Setting your DNS server to 1.1.1.1 stops it.",
        );
    }
    let times: Vec<f64> = f.dns.servers.iter().filter_map(|s| s.ms).collect();
    if !times.is_empty() && times.iter().all(|ms| *ms > SLOW_DNS_MS) {
        return say(
            "dns",
            Level::Warning,
            "Your DNS is slow",
            "Every new website waits for it before it starts to load. Restart your router, or set your DNS server to 1.1.1.1.",
        );
    }
    say(
        "none",
        Level::Ok,
        "It's not your connection",
        "Your router, your provider and DNS all work. If one site or app still has trouble, the problem is likely on its side.",
    )
}

// ---------------------------------------------------------------- the checks

/// Runs `f` on its own thread and stops waiting after `limit`: some system calls have no
/// timeout of their own.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(limit).ok()
}

fn echoes(method: Method, ip: IpAddr) -> Echoes {
    let port = if method == Method::Tcp { ping::tcp_port_for(ip) } else { Some(0) };
    let mut times = Vec::new();
    let mut sent = 0;
    for i in 0..ECHOES {
        if i > 0 {
            std::thread::sleep(GAP);
        }
        sent += 1;
        times.extend(port.and_then(|p| ping::once(method, ip, p)));
        // Nothing at all from the first three: it isn't going to answer.
        if sent == 3 && times.is_empty() {
            break;
        }
    }
    times.sort_by(f64::total_cmp);
    Echoes {
        address: ip.to_string(),
        sent,
        lost: sent - times.len(),
        rtt_ms: times.get(times.len() / 2).copied(),
    }
}

fn check_router(method: Method) -> Option<Echoes> {
    let ip = ping::default_gateway()?;
    let e = echoes(method, ip);
    // Some routers ignore pings but still answer a connection.
    if !e.answers() && method != Method::Tcp && ping::tcp_port_for(ip).is_some() {
        return Some(echoes(Method::Tcp, ip));
    }
    Some(e)
}

/// The middle of three lookups nobody has asked for before: one can be slow by chance.
fn ask(ip: IpAddr) -> DnsServer {
    let mut row = DnsServer { address: ip.to_string(), ..Default::default() };
    let mut times = Vec::new();
    for _ in 0..3 {
        // One that never answers takes 6 seconds to say so. Once is enough.
        let Ok(a) = dnscheck::query(ip, &dnscheck::made_up_name()) else { break };
        times.push(a.ms);
        row.rewrites_missing = Some(a.addresses > 0);
    }
    times.sort_by(f64::total_cmp);
    row.ms = times.get(times.len() / 2).copied();
    row
}

fn check_dns() -> Dns {
    let works = NAMES.into_iter().any(|n| {
        within(Duration::from_secs(8), move || {
            (n, 443u16).to_socket_addrs().is_ok_and(|mut a| a.next().is_some())
        })
        .unwrap_or(false)
    });
    // A link-local server needs the interface it's on, which the list leaves out.
    let local = |ip: &IpAddr| matches!(ip, IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80);
    let servers = std::thread::scope(|s| {
        let asked: Vec<_> = dnscheck::resolvers()
            .into_iter()
            .filter(|ip| !local(ip))
            .map(|ip| s.spawn(move || ask(ip)))
            .collect();
        asked.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let public_works = (!works).then(|| {
        dnscheck::query(IpAddr::from([1, 1, 1, 1]), NAMES[0]).is_ok_and(|a| a.rcode == 0 && a.addresses > 0)
    });
    Dns { works, servers, public_works }
}

fn check_web() -> Web {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .build()
        .into();
    match agent.get(SIGN_IN_CHECK).call() {
        Ok(r) => web_answer(r.status().as_u16()),
        Err(_) => Web::Fails,
    }
}

fn web_answer(status: u16) -> Web {
    match status {
        204 => Web::Works,
        200..=399 | 511 => Web::SignIn,
        _ => Web::Fails,
    }
}

fn check_provider(api: String) -> Option<String> {
    within(Duration::from_secs(8), move || {
        let v = Client::new(&api, None).open("/json").ok()?;
        v.pointer("/network/org").and_then(Value::as_str).map(String::from)
    })
    .flatten()
}

fn examine(api: &str) -> Findings {
    let method = Method::detect();
    std::thread::scope(|s| {
        let router = s.spawn(move || check_router(method));
        let internet: Vec<_> = ANCHORS
            .map(|a| s.spawn(move || a.parse().ok().map(|ip| echoes(method, ip))))
            .into_iter()
            .collect();
        let dns = s.spawn(check_dns);
        let web = s.spawn(check_web);
        let provider = s.spawn(|| check_provider(api.to_string()));
        Findings {
            router: router.join().ok().flatten(),
            internet: internet.into_iter().filter_map(|h| h.join().ok().flatten()).collect(),
            dns: dns.join().unwrap_or_default(),
            web: web.join().unwrap_or_default(),
            provider: provider.join().ok().flatten(),
        }
    })
}

// ---------------------------------------------------------------- the command

fn echo_line(e: &Echoes) -> String {
    if !e.answers() {
        return format!("{:<18}{}", e.address, flag("No answer"));
    }
    let loss = match e.lost {
        0 => dim("nothing lost"),
        n => flag(&format!("{n} of {} lost", e.sent)),
    };
    format!("{:<18}{:<10}{loss}", e.address, checks::ms_text(e.rtt_ms.unwrap_or(0.0)))
}

fn lines(f: &Findings, v: &Verdict) -> Vec<String> {
    let mut out = Vec::new();
    let mut row = |label: &str, text: String| out.push(format!("{label:<14}{text}"));
    row(
        "Router",
        match &f.router {
            Some(r) => echo_line(r),
            None => dim("Couldn't find its address. A VPN can hide it"),
        },
    );
    if let Some(p) = &f.provider {
        row("Provider", p.clone());
    }
    for (i, a) in f.internet.iter().enumerate() {
        row(if i == 0 { "Internet" } else { "" }, echo_line(a));
    }
    row("DNS", if f.dns.works { ok("Works") } else { flag("Doesn't work") });
    for s in &f.dns.servers {
        row("", format!("{:<18}{}", s.address, s.ms.map_or_else(|| flag("No answer"), checks::ms_text)));
    }
    row(
        "Websites",
        match f.web {
            Web::Works => ok("Load"),
            Web::SignIn => flag("Wait for you to sign in"),
            Web::Fails => flag("Don't load"),
        },
    );
    let title = bold(&v.title);
    out.push(String::new());
    out.push(if v.level == Level::Ok { ok(&title) } else { flag(&title) });
    out.push(v.detail.clone());
    out
}

/// False when there's a problem; slow or odd still passes.
pub fn run(api: &str, json: bool) -> Result<bool> {
    let wait = !json && std::io::stderr().is_terminal();
    if wait {
        let mut err = stderr().lock();
        let _ = write!(err, "{}", dim("Checking your router, your provider, DNS and the web…"));
        let _ = err.flush();
    }
    let started = Instant::now();
    let f = examine(api);
    if wait {
        let _ = write!(stderr().lock(), "\r\x1b[2K");
    }
    let v = verdict(&f);
    if json {
        let mut out = serde_json::to_value(&f)?;
        out["verdict"] = serde_json::to_value(&v)?;
        out["took_ms"] = Value::from(started.elapsed().as_millis() as u64);
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        for l in lines(&f, &v) {
            println!("{l}");
        }
    }
    Ok(v.level != Level::Problem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(address: &str, lost: usize, ms: f64) -> Echoes {
        Echoes { address: address.into(), sent: 10, lost, rtt_ms: (lost < 10).then_some(ms) }
    }

    fn fine() -> Findings {
        Findings {
            router: Some(e("192.168.1.1", 0, 3.0)),
            internet: vec![e("1.1.1.1", 0, 12.0), e("8.8.8.8", 0, 14.0)],
            dns: Dns {
                works: true,
                servers: vec![DnsServer {
                    address: "192.168.1.1".into(),
                    ms: Some(9.0),
                    rewrites_missing: Some(false),
                }],
                public_works: None,
            },
            web: Web::Works,
            provider: Some("Example Cable".into()),
        }
    }

    fn at(f: &Findings) -> (&'static str, Level) {
        let v = verdict(f);
        (v.place, v.level)
    }

    /// Nothing past the router.
    fn offline() -> Findings {
        Findings {
            internet: vec![e("1.1.1.1", 10, 0.0), e("8.8.8.8", 10, 0.0)],
            dns: Dns { public_works: Some(false), ..Default::default() },
            web: Web::Fails,
            provider: None,
            ..fine()
        }
    }

    #[test]
    fn all_well_points_at_the_site() {
        assert_eq!(at(&fine()), ("none", Level::Ok));
        // A network that ignores pings but loads pages is fine too.
        let quiet = Findings { internet: offline().internet, router: Some(e("10.0.0.1", 10, 0.0)), ..fine() };
        assert_eq!(at(&quiet), ("none", Level::Ok));
    }

    #[test]
    fn an_outage_is_placed_by_whether_the_router_answers() {
        assert_eq!(at(&offline()), ("provider", Level::Problem));
        let dead = Findings { router: Some(e("192.168.1.1", 10, 0.0)), ..offline() };
        assert_eq!(at(&dead), ("router", Level::Problem));
        assert_eq!(at(&Findings { router: None, ..offline() }), ("computer", Level::Problem));
    }

    #[test]
    fn a_sign_in_page_comes_before_everything() {
        assert_eq!(at(&Findings { web: Web::SignIn, ..offline() }), ("sign_in", Level::Problem));
        assert_eq!(
            [204, 302, 200, 511, 503].map(web_answer),
            [Web::Works, Web::SignIn, Web::SignIn, Web::SignIn, Web::Fails]
        );
    }

    #[test]
    fn dns_and_web_are_blamed_only_when_the_connection_answers() {
        let dns = Dns { works: false, servers: vec![], public_works: Some(true) };
        let v = verdict(&Findings { dns, web: Web::Fails, ..fine() });
        assert_eq!((v.place, v.level), ("dns", Level::Problem));
        assert!(v.detail.contains("1.1.1.1"));
        assert_eq!(at(&Findings { web: Web::Fails, ..fine() }), ("web", Level::Problem));
    }

    #[test]
    fn loss_and_delay_are_placed_at_home_or_past_it() {
        let lossy = vec![e("1.1.1.1", 3, 12.0), e("8.8.8.8", 4, 14.0)];
        let v = verdict(&Findings { internet: lossy.clone(), ..fine() });
        assert_eq!((v.place, v.level), ("provider", Level::Warning));
        assert!(v.detail.contains("Example Cable"));
        let home = Findings { internet: lossy, router: Some(e("192.168.1.1", 3, 3.0)), ..fine() };
        assert_eq!(at(&home).0, "router");
        // One lossy anchor of two is that anchor.
        let one = Findings { internet: vec![e("1.1.1.1", 0, 12.0), e("8.8.8.8", 5, 14.0)], ..fine() };
        assert_eq!(at(&one).0, "none");
        let slow = vec![e("1.1.1.1", 0, 400.0), e("8.8.8.8", 0, 420.0)];
        assert_eq!(at(&Findings { internet: slow.clone(), ..fine() }).0, "provider");
        let wifi = Findings { internet: slow, router: Some(e("192.168.1.1", 0, 180.0)), ..fine() };
        assert_eq!(at(&wifi).0, "router");
    }

    #[test]
    fn odd_or_slow_dns_is_a_warning() {
        let mut f = fine();
        f.dns.servers[0].ms = Some(450.0);
        assert_eq!(verdict(&f).title, "Your DNS is slow");
        f.dns.servers[0].rewrites_missing = Some(true);
        assert_eq!(verdict(&f).title, "Your DNS answers are being changed");
    }
}
