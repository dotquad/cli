//! Runs the built binary against a mock API. Nothing here calls the real Dotquad API.

use assert_cmd::Command;
use httpmock::prelude::*;
use predicates::prelude::*;
use serde_json::json;
use tempfile::TempDir;

const KEY: &str = "dq_live_test0000000000000000abcd";

struct Env {
    server: MockServer,
    dir: TempDir,
}

impl Env {
    fn new() -> Self {
        Env { server: MockServer::start(), dir: tempfile::tempdir().unwrap() }
    }

    /// The binary with no key, a private config file and the mock API.
    fn cmd(&self) -> Command {
        let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("dotquad"));
        cmd.env_clear()
            .env("DOTQUAD_API_URL", self.server.base_url())
            .env("DOTQUAD_SITE_URL", "https://dotquad.test")
            .env("DOTQUAD_CONFIG", self.dir.path().join("config.toml"))
            .env("NO_COLOR", "1");
        // Windows can't open a socket without SystemRoot (os error 10106).
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        cmd
    }

    fn keyed(&self) -> Command {
        let mut cmd = self.cmd();
        cmd.env("DOTQUAD_KEY", KEY);
        cmd
    }
}

fn lookup(ip: &str) -> serde_json::Value {
    json!({
        "ip": ip, "version": 4, "hostname": "one.one.one.one",
        "location": { "city": "Sydney", "region": "New South Wales", "country": "AU",
            "latitude": -33.8688, "longitude": 151.209, "timezone": "Australia/Sydney" },
        "network": { "asn": 13335, "org": "Cloudflare, Inc.", "prefix": "1.1.1.0/24", "type": "isp" },
        "privacy": null,
        "sources": { "network": { "name": "IPinfo Lite", "license": "CC BY-SA 4.0", "updated": "2026-11-25" } }
    })
}

#[test]
fn ip_lookup_sends_the_key_and_prints_a_table() {
    let env = Env::new();
    let m = env.server.mock(|when, then| {
        when.method(GET).path("/v1/ip/1.1.1.1").header("authorization", format!("Bearer {KEY}"));
        then.status(200).json_body(lookup("1.1.1.1"));
    });
    env.keyed()
        .arg("1.1.1.1")
        .assert()
        .success()
        .stdout(predicate::str::contains("AS13335 Cloudflare, Inc.  (IPinfo Lite, 2026-11-25)"))
        .stdout(predicate::str::contains("Sydney, New South Wales"))
        .stdout(predicate::str::contains("Starter plan and up"))
        .stdout(predicate::str::contains("https://dotquad.test/?ip=1.1.1.1&ref=cli"));
    m.assert();
}

#[test]
fn json_prints_the_api_answer() {
    let env = Env::new();
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/ip/1.1.1.1");
        then.status(200).json_body(lookup("1.1.1.1"));
    });
    let out = env.keyed().args(["ip", "1.1.1.1", "--json"]).assert().success().get_output().stdout.clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v, lookup("1.1.1.1"));
}

#[test]
fn without_a_key_your_ip_uses_the_open_endpoint() {
    let env = Env::new();
    let m = env.server.mock(|when, then| {
        when.method(GET).path("/json").header_missing("authorization");
        then.status(200).json_body(lookup("203.0.113.7"));
    });
    env.cmd().assert().success().stdout(predicate::str::contains("203.0.113.7"));
    m.assert();
}

#[test]
fn without_a_key_a_domain_gets_the_open_report_card() {
    let env = Env::new();
    let m = env.server.mock(|when, then| {
        when.method(GET).path("/check/example.com/json");
        then.status(200).json_body(json!({
            "domain": "example.com", "grade": "C", "score": 66,
            "sections": [
                { "title": "HTTPS and headers", "status": "ok", "grade": "F", "summary": "no HSTS",
                  "findings": [{ "level": "fail", "title": "No HSTS", "points": 15 }] },
                { "title": "Email", "status": "ok", "grade": "A", "summary": "SPF -all", "findings": [] }
            ]
        }));
    });
    env.cmd()
        .arg("example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("example.com: C (66 out of 100)"))
        .stdout(predicate::str::contains("! HTTPS and headers  No HSTS"))
        .stdout(predicate::str::contains("https://dotquad.test/check/example.com?ref=cli"));
    m.assert();
}

#[test]
fn keyed_commands_explain_how_to_get_a_key() {
    let env = Env::new();
    env.cmd()
        .args(["dns", "example.com"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("`dotquad dns` needs an API key."))
        .stderr(predicate::str::contains("https://dotquad.test/signup/?ref=cli"));
}

#[test]
fn bare_queries_are_routed_by_kind() {
    let env = Env::new();
    let asn = env.server.mock(|when, then| {
        when.method(GET).path("/v1/asn/AS13335");
        then.status(200).json_body(json!({ "asn": 13335, "org": "Cloudflare, Inc.",
            "prefixes": { "ipv4": ["1.1.1.0/24"], "ipv6": [] } }));
    });
    let subnet = env.server.mock(|when, then| {
        when.method(GET).path("/v1/subnet/10.0.0.0%2F22");
        then.status(200).json_body(json!({ "cidr": "10.0.0.0/22", "kind": "Private (RFC 1918)",
            "total_addresses": 1024, "usable_hosts": 1022, "wildcard": "0.0.3.255", "broadcast": "10.0.3.255" }));
    });
    let link = env.server.mock(|when, then| {
        when.method(GET).path("/v1/link").query_param("url", "https://example.com/a?b=c");
        then.status(200)
            .json_body(json!({ "url": "https://example.com/a?b=c", "verdict": "caution", "signals": [] }));
    });
    env.keyed().arg("AS13335").assert().success().stdout(predicate::str::contains("1 IPv4, 0 IPv6"));
    env.keyed().arg("10.0.0.0/22").assert().success().stdout(predicate::str::contains("1,022"));
    env.keyed()
        .arg("https://example.com/a?b=c")
        .assert()
        .success()
        .stdout(predicate::str::contains("Caution"));
    env.keyed().arg("not a thing").assert().failure().stderr(predicate::str::contains("Not an IP address"));
    asn.assert();
    subnet.assert();
    link.assert();
}

#[test]
fn options_become_query_parameters() {
    let env = Env::new();
    let m = env.server.mock(|when, then| {
        when.method(GET).path("/v1/takeover/example.com").query_param("names", "www,api");
        then.status(200).json_body(json!({ "domain": "example.com", "checked": 52, "names": [] }));
    });
    let split = env.server.mock(|when, then| {
        when.method(GET).path("/v1/subnet/192.168.1.10%20255.255.255.0").query_param("split_prefix", "26");
        then.status(200).json_body(json!({ "cidr": "192.168.1.0/24",
            "split": { "prefix": 26, "count": 4, "subnets": ["192.168.1.0/26"], "truncated": false } }));
    });
    env.keyed().args(["takeover", "example.com", "--names", "www,api"]).assert().success();
    env.keyed()
        .args(["subnet", "192.168.1.10", "255.255.255.0", "--split", "26"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Split into /26: 4"));
    m.assert();
    split.assert();
}

#[test]
fn api_errors_say_what_to_do() {
    let env = Env::new();
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/dns/example.com");
        then.status(401)
            .json_body(json!({ "error": { "code": "invalid_key", "message": "The API key isn't valid." } }));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/tls/example.com");
        then.status(429)
            .header("retry-after", "1")
            .json_body(json!({ "error": { "code": "rate_limited", "reason": "per_second", "message": "Too many requests." } }));
    });
    env.keyed()
        .args(["dns", "example.com"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("The API key isn't valid."))
        .stderr(predicate::str::contains("dotquad config show"));
    env.keyed()
        .args(["tls", "example.com"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Try again in 1 second."));
}

#[test]
fn json_errors_print_the_api_error_too() {
    let env = Env::new();
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/ip/10.0.0.1");
        then.status(422).json_body(
            json!({ "error": { "code": "reserved_ip", "message": "Private range.", "range": "private" } }),
        );
    });
    env.keyed()
        .args(["ip", "10.0.0.1", "--json"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("\"reserved_ip\""))
        .stderr(predicate::str::contains("Private range."));
}

#[test]
fn set_key_saves_a_private_file_and_checks_the_key() {
    let env = Env::new();
    let usage = env.server.mock(|when, then| {
        when.method(GET).path("/v1/usage").header("authorization", format!("Bearer {KEY}"));
        then.status(200).json_body(json!({ "plan": "free", "requests_used": 12, "requests_quota": 30000 }));
    });
    env.cmd()
        .args(["config", "set-key"])
        .write_stdin(format!("{KEY}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("The key works: free plan, 12 of 30,000 requests"));
    usage.assert();

    let path = env.dir.path().join("config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(KEY));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // The saved key is used, and shown masked.
    env.cmd()
        .args(["config", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("dq_live_test…abcd"))
        .stdout(predicate::str::contains(KEY).not());
    env.cmd().args(["config", "unset-key"]).assert().success();
    env.cmd().args(["config", "show"]).assert().success().stdout(predicate::str::contains("No key saved."));
}

#[test]
fn set_key_refuses_something_that_isnt_a_key() {
    let env = Env::new();
    env.cmd()
        .args(["config", "set-key", "hunter2"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("doesn't look like a Dotquad key"));
}

#[test]
fn completions_print_a_script() {
    let env = Env::new();
    env.cmd()
        .args(["completions", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::contains("#compdef dotquad"));
}

// ---------------------------------------------------------------- dotquad probe

/// Settings pointing every check at the mock, with no latency anchors (they'd need the network).
fn probe_settings(env: &Env, closed_port: u16) -> String {
    format!(
        "latency:\n  anchors: []\n\
         dns: false\n\
         lan: false\n\
         domains: [example.com]\n\
         services:\n  - name: Web\n    url: {web}\n  - name: Closed\n    tcp: 127.0.0.1:{closed_port}\n\
         webhooks:\n  - json: {hook}\n    events: [ip_changed, service_down]\n\
         endpoints:\n  v4: {v4}\n  v6: {v6}\n  api: {api}\n",
        web = env.server.url("/health"),
        hook = env.server.url("/hook"),
        v4 = env.server.url("/v4"),
        v6 = env.server.url("/v6"),
        api = env.server.base_url(),
    )
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn probe_once_runs_every_check_and_raises_changes() {
    let env = Env::new();
    let data = env.dir.path().join("probe");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("probe.yaml"), probe_settings(&env, closed_port())).unwrap();

    let mut v4 = env.server.mock(|when, then| {
        when.method(GET).path("/v4");
        then.status(200).json_body(json!({ "ip": "198.51.100.4", "version": 4 }));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/v6");
        then.status(200).json_body(json!({ "ip": "2001:db8::1", "version": 6 }));
    });
    env.server.mock(|when, then| {
        when.method(GET)
            .path("/health")
            .header("user-agent", format!("DotquadProbe/{}", env!("CARGO_PKG_VERSION")));
        then.status(204);
    });
    env.server.mock(|when, then| {
        when.method(GET).path_matches("^/v1/ip/").header("authorization", format!("Bearer {KEY}"));
        then.status(200).json_body(lookup("203.0.113.7"));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/usage");
        then.status(200).json_body(json!({ "plan": "free", "requests_used": 1234, "requests_quota": 30000 }));
    });
    let report = env.server.mock(|when, then| {
        when.method(GET).path("/v1/check/example%2Ecom").header("authorization", format!("Bearer {KEY}"));
        then.status(200).json_body(json!({ "domain": "example.com", "grade": "B", "score": 84, "problems": 3,
            "sections": [{ "id": "web", "title": "HTTPS", "status": "ok", "grade": "A", "summary": "Good." }] }));
    });
    let hook = env.server.mock(|when, then| {
        when.method(POST).path("/hook").json_body_includes(r#"{ "kind": "ip_changed" }"#);
        then.status(200);
    });

    // First run: the addresses are a starting point, not a change.
    env.keyed()
        .args(["probe", "run", "--once", "--data"])
        .arg(&data)
        .assert()
        .success()
        .stdout(predicate::str::contains("Public IPv4 198.51.100.4"))
        .stdout(predicate::str::contains("Public IPv6 2001:db8::1"))
        .stdout(predicate::str::contains("Network     AS13335 Cloudflare, Inc."))
        .stdout(predicate::str::contains("HTTP 204"))
        .stdout(predicate::str::contains("connection refused"));
    hook.assert_calls(0);

    // Second run, from a new address: one event, sent to the webhook.
    v4.delete();
    v4 = env.server.mock(|when, then| {
        when.method(GET).path("/v4");
        then.status(200).json_body(json!({ "ip": "203.0.113.7", "version": 4 }));
    });
    env.keyed().args(["probe", "run", "--once", "--json", "--data"]).arg(&data).assert().success().stdout(
        predicate::str::contains(r#""ipv4": "203.0.113.7""#)
            .and(predicate::str::contains(r#""requests_used": 1234"#))
            .and(predicate::str::contains(r#""grade": "B""#)),
    );
    v4.assert();
    report.assert_calls(2);
    hook.assert_calls(1);

    env.cmd()
        .args(["probe", "export", "--format", "csv", "--data"])
        .arg(&data)
        .assert()
        .success()
        .stdout(predicate::str::starts_with("id,at,kind,target,message,data\n"))
        .stdout(predicate::str::contains(
            r#",ip_changed,IPv4,"Public IPv4 changed from 198.51.100.4 to 203.0.113.7 (AS13335 Cloudflare, Inc.).","{""from"""#,
        ));
}

#[test]
fn probe_once_reads_outside_ct_and_integrations() {
    let env = Env::new();
    let data = env.dir.path().join("probe");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("probe.yaml"),
        format!(
            "latency:\n  anchors: []\n\
             dns: false\n\
             lan: false\n\
             ct_watch: [example.com]\n\
             ct_issuers: [Let's Encrypt]\n\
             integrations:\n  adguard: {{ url: {base}, username: admin, password: pw }}\n  uptime_kuma: {{ url: {base}, api_key: uk1_x }}\n\
             endpoints:\n  v4: {v4}\n  v6: {v6}\n  api: {base}\n  certspotter: {ct}\n",
            base = env.server.base_url(),
            v4 = env.server.url("/v4"),
            v6 = env.server.url("/v6"),
            ct = env.server.url("/ct"),
        ),
    )
    .unwrap();
    env.server.mock(|when, then| {
        when.method(GET).path("/v4");
        then.status(200).json_body(json!({ "ip": "198.51.100.4", "version": 4 }));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/v6");
        then.status(500);
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/v1/usage");
        then.status(200).json_body(json!({ "plan": "free", "requests_used": 1, "requests_quota": 30000 }));
    });
    let ports = env.server.mock(|when, then| {
        when.method(GET).path("/v1/ports/me").query_param("also", "9330,8443");
        then.status(200).json_body(json!({
            "ip": "198.51.100.4", "version": 4, "hosting": false,
            "ports": [{ "port": 3389, "service": "Remote Desktop", "risk": "high", "why": "Attacked all day.", "state": "open" }],
            "also": [{ "port": 9330, "state": "filtered" }, { "port": 8443, "state": "filtered" }],
            "open": { "high": 1, "medium": 0, "low": 0 }
        }));
    });
    let mut ct = env.server.mock(|when, then| {
        when.method(GET).path("/ct").query_param("domain", "example.com").query_param_missing("after");
        then.status(200).json_body(json!([{ "id": "10", "dns_names": ["example.com"], "issuer": { "friendly_name": "Let's Encrypt" } }]));
    });
    let mut ct_end = env.server.mock(|when, then| {
        when.method(GET).path("/ct").query_param("after", "10");
        then.status(200).json_body(json!([]));
    });
    let adguard = env.server.mock(|when, then| {
        when.method(GET).path("/control/status").header("authorization", "Basic YWRtaW46cHc=");
        then.status(200).json_body(json!({ "protection_enabled": true }));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/control/stats");
        then.status(200)
            .json_body(json!({ "num_dns_queries": 400, "num_blocked_filtering": 100, "top_clients": [] }));
    });
    let mut kuma = env.server.mock(|when, then| {
        when.method(GET).path("/metrics").header("authorization", "Basic OnVrMV94");
        then.status(200)
            .body("monitor_status{monitor_name=\"Jellyfin\",monitor_url=\"http://nas:8096\"} 1\n");
    });

    env.keyed()
        .args(["probe", "run", "--once", "--data"])
        .arg(&data)
        .assert()
        .success()
        .stdout(predicate::str::contains("Open: 3389 Remote Desktop"))
        .stdout(predicate::str::contains("CT          example.com  1 certificates seen"))
        .stdout(predicate::str::contains("AdGuard Home"))
        .stdout(predicate::str::contains("25% blocked"))
        .stdout(predicate::str::contains("Jellyfin"));
    ports.assert();
    adguard.assert();

    // Second run: a certificate from an issuer not listed, and Jellyfin down in Uptime Kuma.
    ct.delete();
    ct_end.delete();
    ct = env.server.mock(|when, then| {
        when.method(GET).path("/ct").query_param("after", "10");
        then.status(200).json_body(json!([{ "id": "11", "dns_names": ["login.example.com"], "issuer": { "friendly_name": "Other CA" } }]));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/ct").query_param("after", "11");
        then.status(200).json_body(json!([]));
    });
    kuma.delete();
    kuma = env.server.mock(|when, then| {
        when.method(GET).path("/metrics");
        then.status(200)
            .body("monitor_status{monitor_name=\"Jellyfin\",monitor_url=\"http://nas:8096\"} 0\n");
    });
    env.keyed().args(["probe", "run", "--once", "--data"]).arg(&data).assert().success();
    ct.assert();
    kuma.assert();
    let out = env.cmd().args(["probe", "export", "--data"]).arg(&data).output().unwrap();
    let events = String::from_utf8_lossy(&out.stdout);
    assert!(events.contains("\"port_open\""), "{events}");
    assert!(events.contains("\"cert_unexpected\""), "{events}");
    assert!(events.contains("login.example.com"), "{events}");
    // Uptime Kuma's state is new to each --once run, so its down is a first reading, not a change.
    assert!(!events.contains("\"cert_issued\""), "the first run only learns: {events}");
}

#[test]
fn probe_writes_starter_settings_and_refuses_bad_ones() {
    let env = Env::new();
    let data = env.dir.path().join("fresh");
    // Status with no probe says how to start one.
    env.cmd()
        .args(["probe", "status", "--data"])
        .arg(&data)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Start one with `dotquad probe run`"));

    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("probe.yaml"), "services:\n  - name: x\n    tcp: nas.lan\n").unwrap();
    env.cmd()
        .args(["probe", "run", "--once", "--data"])
        .arg(&data)
        .assert()
        .failure()
        .stderr(predicate::str::contains("needs a host and port"));
}

/// With `dashboard: false` the plain port stays closed, and HTTPS still answers paired devices.
#[test]
fn probe_without_its_dashboard_opens_only_https() {
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    let env = Env::new();
    let data = env.dir.path().join("no-pages");
    std::fs::create_dir_all(&data).unwrap();
    let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (plain, https) = (free(), free());
    std::fs::write(
        data.join("probe.yaml"),
        format!(
            "listen: 127.0.0.1:{plain}\nhttps_listen: 127.0.0.1:{https}\ndashboard: false\nbonjour: false\nlan: false\nlatency:\n  anchors: [127.0.0.1]\n"
        ),
    )
    .unwrap();
    let mut probe = std::process::Command::new(assert_cmd::cargo::cargo_bin!("dotquad"))
        .args(["probe", "run", "--data"])
        .arg(&data)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let opens = |port: u16| TcpStream::connect(("127.0.0.1", port)).is_ok();
    let until = Instant::now() + Duration::from_secs(20);
    while !opens(https) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(100));
    }
    let (secure, open) = (opens(https), opens(plain));
    let running = probe.try_wait().unwrap().is_none();
    let _ = probe.kill();
    let _ = probe.wait();
    assert!(secure && running, "HTTPS answers, and the probe keeps running");
    assert!(!open, "the plain port is closed");

    env.cmd()
        .args(["probe", "status", "--data"])
        .arg(&data)
        .assert()
        .failure()
        .stderr(predicate::str::contains("web dashboard is off"));
}

/// The probe in Dotquad Net must not outlive the helper that started it: it would keep the ports.
#[cfg(unix)]
#[test]
fn probe_in_net_stops_when_its_helper_is_gone() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let env = Env::new();
    let data = env.dir.path().join("net");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("probe.yaml"),
        "listen: 127.0.0.1:0\nhttps_listen: 127.0.0.1:0\nbonjour: false\nlatency:\n  anchors: [127.0.0.1]\n",
    )
    .unwrap();
    let start = |in_net: bool| {
        // A shell stands in for the helper: it starts the probe, says its process ID and waits.
        let mut helper = Command::new("/bin/sh");
        helper
            .args(["-c", "\"$0\" probe run --data \"$1\" >/dev/null 2>&1 & echo $!; wait"])
            .arg(assert_cmd::cargo::cargo_bin!("dotquad"))
            .arg(&data)
            .stdout(Stdio::piped());
        if in_net {
            helper.env("DOTQUAD_IN_NET", "1");
        }
        let mut helper = helper.spawn().unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(helper.stdout.take().unwrap()), &mut line)
            .unwrap();
        (helper, line.trim().to_string())
    };
    let running = |pid: &str| {
        Command::new("/bin/kill").args(["-0", pid]).stderr(Stdio::null()).status().unwrap().success()
    };
    let stops_within = |pid: &str, secs: u64| {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            if !running(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    };

    let (mut helper, pid) = start(true);
    assert!(!stops_within(&pid, 3), "it runs while its helper does");
    helper.kill().unwrap();
    helper.wait().unwrap();
    let stopped = stops_within(&pid, 15);
    if !stopped {
        let _ = Command::new("/bin/kill").arg(&pid).status();
    }
    assert!(stopped, "it stops once its helper is gone");

    // Anywhere else, such as started in the background from a terminal, it carries on.
    let (mut helper, pid) = start(false);
    helper.kill().unwrap();
    helper.wait().unwrap();
    let stopped = stops_within(&pid, 4);
    let _ = Command::new("/bin/kill").arg(&pid).status();
    assert!(!stopped, "a probe outside Net keeps running");
}

#[test]
fn probe_makes_pairing_codes_and_lists_devices() {
    let env = Env::new();
    let data = env.dir.path().join("pairing");
    let out = env.cmd().args(["probe", "pair", "--json", "--data"]).arg(&data).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["code"].as_str().unwrap().len(), 9);
    assert_eq!(v["fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(v["role"], "read");
    assert!(v["url"].as_str().unwrap().starts_with("dotquad-probe://pair?v=1&"));
    // The certificate is made once: a second code carries the same fingerprint.
    let again = env.cmd().args(["probe", "pair", "--json", "--data"]).arg(&data).output().unwrap();
    let w: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(v["fingerprint"], w["fingerprint"]);
    assert_ne!(v["code"], w["code"]);

    env.cmd()
        .args(["probe", "devices", "--data"])
        .arg(&data)
        .assert()
        .success()
        .stdout(predicate::str::contains("No devices are paired"));
    env.cmd()
        .args(["probe", "devices", "--revoke", "7", "--data"])
        .arg(&data)
        .assert()
        .failure()
        .stderr(predicate::str::contains("No paired device has ID 7"));

    std::fs::write(data.join("probe.yaml"), "https_listen: off\n").unwrap();
    env.cmd()
        .args(["probe", "pair", "--data"])
        .arg(&data)
        .assert()
        .failure()
        .stderr(predicate::str::contains("HTTPS is off"));
}

#[test]
fn page_login_takes_the_token_from_the_container() {
    let env = Env::new();
    let data = env.dir.path().join("probe");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("probe.yaml"), "page_login: true\n").unwrap();
    env.cmd()
        .args(["probe", "pair", "--data"])
        .arg(&data)
        .env_remove("DOTQUAD_PROBE_TOKEN")
        .assert()
        .failure()
        .stderr(predicate::str::contains("page_login needs a token"));
    env.cmd()
        .args(["probe", "pair", "--data"])
        .arg(&data)
        .env("DOTQUAD_PROBE_TOKEN", "a-long-random-string")
        .assert()
        .success();
}

// ---------------------------------------------------------------- checks for scripts

fn card(env: &Env, grade: serde_json::Value) {
    env.server.mock(|when, then| {
        when.method(GET).path("/check/example.com/json");
        then.status(200)
            .json_body(json!({ "domain": "example.com", "grade": grade, "score": 66, "sections": [] }));
    });
}

#[test]
fn min_grade_fails_with_its_own_exit_code() {
    let env = Env::new();
    card(&env, json!("C"));
    let check = |min: &str| env.cmd().args(["check", "example.com", "--min-grade", min]).assert();
    check("C").success();
    check("d").success();
    check("B").code(3).stderr(predicate::str::contains("The grade is C, lower than B."));
    check("Z").code(2);
    // With --json, stdout is still only the JSON.
    let out = env.cmd().args(["check", "example.com", "--min-grade", "A+", "--json"]).assert().code(3);
    serde_json::from_slice::<serde_json::Value>(&out.get_output().stdout).unwrap();
}

#[test]
fn a_card_without_a_grade_is_an_error_not_a_pass() {
    let env = Env::new();
    card(&env, json!(null));
    env.cmd()
        .args(["check", "example.com", "--min-grade", "F"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no grade"));
}

fn running_probe(env: &Env, web_up: bool) {
    env.server.mock(|when, then| {
        when.method(GET).path("/api/v1/status").header("authorization", "Bearer secret");
        then.status(200).json_body(json!({
            "link": { "up": true },
            "anchors": [{ "name": "1.1.1.1", "last": { "sent": 3, "lost": 0, "avg_ms": 12.0, "jitter_ms": 1.0 } }],
            "services": [{ "name": "Web", "up": web_up }],
            "status_pages": [{ "name": "GitHub", "indicator": "minor", "description": "Partial Outage" }],
            "resources": [{ "id": "probe", "name": "Pi", "kind": "probe", "reading": {
                "at": 1, "cpu": 0.25, "memory_used": 1u64 << 30, "memory_total": 4u64 << 30, "uptime_secs": 600,
                "disks": [{ "mount": "/", "used": 30, "total": 100 }], "temperatures": [] } }],
        }));
    });
}

fn probe(env: &Env, args: &[&str]) -> assert_cmd::assert::Assert {
    env.cmd()
        .env("DOTQUAD_PROBE_TOKEN", "secret")
        .arg("probe")
        .args(args)
        .args(["--url", &env.server.base_url()])
        .assert()
}

#[test]
fn probe_status_shows_machines_and_providers() {
    let env = Env::new();
    running_probe(&env, true);
    probe(&env, &["status"])
        .success()
        .stdout(predicate::str::contains("processor 25%  memory 25% of 4.0 GB"))
        .stdout(predicate::str::contains("Partial Outage"));
    // A provider's own trouble isn't something down here.
    probe(&env, &["status", "--check"]).success().stdout("Nothing is down.\n");
}

#[test]
fn probe_status_check_fails_when_something_is_down() {
    let env = Env::new();
    running_probe(&env, false);
    probe(&env, &["status", "--check"]).code(3).stdout("Web is down.\n");
    probe(&env, &["status", "--check", "--json"]).code(3).stderr(predicate::str::contains("Web is down."));
    // Not reaching the probe is an error, not something down.
    env.cmd()
        .args(["probe", "status", "--check", "--url", &format!("http://127.0.0.1:{}", closed_port())])
        .assert()
        .code(1);
}

#[test]
fn probe_events_reads_like_a_log() {
    let env = Env::new();
    let m = env.server.mock(|when, then| {
        when.method(GET).path("/api/v1/events").query_param("limit", "2");
        then.status(200).json_body(json!({ "events": [
            { "id": 8, "at": 1_800_000_060, "kind": "service_up", "target": "Web", "message": "Web is back.", "data": null },
            { "id": 7, "at": 1_800_000_000, "kind": "service_down", "target": "Web", "message": "Web stopped answering.", "data": null }
        ] }));
    });
    let out = probe(&env, &["events", "-n", "2"]).success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("Service down") && lines[0].ends_with("Web stopped answering."), "{text}");
    assert!(lines[1].ends_with("Web is back."));
    m.assert();
}

// ---------------------------------------------------------------- dotquad speed

/// A speed server whose downloads are 200 KB whatever the size asked for.
fn speed_server(env: &Env, upload: u16) {
    env.server.mock(|when, then| {
        when.method(GET).path("/meta");
        then.status(200).json_body(json!({ "colo": "IAD", "city": "Dulles", "country": "US" }));
    });
    env.server.mock(|when, then| {
        when.method(GET).path("/dl/0.bin");
        then.status(200);
    });
    env.server.mock(|when, then| {
        when.method(GET).path_matches("^/dl/[0-9]+[km].bin$");
        then.status(200).body(vec![7u8; 200_000]);
    });
    env.server.mock(|when, then| {
        when.method(POST).path("/up").header_matches("user-agent", "^DotquadCLI/");
        then.status(upload).json_body(json!({ "bytes": 100_000, "ms": 5, "error": "pass_required" }));
    });
}

fn speed(env: &Env, args: &[&str]) -> assert_cmd::assert::Assert {
    env.cmd()
        .env("DOTQUAD_SPEED_URL", env.server.base_url())
        .env("DOTQUAD_SPEED_MS", "400")
        .arg("speed")
        .args(args)
        .assert()
}

#[test]
fn speed_measures_both_ways_with_a_pass() {
    let env = Env::new();
    speed_server(&env, 200);
    let pass = env.server.mock(|when, then| {
        when.method(POST).path("/site/speed");
        then.status(200).json_body(json!({ "pass": "p.1", "limit": 20, "remaining": 19 }));
    });
    let out = speed(&env, &["--json"]).success().get_output().stdout.clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(v["download_mbps"].as_f64().unwrap() > 0.0 && v["upload_mbps"].as_f64().unwrap() > 0.0, "{v}");
    assert_eq!(v["server"]["colo"], "IAD");
    pass.assert();
}

#[test]
fn speed_keeps_the_download_when_uploads_are_refused() {
    let env = Env::new();
    speed_server(&env, 403);
    // The API is unwell: the test runs without a pass.
    env.server.mock(|when, then| {
        when.method(POST).path("/site/speed");
        then.status(500);
    });
    speed(&env, &[])
        .success()
        .stdout(predicate::str::contains("Download "))
        .stdout(predicate::str::contains("Not measured."))
        .stdout(predicate::str::contains("Measured to Cloudflare IAD in Dulles, US"));
}

#[test]
fn speed_stops_at_the_daily_limit() {
    let env = Env::new();
    env.server.mock(|when, then| {
        when.method(POST).path("/site/speed");
        then.status(429)
            .json_body(json!({ "error": { "code": "rate_limited", "message": "Sign in for more.",
            "reason": "per_day", "limit": 20 } }));
    });
    speed(&env, &[]).code(1).stderr(predicate::str::contains("has run 20 speed tests today"));
}
