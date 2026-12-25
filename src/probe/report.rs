//! Report-only mode: this machine joins another probe with an invite link and sends that
//! probe its readings every 10 seconds. It runs no pages and no checks.
//!
//! It talks to the probe as Dotquad Net does: over HTTPS, trusting only the certificate whose
//! fingerprint the invite carries. It connects out, so it needs no port opened, and it tries
//! the probe's addresses in the invite's order: the one the admin used, its LAN address, its
//! names at home, its tailnet name.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::resources::{Options, Reader, SHAREABLE, Share, os};
use super::{log, now};

const FILE: &str = "report.json";

/// What an invite link says about the probe to join.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Target {
    pub hosts: Vec<String>,
    pub port: u16,
    /// SHA-256 of the probe's certificate, lowercase hex.
    pub fingerprint: String,
    /// The probe's name.
    pub probe: String,
}

/// Kept in the data folder once joined, so a restart doesn't need the link again.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Joined {
    target: Target,
    token: String,
    /// The address that answered last, tried first.
    #[serde(default)]
    last: Option<String>,
}

/// Reads `https://dotquad.app/invite/#v=1&h=…&p=…&fp=…&s=…&n=…`: the probe and the secret.
pub fn parse_link(link: &str) -> Result<(Target, String)> {
    let fragment = link
        .trim()
        .split_once('#')
        .map(|(_, f)| f)
        .ok_or_else(|| anyhow!("That isn't an invite link: it has no #."))?;
    let mut get = std::collections::HashMap::new();
    for kv in fragment.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            get.insert(k, percent_encoding::percent_decode_str(v).decode_utf8_lossy().into_owned());
        }
    }
    let need = |k: &str| {
        get.get(k)
            .cloned()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow!("The invite link is incomplete ({k} is missing). Copy all of it."))
    };
    if get.get("r").map(String::as_str) != Some("report") {
        bail!(
            "This invite isn't for a machine that reports. In Dotquad Net, invite it with Reports Only access."
        );
    }
    let hosts: Vec<String> = need("h")?
        .split(',')
        .map(|h| percent_encoding::percent_decode_str(h).decode_utf8_lossy().into_owned())
        .collect();
    let fingerprint = need("fp")?.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("The invite link's certificate fingerprint is damaged. Copy all of it.");
    }
    let target = Target {
        hosts,
        port: need("p")?.parse().context("The invite link's port is damaged.")?,
        fingerprint,
        probe: get.get("n").cloned().unwrap_or_else(|| "the probe".into()),
    };
    Ok((target, need("s")?))
}

/// Runs report-only mode: joins with `link` the first time, waits for an admin to approve this
/// machine, then sends a reading every 10 seconds, for as long as it runs.
pub fn run(data: &Path, link: Option<String>, share: Option<String>) -> Result<()> {
    std::fs::create_dir_all(data).with_context(|| format!("Couldn't make {}", data.display()))?;
    let share = Share::parse(share.as_deref().unwrap_or("")).map_err(|e| anyhow!("DOTQUAD_SHARE: {e}"))?;
    let _ = ctrlc::set_handler(|| {
        log("Stopping.");
        std::process::exit(0);
    });
    log(&format!(
        "Dotquad Probe {} started, reporting only. Data: {}",
        env!("CARGO_PKG_VERSION"),
        data.display()
    ));
    let path = data.join(FILE);
    let mut joined = match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Joined>(&b).ok()) {
        Some(j) => j,
        None => {
            let link = link.ok_or_else(|| {
                anyhow!("Give the invite link: set DOTQUAD_JOIN, or run dotquad probe report --join <link>. In Dotquad Net: Lab › People › Invite Someone, with Reports Only access.")
            })?;
            let j = join(&link)?;
            save(&path, &j)?;
            j
        }
    };
    wait_for_approval(&path, &mut joined)?;
    log(&format!("Reporting this machine to {} every 10 seconds.", joined.target.probe));
    if !share.withheld.is_empty() {
        let names: Vec<&str> = share.withheld.iter().map(|w| label(w)).collect();
        log(&format!("Kept on this machine: {}.", names.join(", ")));
    }
    let mut reader = Reader::new();
    let os = os();
    let mut failing = false;
    // The probe it reports to says what to include, in each reply.
    let mut options = Options::default();
    loop {
        sleep_to_tick();
        let mut reading = reader.read(now(), &share.limit(&options));
        share.apply(&mut reading);
        let body = json!({ "os": os, "reading": reading, "withheld": share.names() });
        match send(&mut joined, "POST", "/api/v1/resources", Some(&body)) {
            Ok((200, reply)) => {
                if let Some(o) = serde_json::from_slice::<Value>(&reply)
                    .ok()
                    .and_then(|v| serde_json::from_value::<Options>(v["options"].clone()).ok())
                {
                    options = Options { top_apps: o.top_apps.min(25), ..o };
                }
                if failing {
                    log(&format!("Reaching {} again.", joined.target.probe));
                    failing = false;
                    save(&path, &joined)?;
                }
            }
            Ok((401 | 403, _)) => {
                let _ = std::fs::remove_file(&path);
                bail!("{} unpaired this machine. Invite it again to report.", joined.target.probe);
            }
            Ok((status, body)) if !failing => {
                failing = true;
                log(&format!(
                    "{} turned the reading away ({status}): {}",
                    joined.target.probe,
                    String::from_utf8_lossy(&body).trim()
                ));
            }
            Err(e) if !failing => {
                failing = true;
                log(&format!("Can't reach {} ({e:#}). Trying again every 10 seconds.", joined.target.probe));
            }
            _ => {}
        }
    }
}

fn join(link: &str) -> Result<Joined> {
    let (target, secret) = parse_link(link)?;
    let name = sysinfo::System::host_name().unwrap_or_else(|| "this machine".into());
    let mut joined = Joined { target, token: String::new(), last: None };
    let (status, body) = send(
        &mut joined,
        "POST",
        "/api/v1/invites/accept",
        Some(&json!({ "secret": secret, "name": name })),
    )?;
    let reply: Value = serde_json::from_slice(&body).unwrap_or_default();
    if status != 200 {
        bail!(
            "{} turned the invite down ({status}): {}",
            joined.target.probe,
            String::from_utf8_lossy(&body).trim()
        );
    }
    joined.token =
        reply["token"].as_str().ok_or_else(|| anyhow!("The probe's answer had no token."))?.to_string();
    let words = reply["words"].as_str().unwrap_or("");
    log(&format!(
        "Joined {}'s invite as {name}. Waiting for an admin to approve it in Dotquad Net, where it shows as waiting to join. Both screens show the same two words: {words}.",
        joined.target.probe
    ));
    Ok(joined)
}

fn wait_for_approval(path: &Path, joined: &mut Joined) -> Result<()> {
    let mut said = false;
    loop {
        match send(joined, "GET", "/api/v1/invites/mine", None) {
            Ok((200, body)) => {
                let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                if v["state"] == "approved" {
                    if said {
                        log("Approved.");
                    }
                    save(path, joined)?;
                    return Ok(());
                }
                if !said {
                    log("Waiting for an admin to approve this machine in Dotquad Net.");
                    said = true;
                }
            }
            Ok((404, _)) => {
                let _ = std::fs::remove_file(path);
                bail!("The invite was declined, cancelled or has expired. Ask for a new one.");
            }
            Ok((status, body)) => {
                log(&format!("The probe answered {status}: {}", String::from_utf8_lossy(&body).trim()))
            }
            Err(e) => log(&format!("Can't reach {} ({e:#}). Trying again.", joined.target.probe)),
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn save(path: &Path, j: &Joined) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(j)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn sleep_to_tick() {
    let t = now();
    let next = t - t.rem_euclid(10) + 10;
    std::thread::sleep(Duration::from_secs((next - t).max(1) as u64));
}

/// One request to the probe, at the first of its addresses that answers.
fn send(j: &mut Joined, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Vec<u8>)> {
    let mut hosts = j.target.hosts.clone();
    if let Some(last) = &j.last
        && let Some(i) = hosts.iter().position(|h| h == last)
    {
        let h = hosts.remove(i);
        hosts.insert(0, h);
    }
    let token = (!j.token.is_empty()).then_some(j.token.as_str());
    let mut errors = Vec::new();
    for host in hosts {
        match request(&host, j.target.port, &j.target.fingerprint, method, path, token, body) {
            Ok(r) => {
                j.last = Some(host);
                return Ok(r);
            }
            Err(e) => errors.push(format!("{host}:{}: {e:#}", j.target.port)),
        }
    }
    // A wrong certificate matters more than an address that doesn't answer.
    errors.sort_by_key(|e| !e.contains("certificate"));
    match errors.first() {
        Some(_) => Err(anyhow!(errors.join("; "))),
        None => Err(anyhow!("The invite lists no address for the probe.")),
    }
}

/// Trusts exactly one certificate: the probe's own, by its SHA-256 fingerprint.
#[derive(Debug)]
struct Pin {
    fingerprint: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen: String =
            digest(&SHA256, end_entity.as_ref()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if seen == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("this isn't the probe's certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// A plain HTTP/1.1 request over TLS pinned to `fingerprint`, read to the end.
pub fn request(
    host: &str,
    port: u16,
    fingerprint: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    let provider = super::tls::provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin {
            fingerprint: fingerprint.to_ascii_lowercase(),
            provider,
        }))
        .with_no_client_auth();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(bare.to_string()).map_err(|_| anyhow!("{host} isn't an address"))?,
    };
    let addr = (bare, port).to_socket_addrs()?.next().ok_or_else(|| anyhow!("no address for {host}"))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: DotquadProbe/{}\r\nAccept: application/json\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if method != "GET" {
        head.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    tls.write_all(head.as_bytes())?;
    tls.write_all(body.as_bytes())?;
    tls.flush()?;
    let mut raw = Vec::new();
    match tls.read_to_end(&mut raw) {
        Ok(_) => {}
        // A server that closes without TLS's goodbye still sent the whole reply.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(e.into()),
    }
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("the probe's reply was cut short"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("the probe's reply had no status"))?;
    let mut body = raw[split + 4..].to_vec();
    if head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")
    }) {
        body = unchunk(&body);
    }
    Ok((status, body))
}

fn unchunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = b.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&b[..end]).split(';').next().unwrap_or("").trim(),
            16,
        )
        .unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = end + 2;
        if b.len() < start + size {
            out.extend_from_slice(&b[start..]);
            break;
        }
        out.extend_from_slice(&b[start..start + size]);
        b = &b[(start + size + 2).min(b.len())..];
    }
    out
}

/// A part's name in plain words, for the log.
fn label(part: &str) -> &'static str {
    SHAREABLE.iter().find(|(k, _)| *k == part).map(|(_, l)| *l).unwrap_or("Other")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

    #[test]
    fn reads_a_reports_only_invite() {
        let link = format!(
            "https://dotquad.app/invite/#v=1&h=192.168.1.199,nas.tail1234.ts.net&p=8443&fp={FP}&s=dqi_abc&n=Grid%20NAS&to=Garage%20Pi&r=report&by=Jay&x=1"
        );
        let (t, secret) = parse_link(&link).unwrap();
        assert_eq!(t.hosts, ["192.168.1.199", "nas.tail1234.ts.net"]);
        assert_eq!(t.port, 8443);
        assert_eq!(t.probe, "Grid NAS");
        assert_eq!(secret, "dqi_abc");
    }

    #[test]
    fn turns_down_a_person_invite_and_a_damaged_link() {
        let person = format!("https://dotquad.app/invite/#v=1&h=a&p=8443&fp={FP}&s=dqi_x&r=read");
        assert!(parse_link(&person).unwrap_err().to_string().contains("Reports Only"));
        assert!(parse_link("https://dotquad.app/invite/").is_err());
        assert!(parse_link("https://dotquad.app/invite/#v=1&h=a&p=8443&fp=zz&s=x&r=report").is_err());
    }

    #[test]
    fn reads_plain_and_chunked_replies() {
        assert_eq!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap(),
            (200, b"{}".to_vec())
        );
        let chunked =
            b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_reply(chunked).unwrap(), (403, b"abcde".to_vec()));
    }
}
