//! Pairing with Dotquad Net: the probe's own certificate, which the app pins, one-time
//! pairing codes, and a token for each paired device.
//!
//! The certificate is self-signed and made on first run. The app learns its SHA-256
//! fingerprint from the pairing QR code (or Bonjour, confirmed by the code) and trusts
//! nothing else, so no certificate authority is involved and a swapped certificate fails.

use std::net::UdpSocket;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::config::write_private;

pub const CERT_FILE: &str = "tls/probe.crt";
pub const KEY_FILE: &str = "tls/probe.key";
/// How long a pairing code works, unless it's used first.
pub const CODE_SECONDS: i64 = 3600;
/// Wrong codes before every open code stops working.
pub const MAX_FAILURES: u32 = 10;

/// Crockford-like: no 0, 1, I or O, so a code read aloud or off a screen can't be misread.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    /// Lowercase hex of the certificate's SHA-256, as the QR code and Bonjour carry it.
    pub fingerprint: String,
}

impl Identity {
    /// "AB:CD:…", for reading against the app.
    pub fn fingerprint_display(&self) -> String {
        self.fingerprint
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("").to_uppercase())
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// The probe's certificate and key, made on first run.
pub fn identity(data: &Path, name: &str) -> Result<Identity> {
    let (cert_path, key_path) = (data.join(CERT_FILE), data.join(KEY_FILE));
    if !cert_path.exists() || !key_path.exists() {
        let key = rcgen::KeyPair::generate().context("Couldn't make a key for the certificate")?;
        let host = format!("{}.local", name.to_lowercase().replace(' ', "-"));
        let mut params = rcgen::CertificateParams::new(vec![host, "dotquad-probe.local".into()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, format!("Dotquad Probe {name}"));
        // The app pins the certificate itself, so a long life costs nothing and saves a re-pair.
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2046, 1, 1);
        let cert = params.self_signed(&key).context("Couldn't make the certificate")?;
        write_private(&key_path, &key.serialize_pem())?;
        write_private(&cert_path, &cert.pem())?;
    }
    let cert = CertificateDer::from_pem_file(&cert_path)
        .map_err(|e| anyhow!("Couldn't read {} ({e})", cert_path.display()))?;
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| anyhow!("Couldn't read {} ({e})", key_path.display()))?;
    let fingerprint = hex(digest(&SHA256, cert.as_ref()).as_ref());
    Ok(Identity { cert, key, fingerprint })
}

/// A rustls server for the certificate.
pub fn server_config(id: &Identity) -> Result<rustls::ServerConfig> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())
        .context("Couldn't use the probe's certificate")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// "K7QF-2M9P": 8 characters, 40 bits.
pub fn new_code() -> String {
    let mut bytes = [0u8; 8];
    SystemRandom::new().fill(&mut bytes).expect("the system's random numbers");
    let chars: String = bytes.iter().map(|b| ALPHABET[usize::from(b & 31)] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

/// Upper case, without dashes or spaces, so "k7qf 2m9p" works too.
pub fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

/// A device's bearer token. Only its hash is stored.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).expect("the system's random numbers");
    format!("dqp_{}", hex(&bytes))
}

/// A stable ID for this probe, so the app knows it again at a new address.
pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).expect("the system's random numbers");
    hex(&bytes)
}

/// SHA-256, in hex. Codes and tokens are stored only this way.
pub fn hash(secret: &str) -> String {
    hex(digest(&SHA256, secret.as_bytes()).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The address other machines on the LAN reach this one at: the one the route to the
/// internet leaves from. Nothing is sent.
pub fn lan_address() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then(|| ip.to_string())
}

/// What the pairing QR code holds.
pub fn pairing_url(host: &str, port: u16, fingerprint: &str, code: &str, name: &str) -> String {
    const KEEP: &percent_encoding::AsciiSet =
        &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_').remove(b':');
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, KEEP).to_string();
    format!(
        "dotquad-probe://pair?v=1&host={}&port={port}&fp={fingerprint}&code={}&name={}",
        enc(host),
        normalize_code(code),
        enc(name)
    )
}

/// The QR code as text, two rows to a line, light on dark terminals and dark on light ones.
pub fn qr(text: &str) -> Result<String> {
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L)
        .map_err(|e| anyhow!("Couldn't make the QR code ({e})"))?;
    Ok(code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_a_certificate_once_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let a = identity(dir.path(), "pi").unwrap();
        let b = identity(dir.path(), "pi").unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.fingerprint.len(), 64);
        assert_eq!(a.fingerprint_display().len(), 95);
        server_config(&a).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn codes_are_readable_and_forgiving() {
        let code = new_code();
        assert_eq!(code.len(), 9);
        assert!(normalize_code(&code).bytes().all(|b| ALPHABET.contains(&b)));
        assert_eq!(normalize_code(" k7qf-2m9p "), "K7QF2M9P");
        assert_ne!(new_code(), new_code());
    }

    #[test]
    fn tokens_are_long_and_hashed() {
        let t = new_token();
        assert!(t.starts_with("dqp_") && t.len() == 68);
        assert_eq!(hash(&t), hash(&t));
        assert_ne!(hash(&t), t);
    }

    #[test]
    fn builds_the_pairing_url() {
        let u = pairing_url("192.168.1.20", 8443, "ab12", "k7qf-2m9p", "Lab Pi");
        assert_eq!(
            u,
            "dotquad-probe://pair?v=1&host=192.168.1.20&port=8443&fp=ab12&code=K7QF2M9P&name=Lab%20Pi"
        );
        assert!(qr(&u).unwrap().lines().count() > 10);
    }
}
