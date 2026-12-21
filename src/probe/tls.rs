//! A TLS handshake from the probe, to read a certificate's expiry. It reaches internal hosts
//! the API can't, so a certificate no public authority vouches for is still read, and said so.

use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub not_after: i64,
    pub subject: String,
    pub issuer: String,
    /// None when a public authority vouches for it; otherwise why not.
    pub untrusted: Option<String>,
}

/// "example.com" or "nas.lan:8443" into a host and port.
pub fn split_host(entry: &str) -> (String, u16) {
    let entry = entry.trim().trim_start_matches("https://").trim_end_matches('/');
    // A bare IPv6 address has colons but no port.
    if entry.parse::<std::net::Ipv6Addr>().is_ok() {
        return (entry.into(), 443);
    }
    if let Some(inner) = entry.strip_prefix('[')
        && let Some((host, rest)) = inner.split_once(']')
    {
        let port = rest.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(443);
        return (host.into(), port);
    }
    match entry.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.into(), p.parse().unwrap()),
        _ => (entry.into(), 443),
    }
}

/// The crypto provider for every rustls config the probe makes. rustls 0.23.48 marks *ring*
/// deprecated because it has no post-quantum key exchange. The probe stays on *ring* for now,
/// since ureq's `rustls` feature and rcgen use it too; moving to aws-lc-rs means a C build on
/// every release target and a provider for each ureq agent.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Reads the certificate `host:port` presents.
pub fn check(entry: &str) -> Result<CertInfo> {
    let (host, port) = split_host(entry);
    let provider = provider();
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let verified = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    match handshake(&host, port, Arc::new(verified)) {
        Ok(der) => parse(&der, None),
        Err(e) if is_cert_error(&e) => {
            let reason = cert_reason(&e);
            let any = ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
                .with_no_client_auth();
            let der = handshake(&host, port, Arc::new(any))?;
            parse(&der, Some(reason))
        }
        Err(e) => Err(e),
    }
}

fn handshake(host: &str, port: u16, config: Arc<ClientConfig>) -> Result<Vec<u8>> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("{host} isn't a host name"))?;
    let addr = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("Couldn't find {host}"))?
        .next()
        .ok_or_else(|| anyhow!("Couldn't find {host}"))?;
    let mut sock = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| match e.kind() {
        ErrorKind::ConnectionRefused => anyhow!("{host}:{port} refused the connection"),
        _ => anyhow!("{host}:{port} didn't answer ({e})"),
    })?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.set_write_timeout(Some(TIMEOUT))?;
    let mut conn = ClientConnection::new(config, name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let cert = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| anyhow!("{host} sent no certificate"))?;
    Ok(cert.as_ref().to_vec())
}

fn rustls_error(e: &anyhow::Error) -> Option<&rustls::Error> {
    e.downcast_ref::<std::io::Error>()
        .and_then(|io| io.get_ref())
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .or_else(|| e.downcast_ref::<rustls::Error>())
}

fn is_cert_error(e: &anyhow::Error) -> bool {
    matches!(rustls_error(e), Some(rustls::Error::InvalidCertificate(_)))
}

fn cert_reason(e: &anyhow::Error) -> String {
    use rustls::CertificateError as C;
    match rustls_error(e) {
        Some(rustls::Error::InvalidCertificate(c)) => match c {
            C::UnknownIssuer => {
                "No public certificate authority vouches for it (self-signed or a private CA)".into()
            }
            C::Expired | C::ExpiredContext { .. } => "It has expired".into(),
            C::NotValidForName | C::NotValidForNameContext { .. } => "It isn't for this name".into(),
            C::Revoked => "It has been revoked".into(),
            other => format!("It isn't trusted ({other:?})"),
        },
        _ => "It isn't trusted".into(),
    }
}

fn parse(der: &[u8], untrusted: Option<String>) -> Result<CertInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("Couldn't read the certificate ({e})"))?;
    let name = |n: &x509_parser::x509::X509Name| {
        n.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(String::from)
            .or_else(|| n.iter_organization().next().and_then(|o| o.as_str().ok()).map(String::from))
            .unwrap_or_else(|| n.to_string())
    };
    Ok(CertInfo {
        not_after: cert.validity().not_after.timestamp(),
        subject: name(cert.subject()),
        issuer: name(cert.issuer()),
        untrusted,
    })
}

/// Accepts any certificate, still checking the handshake's signatures. Only used to read a
/// certificate the trusted handshake already refused.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_hosts_and_ports() {
        assert_eq!(split_host("example.com"), ("example.com".into(), 443));
        assert_eq!(split_host("nas.lan:8443"), ("nas.lan".into(), 8443));
        assert_eq!(split_host("https://example.com/"), ("example.com".into(), 443));
        assert_eq!(split_host("2001:db8::1"), ("2001:db8::1".into(), 443));
        assert_eq!(split_host("[2001:db8::1]:8443"), ("2001:db8::1".into(), 8443));
    }
}
