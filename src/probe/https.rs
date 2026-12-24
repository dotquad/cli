//! HTTPS on port 8443, for paired devices. rustls over a plain TCP listener, with just enough
//! HTTP/1.1 for the probe's own API: a request line, headers, a Content-Length body and
//! keep-alive. The routes are the same as on the plain port (`server::route`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::Probe;
use super::server::{MAX_BODY, Reply, Req, route};

/// The most header bytes read before a request is refused.
const MAX_HEAD: usize = 16 * 1024;
/// A quiet connection is closed after this.
const IDLE: Duration = Duration::from_secs(30);

pub fn serve(p: Arc<Probe>, listener: TcpListener, config: Arc<ServerConfig>) {
    for sock in listener.incoming().flatten() {
        let (p, config) = (p.clone(), config.clone());
        std::thread::spawn(move || {
            let _ = connection(&p, sock, config);
        });
    }
}

fn connection(p: &Probe, sock: TcpStream, config: Arc<ServerConfig>) -> std::io::Result<()> {
    sock.set_read_timeout(Some(IDLE))?;
    sock.set_write_timeout(Some(IDLE))?;
    sock.set_nodelay(true)?;
    let conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let peer = sock.peer_addr().ok().map(|a| a.ip());
    let mut stream = BufReader::new(StreamOwned::new(conn, sock));
    loop {
        let req = match read_request(&mut stream) {
            Ok(Some(req)) => Req { peer, ..req },
            Ok(None) => return Ok(()),
            Err(Bad(status, msg)) => {
                if status != 0 {
                    let reply = Reply {
                        status,
                        headers: vec![("content-type", "text/plain; charset=utf-8".into())],
                        body: msg.as_bytes().to_vec(),
                    };
                    write_reply(stream.get_mut(), &reply, false, false)?;
                }
                return Ok(());
            }
        };
        let keep_alive = !req.header_is("connection", "close");
        let head_only = req.method == "HEAD";
        let reply = route(p, &req);
        write_reply(stream.get_mut(), &reply, keep_alive, head_only)?;
        if p.restart.load(std::sync::atomic::Ordering::SeqCst) {
            // New settings were written: the reply is out, so start again with them.
            stream.get_mut().conn.send_close_notify();
            let _ = stream.get_mut().flush();
            super::settings::restart(p);
        }
        if !keep_alive {
            stream.get_mut().conn.send_close_notify();
            let _ = stream.get_mut().flush();
            return Ok(());
        }
    }
}

/// A request that can't be read: the status to answer with (0 to just close), and why.
struct Bad(u16, &'static str);

impl From<std::io::Error> for Bad {
    fn from(_: std::io::Error) -> Bad {
        // A failed handshake, a timeout or a closed connection: nothing to answer.
        Bad(0, "")
    }
}

trait HeaderIs {
    fn header_is(&self, name: &str, value: &str) -> bool;
}

impl HeaderIs for Req {
    fn header_is(&self, name: &str, value: &str) -> bool {
        self.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && v.trim().eq_ignore_ascii_case(value))
    }
}

/// One request, or None when the client closed the connection between requests.
fn read_request<R: BufRead>(r: &mut R) -> Result<Option<Req>, Bad> {
    let mut head = 0usize;
    let mut line = String::new();
    if read_line(r, &mut line, &mut head)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(url), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Bad(400, "Bad request line.\n"));
    };
    if !version.starts_with("HTTP/1.") || !url.starts_with('/') {
        return Err(Bad(400, "Bad request line.\n"));
    }
    let (method, url) = (method.to_uppercase(), url.to_string());
    let mut headers = Vec::new();
    loop {
        line.clear();
        if read_line(r, &mut line, &mut head)? == 0 {
            return Err(Bad(0, ""));
        }
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else { return Err(Bad(400, "Bad header.\n")) };
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let header = |name: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v);
    if header("transfer-encoding").is_some() {
        return Err(Bad(411, "Send a Content-Length, not a chunked body.\n"));
    }
    let len: usize = match header("content-length") {
        None => 0,
        Some(v) => v.parse().map_err(|_| Bad(400, "Bad Content-Length.\n"))?,
    };
    if len > MAX_BODY {
        return Err(Bad(413, "The body is too large.\n"));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok(Some(Req { method, url, headers, body, secure: true, peer: None }))
}

/// Reads one line, refusing a head longer than `MAX_HEAD`.
fn read_line<R: BufRead>(r: &mut R, line: &mut String, head: &mut usize) -> Result<usize, Bad> {
    let n = r.take((MAX_HEAD - *head) as u64 + 1).read_line(line)?;
    *head += n;
    if *head > MAX_HEAD {
        return Err(Bad(431, "The request's headers are too large.\n"));
    }
    Ok(n)
}

fn write_reply<W: Write>(w: &mut W, reply: &Reply, keep_alive: bool, head_only: bool) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", reply.status, reason(reply.status));
    for (k, v) in &reply.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("content-length: {}\r\n", reply.body.len()));
    out.push_str(&format!("connection: {}\r\n", if keep_alive { "keep-alive" } else { "close" }));
    out.push_str("strict-transport-security: max-age=31536000\r\n\r\n");
    let mut bytes = out.into_bytes();
    if !head_only {
        bytes.extend_from_slice(&reply.body);
    }
    w.write_all(&bytes)?;
    w.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_requests_and_bodies() {
        let raw =
            "POST /api/v1/pair HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcdGET / HTTP/1.1\r\n\r\n";
        let mut r = Cursor::new(raw.as_bytes());
        let a = read_request(&mut r).ok().flatten().unwrap();
        assert_eq!(
            (a.method.as_str(), a.url.as_str(), a.body.as_slice()),
            ("POST", "/api/v1/pair", &b"abcd"[..])
        );
        let b = read_request(&mut r).ok().flatten().unwrap();
        assert_eq!((b.method.as_str(), b.url.as_str()), ("GET", "/"));
        assert!(matches!(read_request(&mut r), Ok(None)));
    }

    #[test]
    fn refuses_what_it_does_not_read() {
        let bad = |raw: &str| match read_request(&mut Cursor::new(raw.as_bytes())) {
            Err(Bad(s, _)) => s,
            _ => 1,
        };
        assert_eq!(bad("GET\r\n\r\n"), 400);
        assert_eq!(bad("GET http://x/ HTTP/1.1\r\n\r\n"), 400);
        assert_eq!(bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), 411);
        assert_eq!(bad("POST / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n"), 413);
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(bad(&long), 431);
    }
}
