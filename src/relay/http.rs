//! Minimal HTTP/1.1 server plumbing: bounded request parsing, response writing (one request
//! per connection, `Connection: close`) and optional rustls TLS. No chunked request bodies,
//! no pipelining, no upgrades: everything outside that is rejected.

use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;

pub struct Req {
    pub method: String,
    pub target: String,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Peer closed (or timed out) before sending anything.
    Closed,
    TooLarge,
    Bad(&'static str),
}

fn read_line(r: &mut dyn BufRead, budget: &mut usize) -> Result<String, ReadError> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().map_err(|_| ReadError::Closed)?;
        if buf.is_empty() {
            return Err(if line.is_empty() {
                ReadError::Closed
            } else {
                ReadError::Bad("truncated request")
            });
        }
        let (take, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if take > *budget {
            return Err(ReadError::TooLarge);
        }
        *budget -= take;
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if done {
            break;
        }
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| ReadError::Bad("non-UTF-8 header"))
}

/// Read one request. The body is capped at `max_body` (checked against Content-Length before
/// any byte of it is read).
pub fn read_request(r: &mut dyn BufRead, max_body: usize) -> Result<Req, ReadError> {
    let mut budget = MAX_HEADER_BYTES;
    let first = read_line(r, &mut budget)?;
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadError::Bad("malformed request line"));
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ReadError::Bad("unsupported HTTP version"));
    }
    if !target.starts_with('/') {
        return Err(ReadError::Bad("target must be an absolute path"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let l = read_line(r, &mut budget).map_err(|e| match e {
            ReadError::Closed => ReadError::Bad("truncated request"),
            e => e,
        })?;
        if l.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ReadError::TooLarge);
        }
        let (k, v) = l
            .split_once(':')
            .ok_or(ReadError::Bad("malformed header"))?;
        if k.is_empty() || k.contains(|c: char| c.is_whitespace()) {
            return Err(ReadError::Bad("malformed header name"));
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut req = Req {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body: Vec::new(),
    };
    if req.header("transfer-encoding").is_some() {
        return Err(ReadError::Bad("Transfer-Encoding is not supported"));
    }
    let mut lens = req.headers.iter().filter(|(k, _)| k == "content-length");
    let len = match (lens.next(), lens.next()) {
        (None, _) => 0,
        (Some((_, v)), None) => v
            .parse::<usize>()
            .map_err(|_| ReadError::Bad("bad Content-Length"))?,
        _ => return Err(ReadError::Bad("duplicate Content-Length")),
    };
    if len > max_body {
        return Err(ReadError::TooLarge);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .map_err(|_| ReadError::Bad("truncated body"))?;
    req.body = body;
    Ok(req)
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// Header values must never carry control characters (response splitting).
fn clean(v: &str) -> String {
    v.chars().filter(|c| !c.is_control()).collect()
}

pub fn write_head(
    w: &mut dyn Write,
    status: u16,
    headers: &[(&str, String)],
    length: Option<usize>,
) -> std::io::Result<()> {
    let mut s = format!(
        "HTTP/1.1 {status} {}\r\nConnection: close\r\n",
        reason(status)
    );
    for (k, v) in headers {
        s.push_str(&format!("{k}: {}\r\n", clean(v)));
    }
    if let Some(n) = length {
        s.push_str(&format!("Content-Length: {n}\r\n"));
    }
    s.push_str("Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n");
    w.write_all(s.as_bytes())
}

pub fn write_response(
    w: &mut dyn Write,
    status: u16,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    write_head(w, status, headers, Some(body.len()))?;
    w.write_all(body)?;
    w.flush()
}

pub fn write_json(
    w: &mut dyn Write,
    status: u16,
    headers: &[(&str, String)],
    v: &serde_json::Value,
) -> std::io::Result<()> {
    let mut h = vec![("Content-Type", "application/json".to_string())];
    h.extend(headers.iter().cloned());
    write_response(w, status, &h, v.to_string().as_bytes())
}

// ---------- TLS ----------

pub struct Tls(pub Arc<rustls::ServerConfig>);

pub fn load_tls(cert: &Path, key: &Path) -> Result<Tls, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key)
            .map_err(|e| format!("cannot read TLS key {}: {e}", key.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing TLS key {}: mode {:o} lets other users read it; run `chmod 600`",
                key.display(),
                mode & 0o777
            ));
        }
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot read TLS certificate {}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("bad TLS certificate {}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("bad TLS key {}: {e}", key.display()))?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("TLS certificate/key rejected: {e}"))?;
    Ok(Tls(Arc::new(cfg)))
}

/// A client connection, plain or TLS; `Read` + `Write`.
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Conn {
    pub fn new(tcp: TcpStream, tls: Option<&Tls>) -> Result<Conn, String> {
        match tls {
            None => Ok(Conn::Plain(tcp)),
            Some(t) => {
                let c = rustls::ServerConnection::new(t.0.clone()).map_err(|e| e.to_string())?;
                Ok(Conn::Tls(Box::new(rustls::StreamOwned::new(c, tcp))))
            }
        }
    }
}

impl Read for Conn {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(b),
            Conn::Tls(s) => s.read(b),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(b),
            Conn::Tls(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str, max: usize) -> Result<Req, ReadError> {
        read_request(&mut std::io::BufReader::new(s.as_bytes()), max)
    }

    #[test]
    fn parses_request_with_body() {
        let r = parse(
            "POST /mcp HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nX-A:  b \r\n\r\nhi",
            10,
        )
        .unwrap();
        assert_eq!((r.method.as_str(), r.target.as_str()), ("POST", "/mcp"));
        assert_eq!(r.header("x-a"), Some("b"));
        assert_eq!(r.body, b"hi");
    }

    #[test]
    fn rejects_bad_input() {
        let bad = |s: &str| parse(s, 10).err().unwrap();
        assert_eq!(bad(""), ReadError::Closed);
        assert!(matches!(bad("GET\r\n\r\n"), ReadError::Bad(_)));
        assert!(matches!(bad("GET / HTTP/2\r\n\r\n"), ReadError::Bad(_)));
        assert!(matches!(bad("GET x HTTP/1.1\r\n\r\n"), ReadError::Bad(_)));
        assert!(matches!(
            bad("GET / HTTP/1.1\r\nbad\r\n\r\n"),
            ReadError::Bad(_)
        ));
        assert!(matches!(
            bad("GET / HTTP/1.1\r\n a: b\r\n\r\n"),
            ReadError::Bad(_)
        ));
        assert!(matches!(
            bad("GET / HTTP/1.1\r\nHost: a"),
            ReadError::Bad(_)
        ));
        assert!(matches!(
            bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            ReadError::Bad(_)
        ));
        assert!(matches!(
            bad("POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"),
            ReadError::Bad(_)
        ));
        assert!(matches!(
            bad("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na"),
            ReadError::Bad(_)
        ));
        assert_eq!(
            bad("POST / HTTP/1.1\r\nContent-Length: 11\r\n\r\n"),
            ReadError::TooLarge
        );
        assert!(matches!(
            bad("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab"),
            ReadError::Bad(_)
        ));
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_HEADER_BYTES));
        assert_eq!(bad(&long), ReadError::TooLarge);
        let many: String = (0..=MAX_HEADERS).map(|i| format!("h{i}: v\r\n")).collect();
        assert_eq!(
            bad(&format!("GET / HTTP/1.1\r\n{many}\r\n")),
            ReadError::TooLarge
        );
    }

    #[test]
    fn response_headers_are_sanitized() {
        let mut out = Vec::new();
        write_response(&mut out, 429, &[("Retry-After", "5\r\nX: y".into())], b"x").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
        assert!(s.contains("Retry-After: 5X: y\r\n"));
        assert!(s.contains("Content-Length: 1\r\n"));
        assert_eq!(reason(299), "Status");
    }
}
