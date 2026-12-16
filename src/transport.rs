//! Blocking HTTP transport with explicit, same-origin-only redirect handling.

use crate::request::Prepared;
use std::io::Read;
use url::Url;

pub const MAX_REDIRECTS: usize = 5;

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub final_url: Url,
    /// Response headers (lowercase names; `set-cookie` omitted).
    pub headers: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum Error {
    Usage(String),
    Transport(String),
    /// Redirect to another origin (or otherwise unsafe); credentials never follow.
    Redirect(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Usage(m) | Error::Transport(m) | Error::Redirect(m) => f.write_str(m),
        }
    }
}

/// Parse and validate a Grist origin such as `https://docs.getgrist.com`.
/// Only a bare origin is accepted so that every request stays same-origin under `/api`.
pub fn parse_origin(s: &str) -> Result<Url, Error> {
    let u = Url::parse(s).map_err(|e| Error::Usage(format!("invalid base URL `{s}`: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(Error::Usage(
            "base URL must be http(s)://host[:port]".into(),
        ));
    }
    if (u.path() != "/" && !u.path().is_empty())
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(Error::Usage(
            "base URL must be a bare origin (no path, query, fragment or credentials)".into(),
        ));
    }
    Ok(u)
}

pub fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.origin() == b.origin()
}

/// Execute `req` against `origin`. The bearer `token`, if any, is attached only to
/// requests whose origin equals `origin`, and only over https or loopback http.
pub fn execute(origin: &Url, req: &Prepared, token: Option<&str>) -> Result<Response, Error> {
    if token.is_some() && origin.scheme() != "https" && !is_loopback(origin) {
        return Err(Error::Usage(
            "refusing to send credentials over plain http to a non-loopback host".into(),
        ));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();
    let mut url = origin
        .join(&req.target)
        .map_err(|e| Error::Usage(format!("bad request target `{}`: {e}", req.target)))?;
    let mut method = req.method.clone();
    let mut body = Some(req.body.as_slice()).filter(|b| !b.is_empty());
    let mut hops = 0;
    loop {
        let mut b = ureq::http::Request::builder()
            .method(method.as_str())
            .uri(url.as_str());
        for (k, v) in &req.headers {
            b = b.header(k, v);
        }
        if let (Some(ct), Some(_)) = (&req.content_type, body) {
            b = b.header("Content-Type", ct);
        }
        if let Some(t) = token.filter(|_| same_origin(origin, &url)) {
            b = b.header("Authorization", format!("Bearer {t}"));
        }
        let http_req = b
            .body(body.unwrap_or_default().to_vec())
            .map_err(|e| Error::Usage(format!("cannot build request: {e}")))?;
        let resp = agent
            .run(http_req)
            .map_err(|e| Error::Transport(format!("{method} {url}: {e}")))?;
        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = location
                .ok_or_else(|| Error::Redirect(format!("HTTP {status} without Location header")))?;
            let next = url
                .join(&loc)
                .map_err(|e| Error::Redirect(format!("bad redirect Location `{loc}`: {e}")))?;
            if !same_origin(origin, &next) {
                return Err(Error::Redirect(format!(
                    "refusing cross-origin redirect (HTTP {status}) from {url} to {next}"
                )));
            }
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(Error::Redirect(format!(
                    "more than {MAX_REDIRECTS} redirects, last to {next}"
                )));
            }
            // 307/308 replay method and body; 303 (and 301/302 for non-GET/HEAD) become GET.
            if status == 303 || (matches!(status, 301 | 302) && method != "GET" && method != "HEAD")
            {
                if method != "HEAD" {
                    method = "GET".into();
                }
                body = None;
            }
            url = next;
            continue;
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let headers = resp
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str() != "set-cookie")
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let mut out = Vec::new();
        resp.into_body()
            .into_reader()
            .read_to_end(&mut out)
            .map_err(|e| Error::Transport(format!("reading response body: {e}")))?;
        return Ok(Response {
            status,
            content_type,
            body: out,
            final_url: url,
            headers,
        });
    }
}
