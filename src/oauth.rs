//! OAuth 2.0 authorization code + PKCE (S256) for a manually preconfigured client and an
//! exact loopback redirect, plus refresh-token renewal when the profile opted in to
//! `offline_access`. No dynamic client registration, no revocation.
//!
//! Trust rules: the authorization server is the resource origin itself (issuer == origin);
//! discovery and token requests never follow redirects; advertised endpoints must be on the
//! issuer origin; secrets (code, verifier, client secret, tokens) never appear in errors.

use crate::credstore::Secret;
use crate::profile::OAuthConfig;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
pub const MAX_TIMEOUT_SECS: u64 = 600;
const MAX_BODY: u64 = 1 << 20;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_SCOPE: &str = "doc:read";

// ---------- validation of user-supplied client settings ----------

pub fn validate_client_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 256 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Err("invalid --client-id".into())
    } else {
        Ok(())
    }
}

/// Space-separated scope tokens. `offline_access` is refused here: it is requested only via the
/// explicit `--offline-access` profile flag, never smuggled in through `--scope`.
pub fn normalize_scope(scopes: &[String]) -> Result<String, String> {
    let mut out: Vec<&str> = Vec::new();
    for s in scopes.iter().flat_map(|s| s.split_whitespace()) {
        if !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
        {
            return Err(format!("invalid scope `{s}`"));
        }
        if s == "offline_access" {
            return Err("scope `offline_access` is set with --offline-access, not --scope".into());
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(if out.is_empty() {
        DEFAULT_SCOPE.to_string()
    } else {
        out.join(" ")
    })
}

/// The redirect must be an exact loopback URL we can bind: `http`, host `127.0.0.1`, `[::1]`
/// or `localhost`, explicit non-zero port, no userinfo/query/fragment.
pub fn validate_redirect(s: &str) -> Result<Url, String> {
    let u = Url::parse(s).map_err(|e| format!("invalid --redirect-uri: {e}"))?;
    let host_ok = matches!(u.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if u.scheme() != "http"
        || !host_ok
        || u.port().is_none_or(|p| p == 0)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(
            "--redirect-uri must be http://127.0.0.1:PORT/PATH (or [::1] / localhost) with an \
             explicit port and no query or fragment"
                .into(),
        );
    }
    Ok(u)
}

// ---------- discovery ----------

#[derive(Debug)]
pub struct Endpoints {
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    /// Server sends `iss` on the authorization response (RFC 9207); then it is required.
    pub iss_required: bool,
    pub auth_methods: Option<Vec<String>>,
}

fn http(req: ureq::http::Request<Vec<u8>>) -> Result<(u16, Vec<u8>), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .into();
    // The URL is not part of ureq's message for status; transport errors name only host/IO.
    let resp = agent.run(req).map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .with_config()
        .limit(MAX_BODY)
        .read_to_vec()
        .map_err(|e| format!("reading response: {e}"))?;
    Ok((status, body))
}

fn str_list(v: &serde_json::Value, key: &str) -> Option<Vec<String>> {
    v.get(key)?.as_array().map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    })
}

fn endpoint(v: &serde_json::Value, key: &str, origin: &Url) -> Result<Url, String> {
    let s = v
        .get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("discovery metadata lacks `{key}`"))?;
    let u = Url::parse(s).map_err(|e| format!("discovery `{key}` is not a URL: {e}"))?;
    if u.origin() != origin.origin()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(format!(
            "discovery `{key}` ({}) is not on the issuer origin {}; refusing",
            u.origin().ascii_serialization(),
            origin.origin().ascii_serialization()
        ));
    }
    Ok(u)
}

/// Fetch and validate `<origin>/.well-known/oauth-authorization-server`.
pub fn discover(origin: &str) -> Result<Endpoints, String> {
    let base = Url::parse(origin).map_err(|e| format!("bad origin: {e}"))?;
    let url = base
        .join("/.well-known/oauth-authorization-server")
        .map_err(|e| e.to_string())?;
    let req = ureq::http::Request::get(url.as_str())
        .header("Accept", "application/json")
        .body(Vec::new())
        .map_err(|e| e.to_string())?;
    let (status, body) = http(req).map_err(|e| format!("OAuth discovery: {e}"))?;
    if status != 200 {
        return Err(format!(
            "OAuth discovery at {} returned HTTP {status} (is OAuth enabled on this server?)",
            url.path()
        ));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "OAuth discovery: response is not JSON")?;
    let issuer = v
        .get("issuer")
        .and_then(|x| x.as_str())
        .ok_or("discovery metadata lacks `issuer`")?;
    if issuer.trim_end_matches('/') != origin {
        return Err(format!(
            "discovery issuer `{issuer}` differs from the profile origin {origin}; only \
             issuer == resource origin is supported"
        ));
    }
    if !str_list(&v, "code_challenge_methods_supported")
        .is_some_and(|m| m.iter().any(|x| x == "S256"))
    {
        return Err("authorization server does not advertise PKCE S256".into());
    }
    if let Some(g) = str_list(&v, "grant_types_supported") {
        if !g.iter().any(|x| x == "authorization_code") {
            return Err("authorization server does not support authorization_code".into());
        }
    }
    if let Some(r) = str_list(&v, "response_types_supported") {
        if !r.iter().any(|x| x == "code") {
            return Err("authorization server does not support response_type=code".into());
        }
    }
    Ok(Endpoints {
        issuer: issuer.to_string(),
        authorization_endpoint: endpoint(&v, "authorization_endpoint", &base)?,
        token_endpoint: endpoint(&v, "token_endpoint", &base)?,
        iss_required: v
            .get("authorization_response_iss_parameter_supported")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        auth_methods: str_list(&v, "token_endpoint_auth_methods_supported"),
    })
}

// ---------- PKCE / state ----------

pub fn random_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("no secure randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

pub fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn authorization_url(ep: &Endpoints, cfg: &OAuthConfig, state: &str, challenge: &str) -> Url {
    let mut u = ep.authorization_endpoint.clone();
    let scope = if cfg.offline_access {
        format!("{} offline_access", cfg.scope)
    } else {
        cfg.scope.clone()
    };
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &cfg.redirect_uri)
            .append_pair("scope", &scope)
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        if cfg.offline_access {
            // The provider issues a refresh token only after an explicit consent prompt.
            q.append_pair("prompt", "consent");
        }
    }
    u
}

// ---------- loopback callback ----------

pub struct Callback {
    pub code: Secret,
    pub iss: Option<String>,
    /// The browser connection, answered only once login has really finished.
    stream: std::net::TcpStream,
}

impl Callback {
    /// Show the browser its result: the success page only if `ok`, else a generic failure page.
    pub fn finish(self, ok: bool) {
        if ok {
            reply_success(self.stream);
        } else {
            reply(
                self.stream,
                "400 Bad Request",
                "Login failed. Return to the terminal.",
            );
        }
    }
}

pub struct CallbackListener {
    listener: TcpListener,
    path: String,
    host_header: String,
}

pub fn bind_callback(redirect: &Url) -> Result<CallbackListener, String> {
    let port = redirect.port().ok_or("redirect URI has no port")?;
    let addr: SocketAddr = if redirect.host_str() == Some("[::1]") {
        (std::net::Ipv6Addr::LOCALHOST, port).into()
    } else {
        (std::net::Ipv4Addr::LOCALHOST, port).into()
    };
    let listener = TcpListener::bind(addr)
        .map_err(|e| format!("cannot listen on the redirect address {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener setup: {e}"))?;
    Ok(CallbackListener {
        listener,
        path: redirect.path().to_string(),
        host_header: format!("{}:{port}", redirect.host_str().unwrap_or_default()),
    })
}

/// Keep only a short, safe token of a server-provided error string.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | ' '))
        .take(100)
        .collect()
}

/// Local-only pages: fixed text (never echoes callback parameters), no external resources.
const SECURITY_HEADERS: &str = "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\r\n";

fn send_page(mut s: std::net::TcpStream, status: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\n{SECURITY_HEADERS}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
}

fn reply(s: std::net::TcpStream, status: &str, text: &str) {
    send_page(
        s,
        status,
        &format!("<!doctype html><meta charset=utf-8><title>grist</title><p>{text}</p>"),
    );
}

/// Browsers often refuse `window.close()` for a tab the user opened by hand, so the manual
/// instruction stays visible and the script is only a best-effort convenience.
fn reply_success(s: std::net::TcpStream) {
    send_page(
        s,
        "200 OK",
        "<!doctype html><meta charset=utf-8><title>grist: login complete</title>\
<body style=\"font-family:sans-serif;max-width:32em;margin:3em auto\">\
<h1>Login complete</h1>\
<p>You can close this tab and return to the terminal.</p>\
<p id=m>This tab will try to close itself. If it stays open, close it manually.</p>\
<script>setTimeout(function(){try{window.close()}catch(e){}},1500)</script>",
    );
}

fn read_head(s: &mut std::net::TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while buf.len() < 8192 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8(buf).ok()
}

impl CallbackListener {
    /// Wait until `deadline` for exactly one valid callback. Requests for other paths or
    /// with another Host are answered and ignored; a `state` mismatch or an `error` aborts.
    pub fn wait(self, state: &str, deadline: Instant) -> Result<Callback, String> {
        loop {
            if Instant::now() >= deadline {
                return Err("timed out waiting for the browser callback".into());
            }
            let mut stream = match self.listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(e) => return Err(format!("callback listener: {e}")),
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(head) = read_head(&mut stream) else {
                continue;
            };
            let mut lines = head.split("\r\n");
            let mut first = lines.next().unwrap_or_default().split(' ');
            let (method, target) = (first.next(), first.next());
            let host = lines
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.trim().to_string());
            let Some(url) = target
                .filter(|_| method == Some("GET"))
                .and_then(|t| Url::parse(&format!("http://localhost{t}")).ok())
            else {
                reply(stream, "400 Bad Request", "bad request");
                continue;
            };
            if url.path() != self.path || host.as_deref() != Some(self.host_header.as_str()) {
                reply(stream, "404 Not Found", "not found");
                continue;
            }
            let q: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            if get("state") != Some(state) {
                reply(stream, "400 Bad Request", "state mismatch; login aborted");
                return Err("callback `state` mismatch; aborting".into());
            }
            if let Some(e) = get("error") {
                reply(stream, "400 Bad Request", "authorization failed");
                return Err(format!("authorization denied: {}", sanitize(e)));
            }
            let Some(code) = get("code").filter(|c| !c.is_empty()) else {
                reply(stream, "400 Bad Request", "missing code");
                return Err("callback carried no authorization code".into());
            };
            return Ok(Callback {
                code: Secret::new(code),
                iss: get("iss").map(String::from),
                stream,
            });
        }
    }
}

// ---------- token exchange and stored token ----------

/// Stored (as JSON) in the OS credential store under the OAuth-token account.
#[derive(Serialize, Deserialize)]
pub struct TokenBlob {
    pub access_token: String,
    /// Unix seconds; `None` when the server gave no lifetime.
    pub expires_at: Option<u64>,
    /// Issuer at login; must still equal the profile origin when used.
    pub issuer: String,
    pub scope: String,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl TokenBlob {
    pub fn expired(&self, at: u64) -> bool {
        self.expires_at.is_some_and(|e| at >= e)
    }
}

fn form_enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Stored (as JSON) under the refresh-token keyring account. Besides the secret it records the
/// issuer and client it was issued to; both must still match the profile before it is sent.
#[derive(Serialize, Deserialize)]
pub struct RefreshBlob {
    pub refresh_token: String,
    pub issuer: String,
    pub client_id: String,
}

pub struct Tokens {
    pub access: TokenBlob,
    /// Present when the server issued (or rotated) a refresh token.
    pub refresh: Option<Secret>,
}

#[derive(Debug)]
pub enum RefreshError {
    /// The server says the refresh token is no longer valid: only a new login helps.
    InvalidGrant,
    Other(String),
}

/// POST a form to the token endpoint. A client secret (confidential client) uses HTTP Basic;
/// without one the request is a public-client request (`none`), which the server may reject.
fn token_post(
    ep: &Endpoints,
    cfg: &OAuthConfig,
    client_secret: Option<&Secret>,
    mut form: url::form_urlencoded::Serializer<'_, String>,
) -> Result<(u16, serde_json::Value), String> {
    let method = if client_secret.is_some() {
        "client_secret_basic"
    } else {
        "none"
    };
    if ep
        .auth_methods
        .as_ref()
        .is_some_and(|m| !m.iter().any(|x| x == method))
    {
        return Err(format!(
            "token endpoint does not advertise client auth method `{method}`"
        ));
    }
    if client_secret.is_none() {
        form.append_pair("client_id", &cfg.client_id);
    }
    let mut b = ureq::http::Request::post(ep.token_endpoint.as_str())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json");
    if let Some(s) = client_secret {
        let cred = format!("{}:{}", form_enc(&cfg.client_id), form_enc(s.expose()));
        b = b.header("Authorization", format!("Basic {}", STANDARD.encode(cred)));
    }
    let req = b
        .body(form.finish().into_bytes())
        .map_err(|e| e.to_string())?;
    let (status, body) = http(req).map_err(|e| format!("token request: {e}"))?;
    Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
}

fn error_code(v: &serde_json::Value) -> String {
    sanitize(v.get("error").and_then(|x| x.as_str()).unwrap_or("unknown"))
}

fn parse_tokens(
    v: &serde_json::Value,
    ep: &Endpoints,
    cfg: &OAuthConfig,
    keep_refresh: bool,
) -> Result<Tokens, String> {
    let token = v
        .get("access_token")
        .and_then(|x| x.as_str())
        .filter(|t| !t.is_empty() && !t.chars().any(|c| c.is_control() || c.is_whitespace()))
        .ok_or("token response has no usable access_token")?;
    let bearer = v
        .get("token_type")
        .and_then(|x| x.as_str())
        .is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
    if !bearer {
        return Err("token response is not token_type=Bearer".into());
    }
    let expires_at = v
        .get("expires_in")
        .and_then(|x| x.as_u64())
        .map(|s| now().saturating_add(s));
    let scope = v
        .get("scope")
        .and_then(|x| x.as_str())
        .map_or_else(|| cfg.scope.clone(), sanitize);
    // Without the opt-in a refresh_token, if the server sends one anyway, is dropped.
    let refresh = v
        .get("refresh_token")
        .and_then(|x| x.as_str())
        .filter(|t| {
            keep_refresh && !t.is_empty() && !t.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .map(Secret::new);
    Ok(Tokens {
        access: TokenBlob {
            access_token: token.to_string(),
            expires_at,
            issuer: ep.issuer.clone(),
            scope,
        },
        refresh,
    })
}

pub fn exchange(
    ep: &Endpoints,
    cfg: &OAuthConfig,
    client_secret: Option<&Secret>,
    code: &Secret,
    verifier: &Secret,
) -> Result<Tokens, String> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "authorization_code")
        .append_pair("code", code.expose())
        .append_pair("redirect_uri", &cfg.redirect_uri)
        .append_pair("code_verifier", verifier.expose());
    let (status, v) = token_post(ep, cfg, client_secret, form)?;
    if status != 200 {
        return Err(format!(
            "token endpoint returned HTTP {status}: {}",
            error_code(&v)
        ));
    }
    parse_tokens(&v, ep, cfg, cfg.offline_access)
}

/// `grant_type=refresh_token`. No `scope` is sent, so the grant can never be widened. If the
/// response carries no new refresh token the caller keeps the old one.
pub fn refresh(
    ep: &Endpoints,
    cfg: &OAuthConfig,
    client_secret: Option<&Secret>,
    refresh_token: &Secret,
) -> Result<Tokens, RefreshError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", refresh_token.expose());
    let (status, v) = token_post(ep, cfg, client_secret, form).map_err(RefreshError::Other)?;
    if status != 200 {
        let code = error_code(&v);
        return Err(if code == "invalid_grant" {
            RefreshError::InvalidGrant
        } else {
            RefreshError::Other(format!("token endpoint returned HTTP {status}: {code}"))
        });
    }
    parse_tokens(&v, ep, cfg, true).map_err(RefreshError::Other)
}
