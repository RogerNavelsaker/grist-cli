//! The relay proper: authenticate a client, map its session to one upstream Grist MCP session,
//! authorize and forward JSON-RPC, filter `tools/list`, and map upstream failures to MCP errors.
//!
//! Session model: ONE UPSTREAM SESSION PER CLIENT SESSION. The relay mints its own random
//! `Mcp-Session-Id` for the client, bound to the token that created it; the upstream id never
//! leaves the relay. Pooling upstream sessions was rejected: Grist's MCP session carries
//! per-client protocol state (`initialize` capabilities, SSE streams), and isolating clients is
//! worth the extra `initialize` request per session (which is counted against the budget).
//! Clients speaking the stateless 2026-07-28 style (no `initialize`, no session header) are
//! forwarded statelessly.

use super::audit::Audit;
use super::budget::{Budget, Denied, Limits};
use super::http::{self, Req};
use super::tokens::{AuthError, Client, TokenStore};
use crate::credstore::Secret;
use crate::oauth;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;

/// JSON-RPC error codes used by the relay (all in the implementation-defined range).
pub const E_CREDENTIALS: i64 = -32001;
pub const E_UPSTREAM: i64 = -32002;
pub const E_TIMEOUT: i64 = -32003;
pub const E_DENIED: i64 = -32004;
pub const E_QUOTA: i64 = -32029;

const MAX_UPSTREAM_JSON: u64 = 32 << 20;
const MAX_SSE_LINE: u64 = 4 << 20;
const MAX_CATALOG_PAGES: usize = 10;
pub const MAX_SESSIONS_PER_CLIENT: usize = 16;

/// Methods a client may send. Anything else is answered locally (fail closed).
const REQUEST_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "completion/complete",
];

/// Supplies the Grist bearer for each upstream request (renews it when needed).
pub trait Creds: Sync {
    fn bearer(&self) -> Result<Secret, String>;
}

pub struct Config {
    pub allow_write: bool,
    pub limits: Limits,
    pub max_body: usize,
    pub session_idle: Duration,
    pub upstream_timeout: Duration,
    /// `host` or `host:port`, lowercase.
    pub allowed_hosts: Vec<String>,
    /// `scheme://host[:port]`, lowercase.
    pub allowed_origins: Vec<String>,
    pub catalog_ttl: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            allow_write: false,
            limits: Limits {
                hour: 600,
                day: 5000,
                month: 0,
            },
            max_body: 4 << 20,
            session_idle: Duration::from_secs(1800),
            upstream_timeout: Duration::from_secs(120),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            catalog_ttl: Duration::from_secs(300),
        }
    }
}

struct Session {
    owner: String,
    client: String,
    upstream: Option<String>,
    protocol: Option<String>,
    last: Instant,
    inflight: usize,
}

struct Catalog {
    at: Instant,
    /// tool name -> readOnlyHint == true
    tools: HashMap<String, bool>,
}

#[derive(Default)]
struct Stats {
    requests: AtomicU64,
    auth_failures: AtomicU64,
    tools_denied: AtomicU64,
    upstream_errors: AtomicU64,
    quota_rejections: AtomicU64,
    sessions_opened: AtomicU64,
}

enum UpErr {
    Quota(Denied),
    Creds,
    Timeout,
    Transport,
    SessionGone,
    Status(u16),
}

enum Target {
    /// Upstream session id and the client's protocol header.
    Session(String),
    Stateless,
}

pub struct Relay<'a> {
    pub cfg: Config,
    endpoint: Url,
    tokens: &'a TokenStore,
    creds: &'a dyn Creds,
    pub audit: &'a Audit,
    budget: Budget,
    sessions: Mutex<HashMap<String, Session>>,
    catalog: Mutex<Option<Catalog>>,
    stats: Stats,
    started: Instant,
    agent: ureq::Agent,
}

fn rpc_error(id: &Value, code: i64, msg: &str, data: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg, "data": data}})
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("system randomness");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn quota_text(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("exceeded monthly api limit") || l.contains("api limit") && l.contains("exceeded")
}

fn valid_protocol(p: &str) -> bool {
    !p.is_empty() && p.len() <= 16 && p.chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// Parse the data frames of a JSON or SSE body.
fn frames(ctype: &str, body: &str) -> Vec<Value> {
    if ctype.contains("event-stream") {
        let mut out = Vec::new();
        let mut data: Vec<&str> = Vec::new();
        for l in body.lines().chain(std::iter::once("")) {
            if l.is_empty() {
                if !data.is_empty() {
                    out.extend(serde_json::from_str(&data.join("\n")).ok());
                    data.clear();
                }
            } else if let Some(d) = l.strip_prefix("data:") {
                data.push(d.strip_prefix(' ').unwrap_or(d));
            }
        }
        out
    } else {
        serde_json::from_str(body).into_iter().collect()
    }
}

struct FrameCtx<'c> {
    client: &'c Client,
    list_id: Option<&'c Value>,
    bearer: &'c Secret,
}

impl<'a> Relay<'a> {
    pub fn new(
        cfg: Config,
        endpoint: Url,
        tokens: &'a TokenStore,
        creds: &'a dyn Creds,
        audit: &'a Audit,
    ) -> Self {
        let agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(cfg.upstream_timeout))
            .build()
            .into();
        Relay {
            budget: Budget::new(cfg.limits),
            cfg,
            endpoint,
            tokens,
            creds,
            audit,
            sessions: Mutex::new(HashMap::new()),
            catalog: Mutex::new(None),
            stats: Stats::default(),
            started: Instant::now(),
            agent,
        }
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---------- request validation ----------

    pub fn host_ok(&self, host: Option<&str>) -> bool {
        let Some(h) = host.map(str::to_ascii_lowercase) else {
            return false;
        };
        let bare = h
            .rsplit_once(':')
            .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()));
        self.cfg
            .allowed_hosts
            .iter()
            .any(|a| *a == h || bare.is_some_and(|(b, _)| b == a))
    }

    pub fn origin_ok(&self, origin: Option<&str>) -> bool {
        match origin {
            None => true,
            Some(o) => {
                let o = o.to_ascii_lowercase();
                self.cfg.allowed_origins.contains(&o)
            }
        }
    }

    /// Authorization decision for a tool: `Ok` or the reason it is filtered.
    fn tool_allowed(
        &self,
        c: &Client,
        name: &str,
        read_only: Option<bool>,
    ) -> Result<(), &'static str> {
        let ro = read_only.unwrap_or(false);
        if !ro && !self.cfg.allow_write {
            return Err("write tools are disabled on this server");
        }
        if !c.grant.permits(name, ro) {
            return Err("tool not covered by this token's grant");
        }
        Ok(())
    }

    // ---------- entry point ----------

    /// Handle one request and write exactly one response.
    pub fn handle(&self, req: &Req, peer: &str, out: &mut dyn Write) {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let _ = self.route(req, peer, out);
    }

    fn reply(&self, out: &mut dyn Write, status: u16, msg: &str) -> std::io::Result<()> {
        http::write_json(out, status, &[], &json!({"error": msg}))
    }

    fn route(&self, req: &Req, peer: &str, out: &mut dyn Write) -> std::io::Result<()> {
        if !self.host_ok(req.header("host")) {
            self.audit.event("rejected", None, &format!("host {peer}"));
            return self.reply(out, 403, "Host not allowed");
        }
        if !self.origin_ok(req.header("origin")) {
            self.audit
                .event("rejected", None, &format!("origin {peer}"));
            return self.reply(out, 403, "Origin not allowed");
        }
        let (path, query) = match req.target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.target.as_str(), None),
        };
        if query.is_some() {
            return self.reply(
                out,
                400,
                "query strings are not accepted (send the token in the Authorization header)",
            );
        }
        if path != "/mcp" && path != "/healthz" {
            return self.reply(out, 404, "not found");
        }
        let now = oauth::now();
        let presented = req
            .header("authorization")
            .and_then(|v| v.split_once(' '))
            .filter(|(s, _)| s.eq_ignore_ascii_case("bearer"))
            .map(|(_, t)| t.trim());
        let auth = self.tokens.authenticate(presented, now);
        if path == "/healthz" {
            return match (req.method.as_str(), auth) {
                ("GET", Ok(c)) => http::write_json(out, 200, &[], &self.health(Some(&c), now)),
                ("GET", Err(_)) => http::write_json(out, 200, &[], &self.health(None, now)),
                _ => self.reply(out, 405, "GET only"),
            };
        }
        let client = match auth {
            Ok(c) => c,
            Err(e) => {
                self.stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                let why = match e {
                    AuthError::Missing => "missing",
                    AuthError::Invalid => "invalid",
                    AuthError::Expired => "expired",
                };
                self.audit
                    .event("auth_failed", None, &format!("{why} {peer}"));
                return http::write_json(
                    out,
                    401,
                    &[("WWW-Authenticate", "Bearer".into())],
                    &json!({"error": "unauthorized"}),
                );
            }
        };
        match req.method.as_str() {
            "POST" => self.post(req, &client, out),
            "GET" => self.get(req, &client, out),
            "DELETE" => self.delete(req, &client, out),
            _ => http::write_json(
                out,
                405,
                &[("Allow", "GET, POST, DELETE".into())],
                &json!({"error": "method not allowed"}),
            ),
        }
    }

    pub fn health(&self, c: Option<&Client>, now: u64) -> Value {
        let mut v = json!({"status": "ok"});
        if let Some(c) = c {
            let s = &self.stats;
            let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
            v["client"] = json!(c.name);
            v["uptime_seconds"] = json!(self.started.elapsed().as_secs());
            v["read_only"] = json!(!self.cfg.allow_write);
            v["sessions"] = json!(self.sessions().len());
            v["counters"] = json!({
                "requests": n(&s.requests), "auth_failures": n(&s.auth_failures),
                "tools_denied": n(&s.tools_denied), "upstream_errors": n(&s.upstream_errors),
                "quota_rejections": n(&s.quota_rejections), "sessions_opened": n(&s.sessions_opened)});
            v["budget"] = self.budget.status(&c.name, now);
        }
        v
    }

    // ---------- sessions ----------

    /// The client's session for the request, or the HTTP error to send.
    fn session_target(
        &self,
        req: &Req,
        client: &Client,
    ) -> Result<(Target, Option<String>), (u16, &'static str)> {
        let protocol = req.header("mcp-protocol-version").map(str::to_string);
        if protocol.as_deref().is_some_and(|p| !valid_protocol(p)) {
            return Err((400, "invalid MCP-Protocol-Version"));
        }
        match req.header("mcp-session-id") {
            Some(sid) => {
                let mut s = self.sessions();
                // A session id from another client behaves exactly like an unknown one.
                let Some(sess) = s.get_mut(sid).filter(|x| x.owner == client.fingerprint) else {
                    return Err((404, "unknown or expired session; send initialize"));
                };
                sess.last = Instant::now();
                if protocol.is_some() {
                    sess.protocol.clone_from(&protocol);
                }
                let t = sess
                    .upstream
                    .clone()
                    .map_or(Target::Stateless, Target::Session);
                Ok((t, Some(sid.to_string())))
            }
            None if protocol.as_deref().is_some_and(|p| p >= "2026-07-28") => {
                Ok((Target::Stateless, None))
            }
            None => Err((400, "Mcp-Session-Id header required")),
        }
    }

    fn post(&self, req: &Req, client: &Client, out: &mut dyn Write) -> std::io::Result<()> {
        let ctype = req
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ctype.starts_with("application/json") {
            return self.reply(out, 415, "Content-Type must be application/json");
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&req.body) else {
            return http::write_json(
                out,
                400,
                &[],
                &rpc_error(&Value::Null, -32700, "Parse error", Value::Null),
            );
        };
        if !msg.is_object() {
            return http::write_json(
                out,
                400,
                &[],
                &rpc_error(
                    &Value::Null,
                    -32600,
                    "batches are not supported by the relay; send one message per POST",
                    Value::Null,
                ),
            );
        }
        let method = msg.get("method").and_then(Value::as_str);
        let id = msg.get("id").cloned();
        let rid = id.clone().unwrap_or(Value::Null);
        let is_response =
            method.is_none() && (msg.get("result").is_some() || msg.get("error").is_some());
        let method = match (method, is_response) {
            (Some(m), _) => m,
            (None, true) => "",
            (None, false) => {
                return http::write_json(
                    out,
                    400,
                    &[],
                    &rpc_error(&rid, -32600, "Invalid Request", Value::Null),
                )
            }
        };
        let notification = !method.is_empty() && id.is_none();
        if !method.is_empty() && !notification && !REQUEST_METHODS.contains(&method) {
            return http::write_json(
                out,
                200,
                &[],
                &rpc_error(&rid, -32601, "Method not found", Value::Null),
            );
        }
        if notification && !method.starts_with("notifications/") {
            return self.reply(out, 400, "unsupported notification");
        }
        let t0 = Instant::now();
        if method == "initialize" {
            return self.initialize(req, client, &rid, out);
        }
        let (target, sid) = match self.session_target(req, client) {
            Ok(t) => t,
            Err((status, m)) => {
                return http::write_json(
                    out,
                    status,
                    &[],
                    &rpc_error(
                        &rid,
                        if status == 404 { -32001 } else { -32600 },
                        m,
                        Value::Null,
                    ),
                )
            }
        };
        let _guard = sid.as_deref().map(|s| Inflight::new(self, s));
        let protocol = req.header("mcp-protocol-version");

        let mut tool_name = None;
        if method == "tools/call" {
            let Some(name) = msg.pointer("/params/name").and_then(Value::as_str) else {
                return http::write_json(
                    out,
                    200,
                    &[],
                    &rpc_error(&rid, -32602, "tools/call needs params.name", Value::Null),
                );
            };
            if let Err(e) = self.ensure_catalog(client, &target, protocol) {
                return self.up_error(out, &rid, e, client);
            }
            let ro = self.lookup(name);
            if let Err(reason) = self.tool_allowed(client, name, ro) {
                self.stats.tools_denied.fetch_add(1, Ordering::Relaxed);
                self.audit.tool_call(&client.name, name, "denied", 0);
                return http::write_json(
                    out,
                    200,
                    &[],
                    &rpc_error(
                        &rid,
                        E_DENIED,
                        &format!("tool `{name}` is not permitted: {reason}"),
                        json!({"kind": "tool_denied"}),
                    ),
                );
            }
            tool_name = Some(name.to_string());
        }
        // `notifications/cancelled` only releases upstream work: never charged to the budget.
        let charged = method != "notifications/cancelled";
        let (resp, bearer) = match self.forward(
            client,
            &target,
            protocol,
            req,
            "POST",
            Some(&req.body),
            charged,
        ) {
            Ok(r) => r,
            Err(e) => {
                if matches!(e, UpErr::SessionGone) {
                    if let Some(s) = &sid {
                        self.sessions().remove(s);
                    }
                }
                let r = self.up_error(out, &rid, e, client);
                if let Some(n) = &tool_name {
                    self.audit
                        .tool_call(&client.name, n, "error", t0.elapsed().as_millis());
                }
                return r;
            }
        };
        if notification || is_response || resp.status().as_u16() == 202 {
            return http::write_response(out, 202, &[], b"");
        }
        let fc = FrameCtx {
            client,
            list_id: (method == "tools/list").then_some(&rid),
            bearer: &bearer,
        };
        let ok = self.relay_body(out, resp, &fc, &[]);
        if let Some(n) = &tool_name {
            self.audit.tool_call(
                &client.name,
                n,
                if ok { "ok" } else { "stream_error" },
                t0.elapsed().as_millis(),
            );
        }
        Ok(())
    }

    fn initialize(
        &self,
        req: &Req,
        client: &Client,
        rid: &Value,
        out: &mut dyn Write,
    ) -> std::io::Result<()> {
        let protocol = req.header("mcp-protocol-version");
        if protocol.is_some_and(|p| !valid_protocol(p)) {
            return self.reply(out, 400, "invalid MCP-Protocol-Version");
        }
        {
            let s = self.sessions();
            if s.values().filter(|x| x.owner == client.fingerprint).count()
                >= MAX_SESSIONS_PER_CLIENT
            {
                drop(s);
                return http::write_json(out, 429, &[("Retry-After", "30".into())], &rpc_error(rid, E_QUOTA, "too many open sessions for this client; DELETE old ones or wait for the idle timeout", json!({"kind": "sessions"})));
            }
        }
        let (resp, bearer) = match self.forward(
            client,
            &Target::Stateless,
            protocol,
            req,
            "POST",
            Some(&req.body),
            true,
        ) {
            Ok(r) => r,
            Err(e) => return self.up_error(out, rid, e, client),
        };
        let upstream = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let sid = random_hex(16);
        self.sessions().insert(
            sid.clone(),
            Session {
                owner: client.fingerprint.clone(),
                client: client.name.clone(),
                upstream,
                protocol: protocol.map(str::to_string),
                last: Instant::now(),
                inflight: 0,
            },
        );
        self.stats.sessions_opened.fetch_add(1, Ordering::Relaxed);
        self.audit.event("session_open", Some(&client.name), "");
        let fc = FrameCtx {
            client,
            list_id: None,
            bearer: &bearer,
        };
        self.relay_body(out, resp, &fc, &[("Mcp-Session-Id", sid)]);
        Ok(())
    }

    fn get(&self, req: &Req, client: &Client, out: &mut dyn Write) -> std::io::Result<()> {
        if !req
            .header("accept")
            .unwrap_or("")
            .contains("text/event-stream")
        {
            return self.reply(out, 406, "GET needs Accept: text/event-stream");
        }
        let (target, sid) = match self.session_target(req, client) {
            Ok((Target::Session(u), s)) => (Target::Session(u), s),
            Ok(_) => {
                return http::write_json(
                    out,
                    405,
                    &[("Allow", "POST, DELETE".into())],
                    &json!({"error": "no server stream without a session"}),
                )
            }
            Err((status, m)) => return self.reply(out, status, m),
        };
        let _guard = sid.as_deref().map(|s| Inflight::new(self, s));
        let (resp, bearer) = match self.forward(
            client,
            &target,
            req.header("mcp-protocol-version"),
            req,
            "GET",
            None,
            true,
        ) {
            Ok(r) => r,
            Err(UpErr::Status(405)) => {
                return http::write_json(
                    out,
                    405,
                    &[("Allow", "POST, DELETE".into())],
                    &json!({"error": "upstream offers no server stream"}),
                )
            }
            Err(e) => return self.up_error(out, &Value::Null, e, client),
        };
        let fc = FrameCtx {
            client,
            list_id: None,
            bearer: &bearer,
        };
        self.relay_body(out, resp, &fc, &[]);
        Ok(())
    }

    fn delete(&self, req: &Req, client: &Client, out: &mut dyn Write) -> std::io::Result<()> {
        let Some(sid) = req.header("mcp-session-id") else {
            return self.reply(out, 400, "Mcp-Session-Id header required");
        };
        let removed = {
            let mut s = self.sessions();
            if s.get(sid).is_some_and(|x| x.owner == client.fingerprint) {
                s.remove(sid)
            } else {
                None
            }
        };
        match removed {
            None => self.reply(out, 404, "unknown or expired session"),
            Some(sess) => {
                self.close_upstream(&sess);
                self.audit
                    .event("session_close", Some(&client.name), "deleted");
                http::write_response(out, 204, &[], b"")
            }
        }
    }

    // ---------- upstream ----------

    fn up_headers(
        &self,
        mut r: ureq::http::request::Builder,
        bearer: &Secret,
        target: &Target,
        protocol: Option<&str>,
    ) -> ureq::http::request::Builder {
        r = r.header("Authorization", format!("Bearer {}", bearer.expose()));
        if let Target::Session(s) = target {
            r = r.header("Mcp-Session-Id", s);
        }
        if let Some(p) = protocol {
            r = r.header("MCP-Protocol-Version", p);
        }
        r
    }

    /// Send one request upstream and classify failures. Success is a 2xx response.
    #[allow(clippy::too_many_arguments)]
    fn forward(
        &self,
        client: &Client,
        target: &Target,
        protocol: Option<&str>,
        req: &Req,
        method: &str,
        body: Option<&[u8]>,
        charged: bool,
    ) -> Result<(ureq::http::Response<ureq::Body>, Secret), UpErr> {
        if charged {
            let known = self.tokens.active_clients(oauth::now());
            if let Err(d) = self.budget.acquire(&client.name, &known, oauth::now()) {
                return Err(UpErr::Quota(d));
            }
        }
        let bearer = self.creds.bearer().map_err(|e| {
            let _ = e;
            self.audit.event(
                "credentials_error",
                Some(&client.name),
                "credential unavailable",
            );
            UpErr::Creds
        })?;
        let mut r = ureq::http::Request::builder()
            .method(method)
            .uri(self.endpoint.as_str())
            .header("Accept", "application/json, text/event-stream");
        r = self.up_headers(r, &bearer, target, protocol);
        if body.is_some() {
            r = r.header("Content-Type", "application/json");
        }
        for h in ["mcp-method", "mcp-name", "last-event-id"] {
            if let Some(v) = req.header(h) {
                if method == "POST" && h == "last-event-id" {
                    continue;
                }
                r = r.header(h, v);
            }
        }
        let built = r
            .body(body.map(<[u8]>::to_vec).unwrap_or_default())
            .map_err(|_| UpErr::Transport)?;
        let resp = self.agent.run(built).map_err(|e| {
            let timeout = matches!(e, ureq::Error::Timeout(_));
            self.audit.event(
                "upstream_error",
                Some(&client.name),
                if timeout { "timeout" } else { "transport" },
            );
            if timeout {
                UpErr::Timeout
            } else {
                UpErr::Transport
            }
        })?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok((resp, bearer));
        }
        let retry = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let mut text = String::new();
        let _ = resp
            .into_body()
            .into_reader()
            .take(4096)
            .read_to_string(&mut text);
        let now = oauth::now();
        let monthly = quota_text(&text);
        match status {
            429 => {
                self.budget.upstream_limited(now, retry, monthly);
                Err(UpErr::Quota(Denied {
                    retry_after: retry.unwrap_or(if monthly {
                        super::budget::QUOTA_BLOCK
                    } else {
                        super::budget::THROTTLE_BLOCK
                    }),
                    scope: if monthly {
                        "upstream-quota"
                    } else {
                        "upstream-429"
                    },
                }))
            }
            _ if monthly => {
                self.budget.upstream_limited(now, retry, true);
                Err(UpErr::Quota(Denied {
                    retry_after: retry.unwrap_or(super::budget::QUOTA_BLOCK),
                    scope: "upstream-quota",
                }))
            }
            401 => Err(UpErr::Creds),
            404 if matches!(target, Target::Session(_)) => Err(UpErr::SessionGone),
            s => Err(UpErr::Status(s)),
        }
    }

    fn up_error(
        &self,
        out: &mut dyn Write,
        id: &Value,
        e: UpErr,
        client: &Client,
    ) -> std::io::Result<()> {
        let (status, code, msg, data, retry): (u16, i64, String, Value, Option<u64>) = match e {
            UpErr::Quota(d) => {
                self.stats.quota_rejections.fetch_add(1, Ordering::Relaxed);
                self.audit.event("quota_rejected", Some(&client.name), d.scope);
                let upstream = d.scope.starts_with("upstream");
                (
                    429,
                    E_QUOTA,
                    if d.scope == "upstream-quota" {
                        "Grist reports the API quota for this site is exhausted; no request was sent".to_string()
                    } else if upstream {
                        "Grist is rate limiting this server; retry later".to_string()
                    } else {
                        format!("relay request budget ({}) exhausted for this client; retry later", d.scope)
                    },
                    json!({"kind": "quota", "scope": d.scope, "retryAfterSeconds": d.retry_after}),
                    Some(d.retry_after),
                )
            }
            UpErr::Creds => (502, E_CREDENTIALS, "the relay's Grist credential is unavailable or was rejected; the operator must run `grist auth login`".into(), json!({"kind": "credentials"}), None),
            UpErr::Timeout => (504, E_TIMEOUT, "Grist did not answer in time".into(), json!({"kind": "timeout"}), None),
            UpErr::Transport => (502, E_UPSTREAM, "cannot reach Grist".into(), json!({"kind": "transport"}), None),
            UpErr::SessionGone => (404, E_UPSTREAM, "the upstream session expired; send initialize again".into(), json!({"kind": "session"}), None),
            UpErr::Status(s) => (502, E_UPSTREAM, format!("Grist answered HTTP {s}"), json!({"kind": "status", "status": s}), None),
        };
        if !matches!(code, E_QUOTA) {
            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        }
        let h: Vec<(&str, String)> = retry
            .map(|r| ("Retry-After", r.to_string()))
            .into_iter()
            .collect();
        http::write_json(out, status, &h, &rpc_error(id, code, &msg, data))
    }

    fn close_upstream(&self, s: &Session) {
        let Some(u) = &s.upstream else { return };
        let Ok(bearer) = self.creds.bearer() else {
            return;
        };
        let mut r = ureq::http::Request::builder()
            .method("DELETE")
            .uri(self.endpoint.as_str());
        r = self.up_headers(
            r,
            &bearer,
            &Target::Session(u.clone()),
            s.protocol.as_deref(),
        );
        if let Ok(r) = r.body(Vec::new()) {
            let _ = self.agent.run(r); // best effort; Grist may answer 405
        }
    }

    // ---------- response relaying ----------

    fn lookup(&self, name: &str) -> Option<bool> {
        self.catalog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|c| c.tools.get(name).copied())
    }

    fn catalog_fresh(&self) -> bool {
        self.catalog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|c| c.at.elapsed() < self.cfg.catalog_ttl)
    }

    fn remember(&self, tools: &[Value]) {
        let mut g = self.catalog.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref()
            .is_none_or(|c| c.at.elapsed() >= self.cfg.catalog_ttl)
        {
            *g = Some(Catalog {
                at: Instant::now(),
                tools: HashMap::new(),
            });
        }
        if let Some(c) = g.as_mut() {
            for t in tools {
                if let Some(n) = t.get("name").and_then(Value::as_str) {
                    let ro = t.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true));
                    c.tools.insert(n.to_string(), ro);
                }
            }
        }
    }

    /// Make sure the upstream tool annotations are known (a tool not in a fresh catalog is
    /// treated as a write tool).
    fn ensure_catalog(
        &self,
        client: &Client,
        target: &Target,
        protocol: Option<&str>,
    ) -> Result<(), UpErr> {
        if self.catalog_fresh() || matches!(target, Target::Stateless) {
            return Ok(());
        }
        let dummy = Req {
            method: "POST".into(),
            target: "/mcp".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let mut cursor: Option<String> = None;
        for page in 0..MAX_CATALOG_PAGES {
            let mut msg = json!({"jsonrpc": "2.0", "id": format!("relay-catalog-{page}"), "method": "tools/list"});
            if let Some(c) = &cursor {
                msg["params"] = json!({"cursor": c});
            }
            let (resp, _) = self.forward(
                client,
                target,
                protocol,
                &dummy,
                "POST",
                Some(msg.to_string().as_bytes()),
                true,
            )?;
            let ctype = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let mut text = String::new();
            resp.into_body()
                .into_reader()
                .take(MAX_UPSTREAM_JSON)
                .read_to_string(&mut text)
                .map_err(|_| UpErr::Transport)?;
            let found = frames(&ctype, &text)
                .into_iter()
                .find(|f| f.pointer("/result/tools").is_some())
                .ok_or(UpErr::Transport)?;
            if let Some(t) = found.pointer("/result/tools").and_then(Value::as_array) {
                self.remember(t);
            }
            cursor = found
                .pointer("/result/nextCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if cursor.is_none() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn transform(&self, v: &mut Value, fc: &FrameCtx) {
        let is_list = fc.list_id.is_some_and(|i| v.get("id") == Some(i));
        if is_list {
            if let Some(tools) = v
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .cloned()
            {
                self.remember(&tools);
                let kept: Vec<Value> = tools
                    .into_iter()
                    .filter(|t| {
                        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                        let ro = t.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true));
                        self.tool_allowed(fc.client, name, Some(ro)).is_ok()
                    })
                    .collect();
                v["result"]["tools"] = Value::Array(kept);
            }
        }
        let texts = v
            .pointer("/result/content")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .chain(v.pointer("/error/message").and_then(Value::as_str))
            .any(quota_text);
        if texts {
            self.budget.upstream_limited(oauth::now(), None, true);
            self.audit
                .event("quota_reported", Some(&fc.client.name), "upstream");
        }
    }

    fn render(&self, v: &mut Value, fc: &FrameCtx) -> String {
        self.transform(v, fc);
        fc.bearer.redact(&v.to_string())
    }

    /// Relay a 2xx upstream response (JSON or SSE). Returns false when the stream broke.
    fn relay_body(
        &self,
        out: &mut dyn Write,
        resp: ureq::http::Response<ureq::Body>,
        fc: &FrameCtx,
        extra: &[(&str, String)],
    ) -> bool {
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut head: Vec<(&str, String)> = extra.to_vec();
        if ctype.contains("event-stream") {
            head.push(("Content-Type", "text/event-stream".into()));
            head.push(("X-Accel-Buffering", "no".into()));
            if http::write_head(out, 200, &head, None)
                .and_then(|()| out.flush())
                .is_err()
            {
                return false;
            }
            let mut rd = std::io::BufReader::new(resp.into_body().into_reader());
            return self.relay_sse(&mut rd, out, fc);
        }
        if !ctype.contains("json") {
            self.audit
                .event("upstream_error", Some(&fc.client.name), "bad content-type");
            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            let _ = http::write_json(
                out,
                502,
                &[],
                &rpc_error(
                    &Value::Null,
                    E_UPSTREAM,
                    "unsupported response from Grist",
                    json!({"kind": "content-type"}),
                ),
            );
            return false;
        }
        let mut text = String::new();
        if resp
            .into_body()
            .into_reader()
            .take(MAX_UPSTREAM_JSON)
            .read_to_string(&mut text)
            .is_err()
        {
            let _ = http::write_json(
                out,
                502,
                &[],
                &rpc_error(
                    &Value::Null,
                    E_UPSTREAM,
                    "broken response from Grist",
                    json!({"kind": "body"}),
                ),
            );
            return false;
        }
        let body = match serde_json::from_str::<Value>(&text) {
            Ok(mut v) => self.render(&mut v, fc),
            Err(_) => {
                let _ = http::write_json(
                    out,
                    502,
                    &[],
                    &rpc_error(
                        &Value::Null,
                        E_UPSTREAM,
                        "non-JSON response from Grist",
                        json!({"kind": "body"}),
                    ),
                );
                return false;
            }
        };
        head.push(("Content-Type", "application/json".into()));
        http::write_response(out, 200, &head, body.as_bytes()).is_ok()
    }

    fn relay_sse(&self, rd: &mut dyn BufRead, out: &mut dyn Write, fc: &FrameCtx) -> bool {
        #[derive(Default)]
        struct Ev {
            id: Option<String>,
            event: Option<String>,
            retry: Option<String>,
            data: Vec<String>,
        }
        let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
        let dispatch = |ev: &mut Ev, out: &mut dyn Write| -> std::io::Result<()> {
            let e = std::mem::take(ev);
            if e.data.is_empty() && e.id.is_none() {
                return Ok(());
            }
            let mut s = String::new();
            if let Some(i) = &e.id {
                s.push_str(&format!("id: {}\n", clean(i)));
            }
            if let Some(i) = &e.event {
                s.push_str(&format!("event: {}\n", clean(i)));
            }
            if let Some(i) = &e.retry {
                s.push_str(&format!("retry: {}\n", clean(i)));
            }
            if !e.data.is_empty() {
                let raw = e.data.join("\n");
                let payload = match serde_json::from_str::<Value>(&raw) {
                    Ok(mut v) => self.render(&mut v, fc),
                    Err(_) => fc.bearer.redact(&raw.replace('\n', " ")),
                };
                s.push_str(&format!("data: {payload}\n"));
            }
            s.push('\n');
            out.write_all(s.as_bytes())?;
            out.flush()
        };
        let mut ev = Ev::default();
        let mut line = String::new();
        loop {
            line.clear();
            match (&mut *rd).take(MAX_SSE_LINE).read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
            let l = line.trim_end_matches(['\r', '\n']);
            let r = if l.is_empty() {
                dispatch(&mut ev, out)
            } else if l.starts_with(':') {
                out.write_all(b": keep-alive\n\n")
                    .and_then(|()| out.flush())
            } else {
                let (f, v) = l.split_once(':').unwrap_or((l, ""));
                let v = v.strip_prefix(' ').unwrap_or(v).to_string();
                match f {
                    "data" => ev.data.push(v),
                    "id" => ev.id = Some(v),
                    "event" => ev.event = Some(v),
                    "retry" => ev.retry = Some(v),
                    _ => {}
                }
                Ok(())
            };
            if r.is_err() {
                return false; // client went away: dropping the upstream body cancels the request
            }
        }
        dispatch(&mut ev, out).is_ok()
    }

    // ---------- housekeeping ----------

    /// Close sessions idle longer than the configured timeout; returns how many.
    pub fn reap(&self) -> usize {
        let expired: Vec<Session> = {
            let mut s = self.sessions();
            let ids: Vec<String> = s
                .iter()
                .filter(|(_, x)| x.inflight == 0 && x.last.elapsed() >= self.cfg.session_idle)
                .map(|(k, _)| k.clone())
                .collect();
            ids.iter().filter_map(|k| s.remove(k)).collect()
        };
        for s in &expired {
            self.close_upstream(s);
            self.audit.event("session_close", Some(&s.client), "idle");
        }
        expired.len()
    }

    /// Close every session (graceful shutdown).
    pub fn close_all(&self) {
        let all: Vec<Session> = self.sessions().drain().map(|(_, v)| v).collect();
        for s in &all {
            self.close_upstream(s);
            self.audit
                .event("session_close", Some(&s.client), "shutdown");
        }
        self.tokens.flush_last_used();
    }

    pub fn session_count(&self) -> usize {
        self.sessions().len()
    }
}

/// Keeps a session from being reaped while a request or stream is in flight.
struct Inflight<'r, 'a> {
    relay: &'r Relay<'a>,
    sid: String,
}

impl<'r, 'a> Inflight<'r, 'a> {
    fn new(relay: &'r Relay<'a>, sid: &str) -> Self {
        if let Some(s) = relay.sessions().get_mut(sid) {
            s.inflight += 1;
        }
        Inflight {
            relay,
            sid: sid.to_string(),
        }
    }
}

impl Drop for Inflight<'_, '_> {
    fn drop(&mut self) {
        if let Some(s) = self.relay.sessions().get_mut(&self.sid) {
            s.inflight = s.inflight.saturating_sub(1);
            s.last = Instant::now();
        }
    }
}
