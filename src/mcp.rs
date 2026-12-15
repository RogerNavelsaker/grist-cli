//! stdio <-> MCP Streamable HTTP bridge (spec 2025-06-18 transport). stdin carries one
//! JSON-RPC message per line; stdout carries only JSON-RPC frames, one per line; all
//! diagnostics go to the `err` writer. The bearer is sent only to the single endpoint URL:
//! redirects are never followed, so it cannot leave that origin.
//!
//! Known limits: requests are forwarded sequentially (one in flight), no standalone GET
//! stream for server-initiated messages, and no SSE resumption (`Last-Event-ID`).

use crate::credstore::Secret;
use crate::transport;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use url::Url;

/// Newest protocol revision offered in `initialize` is the client's choice; this is only the
/// fallback sent in `MCP-Protocol-Version` if the server's reply carries none.
const DEFAULT_PROTOCOL: &str = "2025-03-26";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// stdin closed.
    Eof,
    /// Server rejected the token (HTTP 401); credentials must be refreshed by the user.
    Unauthorized,
    /// stdout or another local channel failed.
    Io,
}

pub struct Bridge<'a> {
    pub endpoint: &'a Url,
    /// Supplies the bearer for each request (renewing it when near expiry). Called before a
    /// request is sent; a request is never re-sent with a new token.
    pub token: &'a dyn Fn() -> Result<Secret, String>,
}

fn rpc_error(id: &Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
}

/// Ids of the requests (messages with `method` and `id`) in a single message or batch.
fn request_ids(v: &Value) -> Vec<Value> {
    let one = |m: &Value| {
        (m.get("method").is_some())
            .then(|| m.get("id").cloned())
            .flatten()
    };
    match v {
        Value::Array(a) => a.iter().filter_map(one).collect(),
        m => one(m).into_iter().collect(),
    }
}

fn is_initialize(v: &Value) -> bool {
    v.get("method").and_then(Value::as_str) == Some("initialize")
}

fn parse_frame(payload: &str, err: &mut dyn Write) -> Option<Value> {
    match serde_json::from_str::<Value>(payload) {
        Ok(v) => Some(v),
        Err(e) => {
            let _ = writeln!(err, "error: server sent a non-JSON frame: {e}");
            None
        }
    }
}

fn emit(out: &mut dyn Write, v: &Value) -> Result<(), ()> {
    let mut line = serde_json::to_vec(v).map_err(|_| ())?;
    line.push(b'\n');
    out.write_all(&line)
        .and_then(|()| out.flush())
        .map_err(|_| ())
}

/// Incremental server-sent-events parser: yields the `data` payload of each event.
#[derive(Default)]
struct Sse {
    data: Vec<String>,
}

impl Sse {
    fn line(&mut self, line: &str) -> Option<String> {
        if line.is_empty() {
            let d = std::mem::take(&mut self.data);
            return (!d.is_empty()).then(|| d.join("\n"));
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        if field == "data" {
            self.data
                .push(value.strip_prefix(' ').unwrap_or(value).to_string());
        }
        None
    }
}

impl Bridge<'_> {
    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into()
    }

    /// Run until stdin ends. `redact` removes secrets from diagnostics.
    pub fn run(
        &self,
        stdin: &mut dyn BufRead,
        out: &mut dyn Write,
        err: &mut dyn Write,
        redact: &dyn Fn(&str) -> String,
    ) -> Outcome {
        if self.endpoint.scheme() != "https" && !transport::is_loopback(self.endpoint) {
            let _ = writeln!(
                err,
                "error: refusing to send credentials over plain http to a non-loopback host"
            );
            return Outcome::Io;
        }
        let agent = Self::agent();
        let mut session: Option<String> = None;
        let mut protocol: Option<String> = None;
        let mut line = String::new();
        loop {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    let _ = writeln!(err, "error: reading stdin: {e}");
                    return Outcome::Io;
                }
            }
            let text = line.trim();
            if text.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(text) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(err, "error: stdin line is not JSON: {e}");
                    if emit(out, &rpc_error(&Value::Null, -32700, "Parse error")).is_err() {
                        return Outcome::Io;
                    }
                    continue;
                }
            };
            let ids = request_ids(&msg);
            let fail_all = |out: &mut dyn Write, code: i64, m: &str| -> Result<(), ()> {
                ids.iter()
                    .try_for_each(|id| emit(out, &rpc_error(id, code, m)))
            };
            let bearer = match (self.token)() {
                Ok(t) => t,
                Err(e) => {
                    let _ = writeln!(err, "error: {}", redact(&e));
                    if fail_all(out, -32001, "login required").is_err() {
                        return Outcome::Io;
                    }
                    continue;
                }
            };
            let redact = |t: &str| bearer.redact(&redact(t));
            let mut req = ureq::http::Request::builder()
                .method("POST")
                .uri(self.endpoint.as_str())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", format!("Bearer {}", bearer.expose()));
            if let Some(s) = &session {
                req = req.header("Mcp-Session-Id", s);
            }
            if let Some(p) = &protocol {
                req = req.header("MCP-Protocol-Version", p);
            }
            let req = match req.body(text.as_bytes().to_vec()) {
                Ok(r) => r,
                Err(e) => {
                    let _ = writeln!(err, "error: cannot build request: {e}");
                    return Outcome::Io;
                }
            };
            let resp = match agent.run(req) {
                Ok(r) => r,
                Err(e) => {
                    let _ = writeln!(
                        err,
                        "error: {}",
                        redact(&format!("POST {}: {e}", self.endpoint))
                    );
                    if fail_all(out, -32000, "transport error").is_err() {
                        return Outcome::Io;
                    }
                    continue;
                }
            };
            let status = resp.status().as_u16();
            if status == 401 {
                let _ = writeln!(err, "error: HTTP 401 from MCP endpoint; the OAuth token was rejected; run `grist auth login` for this profile");
                let _ = fail_all(out, -32001, "unauthorized");
                return Outcome::Unauthorized;
            }
            if !(200..300).contains(&status) {
                let (code, m) = if status == 404 && session.is_some() {
                    session = None;
                    (-32001, "session expired; re-initialize".to_string())
                } else {
                    (-32000, format!("HTTP {status} from MCP endpoint"))
                };
                let _ = writeln!(err, "error: {m}");
                if fail_all(out, code, &m).is_err() {
                    return Outcome::Io;
                }
                continue;
            }
            if let Some(s) = resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .filter(|_| is_initialize(&msg))
            {
                session = Some(s.to_string());
            }
            let ctype = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if status == 202
                || ids.is_empty() && !ctype.contains("json") && !ctype.contains("event-stream")
            {
                continue;
            }
            let mut frames: Vec<Value> = Vec::new();
            let body = resp.into_body();
            let mut reader = std::io::BufReader::new(body.into_reader());
            let mut ok = true;
            let mut emit_after = false;
            if ctype.contains("text/event-stream") {
                let mut sse = Sse::default();
                let mut l = String::new();
                loop {
                    l.clear();
                    match reader.read_line(&mut l) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) => {
                            ok = false;
                            let _ = writeln!(err, "error: reading event stream: {e}");
                            break;
                        }
                    }
                    if let Some(p) = sse.line(l.trim_end_matches(['\r', '\n'])) {
                        // stream each event out immediately
                        if let Some(v) = parse_frame(&p, err) {
                            if emit(out, &v).is_err() {
                                return Outcome::Io;
                            }
                            frames.push(v);
                        }
                    }
                }
                // Stream ended mid-event: flush a trailing event without a blank line.
                if let Some(v) = sse.line("").and_then(|p| parse_frame(&p, err)) {
                    if emit(out, &v).is_err() {
                        return Outcome::Io;
                    }
                    frames.push(v);
                }
            } else if ctype.contains("json") {
                let mut buf = String::new();
                match std::io::Read::read_to_string(&mut reader, &mut buf) {
                    Ok(_) => {
                        if let Some(v) = parse_frame(&buf, err) {
                            // emitted after the loop below
                            frames.push(v);
                            emit_after = true;
                        }
                    }
                    Err(e) => {
                        ok = false;
                        let _ = writeln!(err, "error: reading response: {e}");
                    }
                }
            } else {
                ok = false;
                let _ = writeln!(err, "error: unsupported response content-type `{ctype}`");
            }
            if emit_after {
                for v in &frames {
                    if emit(out, v).is_err() {
                        return Outcome::Io;
                    }
                }
            }
            if is_initialize(&msg) {
                protocol = Some(
                    frames
                        .iter()
                        .find_map(|f| f.pointer("/result/protocolVersion").and_then(Value::as_str))
                        .unwrap_or(DEFAULT_PROTOCOL)
                        .to_string(),
                );
            }
            if !ok && fail_all(out, -32000, "bad response from MCP endpoint").is_err() {
                return Outcome::Io;
            }
        }
        if let (Some(s), Ok(bearer)) = (&session, (self.token)()) {
            let mut d = ureq::http::Request::builder()
                .method("DELETE")
                .uri(self.endpoint.as_str())
                .header("Authorization", format!("Bearer {}", bearer.expose()))
                .header("Mcp-Session-Id", s);
            if let Some(p) = &protocol {
                d = d.header("MCP-Protocol-Version", p);
            }
            if let Ok(d) = d.body(Vec::new()) {
                let _ = agent.run(d); // best effort; servers may answer 405
            }
        }
        Outcome::Eof
    }
}
