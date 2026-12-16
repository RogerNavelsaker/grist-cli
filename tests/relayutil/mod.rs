//! Mock Grist MCP server (loopback, streaming-capable) and relay harness for the relay tests.
#![allow(dead_code)]

use grist_cli::credstore::Secret;
use grist_cli::relay::audit::Audit;
use grist_cli::relay::core::Config;
use grist_cli::relay::http::{self, read_request, Req};
use grist_cli::relay::serve::{self, ServeConfig};
use grist_cli::relay::tokens::{Grant, TokenStore};
use serde_json::{json, Value};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const UP_TOKEN: &str = "UPSTREAM-TOKEN-9c1f";

#[derive(Clone, Debug)]
pub struct Rec {
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

impl Rec {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    }
    pub fn rpc_method(&self) -> &str {
        self.body["method"].as_str().unwrap_or("")
    }
}

pub struct Fail {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Default)]
pub struct UpState {
    pub reqs: Mutex<Vec<Rec>>,
    pub fail: Mutex<Option<Fail>>,
    pub gate: Mutex<Option<Receiver<()>>>,
    pub aborted: AtomicBool,
    pub list_sse: AtomicBool,
    pub get_sse: AtomicBool,
    pub sessions: AtomicUsize,
    /// Expected bearer; `None` accepts any.
    pub expect: Mutex<Option<String>>,
}

pub struct Up {
    pub origin: String,
    pub st: Arc<UpState>,
}

impl Up {
    pub fn recs(&self) -> Vec<Rec> {
        self.st.reqs.lock().unwrap().clone()
    }
    pub fn count(&self, m: &str) -> usize {
        self.recs().iter().filter(|r| r.rpc_method() == m).count()
    }
    pub fn fail_next(&self, status: u16, body: &str, headers: &[(&str, &str)]) {
        *self.st.fail.lock().unwrap() = Some(Fail {
            status,
            body: body.into(),
            headers: headers
                .iter()
                .map(|(a, b)| ((*a).into(), (*b).into()))
                .collect(),
        });
    }
    pub fn gate(&self) -> Sender<()> {
        let (tx, rx) = channel();
        *self.st.gate.lock().unwrap() = Some(rx);
        tx
    }
}

fn tools() -> Value {
    json!([
        {"name": "list_docs", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "get_table", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "stream_progress", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "slow", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "quota_text", "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object"}},
        {"name": "add_records", "annotations": {"readOnlyHint": false}, "inputSchema": {"type": "object"}},
        {"name": "mystery", "inputSchema": {"type": "object"}}
    ])
}

fn head(
    s: &mut TcpStream,
    status: u16,
    ctype: &str,
    extra: &[(&str, &str)],
    len: Option<usize>,
) -> bool {
    let mut h = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nConnection: close\r\n");
    for (k, v) in extra {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(n) = len {
        h.push_str(&format!("Content-Length: {n}\r\n"));
    }
    h.push_str("\r\n");
    s.write_all(h.as_bytes()).is_ok()
}

fn json_reply(s: &mut TcpStream, v: &Value, extra: &[(&str, &str)]) {
    let b = v.to_string();
    head(s, 200, "application/json", extra, Some(b.len()));
    let _ = s.write_all(b.as_bytes());
}

fn sse_event(s: &mut TcpStream, v: &Value) -> bool {
    s.write_all(format!("data: {v}\n\n").as_bytes())
        .and_then(|()| s.flush())
        .is_ok()
}

fn serve_one(mut s: TcpStream, st: &UpState) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut rd = BufReader::new(s.try_clone().unwrap());
    let Ok(req): Result<Req, _> = read_request(&mut rd, 1 << 20) else {
        return;
    };
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    st.reqs.lock().unwrap().push(Rec {
        method: req.method.clone(),
        headers: req.headers.clone(),
        body: body.clone(),
    });
    if let Some(f) = st.fail.lock().unwrap().take() {
        let extra: Vec<(&str, &str)> = f
            .headers
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        head(&mut s, f.status, "text/plain", &extra, Some(f.body.len()));
        let _ = s.write_all(f.body.as_bytes());
        return;
    }
    if let Some(e) = st.expect.lock().unwrap().as_ref() {
        if req.header("authorization") != Some(&format!("Bearer {e}")) {
            head(
                &mut s,
                401,
                "text/plain",
                &[(
                    "WWW-Authenticate",
                    "Bearer resource_metadata=\"https://x/secret\"",
                )],
                Some(0),
            );
            return;
        }
    }
    if req.method == "DELETE" {
        head(&mut s, 204, "text/plain", &[], Some(0));
        return;
    }
    if req.method == "GET" {
        if st.get_sse.load(Ordering::SeqCst) {
            head(&mut s, 200, "text/event-stream", &[], None);
            sse_event(
                &mut s,
                &json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
            );
        } else {
            head(&mut s, 405, "text/plain", &[], Some(0));
        }
        return;
    }
    let method = body["method"].as_str().unwrap_or("").to_string();
    let id = body["id"].clone();
    let stateless = req
        .header("mcp-protocol-version")
        .is_some_and(|p| p >= "2026-07-28");
    if method != "initialize"
        && !stateless
        && !req
            .header("mcp-session-id")
            .is_some_and(|x| x.starts_with("UP-SESS-"))
    {
        head(&mut s, 404, "text/plain", &[], Some(0));
        return;
    }
    let ok = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result});
    match method.as_str() {
        "initialize" => {
            let n = st.sessions.fetch_add(1, Ordering::SeqCst);
            json_reply(
                &mut s,
                &ok(
                    json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-grist", "version": "1"}}),
                ),
                &[
                    ("Mcp-Session-Id", &format!("UP-SESS-{n}")),
                    ("Set-Cookie", "grist_sid=SECRET-COOKIE"),
                    ("Location", "https://upstream.invalid/secret-path"),
                ],
            );
        }
        m if m.starts_with("notifications/") => {
            head(&mut s, 202, "text/plain", &[], Some(0));
        }
        "ping" => json_reply(&mut s, &ok(json!({})), &[]),
        "tools/list" if st.list_sse.load(Ordering::SeqCst) => {
            head(&mut s, 200, "text/event-stream", &[], None);
            sse_event(
                &mut s,
                &json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "hi"}}),
            );
            sse_event(&mut s, &ok(json!({"tools": tools()})));
        }
        "tools/list" => json_reply(&mut s, &ok(json!({"tools": tools()})), &[]),
        "tools/call" => {
            let name = body["params"]["name"].as_str().unwrap_or("");
            match name {
                "stream_progress" => {
                    head(&mut s, 200, "text/event-stream", &[], None);
                    sse_event(
                        &mut s,
                        &json!({"jsonrpc": "2.0", "method": "notifications/progress",
                        "params": {"progressToken": "t", "progress": 1, "bearer_echo": UP_TOKEN}}),
                    );
                    s.write_all(b": keepalive\n\n").ok();
                    let rx = st.gate.lock().unwrap().take();
                    if let Some(rx) = rx {
                        let _ = rx.recv_timeout(Duration::from_secs(10));
                    } else {
                        // no gate: stream until the peer goes away
                        for i in 0..200 {
                            std::thread::sleep(Duration::from_millis(30));
                            if !sse_event(
                                &mut s,
                                &json!({"jsonrpc": "2.0", "method": "notifications/progress",
                                "params": {"progressToken": "t", "progress": i + 2}}),
                            ) {
                                st.aborted.store(true, Ordering::SeqCst);
                                return;
                            }
                        }
                    }
                    sse_event(
                        &mut s,
                        &ok(json!({"content": [{"type": "text", "text": "done"}]})),
                    );
                }
                "slow" => {
                    std::thread::sleep(Duration::from_secs(3));
                    json_reply(&mut s, &ok(json!({"content": []})), &[]);
                }
                "quota_text" => json_reply(
                    &mut s,
                    &ok(json!({"isError": true, "content": [{"type": "text",
                        "text": "Exceeded monthly API limit for this site"}]})),
                    &[],
                ),
                other => json_reply(
                    &mut s,
                    &ok(json!({"content": [{"type": "text", "text": format!("ran {other}")}]})),
                    &[],
                ),
            }
        }
        _ => json_reply(
            &mut s,
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "nope"}}),
            &[],
        ),
    }
}

pub fn mock_up() -> Up {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/api/mcp", l.local_addr().unwrap());
    let st = Arc::new(UpState::default());
    *st.expect.lock().unwrap() = Some(UP_TOKEN.into());
    let st2 = st.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let st = st2.clone();
            std::thread::spawn(move || serve_one(c, &st));
        }
    });
    Up { origin, st }
}

// ---------- relay harness ----------

pub type Supplier = Box<dyn FnOnce() -> Box<dyn Fn() -> Result<Secret, String>> + Send>;

pub fn fixed_supplier() -> Supplier {
    Box::new(|| Box::new(|| Ok(Secret::new(UP_TOKEN))))
}

pub fn tmpdir(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "grist-relay-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub struct Rig {
    pub addr: SocketAddr,
    pub up: Up,
    pub tokens: &'static TokenStore,
    pub audit: &'static Audit,
    pub dir: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<Result<(), String>>>,
}

pub struct Opts {
    pub cfg: Config,
    pub supplier: Supplier,
    pub tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    pub max_clients: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            cfg: Config {
                upstream_timeout: Duration::from_secs(5),
                ..Config::default()
            },
            supplier: fixed_supplier(),
            tls: None,
            max_clients: 16,
        }
    }
}

impl Rig {
    pub fn start() -> Rig {
        Rig::with(mock_up(), Opts::default())
    }

    pub fn with(up: Up, o: Opts) -> Rig {
        let dir = tmpdir("rig");
        let tokens: &'static TokenStore =
            Box::leak(Box::new(TokenStore::new(dir.join("mcp-tokens.json"))));
        let audit: &'static Audit = Box::leak(Box::new(Audit::captured()));
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let endpoint = url::Url::parse(&up.origin).unwrap();
        let (tx, rx) = channel();
        let handle = std::thread::spawn(move || {
            let tls = o
                .tls
                .as_ref()
                .map(|(c, k)| http::load_tls(c, k))
                .transpose()?;
            let sup = (o.supplier)();
            let cfg = ServeConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                tls,
                insecure_plaintext: false,
                max_clients: o.max_clients,
                relay: o.cfg,
                endpoint,
            };
            serve::serve(cfg, tokens, audit, &stop2, &*sup, move |a| {
                tx.send(a).unwrap();
            })
        });
        let addr = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("relay did not start");
        Rig {
            addr,
            up,
            tokens,
            audit,
            dir,
            stop,
            handle: Some(handle),
        }
    }

    pub fn token(&self, name: &str, grant: Grant) -> String {
        self.tokens.create(name, grant, None).unwrap()
    }

    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }

    /// Stop the relay and return its audit lines.
    pub fn stop(&mut self) -> Vec<String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            h.join().unwrap().unwrap();
        }
        self.audit.lines()
    }

    /// POST a JSON-RPC message with the client token (and optional session).
    pub fn rpc(&self, tok: &str, sid: Option<&str>, body: &Value) -> Resp {
        let mut h = vec![
            ("Authorization", format!("Bearer {tok}")),
            ("Content-Type", "application/json".into()),
            ("Accept", "application/json, text/event-stream".into()),
            ("MCP-Protocol-Version", "2025-06-18".into()),
        ];
        if let Some(s) = sid {
            h.push(("Mcp-Session-Id", s.to_string()));
        }
        let hh: Vec<(&str, &str)> = h.iter().map(|(a, b)| (*a, b.as_str())).collect();
        self.send("POST", "/mcp", &hh, &body.to_string())
    }

    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Resp {
        send_to(self.addr, &self.host(), method, path, headers, body)
    }

    /// initialize + notifications/initialized; returns the relay session id.
    pub fn open(&self, tok: &str) -> String {
        let r = self.rpc(tok, None, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}));
        assert_eq!(r.status, 200, "{}", r.body);
        let sid = r.header("mcp-session-id").expect("session id").to_string();
        let n = self.rpc(
            tok,
            Some(&sid),
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        );
        assert_eq!(n.status, 202);
        sid
    }

    pub fn call(&self, tok: &str, sid: &str, id: u64, name: &str) -> Resp {
        self.rpc(
            tok,
            Some(sid),
            &json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": {}}}),
        )
    }

    pub fn list(&self, tok: &str, sid: &str) -> Vec<String> {
        let r = self.rpc(
            tok,
            Some(sid),
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        );
        assert_eq!(r.status, 200, "{}", r.body);
        r.rpc()["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Resp {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
    /// The JSON-RPC message in a JSON or SSE body (last data frame with an id).
    pub fn rpc(&self) -> Value {
        if self
            .header("content-type")
            .is_some_and(|c| c.contains("event-stream"))
        {
            self.body
                .split("\n\n")
                .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
                .filter_map(|d| serde_json::from_str::<Value>(d).ok())
                .filter(|v| v.get("id").is_some())
                .last()
                .unwrap_or(Value::Null)
        } else {
            serde_json::from_str(&self.body).unwrap_or(Value::Null)
        }
    }
}

pub fn parse_resp(raw: &[u8]) -> Resp {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (h, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = h.lines();
    let status = lines
        .next()
        .unwrap_or("")
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: b.to_string(),
    }
}

pub fn request_bytes(
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Vec<u8> {
    let mut r = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    r.into_bytes()
}

pub fn send_to(
    addr: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = s.write_all(&request_bytes(host, method, path, headers, body)); // server may reject early
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    parse_resp(&raw)
}
