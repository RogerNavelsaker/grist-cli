//! `grist mcp`: stdio <-> Streamable HTTP bridge against loopback mocks only.
mod common;

use common::{Machine, Mock, Output, Recorded, Reply};
use grist_cli::credstore::{CredentialStore, Kind, Secret};

const TOKEN: &str = "grist_at_MCP-TOKEN-4d1e";
const SESSION: &str = "sess-77";

fn setup(origin: &str, doc: Option<&str>, oauth: bool, expires_at: Option<u64>) -> Machine {
    let m = Machine::new("mcp");
    std::fs::create_dir_all(&m.config_dir).unwrap();
    let mut p = serde_json::json!({"base_url": origin});
    if let Some(d) = doc {
        p["doc"] = d.into();
    }
    if oauth {
        p["auth"] = "oauth".into();
        p["oauth"] = serde_json::json!({
            "client_id": "c1", "redirect_uri": "http://127.0.0.1:8765/callback", "scope": "doc:read"});
        let blob = serde_json::json!({
            "access_token": TOKEN, "expires_at": expires_at, "issuer": origin, "scope": "doc:read"});
        m.store
            .put(
                Kind::OAuthToken,
                origin,
                "p",
                &Secret::new(blob.to_string()),
            )
            .unwrap();
    } else {
        m.store
            .set(origin, "p", &Secret::new("apikey-123"))
            .unwrap();
    }
    std::fs::write(
        m.config_dir.join("profiles.json"),
        serde_json::json!({"profiles": {"p": p}}).to_string(),
    )
    .unwrap();
    m
}

fn reply(status: u16, ctype: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut h: Vec<(String, String)> = vec![("Content-Type".into(), ctype.into())];
    h.extend(headers.iter().map(|(k, v)| ((*k).into(), (*v).into())));
    Reply {
        status,
        headers: h,
        body: body.as_bytes().to_vec(),
    }
}

/// A well-behaved MCP server: JSON for initialize, 202 for notifications, SSE for tools/list.
fn mcp_server() -> Mock {
    Mock::start(|r: &Recorded| {
        if r.method == "DELETE" {
            return Reply::status(204, "");
        }
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        match v["method"].as_str() {
            Some("initialize") => reply(
                200,
                "application/json",
                &[("Mcp-Session-Id", SESSION)],
                &format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"protocolVersion":"2025-06-18","capabilities":{{}},"serverInfo":{{"name":"mock","version":"1"}}}}}}"#,
                    v["id"]
                ),
            ),
            Some("notifications/initialized") => reply(202, "text/plain", &[], ""),
            Some("tools/list") => reply(
                200,
                "text/event-stream",
                &[],
                &format!(
                    ": keepalive\r\nid: 1\r\ndata:\r\n\r\nevent: message\r\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{}}}}\r\n\r\nevent: message\r\ndata: {{\"jsonrpc\":\"2.0\",\r\ndata: \"id\":{},\"result\":{{\"tools\":[]}}}}\r\n\r\n",
                    v["id"]
                ),
            ),
            _ => Reply::status(400, "bad"),
        }
    })
}

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

fn lines(msgs: &[&str]) -> Vec<u8> {
    let mut s = msgs.join("\n");
    s.push('\n');
    s.into_bytes()
}

fn frames(o: &Output) -> Vec<serde_json::Value> {
    o.out()
        .lines()
        .map(|l| serde_json::from_str(l).expect("stdout line must be a JSON-RPC frame"))
        .collect()
}

fn no_token_leak(o: &Output) {
    assert!(!o.out().contains(TOKEN), "token on stdout");
    assert!(!o.err().contains(TOKEN), "token on stderr");
}

#[test]
fn full_session_framing_json_sse_notification_and_delete() {
    let srv = mcp_server();
    let m = setup(&srv.origin, None, true, None);
    let o = m.run(
        &["--profile", "p", "--doc", "D1", "mcp"],
        Some(&lines(&[INIT, INITIALIZED, LIST])),
    );
    assert!(o.status.success(), "{}", o.err());
    let f = frames(&o);
    // initialize result, then SSE: progress notification, then the (multi-data-line) response.
    assert_eq!(f.len(), 3, "{f:?}");
    assert_eq!(f[0]["id"], 1);
    assert_eq!(f[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(f[1]["method"], "notifications/progress");
    assert_eq!(f[2]["id"], 2);
    assert_eq!(f[2]["result"]["tools"], serde_json::json!([]));
    // every frame is exactly one line
    assert_eq!(o.out().lines().count(), 3);
    no_token_leak(&o);

    let reqs = srv.requests();
    assert_eq!(reqs.len(), 4);
    assert!(reqs.iter().all(|r| r.target == "/api/docs/D1/mcp"));
    let auth = format!("Bearer {TOKEN}");
    assert!(reqs
        .iter()
        .all(|r| r.header("authorization") == Some(&auth)));
    assert_eq!(reqs[0].method, "POST");
    let accept = reqs[0].header("accept").unwrap();
    assert!(accept.contains("application/json") && accept.contains("text/event-stream"));
    assert_eq!(reqs[0].header("content-type"), Some("application/json"));
    assert_eq!(reqs[0].header("mcp-session-id"), None);
    assert_eq!(reqs[0].header("mcp-protocol-version"), None);
    for r in &reqs[1..] {
        assert_eq!(r.header("mcp-session-id"), Some(SESSION));
        assert_eq!(r.header("mcp-protocol-version"), Some("2025-06-18"));
    }
    assert_eq!(reqs[3].method, "DELETE");
    assert_eq!(String::from_utf8_lossy(&reqs[1].body), INITIALIZED);
}

#[test]
fn scope_selection_doc_default_site_and_conflicts() {
    let srv = mcp_server();
    let m = setup(&srv.origin, Some("DEF"), true, None);
    let run = |args: &[&str]| m.run(args, Some(&lines(&[LIST])));

    // profile default doc
    assert!(run(&["--profile", "p", "mcp"]).status.success());
    // explicit --doc overrides the default
    assert!(run(&["--profile", "p", "--doc", "OTHER", "mcp"])
        .status
        .success());
    // --site targets the site endpoint even though the profile has a default doc
    assert!(run(&["--profile", "p", "mcp", "--site"]).status.success());
    let t: Vec<_> = srv.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(t, ["/api/docs/DEF/mcp", "/api/docs/OTHER/mcp", "/api/mcp"]);

    // --site and --doc are mutually exclusive; nothing is sent
    let o = run(&["--profile", "p", "--doc", "X", "mcp", "--site"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.err().contains("mutually exclusive"), "{}", o.err());
    assert!(o.stdout.is_empty());
    assert_eq!(srv.requests().len(), 3);
}

#[test]
fn no_doc_and_no_site_requires_explicit_choice() {
    let srv = mcp_server();
    let m = setup(&srv.origin, None, true, None);
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[LIST])));
    assert_eq!(o.status.code(), Some(2));
    assert!(o.err().contains("--site"), "{}", o.err());
    assert!(o.stdout.is_empty());
    assert!(srv.requests().is_empty());
}

#[test]
fn unauthorized_401_reports_on_stderr_exits_and_stdout_stays_frames() {
    let srv = Mock::start(|_| Reply::status(401, "bad token grist_at_MCP-TOKEN-4d1e"));
    let m = setup(&srv.origin, Some("D1"), true, None);
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[INIT, LIST])));
    assert_eq!(o.status.code(), Some(5));
    let f = frames(&o);
    assert_eq!(f.len(), 1, "stops after the first 401: {f:?}");
    assert_eq!(f[0]["id"], 1);
    assert_eq!(f[0]["error"]["code"], -32001);
    assert!(o.err().contains("401"), "{}", o.err());
    assert!(o.err().contains("auth login"));
    no_token_leak(&o);
    assert_eq!(srv.requests().len(), 1);
}

#[test]
fn api_key_profile_is_refused_and_key_never_sent() {
    let srv = mcp_server();
    let m = setup(&srv.origin, Some("D1"), false, None);
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[INIT])));
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("OAuth"), "{}", o.err());
    assert!(o.stdout.is_empty());
    assert!(!o.err().contains("apikey-123"));
    assert!(srv.requests().is_empty());
}

#[test]
fn expired_token_is_refused_without_a_request() {
    let srv = mcp_server();
    let m = setup(&srv.origin, Some("D1"), true, Some(1));
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[INIT])));
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("expired"), "{}", o.err());
    assert!(srv.requests().is_empty());
}

#[test]
fn cross_origin_redirect_is_not_followed_and_bearer_not_forwarded() {
    let other = Mock::start(|_| Reply::json("{}"));
    let target = format!("{}/api/docs/D1/mcp", other.origin);
    let srv = Mock::start(move |_| Reply::redirect(307, &target));
    let m = setup(&srv.origin, Some("D1"), true, None);
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[INIT])));
    let f = frames(&o);
    assert_eq!(f.len(), 1);
    assert!(f[0]["error"].is_object(), "{f:?}");
    assert!(other.requests().is_empty(), "redirect must not be followed");
    no_token_leak(&o);
}

#[test]
fn bad_input_server_errors_and_expired_session() {
    let srv = Mock::start(|r| {
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        match v["method"].as_str() {
            Some("initialize") => reply(
                200,
                "application/json",
                &[("Mcp-Session-Id", "s")],
                r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#,
            ),
            Some("tools/list") if r.header("mcp-session-id").is_some() => {
                Reply::status(404, "gone")
            }
            Some("tools/list") => Reply::status(500, "boom"),
            _ if r.method == "DELETE" => Reply::status(405, ""),
            _ => reply(200, "text/html", &[], "<html>"),
        }
    });
    let m = setup(&srv.origin, Some("D1"), true, None);
    let ping = r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#;
    let o = m.run(
        &["--profile", "p", "mcp"],
        Some(&lines(&["not json", INIT, LIST, LIST, ping])),
    );
    assert!(o.status.success(), "{}", o.err());
    let f = frames(&o);
    assert_eq!(f[0]["error"]["code"], -32700);
    assert_eq!(f[0]["id"], serde_json::Value::Null);
    assert_eq!(f[1]["id"], 1);
    assert!(f[2]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("session expired"));
    assert!(f[3]["error"]["message"].as_str().unwrap().contains("500"));
    assert_eq!(f[4]["id"], 9);
    assert!(f[4]["error"].is_object(), "unsupported content type: {f:?}");
    // default protocol version fallback when the result carries none
    let reqs = srv.requests();
    assert_eq!(reqs[1].header("mcp-protocol-version"), Some("2025-03-26"));
    no_token_leak(&o);
}

#[test]
fn unreachable_server_yields_error_frame_not_a_hang() {
    let m = setup("http://127.0.0.1:9", Some("D1"), true, None);
    let o = m.run(&["--profile", "p", "mcp"], Some(&lines(&[LIST])));
    let f = frames(&o);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["id"], 2);
    assert!(f[0]["error"].is_object());
    no_token_leak(&o);
}
