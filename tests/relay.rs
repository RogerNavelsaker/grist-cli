//! Relay (`grist mcp serve`) against a loopback mock Grist MCP server: round-trips, filtering,
//! streaming, errors, auth, isolation, budget and shutdown. No real Grist is contacted.
mod relayutil;

use grist_cli::relay::tokens::Grant;
use relayutil::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn code(r: &Resp) -> i64 {
    r.rpc()["error"]["code"].as_i64().unwrap_or(0)
}

#[test]
fn roundtrip_initialize_list_call_and_no_credential_leaks() {
    let rig = Rig::start();
    let tok = rig.token("alice", Grant::Read);
    let r = rig.rpc(
        &tok,
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!(r.status, 200);
    let sid = r.header("mcp-session-id").unwrap().to_string();
    assert!(
        !sid.starts_with("UP-SESS"),
        "upstream session id must not leak"
    );
    assert!(r.header("set-cookie").is_none() && r.header("location").is_none());
    assert_eq!(r.rpc()["result"]["serverInfo"]["name"], "mock-grist");
    assert_eq!(
        rig.rpc(
            &tok,
            Some(&sid),
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .status,
        202
    );

    // read-only default: only readOnlyHint=true tools survive
    assert_eq!(
        rig.list(&tok, &sid),
        names(&[
            "list_docs",
            "get_table",
            "stream_progress",
            "slow",
            "quota_text"
        ])
    );
    let ok = rig.call(&tok, &sid, 3, "list_docs");
    assert_eq!(ok.rpc()["result"]["content"][0]["text"], "ran list_docs");

    // denied tools never reach Grist
    let before = rig.up.count("tools/call");
    for (i, t) in ["add_records", "mystery", "does_not_exist"]
        .iter()
        .enumerate()
    {
        let d = rig.call(&tok, &sid, 10 + i as u64, t);
        assert_eq!(code(&d), -32004, "{t}: {}", d.body);
        assert_eq!(d.rpc()["id"], 10 + i as u64);
    }
    assert_eq!(rig.up.count("tools/call"), before);

    // upstream saw only the server-held credential and the upstream session
    for rec in rig.up.recs() {
        assert_eq!(
            rec.header("authorization"),
            Some(format!("Bearer {UP_TOKEN}").as_str())
        );
        assert!(!rec.headers.iter().any(|(_, v)| v.contains(&tok)));
        if rec.rpc_method() != "initialize" && rec.method == "POST" {
            assert!(rec
                .header("mcp-session-id")
                .unwrap()
                .starts_with("UP-SESS-"));
        }
    }
}

#[test]
fn write_requires_server_and_token_grant() {
    let mut o = Opts::default();
    o.cfg.allow_write = true;
    let rig = Rig::with(mock_up(), o);
    let all = rig.token("all", Grant::All);
    let read = rig.token("read", Grant::Read);
    let some = rig.token("some", Grant::Tools(names(&["list_docs", "add_records"])));
    let (s_all, s_read, s_some) = (rig.open(&all), rig.open(&read), rig.open(&some));
    assert_eq!(rig.list(&all, &s_all).len(), 7);
    assert_eq!(rig.list(&read, &s_read).len(), 5);
    assert_eq!(
        rig.list(&some, &s_some),
        names(&["list_docs", "add_records"])
    );
    assert!(rig.call(&all, &s_all, 5, "add_records").rpc()["result"].is_object());
    assert!(rig.call(&all, &s_all, 5, "mystery").rpc()["result"].is_object());
    assert!(rig.call(&some, &s_some, 5, "add_records").rpc()["result"].is_object());
    assert_eq!(code(&rig.call(&some, &s_some, 6, "get_table")), -32004);
    assert_eq!(code(&rig.call(&read, &s_read, 7, "add_records")), -32004);

    // same grants, read-only server: write still denied even for `all`
    let ro = Rig::start();
    let t = ro.token("all", Grant::All);
    let s = ro.open(&t);
    assert_eq!(ro.list(&t, &s).len(), 5);
    assert_eq!(code(&ro.call(&t, &s, 5, "add_records")), -32004);
}

#[test]
fn tools_list_over_sse_is_filtered_and_progress_passes_through() {
    let up = mock_up();
    up.st
        .list_sse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let rig = Rig::with(up, Opts::default());
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    let r = rig.rpc(
        &tok,
        Some(&sid),
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    assert!(r.header("content-type").unwrap().contains("event-stream"));
    assert!(r.body.contains("notifications/message"));
    assert!(r.rpc()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["name"] != "add_records"));
}

#[test]
fn sse_streams_through_without_buffering_and_redacts_upstream_token() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    let gate = rig.up.gate();
    let body = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "stream_progress"}}).to_string();
    let hs = [
        ("Authorization", format!("Bearer {tok}")),
        ("Content-Type", "application/json".to_string()),
        ("Mcp-Session-Id", sid.clone()),
        ("MCP-Protocol-Version", "2025-06-18".to_string()),
    ];
    let hh: Vec<(&str, &str)> = hs.iter().map(|(a, b)| (*a, b.as_str())).collect();
    let mut s = TcpStream::connect(rig.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&request_bytes(&rig.host(), "POST", "/mcp", &hh, &body))
        .unwrap();
    let mut seen = String::new();
    let mut buf = [0u8; 512];
    // The first event must arrive while the upstream is still blocked on the gate.
    while !seen.contains("\"progress\":1") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "stream ended early: {seen}");
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        seen.contains("text/event-stream") && seen.contains("x-accel-buffering: no")
            || seen.contains("X-Accel-Buffering: no")
    );
    gate.send(()).unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    seen.push_str(&String::from_utf8_lossy(&rest));
    assert!(seen.contains("\"text\":\"done\""));
    assert!(
        !seen.contains(UP_TOKEN),
        "upstream token echoed by Grist must be redacted"
    );
    assert!(seen.contains("[REDACTED]"));
}

#[test]
fn client_disconnect_stops_the_upstream_stream() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    let body = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "stream_progress"}}).to_string();
    let hs = [
        ("Authorization", format!("Bearer {tok}")),
        ("Content-Type", "application/json".to_string()),
        ("Mcp-Session-Id", sid.clone()),
    ];
    let hh: Vec<(&str, &str)> = hs.iter().map(|(a, b)| (*a, b.as_str())).collect();
    {
        let mut s = TcpStream::connect(rig.addr).unwrap();
        s.write_all(&request_bytes(&rig.host(), "POST", "/mcp", &hh, &body))
            .unwrap();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf).unwrap();
    } // dropped: client closes mid-stream
    for _ in 0..100 {
        if rig.up.st.aborted.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        rig.up.st.aborted.load(std::sync::atomic::Ordering::SeqCst),
        "upstream stream not cancelled"
    );

    // explicit cancellation notification is forwarded with the same request id
    let c = rig.rpc(
        &tok,
        Some(&sid),
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}}),
    );
    assert_eq!(c.status, 202);
    let rec = rig
        .up
        .recs()
        .into_iter()
        .rfind(|r| r.rpc_method() == "notifications/cancelled")
        .unwrap();
    assert_eq!(rec.body["params"]["requestId"], 9);
}

#[test]
fn upstream_errors_map_to_mcp_errors_without_leaking() {
    let mut o = Opts::default();
    o.cfg.upstream_timeout = Duration::from_secs(1);
    let rig = Rig::with(mock_up(), o);
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    rig.call(&tok, &sid, 1, "list_docs"); // warm the catalog

    rig.up.fail_next(
        401,
        "bad token UPSTREAM-TOKEN-9c1f",
        &[("WWW-Authenticate", "Bearer resource_metadata=\"https://x\"")],
    );
    let r = rig.call(&tok, &sid, 2, "list_docs");
    assert_eq!((r.status, code(&r)), (502, -32001));
    assert!(r.header("www-authenticate").is_none() && !r.body.contains(UP_TOKEN));

    rig.up.fail_next(500, "boom", &[]);
    let r = rig.call(&tok, &sid, 3, "list_docs");
    assert_eq!((r.status, code(&r)), (502, -32002));
    assert_eq!(r.rpc()["error"]["data"]["status"], 500);

    let r = rig.call(&tok, &sid, 4, "slow");
    assert_eq!((r.status, code(&r)), (504, -32003));

    rig.up.fail_next(404, "", &[]);
    let r = rig.call(&tok, &sid, 5, "list_docs");
    assert_eq!(r.status, 404);
    // the session is gone: it must be re-initialized
    assert_eq!(rig.call(&tok, &sid, 6, "list_docs").status, 404);
    let sid2 = rig.open(&tok);
    assert_eq!(rig.call(&tok, &sid2, 7, "list_docs").status, 200);
}

#[test]
fn upstream_429_and_monthly_quota_block_further_upstream_requests() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    rig.call(&tok, &sid, 1, "list_docs");
    rig.up.fail_next(429, "slow down", &[("Retry-After", "42")]);
    let r = rig.call(&tok, &sid, 2, "list_docs");
    assert_eq!((r.status, code(&r)), (429, -32029));
    assert_eq!(r.header("retry-after"), Some("42"));
    assert_eq!(r.rpc()["error"]["data"]["scope"], "upstream-429");
    // blocked locally: nothing more reaches Grist
    let n = rig.up.recs().len();
    let r = rig.call(&tok, &sid, 3, "list_docs");
    assert_eq!((r.status, code(&r)), (429, -32029));
    assert_eq!(rig.up.recs().len(), n);

    // a different relay: Grist's monthly-limit text in an error response blocks for long
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    rig.call(&tok, &sid, 1, "list_docs");
    rig.up
        .fail_next(500, "Exceeded monthly API limit for this site", &[]);
    let r = rig.call(&tok, &sid, 2, "list_docs");
    assert_eq!((r.status, code(&r)), (429, -32029));
    assert_eq!(r.rpc()["error"]["data"]["scope"], "upstream-quota");
    assert!(r.rpc()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("exhausted"));
    let h = rig.send(
        "GET",
        "/healthz",
        &[("Authorization", &format!("Bearer {tok}"))],
        "",
    );
    let hv: Value = serde_json::from_str(&h.body).unwrap();
    assert_eq!(hv["budget"]["upstream_quota_hits"], 1);
    assert!(hv["budget"]["blocked_for_seconds"].as_u64().unwrap() > 3000);

    // ... and the same text inside a 200 tool result is noticed too
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    let r = rig.call(&tok, &sid, 1, "quota_text");
    assert_eq!(r.status, 200);
    let r = rig.call(&tok, &sid, 2, "list_docs");
    assert_eq!((r.status, code(&r)), (429, -32029));
}

#[test]
fn unreachable_upstream_and_unavailable_credentials() {
    let up = mock_up();
    let rig = Rig::with(
        up,
        Opts {
            supplier: Box::new(|| Box::new(|| Err("keyring locked: SECRET-DETAIL".into()))),
            ..Opts::default()
        },
    );
    let tok = rig.token("a", Grant::Read);
    let r = rig.rpc(
        &tok,
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!((r.status, code(&r)), (502, -32001));
    assert!(!r.body.contains("SECRET-DETAIL"));

    // upstream down
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}/api/mcp", l.local_addr().unwrap());
    drop(l);
    let mut up = mock_up();
    up.origin = dead;
    let rig = Rig::with(up, Opts::default());
    let tok = rig.token("a", Grant::Read);
    let r = rig.rpc(
        &tok,
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!((r.status, code(&r)), (502, -32002));
}

#[test]
fn authentication_and_request_validation() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let msg = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let post = |h: &[(&str, &str)]| rig.send("POST", "/mcp", h, msg);
    let ct = ("Content-Type", "application/json");

    for h in [
        vec![ct],
        vec![ct, ("Authorization", "Bearer nope")],
        vec![ct, ("Authorization", "Basic abc")],
    ] {
        let r = post(&h);
        assert_eq!(r.status, 401);
        assert_eq!(r.header("www-authenticate"), Some("Bearer"));
    }
    let a = format!("Bearer {tok}");
    // query-string token: rejected before anything else
    let r = rig.send(
        "POST",
        &format!("/mcp?access_token={tok}"),
        &[ct, ("Authorization", &a)],
        msg,
    );
    assert_eq!(r.status, 400);
    // host / origin validation (DNS rebinding)
    let r = send_to(
        rig.addr,
        "evil.example:80",
        "POST",
        "/mcp",
        &[ct, ("Authorization", &a)],
        msg,
    );
    assert_eq!(r.status, 403);
    let r = rig.send(
        "POST",
        "/mcp",
        &[ct, ("Authorization", &a), ("Origin", "http://evil.example")],
        msg,
    );
    assert_eq!(r.status, 403);
    // routing and method checks
    assert_eq!(
        rig.send("POST", "/other", &[ct, ("Authorization", &a)], msg)
            .status,
        404
    );
    assert_eq!(
        rig.send("PUT", "/mcp", &[ct, ("Authorization", &a)], msg)
            .status,
        405
    );
    assert_eq!(
        rig.send("POST", "/mcp", &[("Authorization", &a)], msg)
            .status,
        415
    );
    assert_eq!(
        rig.send("POST", "/mcp", &[ct, ("Authorization", &a)], "{not json")
            .status,
        400
    );
    assert_eq!(
        rig.send("POST", "/mcp", &[ct, ("Authorization", &a)], "[]")
            .status,
        400
    );
    assert_eq!(
        rig.send(
            "POST",
            "/mcp",
            &[ct, ("Authorization", &a)],
            r#"{"jsonrpc":"2.0"}"#
        )
        .status,
        400
    );
    // no session / bad protocol header / unknown session
    assert_eq!(
        rig.send("POST", "/mcp", &[ct, ("Authorization", &a)], msg)
            .status,
        400
    );
    let r = rig.send(
        "POST",
        "/mcp",
        &[ct, ("Authorization", &a), ("MCP-Protocol-Version", "x y")],
        msg,
    );
    assert_eq!(r.status, 400);
    let r = rig.send(
        "POST",
        "/mcp",
        &[ct, ("Authorization", &a), ("Mcp-Session-Id", "ffff")],
        msg,
    );
    assert_eq!(r.status, 404);
    // body limit
    let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(5 << 20));
    assert_eq!(
        rig.send("POST", "/mcp", &[ct, ("Authorization", &a)], &big)
            .status,
        413
    );
    // malformed HTTP
    let mut s = TcpStream::connect(rig.addr).unwrap();
    s.write_all(b"garbage\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 400"));
    // nothing above reached Grist
    assert!(rig.up.recs().is_empty());

    // allowed Origin passes; unknown methods / notifications are refused locally
    let mut o = Opts::default();
    o.cfg.allowed_origins = vec!["https://agent.example".into()];
    let rig2 = Rig::with(mock_up(), o);
    let t2 = rig2.token("b", Grant::Read);
    let s2 = rig2.open(&t2);
    let a2 = format!("Bearer {t2}");
    let r = rig2.send(
        "POST",
        "/mcp",
        &[
            ct,
            ("Authorization", &a2),
            ("Mcp-Session-Id", &s2),
            ("Origin", "https://agent.example"),
        ],
        msg,
    );
    assert_eq!(r.status, 200);
    let r = rig2.rpc(
        &t2,
        Some(&s2),
        &json!({"jsonrpc": "2.0", "id": 4, "method": "resources/subscribe", "params": {}}),
    );
    assert_eq!(code(&r), -32601);
    let r = rig2.rpc(
        &t2,
        Some(&s2),
        &json!({"jsonrpc": "2.0", "method": "tools/call_evil"}),
    );
    assert_eq!(r.status, 400);
    assert_eq!(
        code(&rig2.rpc(
            &t2,
            Some(&s2),
            &json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}})
        )),
        -32602
    );
    // client responses (to server-initiated requests) are forwarded
    let r = rig2.rpc(
        &t2,
        Some(&s2),
        &json!({"jsonrpc": "2.0", "id": 77, "result": {}}),
    );
    assert_eq!(r.status, 202);
}

#[test]
fn expired_and_revoked_tokens_are_rejected() {
    let rig = Rig::start();
    let short = rig.tokens.create("short", Grant::Read, Some(1)).unwrap();
    let gone = rig.token("gone", Grant::Read);
    let keep = rig.token("keep", Grant::Read);
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    assert_eq!(rig.rpc(&gone, None, &ping).status, 400); // authenticated (no session yet)
    assert!(rig.tokens.revoke("gone").unwrap());
    assert_eq!(rig.rpc(&gone, None, &ping).status, 401);
    assert_eq!(rig.rpc(&keep, None, &ping).status, 400);
    std::thread::sleep(Duration::from_millis(2100));
    assert_eq!(rig.rpc(&short, None, &ping).status, 401);
    let mut rig = rig;
    let lines = rig.stop().join("\n");
    assert!(lines.contains("\"expired"), "{lines}");
    assert!(lines.contains("\"invalid"), "{lines}");
}

#[test]
fn clients_are_isolated() {
    let rig = Rig::start();
    let a = rig.token("a", Grant::All);
    let b = rig.token("b", Grant::Read);
    let (sa, sb) = (rig.open(&a), rig.open(&b));
    assert_ne!(sa, sb);
    // B cannot use, delete, or stream A's session
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    assert_eq!(rig.rpc(&b, Some(&sa), &ping).status, 404);
    let hb = format!("Bearer {b}");
    assert_eq!(
        rig.send(
            "DELETE",
            "/mcp",
            &[("Authorization", &hb), ("Mcp-Session-Id", &sa)],
            ""
        )
        .status,
        404
    );
    assert_eq!(
        rig.send(
            "GET",
            "/mcp",
            &[
                ("Authorization", &hb),
                ("Mcp-Session-Id", &sa),
                ("Accept", "text/event-stream")
            ],
            ""
        )
        .status,
        404
    );
    assert_eq!(rig.rpc(&a, Some(&sa), &ping).status, 200);
    // distinct upstream sessions
    let ups: std::collections::HashSet<String> = rig
        .up
        .recs()
        .iter()
        .filter(|r| r.rpc_method() == "notifications/initialized")
        .map(|r| r.header("mcp-session-id").unwrap().to_string())
        .collect();
    assert_eq!(ups.len(), 2);
    // grants differ per token
    assert_eq!(rig.list(&b, &sb).len(), 5);
    let mut o = Opts::default();
    o.cfg.allow_write = true;
    let w = Rig::with(mock_up(), o);
    let (a, b) = (w.token("a", Grant::All), w.token("b", Grant::Read));
    let (sa, sb) = (w.open(&a), w.open(&b));
    assert_eq!(w.list(&a, &sa).len(), 7);
    assert_eq!(w.list(&b, &sb).len(), 5);
}

#[test]
fn fair_share_budget_between_clients() {
    let mut o = Opts::default();
    o.cfg.limits.hour = 4;
    let rig = Rig::with(mock_up(), o);
    let (a, b) = (rig.token("a", Grant::Read), rig.token("b", Grant::Read));
    let (sa, sb) = (rig.open(&a), rig.open(&b)); // initialize + notification: 2 each
    let ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping"});
    // each client has its fair share (2) used up already: A is refused, B too (limit would be exceeded)
    let r = rig.rpc(&a, Some(&sa), &ping);
    assert_eq!((r.status, code(&r)), (429, -32029));
    assert_eq!(r.rpc()["error"]["data"]["scope"], "hour");
    assert!(r.header("retry-after").is_some());
    let r = rig.rpc(&b, Some(&sb), &ping);
    assert_eq!(r.status, 429);
    let h = rig.send(
        "GET",
        "/healthz",
        &[("Authorization", &format!("Bearer {a}"))],
        "",
    );
    let hv: Value = serde_json::from_str(&h.body).unwrap();
    assert_eq!(hv["budget"]["hour"]["limit"], 4);
    assert_eq!(hv["budget"]["hour"]["used"], 4);
    assert_eq!(hv["budget"]["hour"]["used_by_you"], 2);
    assert!(hv["counters"]["quota_rejections"].as_u64().unwrap() >= 2);
}

#[test]
fn healthz_is_minimal_without_a_token_and_never_shows_secrets() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let r = rig.send("GET", "/healthz", &[], "");
    assert_eq!(r.status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&r.body).unwrap(),
        json!({"status": "ok"})
    );
    let r = rig.send(
        "GET",
        "/healthz",
        &[("Authorization", &format!("Bearer {tok}"))],
        "",
    );
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["client"], "a");
    assert_eq!(v["read_only"], true);
    assert!(v["counters"]["requests"].as_u64().unwrap() >= 2);
    assert!(!r.body.contains(&tok) && !r.body.contains(UP_TOKEN));
    assert_eq!(rig.send("POST", "/healthz", &[], "").status, 405);
}

#[test]
fn session_delete_idle_expiry_and_graceful_shutdown() {
    let mut o = Opts::default();
    o.cfg.session_idle = Duration::from_millis(600);
    let mut rig = Rig::with(mock_up(), o);
    let tok = rig.token("a", Grant::Read);
    let h = format!("Bearer {tok}");
    let s1 = rig.open(&tok);
    assert_eq!(
        rig.send(
            "DELETE",
            "/mcp",
            &[("Authorization", &h), ("Mcp-Session-Id", &s1)],
            ""
        )
        .status,
        204
    );
    assert_eq!(
        rig.send(
            "DELETE",
            "/mcp",
            &[("Authorization", &h), ("Mcp-Session-Id", &s1)],
            ""
        )
        .status,
        404
    );
    assert_eq!(
        rig.send("DELETE", "/mcp", &[("Authorization", &h)], "")
            .status,
        400
    );
    assert!(rig.up.recs().iter().any(|r| r.method == "DELETE"));
    // idle expiry
    let s2 = rig.open(&tok);
    std::thread::sleep(Duration::from_millis(1600));
    let r = rig.rpc(
        &tok,
        Some(&s2),
        &json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    );
    assert_eq!(r.status, 404);
    // graceful shutdown closes remaining sessions and records last_used
    let _s3 = rig.open(&tok);
    let lines = rig.stop();
    assert!(lines.iter().any(|l| l.contains("\"shutdown\"")));
    assert!(lines.iter().any(|l| l.contains("\"idle\"")));
    assert!(lines.iter().any(|l| l.contains("\"detail\":\"shutdown\"")));
    assert!(rig.tokens.list().unwrap()[0].last_used.is_some());
    assert!(
        TcpStream::connect(rig.addr).is_err()
            || rig
                .up
                .recs()
                .iter()
                .filter(|r| r.method == "DELETE")
                .count()
                >= 3
    );
}

#[test]
fn server_stream_get_passthrough_and_405() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    let h = format!("Bearer {tok}");
    let get = |accept: &str| {
        rig.send(
            "GET",
            "/mcp",
            &[
                ("Authorization", &h),
                ("Mcp-Session-Id", &sid),
                ("Accept", accept),
            ],
            "",
        )
    };
    assert_eq!(get("text/event-stream").status, 405); // upstream offers none
    assert_eq!(get("application/json").status, 406);
    assert_eq!(
        rig.send(
            "GET",
            "/mcp",
            &[("Authorization", &h), ("Accept", "text/event-stream")],
            ""
        )
        .status,
        400
    );
    rig.up
        .st
        .get_sse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let r = get("text/event-stream");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("tools/list_changed"));
    rig.up.fail_next(500, "x", &[]);
    assert_eq!(get("text/event-stream").status, 502);
}

#[test]
fn stateless_era_requests_are_forwarded_without_a_session() {
    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let h = format!("Bearer {tok}");
    let hdr = [
        ("Authorization", h.as_str()),
        ("Content-Type", "application/json"),
        ("MCP-Protocol-Version", "2026-07-28"),
    ];
    let call = |id: u64, name: &str| {
        rig.send(
            "POST",
            "/mcp",
            &hdr,
            &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name}})
                .to_string(),
        )
    };
    // catalog unknown => treated as write => denied
    assert_eq!(code(&call(1, "list_docs")), -32004);
    let r = rig.send(
        "POST",
        "/mcp",
        &hdr,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
    );
    assert_eq!(r.rpc()["result"]["tools"].as_array().unwrap().len(), 5);
    assert!(call(3, "list_docs").rpc()["result"].is_object());
    assert!(rig
        .up
        .recs()
        .iter()
        .all(|r| r.header("mcp-session-id").is_none()));
    // GET needs a session
    assert_eq!(
        rig.send(
            "GET",
            "/mcp",
            &[
                ("Authorization", &h),
                ("Accept", "text/event-stream"),
                ("MCP-Protocol-Version", "2026-07-28")
            ],
            ""
        )
        .status,
        405
    );
}

#[test]
fn connection_and_session_limits() {
    let rig = Rig::with(
        mock_up(),
        Opts {
            max_clients: 1,
            ..Opts::default()
        },
    );
    let _hold = TcpStream::connect(rig.addr).unwrap(); // occupies the only slot
    std::thread::sleep(Duration::from_millis(200));
    let r = rig.send("GET", "/healthz", &[], "");
    assert_eq!(r.status, 503);
    assert_eq!(r.header("retry-after"), Some("5"));
    drop(_hold);

    let rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    for _ in 0..grist_cli::relay::core::MAX_SESSIONS_PER_CLIENT {
        rig.open(&tok);
    }
    let r = rig.rpc(
        &tok,
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!((r.status, code(&r)), (429, -32029));
}

#[test]
fn plaintext_tokens_never_reach_disk_or_audit_log() {
    let mut rig = Rig::start();
    let tok = rig.token("a", Grant::Read);
    let sid = rig.open(&tok);
    rig.call(&tok, &sid, 1, "add_records");
    rig.rpc(
        "wrong-token-value",
        None,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
    );
    let lines = rig.stop().join("\n");
    assert!(
        !lines.contains(&tok) && !lines.contains(UP_TOKEN) && !lines.contains("wrong-token-value")
    );
    assert!(lines.contains("tool_denied") || lines.contains("\"denied\""));
    for e in std::fs::read_dir(&rig.dir).unwrap().flatten() {
        let content = std::fs::read_to_string(e.path()).unwrap_or_default();
        assert!(!content.contains(&tok), "plaintext token in {:?}", e.path());
    }
    let file = std::fs::read_to_string(rig.dir.join("mcp-tokens.json")).unwrap();
    assert!(file.contains(&grist_cli::relay::tokens::hash_token(&tok)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(rig.dir.join("mcp-tokens.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn concurrent_expired_credential_requests_refresh_exactly_once() {
    use grist_cli::credstore::{CredentialStore, Kind, MemStore, Secret};
    use grist_cli::oauth::{now, RefreshBlob, TokenBlob};
    use grist_cli::profile::OAuthConfig;
    use grist_cli::refresh::Refresher;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let issuer = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", l.local_addr().unwrap());
        let o = origin.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let Ok(req) = grist_cli::relay::http::read_request(
                    &mut std::io::BufReader::new(s.try_clone().unwrap()),
                    1 << 16,
                ) else {
                    continue;
                };
                let body = if req.target.starts_with("/.well-known/") {
                    json!({"issuer": o, "authorization_endpoint": format!("{o}/auth"), "token_endpoint": format!("{o}/token"),
                        "code_challenge_methods_supported": ["S256"], "grant_types_supported": ["authorization_code", "refresh_token"],
                        "response_types_supported": ["code"], "token_endpoint_auth_methods_supported": ["none"]}).to_string()
                } else {
                    h.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(300));
                    r#"{"access_token":"at-new","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-new"}"#.to_string()
                };
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        origin
    };
    let up = mock_up();
    *up.st.expect.lock().unwrap() = Some("at-new".into());
    let store = Arc::new(MemStore::default());
    let tb = TokenBlob {
        access_token: "at-old".into(),
        expires_at: Some(now().saturating_sub(10)),
        issuer: issuer.clone(),
        scope: "doc:read".into(),
    };
    store
        .put(
            Kind::OAuthToken,
            &issuer,
            "p",
            &Secret::new(serde_json::to_string(&tb).unwrap()),
        )
        .unwrap();
    let rb = RefreshBlob {
        refresh_token: "rt-old".into(),
        issuer: issuer.clone(),
        client_id: "cid".into(),
    };
    store
        .put(
            Kind::OAuthRefresh,
            &issuer,
            "p",
            &Secret::new(serde_json::to_string(&rb).unwrap()),
        )
        .unwrap();
    let lock_dir = tmpdir("lock");
    let (st, iss) = (store.clone(), issuer.clone());
    let supplier: Supplier = Box::new(move || {
        Box::new(move || {
            Refresher {
                store: &*st,
                origin: iss.clone(),
                name: "p".into(),
                cfg: OAuthConfig {
                    client_id: "cid".into(),
                    redirect_uri: "http://127.0.0.1:1/cb".into(),
                    scope: "doc:read".into(),
                    offline_access: true,
                },
                lock_dir: lock_dir.clone(),
            }
            .access_token()
        })
    });
    let rig = Rig::with(
        up,
        Opts {
            supplier,
            ..Opts::default()
        },
    );
    let tok = rig.token("a", Grant::Read);
    let results: Vec<u16> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let (rig, tok) = (&rig, &tok);
                s.spawn(move || {
                    rig.rpc(
                        tok,
                        None,
                        &json!({"jsonrpc": "2.0", "id": i, "method": "initialize", "params": {}}),
                    )
                    .status
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(results.iter().all(|s| *s == 200), "{results:?}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "exactly one refresh across all clients"
    );
    assert!(rig
        .up
        .recs()
        .iter()
        .all(|r| r.header("authorization") == Some("Bearer at-new")));
}
