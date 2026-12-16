//! `mcp::Bridge` driven directly against a loopback mock: failure and edge paths.
mod common;

use common::{Mock, Reply};
use grist_cli::credstore::Secret;
use grist_cli::mcp::{Bridge, Outcome};
use std::io::Write;
use url::Url;

const TOKEN: &str = "bridge-token-SECRET";

fn run_bridge(
    endpoint: &str,
    token: &dyn Fn() -> Result<Secret, String>,
    input: &str,
) -> (Outcome, String, String) {
    let url = Url::parse(endpoint).unwrap();
    let b = Bridge {
        endpoint: &url,
        token,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let o = b.run(
        &mut std::io::Cursor::new(input.as_bytes().to_vec()),
        &mut out,
        &mut err,
        &|t| t.replace(TOKEN, "[REDACTED]"),
    );
    (
        o,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn ok_token() -> Result<Secret, String> {
    Ok(Secret::new(TOKEN))
}

fn resp(status: u16, ctype: &str, body: &str) -> Reply {
    Reply {
        status,
        headers: vec![("Content-Type".into(), ctype.into())],
        body: body.as_bytes().to_vec(),
    }
}

#[test]
fn plain_http_to_a_non_loopback_host_is_refused() {
    let (o, out, err) = run_bridge("http://example.invalid/mcp", &ok_token, "{}\n");
    assert_eq!(o, Outcome::Io);
    assert!(out.is_empty() && err.contains("plain http"));
}

#[test]
fn token_failure_answers_every_request_in_a_batch() {
    let m = Mock::start(|_| Reply::status(500, "must not be called"));
    let input = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"b\"},{\"jsonrpc\":\"2.0\",\"method\":\"note\"}]\n\n";
    let (o, out, err) = run_bridge(
        &format!("{}/mcp", m.origin),
        &|| Err(format!("expired {TOKEN}")),
        input,
    );
    assert_eq!(o, Outcome::Eof);
    assert_eq!(out.lines().count(), 2);
    assert!(out.contains("login required"));
    assert!(!err.contains(TOKEN) && err.contains("[REDACTED]"));
}

#[test]
fn garbage_stdin_gets_a_parse_error_frame() {
    let m = Mock::start(|_| Reply::status(500, "must not be called"));
    let (o, out, _) = run_bridge(&format!("{}/mcp", m.origin), &ok_token, "not json\n");
    assert_eq!(o, Outcome::Eof);
    assert!(out.contains("-32700"));
}

#[test]
fn http_errors_unsupported_types_and_bad_frames() {
    let m = Mock::start(|r| {
        let body = String::from_utf8_lossy(&r.body).into_owned();
        if body.contains("\"m\":\"500\"") {
            Reply::status(500, "boom")
        } else if body.contains("\"m\":\"html\"") {
            resp(200, "text/html", "<p>")
        } else if body.contains("\"m\":\"badjson\"") {
            resp(200, "application/json", "{nope")
        } else if body.contains("\"m\":\"badsse\"") {
            resp(200, "text/event-stream", "data: {nope\n\n")
        } else if body.contains("\"m\":\"trail\"") {
            resp(
                200,
                "text/event-stream",
                ": comment\nevent: x\ndata: {\"id\":9,\"result\":1}",
            )
        } else if body.contains("\"m\":\"accepted\"") {
            Reply::status(202, "")
        } else {
            resp(200, "text/plain", "ignored")
        }
    });
    let req = |m: &str, id: Option<u32>| match id {
        Some(i) => format!("{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"x\",\"m\":\"{m}\"}}\n"),
        None => format!("{{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"m\":\"{m}\"}}\n"),
    };
    let input: String = [
        req("500", Some(1)),
        req("html", Some(2)),
        req("badjson", Some(3)),
        req("badsse", Some(4)),
        req("trail", Some(9)),
        req("accepted", None),
        req("other", None),
    ]
    .concat();
    let (o, out, err) = run_bridge(&format!("{}/mcp", m.origin), &ok_token, &input);
    assert_eq!(o, Outcome::Eof);
    assert!(out.contains("HTTP 500"));
    assert!(out.contains("bad response from MCP endpoint"));
    assert!(out.contains("\"result\":1"));
    assert!(err.contains("unsupported response content-type"));
    assert!(err.contains("non-JSON frame"));
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN));
}

#[test]
fn expired_session_is_cleared_and_deleted_on_exit_when_alive() {
    use std::sync::{Arc, Mutex};
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = seen.clone();
    let m = Mock::start(move |r| {
        s2.lock().unwrap().push(r.method.clone());
        let body = String::from_utf8_lossy(&r.body).into_owned();
        if r.method == "DELETE" {
            return Reply::status(405, "");
        }
        if body.contains("initialize") {
            Reply {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Mcp-Session-Id".into(), "sess-1".into()),
                ],
                body: br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}"#
                    .to_vec(),
            }
        } else {
            Reply::status(404, "gone")
        }
    });
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n";
    let (o, out, _) = run_bridge(&format!("{}/mcp", m.origin), &ok_token, input);
    assert_eq!(o, Outcome::Eof);
    assert!(out.contains("session expired"));
    assert!(out.contains("HTTP 404"), "{out}");
    // session was dropped after the 404, so no DELETE is sent at exit
    assert!(!seen.lock().unwrap().iter().any(|m| m == "DELETE"));
}

#[test]
fn live_session_is_closed_with_delete_and_stdout_failure_is_io() {
    use std::sync::{Arc, Mutex};
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = seen.clone();
    let m = Mock::start(move |r| {
        s2.lock().unwrap().push(r.method.clone());
        Reply {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Mcp-Session-Id".into(), "sess-1".into()),
            ],
            body: br#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_vec(),
        }
    });
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n";
    let (o, _, _) = run_bridge(&format!("{}/mcp", m.origin), &ok_token, input);
    assert_eq!(o, Outcome::Eof);
    assert!(seen.lock().unwrap().iter().any(|m| m == "DELETE"));

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("closed"))
        }
    }
    let url = Url::parse(&format!("{}/mcp", m.origin)).unwrap();
    let tok = ok_token;
    let b = Bridge {
        endpoint: &url,
        token: &tok,
    };
    let mut err = Vec::new();
    let o = b.run(
        &mut std::io::Cursor::new(input.as_bytes().to_vec()),
        &mut Broken,
        &mut err,
        &|t| t.to_string(),
    );
    assert_eq!(o, Outcome::Io);
    // unparsable stdin with a broken stdout is also an Io outcome
    let o = b.run(
        &mut std::io::Cursor::new(b"garbage\n".to_vec()),
        &mut Broken,
        &mut err,
        &|t| t.to_string(),
    );
    assert_eq!(o, Outcome::Io);
}
