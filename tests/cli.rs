mod common;

use common::{Mock, Reply};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn grist(origin: &str, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_grist"));
    cmd.args(args)
        .env("GRIST_BASE_URL", origin)
        .env("GRIST_API_KEY", "test-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut si = child.stdin.take().unwrap();
    if let Some(b) = stdin {
        si.write_all(b).unwrap();
    }
    drop(si);
    child.wait_with_output().unwrap()
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("grist-cli-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn call_encodes_path_query_and_prints_json() {
    let m = Mock::start(|_| Reply::json(r#"{"records":[]}"#));
    let o = grist(
        &m.origin,
        &[
            "api",
            "call",
            "listRecords",
            "-p",
            "docId=a/b",
            "-p",
            "tableId=T 1",
            "-q",
            "limit=2",
            "-H",
            "X-Sort: -n",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(o.stdout, br#"{"records":[]}"#);
    let r = &m.requests()[0];
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("GET", "/api/docs/a%2Fb/tables/T%201/records?limit=2")
    );
    assert_eq!(r.header("x-sort"), Some("-n"));
    assert_eq!(r.header("authorization"), Some("Bearer test-token"));
}

#[test]
fn call_reads_json_from_stdin_file_and_literal() {
    let m = Mock::start(|_| Reply::json("{}"));
    let base = [
        "api",
        "call",
        "addRecords",
        "-p",
        "docId=d",
        "-p",
        "tableId=T",
    ];
    let file = tmp("body.json");
    std::fs::write(&file, br#"{"from":"file"}"#).unwrap();
    let at = format!("@{}", file.display());
    for (json, stdin, want) in [
        (
            "-",
            Some(br#"{"from":"stdin"}"#.as_slice()),
            r#"{"from":"stdin"}"#,
        ),
        (at.as_str(), None, r#"{"from":"file"}"#),
        (r#"{"from":"literal"}"#, None, r#"{"from":"literal"}"#),
    ] {
        let mut args = base.to_vec();
        args.extend(["--json", json]);
        let o = grist(&m.origin, &args, stdin);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(m.requests().last().unwrap().body, want.as_bytes());
    }
}

#[test]
fn call_multipart_upload_and_binary_download_to_file() {
    let blob: Vec<u8> = (0..=255u8).rev().collect();
    let b2 = blob.clone();
    let m = Mock::start(move |r| {
        if r.method == "GET" {
            Reply::binary("application/x-sqlite3", &b2)
        } else {
            Reply::json("[1]")
        }
    });
    let up = tmp("up.bin");
    std::fs::write(&up, &blob).unwrap();
    let form = format!("upload=@{};type=application/octet-stream", up.display());
    let o = grist(
        &m.origin,
        &[
            "api",
            "call",
            "uploadAttachments",
            "-p",
            "docId=d",
            "-F",
            &form,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = &m.requests()[0];
    assert!(r
        .header("content-type")
        .unwrap()
        .starts_with("multipart/form-data; boundary="));
    assert!(r.body.windows(blob.len()).any(|w| w == blob.as_slice()));

    let out = tmp("down.grist");
    let o = grist(
        &m.origin,
        &[
            "api",
            "call",
            "downloadDoc",
            "-p",
            "docId=d",
            "-o",
            out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(std::fs::read(&out).unwrap(), blob);
    assert!(o.stdout.is_empty());
    // Binary on a non-tty stdout is allowed.
    let o = grist(
        &m.origin,
        &["api", "call", "downloadDoc", "-p", "docId=d"],
        None,
    );
    assert_eq!(o.stdout, blob);
}

#[test]
fn request_command_hits_arbitrary_api_path() {
    let m = Mock::start(|_| Reply::json("{}"));
    let o = grist(
        &m.origin,
        &[
            "request",
            "post",
            "/api/orgs?x=1",
            "-q",
            "y=a b",
            "--json",
            r#"{"a":1}"#,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = &m.requests()[0];
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("POST", "/api/orgs?x=1&y=a%20b")
    );
    assert_eq!(r.body, br#"{"a":1}"#);
}

#[test]
fn exit_codes_distinguish_usage_http_and_transport_failures() {
    let m = Mock::start(|_| Reply::status(403, "denied"));
    let o = grist(&m.origin, &["request", "GET", "/api/orgs"], None);
    assert_eq!(o.status.code(), Some(4));
    assert!(stderr(&o).contains("HTTP 403") && stderr(&o).contains("denied"));

    for args in [
        vec!["request", "GET", "/etc/passwd"],
        vec!["api", "call", "nope"],
        vec!["api", "call", "listRecords"],
        vec!["request", "GET", "/api/x", "-q", "bad"],
        vec!["request", "GET", "/api/x", "--json", "{bad"],
        vec!["request", "GET", "/api/x", "-F", "bad"],
        vec!["request", "GET", "/api/x", "--json", "@/nonexistent/zzz"],
    ] {
        let o = grist(&m.origin, &args, None);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
    }
    let o = grist("https://x/sub", &["request", "GET", "/api/x"], None);
    assert_eq!(o.status.code(), Some(2));

    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let o = grist(&dead, &["request", "GET", "/api/x"], None);
    assert_eq!(o.status.code(), Some(3));
    let o = grist(
        &m.origin,
        &["request", "GET", "/api/x", "-o", "/nonexistent-dir/x"],
        None,
    );
    assert_eq!(
        o.status.code(),
        Some(4),
        "http error reported before output"
    );
    let ok = Mock::start(|_| Reply::json("{}"));
    let o = grist(
        &ok.origin,
        &["request", "GET", "/api/x", "-o", "/nonexistent-dir/x"],
        None,
    );
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn cli_refuses_cross_origin_redirect() {
    let target = Mock::start(|_| Reply::json("{}"));
    let t = target.origin.clone();
    let src = Mock::start(move |_| Reply::redirect(302, &format!("{t}/api/x")));
    let o = grist(&src.origin, &["request", "GET", "/api/x"], None);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("cross-origin"));
    assert!(target.requests().is_empty());
}

#[test]
fn describe_and_list_still_work_and_mention_call() {
    let o = grist(
        "http://unused",
        &["api", "describe", "downloadDocCsv"],
        None,
    );
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        s.contains("required qry: tableId") && s.contains("grist api call downloadDocCsv"),
        "{s}"
    );
    let o = grist(
        "http://unused",
        &["api", "describe", "addRecords", "--json"],
        None,
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"request_content_types\""));
    assert_eq!(
        grist("http://unused", &["api", "describe", "zzz"], None)
            .status
            .code(),
        Some(2)
    );
    let o = grist(
        "http://unused",
        &["api", "list", "--tag", "docs", "--json"],
        None,
    );
    assert!(o.status.success());
    let o = grist("http://unused", &["api", "list"], None);
    assert_eq!(String::from_utf8_lossy(&o.stdout).lines().count(), 120);
}
