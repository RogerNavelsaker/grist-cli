mod common;

use common::{Mock, Reply};
use grist_cli::registry::{self, Operation};
use grist_cli::request::{self, Body, FormField, FormValue, Params};
use grist_cli::transport::{self, Error};

const TRICKY: &str = "a b/c%é?#&=+";
const TRICKY_ENCODED: &str = "a%20b%2Fc%25%C3%A9%3F%23%26%3D%2B";

fn ok_mock() -> Mock {
    Mock::start(|_| Reply::json("{}"))
}

fn origin(m: &Mock) -> url::Url {
    transport::parse_origin(&m.origin).unwrap()
}

/// Independent oracle: expected wire path for an operation given TRICKY for every path param.
fn expected_path(op: &Operation) -> String {
    let mut p = format!("/api{}", op.path);
    for name in &op.path_params {
        p = p.replace(&format!("{{{name}}}"), TRICKY_ENCODED);
    }
    p
}

fn params_for(op: &Operation) -> Params {
    Params {
        path: op
            .path_params
            .iter()
            .map(|n| (n.clone(), TRICKY.into()))
            .collect(),
        query: op
            .required_query_params
            .iter()
            .map(|n| (n.clone(), TRICKY.into()))
            .collect(),
        headers: op
            .header_params
            .iter()
            .map(|n| (n.clone(), "v".into()))
            .collect(),
    }
}

fn body_for(op: &Operation) -> Body {
    if op.request_content_types.iter().any(|c| c == request::JSON) {
        Body::Json(br#"{"k":"v"}"#.to_vec())
    } else if op
        .request_content_types
        .iter()
        .any(|c| c == request::MULTIPART)
    {
        Body::Multipart(vec![FormField {
            name: "upload".into(),
            value: FormValue::File {
                filename: "f.bin".into(),
                content_type: "application/octet-stream".into(),
                data: vec![0, 159, 255],
            },
        }])
    } else {
        Body::None
    }
}

#[test]
fn every_registry_operation_executes_with_correct_wire_format() {
    let reg = registry::load();
    assert_eq!(reg.operations.len(), 120);
    let m = ok_mock();
    for op in &reg.operations {
        let prepared = request::prepare_operation(op, &params_for(op), &body_for(op))
            .unwrap_or_else(|e| panic!("{}: {e}", op.id));
        let resp = transport::execute(&origin(&m), &prepared, None).unwrap();
        assert_eq!(resp.status, 200, "{}", op.id);
        let rec = m.requests().pop().unwrap();
        assert_eq!(rec.method, op.method, "{}", op.id);
        let (path, query) = rec.target.split_once('?').unwrap_or((&rec.target, ""));
        assert_eq!(path, expected_path(op), "{}", op.id);
        let want_q: Vec<String> = op
            .required_query_params
            .iter()
            .map(|n| format!("{n}={TRICKY_ENCODED}"))
            .collect();
        assert_eq!(query, want_q.join("&"), "{}", op.id);
        // Encoded path params never add segments.
        assert_eq!(
            path.matches('/').count(),
            format!("/api{}", op.path).matches('/').count()
        );
        for h in &op.header_params {
            assert_eq!(rec.header(h), Some("v"), "{} header {h}", op.id);
        }
        if op.request_content_types.is_empty() {
            assert!(rec.body.is_empty(), "{}", op.id);
            assert!(rec.header("content-type").is_none(), "{}", op.id);
        } else {
            let ct = rec.header("content-type").unwrap();
            assert!(
                ct.starts_with(request::JSON) || ct.starts_with(request::MULTIPART),
                "{}",
                op.id
            );
            assert!(!rec.body.is_empty());
        }
    }
    assert_eq!(m.requests().len(), 120);
}

#[test]
fn query_values_and_names_are_percent_encoded() {
    let reg = registry::load();
    let op = registry::find(&reg, "listRecords").unwrap();
    let p = Params {
        path: vec![("docId".into(), "d".into()), ("tableId".into(), "T".into())],
        query: vec![
            ("filter".into(), r#"{"a":[1,2]}"#.into()),
            ("limit".into(), "5".into()),
        ],
        headers: vec![("X-Sort".into(), "-age".into())],
    };
    let prepared = request::prepare_operation(op, &p, &Body::None).unwrap();
    assert_eq!(
        prepared.target,
        "/api/docs/d/tables/T/records?filter=%7B%22a%22%3A%5B1%2C2%5D%7D&limit=5"
    );
}

#[test]
fn json_body_is_sent_verbatim_with_content_type() {
    let reg = registry::load();
    let op = registry::find(&reg, "addRecords").unwrap();
    let m = ok_mock();
    let p = Params {
        path: vec![("docId".into(), "d".into()), ("tableId".into(), "T".into())],
        ..Default::default()
    };
    let body = r#"{"records":[{"fields":{"n":"é"}}]}"#.as_bytes().to_vec();
    let prepared = request::prepare_operation(op, &p, &Body::Json(body.clone())).unwrap();
    transport::execute(&origin(&m), &prepared, None).unwrap();
    let rec = &m.requests()[0];
    assert_eq!(rec.method, "POST");
    assert_eq!(rec.header("content-type"), Some("application/json"));
    assert_eq!(rec.body, body);
}

#[test]
fn multipart_body_is_rfc7578_with_binary_file_and_text_field() {
    let fields = vec![
        FormField {
            name: "documentName".into(),
            value: FormValue::Text("My \"Doc\"".into()),
        },
        FormField {
            name: "upload".into(),
            value: FormValue::File {
                filename: "a\"b.grist".into(),
                content_type: "application/x-sqlite3".into(),
                data: vec![0, 1, 2, 255, 254, b'\r', b'\n'],
            },
        },
    ];
    let (ct, bytes) = request::encode_multipart(&fields).unwrap();
    let boundary = ct.strip_prefix("multipart/form-data; boundary=").unwrap();
    let (ct2, bytes2) = request::encode_multipart(&fields).unwrap();
    assert_eq!(
        (ct.as_str(), &bytes),
        (ct2.as_str(), &bytes2),
        "deterministic"
    );
    let mut want = Vec::new();
    want.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"documentName\"\r\n\r\nMy \"Doc\"\r\n").as_bytes());
    want.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a%22b.grist\"\r\nContent-Type: application/x-sqlite3\r\n\r\n").as_bytes());
    want.extend_from_slice(&[0, 1, 2, 255, 254, b'\r', b'\n']);
    want.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    assert_eq!(bytes, want);
}

#[test]
fn multipart_boundary_avoids_collisions_and_rejects_header_injection() {
    let seed = request::encode_multipart(&[FormField {
        name: "a".into(),
        value: FormValue::Text("x".into()),
    }])
    .unwrap()
    .0;
    let first = seed.rsplit('=').next().unwrap().to_string();
    // Part whose data contains the would-be boundary forces a different one.
    let hostile = vec![FormField {
        name: "a".into(),
        value: FormValue::Text(first.clone()),
    }];
    let (ct, bytes) = request::encode_multipart(&hostile).unwrap();
    let b = ct.rsplit('=').next().unwrap();
    assert_eq!(
        bytes
            .windows(b.len())
            .filter(|w| *w == b.as_bytes())
            .count(),
        2
    );
    for bad in [
        FormField {
            name: "a\r\nX: y".into(),
            value: FormValue::Text("v".into()),
        },
        FormField {
            name: "a".into(),
            value: FormValue::File {
                filename: "f\n".into(),
                content_type: "t".into(),
                data: vec![],
            },
        },
        FormField {
            name: "a".into(),
            value: FormValue::File {
                filename: "f".into(),
                content_type: "t\r\nX: y".into(),
                data: vec![],
            },
        },
    ] {
        assert!(request::encode_multipart(&[bad]).is_err());
    }
}

#[test]
fn form_arg_parsing_reads_files_with_options() {
    let dir = std::env::temp_dir().join(format!("grist-cli-form-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("up.bin");
    std::fs::write(&f, [1u8, 2, 3]).unwrap();
    let field = request::parse_form_arg(&format!(
        "upload=@{};type=image/png;filename=x.png",
        f.display()
    ))
    .unwrap();
    assert_eq!(
        field.value,
        FormValue::File {
            filename: "x.png".into(),
            content_type: "image/png".into(),
            data: vec![1, 2, 3]
        }
    );
    let plain = request::parse_form_arg(&format!("upload=@{}", f.display())).unwrap();
    assert!(
        matches!(plain.value, FormValue::File { ref filename, ref content_type, .. } if filename == "up.bin" && content_type == "application/octet-stream")
    );
    assert_eq!(
        request::parse_form_arg("n=v").unwrap().value,
        FormValue::Text("v".into())
    );
    assert!(request::parse_form_arg("n=@/nonexistent/zzz").is_err());
    assert!(request::parse_form_arg(&format!("n=@{};bogus=1", f.display())).is_err());
    assert!(request::parse_form_arg("novalue").is_err());
    assert!(request::parse_form_arg("n=@/").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn binary_response_bytes_roundtrip_unmodified() {
    let blob: Vec<u8> = (0..=255u8).collect();
    let b2 = blob.clone();
    let m = Mock::start(move |_| Reply::binary("application/x-sqlite3", &b2));
    let reg = registry::load();
    let op = registry::find(&reg, "downloadDoc").unwrap();
    let p = Params {
        path: vec![("docId".into(), "d".into())],
        ..Default::default()
    };
    let prepared = request::prepare_operation(op, &p, &Body::None).unwrap();
    let r = transport::execute(&origin(&m), &prepared, None).unwrap();
    assert_eq!(r.body, blob);
    assert_eq!(r.content_type.as_deref(), Some("application/x-sqlite3"));
}

#[test]
fn http_errors_are_returned_with_status_and_body() {
    let m = Mock::start(|_| Reply::status(404, r#"{"error":"not found"}"#));
    let prepared =
        request::prepare_raw("GET", "/api/orgs", &Params::default(), &Body::None).unwrap();
    let r = transport::execute(&origin(&m), &prepared, None).unwrap();
    assert_eq!(
        (r.status, r.body.as_slice()),
        (404, br#"{"error":"not found"}"#.as_slice())
    );
}

#[test]
fn connection_failure_is_a_transport_error() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let prepared =
        request::prepare_raw("GET", "/api/orgs", &Params::default(), &Body::None).unwrap();
    let e =
        transport::execute(&transport::parse_origin(&dead).unwrap(), &prepared, None).unwrap_err();
    assert!(matches!(e, Error::Transport(_)), "{e}");
}

#[test]
fn bearer_token_attached_on_loopback_and_refused_over_remote_http() {
    let m = ok_mock();
    let prepared =
        request::prepare_raw("GET", "/api/orgs", &Params::default(), &Body::None).unwrap();
    transport::execute(&origin(&m), &prepared, Some("secret")).unwrap();
    assert_eq!(
        m.requests()[0].header("authorization"),
        Some("Bearer secret")
    );
    let remote = transport::parse_origin("http://grist.example.invalid").unwrap();
    let e = transport::execute(&remote, &prepared, Some("secret")).unwrap_err();
    assert!(matches!(e, Error::Usage(_)), "{e}");
    for loop_ in ["http://localhost:1", "http://[::1]:1", "http://127.0.0.1:1"] {
        // Loopback forms pass the credential guard (and then fail to connect).
        let e = transport::execute(
            &transport::parse_origin(loop_).unwrap(),
            &prepared,
            Some("s"),
        )
        .unwrap_err();
        assert!(matches!(e, Error::Transport(_)), "{loop_}: {e}");
    }
}

#[test]
fn same_origin_redirects_follow_http_semantics() {
    let m = Mock::start(|r| match r.target.as_str() {
        "/api/a" => Reply::redirect(307, "/api/b"),
        "/api/b" => Reply::json("{}"),
        "/api/c" => Reply::redirect(303, "/api/b"),
        "/api/d" => Reply::redirect(302, "http://127.0.0.1:0/ignored"),
        "/api/loop" => Reply::redirect(302, "/api/loop"),
        "/api/nolocation" => Reply {
            status: 302,
            headers: vec![],
            body: vec![],
        },
        _ => Reply::status(500, "unexpected"),
    });
    let body = Body::Json(br#"{"x":1}"#.to_vec());
    let o = origin(&m);

    let p = request::prepare_raw("POST", "/api/a", &Params::default(), &body).unwrap();
    assert_eq!(
        transport::execute(&o, &p, Some("t"))
            .unwrap()
            .final_url
            .path(),
        "/api/b"
    );
    let log = m.requests();
    assert_eq!(
        (log[1].method.as_str(), log[1].body.as_slice()),
        ("POST", br#"{"x":1}"#.as_slice()),
        "307 replays method+body"
    );
    assert_eq!(log[1].header("authorization"), Some("Bearer t"));

    let p = request::prepare_raw("POST", "/api/c", &Params::default(), &body).unwrap();
    transport::execute(&o, &p, None).unwrap();
    let log = m.requests();
    let last = log.last().unwrap();
    assert_eq!(
        (last.method.as_str(), last.body.len()),
        ("GET", 0),
        "303 becomes GET without body"
    );
    assert!(last.header("content-type").is_none());

    // 302 to a different port (127.0.0.1:0 is another origin) is refused.
    let p = request::prepare_raw("GET", "/api/d", &Params::default(), &Body::None).unwrap();
    assert!(matches!(
        transport::execute(&o, &p, Some("t")).unwrap_err(),
        Error::Redirect(_)
    ));

    let p = request::prepare_raw("GET", "/api/loop", &Params::default(), &Body::None).unwrap();
    let e = transport::execute(&o, &p, None).unwrap_err();
    assert!(
        matches!(e, Error::Redirect(ref s) if s.contains("more than")),
        "{e}"
    );

    let p =
        request::prepare_raw("GET", "/api/nolocation", &Params::default(), &Body::None).unwrap();
    assert!(matches!(
        transport::execute(&o, &p, None).unwrap_err(),
        Error::Redirect(_)
    ));
}

#[test]
fn cross_origin_redirect_is_refused_and_never_contacted() {
    let target = ok_mock();
    let t_origin = target.origin.clone();
    let src = Mock::start(move |_| Reply::redirect(307, &format!("{t_origin}/api/steal")));
    let p = request::prepare_raw("GET", "/api/orgs", &Params::default(), &Body::None).unwrap();
    let e = transport::execute(&origin(&src), &p, Some("secret")).unwrap_err();
    assert!(
        matches!(e, Error::Redirect(ref s) if s.contains("cross-origin")),
        "{e}"
    );
    assert!(
        target.requests().is_empty(),
        "cross-origin host must receive nothing"
    );
}

#[test]
fn head_redirected_via_303_stays_head() {
    let m = Mock::start(|r| {
        if r.target == "/api/x" {
            Reply::redirect(303, "/api/y")
        } else {
            Reply::json("")
        }
    });
    let p = request::prepare_raw("HEAD", "/api/x", &Params::default(), &Body::None).unwrap();
    transport::execute(&origin(&m), &p, None).unwrap();
    assert_eq!(m.requests()[1].method, "HEAD");
}

#[test]
fn operation_validation_errors() {
    let reg = registry::load();
    let op = registry::find(&reg, "listRecords").unwrap();
    let base = Params {
        path: vec![("docId".into(), "d".into()), ("tableId".into(), "T".into())],
        ..Default::default()
    };
    let err = |p: &Params, b: &Body| request::prepare_operation(op, p, b).unwrap_err();
    assert!(err(&Params::default(), &Body::None).contains("missing path parameter"));
    let mut p = base.clone();
    p.path.push(("nope".into(), "1".into()));
    assert!(err(&p, &Body::None).contains("no path parameter"));
    let mut p = base.clone();
    p.path.push(("docId".into(), "again".into()));
    assert!(err(&p, &Body::None).contains("more than once"));
    for bad in ["", ".", ".."] {
        let mut p = base.clone();
        p.path[0].1 = bad.into();
        assert!(err(&p, &Body::None).contains("must not be empty"));
    }
    let mut p = base.clone();
    p.query.push(("bogus".into(), "1".into()));
    assert!(err(&p, &Body::None).contains("no query parameter"));
    let mut p = base.clone();
    p.headers.push(("Cookie".into(), "a".into()));
    assert!(err(&p, &Body::None).contains("managed by grist"));
    let mut p = base.clone();
    p.headers.push(("Weird".into(), "a".into()));
    assert!(err(&p, &Body::None).contains("does not declare header"));
    assert!(err(&base, &Body::Json(b"{}".to_vec())).contains("does not accept"));
    let add = registry::find(&reg, "addRecords").unwrap();
    assert!(request::prepare_operation(add, &base, &Body::None)
        .unwrap_err()
        .contains("requires a request body"));
    assert!(
        request::prepare_operation(add, &base, &Body::Json(b"{nope".to_vec()))
            .unwrap_err()
            .contains("not valid JSON")
    );
    assert!(
        request::prepare_operation(add, &base, &Body::Multipart(vec![]))
            .unwrap_err()
            .contains("at least one")
    );
    assert!(request::prepare_operation(
        add,
        &base,
        &Body::Multipart(vec![FormField {
            name: "a".into(),
            value: FormValue::Text("b".into())
        }])
    )
    .unwrap_err()
    .contains("does not accept"));
    let dl = registry::find(&reg, "downloadDocCsv").unwrap();
    let dp = Params {
        path: vec![("docId".into(), "d".into())],
        ..Default::default()
    };
    assert!(request::prepare_operation(dl, &dp, &Body::None)
        .unwrap_err()
        .contains("missing required query parameter"));
}

#[test]
fn raw_request_validation() {
    let e =
        |m: &str, p: &str| request::prepare_raw(m, p, &Params::default(), &Body::None).unwrap_err();
    assert!(e("TRACE", "/api/x").contains("unsupported method"));
    for bad in [
        "/orgs",
        "https://evil.example/api/x",
        "//evil.example/api/x",
        "/apix",
        "api/x",
    ] {
        assert!(e("GET", bad).contains("starting with /api"), "{bad}");
    }
    for bad in [
        "/api/a b",
        "/api/a#f",
        "/api/a\\b",
        "/api/é",
        "/api/a\r\nX: y",
    ] {
        assert!(e("GET", bad).contains("printable ASCII"), "{bad}");
    }
    for bad in ["/api/../x", "/api/%2e%2E/x", "/api/./x"] {
        assert!(e("GET", bad).contains("`.` or `..`"), "{bad}");
    }
    let ok = |p: &str, q: &[(&str, &str)]| {
        let params = Params {
            query: q
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        };
        request::prepare_raw("get", p, &params, &Body::None)
            .unwrap()
            .target
    };
    assert_eq!(ok("/api", &[]), "/api");
    assert_eq!(
        ok("/api/orgs?a=%20b", &[("c", "d e")]),
        "/api/orgs?a=%20b&c=d%20e"
    );
    assert_eq!(ok("/api?", &[]), "/api");
    assert_eq!(ok("/api/x", &[("k", "v")]), "/api/x?k=v");
    assert!(request::parse_kv("=v").is_err());
    assert_eq!(
        request::parse_header("X-A:  b ").unwrap(),
        ("X-A".into(), "b".into())
    );
    assert!(request::parse_header("nocolon").is_err());
    let hdr = |n: &str, v: &str| {
        request::prepare_raw(
            "GET",
            "/api/x",
            &Params {
                headers: vec![(n.into(), v.into())],
                ..Default::default()
            },
            &Body::None,
        )
    };
    assert!(hdr("Bad Name", "v").is_err());
    assert!(hdr("X-A", "v\r\nInjected: 1").is_err());
    assert!(hdr("Authorization", "Bearer x").is_err());
    assert!(hdr("X-A", "ok").is_ok());
}

#[test]
fn origin_validation() {
    for ok in [
        "https://docs.getgrist.com",
        "http://127.0.0.1:8484/",
        "https://team.getgrist.com",
    ] {
        transport::parse_origin(ok).unwrap();
    }
    for bad in [
        "docs.getgrist.com",
        "ftp://x",
        "https://x/sub",
        "https://x/?q=1",
        "https://x/#f",
        "https://u:p@x",
        "https://u@x",
        "file:///etc",
    ] {
        assert!(
            matches!(transport::parse_origin(bad), Err(Error::Usage(_))),
            "{bad}"
        );
    }
}
