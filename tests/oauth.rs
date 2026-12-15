//! OAuth profile mode against loopback mocks only: authorization code + PKCE (S256) + state,
//! exact loopback callback, trusted issuer/endpoint validation, credential separation.
mod common;

use base64::Engine;
use common::{Machine, Mock, Output, Reply};
use grist_cli::credstore::{CredentialStore, Kind, Secret};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

const ACCESS: &str = "grist_at_ACCESS-7c1e";
const REFRESH: &str = "grist_rt_REFRESH-9d2f";
const CLIENT_SECRET: &str = "client-secret-5b8a";
const CODE: &str = "authcode-3e6b";

#[derive(Clone, Default)]
struct Opts {
    issuer: Option<String>,
    issuer_slash: bool,
    no_s256: bool,
    auth_origin: Option<String>,
    token_origin: Option<String>,
    discovery_status: Option<u16>,
    methods: Option<Vec<&'static str>>,
    iss_param: bool,
    token_reply: Option<(u16, &'static str)>,
    redirect_api_to: Option<String>,
}

#[derive(Default)]
struct Shared {
    challenge: Option<String>,
    redirect: Option<String>,
    auth_url: Option<url::Url>,
    token_form: Option<Vec<(String, String)>>,
    token_auth: Option<String>,
}

type Sh = Arc<Mutex<Shared>>;

fn form(b: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(b)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn server(o: Opts) -> (Mock, Sh) {
    let sh: Sh = Arc::default();
    let sh2 = sh.clone();
    let m = Mock::start(move |r| {
        let origin = format!("http://{}", r.header("host").unwrap());
        let path = r.target.split('?').next().unwrap();
        match path {
            "/.well-known/oauth-authorization-server" => {
                if let Some(s) = o.discovery_status {
                    return Reply::status(s, "no");
                }
                let methods = o
                    .methods
                    .clone()
                    .unwrap_or(vec!["client_secret_basic", "none"]);
                let md = serde_json::json!({
                    "issuer": o.issuer.clone().unwrap_or(if o.issuer_slash { format!("{origin}/") } else { origin.clone() }),
                    "authorization_endpoint": format!("{}/oidc/auth", o.auth_origin.clone().unwrap_or(origin.clone())),
                    "token_endpoint": format!("{}/oidc/token", o.token_origin.clone().unwrap_or(origin.clone())),
                    "code_challenge_methods_supported": if o.no_s256 { vec!["plain"] } else { vec!["S256"] },
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "response_types_supported": ["code"],
                    "token_endpoint_auth_methods_supported": methods,
                    "authorization_response_iss_parameter_supported": o.iss_param,
                });
                Reply::json(&md.to_string())
            }
            "/oidc/token" => {
                let f = form(&r.body);
                let mut s = sh2.lock().unwrap();
                s.token_form = Some(f.clone());
                s.token_auth = r.header("authorization").map(String::from);
                if let Some((st, b)) = o.token_reply {
                    return Reply {
                        status: st,
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body: b.as_bytes().to_vec(),
                    };
                }
                let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                let verifier = get("code_verifier").unwrap_or_default();
                let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(Sha256::digest(verifier.as_bytes()));
                let ok = get("grant_type").as_deref() == Some("authorization_code")
                    && get("code").as_deref() == Some(CODE)
                    && Some(challenge) == s.challenge
                    && get("redirect_uri") == s.redirect;
                if ok {
                    Reply::json(&format!(
                        r#"{{"access_token":"{ACCESS}","token_type":"Bearer","expires_in":3600,"scope":"doc:read","refresh_token":"{REFRESH}"}}"#
                    ))
                } else {
                    Reply::status(400, r#"{"error":"invalid_grant"}"#)
                }
            }
            "/api/docs/D1/tables" => {
                if let Some(to) = &o.redirect_api_to {
                    return Reply::redirect(302, to);
                }
                if r.header("authorization") == Some(&format!("Bearer {ACCESS}")) {
                    Reply::json(r#"{"tables":[]}"#)
                } else {
                    Reply::status(401, "unauthorized")
                }
            }
            _ => Reply::status(404, "nf"),
        }
    });
    (m, sh)
}

#[derive(Clone, Copy, PartialEq)]
enum Cb {
    Good,
    WrongState,
    Denied,
    BadIss,
    NoIss,
    Strays,
    Silent,
}

fn http_get(addr: &str, host: &str, target: &str) {
    if let Ok(mut s) = TcpStream::connect(addr) {
        let _ = write!(
            s,
            "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
}

/// Fake browser: records the authorization request, then calls the redirect URI like a browser.
fn browser(sh: Sh, cb: Cb) -> impl Fn(&str) {
    move |u: &str| {
        let url = url::Url::parse(u).unwrap();
        let q: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let get = |k: &str| q.iter().find(|(n, _)| n == k).unwrap().1.clone();
        {
            let mut s = sh.lock().unwrap();
            s.challenge = Some(get("code_challenge"));
            s.redirect = Some(get("redirect_uri"));
            s.auth_url = Some(url.clone());
        }
        if cb == Cb::Silent {
            return;
        }
        let ru = url::Url::parse(&get("redirect_uri")).unwrap();
        let addr = format!("127.0.0.1:{}", ru.port().unwrap());
        let host = format!("{}:{}", ru.host_str().unwrap(), ru.port().unwrap());
        let issuer = url.origin().ascii_serialization();
        let state = if cb == Cb::WrongState {
            "forged".into()
        } else {
            get("state")
        };
        let mut query = vec![("state", state)];
        match cb {
            Cb::Denied => query.push(("error", "access_denied".into())),
            _ => query.push(("code", CODE.into())),
        }
        match cb {
            Cb::BadIss => query.push(("iss", "http://127.0.0.1:1".into())),
            Cb::NoIss => {}
            _ => query.push(("iss", issuer)),
        }
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query)
            .finish();
        let path = ru.path().to_string();
        std::thread::spawn(move || {
            if cb == Cb::Strays {
                http_get(&addr, &host, "/favicon.ico");
                http_get(&addr, "evil.example:80", &format!("{path}?{qs}"));
            }
            http_get(&addr, &host, &format!("{path}?{qs}"));
        });
    }
}

fn redirect_uri() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!(
        "http://127.0.0.1:{}/callback",
        l.local_addr().unwrap().port()
    )
}

fn create(m: &Machine, name: &str, origin: &str, redirect: &str, secret: bool) -> Output {
    m.run(
        &[
            "auth",
            "create",
            name,
            "--base-url",
            origin,
            "--auth",
            "oauth",
            "--client-id",
            "cid-1",
            "--redirect-uri",
            redirect,
        ]
        .into_iter()
        .chain(secret.then_some("--client-secret-stdin"))
        .collect::<Vec<_>>(),
        secret.then_some(format!("{CLIENT_SECRET}\n").as_bytes()),
    )
}

fn login(m: &Machine, name: &str, sh: &Sh, cb: Cb, extra: &[&str]) -> Output {
    let b = browser(sh.clone(), cb);
    let mut a = vec!["--profile", name, "auth", "login"];
    a.extend(extra);
    m.run_browser(&a, None, &b)
}

fn token(m: &Machine, origin: &str, name: &str) -> Option<Secret> {
    m.store.fetch(Kind::OAuthToken, origin, name).unwrap()
}

fn assert_no_secrets(m: &Machine, o: &Output) {
    let mut all = o.out() + &o.err();
    for e in std::fs::read_dir(&m.config_dir).unwrap().flatten() {
        all += &String::from_utf8_lossy(&std::fs::read(e.path()).unwrap());
    }
    for s in [ACCESS, REFRESH, CLIENT_SECRET, CODE] {
        assert!(!all.contains(s), "secret {s} leaked: {all}");
    }
}

fn expect_login_fail(o: Opts, cb: Cb, extra: &[&str], needle: &str) -> (Mock, Sh, Machine, String) {
    let (srv, sh) = server(o);
    let m = Machine::new("fail");
    let ru = redirect_uri();
    assert!(create(&m, "w", &srv.origin, &ru, true).status.success());
    let o = login(&m, "w", &sh, cb, extra);
    assert!(!o.status.success(), "login should fail: {}", o.out());
    assert!(
        o.err().contains(needle),
        "wanted `{needle}` in: {}",
        o.err()
    );
    assert!(token(&m, &srv.origin, "w").is_none(), "no token on failure");
    assert_no_secrets(&m, &o);
    (srv, sh, m, ru)
}

fn token_requests(s: &Mock) -> usize {
    s.requests()
        .iter()
        .filter(|r| r.target == "/oidc/token")
        .count()
}

// ---------------- success ----------------

#[test]
fn confidential_login_then_read_only_call_with_pkce_and_state() {
    let (srv, sh) = server(Opts {
        iss_param: true,
        ..Opts::default()
    });
    let m = Machine::new("ok");
    let ru = redirect_uri();
    let o = create(&m, "w", &srv.origin, &ru, true);
    assert!(o.status.success(), "{}", o.err());
    let cfg = std::fs::read_to_string(m.config_dir.join("profiles.json")).unwrap();
    assert!(
        cfg.contains("\"auth\": \"oauth\"") && cfg.contains("cid-1") && cfg.contains("doc:read")
    );

    let o = login(&m, "w", &sh, Cb::Good, &[]);
    assert!(o.status.success(), "{}", o.err());
    assert_no_secrets(&m, &o);

    // authorization request: code flow, S256, state, exact redirect, minimal scope
    let s = sh.lock().unwrap();
    let u = s.auth_url.clone().unwrap();
    assert_eq!(u.path(), "/oidc/auth");
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["client_id"], "cid-1");
    assert_eq!(q["scope"], "doc:read");
    assert_eq!(q["redirect_uri"], ru);
    assert!(q["state"].len() >= 43 && q["code_challenge"].len() == 43);
    // token request: verifier matches challenge, secret via Basic, no refresh scope requested
    let f = s.token_form.clone().unwrap();
    assert!(f.iter().any(|(k, v)| k == "code_verifier" && v.len() >= 43));
    assert!(!f
        .iter()
        .any(|(k, _)| k == "client_secret" || k == "client_id"));
    assert!(s.token_auth.as_deref().unwrap().starts_with("Basic "));
    assert!(!q["scope"].contains("offline_access"));
    drop(s);
    // stored under the OAuth account only; refresh token is not kept
    let blob = token(&m, &srv.origin, "w").unwrap();
    assert!(blob.expose().contains(ACCESS) && !blob.expose().contains(REFRESH));
    assert!(
        m.store.get(&srv.origin, "w").unwrap().is_none(),
        "api-key account untouched"
    );

    // read-only REST call carries the access token only to the resource origin
    let o = m.run(
        &["--profile", "w", "--doc", "D1", "api", "call", "listTables"],
        None,
    );
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(o.out(), r#"{"tables":[]}"#);
    let last = srv.requests().pop().unwrap();
    assert_eq!(
        last.header("authorization"),
        Some(format!("Bearer {ACCESS}").as_str())
    );
    let o = m.run(&["--profile", "w", "auth", "status"], None);
    assert!(
        o.status.success()
            && o.out().contains("auth:     oauth")
            && o.out().contains("key:      stored")
    );
    assert_no_secrets(&m, &o);
}

#[test]
fn public_client_login_sends_client_id_without_secret() {
    let (srv, sh) = server(Opts::default());
    let m = Machine::new("pub");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    let o = login(&m, "w", &sh, Cb::Good, &[]);
    assert!(o.status.success(), "{}", o.err());
    let s = sh.lock().unwrap();
    assert!(s.token_auth.is_none());
    assert!(s
        .token_form
        .as_ref()
        .unwrap()
        .contains(&("client_id".into(), "cid-1".into())));
}

#[test]
fn stray_and_foreign_host_requests_are_ignored_until_the_real_callback() {
    let (srv, sh) = server(Opts::default());
    let m = Machine::new("stray");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), true)
        .status
        .success());
    let o = login(&m, "w", &sh, Cb::Strays, &[]);
    assert!(o.status.success(), "{}", o.err());
    assert!(token(&m, &srv.origin, "w").is_some());
}

// ---------------- login failures ----------------

#[test]
fn discovery_failures_are_refused_before_any_authorization() {
    for (o, needle) in [
        (
            Opts {
                issuer: Some("https://other.example".into()),
                ..Opts::default()
            },
            "differs from the profile origin",
        ),
        (
            Opts {
                no_s256: true,
                ..Opts::default()
            },
            "PKCE S256",
        ),
        (
            Opts {
                auth_origin: Some("https://evil.example".into()),
                ..Opts::default()
            },
            "not on the issuer origin",
        ),
        (
            Opts {
                token_origin: Some("http://127.0.0.1:9".into()),
                ..Opts::default()
            },
            "not on the issuer origin",
        ),
        (
            Opts {
                discovery_status: Some(404),
                ..Opts::default()
            },
            "HTTP 404",
        ),
    ] {
        let (srv, sh, _m, _) = expect_login_fail(o, Cb::Good, &[], needle);
        assert!(
            sh.lock().unwrap().auth_url.is_none(),
            "browser must not be opened"
        );
        assert_eq!(token_requests(&srv), 0);
    }
}

#[test]
fn issuer_with_trailing_slash_is_accepted_and_with_a_path_is_refused() {
    let (srv, sh) = server(Opts {
        issuer_slash: true,
        ..Opts::default()
    });
    let m = Machine::new("slash");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    assert!(login(&m, "w", &sh, Cb::Good, &[]).status.success());
    let (srv, _) = server(Opts {
        issuer: Some("http://127.0.0.1:1/x".into()),
        ..Opts::default()
    });
    let m = Machine::new("iss");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    let o = m.run(&["--profile", "w", "auth", "login"], None);
    assert!(!o.status.success() && o.err().contains("differs"));
}

#[test]
fn callback_failures_abort_without_token_request() {
    for (cb, o, needle) in [
        (Cb::WrongState, Opts::default(), "state"),
        (Cb::Denied, Opts::default(), "access_denied"),
        (Cb::BadIss, Opts::default(), "`iss` does not match"),
        (
            Cb::NoIss,
            Opts {
                iss_param: true,
                ..Opts::default()
            },
            "lacks the required `iss`",
        ),
    ] {
        let (srv, _, _m, _) = expect_login_fail(o, cb, &[], needle);
        assert_eq!(
            token_requests(&srv),
            0,
            "{needle}: code must not be exchanged"
        );
    }
}

#[test]
fn callback_wait_is_bounded() {
    let t = std::time::Instant::now();
    expect_login_fail(
        Opts::default(),
        Cb::Silent,
        &["--timeout-secs", "1"],
        "timed out",
    );
    assert!(t.elapsed().as_secs() < 10);
}

#[test]
fn token_endpoint_failures_store_nothing_and_leak_nothing() {
    for (o, needle) in [
        (
            Opts {
                token_reply: Some((
                    400,
                    r#"{"error":"invalid_client","error_description":"grist_at_ACCESS-7c1e"}"#,
                )),
                ..Opts::default()
            },
            "HTTP 400: invalid_client",
        ),
        (
            Opts {
                token_reply: Some((
                    200,
                    r#"{"access_token":"grist_at_ACCESS-7c1e","token_type":"mac"}"#,
                )),
                ..Opts::default()
            },
            "Bearer",
        ),
        (
            Opts {
                token_reply: Some((200, r#"{"token_type":"Bearer"}"#)),
                ..Opts::default()
            },
            "no usable access_token",
        ),
        (
            Opts {
                token_reply: Some((200, "<html>")),
                ..Opts::default()
            },
            "no usable access_token",
        ),
        (
            Opts {
                methods: Some(vec!["none"]),
                ..Opts::default()
            },
            "client_secret_basic",
        ),
    ] {
        let (srv, _, _m, _) = expect_login_fail(o.clone(), Cb::Good, &[], needle);
        if o.methods.is_some() {
            assert_eq!(token_requests(&srv), 0);
        }
    }
}

#[test]
fn occupied_redirect_port_fails_fast() {
    let (srv, sh) = server(Opts::default());
    let m = Machine::new("busy");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ru = format!(
        "http://127.0.0.1:{}/callback",
        l.local_addr().unwrap().port()
    );
    assert!(create(&m, "w", &srv.origin, &ru, false).status.success());
    let o = login(&m, "w", &sh, Cb::Good, &[]);
    assert!(
        !o.status.success() && o.err().contains("cannot listen"),
        "{}",
        o.err()
    );
    assert!(sh.lock().unwrap().auth_url.is_none());
}

// ---------------- create validation ----------------

#[test]
fn create_validates_client_settings_and_mode_flags() {
    let m = Machine::new("val");
    let base = [
        "auth",
        "create",
        "w",
        "--base-url",
        "http://127.0.0.1:9",
        "--auth",
        "oauth",
    ];
    let run = |extra: &[&str]| m.run(&[&base[..], extra].concat(), None);
    assert!(run(&[]).err().contains("--client-id"));
    assert!(run(&["--client-id", "c"]).err().contains("--redirect-uri"));
    for bad in [
        "https://127.0.0.1:8765/cb",
        "http://example.com:8765/cb",
        "http://127.0.0.1/cb",
        "http://127.0.0.1:0/cb",
        "http://127.0.0.1:8765/cb?x=1",
        "http://127.0.0.1:8765/cb#f",
        "http://u@127.0.0.1:8765/cb",
        "nonsense",
    ] {
        let o = run(&["--client-id", "c", "--redirect-uri", bad]);
        assert_eq!(o.status.code(), Some(2), "{bad}");
    }
    let o = run(&[
        "--client-id",
        "c",
        "--redirect-uri",
        "http://127.0.0.1:8765/cb",
        "--scope",
        "offline_access",
    ]);
    assert!(o.err().contains("offline_access"));
    let o = run(&[
        "--client-id",
        "c d",
        "--redirect-uri",
        "http://127.0.0.1:8765/cb",
    ]);
    assert!(o.err().contains("--client-id"));
    let o = run(&[
        "--client-id",
        "c",
        "--redirect-uri",
        "http://127.0.0.1:8765/cb",
        "--scope",
        "bad;scope",
    ]);
    assert!(o.err().contains("invalid scope"));
    assert!(
        !m.config_dir.join("profiles.json").exists(),
        "nothing persisted on usage errors"
    );
    // oauth-only flags are refused for api-key profiles
    let o = m.run(
        &[
            "auth",
            "create",
            "k",
            "--base-url",
            "http://127.0.0.1:9",
            "--client-id",
            "c",
        ],
        Some(b"key\n"),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(o.err().contains("--auth oauth"));
    // scopes dedupe and join
    let o = run(&[
        "--client-id",
        "c",
        "--redirect-uri",
        "http://localhost:8765/cb",
        "--scope",
        "doc:read doc:download",
        "--scope",
        "doc:read",
    ]);
    assert!(o.status.success(), "{}", o.err());
    let cfg = std::fs::read_to_string(m.config_dir.join("profiles.json")).unwrap();
    assert!(cfg.contains("doc:read doc:download\""), "{cfg}");
    // timeout flag only for OAuth, and bounded
    let o = m.run(
        &["--profile", "w", "auth", "login", "--timeout-secs", "0"],
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    m.create("k", "http://127.0.0.1:9", None, "key");
    let o = m.run(
        &["--profile", "k", "auth", "login", "--timeout-secs", "5"],
        Some(b"key\n"),
    );
    assert_eq!(o.status.code(), Some(2));
}

// ---------------- credential separation ----------------

fn store_token(m: &Machine, origin: &str, name: &str, expires_at: Option<u64>, issuer: &str) {
    let blob = serde_json::json!({"access_token": ACCESS, "expires_at": expires_at, "issuer": issuer, "scope": "doc:read"});
    m.store
        .put(
            Kind::OAuthToken,
            origin,
            name,
            &Secret::new(blob.to_string()),
        )
        .unwrap();
}

fn far() -> Option<u64> {
    Some(grist_cli::oauth::now() + 3600)
}

fn calls(m: &Machine, name: &str) -> Output {
    m.run(
        &[
            "--profile",
            name,
            "--doc",
            "D1",
            "api",
            "call",
            "listTables",
        ],
        None,
    )
}

#[test]
fn oauth_profile_never_uses_an_api_key_and_vice_versa() {
    let (srv, _) = server(Opts::default());
    let m = Machine::new("sep");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    m.store
        .set(&srv.origin, "w", &Secret::new("api-key-zzz"))
        .unwrap();
    let o = calls(&m, "w");
    assert_eq!(o.status.code(), Some(5), "{}", o.err());
    assert!(o.err().contains("no OAuth token"));
    assert!(
        srv.requests().is_empty(),
        "no request without an OAuth token"
    );
    assert_eq!(
        m.run(&["--profile", "w", "auth", "status"], None)
            .status
            .code(),
        Some(1)
    );

    // an api-key profile ignores an OAuth token stored for the same origin and name
    let m2 = m.sibling("sep2");
    assert!(m2
        .create("w", &srv.origin, None, "api-key-zzz")
        .status
        .success());
    store_token(&m2, &srv.origin, "w", far(), &srv.origin);
    m2.store.remove(Kind::ApiKey, &srv.origin, "w").unwrap();
    let o = calls(&m2, "w");
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("no stored key"));
    assert!(srv.requests().is_empty());
}

#[test]
fn token_is_bound_to_origin_profile_and_config_dir_aliasing_is_refused() {
    let (a, _) = server(Opts::default());
    let (b, _) = server(Opts::default());
    let m = Machine::new("bind");
    assert!(create(&m, "w", &a.origin, &redirect_uri(), false)
        .status
        .success());
    store_token(&m, &a.origin, "w", far(), &a.origin);
    assert!(calls(&m, "w").status.success());
    // metadata edited to point at server B: A's token is not found for B
    let p = m.config_dir.join("profiles.json");
    let edited = std::fs::read_to_string(&p)
        .unwrap()
        .replace(&a.origin, &b.origin);
    std::fs::write(&p, edited).unwrap();
    let o = calls(&m, "w");
    assert_eq!(o.status.code(), Some(5), "{}", o.err());
    assert!(b.requests().is_empty(), "A's token must never reach B");
    assert!(m
        .run(&["--profile", "w", "auth", "status"], None)
        .out()
        .contains("key:      missing"));
    // same name in another config dir, other origin: no token either
    let m2 = m.sibling("bind2");
    assert!(create(&m2, "w", &b.origin, &redirect_uri(), false)
        .status
        .success());
    assert_eq!(calls(&m2, "w").status.code(), Some(5));
    assert!(b.requests().is_empty());
}

#[test]
fn expired_or_foreign_issuer_tokens_are_not_sent() {
    let (srv, _) = server(Opts::default());
    let m = Machine::new("exp");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    store_token(&m, &srv.origin, "w", Some(1), &srv.origin);
    let o = calls(&m, "w");
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("expired"));
    assert!(m
        .run(&["--profile", "w", "auth", "status"], None)
        .out()
        .contains("key:      expired"));
    assert!(m
        .run(&["auth", "list"], None)
        .out()
        .contains("key:expired\tauth:oauth"));
    store_token(&m, &srv.origin, "w", far(), "https://login.getgrist.com/");
    let o = calls(&m, "w");
    assert!(o.err().contains("another issuer"));
    // no expiry info is accepted; garbage blob is refused
    store_token(&m, &srv.origin, "w", None, &format!("{}/", srv.origin));
    assert!(calls(&m, "w").status.success());
    m.store
        .put(Kind::OAuthToken, &srv.origin, "w", &Secret::new("not json"))
        .unwrap();
    assert!(calls(&m, "w").err().contains("unreadable"));
    assert!(
        srv.requests().len() == 1,
        "only the valid call reached the server"
    );
}

#[test]
fn rest_redirect_to_another_origin_never_carries_the_token() {
    let (other, _) = server(Opts::default());
    let (srv, _) = server(Opts {
        redirect_api_to: Some(format!("{}/api/docs/D1/tables", other.origin)),
        ..Opts::default()
    });
    let m = Machine::new("redir");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), false)
        .status
        .success());
    store_token(&m, &srv.origin, "w", far(), &srv.origin);
    let o = calls(&m, "w");
    assert_eq!(o.status.code(), Some(3), "{}", o.err());
    assert!(other.requests().is_empty());
}

// ---------------- logout / list / api-key compatibility ----------------

#[test]
fn logout_deletes_token_locally_and_purge_removes_client_secret() {
    let (srv, sh) = server(Opts::default());
    let m = Machine::new("out");
    assert!(create(&m, "w", &srv.origin, &redirect_uri(), true)
        .status
        .success());
    assert!(login(&m, "w", &sh, Cb::Good, &[]).status.success());
    let o = m.run(&["--profile", "w", "auth", "logout"], None);
    assert!(
        o.status.success() && o.out().contains("not revoked at the server"),
        "{}",
        o.out()
    );
    assert!(token(&m, &srv.origin, "w").is_none());
    assert!(m
        .store
        .fetch(Kind::OAuthClient, &srv.origin, "w")
        .unwrap()
        .is_some());
    let o = m.run(&["--profile", "w", "auth", "logout", "--purge"], None);
    assert!(o.status.success());
    assert!(m
        .store
        .fetch(Kind::OAuthClient, &srv.origin, "w")
        .unwrap()
        .is_none());
    assert!(m.store.is_empty());
    let o = m.run(&["--profile", "w", "auth", "logout"], None);
    assert!(o.out().contains("no stored OAuth token"));
}

#[test]
fn api_key_mode_is_unchanged_and_old_profile_files_still_load() {
    let (srv, _) = server(Opts::default());
    let m = Machine::new("compat");
    // a profiles.json written before OAuth existed has no `auth` field
    std::fs::create_dir_all(&m.config_dir).unwrap();
    std::fs::write(
        m.config_dir.join("profiles.json"),
        format!(
            r#"{{"profiles":{{"old":{{"base_url":"{}","doc":"D1"}}}}}}"#,
            srv.origin
        ),
    )
    .unwrap();
    m.store
        .set(&srv.origin, "old", &Secret::new(ACCESS))
        .unwrap();
    let o = m.run(&["--profile", "old", "api", "call", "listTables"], None);
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(
        srv.requests()[0].header("authorization"),
        Some(format!("Bearer {ACCESS}").as_str())
    );
    let o = m.run(&["auth", "list"], None);
    assert!(
        o.out().contains("key:stored") && !o.out().contains("auth:"),
        "{}",
        o.out()
    );
    let o = m.run(&["auth", "list", "--json"], None);
    assert!(o.out().contains("\"auth\": \"api-key\""));
    // new api-key profiles do not write OAuth fields; logout --purge is refused for them
    assert!(m.create("new", &srv.origin, None, "k2").status.success());
    let cfg = std::fs::read_to_string(m.config_dir.join("profiles.json")).unwrap();
    assert!(!cfg.contains("oauth") && !cfg.contains("api-key"), "{cfg}");
    let o = m.run(&["--profile", "new", "auth", "logout", "--purge"], None);
    assert_eq!(o.status.code(), Some(2));
    // account namespaces are disjoint
    assert!(m
        .store
        .fetch(Kind::OAuthToken, &srv.origin, "new")
        .unwrap()
        .is_none());
}
