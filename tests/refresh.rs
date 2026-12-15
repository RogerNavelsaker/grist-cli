//! OAuth refresh (explicit `--offline-access` opt-in) and the loopback confirmation page,
//! against loopback mocks only: rotation, failure, missing refresh token, binding, concurrency,
//! no replay of mutating requests, redaction, and logout clearing local token material.
mod common;

use common::{Machine, Mock, Output, Reply};
use grist_cli::credstore::{CredentialStore, Kind, Secret};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

const CLIENT_SECRET: &str = "client-secret-5b8a";
const CODE: &str = "authcode-3e6b";

#[derive(Clone, Copy, PartialEq, Default)]
enum Mode {
    #[default]
    Normal,
    /// Refresh requests answer invalid_grant.
    InvalidGrant,
    /// Refresh requests answer HTTP 500 with the refresh token echoed in the error.
    ServerError,
    /// Refresh succeeds but returns no new refresh token.
    NoRotate,
    /// The code exchange returns no refresh token (even when asked).
    NoRefreshAtLogin,
    /// The code exchange itself fails.
    ExchangeFails,
}

#[derive(Default)]
struct St {
    mode: Mode,
    n: u32,
    /// `expires_in` of the first (login) access token.
    ttl: u64,
    challenge: String,
    redirect: String,
    auth_url: Option<url::Url>,
    token_forms: Vec<Vec<(String, String)>>,
    token_auth: Vec<Option<String>>,
    api: Vec<(String, String, Option<String>)>,
}

impl St {
    fn access(&self) -> String {
        format!("grist_at_A{}", self.n)
    }
    fn refresh(&self) -> String {
        format!("grist_rt_R{}", self.n)
    }
}

type Sh = Arc<Mutex<St>>;

fn form(b: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(b)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn get(f: &[(String, String)], k: &str) -> Option<String> {
    f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

fn server(ttl: u64) -> (Mock, Sh) {
    let sh: Sh = Arc::new(Mutex::new(St {
        ttl,
        ..St::default()
    }));
    let sh2 = sh.clone();
    let m = Mock::start(move |r| {
        let origin = format!("http://{}", r.header("host").unwrap());
        let path = r.target.split('?').next().unwrap().to_string();
        let mut s = sh2.lock().unwrap();
        match path.as_str() {
            "/.well-known/oauth-authorization-server" => Reply::json(
                &serde_json::json!({
                    "issuer": origin,
                    "authorization_endpoint": format!("{origin}/oidc/auth"),
                    "token_endpoint": format!("{origin}/oidc/token"),
                    "code_challenge_methods_supported": ["S256"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "response_types_supported": ["code"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
                })
                .to_string(),
            ),
            "/oidc/token" => {
                let f = form(&r.body);
                s.token_forms.push(f.clone());
                s.token_auth
                    .push(r.header("authorization").map(String::from));
                let tokens = |s: &St, ttl: u64, rt: bool| {
                    let mut v = serde_json::json!({
                        "access_token": s.access(), "token_type": "Bearer",
                        "expires_in": ttl, "scope": "doc:read"});
                    if rt {
                        v["refresh_token"] = s.refresh().into();
                    }
                    Reply::json(&v.to_string())
                };
                match get(&f, "grant_type").as_deref() {
                    Some("authorization_code") => {
                        if s.mode == Mode::ExchangeFails {
                            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
                        }
                        let verifier = get(&f, "code_verifier").unwrap_or_default();
                        let ch = base64_s256(&verifier);
                        if get(&f, "code").as_deref() != Some(CODE) || ch != s.challenge {
                            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
                        }
                        s.n = 1;
                        tokens(&s, s.ttl, s.mode != Mode::NoRefreshAtLogin)
                    }
                    Some("refresh_token") => {
                        let presented = get(&f, "refresh_token").unwrap_or_default();
                        match s.mode {
                            Mode::InvalidGrant => {
                                return Reply::status(
                                    400,
                                    &format!(
                                        r#"{{"error":"invalid_grant","error_description":"{presented} revoked"}}"#
                                    ),
                                )
                            }
                            Mode::ServerError => {
                                return Reply::status(
                                    500,
                                    &format!(r#"{{"error":"server_error_{presented}"}}"#),
                                )
                            }
                            _ => {}
                        }
                        // Single-use rotation: a spent token is refused.
                        if presented != s.refresh() {
                            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
                        }
                        s.n += 1;
                        tokens(&s, 3600, s.mode != Mode::NoRotate)
                    }
                    _ => Reply::status(400, r#"{"error":"unsupported_grant_type"}"#),
                }
            }
            p if p.starts_with("/api/") => {
                let auth = r.header("authorization").map(String::from);
                s.api.push((r.method.clone(), path.clone(), auth.clone()));
                if auth.as_deref() != Some(&format!("Bearer {}", s.access())) {
                    return Reply::status(401, "unauthorized");
                }
                if p.ends_with("/mcp") {
                    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
                    return Reply::json(&format!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{{}}}}"#,
                        v["id"]
                    ));
                }
                Reply::json(r#"{"tables":[]}"#)
            }
            _ => Reply::status(404, "nf"),
        }
    });
    (m, sh)
}

fn base64_s256(v: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}

fn redirect_uri() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!(
        "http://127.0.0.1:{}/callback",
        l.local_addr().unwrap().port()
    )
}

/// Fake browser: records the authorization URL, then follows the redirect and stores the
/// callback response page in `page`.
fn browser(sh: Sh, page: Arc<Mutex<String>>) -> impl Fn(&str) {
    move |u: &str| {
        let url = url::Url::parse(u).unwrap();
        let q: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        {
            let mut s = sh.lock().unwrap();
            s.challenge = get(&q, "code_challenge").unwrap();
            s.redirect = get(&q, "redirect_uri").unwrap();
            s.auth_url = Some(url.clone());
        }
        let ru = url::Url::parse(&get(&q, "redirect_uri").unwrap()).unwrap();
        let addr = format!("127.0.0.1:{}", ru.port().unwrap());
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", &get(&q, "state").unwrap())
            .append_pair("code", CODE)
            .append_pair("iss", &url.origin().ascii_serialization())
            .finish();
        let target = format!("{}?{qs}", ru.path());
        let host = format!("127.0.0.1:{}", ru.port().unwrap());
        let page = page.clone();
        std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = write!(
                s,
                "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            *page.lock().unwrap() = buf;
        });
    }
}

fn create(m: &Machine, name: &str, origin: &str, offline: bool) {
    let mut a = vec![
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
    ];
    let ru = redirect_uri();
    a.push(&ru);
    a.push("--client-secret-stdin");
    if offline {
        a.push("--offline-access");
    }
    let o = m.run(&a, Some(format!("{CLIENT_SECRET}\n").as_bytes()));
    assert!(o.status.success(), "{}", o.err());
}

fn login(m: &Machine, name: &str, sh: &Sh) -> (Output, String) {
    let page = Arc::new(Mutex::new(String::new()));
    let b = browser(sh.clone(), page.clone());
    let o = m.run_browser(&["--profile", name, "auth", "login"], None, &b);
    // The browser thread finishes once the CLI has answered (or dropped) the connection.
    for _ in 0..100 {
        if !page.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let p = page.lock().unwrap().clone();
    (o, p)
}

/// A machine with an offline profile logged in against a fresh mock.
fn logged_in(ttl: u64) -> (Mock, Sh, Machine) {
    let (srv, sh) = server(ttl);
    let m = Machine::new("rf");
    create(&m, "w", &srv.origin, true);
    let (o, _) = login(&m, "w", &sh);
    assert!(o.status.success(), "{}", o.err());
    (srv, sh, m)
}

fn stored_token(m: &Machine, origin: &str) -> serde_json::Value {
    let s = m
        .store
        .fetch(Kind::OAuthToken, origin, "w")
        .unwrap()
        .unwrap();
    serde_json::from_str(s.expose()).unwrap()
}

fn stored_refresh(m: &Machine, origin: &str) -> Option<serde_json::Value> {
    m.store
        .fetch(Kind::OAuthRefresh, origin, "w")
        .unwrap()
        .map(|s| serde_json::from_str(s.expose()).unwrap())
}

/// Move the stored access token's expiry (seconds from now).
fn set_expiry(m: &Machine, origin: &str, secs_from_now: i64) {
    let mut t = stored_token(m, origin);
    t["expires_at"] = (grist_cli::oauth::now() as i64 + secs_from_now).into();
    m.store
        .put(Kind::OAuthToken, origin, "w", &Secret::new(t.to_string()))
        .unwrap();
}

fn list_tables(m: &Machine) -> Output {
    m.run(
        &["--profile", "w", "--doc", "D1", "api", "call", "listTables"],
        None,
    )
}

fn refresh_calls(sh: &Sh) -> Vec<Vec<(String, String)>> {
    sh.lock()
        .unwrap()
        .token_forms
        .iter()
        .filter(|f| get(f, "grant_type").as_deref() == Some("refresh_token"))
        .cloned()
        .collect()
}

fn no_leak(m: &Machine, o: &Output) {
    let mut all = o.out() + &o.err();
    for e in std::fs::read_dir(&m.config_dir).unwrap().flatten() {
        if e.path().extension().is_some_and(|x| x == "lock") {
            continue;
        }
        all += &String::from_utf8_lossy(&std::fs::read(e.path()).unwrap());
    }
    for needle in ["grist_rt_", "grist_at_", CLIENT_SECRET, CODE] {
        assert!(!all.contains(needle), "`{needle}` leaked: {all}");
    }
}

// ---------------- opt-in, scope, consent, keyring-only storage ----------------

#[test]
fn offline_access_is_opt_in_requests_consent_and_keeps_refresh_only_in_keyring() {
    let (srv, sh) = server(3600);
    let m = Machine::new("optin");
    create(&m, "w", &srv.origin, true);
    let (o, page) = login(&m, "w", &sh);
    assert!(o.status.success(), "{}", o.err());
    assert!(o
        .out()
        .contains("refresh token saved to OS credential store"));
    no_leak(&m, &o);
    let url = sh.lock().unwrap().auth_url.clone().unwrap();
    let q: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    // No broader document scope than configured: doc:read plus offline_access only.
    assert_eq!(get(&q, "scope").as_deref(), Some("doc:read offline_access"));
    assert_eq!(get(&q, "prompt").as_deref(), Some("consent"));
    let rt = stored_refresh(&m, &srv.origin).expect("refresh token in keyring");
    // Bound to issuer and client; the keyring account itself binds origin and profile.
    assert_eq!(rt["issuer"], srv.origin.as_str());
    assert_eq!(rt["client_id"], "cid-1");
    assert!(m
        .store
        .fetch(Kind::OAuthRefresh, &srv.origin, "other")
        .unwrap()
        .is_none());
    assert!(page.contains("window.close()"));
    // Only profiles.json (no secrets) and the lock file may exist on disk.
    let profile_file = std::fs::read_to_string(m.config_dir.join("profiles.json")).unwrap();
    assert!(profile_file.contains("\"offline_access\": true"));

    // Without the opt-in: no offline_access/prompt requested, and a refresh token the server
    // sends anyway is dropped.
    let (srv2, sh2) = server(3600);
    let m2 = Machine::new("optout");
    create(&m2, "w", &srv2.origin, false);
    let (o, _) = login(&m2, "w", &sh2);
    assert!(o.status.success(), "{}", o.err());
    assert!(o.out().contains("no refresh token is kept"));
    let url = sh2.lock().unwrap().auth_url.clone().unwrap();
    let q: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(get(&q, "scope").as_deref(), Some("doc:read"));
    assert_eq!(get(&q, "prompt"), None);
    assert!(stored_refresh(&m2, &srv2.origin).is_none());
}

#[test]
fn offline_access_cannot_be_smuggled_in_through_scope_or_api_key_profiles() {
    let m = Machine::new("smuggle");
    let o = m.run(
        &[
            "auth",
            "create",
            "w",
            "--base-url",
            "http://127.0.0.1:9",
            "--auth",
            "oauth",
            "--client-id",
            "c",
            "--redirect-uri",
            "http://127.0.0.1:8765/cb",
            "--scope",
            "doc:read offline_access",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", o.err());
    let o = m.run(
        &[
            "auth",
            "create",
            "k",
            "--base-url",
            "http://127.0.0.1:9",
            "--offline-access",
        ],
        Some(b"key\n"),
    );
    assert_eq!(o.status.code(), Some(2), "{}", o.err());
}

// ---------------- refresh before expiry, rotation ----------------

#[test]
fn rest_refreshes_before_expiry_rotates_and_sends_no_scope() {
    let (srv, sh, m) = logged_in(3600);
    // Fresh token: no refresh.
    let o = list_tables(&m);
    assert!(o.status.success(), "{}", o.err());
    assert!(refresh_calls(&sh).is_empty());

    // Within the skew window (still valid for 10 s): refresh first, then call with the new token.
    set_expiry(&m, &srv.origin, 10);
    let o = list_tables(&m);
    assert!(o.status.success(), "{}", o.err());
    no_leak(&m, &o);
    let calls = refresh_calls(&sh);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        get(&calls[0], "refresh_token").as_deref(),
        Some("grist_rt_R1")
    );
    assert_eq!(
        get(&calls[0], "scope"),
        None,
        "refresh must not ask for scopes"
    );
    assert_eq!(
        get(&calls[0], "client_id"),
        None,
        "confidential client uses Basic"
    );
    assert!(sh
        .lock()
        .unwrap()
        .token_auth
        .last()
        .unwrap()
        .as_ref()
        .unwrap()
        .starts_with("Basic "));
    let s = sh.lock().unwrap();
    assert_eq!(
        s.api.last().unwrap().2.as_deref(),
        Some("Bearer grist_at_A2")
    );
    drop(s);
    // Rotation persisted: new refresh token stored, access token replaced, still bound.
    let rt = stored_refresh(&m, &srv.origin).unwrap();
    assert_eq!(rt["refresh_token"], "grist_rt_R2");
    assert_eq!(rt["issuer"], srv.origin.as_str());
    assert_eq!(stored_token(&m, &srv.origin)["access_token"], "grist_at_A2");

    // Next call reuses the new token without another refresh.
    assert!(list_tables(&m).status.success());
    assert_eq!(refresh_calls(&sh).len(), 1);
}

#[test]
fn refresh_without_a_rotated_token_keeps_the_old_one() {
    let (srv, sh, m) = logged_in(3600);
    sh.lock().unwrap().mode = Mode::NoRotate;
    set_expiry(&m, &srv.origin, -5); // already expired
    let o = list_tables(&m);
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(
        stored_refresh(&m, &srv.origin).unwrap()["refresh_token"],
        "grist_rt_R1"
    );
    assert_eq!(stored_token(&m, &srv.origin)["access_token"], "grist_at_A2");
}

#[test]
fn concurrent_use_is_serialized_and_refreshes_once() {
    let (srv, sh, m) = logged_in(3600);
    set_expiry(&m, &srv.origin, 5);
    let outs: Vec<Output> = std::thread::scope(|t| {
        let hs: Vec<_> = (0..4).map(|_| t.spawn(|| list_tables(&m))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for o in &outs {
        assert!(o.status.success(), "{}", o.err());
    }
    // Single-use rotation: a second concurrent refresh would have been refused as spent.
    assert_eq!(refresh_calls(&sh).len(), 1);
    assert_eq!(
        stored_refresh(&m, &srv.origin).unwrap()["refresh_token"],
        "grist_rt_R2"
    );
}

// ---------------- failure ----------------

#[test]
fn invalid_grant_requires_login_and_clears_local_token_material() {
    let (srv, sh, m) = logged_in(3600);
    sh.lock().unwrap().mode = Mode::InvalidGrant;
    set_expiry(&m, &srv.origin, -5);
    let before = sh.lock().unwrap().api.len();
    let o = list_tables(&m);
    assert_eq!(o.status.code(), Some(5), "{}", o.err());
    assert!(o.err().contains("invalid_grant") && o.err().contains("auth login"));
    no_leak(&m, &o);
    assert_eq!(
        sh.lock().unwrap().api.len(),
        before,
        "no API request without a token"
    );
    assert!(stored_refresh(&m, &srv.origin).is_none());
    assert!(m
        .store
        .fetch(Kind::OAuthToken, &srv.origin, "w")
        .unwrap()
        .is_none());
    // The client secret is configuration, not token material: kept until `logout --purge`.
    assert!(m
        .store
        .fetch(Kind::OAuthClient, &srv.origin, "w")
        .unwrap()
        .is_some());
    let o = m.run(&["--profile", "w", "auth", "status"], None);
    assert!(o.out().contains("missing"), "{}", o.out());
}

#[test]
fn transient_failure_keeps_tokens_and_valid_access_still_works() {
    let (srv, sh, m) = logged_in(3600);
    sh.lock().unwrap().mode = Mode::ServerError;
    // Still valid for 20 s: the call proceeds with the current token.
    set_expiry(&m, &srv.origin, 20);
    let o = list_tables(&m);
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(refresh_calls(&sh).len(), 1);
    // Expired: fail clearly, redacted, and keep the refresh token for a later retry.
    set_expiry(&m, &srv.origin, -5);
    let o = list_tables(&m);
    assert!(!o.status.success());
    assert!(o.err().contains("HTTP 500"), "{}", o.err());
    no_leak(&m, &o);
    assert!(stored_refresh(&m, &srv.origin).is_some());
}

#[test]
fn missing_refresh_token_is_reported_and_no_refresh_is_attempted() {
    let (srv, sh) = server(3600);
    sh.lock().unwrap().mode = Mode::NoRefreshAtLogin;
    let m = Machine::new("norefresh");
    create(&m, "w", &srv.origin, true);
    let (o, _) = login(&m, "w", &sh);
    assert!(o.status.success(), "{}", o.err());
    assert!(o.out().contains("issued no refresh token"), "{}", o.out());
    assert!(stored_refresh(&m, &srv.origin).is_none());
    set_expiry(&m, &srv.origin, -5);
    let o = list_tables(&m);
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("no refresh token") && o.err().contains("auth login"));
    assert!(refresh_calls(&sh).is_empty());

    // A profile created without the opt-in behaves the same.
    let (srv2, sh2) = server(3600);
    let m2 = Machine::new("optout2");
    create(&m2, "w", &srv2.origin, false);
    assert!(login(&m2, "w", &sh2).0.status.success());
    set_expiry(&m2, &srv2.origin, -5);
    let o = list_tables(&m2);
    assert_eq!(o.status.code(), Some(5));
    assert!(refresh_calls(&sh2).is_empty());
}

#[test]
fn a_new_login_without_refresh_token_clears_the_old_one() {
    let (srv, sh, m) = logged_in(3600);
    assert!(stored_refresh(&m, &srv.origin).is_some());
    sh.lock().unwrap().mode = Mode::NoRefreshAtLogin;
    let (o, _) = login(&m, "w", &sh);
    assert!(o.status.success(), "{}", o.err());
    assert!(stored_refresh(&m, &srv.origin).is_none());
}

// ---------------- binding ----------------

#[test]
fn refresh_token_is_never_sent_when_issuer_or_client_changed() {
    for (issuer, client) in [("http://127.0.0.1:1", "cid-1"), ("", "other-client")] {
        let (srv, sh, m) = logged_in(3600);
        let mut rt = stored_refresh(&m, &srv.origin).unwrap();
        if !issuer.is_empty() {
            rt["issuer"] = issuer.into();
        }
        rt["client_id"] = client.into();
        m.store
            .put(
                Kind::OAuthRefresh,
                &srv.origin,
                "w",
                &Secret::new(rt.to_string()),
            )
            .unwrap();
        set_expiry(&m, &srv.origin, -5);
        let o = list_tables(&m);
        assert_eq!(o.status.code(), Some(5), "{}", o.err());
        assert!(o.err().contains("does not match"), "{}", o.err());
        assert!(refresh_calls(&sh).is_empty());
    }
}

#[test]
fn refresh_entries_are_per_origin_and_profile() {
    let (srv, _sh, m) = logged_in(3600);
    // Same profile name on another origin and another profile on this origin see nothing.
    for (origin, name) in [("http://127.0.0.1:2", "w"), (srv.origin.as_str(), "w2")] {
        assert!(m
            .store
            .fetch(Kind::OAuthRefresh, origin, name)
            .unwrap()
            .is_none());
    }
    // And the refresh account never aliases the access-token or API-key accounts.
    let k = m.store.get(&srv.origin, "w").unwrap();
    assert!(k.is_none());
}

// ---------------- mutating requests are never replayed ----------------

#[test]
fn mutating_request_is_sent_once_and_a_401_does_not_trigger_replay_or_refresh() {
    let (srv, sh, m) = logged_in(3600);
    let add = |m: &Machine| {
        m.run(
            &[
                "--profile",
                "w",
                "api",
                "call",
                "addRecords",
                "-p",
                "docId=D1",
                "-p",
                "tableId=T",
                "--json",
                r#"{"records":[]}"#,
            ],
            None,
        )
    };
    // Server revokes the access token out of band: the request is rejected once, not replayed.
    sh.lock().unwrap().n += 100; // current access is now a different token
    let o = add(&m);
    assert!(!o.status.success());
    let s = sh.lock().unwrap();
    assert_eq!(s.api.iter().filter(|a| a.0 == "POST").count(), 1);
    assert!(
        s.token_forms
            .iter()
            .filter(|f| get(f, "grant_type").as_deref() == Some("refresh_token"))
            .count()
            == 0
    );
    drop(s);
    // Near expiry: refresh happens strictly before the single mutating request.
    let (srv, sh, m) = {
        drop((srv, sh, m));
        logged_in(3600)
    };
    set_expiry(&m, &srv.origin, 5);
    let o = add(&m);
    assert!(o.status.success(), "{}", o.err());
    let s = sh.lock().unwrap();
    assert_eq!(s.api.iter().filter(|a| a.0 == "POST").count(), 1);
    assert_eq!(
        s.api.last().unwrap().2.as_deref(),
        Some("Bearer grist_at_A2")
    );
}

// ---------------- MCP ----------------

#[test]
fn mcp_bridge_refreshes_before_each_request_without_replay() {
    let (srv, sh, m) = logged_in(3600);
    set_expiry(&m, &srv.origin, 5);
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n\
                 {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let o = m.run(
        &["--profile", "w", "--doc", "D1", "mcp"],
        Some(input.as_bytes()),
    );
    assert!(o.status.success(), "{}", o.err());
    no_leak(&m, &o);
    assert_eq!(o.out().lines().count(), 2, "{}", o.out());
    assert_eq!(refresh_calls(&sh).len(), 1);
    let s = sh.lock().unwrap();
    let posts: Vec<_> = s.api.iter().filter(|a| a.0 == "POST").collect();
    assert_eq!(posts.len(), 2);
    assert!(posts
        .iter()
        .all(|a| a.2.as_deref() == Some("Bearer grist_at_A2")));
    drop(s);
}

#[test]
fn mcp_bridge_invalid_grant_fails_at_startup_without_any_mcp_request() {
    let (srv, sh, m) = logged_in(3600);
    sh.lock().unwrap().mode = Mode::InvalidGrant;
    set_expiry(&m, &srv.origin, -5);
    let o = m.run(
        &["--profile", "w", "--doc", "D1", "mcp"],
        Some(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n"),
    );
    assert_eq!(o.status.code(), Some(5), "{}", o.err());
    assert!(o.out().is_empty(), "stdout carries only MCP frames");
    assert!(o.err().contains("auth login"));
    no_leak(&m, &o);
    assert!(sh
        .lock()
        .unwrap()
        .api
        .iter()
        .all(|a| !a.1.ends_with("/mcp")));
}

#[test]
fn mcp_bridge_answers_a_failed_token_supply_with_an_error_frame_and_sends_nothing() {
    let (srv, sh) = server(3600);
    let url = url::Url::parse(&format!("{}/api/docs/D1/mcp", srv.origin)).unwrap();
    let supply = || {
        Err::<Secret, String>(
            "refresh token rejected (invalid_grant); run `grist auth login`".into(),
        )
    };
    let bridge = grist_cli::mcp::Bridge {
        endpoint: &url,
        token: &supply,
    };
    let mut input: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n";
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let outcome = bridge.run(&mut input, &mut out, &mut err, &|t| t.to_string());
    assert_eq!(outcome, grist_cli::mcp::Outcome::Eof);
    let f: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(f["id"], 7);
    assert_eq!(f["error"]["message"], "login required");
    assert!(String::from_utf8_lossy(&err).contains("auth login"));
    assert!(sh.lock().unwrap().api.is_empty());
}

// ---------------- logout ----------------

#[test]
fn logout_clears_access_and_refresh_tokens_locally() {
    let (srv, _sh, m) = logged_in(3600);
    let o = m.run(&["--profile", "w", "auth", "logout"], None);
    assert!(o.status.success(), "{}", o.err());
    assert!(m
        .store
        .fetch(Kind::OAuthToken, &srv.origin, "w")
        .unwrap()
        .is_none());
    assert!(stored_refresh(&m, &srv.origin).is_none());
    assert!(m
        .store
        .fetch(Kind::OAuthClient, &srv.origin, "w")
        .unwrap()
        .is_some());
    let o = m.run(&["--profile", "w", "auth", "logout", "--purge"], None);
    assert!(o.status.success());
    assert!(m.store.is_empty(), "no local token material may remain");
    // Later calls require login and make no network request.
    let o = list_tables(&m);
    assert_eq!(o.status.code(), Some(5));
}

#[test]
fn status_counts_an_expired_access_token_with_a_refresh_token_as_stored() {
    let (srv, _sh, m) = logged_in(3600);
    set_expiry(&m, &srv.origin, -5);
    let o = m.run(&["--profile", "w", "auth", "status"], None);
    assert!(o.out().contains("stored"), "{}", o.out());
}

// ---------------- loopback confirmation page ----------------

#[test]
fn success_page_closes_itself_with_a_visible_manual_fallback_and_no_external_resources() {
    let (srv, sh) = server(3600);
    let m = Machine::new("page");
    create(&m, "w", &srv.origin, true);
    let (o, page) = login(&m, "w", &sh);
    assert!(o.status.success(), "{}", o.err());
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    let lower = page.to_lowercase();
    assert!(lower.contains("settimeout") && page.contains("window.close()"));
    assert!(lower.contains("close it manually"));
    assert!(lower.contains("no-store") && lower.contains("no-referrer"));
    assert!(lower.contains("default-src 'none'"));
    // No external resources and nothing from the callback echoed back.
    let body = page.split("\r\n\r\n").nth(1).unwrap();
    for bad in [
        "http://", "https://", "src=", "href=", "<link", "<img", "<iframe", CODE,
    ] {
        assert!(!body.contains(bad), "page contains `{bad}`: {body}");
    }
    assert!(!page.contains(&sh.lock().unwrap().challenge));
}

#[test]
fn failed_login_shows_no_success_and_leaks_no_callback_parameters() {
    let (srv, sh) = server(3600);
    sh.lock().unwrap().mode = Mode::ExchangeFails;
    let m = Machine::new("pagefail");
    create(&m, "w", &srv.origin, true);
    let (o, page) = login(&m, "w", &sh);
    assert!(!o.status.success());
    assert!(page.starts_with("HTTP/1.1 400"), "{page}");
    let lower = page.to_lowercase();
    assert!(!lower.contains("login complete") && !page.contains("window.close"));
    assert!(!page.contains(CODE) && !lower.contains("state="));
    let body = page.split("\r\n\r\n").nth(1).unwrap();
    for bad in ["http://", "https://", "src=", "href=", "<script"] {
        assert!(!body.contains(bad), "page contains `{bad}`: {body}");
    }
    assert!(m
        .store
        .fetch(Kind::OAuthToken, &srv.origin, "w")
        .unwrap()
        .is_none());
}
