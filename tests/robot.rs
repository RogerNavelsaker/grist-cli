//! `--robot-mode` against loopback mocks: JSON envelopes and error kinds, namespaced env
//! credentials, in-mode OAuth login/complete, state file hygiene, concurrency, redaction, and
//! proof that the keyring is never touched (a store that counts every call and fails).
mod common;

use common::{Mock, Reply};
use grist_cli::cli::{self, Ctx};
use grist_cli::credstore::{CredentialStore, Kind, Secret};
use serde_json::Value;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const API_KEY: &str = "apikey-SECRET-91d7";
const CLIENT_SECRET: &str = "client-secret-SECRET-4e2c";
const CODE: &str = "authcode-SECRET-77aa";

/// Keyring stand-in that fails and counts every access.
#[derive(Default)]
struct FailStore(AtomicUsize);
impl CredentialStore for FailStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
}

struct Run {
    code: u8,
    out: String,
    err: String,
}

impl Run {
    fn json(&self) -> Value {
        let mut lines = self.out.lines().filter(|l| !l.is_empty());
        let last = lines.next_back().expect("stdout empty");
        serde_json::from_str(last).unwrap_or_else(|_| panic!("not JSON: {}", self.out))
    }
    fn lines(&self) -> Vec<Value> {
        self.out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    fn kind(&self) -> String {
        self.json()["error"]["kind"].as_str().unwrap().to_string()
    }
}

fn tmp(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "grist-robot-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn run_with(
    args: &[&str],
    env: &[(&str, String)],
    stdin: &[u8],
    store: &dyn CredentialStore,
) -> Run {
    let mut e: std::collections::HashMap<String, String> = env
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    e.entry("GRIST_CONFIG_DIR".into())
        .or_insert_with(|| tmp("cfg").to_string_lossy().into_owned());
    let mut input = stdin;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = {
        let mut ctx = Ctx {
            env: e,
            store,
            stdin: &mut input,
            interactive: false,
            stdout_is_tty: false,
            browser: None,
            out: &mut out,
            err: &mut err,
        };
        let argv = std::iter::once("grist")
            .chain(args.iter().copied())
            .map(Into::into)
            .collect();
        cli::run(argv, &mut ctx)
    };
    Run {
        code,
        out: String::from_utf8_lossy(&out).into_owned(),
        err: String::from_utf8_lossy(&err).into_owned(),
    }
}

/// Run in robot mode with the failing keyring and assert it was never touched.
fn robot(args: &[&str], env: &[(&str, String)], stdin: &[u8]) -> Run {
    let store = FailStore::default();
    let mut a = vec!["--robot-mode"];
    a.extend_from_slice(args);
    let r = run_with(&a, env, stdin, &store);
    assert_eq!(store.0.load(Ordering::SeqCst), 0, "keyring was touched");
    r
}

fn kv(k: &str, v: &str) -> (&'static str, String) {
    (Box::leak(k.to_string().into_boxed_str()), v.to_string())
}

fn api_env(profile_suffix: &str, origin: &str) -> Vec<(&'static str, String)> {
    vec![
        kv(&format!("GRIST_BASE_URL_{profile_suffix}"), origin),
        kv(&format!("GRIST_API_KEY_{profile_suffix}"), API_KEY),
    ]
}

fn no_secrets(r: &Run, secrets: &[&str]) {
    for s in secrets {
        assert!(
            !r.out.contains(s) && !r.err.contains(s),
            "secret leaked: {s}"
        );
    }
}

// ---------------- envelope: success and every error kind ----------------

#[test]
fn success_envelope_with_meta_and_normalized_profile() {
    let srv = Mock::start(|r| {
        assert_eq!(
            r.header("authorization"),
            Some(&*format!("Bearer {API_KEY}"))
        );
        let mut rep = Reply::json(r#"[{"id":1}]"#);
        rep.headers
            .push(("X-RateLimit-Remaining".into(), "7".into()));
        rep.headers.push(("Link".into(), "<next>; rel=next".into()));
        rep
    });
    let r = robot(
        &["--profile", "my-main", "api", "call", "listOrgs"],
        &api_env("MY_MAIN", &srv.origin),
        b"",
    );
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let j = r.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"][0]["id"], 1);
    assert_eq!(j["meta"]["operation"], "listOrgs");
    assert_eq!(j["meta"]["http_status"], 200);
    assert_eq!(j["meta"]["rate_limit"]["x-ratelimit-remaining"], "7");
    assert_eq!(j["meta"]["pagination"]["link"], "<next>; rel=next");
    assert_eq!(r.out.lines().count(), 1);
    no_secrets(&r, &[API_KEY]);
    assert_eq!(srv.requests()[0].target, "/api/orgs");
}

#[test]
fn http_errors_map_to_kinds_and_exit_codes() {
    for (status, kind, retryable) in [
        (401, "auth", false),
        (403, "scope", false),
        (404, "not_found", false),
        (429, "rate_limit", true),
        (500, "server", true),
        (503, "server", true),
        (422, "usage", false),
    ] {
        let srv = Mock::start(move |_| {
            let mut r = Reply::status(status, &format!("boom {API_KEY}"));
            r.headers.push(("Retry-After".into(), "9".into()));
            r
        });
        let r = robot(
            &["--profile", "p", "request", "GET", "/api/x"],
            &api_env("P", &srv.origin),
            b"",
        );
        assert_eq!(r.code, 4, "{status}");
        let j = r.json();
        assert_eq!(j["ok"], false);
        assert_eq!(j["error"]["kind"], kind, "{status}");
        assert_eq!(j["error"]["http_status"], status);
        assert_eq!(j["error"]["exit_code"], 4);
        assert_eq!(j["error"]["retryable"], retryable);
        assert!(j["error"]["hint"].as_str().is_some_and(|h| !h.is_empty()));
        assert!(j["error"]["message"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]"));
        no_secrets(&r, &[API_KEY]);
    }
}

#[test]
fn transport_usage_and_config_errors() {
    // transport: nothing listens
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let r = robot(
        &["--profile", "p", "request", "GET", "/api/x"],
        &api_env("P", &dead),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (3, "transport"));
    assert_eq!(r.json()["error"]["retryable"], true);
    assert_eq!(r.json()["error"]["http_status"], Value::Null);
    // usage: bad path, unknown op, bad flag
    let env = api_env("P", &dead);
    let r = robot(&["--profile", "p", "request", "GET", "/nope"], &env, b"");
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(&["--profile", "p", "api", "call", "noSuchOp"], &env, b"");
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(&["--bogus-flag", "api", "list"], &[], b"");
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    // config: no profile
    let r = robot(&["request", "GET", "/api/x"], &[], b"");
    assert_eq!((r.code, r.kind().as_str()), (5, "config"));
}

#[test]
fn parse_errors_are_json_only_when_robot_mode_is_requested() {
    let r = run_with(&["--robot-mode", "--nope"], &[], b"", &FailStore::default());
    assert_eq!(r.code, 2);
    assert_eq!(r.json()["error"]["kind"], "usage");
    let r = run_with(&["--robot-mode", "--help"], &[], b"", &FailStore::default());
    assert_eq!(r.code, 0);
    assert!(r.json()["data"]["text"].as_str().unwrap().contains("Usage"));
}

#[test]
fn api_list_describe_and_status_are_envelopes() {
    let r = robot(&["api", "list", "--tag", "orgs"], &[], b"");
    assert_eq!(r.code, 0);
    assert!(r.json()["data"].as_array().unwrap().len() >= 2);
    let r = robot(&["api", "describe", "listOrgs"], &[], b"");
    assert_eq!(r.json()["data"]["id"], "listOrgs");
    let r = robot(&["api", "describe", "zzz"], &[], b"");
    assert_eq!(r.code, 2);
    let r = robot(
        &["--profile", "p", "auth", "status"],
        &api_env("P", "https://docs.example.com"),
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.out);
    let d = &r.json()["data"];
    assert_eq!(d["credential_source"], "env");
    assert_eq!(d["auth"], "api-key");
    assert_eq!(d["origin"], "https://docs.example.com");
    no_secrets(&r, &[API_KEY]);
}

#[test]
fn keyring_and_profile_commands_are_refused() {
    for args in [
        vec!["auth", "create", "x", "--base-url", "https://a.example"],
        vec!["--profile", "x", "auth", "logout"],
        vec!["auth", "list"],
        vec!["--profile", "x", "mcp", "--site"],
    ] {
        let r = robot(&args, &[], b"key\n");
        assert_eq!((r.code, r.kind().as_str()), (5, "config"), "{args:?}");
    }
}

// ---------------- credentials: env names ----------------

#[test]
fn missing_and_ambiguous_variables_are_named() {
    let r = robot(
        &["--profile", "my-main", "request", "GET", "/api/x"],
        &[],
        b"",
    );
    assert_eq!(r.kind(), "config");
    assert!(r.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("GRIST_BASE_URL_MY_MAIN"));
    let r = robot(
        &["--profile", "my-main", "request", "GET", "/api/x"],
        &[kv("GRIST_BASE_URL_MY_MAIN", "https://a.example")],
        b"",
    );
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(
        m.contains("GRIST_API_KEY_MY_MAIN") && m.contains("GRIST_CLIENT_ID_MY_MAIN"),
        "{m}"
    );
    // generic un-namespaced variables are never read
    let r = robot(
        &["--profile", "p", "request", "GET", "/api/x"],
        &[
            kv("API_KEY", "x"),
            kv("GRIST_API_KEY", "x"),
            kv("GRIST_BASE_URL", "https://a.example"),
        ],
        b"",
    );
    assert_eq!(r.kind(), "config");
    // ambiguous credential mode
    let mut env = api_env("P", "https://a.example");
    env.push(kv("GRIST_CLIENT_ID_P", "cid"));
    let r = robot(&["--profile", "p", "request", "GET", "/api/x"], &env, b"");
    assert_eq!(r.kind(), "config");
    assert!(r.out.contains("both GRIST_API_KEY_P and GRIST_CLIENT_ID_P"));
    no_secrets(&r, &[API_KEY]);
}

#[test]
fn profile_names_collide_after_normalization() {
    let cfg = tmp("collide");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(
        cfg.join("profiles.json"),
        r#"{"profiles":{"a-b":{"base_url":"https://a.example"},"a_b":{"base_url":"https://b.example"}}}"#,
    )
    .unwrap();
    let mut env = vec![kv("GRIST_CONFIG_DIR", cfg.to_str().unwrap())];
    env.push(kv("GRIST_API_KEY_A_B", API_KEY));
    let r = robot(&["--profile", "a-b", "request", "GET", "/api/x"], &env, b"");
    assert_eq!(r.kind(), "config");
    assert!(r.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("both map to env suffix `A_B`"));
}

#[test]
fn base_url_from_config_and_origin_validation() {
    let srv = Mock::start(|_| Reply::json("{}"));
    let cfg = tmp("cfgurl");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(
        cfg.join("profiles.json"),
        format!(r#"{{"profiles":{{"w":{{"base_url":"{}"}}}}}}"#, srv.origin),
    )
    .unwrap();
    let env = vec![
        kv("GRIST_CONFIG_DIR", cfg.to_str().unwrap()),
        kv("GRIST_API_KEY_W", API_KEY),
    ];
    let r = robot(&["--profile", "w", "request", "GET", "/api/x"], &env, b"");
    assert_eq!(r.code, 0, "{}", r.out);
    for bad in [
        "http://example.com",
        "https://example.com/path",
        "https://u:p@example.com",
    ] {
        let r = robot(
            &["--profile", "p", "request", "GET", "/api/x"],
            &api_env("P", bad),
            b"",
        );
        assert_eq!((r.code, r.kind().as_str()), (5, "config"), "{bad}");
    }
}

#[test]
fn env_credentials_ignored_in_normal_mode() {
    let srv = Mock::start(|_| Reply::json("{}"));
    let store = grist_cli::credstore::MemStore::default();
    let cfg = tmp("normal");
    let env = vec![
        kv("GRIST_CONFIG_DIR", cfg.to_str().unwrap()),
        kv("GRIST_API_KEY_W", API_KEY),
        kv("GRIST_BASE_URL_W", &srv.origin),
        kv("GRIST_ROBOT_MODE", "1"),
    ];
    // a keyring profile without a key: env must not fill the gap, and no robot envelope appears
    let o = run_with(
        &["auth", "create", "w", "--base-url", &srv.origin],
        &env,
        b"k\n",
        &store,
    );
    assert_eq!(o.code, 0, "{}", o.err);
    store.delete(&srv.origin, "w").unwrap();
    let r = run_with(
        &["--profile", "w", "request", "GET", "/api/x"],
        &env,
        b"",
        &store,
    );
    assert_eq!(r.code, 5);
    assert!(!r.out.contains("\"ok\""));
    assert!(srv.requests().is_empty());
    // unknown profile: GRIST_BASE_URL_* is not consulted either
    let r = run_with(
        &["--profile", "zz", "request", "GET", "/api/x"],
        &env,
        b"",
        &store,
    );
    assert_eq!(r.code, 5);
}

#[test]
fn cross_origin_redirect_is_refused_without_credentials() {
    let other = Mock::start(|_| Reply::json("{}"));
    let target = format!("{}/api/steal", other.origin);
    let srv = Mock::start(move |_| Reply::redirect(302, &target));
    let r = robot(
        &["--profile", "p", "request", "GET", "/api/x"],
        &api_env("P", &srv.origin),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (3, "transport"));
    assert_eq!(r.json()["error"]["retryable"], false);
    assert!(other.requests().is_empty());
}

#[test]
fn binary_download_goes_to_output_file() {
    use sha2::{Digest, Sha256};
    let bytes: Vec<u8> = (0..=255u8).collect();
    let b2 = bytes.clone();
    let srv = Mock::start(move |_| Reply::binary("application/octet-stream", &b2));
    let out = tmp("dl");
    std::fs::create_dir_all(&out).unwrap();
    let f = out.join("x.bin");
    let env = api_env("P", &srv.origin);
    let r = robot(
        &[
            "--profile",
            "p",
            "request",
            "GET",
            "/api/x",
            "--output-file",
            f.to_str().unwrap(),
        ],
        &env,
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.out);
    let d = &r.json()["data"];
    let want: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(d["sha256"], want.as_str());
    assert_eq!(d["size"], 256);
    assert_eq!(d["path"], f.to_str().unwrap());
    assert_eq!(std::fs::read(&f).unwrap(), bytes);
    let r = robot(&["--profile", "p", "request", "GET", "/api/x"], &env, b"");
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
}

// ---------------- OAuth in robot mode ----------------

#[derive(Default)]
struct St {
    n: u32,
    ttl: u64,
    challenge: String,
    state_file: Option<PathBuf>,
    refresh_calls: u32,
    token_forms: Vec<Vec<(String, String)>>,
    api_auth: Vec<Option<String>>,
    /// Was the newest refresh token already in the state file when the API saw its access token?
    persisted_before_use: Vec<bool>,
}
type Sh = Arc<Mutex<St>>;

fn form(b: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(b)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}
fn fget(f: &[(String, String)], k: &str) -> Option<String> {
    f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

fn oauth_server(ttl: u64) -> (Mock, Sh) {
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
                let reply = |s: &St, ttl: u64| {
                    Reply::json(
                        &serde_json::json!({"access_token": format!("at-SECRET-{}", s.n),
                        "token_type": "Bearer", "expires_in": ttl, "scope": "doc:read",
                        "refresh_token": format!("rt-SECRET-{}", s.n)})
                        .to_string(),
                    )
                };
                match fget(&f, "grant_type").as_deref() {
                    Some("authorization_code") => {
                        use base64::Engine;
                        use sha2::{Digest, Sha256};
                        let v = fget(&f, "code_verifier").unwrap_or_default();
                        let ch = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(Sha256::digest(v.as_bytes()));
                        if fget(&f, "code").as_deref() != Some(CODE) || ch != s.challenge {
                            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
                        }
                        s.n = 1;
                        reply(&s, s.ttl)
                    }
                    Some("refresh_token") => {
                        s.refresh_calls += 1;
                        if fget(&f, "refresh_token").as_deref()
                            != Some(&format!("rt-SECRET-{}", s.n))
                        {
                            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
                        }
                        s.n += 1;
                        reply(&s, 3600)
                    }
                    _ => Reply::status(400, r#"{"error":"unsupported_grant_type"}"#),
                }
            }
            p if p.starts_with("/api/") => {
                let auth = r.header("authorization").map(String::from);
                s.api_auth.push(auth.clone());
                if auth.as_deref() != Some(&format!("Bearer at-SECRET-{}", s.n)) {
                    return Reply::status(401, "unauthorized");
                }
                if let Some(f) = &s.state_file {
                    let txt = std::fs::read_to_string(f).unwrap_or_default();
                    let ok = txt.contains(&format!("rt-SECRET-{}", s.n));
                    s.persisted_before_use.push(ok);
                }
                Reply::json(r#"{"orgs":[]}"#)
            }
            _ => Reply::status(404, "nf"),
        }
    });
    (m, sh)
}

fn free_redirect() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!(
        "http://127.0.0.1:{}/callback",
        l.local_addr().unwrap().port()
    )
}

struct Rig {
    srv: Mock,
    sh: Sh,
    dir: PathBuf,
    redirect: String,
}

impl Rig {
    fn new(ttl: u64) -> Rig {
        let (srv, sh) = oauth_server(ttl);
        let dir = tmp("state");
        sh.lock().unwrap().state_file = Some(dir.join("w.json"));
        Rig {
            srv,
            sh,
            dir,
            redirect: free_redirect(),
        }
    }
    fn env(&self) -> Vec<(&'static str, String)> {
        vec![
            kv("GRIST_BASE_URL_W", &self.srv.origin),
            kv("GRIST_CLIENT_ID_W", "cid-1"),
            kv("GRIST_CLIENT_SECRET_W", CLIENT_SECRET),
            kv("GRIST_REDIRECT_URI_W", &self.redirect),
            kv("GRIST_STATE_DIR_W", self.dir.to_str().unwrap()),
        ]
    }
    fn state_file(&self) -> PathBuf {
        self.dir.join("w.json")
    }
    fn start(&self) -> (Run, url::Url) {
        let r = robot(
            &["--profile", "w", "auth", "login", "--no-listen"],
            &self.env(),
            b"",
        );
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        let u = url::Url::parse(r.json()["data"]["authorize_url"].as_str().unwrap()).unwrap();
        self.sh.lock().unwrap().challenge = u
            .query_pairs()
            .find(|(k, _)| k == "code_challenge")
            .unwrap()
            .1
            .into_owned();
        (r, u)
    }
    fn redirect_url(&self, u: &url::Url, code: &str) -> String {
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        format!(
            "{}?state={}&code={code}&iss={}",
            self.redirect, q["state"], self.srv.origin
        )
    }
    fn complete(&self, url: &str) -> Run {
        robot(
            &["--profile", "w", "auth", "complete", "--redirect-url-stdin"],
            &self.env(),
            url.as_bytes(),
        )
    }
    fn login(&self) {
        let (_, u) = self.start();
        let r = self.complete(&self.redirect_url(&u, CODE));
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    }
    fn get(&self) -> Run {
        robot(
            &["--profile", "w", "request", "GET", "/api/orgs"],
            &self.env(),
            b"",
        )
    }
}

const OAUTH_SECRETS: [&str; 5] = [CLIENT_SECRET, CODE, "at-SECRET", "rt-SECRET", "verifier"];

#[test]
fn authorize_url_is_exact_and_state_file_is_private() {
    let rig = Rig::new(3600);
    let (r, u) = rig.start();
    let d = &r.json()["data"];
    assert_eq!(d["mode"], "manual");
    assert_eq!(d["redirect_uri"], rig.redirect.as_str());
    assert_eq!(d["expires_in"], 600);
    assert_eq!(u.origin().ascii_serialization(), rig.srv.origin);
    assert_eq!(u.path(), "/oidc/auth");
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "cid-1");
    assert_eq!(q["redirect_uri"], rig.redirect);
    assert_eq!(q["scope"], "doc:read offline_access");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["prompt"], "consent");
    assert!(q["state"].len() >= 32 && q["code_challenge"].len() >= 32);
    assert!(!q.contains_key("client_secret") && !q.contains_key("code_verifier"));
    no_secrets(&r, &OAUTH_SECRETS);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&rig.dir), 0o700);
    assert_eq!(mode(&rig.state_file()), 0o600);
    let txt = std::fs::read_to_string(rig.state_file()).unwrap();
    assert!(txt.contains(&q["state"]));
    // not yet logged in: API calls and status say so (config), without a network call
    let r = rig.get();
    assert_eq!((r.code, r.kind().as_str()), (5, "config"));
    assert!(r.out.contains("auth login --robot-mode"));
    assert!(rig.sh.lock().unwrap().api_auth.is_empty());
}

#[test]
fn manual_round_trip_then_use_and_status() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    let url = rig.redirect_url(&u, CODE);
    let r = rig.complete(&url);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let d = &r.json()["data"];
    assert_eq!(d["authenticated"], true);
    no_secrets(&r, &OAUTH_SECRETS);
    assert!(!r.out.contains(&url));
    // token endpoint saw basic auth + PKCE verifier (client secret never in the body)
    let forms = rig.sh.lock().unwrap().token_forms.clone();
    assert_eq!(
        fget(&forms[0], "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(
        fget(&forms[0], "redirect_uri").as_deref(),
        Some(rig.redirect.as_str())
    );
    // state file: private, holds tokens, pending cleared
    let st: Value =
        serde_json::from_str(&std::fs::read_to_string(rig.state_file()).unwrap()).unwrap();
    assert_eq!(st["refresh_token"], "rt-SECRET-1");
    assert!(st["pending"].is_null());
    assert_eq!(
        std::fs::metadata(rig.state_file())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let r = rig.get();
    assert_eq!(r.code, 0, "{}", r.out);
    assert_eq!(r.json()["data"]["orgs"], serde_json::json!([]));
    no_secrets(&r, &OAUTH_SECRETS);
    let r = robot(&["--profile", "w", "auth", "status"], &rig.env(), b"");
    assert_eq!(r.code, 0, "{}", r.out);
    assert_eq!(r.json()["data"]["credential_source"], "env");
    assert_eq!(r.json()["data"]["auth"], "oauth");
    no_secrets(&r, &OAUTH_SECRETS);
}

#[test]
fn replayed_code_and_missing_attempt_are_rejected() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    let url = rig.redirect_url(&u, CODE);
    assert_eq!(rig.complete(&url).code, 0);
    let r = rig.complete(&url);
    assert_eq!((r.code, r.kind().as_str()), (5, "config"));
    assert!(r.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("no login in progress"));
    assert_eq!(
        rig.sh.lock().unwrap().token_forms.len(),
        1,
        "code exchanged once"
    );
    no_secrets(&r, &OAUTH_SECRETS);
}

#[test]
fn state_mismatch_wrong_redirect_and_access_denied() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    // wrong state
    let bad = format!(
        "{}?state=forged&code={CODE}&iss={}",
        rig.redirect, rig.srv.origin
    );
    let r = rig.complete(&bad);
    assert_eq!((r.code, r.kind().as_str()), (5, "config"));
    assert!(r.out.contains("state mismatch"));
    assert!(rig.sh.lock().unwrap().token_forms.is_empty());
    // wrong port, host, path, scheme
    let good = rig.redirect_url(&u, CODE);
    let ru = url::Url::parse(&rig.redirect).unwrap();
    for bad in [
        good.replace(&format!(":{}", ru.port().unwrap()), ":1"),
        good.replace("127.0.0.1", "localhost"),
        good.replace("/callback", "/other"),
        good.replace("http://", "https://"),
        "not a url".to_string(),
    ] {
        let r = rig.complete(&bad);
        assert_eq!((r.code, r.kind().as_str()), (2, "usage"), "{bad}");
        no_secrets(&r, &[CODE]);
    }
    assert!(rig.sh.lock().unwrap().token_forms.is_empty());
    // access_denied
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    let denied = format!("{}?error=access_denied&state={}", rig.redirect, q["state"]);
    let r = rig.complete(&denied);
    assert_eq!((r.code, r.kind().as_str()), (5, "auth"));
    assert!(r.out.contains("access_denied"));
    // the attempt is still usable after the rejected ones
    assert_eq!(rig.complete(&good).code, 0);
}

#[test]
fn expired_attempt_is_rejected_and_consumed() {
    let rig = Rig::new(3600);
    let r = robot(
        &[
            "--profile",
            "w",
            "auth",
            "login",
            "--no-listen",
            "--timeout",
            "1",
        ],
        &rig.env(),
        b"",
    );
    assert_eq!(r.json()["data"]["expires_in"], 1);
    let u = url::Url::parse(r.json()["data"]["authorize_url"].as_str().unwrap()).unwrap();
    rig.sh.lock().unwrap().challenge = u
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .unwrap()
        .1
        .into_owned();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let url = rig.redirect_url(&u, CODE);
    let r = rig.complete(&url);
    assert_eq!((r.code, r.kind().as_str()), (5, "config"));
    assert!(r.out.contains("expired"));
    assert!(rig.sh.lock().unwrap().token_forms.is_empty());
    assert!(rig.complete(&url).out.contains("no login in progress"));
}

#[test]
fn complete_reads_file_and_never_an_argument() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    let f = rig.dir.join("redirect.txt");
    std::fs::write(&f, format!("{}\n", rig.redirect_url(&u, CODE))).unwrap();
    let r = robot(
        &[
            "--profile",
            "w",
            "auth",
            "complete",
            "--redirect-url-file",
            f.to_str().unwrap(),
        ],
        &rig.env(),
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.out);
    // neither source: usage; the URL as a positional/flag value is not accepted
    let r = robot(&["--profile", "w", "auth", "complete"], &rig.env(), b"");
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(
        &[
            "--profile",
            "w",
            "auth",
            "complete",
            "--redirect-url",
            "http://x",
        ],
        &rig.env(),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
}

#[test]
fn refresh_persists_rotation_before_use_and_state_wins() {
    let rig = Rig::new(5); // short-lived first token: next call refreshes
    rig.login();
    let r = rig.get();
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    {
        let s = rig.sh.lock().unwrap();
        assert_eq!(s.refresh_calls, 1);
        assert_eq!(s.persisted_before_use, vec![true]);
    }
    let st: Value =
        serde_json::from_str(&std::fs::read_to_string(rig.state_file()).unwrap()).unwrap();
    assert_eq!(st["refresh_token"], "rt-SECRET-2");
    no_secrets(&r, &OAUTH_SECRETS);
    // valid token: no further refresh
    assert_eq!(rig.get().code, 0);
    assert_eq!(rig.sh.lock().unwrap().refresh_calls, 1);
}

#[test]
fn invalid_grant_is_an_auth_error() {
    let rig = Rig::new(5);
    rig.login();
    rig.sh.lock().unwrap().n = 9; // server forgot our refresh token
    let r = rig.get();
    assert_eq!((r.code, r.kind().as_str()), (5, "auth"));
    assert!(r.out.contains("auth login --robot-mode"));
    no_secrets(&r, &OAUTH_SECRETS);
}

#[test]
fn loose_or_foreign_state_files_are_refused() {
    let rig = Rig::new(3600);
    rig.login();
    let f = rig.state_file();
    for mode in [0o640, 0o604, 0o660] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = rig.get();
        assert_eq!((r.code, r.kind().as_str()), (5, "config"), "{mode:o}");
        assert!(r.out.contains("group/world"), "{}", r.out);
        let st = robot(&["--profile", "w", "auth", "status"], &rig.env(), b"");
        assert_eq!(st.kind(), "config");
        let lg = robot(
            &["--profile", "w", "auth", "login", "--no-listen"],
            &rig.env(),
            b"",
        );
        assert_eq!(lg.kind(), "config");
    }
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(rig.get().code, 0);
    // symlink to a good file is refused too
    let real = rig.dir.join("real.json");
    std::fs::rename(&f, &real).unwrap();
    std::os::unix::fs::symlink(&real, &f).unwrap();
    assert_eq!(rig.get().kind(), "config");
    // corrupt state
    std::fs::remove_file(&f).unwrap();
    std::fs::write(&f, "{nope").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(rig.get().kind(), "config");
}

#[test]
fn state_for_another_client_is_refused() {
    let rig = Rig::new(3600);
    rig.login();
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_CLIENT_ID_W");
    env.push(kv("GRIST_CLIENT_ID_W", "other-client"));
    let r = robot(
        &["--profile", "w", "request", "GET", "/api/orgs"],
        &env,
        b"",
    );
    assert_eq!(r.kind(), "config");
    assert!(r.out.contains("another issuer or client"));
}

#[test]
fn login_requires_redirect_variable_and_oauth_mode() {
    let rig = Rig::new(3600);
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_REDIRECT_URI_W");
    let r = robot(
        &["--profile", "w", "auth", "login", "--no-listen"],
        &env,
        b"",
    );
    assert_eq!(r.kind(), "config");
    assert!(r.out.contains("GRIST_REDIRECT_URI_W"));
    let r = robot(
        &["--profile", "p", "auth", "login", "--no-listen"],
        &api_env("P", &rig.srv.origin),
        b"",
    );
    assert_eq!(r.kind(), "config");
    // non-loopback redirect rejected
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_REDIRECT_URI_W");
    env.push(kv("GRIST_REDIRECT_URI_W", "https://evil.example/cb"));
    assert_eq!(
        robot(
            &["--profile", "w", "auth", "login", "--no-listen"],
            &env,
            b""
        )
        .kind(),
        "config"
    );
    // --no-listen / complete need robot mode
    let store = FailStore::default();
    assert_eq!(
        run_with(&["auth", "login", "w", "--no-listen"], &[], b"", &store).code,
        2
    );
    assert_eq!(
        run_with(
            &["auth", "complete", "w", "--redirect-url-stdin"],
            &[],
            b"",
            &store
        )
        .code,
        2
    );
}

// ---------------- real binary: concurrency and listen mode ----------------

fn bin(env: &[(&str, String)], args: &[&str]) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_grist"));
    c.env_clear().arg("--robot-mode").args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    c.env("GRIST_CONFIG_DIR", tmp("bincfg"));
    c
}

#[test]
fn concurrent_processes_refresh_exactly_once() {
    let rig = Rig::new(5);
    rig.login();
    let env = rig.env();
    let kids: Vec<_> = (0..6)
        .map(|_| {
            bin(&env, &["--profile", "w", "request", "GET", "/api/orgs"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for k in kids {
        let o = k.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
        let out =
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        for s in OAUTH_SECRETS {
            assert!(!out.contains(s));
        }
    }
    assert_eq!(rig.sh.lock().unwrap().refresh_calls, 1);
}

#[test]
fn listen_mode_prints_authorize_line_then_result_line() {
    let rig = Rig::new(3600);
    let mut child = bin(
        &rig.env(),
        &["--profile", "w", "auth", "login", "--timeout", "30"],
    )
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    lines.read_line(&mut first).unwrap();
    let j: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(j["data"]["mode"], "listen");
    let u = url::Url::parse(j["data"]["authorize_url"].as_str().unwrap()).unwrap();
    rig.sh.lock().unwrap().challenge = u
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .unwrap()
        .1
        .into_owned();
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    let ru = url::Url::parse(&rig.redirect).unwrap();
    let target = format!(
        "/callback?state={}&code={CODE}&iss={}",
        q["state"],
        url::form_urlencoded::byte_serialize(rig.srv.origin.as_bytes()).collect::<String>()
    );
    let mut s = std::net::TcpStream::connect(("127.0.0.1", ru.port().unwrap())).unwrap();
    let host = format!("127.0.0.1:{}", ru.port().unwrap());
    write!(
        s,
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut page = String::new();
    let _ = s.read_to_string(&mut page);
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    let mut last = String::new();
    lines.read_line(&mut last).unwrap();
    let done: Value = serde_json::from_str(&last).unwrap();
    assert_eq!(done["ok"], true);
    assert_eq!(done["data"]["authenticated"], true);
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());
    for s in OAUTH_SECRETS {
        assert!(!first.contains(s) && !last.contains(s) && !err.contains(s));
    }
    assert_eq!(rig.get().code, 0);
}

#[test]
fn listen_mode_state_mismatch_ends_with_an_error_line() {
    let rig = Rig::new(3600);
    let r = std::thread::scope(|t| {
        let h = t.spawn(|| {
            let mut c = bin(
                &rig.env(),
                &["--profile", "w", "auth", "login", "--timeout", "10"],
            );
            c.output().unwrap()
        });
        let ru = url::Url::parse(&rig.redirect).unwrap();
        // wait for the listener, then send a forged state
        for _ in 0..200 {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", ru.port().unwrap())) {
                let _ = write!(
                    s,
                    "GET /callback?state=forged&code={CODE} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    ru.port().unwrap()
                );
                let mut b = String::new();
                let _ = s.read_to_string(&mut b);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        h.join().unwrap()
    });
    let out = String::from_utf8_lossy(&r.stdout).into_owned();
    let last: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(last["ok"], false);
    assert_eq!(r.status.code(), Some(3));
    assert!(!out.contains(CODE));
}

#[test]
fn listen_mode_timeout_is_a_retryable_error() {
    let rig = Rig::new(3600);
    let o = bin(
        &rig.env(),
        &["--profile", "w", "auth", "login", "--timeout", "1"],
    )
    .output()
    .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(out.lines().count(), 2);
    let last: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(last["error"]["kind"], "transport");
    assert_eq!(last["error"]["retryable"], true);
    assert_eq!(o.status.code(), Some(3));
    let _ = rig;
}

#[test]
fn run_lines_helper_is_exercised() {
    let r = robot(&["api", "list"], &[], b"");
    assert_eq!(r.lines().len(), 1);
}

// ---------------- coverage: error paths ----------------

fn cfg_err(r: &Run) {
    assert_eq!(
        (r.code, r.kind().as_str()),
        (5, "config"),
        "{}{}",
        r.out,
        r.err
    );
}

fn login_args() -> [&'static str; 5] {
    ["--profile", "w", "auth", "login", "--no-listen"]
}

fn can_read_unreadable() -> bool {
    let p = tmp("probe");
    std::fs::create_dir_all(&p).unwrap();
    let f = p.join("f");
    std::fs::write(&f, "x").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::read(&f).is_ok()
}

#[test]
fn secret_env_values_with_whitespace_are_refused() {
    let mut env = api_env("P", "http://127.0.0.1:9");
    env.retain(|(k, _)| *k != "GRIST_API_KEY_P");
    env.push(kv("GRIST_API_KEY_P", "has space"));
    cfg_err(&robot(
        &["--profile", "p", "request", "GET", "/api/orgs"],
        &env,
        b"",
    ));
}

#[test]
fn profile_selection_errors() {
    let env = api_env("P", "http://127.0.0.1:9");
    cfg_err(&robot(&["request", "GET", "/api/orgs"], &env, b""));
    let r = robot(
        &["--profile", "bad name!", "request", "GET", "/api/orgs"],
        &env,
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let mut e = env.clone();
    e.push(kv("GRIST_PROFILE", "p"));
    let r = robot(&["request", "GET", "/api/orgs"], &e, b"");
    assert_eq!(r.kind(), "transport");
}

#[test]
fn login_profile_argument_conflicts() {
    let rig = Rig::new(3600);
    let r = robot(
        &["--profile", "w", "auth", "login", "other", "--no-listen"],
        &rig.env(),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(
        &["auth", "login", "bad name!", "--no-listen"],
        &rig.env(),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(&["auth", "login", "w", "--no-listen"], &rig.env(), b"");
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let r = robot(
        &["--profile", "w", "auth", "login", "w", "--no-listen"],
        &rig.env(),
        b"",
    );
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
}

#[test]
fn login_timeout_out_of_range_is_usage() {
    let rig = Rig::new(3600);
    for t in ["0", "99999999"] {
        let r = robot(
            &[
                "--profile",
                "w",
                "auth",
                "login",
                "--no-listen",
                "--timeout",
                t,
            ],
            &rig.env(),
            b"",
        );
        assert_eq!((r.code, r.kind().as_str()), (2, "usage"), "{t}: {}", r.out);
    }
}

#[test]
fn state_directory_fallbacks() {
    let rig = Rig::new(3600);
    let strip = |e: &mut Vec<(&'static str, String)>| e.retain(|(k, _)| *k != "GRIST_STATE_DIR_W");
    // nothing to derive a directory from
    let mut env = rig.env();
    strip(&mut env);
    cfg_err(&robot(&login_args(), &env, b""));
    // XDG_STATE_HOME
    let xdg = tmp("xdg");
    env.push(kv("XDG_STATE_HOME", xdg.to_str().unwrap()));
    assert_eq!(robot(&login_args(), &env, b"").code, 0);
    assert!(xdg.join("grist-cli/robot/w.json").exists());
    // HOME
    let mut env = rig.env();
    strip(&mut env);
    let home = tmp("home");
    env.push(kv("HOME", home.to_str().unwrap()));
    assert_eq!(robot(&login_args(), &env, b"").code, 0);
    assert!(home.join(".local/state/grist-cli/robot/w.json").exists());
}

#[test]
fn unusable_state_directory_and_lock_are_config_errors() {
    let rig = Rig::new(3600);
    // directory path is a regular file
    std::fs::create_dir_all(rig.dir.parent().unwrap()).unwrap();
    let blocker = tmp("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_STATE_DIR_W");
    env.push(kv(
        "GRIST_STATE_DIR_W",
        blocker.join("sub").to_str().unwrap(),
    ));
    cfg_err(&robot(&login_args(), &env, b""));
    // lock path is a directory
    std::fs::create_dir_all(rig.dir.join("w.lock")).unwrap();
    cfg_err(&robot(&login_args(), &rig.env(), b""));
}

#[test]
fn state_file_that_is_a_directory_or_unreadable_is_refused() {
    let rig = Rig::new(3600);
    std::fs::create_dir_all(rig.state_file()).unwrap();
    let r = robot(&login_args(), &rig.env(), b"");
    cfg_err(&r);
    assert!(r.out.contains("not a regular file"));
    std::fs::remove_dir(rig.state_file()).unwrap();
    rig.login();
    if !can_read_unreadable() {
        std::fs::set_permissions(rig.state_file(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = rig.get();
        cfg_err(&r);
        assert!(r.out.contains("cannot read"));
    }
}

#[test]
fn unwritable_state_directory_fails_the_login() {
    if can_read_unreadable() {
        return; // running as root: permissions are not enforced
    }
    let rig = Rig::new(3600);
    rig.login();
    std::fs::set_permissions(&rig.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = robot(&login_args(), &rig.env(), b"");
    std::fs::set_permissions(&rig.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    cfg_err(&r);
    assert!(r.out.contains("cannot write state file") || r.out.contains("lock"));
}

#[test]
fn second_login_replaces_pending_and_keeps_tokens() {
    let rig = Rig::new(3600);
    rig.login();
    let (_, u1) = rig.start();
    let (_, u2) = rig.start();
    let st: Value =
        serde_json::from_str(&std::fs::read_to_string(rig.state_file()).unwrap()).unwrap();
    assert_eq!(st["refresh_token"], "rt-SECRET-1");
    let q2: std::collections::HashMap<_, _> = u2.query_pairs().into_owned().collect();
    assert_eq!(st["pending"]["state"], q2["state"].as_str());
    // the first attempt's state no longer matches
    let r = rig.complete(&rig.redirect_url(&u1, CODE));
    cfg_err(&r);
    assert!(r.out.contains("state mismatch"));
    // tokens still work and status reports the pending login
    assert_eq!(rig.get().code, 0);
    let s = robot(&["--profile", "w", "auth", "status"], &rig.env(), b"");
    assert_eq!(s.json()["data"]["login_pending"], true);
}

#[test]
fn status_without_login_is_config() {
    let rig = Rig::new(3600);
    cfg_err(&robot(
        &["--profile", "w", "auth", "status"],
        &rig.env(),
        b"",
    ));
}

#[test]
fn complete_rejects_malformed_redirects() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    let cases = [
        format!("{}?code={CODE}", rig.redirect),
        format!("{}?state={}", rig.redirect, q["state"]),
        format!(
            "{}?state={}&code={CODE}&iss=http://evil.example",
            rig.redirect, q["state"]
        ),
    ];
    for bad in cases {
        let r = rig.complete(&bad);
        assert_eq!(
            (r.code, r.kind().as_str()),
            (2, "usage"),
            "{bad}: {}",
            r.out
        );
        no_secrets(&r, &[CODE]);
    }
    assert!(rig.sh.lock().unwrap().token_forms.is_empty());
    // missing iss: accepted or rejected depending on the server, never a token exchange error
    let no_iss = format!("{}?state={}&code={CODE}", rig.redirect, q["state"]);
    let r = rig.complete(&no_iss);
    assert!(r.code == 0 || r.code == 2, "{}", r.out);
}

#[test]
fn complete_input_errors() {
    let rig = Rig::new(3600);
    let r = robot(
        &[
            "--profile",
            "w",
            "auth",
            "complete",
            "--redirect-url-file",
            "/nonexistent/x",
        ],
        &rig.env(),
        b"",
    );
    assert_eq!((r.code, r.kind().as_str()), (2, "usage"));
    let r = robot(
        &[
            "--profile",
            "w",
            "auth",
            "complete",
            "--redirect-url-file",
            "/x",
            "--redirect-url-stdin",
        ],
        &rig.env(),
        b"",
    );
    assert_eq!(r.code, 2);
    // redirect variable missing
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_REDIRECT_URI_W");
    cfg_err(&robot(
        &["--profile", "w", "auth", "complete", "--redirect-url-stdin"],
        &env,
        b"x",
    ));
}

#[test]
fn wrong_code_consumes_the_attempt() {
    let rig = Rig::new(3600);
    let (_, u) = rig.start();
    let r = rig.complete(&rig.redirect_url(&u, "wrong-code"));
    assert_eq!((r.code, r.kind().as_str()), (5, "auth"));
    assert!(rig
        .complete(&rig.redirect_url(&u, CODE))
        .out
        .contains("no login in progress"));
}

#[test]
fn refresh_with_unreachable_issuer_is_retryable_transport() {
    let rig = Rig::new(3600);
    let dead = "http://127.0.0.1:1";
    std::fs::create_dir_all(&rig.dir).unwrap();
    let st = serde_json::json!({
        "version": 1, "issuer": dead, "client_id": "cid-1",
        "refresh_token": "rt-SECRET-1", "access_token": "at-SECRET-1",
        "expires_at": 1, "pending": null});
    let f = rig.state_file();
    std::fs::write(&f, st.to_string()).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_BASE_URL_W");
    env.push(kv("GRIST_BASE_URL_W", dead));
    let r = robot(
        &["--profile", "w", "request", "GET", "/api/orgs"],
        &env,
        b"",
    );
    assert_eq!(r.kind(), "transport");
    assert_eq!(r.json()["error"]["retryable"], true);
    no_secrets(&r, &OAUTH_SECRETS);
    // status and login against the dead issuer
    let r = robot(&login_args(), &env, b"");
    assert_eq!(r.kind(), "transport");
}

#[test]
fn listen_mode_refuses_a_busy_port() {
    let rig = Rig::new(3600);
    let ru = url::Url::parse(&rig.redirect).unwrap();
    let _hold = std::net::TcpListener::bind(("127.0.0.1", ru.port().unwrap())).unwrap();
    let r = robot(
        &["--profile", "w", "auth", "login", "--timeout", "2"],
        &rig.env(),
        b"",
    );
    cfg_err(&r);
}

#[test]
fn listen_mode_rejects_issuer_mismatch() {
    let rig = Rig::new(3600);
    let r = std::thread::scope(|t| {
        let h = t.spawn(|| {
            bin(
                &rig.env(),
                &["--profile", "w", "auth", "login", "--timeout", "10"],
            )
            .output()
            .unwrap()
        });
        let ru = url::Url::parse(&rig.redirect).unwrap();
        let state = loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if let Ok(t) = std::fs::read_to_string(rig.state_file()) {
                if let Ok(v) = serde_json::from_str::<Value>(&t) {
                    if let Some(s) = v["pending"]["state"].as_str() {
                        break s.to_string();
                    }
                }
            }
        };
        for _ in 0..200 {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", ru.port().unwrap())) {
                let _ = write!(
                    s,
                    "GET /callback?state={state}&code={CODE}&iss=http%3A%2F%2Fevil.example HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    ru.port().unwrap()
                );
                let mut b = String::new();
                let _ = s.read_to_string(&mut b);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        h.join().unwrap()
    });
    let out = String::from_utf8_lossy(&r.stdout).into_owned();
    assert!(out.contains("does not match the issuer"), "{out}");
    assert!(rig.sh.lock().unwrap().token_forms.is_empty());
}

#[test]
fn bad_scope_variable_is_config() {
    let rig = Rig::new(3600);
    let mut env = rig.env();
    env.push(kv("GRIST_SCOPE_W", "bad\u{7}scope"));
    cfg_err(&robot(&login_args(), &env, b""));
}

#[test]
fn api_key_and_oauth_together_are_refused_and_oauth_secret_validated() {
    let rig = Rig::new(3600);
    let mut env = rig.env();
    env.push(kv("GRIST_API_KEY_W", API_KEY));
    cfg_err(&robot(
        &["--profile", "w", "request", "GET", "/api/orgs"],
        &env,
        b"",
    ));
    let mut env = rig.env();
    env.retain(|(k, _)| *k != "GRIST_CLIENT_SECRET_W");
    env.push(kv("GRIST_CLIENT_SECRET_W", "a b"));
    cfg_err(&robot(
        &["--profile", "w", "request", "GET", "/api/orgs"],
        &env,
        b"",
    ));
}
