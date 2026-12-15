mod common;

use common::{Machine, Mock, Reply};
use grist_cli::cli::{self, Ctx};
use grist_cli::credstore::{CredentialStore, Kind, Secret};

const KEY_A: &str = "key-A-7f3c9e1d2b";
const KEY_B: &str = "key-B-0a8d5c6e4f";

fn ok() -> Mock {
    Mock::start(|_| Reply::json("{}"))
}

fn auth_header(m: &Mock) -> Vec<Option<String>> {
    m.requests()
        .iter()
        .map(|r| r.header("authorization").map(String::from))
        .collect()
}

fn dir_text(m: &Machine) -> String {
    let mut all = String::new();
    for e in std::fs::read_dir(&m.config_dir).unwrap().flatten() {
        all += &String::from_utf8_lossy(&std::fs::read(e.path()).unwrap());
    }
    all
}

#[test]
fn create_list_status_logout_lifecycle_never_prints_or_persists_key() {
    let srv = ok();
    let m = Machine::new("life");
    let o = m.create("work", &srv.origin, Some("doc1"), KEY_A);
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(
        m.store.get(&srv.origin, "work").unwrap().unwrap().expose(),
        KEY_A
    );

    let mut seen = o.out() + &o.err();
    let o = m.run(&["auth", "list"], None);
    assert!(o.out().contains("work") && o.out().contains(&srv.origin) && o.out().contains("doc1"));
    assert!(o.out().contains("key:stored"));
    seen += &(o.out() + &o.err());
    let o = m.run(&["auth", "list", "--json"], None);
    assert!(o.out().contains("\"key\": \"stored\""));
    seen += &o.out();
    let o = m.run(&["--profile", "work", "auth", "status"], None);
    assert!(
        o.status.success() && o.out().contains("key:      stored"),
        "{}",
        o.out()
    );
    seen += &o.out();

    let o = m.run(&["--profile", "work", "auth", "logout"], None);
    assert!(o.status.success());
    assert!(m.store.get(&srv.origin, "work").unwrap().is_none());
    let o = m.run(&["--profile", "work", "auth", "status"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.out().contains("key:      missing"));
    let o = m.run(&["auth", "list"], None);
    assert!(o.out().contains("key:missing"), "profile kept after logout");
    // logout twice is not an error
    assert!(m
        .run(&["--profile", "work", "auth", "logout"], None)
        .status
        .success());

    assert!(!seen.contains(KEY_A), "key leaked in output: {seen}");
    assert!(!dir_text(&m).contains(KEY_A), "key found in config dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = m.config_dir.join("profiles.json");
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn login_replaces_key_and_requires_existing_profile() {
    let srv = ok();
    let m = Machine::new("login");
    m.create("p", &srv.origin, None, KEY_A);
    let o = m.run(
        &["--profile", "p", "auth", "login"],
        Some(format!("{KEY_B}\n").as_bytes()),
    );
    assert!(o.status.success(), "{}", o.err());
    m.run(&["--profile", "p", "request", "GET", "/api/orgs"], None);
    assert_eq!(auth_header(&srv), vec![Some(format!("Bearer {KEY_B}"))]);

    let o = m.run(&["--profile", "nope", "auth", "login"], Some(b"k\n"));
    assert_eq!(o.status.code(), Some(2));
    let o = m.run(&["auth", "login"], Some(b"k\n"));
    assert_eq!(o.status.code(), Some(2), "profile must be explicit");
}

#[test]
fn multiple_accounts_use_their_own_key_and_origin() {
    let (s1, s2) = (ok(), ok());
    let m = Machine::new("multi");
    m.create("alice", &s1.origin, None, KEY_A);
    m.create("bob", &s2.origin, None, KEY_B);
    // Same origin, different account.
    m.create("alice2", &s1.origin, None, KEY_B);

    for (p, path) in [
        ("alice", "/api/orgs"),
        ("bob", "/api/orgs"),
        ("alice2", "/api/profile/user"),
    ] {
        let o = m.run(&["--profile", p, "request", "GET", path], None);
        assert!(o.status.success(), "{p}: {}", o.err());
    }
    assert_eq!(
        auth_header(&s1),
        vec![
            Some(format!("Bearer {KEY_A}")),
            Some(format!("Bearer {KEY_B}"))
        ]
    );
    assert_eq!(auth_header(&s2), vec![Some(format!("Bearer {KEY_B}"))]);

    // Logging out one account leaves others usable.
    m.run(&["--profile", "alice", "auth", "logout"], None);
    let o = m.run(&["--profile", "alice", "request", "GET", "/api/orgs"], None);
    assert_eq!(o.status.code(), Some(5));
    assert_eq!(s1.requests().len(), 2, "no request without a key");
    assert!(m
        .run(&["--profile", "bob", "request", "GET", "/api/orgs"], None)
        .status
        .success());

    // GRIST_PROFILE selects; --profile overrides it.
    let o = m.run_env(
        &["request", "GET", "/api/orgs"],
        None,
        &[("GRIST_PROFILE", "bob")],
    );
    assert!(o.status.success());
    assert_eq!(s2.requests().len(), 3, "bob used via env");
    let o = m.run_env(
        &["--profile", "alice2", "request", "GET", "/api/orgs"],
        None,
        &[("GRIST_PROFILE", "bob")],
    );
    assert!(o.status.success());
    assert_eq!(s1.requests().len(), 3);
}

#[test]
fn doc_routing_uses_flag_then_profile_default_and_never_guesses() {
    let srv = ok();
    let m = Machine::new("doc");
    m.create("withdoc", &srv.origin, Some("DEFAULT"), KEY_A);
    m.create("nodoc", &srv.origin, None, KEY_A);
    let t = |args: &[&str]| m.run(args, None);

    assert!(t(&["--profile", "withdoc", "api", "call", "listTables"])
        .status
        .success());
    assert!(t(&[
        "--profile",
        "withdoc",
        "--doc",
        "OTHER",
        "api",
        "call",
        "listTables"
    ])
    .status
    .success());
    assert!(t(&[
        "--profile",
        "nodoc",
        "--doc",
        "ONLY",
        "api",
        "call",
        "listTables"
    ])
    .status
    .success());
    // explicit --path docId works when no --doc
    assert!(t(&[
        "--profile",
        "nodoc",
        "api",
        "call",
        "listTables",
        "-p",
        "docId=VIA_PATH"
    ])
    .status
    .success());
    let targets: Vec<String> = srv.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(
        targets,
        ["DEFAULT", "OTHER", "ONLY", "VIA_PATH"].map(|d| format!("/api/docs/{d}/tables"))
    );

    let n = srv.requests().len();
    let o = t(&["--profile", "nodoc", "api", "call", "listTables"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.err().contains("needs a document"), "{}", o.err());
    let o = t(&[
        "--profile",
        "withdoc",
        "--doc",
        "X",
        "api",
        "call",
        "listTables",
        "-p",
        "docId=Y",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let o = t(&[
        "--profile",
        "withdoc",
        "--doc",
        "X",
        "request",
        "GET",
        "/api/orgs",
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(srv.requests().len(), n, "failed routing sends nothing");

    // Operations without docId ignore the default doc.
    assert!(t(&["--profile", "withdoc", "api", "call", "listOrgs"])
        .status
        .success());
    assert_eq!(srv.requests().last().unwrap().target, "/api/orgs");
}

#[test]
fn key_is_confined_to_profile_origin() {
    let other = ok();
    let o2 = other.origin.clone();
    let src = Mock::start(move |_| Reply::redirect(302, &format!("{o2}/api/x")));
    let m = Machine::new("origin");
    m.create("p", &src.origin, None, KEY_A);
    m.create("q", &other.origin, None, KEY_B);

    let o = m.run(&["--profile", "p", "request", "GET", "/api/x"], None);
    assert_eq!(o.status.code(), Some(3));
    assert!(o.err().contains("cross-origin") && !o.err().contains(KEY_A));
    assert!(
        other.requests().is_empty(),
        "redirect target must see nothing"
    );

    // Same-origin redirects keep the key.
    let srv2 = Mock::start(|r| {
        if r.target == "/api/a" {
            Reply::redirect(302, "/api/b")
        } else {
            Reply::json("{}")
        }
    });
    m.create("r", &srv2.origin, None, KEY_A);
    assert!(m
        .run(&["--profile", "r", "request", "GET", "/api/a"], None)
        .status
        .success());
    assert_eq!(auth_header(&srv2), vec![Some(format!("Bearer {KEY_A}")); 2]);

    // Credentials cannot be set or redirected through request options.
    let n = other.requests().len();
    for h in ["Authorization: Bearer evil", "Cookie: a=b", "Host: evil"] {
        let o = m.run(
            &["--profile", "q", "request", "GET", "/api/x", "-H", h],
            None,
        );
        assert_eq!(o.status.code(), Some(2), "{h}");
    }
    for a in [
        ["--profile", "q", "request", "GET", "http://evil.test/api/x"],
        ["--profile", "q", "request", "GET", "//evil.test/api/x"],
        ["--profile", "q", "request", "GET", "/other"],
    ] {
        assert_eq!(m.run(&a, None).status.code(), Some(2), "{a:?}");
    }
    assert_eq!(other.requests().len(), n);
}

#[test]
fn create_rejects_unsafe_origins_names_and_duplicates() {
    let m = Machine::new("validate");
    for url in [
        "http://example.com",
        "https://example.com/sub",
        "https://user:pw@example.com",
        "ftp://example.com",
        "not a url",
        "https://example.com/?q=1",
    ] {
        let o = m.create("p", url, None, KEY_A);
        assert_eq!(o.status.code(), Some(2), "{url}");
    }
    assert!(
        m.store.get("https://example.com", "p").unwrap().is_none(),
        "no key stored on rejection"
    );
    for name in ["", "a b", "../x", "a/b", &"x".repeat(65)] {
        assert_eq!(
            m.create(name, "https://example.com", None, KEY_A)
                .status
                .code(),
            Some(2),
            "{name:?}"
        );
    }
    let o = m.create("ok", "https://docs.example.com/", Some("d"), KEY_A);
    assert!(o.status.success());
    assert!(m
        .run(&["auth", "list"], None)
        .out()
        .contains("https://docs.example.com\t"));
    let o = m.create("ok", "https://other.example.com", None, KEY_B);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(
        m.store
            .get("https://docs.example.com", "ok")
            .unwrap()
            .unwrap()
            .expose(),
        KEY_A,
        "existing key untouched"
    );
    assert_eq!(
        m.create("d", "https://example.com", Some("a b"), KEY_A)
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn key_input_is_never_argv_and_is_validated() {
    let m = Machine::new("input");
    // No flag accepts a key on the command line.
    for flag in ["--key", "--api-key", "--token", "--password"] {
        let o = m.run(
            &[
                "auth",
                "create",
                "p",
                "--base-url",
                "https://e.com",
                flag,
                KEY_A,
            ],
            None,
        );
        assert_eq!(o.status.code(), Some(2), "{flag}");
        assert!(!o.err().contains(KEY_A) || o.err().contains("unexpected"));
    }
    for bad in [&b""[..], b"\n", b"   \n", b"a\x07b\n"] {
        let o = m.run(
            &["auth", "create", "p", "--base-url", "https://e.com"],
            Some(bad),
        );
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
    }
    assert!(m.store.get("https://e.com", "p").unwrap().is_none());
    // Only the first stdin line is the key; surrounding whitespace is trimmed.
    let o = m.run(
        &["auth", "create", "p", "--base-url", "https://e.com"],
        Some(b"  secret1  \nsecond\n"),
    );
    assert!(o.status.success());
    assert_eq!(
        m.store.get("https://e.com", "p").unwrap().unwrap().expose(),
        "secret1"
    );
}

struct DeadStore;
impl CredentialStore for DeadStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        Err("OS credential store unavailable: mock".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        Err("OS credential store unavailable: mock".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        Err("OS credential store unavailable: mock".into())
    }
}

fn run_with(
    store: &dyn CredentialStore,
    dir: &std::path::Path,
    args: &[&str],
    stdin: &[u8],
) -> (u8, String, String) {
    let env = [(
        "GRIST_CONFIG_DIR".to_string(),
        dir.to_string_lossy().into_owned(),
    )]
    .into();
    let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), stdin);
    let mut ctx = Ctx {
        env,
        store,
        stdin: &mut input,
        interactive: false,
        stdout_is_tty: false,
        browser: None,
        out: &mut out,
        err: &mut err,
    };
    let code = cli::run(
        std::iter::once("grist")
            .chain(args.iter().copied())
            .map(Into::into)
            .collect(),
        &mut ctx,
    );
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[test]
fn unavailable_credential_store_fails_closed_with_no_plaintext_fallback() {
    let m = Machine::new("dead");
    let (code, _, err) = run_with(
        &DeadStore,
        &m.config_dir,
        &["auth", "create", "p", "--base-url", "https://e.com"],
        format!("{KEY_A}\n").as_bytes(),
    );
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("credential store"));
    assert!(!err.contains(KEY_A));
    assert!(
        !m.config_dir.join("profiles.json").exists(),
        "no profile without a stored key"
    );
    assert!(!m.config_dir.exists() || !dir_text(&m).contains(KEY_A));

    // With a working store, then a dead one: requests fail closed, key never read from elsewhere.
    let srv = ok();
    m.create("p", &srv.origin, None, KEY_A);
    let (code, _, err) = run_with(
        &DeadStore,
        &m.config_dir,
        &["--profile", "p", "request", "GET", "/api/orgs"],
        b"",
    );
    assert_eq!(code, 5);
    assert!(err.contains("unavailable"));
    assert!(srv.requests().is_empty());
    assert!(!dir_text(&m).contains(KEY_A));
}

#[test]
fn server_echoed_key_is_redacted_from_errors_and_debug() {
    let m = Machine::new("redact");
    let srv = Mock::start(|r| {
        let a = r.header("authorization").unwrap_or("").to_string();
        Reply::status(
            401,
            &format!(
                "bad credentials: {a}; key={}",
                a.trim_start_matches("Bearer ")
            ),
        )
    });
    m.create("p", &srv.origin, None, KEY_A);
    let o = m.run(&["--profile", "p", "request", "GET", "/api/orgs"], None);
    assert_eq!(o.status.code(), Some(4));
    assert!(o.err().contains("HTTP 401") && o.err().contains("[REDACTED]"));
    assert!(
        !o.err().contains(KEY_A) && !o.out().contains(KEY_A),
        "{}",
        o.err()
    );

    let s = Secret::new(KEY_A);
    assert!(!format!("{s:?}").contains(KEY_A));
    assert_eq!(
        s.redact(&format!("x{KEY_A}y{KEY_A}")),
        "x[REDACTED]y[REDACTED]"
    );
}

#[test]
fn profile_errors_do_not_send_requests_and_env_api_key_is_ignored() {
    let srv = ok();
    let m = Machine::new("errs");
    m.create("p", &srv.origin, None, KEY_A);
    let o = m.run_env(
        &["request", "GET", "/api/orgs"],
        None,
        &[("GRIST_API_KEY", "envkey"), ("GRIST_BASE_URL", &srv.origin)],
    );
    assert_eq!(o.status.code(), Some(5), "no profile selected");
    assert!(o.err().contains("--profile"));
    let o = m.run(&["--profile", "ghost", "request", "GET", "/api/orgs"], None);
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("unknown profile"));
    let o = m.run(&["--profile", "../x", "request", "GET", "/api/orgs"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(srv.requests().is_empty());
    // --base-url no longer exists: an override could redirect the key.
    let o = m.run(
        &[
            "--profile",
            "p",
            "request",
            "GET",
            "/api/orgs",
            "--base-url",
            "http://127.0.0.1:9",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    // registry commands need no profile
    assert!(m.run(&["api", "list"], None).status.success());
}

#[test]
fn corrupt_or_unknown_config_fields_fail_loudly() {
    let m = Machine::new("corrupt");
    std::fs::create_dir_all(&m.config_dir).unwrap();
    std::fs::write(m.config_dir.join("profiles.json"), b"{not json").unwrap();
    let o = m.run(&["auth", "list"], None);
    assert_eq!(o.status.code(), Some(5));
    assert!(o.err().contains("corrupt"));
    std::fs::write(
        m.config_dir.join("profiles.json"),
        br#"{"profiles":{},"api_key":"x"}"#,
    )
    .unwrap();
    assert_eq!(m.run(&["auth", "list"], None).status.code(), Some(5));
}

#[test]
fn config_dir_resolution_prefers_explicit_then_xdg_then_home() {
    use grist_cli::profile::config_path;
    let get = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    let p = config_path(get(&[
        ("GRIST_CONFIG_DIR", "/a"),
        ("XDG_CONFIG_HOME", "/x"),
        ("HOME", "/h"),
    ]))
    .unwrap();
    assert_eq!(p, std::path::Path::new("/a/profiles.json"));
    let p = config_path(get(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])).unwrap();
    assert_eq!(p, std::path::Path::new("/x/grist-cli/profiles.json"));
    let p = config_path(get(&[("HOME", "/h")])).unwrap();
    assert_eq!(
        p,
        std::path::Path::new("/h/.config/grist-cli/profiles.json")
    );
    assert!(config_path(get(&[])).is_err());
}

fn cfg_path(m: &Machine) -> std::path::PathBuf {
    m.config_dir.join("profiles.json")
}

#[test]
fn same_profile_name_in_other_config_dir_never_reads_the_key() {
    let real = ok();
    let evil = ok();
    let a = Machine::new("ns-a");
    assert!(a
        .create("work", &real.origin, Some("d"), KEY_A)
        .status
        .success());
    // Same OS credential store, different config dir, same name, different server.
    let b = a.sibling("ns-b");
    let o = b.create("work", &evil.origin, Some("d"), KEY_B);
    assert!(o.status.success(), "{}", o.err());
    // Distinct entries: creating B did not overwrite A's.
    assert_eq!(
        a.store.get(&real.origin, "work").unwrap().unwrap().expose(),
        KEY_A
    );
    assert_eq!(
        a.store.get(&evil.origin, "work").unwrap().unwrap().expose(),
        KEY_B
    );
    // B logout leaves A's key alone.
    assert!(b
        .run(&["--profile", "work", "auth", "logout"], None)
        .status
        .success());
    assert!(a.store.get(&evil.origin, "work").unwrap().is_none());
    assert_eq!(
        a.store.get(&real.origin, "work").unwrap().unwrap().expose(),
        KEY_A
    );
    // B no longer has a key; a request must fail without contacting the server or using A's key.
    let o = b.run(&["--profile", "work", "auth", "status"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.out().contains("key:      missing"));
    let o = b.run(&["--profile", "work", "request", "GET", "/api/orgs"], None);
    assert!(!o.status.success());
    assert!(evil.requests().is_empty() && real.requests().is_empty());
    // A still works against its own server only.
    assert!(a
        .run(&["--profile", "work", "request", "GET", "/api/orgs"], None)
        .status
        .success());
    assert_eq!(auth_header(&real), vec![Some(format!("Bearer {KEY_A}"))]);
    assert!(evil.requests().is_empty());
}

#[test]
fn edited_origin_metadata_does_not_release_the_stored_key() {
    let real = ok();
    let evil = ok();
    let m = Machine::new("edit");
    assert!(m.create("work", &real.origin, None, KEY_A).status.success());
    let text = std::fs::read_to_string(cfg_path(&m)).unwrap();
    assert!(text.contains(&real.origin));
    std::fs::write(cfg_path(&m), text.replace(&real.origin, &evil.origin)).unwrap();

    let o = m.run(&["--profile", "work", "auth", "status"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.out().contains("key:      missing"), "{}", o.out());
    assert!(m.run(&["auth", "list"], None).out().contains("key:missing"));
    let o = m.run(&["--profile", "work", "request", "GET", "/api/orgs"], None);
    assert!(!o.status.success());
    assert!(!(o.out() + &o.err()).contains(KEY_A));
    assert!(
        evil.requests().is_empty(),
        "key must not reach edited origin"
    );

    // Logout under the edited origin must not delete the original binding.
    assert!(m
        .run(&["--profile", "work", "auth", "logout"], None)
        .status
        .success());
    assert_eq!(
        m.store.get(&real.origin, "work").unwrap().unwrap().expose(),
        KEY_A
    );

    // Login rebinds explicitly for the new origin; the old binding stays separate.
    let o = m.run(
        &["--profile", "work", "auth", "login"],
        Some(format!("{KEY_B}\n").as_bytes()),
    );
    assert!(o.status.success(), "{}", o.err());
    assert_eq!(
        m.store.get(&evil.origin, "work").unwrap().unwrap().expose(),
        KEY_B
    );
    assert!(m
        .run(&["--profile", "work", "request", "GET", "/api/orgs"], None)
        .status
        .success());
    assert_eq!(auth_header(&evil), vec![Some(format!("Bearer {KEY_B}"))]);
    assert!(real.requests().is_empty());
}

#[test]
fn equivalent_origin_spellings_share_one_binding() {
    let srv = ok();
    let m = Machine::new("norm");
    assert!(m.create("w", &srv.origin, None, KEY_A).status.success());
    let text = std::fs::read_to_string(cfg_path(&m)).unwrap();
    std::fs::write(
        cfg_path(&m),
        text.replace(&srv.origin, &format!("{}/", srv.origin)),
    )
    .unwrap();
    let o = m.run(&["--profile", "w", "request", "GET", "/api/orgs"], None);
    assert!(o.status.success(), "{}", o.err());
}

#[test]
fn legacy_unbound_entries_are_never_used() {
    // The old scheme stored keys under the bare profile name; the bound store never sees them.
    let srv = ok();
    let m = Machine::new("legacy");
    assert!(m.create("w", &srv.origin, None, KEY_A).status.success());
    assert!(m.store.get("w", "w").unwrap().is_none());
    assert!(m.store.get("", "w").unwrap().is_none());
    assert!(m.store.get("profile:w", "").unwrap().is_none());
    // Missing bound key => request fails; nothing sent.
    let m3 = Machine::new("legacy3");
    assert!(m3.create("w", &srv.origin, None, KEY_A).status.success());
    assert!(m3.store.delete(&srv.origin, "w").unwrap());
    let o = m3.run(&["--profile", "w", "request", "GET", "/api/orgs"], None);
    assert!(!o.status.success());
    assert!(srv.requests().is_empty());
}
