//! `Refresher` failure paths, driven directly against `MemStore` and a loopback mock issuer.
mod common;

use common::{Mock, Reply};
use grist_cli::credstore::{CredentialStore, Kind, MemStore, Secret};
use grist_cli::oauth::{now, RefreshBlob, TokenBlob};
use grist_cli::profile::OAuthConfig;
use grist_cli::refresh::Refresher;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Wraps a store and fails `put` for one kind.
struct FailPut<'a>(&'a MemStore, Kind);
impl CredentialStore for FailPut<'_> {
    fn put(&self, k: Kind, o: &str, p: &str, s: &Secret) -> Result<(), String> {
        if k == self.1 {
            Err("disk full".into())
        } else {
            self.0.put(k, o, p, s)
        }
    }
    fn fetch(&self, k: Kind, o: &str, p: &str) -> Result<Option<Secret>, String> {
        self.0.fetch(k, o, p)
    }
    fn remove(&self, k: Kind, o: &str, p: &str) -> Result<bool, String> {
        self.0.remove(k, o, p)
    }
}

/// Fails every fetch of one kind.
struct FailFetch<'a>(&'a MemStore, Kind);
impl CredentialStore for FailFetch<'_> {
    fn put(&self, k: Kind, o: &str, p: &str, s: &Secret) -> Result<(), String> {
        self.0.put(k, o, p, s)
    }
    fn fetch(&self, k: Kind, o: &str, p: &str) -> Result<Option<Secret>, String> {
        if k == self.1 {
            Err("keyring locked".into())
        } else {
            self.0.fetch(k, o, p)
        }
    }
    fn remove(&self, k: Kind, o: &str, p: &str) -> Result<bool, String> {
        self.0.remove(k, o, p)
    }
}

fn dir(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "grist-refresher-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ))
}

fn cfg() -> OAuthConfig {
    OAuthConfig {
        client_id: "cid".into(),
        redirect_uri: "http://127.0.0.1:1/cb".into(),
        scope: "doc:read".into(),
        offline_access: true,
    }
}

fn refresher<'a>(store: &'a dyn CredentialStore, origin: &str, tag: &str) -> Refresher<'a> {
    Refresher {
        store,
        origin: origin.into(),
        name: "p".into(),
        cfg: cfg(),
        lock_dir: dir(tag),
    }
}

fn put_token(s: &dyn CredentialStore, origin: &str, issuer: &str, exp: Option<u64>) {
    let t = TokenBlob {
        access_token: "at-old".into(),
        expires_at: exp,
        issuer: issuer.into(),
        scope: "doc:read".into(),
    };
    s.put(
        Kind::OAuthToken,
        origin,
        "p",
        &Secret::new(serde_json::to_string(&t).unwrap()),
    )
    .unwrap();
}

fn put_refresh(s: &dyn CredentialStore, origin: &str, issuer: &str, client: &str) {
    let b = RefreshBlob {
        refresh_token: "rt-old".into(),
        issuer: issuer.into(),
        client_id: client.into(),
    };
    s.put(
        Kind::OAuthRefresh,
        origin,
        "p",
        &Secret::new(serde_json::to_string(&b).unwrap()),
    )
    .unwrap();
}

#[derive(Clone, Copy)]
enum Mode {
    Rotate,
    NoRotate,
    InvalidGrant,
    ServerError,
}

fn issuer(mode: Mode) -> (Mock, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let h = hits.clone();
    let m = Mock::start(move |r| {
        let origin = format!("http://{}", r.header("host").unwrap());
        if r.target.starts_with("/.well-known/") {
            return Reply::json(
                &serde_json::json!({
                    "issuer": origin,
                    "authorization_endpoint": format!("{origin}/auth"),
                    "token_endpoint": format!("{origin}/token"),
                    "code_challenge_methods_supported": ["S256"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "response_types_supported": ["code"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
                })
                .to_string(),
            );
        }
        *h.lock().unwrap() += 1;
        match mode {
            Mode::Rotate => Reply::json(
                r#"{"access_token":"at-new","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-new"}"#,
            ),
            Mode::NoRotate => {
                Reply::json(r#"{"access_token":"at-new","token_type":"Bearer","expires_in":3600}"#)
            }
            Mode::InvalidGrant => Reply::status(400, r#"{"error":"invalid_grant"}"#),
            Mode::ServerError => Reply::status(500, "boom"),
        }
    });
    (m, hits)
}

fn err(r: Result<Secret, String>) -> String {
    r.expect_err("expected an error")
}

#[test]
fn missing_unreadable_and_foreign_tokens() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1";
    let r = refresher(&s, o, "a");
    assert!(err(r.access_token()).contains("no OAuth token"));
    s.put(Kind::OAuthToken, o, "p", &Secret::new("{not json"))
        .unwrap();
    assert!(err(r.access_token()).contains("unreadable"));
    put_token(&s, o, "http://other.example", None);
    assert!(err(r.access_token()).contains("another issuer"));
    let f = FailFetch(&s, Kind::OAuthToken);
    assert!(err(refresher(&f, o, "a").access_token()).contains("keyring locked"));
}

#[test]
fn valid_token_is_returned_without_refresh_and_unknown_expiry_is_valid() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1";
    put_token(&s, o, o, Some(now() + 3600));
    assert_eq!(
        refresher(&s, o, "b").access_token().unwrap().expose(),
        "at-old"
    );
    put_token(&s, o, &format!("{o}/"), None);
    assert_eq!(
        refresher(&s, o, "b").access_token().unwrap().expose(),
        "at-old"
    );
}

#[test]
fn expired_without_refresh_token_fails_but_near_expiry_still_works() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1";
    put_token(&s, o, o, Some(now() + 10)); // inside the skew window, not yet expired
    assert_eq!(
        refresher(&s, o, "c").access_token().unwrap().expose(),
        "at-old"
    );
    put_token(&s, o, o, Some(1));
    assert!(err(refresher(&s, o, "c").access_token()).contains("no refresh token"));
}

#[test]
fn unreadable_refresh_blob_and_store_failure() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1";
    put_token(&s, o, o, Some(1));
    s.put(Kind::OAuthRefresh, o, "p", &Secret::new("garbage"))
        .unwrap();
    assert!(err(refresher(&s, o, "d").access_token()).contains("refresh token"));
    let f = FailFetch(&s, Kind::OAuthRefresh);
    assert!(err(refresher(&f, o, "d").access_token()).contains("keyring locked"));
}

#[test]
fn refresh_token_for_another_issuer_or_client_is_not_sent() {
    let (m, hits) = issuer(Mode::Rotate);
    let s = MemStore::default();
    put_token(&s, &m.origin, &m.origin, Some(1));
    put_refresh(&s, &m.origin, "http://other.example", "cid");
    assert!(err(refresher(&s, &m.origin, "e").access_token()).contains("does not match"));
    put_refresh(&s, &m.origin, &m.origin, "someone-else");
    assert!(err(refresher(&s, &m.origin, "e").access_token()).contains("does not match"));
    assert_eq!(*hits.lock().unwrap(), 0);
}

#[test]
fn transient_failure_keeps_valid_token_but_fails_expired_one() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1"; // nothing listens: discovery fails
    put_refresh(&s, o, o, "cid");
    put_token(&s, o, o, Some(now() + 10));
    assert_eq!(
        refresher(&s, o, "f").access_token().unwrap().expose(),
        "at-old"
    );
    put_token(&s, o, o, Some(1));
    assert!(err(refresher(&s, o, "f").access_token()).contains("token refresh"));
}

#[test]
fn server_error_is_transient_and_scrubbed() {
    let (m, _) = issuer(Mode::ServerError);
    let s = MemStore::default();
    put_token(&s, &m.origin, &m.origin, Some(1));
    put_refresh(&s, &m.origin, &m.origin, "cid");
    s.put(Kind::OAuthClient, &m.origin, "p", &Secret::new("shh"))
        .unwrap();
    let e = err(refresher(&s, &m.origin, "g").access_token());
    assert!(!e.contains("rt-old") && !e.contains("shh"), "{e}");
}

#[test]
fn invalid_grant_clears_local_material() {
    let (m, _) = issuer(Mode::InvalidGrant);
    let s = MemStore::default();
    put_token(&s, &m.origin, &m.origin, Some(1));
    put_refresh(&s, &m.origin, &m.origin, "cid");
    assert!(err(refresher(&s, &m.origin, "h").access_token()).contains("invalid_grant"));
    assert!(s.is_empty());
}

#[test]
fn rotation_without_new_refresh_token_keeps_old_one() {
    let (m, _) = issuer(Mode::NoRotate);
    let s = MemStore::default();
    put_token(&s, &m.origin, &m.origin, Some(1));
    put_refresh(&s, &m.origin, &m.origin, "cid");
    assert_eq!(
        refresher(&s, &m.origin, "i")
            .access_token()
            .unwrap()
            .expose(),
        "at-new"
    );
    let rt = s
        .fetch(Kind::OAuthRefresh, &m.origin, "p")
        .unwrap()
        .unwrap();
    assert!(rt.expose().contains("rt-old"));
}

#[test]
fn persistence_failures_are_fatal_and_say_so() {
    let (m, _) = issuer(Mode::Rotate);
    let s = MemStore::default();
    put_token(&s, &m.origin, &m.origin, Some(1));
    put_refresh(&s, &m.origin, &m.origin, "cid");
    let f = FailPut(&s, Kind::OAuthRefresh);
    let e = err(refresher(&f, &m.origin, "j").access_token());
    assert!(
        e.contains("disk full") && e.contains("may now be spent"),
        "{e}"
    );
    let f = FailPut(&s, Kind::OAuthToken);
    assert!(err(refresher(&f, &m.origin, "j").access_token()).contains("disk full"));
    // client-secret fetch failure
    let f = FailFetch(&s, Kind::OAuthClient);
    assert!(err(refresher(&f, &m.origin, "j").access_token()).contains("keyring locked"));
}

#[test]
fn lock_directory_that_cannot_be_created_fails_clearly() {
    let s = MemStore::default();
    let o = "http://127.0.0.1:1";
    put_token(&s, o, o, Some(1));
    put_refresh(&s, o, o, "cid");
    let blocker = dir("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let mut r = refresher(&s, o, "k");
    r.lock_dir = blocker.join("sub");
    assert!(err(r.access_token()).contains("cannot lock token refresh"));
}
