use grist_cli::credstore::{CredentialStore, Kind, MemStore, OsStore, Secret};

#[test]
fn secret_debug_and_redact() {
    let s = Secret::new("abc");
    assert_eq!(format!("{s:?}"), "Secret([REDACTED])");
    assert_eq!(s.redact("x abc y abc"), "x [REDACTED] y [REDACTED]");
    assert_eq!(Secret::new("").redact("keep"), "keep");
    assert_eq!(s.expose(), "abc");
}

#[test]
fn mem_store_round_trip_per_kind() {
    let m = MemStore::default();
    assert!(m.is_empty());
    let (o, p) = ("http://h", "p");
    m.set(o, p, &Secret::new("k")).unwrap();
    m.put(Kind::OAuthToken, o, p, &Secret::new("t")).unwrap();
    m.put(Kind::OAuthClient, o, p, &Secret::new("c")).unwrap();
    m.put(Kind::OAuthRefresh, o, p, &Secret::new("r")).unwrap();
    assert_eq!(m.len(), 4);
    assert_eq!(m.get(o, p).unwrap().unwrap().expose(), "k");
    assert_eq!(
        m.fetch(Kind::OAuthRefresh, o, p).unwrap().unwrap().expose(),
        "r"
    );
    assert!(m.get(o, "other").unwrap().is_none());
    assert!(m.delete(o, p).unwrap());
    assert!(!m.delete(o, p).unwrap());
    assert_eq!(m.len(), 3);
}

/// The OS store may be unavailable (headless CI); reads of an entry that was never written
/// must either report absence or a store error, never panic.
#[test]
fn os_store_reads_never_panic() {
    let o = OsStore;
    let origin = "http://grist-cli-test.invalid";
    let name = format!("coverage-probe-{}", std::process::id());
    for k in [
        Kind::ApiKey,
        Kind::OAuthToken,
        Kind::OAuthClient,
        Kind::OAuthRefresh,
    ] {
        if let Ok(v) = o.fetch(k, origin, &name) {
            assert!(v.is_none());
        }
        if let Ok(existed) = o.remove(k, origin, &name) {
            assert!(!existed);
        }
    }
}
