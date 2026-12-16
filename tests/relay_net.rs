//! Relay network-policy tests: TLS listener, bind refusal, upstream scheme policy.
mod relayutil;

use grist_cli::credstore::Secret;
use grist_cli::relay::audit::Audit;
use grist_cli::relay::core::Config;
use grist_cli::relay::serve::{allowed_hosts, check_bind, serve, ServeConfig};
use grist_cli::relay::tokens::{Grant, TokenStore};
use relayutil::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

#[test]
fn tls_listener_serves_https_and_rejects_insecure_key_files() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = tmpdir("tls");
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        mode(&key, 0o644);
        let e = grist_cli::relay::http::load_tls(&cert, &key).err().unwrap();
        assert!(e.contains("chmod 600"), "{e}");
        mode(&key, 0o600);
        std::fs::write(
            dir.join("junk.pem"),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        mode(&dir.join("junk.pem"), 0o600);
        assert!(grist_cli::relay::http::load_tls(&cert, &dir.join("junk.pem")).is_err());
    }
    assert!(grist_cli::relay::http::load_tls(&dir.join("nope"), &key).is_err());
    std::fs::write(dir.join("empty.pem"), "").unwrap();
    let e = grist_cli::relay::http::load_tls(&dir.join("empty.pem"), &key)
        .err()
        .unwrap();
    assert!(e.contains("no certificate"), "{e}");

    let rig = Rig::with(
        mock_up(),
        Opts {
            tls: Some((cert.clone(), key)),
            ..Opts::default()
        },
    );
    let tok = rig.token("a", Grant::Read);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(cfg), "localhost".try_into().unwrap()).unwrap();
    let tcp = TcpStream::connect(rig.addr).unwrap();
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let host = format!("localhost:{}", rig.addr.port());
    let h = format!("Bearer {tok}");
    s.write_all(&request_bytes(
        &host,
        "GET",
        "/healthz",
        &[("Authorization", &h)],
        "",
    ))
    .unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let r = parse_resp(&raw);
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("\"client\":\"a\""));
    // plaintext against the TLS port gets no HTTP answer
    let mut plain = TcpStream::connect(rig.addr).unwrap();
    plain
        .set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    let _ = plain.write_all(&request_bytes(&host, "GET", "/healthz", &[], ""));
    let mut got = Vec::new();
    let _ = plain.read_to_end(&mut got);
    assert!(!String::from_utf8_lossy(&got).contains("HTTP/1.1"));
}

#[test]
fn bind_policy_refuses_plaintext_on_non_loopback() {
    let p = |s: &str| s.parse::<SocketAddr>().unwrap();
    let (any, lo, lo6, lan6) = (
        p("0.0.0.0:8788"),
        p("127.0.0.1:8788"),
        p("[::1]:8788"),
        p("[fd00::1]:8788"),
    );
    assert!(check_bind(&any, false, false).unwrap_err().contains("TLS"));
    assert!(check_bind(&lan6, false, false).is_err());
    assert!(check_bind(&any, true, false).is_ok());
    assert!(check_bind(&any, false, true).is_ok());
    assert!(check_bind(&lo, false, false).is_ok() && check_bind(&lo6, false, false).is_ok());
    let h = allowed_hosts(&lan6, &["Relay.Example".into()]);
    assert!(h.contains(&"[fd00::1]:8788".to_string()) && h.contains(&"relay.example".to_string()));
    assert!(!allowed_hosts(&any, &[])
        .iter()
        .any(|h| h.starts_with("0.0.0.0")));
    assert!(allowed_hosts(&lo, &[]).contains(&"localhost:8788".to_string()));
}

#[test]
fn serve_refuses_unsafe_upstream_and_busy_port() {
    let store = TokenStore::new(tmpdir("up").join("t.json"));
    let audit = Audit::captured();
    let stop = std::sync::atomic::AtomicBool::new(true);
    let cfg = |listen: SocketAddr, endpoint: &str| ServeConfig {
        listen,
        tls: None,
        insecure_plaintext: false,
        max_clients: 1,
        relay: Config::default(),
        endpoint: url::Url::parse(endpoint).unwrap(),
    };
    let sup = || Ok(Secret::new("x"));
    let e = serve(
        cfg(
            "127.0.0.1:0".parse().unwrap(),
            "http://grist.example.com/api/mcp",
        ),
        &store,
        &audit,
        &stop,
        &sup,
        |_| {},
    )
    .unwrap_err();
    assert!(e.contains("plain http"), "{e}");
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let e = serve(
        cfg(busy.local_addr().unwrap(), "http://127.0.0.1:1/api/mcp"),
        &store,
        &audit,
        &stop,
        &sup,
        |_| {},
    )
    .unwrap_err();
    assert!(e.contains("cannot bind"), "{e}");
    let e = serve(
        cfg("0.0.0.0:0".parse().unwrap(), "http://127.0.0.1:1/api/mcp"),
        &store,
        &audit,
        &stop,
        &sup,
        |_| {},
    )
    .unwrap_err();
    assert!(e.contains("TLS"), "{e}");
}
