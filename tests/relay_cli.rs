//! `grist mcp token ...` and `grist mcp serve` through the CLI (normal and robot mode), and the
//! stdio `grist mcp` regression guard. One test owns the process-wide shutdown flag.
mod common;
mod relayutil;

use common::Machine;
use grist_cli::credstore::{CredentialStore, Kind, Secret};
use relayutil::{mock_up, parse_resp, request_bytes, tmpdir};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::time::Duration;

const AT: &str = "grist_at_RELAY-CLI-77ab";

fn profile(m: &Machine, origin: &str, oauth: bool) {
    std::fs::create_dir_all(&m.config_dir).unwrap();
    let mut p = json!({"base_url": origin});
    if oauth {
        p["auth"] = "oauth".into();
        p["oauth"] = json!({"client_id": "c1", "redirect_uri": "http://127.0.0.1:8765/callback", "scope": "doc:read"});
        let blob =
            json!({"access_token": AT, "expires_at": null, "issuer": origin, "scope": "doc:read"});
        m.store
            .put(
                Kind::OAuthToken,
                origin,
                "p",
                &Secret::new(blob.to_string()),
            )
            .unwrap();
    } else {
        m.store.set(origin, "p", &Secret::new("apikey-1")).unwrap();
    }
    std::fs::write(
        m.config_dir.join("profiles.json"),
        json!({"profiles": {"p": p}}).to_string(),
    )
    .unwrap();
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn token_create_list_revoke() {
    let m = Machine::new("tok");
    let o = m.run(
        &[
            "mcp",
            "token",
            "create",
            "alice",
            "--tools",
            "list_docs, get_table",
            "--expires",
            "30d",
        ],
        None,
    );
    assert_eq!(o.status.0, 0, "{}", o.err());
    let token = o.out().trim().to_string();
    assert!(
        token.len() >= 43 && !o.err().contains(&token),
        "plaintext only on stdout"
    );
    let file = m.config_dir.join("mcp-tokens.json");
    let disk = std::fs::read_to_string(&file).unwrap();
    assert!(!disk.contains(&token) && disk.contains("list_docs"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let l = m.run(&["mcp", "token", "list"], None);
    assert!(
        l.out().starts_with("alice\ttools=list_docs,get_table\t"),
        "{}",
        l.out()
    );
    assert!(!l.out().contains(&token));
    for (args, want) in [
        (vec!["mcp", "token", "create", "alice"], "already exists"),
        (
            vec!["mcp", "token", "create", "bad name"],
            "invalid client name",
        ),
        (vec!["mcp", "token", "create", "b", "--tools", ","], "needs"),
        (
            vec!["mcp", "token", "create", "b", "--tools", "x y"],
            "invalid tool name",
        ),
        (
            vec!["mcp", "token", "create", "b", "--expires", "soon"],
            "invalid duration",
        ),
        (vec!["mcp", "token", "revoke", "ghost"], "no token named"),
    ] {
        let r = m.run(&args, None);
        assert_eq!(r.status.0, 2, "{args:?}");
        assert!(r.err().contains(want), "{args:?}: {}", r.err());
    }
    assert_eq!(
        m.run(&["mcp", "token", "revoke", "alice"], None).status.0,
        0
    );
    assert_eq!(m.run(&["mcp", "token", "list"], None).out(), "");
    // explicit --token-file
    let f = tmpdir("tf").join("t.json");
    let fs = f.to_str().unwrap();
    assert_eq!(
        m.run(
            &[
                "mcp",
                "token",
                "create",
                "x",
                "--tools",
                "all",
                "--token-file",
                fs
            ],
            None
        )
        .status
        .0,
        0
    );
    assert!(m
        .run(&["mcp", "token", "list", "--token-file", fs], None)
        .out()
        .starts_with("x\ttools=all"));
    assert_eq!(
        m.run(&["mcp", "token", "revoke", "x", "--token-file", fs], None)
            .status
            .0,
        0
    );
    // a group-readable token file is refused
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let r = m.run(&["mcp", "token", "list", "--token-file", fs], None);
        assert_eq!(r.status.0, 2);
        assert!(r.err().contains("chmod 600"), "{}", r.err());
    }
}

#[test]
fn serve_flag_and_profile_validation() {
    let up = mock_up();
    let base = up.origin.trim_end_matches("/api/mcp").to_string();
    let m = Machine::new("val");
    profile(&m, &base, true);
    let run = |extra: &[&str]| {
        let mut a = vec!["--profile", "p", "mcp", "--site", "serve"];
        a.extend_from_slice(extra);
        m.run(&a, None)
    };
    let r = run(&["--listen", "0.0.0.0:0"]);
    assert_eq!(r.status.0, 2);
    assert!(r.err().contains("without TLS"), "{}", r.err());
    let r = run(&["--allow-origin", "not a url"]);
    assert!(r.err().contains("--allow-origin"), "{}", r.err());
    let r = run(&["--allow-origin", "https://a.example/path"]);
    assert!(r.err().contains("scheme://host"), "{}", r.err());
    let r = run(&["--listen", "127.0.0.1:0"]); // no tokens yet
    assert_eq!(r.status.0, 2);
    assert!(r.err().contains("no client tokens"), "{}", r.err());
    let r = run(&["--tls-cert", "x"]);
    assert_eq!(r.status.0, 2); // clap: needs --tls-key
    let r = run(&["--read-only", "--allow-write"]);
    assert_eq!(r.status.0, 2);
    let r = run(&[
        "--tls-cert",
        "/nonexistent.pem",
        "--tls-key",
        "/nonexistent.key",
    ]);
    assert_eq!(r.status.0, 5);
    // --site and --doc conflict; missing doc without --site; API-key profiles are refused
    let r = m.run(
        &["--profile", "p", "--doc", "d", "mcp", "--site", "serve"],
        None,
    );
    assert!(r.err().contains("mutually exclusive"), "{}", r.err());
    let r = m.run(&["--profile", "p", "mcp", "serve"], None);
    assert!(r.err().contains("needs a document"), "{}", r.err());
    let k = Machine::new("valkey");
    profile(&k, &base, false);
    let r = k.run(&["--profile", "p", "mcp", "--site", "serve"], None);
    assert_eq!(r.status.0, 5);
    assert!(r.err().contains("API key"), "{}", r.err());
    let r = k.run(&["--profile", "nope", "mcp", "--site", "serve"], None);
    assert_eq!(r.status.0, 5);
    // credential missing => fails fast before listening
    let c = Machine::new("valcred");
    profile(&c, &base, true);
    c.store.remove(Kind::OAuthToken, &base, "p").unwrap();
    assert_eq!(c.run(&["mcp", "token", "create", "a"], None).status.0, 0);
    let r = c.run(
        &[
            "--profile",
            "p",
            "mcp",
            "--site",
            "serve",
            "--listen",
            "127.0.0.1:0",
        ],
        None,
    );
    assert_eq!(r.status.0, 5, "{}", r.err());
}

fn wait_health(port: u16) -> bool {
    for _ in 0..100 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(&request_bytes(
                &format!("127.0.0.1:{port}"),
                "GET",
                "/healthz",
                &[],
                "",
            ));
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            if parse_resp(&b).status == 200 {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn client_roundtrip(port: u16, tok: &str) -> Value {
    let post = |sid: Option<&str>, body: Value| {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let a = format!("Bearer {tok}");
        let mut h = vec![
            ("Authorization", a.as_str()),
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2025-06-18"),
        ];
        if let Some(x) = sid {
            h.push(("Mcp-Session-Id", x));
        }
        s.write_all(&request_bytes(
            &format!("127.0.0.1:{port}"),
            "POST",
            "/mcp",
            &h,
            &body.to_string(),
        ))
        .unwrap();
        let mut b = Vec::new();
        let _ = s.read_to_end(&mut b);
        parse_resp(&b)
    };
    let i = post(
        None,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!(i.status, 200, "{}", i.body);
    let sid = i.header("mcp-session-id").unwrap().to_string();
    post(
        Some(&sid),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
    serde_json::from_str(
        &post(
            Some(&sid),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .body,
    )
    .unwrap()
}

/// Serve through the CLI in normal mode and in robot mode; stop each with the shutdown flag.
#[test]
fn serve_end_to_end_normal_and_robot_mode() {
    let flag = &grist_cli::relay::serve::SIGNALLED;
    let up = mock_up();
    let base = up.origin.trim_end_matches("/api/mcp").to_string();
    *up.st.expect.lock().unwrap() = Some(AT.into());

    // ---- normal mode (keyring-style profile) ----
    let m = Machine::new("srv");
    profile(&m, &base, true);
    let tok = m
        .run(&["mcp", "token", "create", "agent1"], None)
        .out()
        .trim()
        .to_string();
    let port = free_port();
    flag.store(false, Ordering::SeqCst);
    let listen = format!("127.0.0.1:{port}");
    let audit = tmpdir("audit").join("audit.jsonl");
    let out = std::thread::scope(|s| {
        let h = s.spawn(|| {
            m.run(
                &[
                    "--profile",
                    "p",
                    "mcp",
                    "--site",
                    "serve",
                    "--listen",
                    &listen,
                    "--audit-log",
                    audit.to_str().unwrap(),
                    "--budget-hour",
                    "100",
                    "--budget-day",
                    "1000",
                    "--budget-month",
                    "5000",
                ],
                None,
            )
        });
        assert!(wait_health(port), "relay did not come up");
        let v = client_roundtrip(port, &tok);
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 5);
        flag.store(true, Ordering::SeqCst);
        h.join().unwrap()
    });
    assert_eq!(out.status.0, 0, "{}", out.err());
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"startup\"") && log.contains("\"shutdown\""));
    assert!(!log.contains(&tok) && !log.contains(AT));
    assert!(up
        .recs()
        .iter()
        .all(|r| r.header("authorization") == Some(format!("Bearer {AT}").as_str())));

    // ---- robot mode: credentials from namespaced env + state file ----
    let state = tmpdir("state");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let st = json!({"version": 1, "issuer": base, "client_id": "cid-r", "refresh_token": "rt-R",
        "access_token": AT, "expires_at": grist_cli::oauth::now() + 3600, "pending": null});
    let sf = state.join("w.json");
    std::fs::write(&sf, st.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let rm = Machine::new("srvr");
    std::fs::create_dir_all(&rm.config_dir).unwrap();
    let rtok = rm
        .run(&["mcp", "token", "create", "agent2"], None)
        .out()
        .trim()
        .to_string();
    let env = [
        ("GRIST_BASE_URL_W", base.as_str()),
        ("GRIST_CLIENT_ID_W", "cid-r"),
        ("GRIST_STATE_DIR_W", state.to_str().unwrap()),
    ];
    let port = free_port();
    flag.store(false, Ordering::SeqCst);
    let listen = format!("127.0.0.1:{port}");
    let out = std::thread::scope(|s| {
        let h = s.spawn(|| {
            rm.run_env(
                &[
                    "--robot-mode",
                    "--profile",
                    "w",
                    "mcp",
                    "--site",
                    "serve",
                    "--listen",
                    &listen,
                ],
                None,
                &env,
            )
        });
        assert!(wait_health(port), "robot relay did not come up");
        let v = client_roundtrip(port, &rtok);
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 5);
        flag.store(true, Ordering::SeqCst);
        h.join().unwrap()
    });
    let doc: Value =
        serde_json::from_str(out.out().trim()).unwrap_or_else(|_| panic!("stdout: {}", out.out()));
    assert_eq!(
        (out.status.0, &doc["ok"]),
        (0, &json!(true)),
        "{}",
        out.out()
    );
    assert_eq!(doc["data"]["stopped"], true);
    assert!(!out.out().contains(AT) && !out.err().contains(AT));

    // robot-mode refusals
    let r = rm.run_env(
        &[
            "--robot-mode",
            "--profile",
            "w",
            "mcp",
            "--site",
            "serve",
            "--listen",
            "0.0.0.0:0",
        ],
        None,
        &env,
    );
    let d: Value = serde_json::from_str(r.out().trim()).unwrap();
    assert_eq!(d["ok"], false);
    assert_eq!(d["error"]["kind"], "usage");
    let r = rm.run_env(
        &[
            "--robot-mode",
            "--profile",
            "w",
            "--doc",
            "d",
            "mcp",
            "--site",
            "serve",
        ],
        None,
        &env,
    );
    assert_eq!(
        serde_json::from_str::<Value>(r.out().trim()).unwrap()["error"]["kind"],
        "usage"
    );
    let r = rm.run_env(
        &["--robot-mode", "--profile", "w", "mcp", "token", "list"],
        None,
        &env,
    );
    assert_eq!(
        serde_json::from_str::<Value>(r.out().trim()).unwrap()["error"]["kind"],
        "config"
    );
    let key_env = [
        ("GRIST_BASE_URL_W", base.as_str()),
        ("GRIST_API_KEY_W", "k-123"),
    ];
    let r = rm.run_env(
        &["--robot-mode", "--profile", "w", "mcp", "--site", "serve"],
        None,
        &key_env,
    );
    let d: Value = serde_json::from_str(r.out().trim()).unwrap();
    assert_eq!(d["error"]["kind"], "config");
    assert!(!r.out().contains("k-123"));
    let nostate = [
        ("GRIST_BASE_URL_W", base.as_str()),
        ("GRIST_CLIENT_ID_W", "cid-r"),
        ("GRIST_STATE_DIR_W", "/nonexistent/state"),
    ];
    let r = rm.run_env(
        &[
            "--robot-mode",
            "--profile",
            "w",
            "mcp",
            "--site",
            "serve",
            "--listen",
            "127.0.0.1:0",
        ],
        None,
        &nostate,
    );
    assert_eq!(
        serde_json::from_str::<Value>(r.out().trim()).unwrap()["ok"],
        false
    );
}
