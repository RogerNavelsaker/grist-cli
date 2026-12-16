//! Listener, connection threads, credential worker and graceful shutdown.
//!
//! The credential supplier (keyring/robot refresh, not `Sync`) runs on the calling thread;
//! connection threads ask it for the bearer over a channel. That serializes every refresh in
//! the process, so concurrent expired-credential requests trigger exactly one refresh.

use super::audit::Audit;
use super::core::{Config, Creds, Relay};
use super::http::{self, Conn, ReadError, Tls};
use super::tokens::TokenStore;
use crate::credstore::Secret;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;

const READ_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const GRACE: Duration = Duration::from_secs(10);

pub struct ServeConfig {
    pub listen: SocketAddr,
    pub tls: Option<Tls>,
    pub insecure_plaintext: bool,
    pub max_clients: usize,
    pub relay: Config,
    pub endpoint: Url,
}

/// Process-wide flag set by SIGINT/SIGTERM (see [`install_signal_handlers`]).
pub static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALLED.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, h);
        libc::signal(libc::SIGTERM, h);
    }
}

/// Channel-backed [`Creds`]: asks the thread that owns the real supplier.
struct CredClient {
    tx: Mutex<mpsc::Sender<mpsc::Sender<Result<Secret, String>>>>,
}

impl Creds for CredClient {
    fn bearer(&self) -> Result<Secret, String> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(rtx)
            .map_err(|_| "credential worker stopped".to_string())?;
        rrx.recv()
            .map_err(|_| "credential worker stopped".to_string())?
    }
}

/// Refuse unsafe bind configurations before anything is opened.
pub fn check_bind(listen: &SocketAddr, tls: bool, insecure: bool) -> Result<(), String> {
    let loopback = match listen.ip() {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback(),
    };
    if !loopback && !tls && !insecure {
        return Err(format!(
            "refusing to listen on non-loopback {listen} without TLS: pass --tls-cert/--tls-key, \
             bind 127.0.0.1 behind an SSH tunnel or TLS proxy, or (not recommended) --insecure-allow-plaintext"
        ));
    }
    Ok(())
}

/// Hosts the relay answers to: the listen address, loopback names, and explicit extras.
pub fn allowed_hosts(listen: &SocketAddr, extra: &[String]) -> Vec<String> {
    let p = listen.port();
    let mut v = vec![
        format!("127.0.0.1:{p}"),
        format!("localhost:{p}"),
        format!("[::1]:{p}"),
    ];
    if !listen.ip().is_unspecified() {
        v.push(match listen.ip() {
            IpAddr::V4(a) => format!("{a}:{p}"),
            IpAddr::V6(a) => format!("[{a}]:{p}"),
        });
    }
    v.extend(extra.iter().map(|h| h.to_ascii_lowercase()));
    v
}

/// Run the relay until `shutdown` (or SIGINT/SIGTERM) is set. `on_ready` receives the bound
/// address. `supplier` runs on this thread.
pub fn serve(
    mut cfg: ServeConfig,
    tokens: &TokenStore,
    audit: &Audit,
    shutdown: &AtomicBool,
    supplier: &dyn Fn() -> Result<Secret, String>,
    on_ready: impl FnOnce(SocketAddr) + Send,
) -> Result<(), String> {
    check_bind(&cfg.listen, cfg.tls.is_some(), cfg.insecure_plaintext)?;
    if cfg.endpoint.scheme() != "https" && !crate::transport::is_loopback(&cfg.endpoint) {
        return Err(
            "refusing to send the Grist credential over plain http to a non-loopback host".into(),
        );
    }
    let listener =
        TcpListener::bind(cfg.listen).map_err(|e| format!("cannot bind {}: {e}", cfg.listen))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    // `--listen host:0` binds an ephemeral port: allow Host headers for the real one.
    if cfg.listen.port() == 0 {
        let extra: Vec<String> = cfg.relay.allowed_hosts.clone();
        cfg.relay.allowed_hosts = allowed_hosts(&bound, &extra);
    }
    let reap_every =
        (cfg.relay.session_idle / 2).clamp(Duration::from_millis(200), Duration::from_secs(5));
    let tls = cfg.tls.take();
    let max_clients = cfg.max_clients.max(1);
    audit.event(
        "startup",
        None,
        &format!(
            "listen {bound} {} write={}",
            if tls.is_some() { "tls" } else { "plaintext" },
            cfg.relay.allow_write
        ),
    );
    let (tx, rx) = mpsc::channel::<mpsc::Sender<Result<Secret, String>>>();
    let creds = CredClient { tx: Mutex::new(tx) };
    let relay = Relay::new(cfg.relay, cfg.endpoint, tokens, &creds, audit);
    let active = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            on_ready(bound);
            let mut last_reap = Instant::now();
            loop {
                if shutdown.load(Ordering::SeqCst) || super::serve::SIGNALLED.load(Ordering::SeqCst)
                {
                    break;
                }
                if last_reap.elapsed() >= reap_every {
                    relay.reap();
                    last_reap = Instant::now();
                }
                match listener.accept() {
                    Ok((tcp, peer)) => {
                        if active.load(Ordering::SeqCst) >= max_clients {
                            audit.event("rejected", None, &format!("max-clients {}", peer.ip()));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut t = tcp;
                            let _ = http::write_response(
                                &mut t,
                                503,
                                &[
                                    ("Retry-After", "5".into()),
                                    ("Content-Type", "application/json".into()),
                                ],
                                br#"{"error":"too many connections"}"#,
                            );
                            continue;
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let (relay, active, tls) = (&relay, &active, tls.as_ref());
                        s.spawn(move || {
                            connection(relay, tcp, peer, tls);
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
            // graceful: stop accepting, give in-flight requests a grace period
            drop(listener);
            let t0 = Instant::now();
            while active.load(Ordering::SeqCst) > 0 && t0.elapsed() < GRACE {
                std::thread::sleep(Duration::from_millis(20));
            }
            relay.close_all();
            audit.event("shutdown", None, "");
            done.store(true, Ordering::SeqCst);
        });
        // Credential worker: runs the (non-Sync) supplier on this thread.
        while !done.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(reply) => {
                    let _ = reply.send(supplier());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    Ok(())
}

fn connection(relay: &Relay, tcp: std::net::TcpStream, peer: SocketAddr, tls: Option<&Tls>) {
    let _ = tcp.set_read_timeout(Some(READ_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = tcp.set_nodelay(true);
    let Ok(conn) = Conn::new(tcp, tls) else {
        return;
    };
    let mut rd = BufReader::new(conn);
    let req = http::read_request(&mut rd, relay.cfg.max_body);
    let out = rd.get_mut();
    match req {
        Ok(req) => relay.handle(&req, &peer.ip().to_string(), out),
        Err(ReadError::Closed) => {}
        Err(ReadError::TooLarge) => {
            let _ = http::write_response(out, 413, &[], b"request too large");
        }
        Err(ReadError::Bad(m)) => {
            let _ = http::write_response(out, 400, &[], m.as_bytes());
        }
    }
    use std::io::Write;
    let _ = out.flush();
}
