//! Command-line surface of `grist mcp serve` and `grist mcp token`.

use super::audit::Audit;
use super::budget::Limits;
use super::core::Config;
use super::serve::{self, ServeConfig};
use super::tokens::{self, Grant, TokenStore};
use crate::cli::{Ctx, CREDENTIALS, TRANSPORT, USAGE};
use crate::credstore::Secret;
use crate::oauth;
use clap::{Args, Subcommand};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use url::Url;

#[derive(Subcommand)]
pub enum McpAction {
    /// Run the multi-client relay: Streamable HTTP in, Grist's MCP endpoint out, one shared
    /// Grist credential. Clients authenticate with tokens from `mcp token create`.
    Serve(Box<ServeArgs>),
    /// Manage the relay's per-client bearer tokens
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[derive(Subcommand)]
pub enum TokenAction {
    /// Create a token (printed once; only its SHA-256 is stored)
    Create {
        /// Client name (1-64 of A-Z a-z 0-9 . _ -)
        name: String,
        /// `read` (readOnlyHint tools), `all`, or comma-separated tool names
        #[arg(long, default_value = "read")]
        tools: String,
        /// Lifetime such as 30d, 12h, 45m (default: never expires)
        #[arg(long)]
        expires: Option<String>,
        /// Token file (default: mcp-tokens.json next to profiles.json)
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// List tokens (never shows secrets)
    List {
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Revoke a token by client name
    Revoke {
        name: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

#[derive(Args)]
pub struct ServeArgs {
    /// Address to listen on
    #[arg(long, default_value = "127.0.0.1:8788")]
    pub listen: SocketAddr,
    /// TLS certificate chain (PEM); requires --tls-key
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM, mode 0600); requires --tls-cert
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Allow a non-loopback bind WITHOUT TLS: bearer tokens and data cross the network in clear
    #[arg(long)]
    pub insecure_allow_plaintext: bool,
    /// Only expose tools annotated readOnlyHint=true (default)
    #[arg(long, conflicts_with = "allow_write")]
    pub read_only: bool,
    /// Also expose write tools to client tokens whose grant covers them
    #[arg(long)]
    pub allow_write: bool,
    /// Maximum concurrent client connections
    #[arg(long, default_value_t = 32)]
    pub max_clients: usize,
    /// Accept this browser Origin (scheme://host[:port], repeatable). Requests without an
    /// Origin header (non-browser agents) are always accepted.
    #[arg(long)]
    pub allow_origin: Vec<String>,
    /// Accept this Host header (host or host:port, repeatable) besides the listen address,
    /// e.g. the public name when behind a reverse proxy or Tailscale
    #[arg(long)]
    pub allow_host: Vec<String>,
    /// Token file (default: mcp-tokens.json next to profiles.json)
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Also append audit JSON lines to this file (always on stderr)
    #[arg(long)]
    pub audit_log: Option<PathBuf>,
    /// Upstream request budget per hour across all clients (0 = unlimited)
    #[arg(long, default_value_t = 600)]
    pub budget_hour: u64,
    /// Upstream request budget per day (0 = unlimited)
    #[arg(long, default_value_t = 5000)]
    pub budget_day: u64,
    /// Upstream request budget per 30-day window (0 = unlimited; set to your Grist plan)
    #[arg(long, default_value_t = 0)]
    pub budget_month: u64,
    /// Close client sessions idle this long (seconds)
    #[arg(long, default_value_t = 1800)]
    pub session_idle_secs: u64,
    /// Upstream request timeout (seconds)
    #[arg(long, default_value_t = 120)]
    pub upstream_timeout_secs: u64,
    /// Maximum client request body (bytes)
    #[arg(long, default_value_t = 4 << 20)]
    pub max_body: usize,
}

/// Directory holding `profiles.json` (where `mcp-tokens.json` lives by default).
pub fn token_dir(c: &Ctx) -> Result<PathBuf, String> {
    let cfg = crate::cli::config_file(c)?;
    Ok(cfg
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf())
}

fn token_path(c: &Ctx, explicit: &Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p.clone()),
        None => token_dir(c).map(|d| tokens::default_path(&d)),
    }
}

fn fmt_time(t: Option<u64>) -> String {
    t.map_or("-".into(), |t| t.to_string())
}

pub fn run_token(c: &mut Ctx, action: TokenAction) -> u8 {
    let r = match action {
        TokenAction::Create {
            name,
            tools,
            expires,
            token_file,
        } => token_path(c, &token_file)
            .and_then(|p| {
                let grant = Grant::parse(&tools)?;
                let exp = expires.as_deref().map(tokens::parse_duration).transpose()?;
                let t = TokenStore::new(p.clone()).create(&name, grant, exp)?;
                Ok((p, t))
            })
            .map(|(p, t)| {
                let _ = writeln!(
                    c.err,
                    "token for `{name}` written (hash only) to {}; it is shown once:",
                    p.display()
                );
                let _ = writeln!(c.out, "{t}");
            }),
        TokenAction::List { token_file } => token_path(c, &token_file).and_then(|p| {
            for e in TokenStore::new(p).list()? {
                let _ = writeln!(
                    c.out,
                    "{}\ttools={}\tcreated={}\texpires={}\tlast_used={}",
                    e.name,
                    e.tools.describe(),
                    e.created_at,
                    fmt_time(e.expires_at),
                    fmt_time(e.last_used)
                );
            }
            Ok(())
        }),
        TokenAction::Revoke { name, token_file } => token_path(c, &token_file).and_then(|p| {
            if TokenStore::new(p).revoke(&name)? {
                let _ = writeln!(c.err, "revoked `{name}`");
                Ok(())
            } else {
                Err(format!("no token named `{name}`"))
            }
        }),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(c.err, "error: {e}");
            USAGE
        }
    }
}

fn origin_of(s: &str) -> Result<String, String> {
    let u = Url::parse(s).map_err(|e| format!("invalid --allow-origin `{s}`: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() || u.path() != "/" {
        return Err(format!("--allow-origin `{s}` must be scheme://host[:port]"));
    }
    Ok(u.origin().ascii_serialization().to_ascii_lowercase())
}

/// Validate flags and run the relay until SIGINT/SIGTERM. `supplier` yields the Grist bearer.
pub fn run_serve(
    dir: Result<PathBuf, String>,
    a: &ServeArgs,
    endpoint: Url,
    supplier: &dyn Fn() -> Result<Secret, String>,
    robot: bool,
) -> Result<(), (u8, String)> {
    let usage = |m: String| (USAGE, m);
    let origins = a
        .allow_origin
        .iter()
        .map(|o| origin_of(o))
        .collect::<Result<Vec<_>, _>>()
        .map_err(usage)?;
    let tls = match (&a.tls_cert, &a.tls_key) {
        (Some(cert), Some(key)) => {
            Some(super::http::load_tls(cert, key).map_err(|e| (CREDENTIALS, e))?)
        }
        _ => None,
    };
    serve::check_bind(&a.listen, tls.is_some(), a.insecure_allow_plaintext).map_err(usage)?;
    if a.insecure_allow_plaintext && !a.listen.ip().is_loopback() && tls.is_none() {
        eprintln!("WARNING: --insecure-allow-plaintext: bearer tokens and Grist data travel UNENCRYPTED on {}", a.listen);
    }
    let path = match &a.token_file {
        Some(p) => p.clone(),
        None => tokens::default_path(&dir.map_err(usage)?),
    };
    let store = TokenStore::new(path);
    let n = store.list().map_err(|e| (CREDENTIALS, e))?.len();
    if n == 0 {
        return Err(usage(format!(
            "no client tokens in {}; create one with `grist mcp token create NAME`",
            store.path().display()
        )));
    }
    let audit = Audit::new(true, a.audit_log.as_deref()).map_err(|e| (TRANSPORT, e))?;
    // Fail fast on a missing or unusable credential before accepting any client.
    supplier().map_err(|e| (CREDENTIALS, e))?;
    let cfg = ServeConfig {
        listen: a.listen,
        tls,
        insecure_plaintext: a.insecure_allow_plaintext,
        max_clients: a.max_clients,
        endpoint,
        relay: Config {
            allow_write: a.allow_write,
            limits: Limits {
                hour: a.budget_hour,
                day: a.budget_day,
                month: a.budget_month,
            },
            max_body: a.max_body,
            session_idle: Duration::from_secs(a.session_idle_secs.max(1)),
            upstream_timeout: Duration::from_secs(a.upstream_timeout_secs.max(1)),
            allowed_hosts: serve::allowed_hosts(&a.listen, &a.allow_host),
            allowed_origins: origins,
            catalog_ttl: Duration::from_secs(300),
        },
    };
    serve::install_signal_handlers();
    let tls_on = cfg.tls.is_some();
    let write = a.allow_write;
    let stop = AtomicBool::new(false);
    let ready = move |addr: SocketAddr| {
        if robot {
            let doc = serde_json::json!({"ok": true, "data": {"listening": addr.to_string(),
                "tls": tls_on, "allow_write": write, "started": oauth::now()},
                "meta": {"operation": "mcp.serve"}});
            let _ = writeln!(std::io::stdout(), "{doc}");
        } else {
            let _ = writeln!(
                std::io::stderr(),
                "mcp: relay listening on {}://{addr}/mcp ({})",
                if tls_on { "https" } else { "http" },
                if write {
                    "write tools enabled by server"
                } else {
                    "read-only"
                }
            );
        }
    };
    serve::serve(cfg, &store, &audit, &stop, supplier, ready).map_err(|e| (TRANSPORT, e))
}
