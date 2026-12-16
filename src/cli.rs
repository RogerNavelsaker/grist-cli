//! Command-line front end. All I/O and credential access is injected via [`Ctx`] so the
//! whole CLI can be driven against a mock credential store and loopback servers.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::oauth;
use crate::profile::{self, AuthMode, Config, OAuthConfig, Profile};
use crate::registry::{self, Operation};
use crate::request::{self, Body, Params, Prepared};
use crate::transport::{self, Error};
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::io::{Read, Write};

/// Everything the CLI touches outside its own process state.
pub struct Ctx<'a> {
    pub env: HashMap<String, String>,
    pub store: &'a dyn CredentialStore,
    pub stdin: &'a mut dyn Read,
    /// True when a human is at the terminal: keys are then read with echo disabled.
    pub interactive: bool,
    /// Whether stdout is a terminal (blocks dumping binary bodies there).
    pub stdout_is_tty: bool,
    /// Called with the authorization URL during OAuth login (e.g. to open a browser). The URL
    /// is always printed to stderr as well; `None` leaves opening it to the user.
    pub browser: Option<&'a dyn Fn(&str)>,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

pub(crate) type Code = u8;
pub(crate) const USAGE: Code = 2;
pub(crate) const TRANSPORT: Code = 3;
pub(crate) const HTTP: Code = 4;
pub(crate) const CREDENTIALS: Code = 5;

#[derive(Parser)]
#[command(
    name = "grist",
    version,
    about = "Grist CLI (registry, generic REST execution, API-key and OAuth profiles)"
)]
pub(crate) struct Cli {
    /// Profile to use (origin + credential); also GRIST_PROFILE
    #[arg(long, global = true)]
    pub(crate) profile: Option<String>,
    /// Document id for `api call` {docId}; overrides the profile's default doc
    #[arg(long, global = true)]
    pub(crate) doc: Option<String>,
    /// Machine mode: one JSON document on stdout, no prompts, credentials only from
    /// namespaced GRIST_*_<PROFILE> environment variables (never the OS keyring)
    #[arg(long, global = true)]
    pub(crate) robot_mode: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Inspect the registry of Grist API operations (no requests are made)
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Manage profiles (API keys and OAuth tokens live in the OS credential store)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Bridge MCP over stdio to the profile's Streamable HTTP MCP endpoint (OAuth profiles only).
    /// Targets the document from --doc or the profile default; --site targets the site-wide
    /// endpoint /api/mcp instead and cannot be combined with --doc.
    Mcp {
        /// Use the site-wide endpoint (/api/mcp) instead of a document endpoint
        #[arg(long, global = true)]
        site: bool,
        #[command(subcommand)]
        action: Option<crate::relay::cmd::McpAction>,
    },
    /// Send `METHOD /api/...` to the profile's origin
    Request {
        method: String,
        /// Absolute path starting with /api (may include ?query)
        path: String,
        #[command(flatten)]
        io: IoArgs,
    },
}

#[derive(clap::Args)]
pub(crate) struct IoArgs {
    /// Query parameter NAME=VALUE (repeatable; value is percent-encoded)
    #[arg(long = "query", short = 'q')]
    pub(crate) query: Vec<String>,
    /// Extra header `Name: value` (repeatable)
    #[arg(long = "header", short = 'H')]
    pub(crate) header: Vec<String>,
    /// JSON body: literal, @file, or - for stdin
    #[arg(long, conflicts_with = "form")]
    pub(crate) json: Option<String>,
    /// Multipart field: NAME=VALUE or NAME=@file[;type=MIME][;filename=NAME] (repeatable)
    #[arg(long = "form", short = 'F')]
    pub(crate) form: Vec<String>,
    /// Write response body to this file instead of stdout
    #[arg(long, short = 'o', visible_alias = "output-file")]
    pub(crate) output: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum AuthAction {
    /// Create a profile and store its API key (hidden prompt, or first line of stdin when piped)
    Create {
        name: String,
        /// Grist origin, e.g. https://docs.getgrist.com (https, or http on loopback)
        #[arg(long)]
        base_url: String,
        /// Default document id for this profile
        #[arg(long = "default-doc")]
        default_doc: Option<String>,
        /// Authentication mode of the profile (fixed; default api-key)
        #[arg(long = "auth", value_enum, default_value_t = AuthMode::ApiKey)]
        mode: AuthMode,
        /// OAuth: client id of the manually registered client
        #[arg(long)]
        client_id: Option<String>,
        /// OAuth: exact loopback callback, e.g. http://127.0.0.1:8765/callback
        #[arg(long)]
        redirect_uri: Option<String>,
        /// OAuth: scope to request (repeatable; default doc:read)
        #[arg(long)]
        scope: Vec<String>,
        /// OAuth: read the client secret (confidential client) from the first stdin line
        #[arg(long)]
        client_secret_stdin: bool,
        /// OAuth: opt in to refresh tokens (requests `offline_access` with `prompt=consent`;
        /// the refresh token is kept only in the OS credential store)
        #[arg(long)]
        offline_access: bool,
    },
    /// API-key profile: replace the key. OAuth profile: browser login (PKCE, loopback callback)
    Login {
        /// Profile name (same as --profile)
        name: Option<String>,
        /// OAuth: seconds to wait for the browser callback (default 120, max 600)
        #[arg(long, visible_alias = "timeout")]
        timeout_secs: Option<u64>,
        /// Robot mode: print the authorize URL and exit; finish with `auth complete`
        #[arg(long)]
        no_listen: bool,
    },
    /// Robot mode only: finish an OAuth login from the redirect URL (read from a file or
    /// stdin, never from an argument because it carries the single-use code)
    Complete {
        /// Profile name (same as --profile)
        name: Option<String>,
        /// File holding the full redirect URL
        #[arg(long, conflicts_with = "redirect_url_stdin")]
        redirect_url_file: Option<std::path::PathBuf>,
        /// Read the full redirect URL from stdin
        #[arg(long)]
        redirect_url_stdin: bool,
    },
    /// List profiles (never shows keys)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show the --profile profile and whether its key is stored (no network)
    Status,
    /// Delete the --profile profile's stored key or token (the profile itself is kept).
    /// OAuth tokens are only deleted locally, not revoked at the server.
    Logout {
        /// OAuth: also delete the stored client secret
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ApiAction {
    /// List registered operations
    List {
        /// Only operations with this tag
        #[arg(long)]
        tag: Option<String>,
        /// Emit JSON
        #[arg(long)]
        json: bool,
    },
    /// Execute one registered operation by id (operationId)
    Call {
        id: String,
        /// Path parameter NAME=VALUE (repeatable; value is percent-encoded)
        #[arg(long = "path", short = 'p')]
        path: Vec<String>,
        #[command(flatten)]
        io: IoArgs,
    },
    /// Describe one operation by id (operationId)
    Describe {
        id: String,
        /// Emit JSON
        #[arg(long)]
        json: bool,
    },
}

fn fail(c: &mut Ctx, code: Code, msg: impl std::fmt::Display) -> Code {
    let _ = writeln!(c.err, "error: {msg}");
    code
}

fn usage(c: &mut Ctx, msg: impl std::fmt::Display) -> Code {
    fail(c, USAGE, msg)
}

fn read_json(c: &mut Ctx, arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        let mut buf = Vec::new();
        c.stdin
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        Ok(buf)
    } else if let Some(path) = arg.strip_prefix('@') {
        std::fs::read(path).map_err(|e| format!("cannot read `{path}`: {e}"))
    } else {
        Ok(arg.as_bytes().to_vec())
    }
}

pub(crate) fn build_body(c: &mut Ctx, io: &IoArgs) -> Result<Body, String> {
    if let Some(j) = &io.json {
        return Ok(Body::Json(read_json(c, j)?));
    }
    if io.form.is_empty() {
        return Ok(Body::None);
    }
    io.form
        .iter()
        .map(|f| request::parse_form_arg(f))
        .collect::<Result<_, _>>()
        .map(Body::Multipart)
}

pub(crate) fn build_params(io: &IoArgs, path: &[String]) -> Result<Params, String> {
    Ok(Params {
        path: path
            .iter()
            .map(|s| request::parse_kv(s))
            .collect::<Result<_, _>>()?,
        query: io
            .query
            .iter()
            .map(|s| request::parse_kv(s))
            .collect::<Result<_, _>>()?,
        headers: io
            .header
            .iter()
            .map(|s| request::parse_header(s))
            .collect::<Result<_, _>>()?,
    })
}

pub(crate) fn is_textual(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|c| {
        let c = c.to_ascii_lowercase();
        c.starts_with("text/") || c.contains("json") || c.contains("xml")
    })
}

/// A resolved profile plus its key, ready to make requests.
pub(crate) struct Session {
    pub(crate) name: String,
    pub(crate) profile: Profile,
    pub(crate) key: Secret,
}

/// Origin used to bind credentials, re-normalized from the config so hand-edited
/// metadata cannot alias another server's key.
fn bound_origin(p: &Profile) -> Result<String, String> {
    profile::normalize_origin(&p.base_url)
}

pub(crate) fn config_file(c: &Ctx) -> Result<std::path::PathBuf, String> {
    profile::config_path(|k| c.env.get(k).cloned())
}

fn load_config(c: &Ctx) -> Result<(std::path::PathBuf, Config), String> {
    let path = config_file(c)?;
    let cfg = Config::load(&path)?;
    Ok((path, cfg))
}

fn require_profile(profile: &Option<String>) -> Result<&str, String> {
    let name = profile
        .as_deref()
        .ok_or("no profile selected; pass --profile NAME (or set GRIST_PROFILE)")?;
    profile::validate_name(name)?;
    Ok(name)
}

fn open_session(c: &Ctx, name: &str) -> Result<Session, String> {
    let (_, cfg) = load_config(c)?;
    let profile = cfg
        .profiles
        .get(name)
        .ok_or_else(|| format!("unknown profile `{name}`; see `grist auth list`"))?
        .clone();
    let origin = bound_origin(&profile).map_err(|e| format!("profile `{name}`: {e}"))?;
    let key = match profile.auth {
        AuthMode::ApiKey => c.store.get(&origin, name)?.ok_or_else(|| {
            format!(
                "profile `{name}` has no stored key for {origin}; run `grist --profile {name} auth login`"
            )
        })?,
        AuthMode::Oauth => refresher(c, &profile, &origin, name)?.access_token()?,
    };
    Ok(Session {
        name: name.to_string(),
        profile,
        key,
    })
}

/// Token supply for an OAuth profile. Never falls back to an API key; refuses an expired
/// token without a usable refresh token and one issued by an issuer other than the origin.
fn refresher<'a>(
    c: &Ctx<'a>,
    p: &Profile,
    origin: &str,
    name: &str,
) -> Result<crate::refresh::Refresher<'a>, String> {
    let cfg = p
        .oauth
        .clone()
        .ok_or_else(|| format!("profile `{name}` has no OAuth client settings"))?;
    Ok(crate::refresh::Refresher {
        store: c.store,
        origin: origin.to_string(),
        name: name.to_string(),
        cfg,
        lock_dir: config_file(c)?
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default(),
    })
}

fn send(c: &mut Ctx, sess: &Session, io: &IoArgs, prepared: Prepared) -> Code {
    let origin = match transport::parse_origin(&sess.profile.base_url) {
        Ok(o) => o,
        Err(e) => return fail(c, CREDENTIALS, format!("profile `{}`: {e}", sess.name)),
    };
    // The key is only ever attached to requests on the profile's own origin.
    let resp = match transport::execute(&origin, &prepared, Some(sess.key.expose())) {
        Ok(r) => r,
        Err(Error::Usage(m)) => return usage(c, sess.key.redact(&m)),
        Err(e) => return fail(c, TRANSPORT, sess.key.redact(&e.to_string())),
    };
    if !(200..300).contains(&resp.status) {
        let body = sess.key.redact(&String::from_utf8_lossy(&resp.body));
        let _ = writeln!(
            c.err,
            "error: HTTP {} for {} {}",
            resp.status,
            prepared.method,
            resp.final_url.path()
        );
        let _ = writeln!(c.err, "{body}");
        return HTTP;
    }
    let written = match &io.output {
        Some(p) => std::fs::write(p, &resp.body),
        None if !is_textual(resp.content_type.as_deref()) && c.stdout_is_tty => {
            let ct = resp.content_type.as_deref().unwrap_or("unknown type");
            return usage(
                c,
                format!(
                    "binary response ({ct}) not written to a terminal; use --output FILE or redirect stdout"
                ),
            );
        }
        None => c.out.write_all(&resp.body),
    };
    match written {
        Ok(()) => 0,
        Err(e) => fail(c, TRANSPORT, format!("writing output: {e}")),
    }
}

/// Read a secret without echo (tty) or as the first stdin line (piped). Never from argv.
fn read_secret(c: &mut Ctx, prompt: String, what: &str) -> Result<Secret, String> {
    let raw = if c.interactive {
        rpassword::prompt_password(prompt).map_err(|e| format!("reading {what}: {e}"))?
    } else {
        let mut line = String::new();
        let mut byte = [0u8; 1];
        // Byte-wise so we never consume past the first line.
        while c
            .stdin
            .read(&mut byte)
            .map_err(|e| format!("reading {what} from stdin: {e}"))?
            == 1
        {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0] as char);
        }
        line
    };
    let key = raw.trim();
    if key.is_empty() || key.chars().any(char::is_control) {
        return Err(format!("{what} is empty or contains control characters"));
    }
    Ok(Secret::new(key))
}

fn read_key(c: &mut Ctx, label: &str) -> Result<Secret, String> {
    read_secret(
        c,
        format!("API key for `{label}` (input hidden): "),
        "API key",
    )
}

fn profile_origin(cfg: &Config, name: &str) -> Result<String, String> {
    let p = cfg.profiles.get(name).ok_or("unknown profile")?;
    bound_origin(p).map_err(|e| format!("profile `{name}`: {e}"))
}

fn load_token(c: &Ctx, origin: &str, name: &str) -> Result<Option<oauth::TokenBlob>, String> {
    c.store
        .fetch(Kind::OAuthToken, origin, name)?
        .map(|s| {
            serde_json::from_str(s.expose()).map_err(|_| {
                format!("stored OAuth token for `{name}` is unreadable; run `auth login`")
            })
        })
        .transpose()
}

fn has_refresh(c: &Ctx, origin: &str, name: &str) -> bool {
    matches!(c.store.fetch(Kind::OAuthRefresh, origin, name), Ok(Some(_)))
}

fn key_state(c: &Ctx, p: &Profile, name: &str) -> &'static str {
    let Ok(origin) = bound_origin(p) else {
        return "unavailable";
    };
    match p.auth {
        AuthMode::ApiKey => match c.store.get(&origin, name) {
            Ok(Some(_)) => "stored",
            Ok(None) => "missing",
            Err(_) => "unavailable",
        },
        AuthMode::Oauth => match load_token(c, &origin, name) {
            Ok(Some(t)) if t.expired(oauth::now()) => {
                if has_refresh(c, &origin, name) {
                    "stored"
                } else {
                    "expired"
                }
            }
            Ok(Some(_)) => "stored",
            Ok(None) => "missing",
            Err(_) => "unavailable",
        },
    }
}

fn run_auth(c: &mut Ctx, profile_flag: &Option<String>, action: AuthAction) -> Code {
    match auth(c, profile_flag, action) {
        Ok(code) => code,
        Err((code, m)) => fail(c, code, m),
    }
}

type AuthResult = Result<Code, (Code, String)>;

fn auth(c: &mut Ctx, profile_flag: &Option<String>, action: AuthAction) -> AuthResult {
    let usage_err = |m: String| (USAGE, m);
    let cred_err = |m: String| (CREDENTIALS, m);
    match action {
        AuthAction::Create {
            name,
            base_url,
            default_doc,
            mode,
            client_id,
            redirect_uri,
            scope,
            client_secret_stdin,
            offline_access,
        } => {
            profile::validate_name(&name).map_err(usage_err)?;
            let base_url = profile::normalize_origin(&base_url).map_err(usage_err)?;
            if let Some(d) = &default_doc {
                profile::validate_doc(d).map_err(usage_err)?;
            }
            let (path, mut cfg) = load_config(c).map_err(cred_err)?;
            if cfg.profiles.contains_key(&name) {
                return Err(usage_err(format!(
                    "profile `{name}` exists; use `grist --profile {name} auth login` to replace its key"
                )));
            }
            let oauth_flags = client_id.is_some()
                || redirect_uri.is_some()
                || !scope.is_empty()
                || client_secret_stdin
                || offline_access;
            if mode == AuthMode::ApiKey {
                if oauth_flags {
                    return Err(usage_err(
                        "--client-id/--redirect-uri/--scope/--client-secret-stdin/--offline-access need --auth oauth".into(),
                    ));
                }
                let key = read_key(c, &name).map_err(usage_err)?;
                c.store.set(&base_url, &name, &key).map_err(cred_err)?;
                cfg.profiles.insert(
                    name.clone(),
                    Profile {
                        base_url: base_url.clone(),
                        doc: default_doc,
                        auth: AuthMode::ApiKey,
                        oauth: None,
                    },
                );
                if let Err(e) = cfg.save(&path) {
                    let _ = c.store.delete(&base_url, &name);
                    return Err(cred_err(e));
                }
                let _ = writeln!(
                    c.out,
                    "created profile `{name}`; key saved to OS credential store"
                );
                return Ok(0);
            }
            let client_id =
                client_id.ok_or_else(|| usage_err("--auth oauth needs --client-id".into()))?;
            let redirect_uri = redirect_uri
                .ok_or_else(|| usage_err("--auth oauth needs --redirect-uri".into()))?;
            oauth::validate_client_id(&client_id).map_err(usage_err)?;
            oauth::validate_redirect(&redirect_uri).map_err(usage_err)?;
            let scope = oauth::normalize_scope(&scope).map_err(usage_err)?;
            let secret = if client_secret_stdin {
                Some(read_secret(c, String::new(), "client secret").map_err(usage_err)?)
            } else {
                None
            };
            if let Some(sec) = &secret {
                c.store
                    .put(Kind::OAuthClient, &base_url, &name, sec)
                    .map_err(cred_err)?;
            }
            cfg.profiles.insert(
                name.clone(),
                Profile {
                    base_url: base_url.clone(),
                    doc: default_doc,
                    auth: AuthMode::Oauth,
                    oauth: Some(OAuthConfig {
                        client_id,
                        redirect_uri,
                        scope,
                        offline_access,
                    }),
                },
            );
            if let Err(e) = cfg.save(&path) {
                let _ = c.store.remove(Kind::OAuthClient, &base_url, &name);
                return Err(cred_err(e));
            }
            let _ = writeln!(
                c.out,
                "created OAuth profile `{name}`; run `grist --profile {name} auth login`"
            );
            Ok(0)
        }
        AuthAction::Complete { .. } => Err(usage_err("`auth complete` needs --robot-mode".into())),
        AuthAction::Login {
            name,
            timeout_secs,
            no_listen,
        } => {
            if no_listen {
                return Err(usage_err("--no-listen needs --robot-mode".into()));
            }
            let flag = name.or_else(|| profile_flag.clone());
            let name = require_profile(&flag).map_err(usage_err)?;
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            let Some(p) = cfg.profiles.get(name) else {
                return Err(usage_err(format!(
                    "unknown profile `{name}`; create it with `grist auth create`"
                )));
            };
            let origin = profile_origin(&cfg, name).map_err(cred_err)?;
            if p.auth == AuthMode::Oauth {
                let secs = timeout_secs.unwrap_or(oauth::DEFAULT_TIMEOUT_SECS);
                if !(1..=oauth::MAX_TIMEOUT_SECS).contains(&secs) {
                    return Err(usage_err(format!(
                        "--timeout-secs must be 1..={}",
                        oauth::MAX_TIMEOUT_SECS
                    )));
                }
                oauth_login(c, p, &origin, name, secs)?;
                return Ok(0);
            }
            if timeout_secs.is_some() {
                return Err(usage_err("--timeout-secs applies to OAuth profiles".into()));
            }
            let key = read_key(c, name).map_err(usage_err)?;
            c.store.set(&origin, name, &key).map_err(cred_err)?;
            let _ = writeln!(c.out, "key for `{name}` saved to OS credential store");
            Ok(0)
        }
        AuthAction::List { json } => {
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            let rows: Vec<_> = cfg
                .profiles
                .iter()
                .map(|(n, p)| (n.as_str(), p, key_state(c, p, n)))
                .collect();
            if json {
                let v: Vec<_> = rows
                    .iter()
                    .map(|(n, p, k)| {
                        serde_json::json!({"name": n, "base_url": p.base_url, "doc": p.doc, "auth": p.auth, "key": k})
                    })
                    .collect();
                let _ = writeln!(c.out, "{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                for (n, p, k) in rows {
                    let mode = if p.auth == AuthMode::Oauth {
                        "\tauth:oauth"
                    } else {
                        ""
                    };
                    let _ = writeln!(
                        c.out,
                        "{n}\t{}\t{}\tkey:{k}{mode}",
                        p.base_url,
                        p.doc.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(0)
        }
        AuthAction::Status => {
            let name = require_profile(profile_flag).map_err(usage_err)?;
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            let p = cfg
                .profiles
                .get(name)
                .ok_or_else(|| usage_err(format!("unknown profile `{name}`")))?;
            let state = key_state(c, p, name);
            let _ = writeln!(c.out, "profile:  {name}");
            let _ = writeln!(c.out, "origin:   {}", p.base_url);
            let _ = writeln!(c.out, "doc:      {}", p.doc.as_deref().unwrap_or("-"));
            if let (AuthMode::Oauth, Some(o)) = (p.auth, &p.oauth) {
                let _ = writeln!(c.out, "auth:     oauth");
                let _ = writeln!(c.out, "client:   {}", o.client_id);
                let _ = writeln!(c.out, "redirect: {}", o.redirect_uri);
                let _ = writeln!(c.out, "scope:    {}", o.scope);
            }
            let _ = writeln!(c.out, "key:      {state}");
            Ok(if state == "stored" { 0 } else { 1 })
        }
        AuthAction::Logout { purge } => {
            let name = require_profile(profile_flag).map_err(usage_err)?;
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            let Some(p) = cfg.profiles.get(name) else {
                return Err(usage_err(format!("unknown profile `{name}`")));
            };
            let origin = profile_origin(&cfg, name).map_err(cred_err)?;
            let oauth_mode = p.auth == AuthMode::Oauth;
            if purge && !oauth_mode {
                return Err(usage_err("--purge applies to OAuth profiles".into()));
            }
            let kind = if oauth_mode {
                Kind::OAuthToken
            } else {
                Kind::ApiKey
            };
            let had = c.store.remove(kind, &origin, name).map_err(cred_err)?;
            if oauth_mode {
                // Local token material: the refresh token goes with the access token.
                c.store
                    .remove(Kind::OAuthRefresh, &origin, name)
                    .map_err(cred_err)?;
            }
            if purge {
                c.store
                    .remove(Kind::OAuthClient, &origin, name)
                    .map_err(cred_err)?;
            }
            let what = if oauth_mode { "OAuth token" } else { "key" };
            let _ = writeln!(
                c.out,
                "{}",
                if had {
                    format!("{what} for `{name}` deleted")
                } else {
                    format!("no stored {what} for `{name}`")
                }
            );
            if oauth_mode {
                let _ = writeln!(
                    c.out,
                    "note: the token was deleted locally only; it is not revoked at the server and expires on its own"
                );
            }
            Ok(0)
        }
    }
}

/// Browser login: discovery, PKCE + state, exact loopback callback, code exchange.
fn oauth_login(
    c: &mut Ctx,
    p: &Profile,
    origin: &str,
    name: &str,
    timeout_secs: u64,
) -> Result<(), (Code, String)> {
    let cred_err = |m: String| (CREDENTIALS, m);
    let cfg = p
        .oauth
        .as_ref()
        .ok_or_else(|| cred_err(format!("profile `{name}` has no OAuth client settings")))?;
    let redirect = oauth::validate_redirect(&cfg.redirect_uri).map_err(cred_err)?;
    let client_secret = c
        .store
        .fetch(Kind::OAuthClient, origin, name)
        .map_err(cred_err)?;
    let ep = oauth::discover(origin).map_err(|m| (TRANSPORT, m))?;
    let verifier = Secret::new(oauth::random_token().map_err(cred_err)?);
    let state = oauth::random_token().map_err(cred_err)?;
    let url = oauth::authorization_url(&ep, cfg, &state, &oauth::s256(verifier.expose()));
    let listener = oauth::bind_callback(&redirect).map_err(cred_err)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let _ = writeln!(
        c.err,
        "Open this URL in a browser to authorize (waiting up to {timeout_secs}s):\n{url}"
    );
    if let Some(open) = c.browser {
        open(url.as_str());
    }
    let cb = listener
        .wait(&state, deadline)
        .map_err(|m| (TRANSPORT, m))?;
    let iss_error = match (&cb.iss, ep.iss_required) {
        (Some(i), _) if i.trim_end_matches('/') != ep.issuer.trim_end_matches('/') => {
            Some("callback `iss` does not match the issuer")
        }
        (None, true) => Some("callback lacks the required `iss`"),
        _ => None,
    };
    if let Some(m) = iss_error {
        cb.finish(false);
        return Err((CREDENTIALS, m.into()));
    }
    let tokens = oauth::exchange(&ep, cfg, client_secret.as_ref(), &cb.code, &verifier);
    let stored = tokens
        .map_err(|m| (TRANSPORT, m))
        .and_then(|t| store_login(c, cfg, origin, name, &ep, t));
    cb.finish(stored.is_ok());
    let (blob, refreshable) = stored?;
    let _ = writeln!(
        c.out,
        "logged in `{name}` (scope: {}); access token saved to OS credential store{}",
        blob.scope,
        match (cfg.offline_access, refreshable) {
            (true, true) => "; refresh token saved to OS credential store",
            (true, false) => "; the server issued no refresh token, so log in again after the access token expires",
            _ => "; no refresh token is kept, so log in again after it expires",
        }
    );
    Ok(())
}

/// Persist a login's tokens. The refresh entry is always replaced or cleared first so an old
/// grant's refresh token can never outlive a new login.
fn store_login(
    c: &Ctx,
    cfg: &OAuthConfig,
    origin: &str,
    name: &str,
    ep: &oauth::Endpoints,
    t: oauth::Tokens,
) -> Result<(oauth::TokenBlob, bool), (Code, String)> {
    let cred_err = |m: String| (CREDENTIALS, m);
    match &t.refresh {
        Some(rt) => {
            let b = oauth::RefreshBlob {
                refresh_token: rt.expose().to_string(),
                issuer: ep.issuer.clone(),
                client_id: cfg.client_id.clone(),
            };
            let json = serde_json::to_string(&b).map_err(|e| cred_err(e.to_string()))?;
            c.store
                .put(Kind::OAuthRefresh, origin, name, &Secret::new(json))
                .map_err(cred_err)?;
        }
        None => {
            c.store
                .remove(Kind::OAuthRefresh, origin, name)
                .map_err(cred_err)?;
        }
    }
    let json = serde_json::to_string(&t.access).map_err(|e| cred_err(e.to_string()))?;
    c.store
        .put(Kind::OAuthToken, origin, name, &Secret::new(json))
        .map_err(cred_err)?;
    Ok((t.access, t.refresh.is_some()))
}

/// Fill `docId` from `--doc`, else the profile default doc, unless given with `--path`.
pub(crate) fn route_doc(
    op: &Operation,
    params: &mut Params,
    doc_flag: &Option<String>,
    sess: &Session,
) -> Result<(), String> {
    if !op.path_params.iter().any(|p| p == "docId") {
        return Ok(());
    }
    let explicit = params.path.iter().any(|(k, _)| k == "docId");
    match (doc_flag, explicit) {
        (Some(_), true) => Err("both --doc and --path docId=... given; use one".into()),
        (_, true) => Ok(()),
        (doc, false) => {
            let d = doc.as_ref().or(sess.profile.doc.as_ref()).ok_or_else(|| {
                format!(
                    "`{}` needs a document: pass --doc ID or set a default doc on profile `{}`",
                    op.id, sess.name
                )
            })?;
            profile::validate_doc(d)?;
            params.path.push(("docId".into(), d.clone()));
            Ok(())
        }
    }
}

/// Run the CLI with `args` (including argv[0]). Returns the process exit code.
pub fn run(args: Vec<std::ffi::OsString>, c: &mut Ctx) -> Code {
    let robot_hint = args.iter().any(|a| a == "--robot-mode");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) if robot_hint => return crate::robot::parse_error(c, &e),
        Err(e) => {
            let code = if e.use_stderr() { USAGE } else { 0 };
            let _ = if e.use_stderr() {
                write!(c.err, "{e}")
            } else {
                write!(c.out, "{e}")
            };
            return code;
        }
    };
    if cli.robot_mode {
        return crate::robot::run(cli, c);
    }
    // GRIST_PROFILE comes from the injected env (not the process env) so tests stay hermetic.
    let profile = cli.profile.clone().or_else(|| {
        c.env
            .get("GRIST_PROFILE")
            .filter(|s| !s.is_empty())
            .cloned()
    });
    if let Some(Err(e)) = profile.as_deref().map(profile::validate_name) {
        return usage(c, e);
    }
    let cli = Cli { profile, ..cli };
    let reg = registry::load();
    match cli.command {
        Command::Auth { action } => run_auth(c, &cli.profile, action),
        Command::Request { method, path, io } => {
            if cli.doc.is_some() {
                return usage(
                    c,
                    "--doc applies to `api call`; put the doc id in the request path",
                );
            }
            let prepared = build_params(&io, &[])
                .and_then(|p| build_body(c, &io).map(|b| (p, b)))
                .and_then(|(p, b)| request::prepare_raw(&method, &path, &p, &b));
            let prepared = match prepared {
                Ok(p) => p,
                Err(e) => return usage(c, e),
            };
            match require_profile(&cli.profile).and_then(|n| open_session(c, n)) {
                Ok(s) => send(c, &s, &io, prepared),
                Err(e) => fail(c, CREDENTIALS, e),
            }
        }
        Command::Mcp { site, action: None } => run_mcp(c, &cli.profile, &cli.doc, site),
        Command::Mcp {
            site,
            action: Some(crate::relay::cmd::McpAction::Serve(a)),
        } => run_mcp_serve(c, &cli.profile, &cli.doc, site, &a),
        Command::Mcp {
            action: Some(crate::relay::cmd::McpAction::Token { action }),
            ..
        } => crate::relay::cmd::run_token(c, action),
        Command::Api { action } => run_api(c, &reg, &cli.profile, &cli.doc, action),
    }
}

fn run_api(
    c: &mut Ctx,
    reg: &registry::Registry,
    profile_flag: &Option<String>,
    doc_flag: &Option<String>,
    action: ApiAction,
) -> Code {
    match action {
        ApiAction::Call { id, path, io } => {
            let Some(op) = registry::find(reg, &id) else {
                return usage(
                    c,
                    format!("unknown operation id `{id}`; see `grist api list`"),
                );
            };
            let mut params = match build_params(&io, &path) {
                Ok(p) => p,
                Err(e) => return usage(c, e),
            };
            let sess = match require_profile(profile_flag).and_then(|n| open_session(c, n)) {
                Ok(s) => s,
                Err(e) => return fail(c, CREDENTIALS, e),
            };
            let prepared = route_doc(op, &mut params, doc_flag, &sess)
                .and_then(|()| build_body(c, &io))
                .and_then(|b| request::prepare_operation(op, &params, &b));
            match prepared {
                Ok(p) => send(c, &sess, &io, p),
                Err(e) => usage(c, e),
            }
        }
        ApiAction::List { tag, json } => {
            let ops: Vec<&Operation> = reg
                .operations
                .iter()
                .filter(|o| tag.as_deref().is_none_or(|t| o.tag == t))
                .collect();
            if json {
                let _ = writeln!(c.out, "{}", serde_json::to_string_pretty(&ops).unwrap());
            } else {
                for o in ops {
                    let _ = writeln!(c.out, "{}\t{}\t{}", o.id, o.method, o.path);
                }
            }
            0
        }
        ApiAction::Describe { id, json } => match registry::find(reg, &id) {
            None => usage(
                c,
                format!("unknown operation id `{id}`; see `grist api list`"),
            ),
            Some(o) if json => {
                let _ = writeln!(c.out, "{}", serde_json::to_string_pretty(o).unwrap());
                0
            }
            Some(o) => {
                let out = &mut c.out;
                let _ = writeln!(out, "id:           {}", o.id);
                let _ = writeln!(out, "operation:    {} {}", o.method, o.path);
                let _ = writeln!(out, "tag:          {}", o.tag);
                let _ = writeln!(out, "summary:      {}", o.summary);
                let _ = writeln!(out, "deprecated:   {}", o.deprecated);
                let _ = writeln!(out, "path params:  {}", o.path_params.join(", "));
                let _ = writeln!(out, "query params: {}", o.query_params.join(", "));
                let _ = writeln!(out, "required qry: {}", o.required_query_params.join(", "));
                let _ = writeln!(out, "header params: {}", o.header_params.join(", "));
                let _ = writeln!(
                    out,
                    "request body: {} ({})",
                    o.has_request_body,
                    o.request_content_types.join(", ")
                );
                let _ = writeln!(out, "body required: {}", o.request_body_required);
                let _ = writeln!(
                    out,
                    "execute:      grist --profile NAME [--doc ID] api call {} ...",
                    o.id
                );
                0
            }
        },
    }
}

/// MCP endpoint: `/api/mcp` (site) or `/api/docs/{doc}/mcp`. Never falls back between them.
pub(crate) fn mcp_endpoint(
    origin: &url::Url,
    sess: &Session,
    doc_flag: &Option<String>,
    site: bool,
) -> Result<url::Url, String> {
    let mut u = origin.clone();
    let segs: Vec<&str> = match (site, doc_flag.as_ref().or(sess.profile.doc.as_ref())) {
        (true, _) if doc_flag.is_some() => {
            return Err("--site and --doc are mutually exclusive".into())
        }
        (true, _) => vec!["api", "mcp"],
        (false, Some(d)) => {
            profile::validate_doc(d)?;
            vec!["api", "docs", d.as_str(), "mcp"]
        }
        (false, None) => {
            return Err(format!(
                "`mcp` needs a document: pass --doc ID, set a default doc on profile `{}`, or pass --site",
                sess.name
            ))
        }
    };
    u.path_segments_mut()
        .map_err(|()| "base URL cannot hold a path".to_string())?
        .clear()
        .extend(segs);
    Ok(u)
}

fn run_mcp_serve(
    c: &mut Ctx,
    profile_flag: &Option<String>,
    doc_flag: &Option<String>,
    site: bool,
    args: &crate::relay::cmd::ServeArgs,
) -> Code {
    if site && doc_flag.is_some() {
        return usage(c, "--site and --doc are mutually exclusive");
    }
    let sess = match require_profile(profile_flag).and_then(|n| open_session(c, n)) {
        Ok(s) => s,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    if sess.profile.auth != AuthMode::Oauth {
        return fail(
            c,
            CREDENTIALS,
            format!(
                "`mcp serve` requires an OAuth profile; `{}` uses an API key, which is never sent to the MCP endpoint",
                sess.name
            ),
        );
    }
    let endpoint = match transport::parse_origin(&sess.profile.base_url)
        .map_err(|e| e.to_string())
        .and_then(|o| mcp_endpoint(&o, &sess, doc_flag, site))
    {
        Ok(u) => u,
        Err(e) => return usage(c, e),
    };
    let origin = match bound_origin(&sess.profile) {
        Ok(o) => o,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    let refresher = match refresher(c, &sess.profile, &origin, &sess.name) {
        Ok(r) => r,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    let token = || refresher.access_token().map_err(|e| sess.key.redact(&e));
    let dir = crate::relay::cmd::token_dir(c);
    match crate::relay::cmd::run_serve(dir, args, endpoint, &token, false) {
        Ok(()) => 0,
        Err((code, m)) => fail(c, code, m),
    }
}

fn run_mcp(
    c: &mut Ctx,
    profile_flag: &Option<String>,
    doc_flag: &Option<String>,
    site: bool,
) -> Code {
    if site && doc_flag.is_some() {
        return usage(c, "--site and --doc are mutually exclusive");
    }
    let sess = match require_profile(profile_flag).and_then(|n| open_session(c, n)) {
        Ok(s) => s,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    if sess.profile.auth != AuthMode::Oauth {
        return fail(
            c,
            CREDENTIALS,
            format!(
                "`mcp` requires an OAuth profile; `{}` uses an API key, which is never sent to the MCP endpoint",
                sess.name
            ),
        );
    }
    let endpoint = match transport::parse_origin(&sess.profile.base_url)
        .map_err(|e| e.to_string())
        .and_then(|o| mcp_endpoint(&o, &sess, doc_flag, site))
    {
        Ok(u) => u,
        Err(e) => return usage(c, e),
    };
    let _ = writeln!(c.err, "mcp: bridging stdio to {endpoint}");
    let origin = match bound_origin(&sess.profile) {
        Ok(o) => o,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    let refresher = match refresher(c, &sess.profile, &origin, &sess.name) {
        Ok(r) => r,
        Err(e) => return fail(c, CREDENTIALS, e),
    };
    let token = || refresher.access_token();
    let bridge = crate::mcp::Bridge {
        endpoint: &endpoint,
        token: &token,
    };
    let mut input = std::io::BufReader::new(&mut *c.stdin);
    match bridge.run(&mut input, c.out, c.err, &|t| sess.key.redact(t)) {
        crate::mcp::Outcome::Eof => 0,
        crate::mcp::Outcome::Unauthorized => CREDENTIALS,
        crate::mcp::Outcome::Io => TRANSPORT,
    }
}
