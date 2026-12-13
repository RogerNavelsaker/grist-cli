//! Command-line front end. All I/O and credential access is injected via [`Ctx`] so the
//! whole CLI can be driven against a mock credential store and loopback servers.

use crate::credstore::{CredentialStore, Secret};
use crate::profile::{self, Config, Profile};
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
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

type Code = u8;
const USAGE: Code = 2;
const TRANSPORT: Code = 3;
const HTTP: Code = 4;
const CREDENTIALS: Code = 5;

#[derive(Parser)]
#[command(
    name = "grist",
    version,
    about = "Grist CLI (registry, generic REST execution, API-key profiles; no OAuth yet)"
)]
struct Cli {
    /// Profile to use (origin + API key); also GRIST_PROFILE
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Document id for `api call` {docId}; overrides the profile's default doc
    #[arg(long, global = true)]
    doc: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect the registry of Grist API operations (no requests are made)
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Manage API-key profiles (keys live in the OS credential store)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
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
struct IoArgs {
    /// Query parameter NAME=VALUE (repeatable; value is percent-encoded)
    #[arg(long = "query", short = 'q')]
    query: Vec<String>,
    /// Extra header `Name: value` (repeatable)
    #[arg(long = "header", short = 'H')]
    header: Vec<String>,
    /// JSON body: literal, @file, or - for stdin
    #[arg(long, conflicts_with = "form")]
    json: Option<String>,
    /// Multipart field: NAME=VALUE or NAME=@file[;type=MIME][;filename=NAME] (repeatable)
    #[arg(long = "form", short = 'F')]
    form: Vec<String>,
    /// Write response body to this file instead of stdout
    #[arg(long, short = 'o')]
    output: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
enum AuthAction {
    /// Create a profile and store its API key (hidden prompt, or first line of stdin when piped)
    Create {
        name: String,
        /// Grist origin, e.g. https://docs.getgrist.com (https, or http on loopback)
        #[arg(long)]
        base_url: String,
        /// Default document id for this profile
        #[arg(long = "default-doc")]
        default_doc: Option<String>,
    },
    /// Replace the API key of the --profile profile
    Login,
    /// List profiles (never shows keys)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show the --profile profile and whether its key is stored (no network)
    Status,
    /// Delete the --profile profile's stored key (the profile itself is kept)
    Logout,
}

#[derive(Subcommand)]
enum ApiAction {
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

fn build_body(c: &mut Ctx, io: &IoArgs) -> Result<Body, String> {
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

fn build_params(io: &IoArgs, path: &[String]) -> Result<Params, String> {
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

fn is_textual(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|c| {
        let c = c.to_ascii_lowercase();
        c.starts_with("text/") || c.contains("json") || c.contains("xml")
    })
}

/// A resolved profile plus its key, ready to make requests.
struct Session {
    name: String,
    profile: Profile,
    key: Secret,
}

/// Origin used to bind credentials, re-normalized from the config so hand-edited
/// metadata cannot alias another server's key.
fn bound_origin(p: &Profile) -> Result<String, String> {
    profile::normalize_origin(&p.base_url)
}

fn config_file(c: &Ctx) -> Result<std::path::PathBuf, String> {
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
    let key = c.store.get(&origin, name)?.ok_or_else(|| {
        format!(
            "profile `{name}` has no stored key for {origin}; run `grist --profile {name} auth login`"
        )
    })?;
    Ok(Session {
        name: name.to_string(),
        profile,
        key,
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

/// Read a key without echo (tty) or as the first stdin line (piped). Never from argv.
fn read_key(c: &mut Ctx, label: &str) -> Result<Secret, String> {
    let raw = if c.interactive {
        rpassword::prompt_password(format!("API key for `{label}` (input hidden): "))
            .map_err(|e| format!("reading key: {e}"))?
    } else {
        let mut line = String::new();
        let mut byte = [0u8; 1];
        // Byte-wise so we never consume past the first line.
        while c
            .stdin
            .read(&mut byte)
            .map_err(|e| format!("reading key from stdin: {e}"))?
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
        return Err("API key is empty or contains control characters".into());
    }
    Ok(Secret::new(key))
}

fn profile_origin(cfg: &Config, name: &str) -> Result<String, String> {
    let p = cfg.profiles.get(name).ok_or("unknown profile")?;
    bound_origin(p).map_err(|e| format!("profile `{name}`: {e}"))
}

fn key_state(c: &Ctx, p: &Profile, name: &str) -> &'static str {
    let Ok(origin) = bound_origin(p) else {
        return "unavailable";
    };
    match c.store.get(&origin, name) {
        Ok(Some(_)) => "stored",
        Ok(None) => "missing",
        Err(_) => "unavailable",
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
            let key = read_key(c, &name).map_err(usage_err)?;
            c.store.set(&base_url, &name, &key).map_err(cred_err)?;
            cfg.profiles.insert(
                name.clone(),
                Profile {
                    base_url: base_url.clone(),
                    doc: default_doc,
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
            Ok(0)
        }
        AuthAction::Login => {
            let name = require_profile(profile_flag).map_err(usage_err)?;
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            if !cfg.profiles.contains_key(name) {
                return Err(usage_err(format!(
                    "unknown profile `{name}`; create it with `grist auth create`"
                )));
            }
            let origin = profile_origin(&cfg, name).map_err(cred_err)?;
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
                        serde_json::json!({"name": n, "base_url": p.base_url, "doc": p.doc, "key": k})
                    })
                    .collect();
                let _ = writeln!(c.out, "{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                for (n, p, k) in rows {
                    let _ = writeln!(
                        c.out,
                        "{n}\t{}\t{}\tkey:{k}",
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
            let _ = writeln!(c.out, "key:      {state}");
            Ok(if state == "stored" { 0 } else { 1 })
        }
        AuthAction::Logout => {
            let name = require_profile(profile_flag).map_err(usage_err)?;
            let (_, cfg) = load_config(c).map_err(cred_err)?;
            if !cfg.profiles.contains_key(name) {
                return Err(usage_err(format!("unknown profile `{name}`")));
            }
            let origin = profile_origin(&cfg, name).map_err(cred_err)?;
            let had = c.store.delete(&origin, name).map_err(cred_err)?;
            let _ = writeln!(
                c.out,
                "{}",
                if had {
                    format!("key for `{name}` deleted")
                } else {
                    format!("no stored key for `{name}`")
                }
            );
            Ok(0)
        }
    }
}

/// Fill `docId` from `--doc`, else the profile default doc, unless given with `--path`.
fn route_doc(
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
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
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
