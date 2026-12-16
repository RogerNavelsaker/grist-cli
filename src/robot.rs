//! `--robot-mode`: non-interactive machine interface. Exactly one JSON document on stdout,
//! credentials only from namespaced `GRIST_<FIELD>_<PROFILE>` environment variables, rotating
//! OAuth tokens in a 0600 state file. The OS keyring is never read or written here.

use crate::cli::{
    self, ApiAction, AuthAction, Cli, Code, Command, Ctx, IoArgs, Session, CREDENTIALS, HTTP,
    TRANSPORT, USAGE,
};
use crate::credstore::Secret;
use crate::oauth::{self, RefreshError};
use crate::profile::{self, AuthMode, Config, OAuthConfig, Profile};
use crate::refresh::{lock_exclusive, SKEW_SECS};
use crate::registry;
use crate::request::{self, Prepared};
use crate::transport::{self, Error};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Failure of a robot-mode invocation, rendered as the `error` object.
#[derive(Debug)]
pub struct RobotError {
    kind: &'static str,
    message: String,
    http_status: Option<u16>,
    exit_code: Code,
    retryable: bool,
    hint: String,
}

impl RobotError {
    fn new(kind: &'static str, exit_code: Code, message: impl Into<String>, hint: &str) -> Self {
        RobotError {
            kind,
            message: message.into(),
            http_status: None,
            exit_code,
            retryable: false,
            hint: hint.to_string(),
        }
    }
    fn usage(message: impl Into<String>) -> Self {
        Self::new("usage", USAGE, message, "see `grist --help` for the syntax")
    }
    fn config(message: impl Into<String>, hint: &str) -> Self {
        Self::new("config", CREDENTIALS, message, hint)
    }
    fn transport(message: impl Into<String>, retryable: bool) -> Self {
        let mut e = Self::new(
            "transport",
            TRANSPORT,
            message,
            if retryable {
                "network or server problem; retry later"
            } else {
                "the request was refused locally; check the base URL and redirects"
            },
        );
        e.retryable = retryable;
        e
    }
    fn http(status: u16, method: &str, path: &str, body: &str, retry_after: Option<&str>) -> Self {
        let (kind, retryable, hint) = match status {
            401 => (
                "auth",
                false,
                "credentials rejected; check them or run `auth login --robot-mode`".to_string(),
            ),
            403 => (
                "scope",
                false,
                "credentials lack access or scope for this call".to_string(),
            ),
            404 => (
                "not_found",
                false,
                "resource or route does not exist".to_string(),
            ),
            429 => (
                "rate_limit",
                true,
                format!(
                    "rate limited; retry after {}",
                    retry_after.unwrap_or("a short delay")
                ),
            ),
            500..=599 => ("server", true, "server error; retry later".to_string()),
            _ => (
                "usage",
                false,
                "the server rejected the request; fix its parameters".to_string(),
            ),
        };
        let snippet: String = body.chars().take(500).collect();
        let mut e = Self::new(
            kind,
            HTTP,
            format!("HTTP {status} for {method} {path}: {snippet}"),
            &hint,
        );
        e.http_status = Some(status);
        e.retryable = retryable;
        e
    }
    fn to_json(&self) -> Value {
        json!({"ok": false, "error": {
            "kind": self.kind, "message": self.message, "http_status": self.http_status,
            "exit_code": self.exit_code, "retryable": self.retryable, "hint": self.hint}})
    }
}

type Rr<T> = Result<T, RobotError>;

fn emit(c: &mut Ctx, doc: &Value, code: Code, secrets: &[Secret]) -> Code {
    let text = secrets.iter().fold(doc.to_string(), |t, s| s.redact(&t));
    let _ = writeln!(c.out, "{text}");
    code
}

fn finish(c: &mut Ctx, r: Rr<Value>, secrets: &[Secret]) -> Code {
    match r {
        Ok(doc) => emit(c, &doc, 0, secrets),
        Err(e) => {
            let code = e.exit_code;
            emit(c, &e.to_json(), code, secrets)
        }
    }
}

/// Command-line syntax error (or `--help`/`--version`) while `--robot-mode` was requested.
pub fn parse_error(c: &mut Ctx, e: &clap::Error) -> Code {
    if e.use_stderr() {
        finish(c, Err(RobotError::usage(e.to_string())), &[])
    } else {
        let doc = json!({"ok": true, "data": {"text": e.to_string()}, "meta": {}});
        emit(c, &doc, 0, &[])
    }
}

/// Env-name suffix of a profile: uppercase, every non `[A-Z0-9]` becomes `_`.
pub fn env_suffix(profile: &str) -> String {
    profile
        .chars()
        .map(|ch| {
            let u = ch.to_ascii_uppercase();
            if u.is_ascii_uppercase() || u.is_ascii_digit() {
                u
            } else {
                '_'
            }
        })
        .collect()
}

fn var(field: &str, suffix: &str) -> String {
    format!("GRIST_{field}_{suffix}")
}

enum Cred {
    ApiKey(Secret),
    OAuth {
        client_id: String,
        client_secret: Option<Secret>,
        /// Registered loopback redirect URI; needed only for `auth login` / `auth complete`.
        redirect_uri: Option<String>,
        scope: String,
    },
}

struct Resolved {
    name: String,
    suffix: String,
    origin: String,
    doc: Option<String>,
    cred: Cred,
}

fn env_value(c: &Ctx, name: &str) -> Option<String> {
    c.env.get(name).filter(|v| !v.is_empty()).cloned()
}

fn env_secret(c: &Ctx, name: &str, secrets: &mut Vec<Secret>) -> Rr<Option<Secret>> {
    let Some(v) = env_value(c, name) else {
        return Ok(None);
    };
    let t = v.trim();
    if t.is_empty() || t.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(RobotError::config(
            format!("{name} is empty or contains whitespace/control characters"),
            "set it to the bare secret value",
        ));
    }
    let s = Secret::new(t);
    secrets.push(s.clone());
    Ok(Some(s))
}

fn selected_profile(flag: &Option<String>, c: &Ctx) -> Rr<String> {
    let name = flag
        .clone()
        .or_else(|| env_value(c, "GRIST_PROFILE"))
        .ok_or_else(|| {
            RobotError::config(
                "no profile selected",
                "pass --profile NAME (or set GRIST_PROFILE)",
            )
        })?;
    profile::validate_name(&name).map_err(RobotError::usage)?;
    Ok(name)
}

fn resolve(c: &Ctx, name: &str, secrets: &mut Vec<Secret>) -> Rr<Resolved> {
    let suffix = env_suffix(name);
    // Config is optional metadata only (origin, default doc); unreadable config is ignored.
    let cfg = cli::config_file(c)
        .and_then(|p| Config::load(&p))
        .unwrap_or_default();
    if let Some(other) = cfg
        .profiles
        .keys()
        .find(|n| n.as_str() != name && env_suffix(n) == suffix)
    {
        return Err(RobotError::config(
            format!("profiles `{name}` and `{other}` both map to env suffix `{suffix}`"),
            "rename one profile so its normalized name is unique",
        ));
    }
    let known = cfg.profiles.get(name);
    let base_var = var("BASE_URL", &suffix);
    let base = env_value(c, &base_var)
        .or_else(|| known.map(|p| p.base_url.clone()))
        .ok_or_else(|| {
            RobotError::config(
                format!("no base URL for profile `{name}`: {base_var} is not set"),
                &format!("set {base_var}=https://host (bare origin)"),
            )
        })?;
    let origin = profile::normalize_origin(&base)
        .map_err(|e| RobotError::config(format!("profile `{name}`: {e}"), "fix the base URL"))?;

    let (key_var, id_var) = (var("API_KEY", &suffix), var("CLIENT_ID", &suffix));
    let secret_var = var("CLIENT_SECRET", &suffix);
    let api_key = env_secret(c, &key_var, secrets)?;
    let client_id = env_value(c, &id_var);
    let cred = match (api_key, client_id) {
        (Some(_), Some(_)) => {
            return Err(RobotError::config(
                format!("both {key_var} and {id_var} are set for profile `{name}`"),
                "set only one credential mode: API key or OAuth",
            ))
        }
        (Some(k), None) => Cred::ApiKey(k),
        (None, Some(client_id)) => Cred::OAuth {
            client_id,
            client_secret: env_secret(c, &secret_var, secrets)?,
            redirect_uri: env_value(c, &var("REDIRECT_URI", &suffix)),
            scope: oauth::normalize_scope(&env_value(c, &var("SCOPE", &suffix)).into_iter().collect::<Vec<_>>())
                .map_err(|e| RobotError::config(e, "fix the scope variable"))?,
        },
        (None, None) => {
            return Err(RobotError::config(
                format!(
                    "no credentials for profile `{name}`: expected {key_var} (API key) or {id_var} (OAuth)"
                ),
                &format!("export {key_var}, or {id_var} (+ {secret_var} if confidential) and run `grist auth login --robot-mode`"),
            ))
        }
    };
    Ok(Resolved {
        name: name.to_string(),
        suffix,
        origin,
        doc: known.and_then(|p| p.doc.clone()),
        cred,
    })
}

// ---------- state file (rotating OAuth tokens) ----------

#[derive(Serialize, Deserialize)]
struct State {
    version: u32,
    issuer: String,
    client_id: String,
    refresh_token: Option<String>,
    access_token: Option<String>,
    expires_at: Option<u64>,
    /// Login in progress (single use; cleared before the code is exchanged).
    pending: Option<Pending>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    verifier: String,
    redirect_uri: String,
    scope: String,
    expires_at: u64,
}

struct StatePaths {
    dir: PathBuf,
    file: PathBuf,
    lock: PathBuf,
}

fn state_paths(c: &Ctx, r: &Resolved) -> Rr<StatePaths> {
    let override_var = var("STATE_DIR", &r.suffix);
    let dir = if let Some(d) = env_value(c, &override_var) {
        PathBuf::from(d)
    } else if let Some(x) = env_value(c, "XDG_STATE_HOME") {
        PathBuf::from(x).join("grist-cli").join("robot")
    } else if let Some(h) = env_value(c, "HOME") {
        PathBuf::from(h)
            .join(".local/state")
            .join("grist-cli")
            .join("robot")
    } else {
        return Err(RobotError::config(
            "cannot locate the robot state directory",
            &format!("set {override_var}"),
        ));
    };
    Ok(StatePaths {
        file: dir.join(format!("{}.json", r.name)),
        lock: dir.join(format!("{}.lock", r.name)),
        dir,
    })
}

fn io_err(what: &str, p: &Path, e: &std::io::Error) -> RobotError {
    RobotError::config(
        format!("{what} {}: {e}", p.display()),
        "check the state directory permissions",
    )
}

/// Refuse a state file that is a symlink, accessible to group/others, or owned by another user.
fn check_state_file(p: &Path) -> Rr<bool> {
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_err("cannot stat", p, &e)),
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    let bad = if !m.file_type().is_file() {
        Some("is not a regular file".to_string())
    } else if m.mode() & 0o077 != 0 {
        Some(format!(
            "has mode {:o}; group/world access is not allowed",
            m.mode() & 0o777
        ))
    } else if m.uid() != me {
        Some("is owned by another user".to_string())
    } else {
        None
    };
    match bad {
        Some(why) => Err(RobotError::config(
            format!("state file {} {why}", p.display()),
            "fix with `chmod 600` (and check ownership), or delete it and run `auth login --robot-mode`",
        )),
        None => Ok(true),
    }
}

fn ensure_dir(dir: &Path) -> Rr<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_err("cannot create state directory", dir, &e))
}

fn open_new_0600(p: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
}

/// Temp file (0600 before writing) -> fsync -> rename -> fsync directory.
fn atomic_write(paths: &StatePaths, bytes: &[u8]) -> Rr<()> {
    let tmp = paths.dir.join(format!(".state.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = open_new_0600(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, &paths.file))
        .and_then(|()| std::fs::File::open(&paths.dir)?.sync_all());
    res.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_err("cannot write state file", &paths.file, &e)
    })
}

fn load_state(
    r: &Resolved,
    client_id: &str,
    paths: &StatePaths,
    secrets: &mut Vec<Secret>,
) -> Rr<State> {
    let bytes = std::fs::read(&paths.file).map_err(|e| io_err("cannot read", &paths.file, &e))?;
    let st: State = serde_json::from_slice(&bytes).map_err(|_| {
        RobotError::config(
            format!("state file {} is corrupt", paths.file.display()),
            "delete it and run `auth login --robot-mode`",
        )
    })?;
    secrets.extend(st.refresh_token.iter().map(Secret::new));
    secrets.extend(st.access_token.iter().map(Secret::new));
    secrets.extend(st.pending.iter().map(|p| Secret::new(&p.verifier)));
    if st.issuer.trim_end_matches('/') != r.origin || st.client_id != client_id {
        return Err(RobotError::config(
            format!(
                "state file {} belongs to another issuer or client",
                paths.file.display()
            ),
            "delete it and run `auth login --robot-mode`",
        ));
    }
    Ok(st)
}

fn needs_refresh(st: &State) -> bool {
    st.access_token.is_none()
        || st
            .expires_at
            .is_some_and(|e| oauth::now().saturating_add(SKEW_SECS) >= e)
}

fn oauth_cfg(r: &Resolved, redirect: &str) -> OAuthConfig {
    let Cred::OAuth {
        client_id, scope, ..
    } = &r.cred
    else {
        unreachable!("oauth_cfg on an API-key profile");
    };
    OAuthConfig {
        client_id: client_id.clone(),
        redirect_uri: redirect.to_string(),
        scope: scope.clone(),
        offline_access: true,
    }
}

fn oauth_parts(r: &Resolved) -> (&str, Option<&Secret>) {
    match &r.cred {
        Cred::OAuth {
            client_id,
            client_secret,
            ..
        } => (client_id, client_secret.as_ref()),
        Cred::ApiKey(_) => unreachable!("oauth on an API-key profile"),
    }
}

fn not_logged_in(r: &Resolved) -> RobotError {
    RobotError::config(
        format!(
            "profile `{}` has no OAuth login in the robot state file",
            r.name
        ),
        &format!("run `grist --profile {} auth login --robot-mode`", r.name),
    )
}

/// Open the state directory and take the lock; returns the paths and the held lock file.
fn locked(c: &Ctx, r: &Resolved) -> Rr<(StatePaths, std::fs::File)> {
    let paths = state_paths(c, r)?;
    ensure_dir(&paths.dir)?;
    let lock = open_lock(&paths.lock)?;
    lock_exclusive(&lock, &r.name).map_err(|m| RobotError::transport(m, true))?;
    Ok((paths, lock))
}

fn read_state(r: &Resolved, paths: &StatePaths, secrets: &mut Vec<Secret>) -> Rr<Option<State>> {
    let (client_id, _) = oauth_parts(r);
    if check_state_file(&paths.file)? {
        load_state(r, client_id, paths, secrets).map(Some)
    } else {
        Ok(None)
    }
}

fn save_state(paths: &StatePaths, st: &State) -> Rr<()> {
    atomic_write(paths, &serde_json::to_vec_pretty(st).unwrap_or_default())
}

/// Valid OAuth access token. Under an exclusive lock: reload state, refresh if needed, persist
/// the new refresh token (same atomic write as the access token) before returning it.
fn oauth_access(c: &Ctx, r: &Resolved, secrets: &mut Vec<Secret>) -> Rr<Secret> {
    let (_paths_lock, _lock) = locked(c, r)?;
    let paths = _paths_lock;
    let (client_id, client_secret) = oauth_parts(r);
    let mut st = read_state(r, &paths, secrets)?.ok_or_else(|| not_logged_in(r))?;
    let Some(old_rt) = st.refresh_token.clone() else {
        return Err(not_logged_in(r));
    };
    if !needs_refresh(&st) {
        return Ok(Secret::new(st.access_token.unwrap_or_default()));
    }
    let cfg = oauth_cfg(r, "");
    let _ = client_id;
    let rt = Secret::new(old_rt);
    let ep = oauth::discover(&r.origin)
        .map_err(|m| RobotError::transport(format!("token refresh: {m}"), true))?;
    let tokens = oauth::refresh(&ep, &cfg, client_secret, &rt).map_err(|e| match e {
        RefreshError::InvalidGrant => RobotError::new(
            "auth",
            CREDENTIALS,
            "refresh token rejected (invalid_grant)",
            &format!(
                "run `grist --profile {} auth login --robot-mode` again",
                r.name
            ),
        ),
        RefreshError::Other(m) => RobotError::transport(m, true),
    })?;
    if let Some(new_rt) = &tokens.refresh {
        secrets.push(new_rt.clone());
        st.refresh_token = Some(new_rt.expose().to_string());
    }
    secrets.push(Secret::new(&tokens.access.access_token));
    st.access_token = Some(tokens.access.access_token.clone());
    st.expires_at = tokens.access.expires_at;
    save_state(&paths, &st)?;
    Ok(Secret::new(tokens.access.access_token))
}

fn open_lock(p: &Path) -> Rr<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| io_err("cannot open lock file", p, &e))
}

fn token(c: &Ctx, r: &Resolved, secrets: &mut Vec<Secret>) -> Rr<Secret> {
    match &r.cred {
        Cred::ApiKey(k) => Ok(k.clone()),
        Cred::OAuth { .. } => oauth_access(c, r, secrets),
    }
}

// ---------- commands ----------

fn rate_and_paging(headers: &[(String, String)]) -> (Value, Value) {
    let pick = |f: &dyn Fn(&str) -> bool| -> Value {
        headers
            .iter()
            .filter(|(k, _)| f(k))
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    (
        pick(&|k| k.contains("ratelimit") || k == "retry-after"),
        pick(&|k| k == "link" || k == "x-total-count"),
    )
}

fn execute(
    r: &Resolved,
    token: &Secret,
    io: &IoArgs,
    prepared: &Prepared,
    operation: Option<&str>,
) -> Rr<Value> {
    let origin = transport::parse_origin(&r.origin)
        .map_err(|e| RobotError::config(e.to_string(), "fix the base URL"))?;
    let resp =
        transport::execute(&origin, prepared, Some(token.expose())).map_err(|e| match e {
            Error::Usage(m) => RobotError::usage(m),
            Error::Transport(m) => RobotError::transport(m, true),
            Error::Redirect(m) => RobotError::transport(m, false),
        })?;
    let text = String::from_utf8_lossy(&resp.body);
    if !(200..300).contains(&resp.status) {
        let retry_after = resp
            .headers
            .iter()
            .find(|(k, _)| k == "retry-after")
            .map(|(_, v)| v.as_str());
        return Err(RobotError::http(
            resp.status,
            &prepared.method,
            resp.final_url.path(),
            &text,
            retry_after,
        ));
    }
    let data = if let Some(p) = &io.output {
        std::fs::write(p, &resp.body)
            .map_err(|e| RobotError::transport(format!("writing {}: {e}", p.display()), false))?;
        let digest: String = Sha256::digest(&resp.body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({"path": p, "size": resp.body.len(), "sha256": digest})
    } else if !cli::is_textual(resp.content_type.as_deref()) {
        return Err(RobotError::usage(format!(
            "binary response ({}) cannot be returned as JSON; use --output-file FILE",
            resp.content_type.as_deref().unwrap_or("unknown type")
        )));
    } else if resp.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&resp.body).unwrap_or_else(|_| Value::String(text.into_owned()))
    };
    let (rate_limit, pagination) = rate_and_paging(&resp.headers);
    Ok(json!({"ok": true, "data": data, "meta": {
        "operation": operation, "http_status": resp.status,
        "content_type": resp.content_type, "rate_limit": rate_limit, "pagination": pagination}}))
}

fn session(r: &Resolved, key: Secret) -> Session {
    Session {
        name: r.name.clone(),
        profile: Profile {
            base_url: r.origin.clone(),
            doc: r.doc.clone(),
            auth: match r.cred {
                Cred::ApiKey(_) => AuthMode::ApiKey,
                Cred::OAuth { .. } => AuthMode::Oauth,
            },
            oauth: None,
        },
        key,
    }
}

fn not_in_robot(what: &str, hint: &str) -> RobotError {
    RobotError::config(format!("`{what}` is not available in robot mode"), hint)
}

fn auth_status(c: &Ctx, r: &Resolved, secrets: &mut Vec<Secret>) -> Rr<Value> {
    let mut data = json!({
        "profile": r.name, "origin": r.origin, "doc": r.doc,
        "credential_source": "env", "key": "present"});
    match &r.cred {
        Cred::ApiKey(_) => data["auth"] = "api-key".into(),
        Cred::OAuth { client_id, .. } => {
            let paths = state_paths(c, r)?;
            let st = read_state(r, &paths, secrets)?;
            let authenticated = st.as_ref().is_some_and(|s| s.refresh_token.is_some());
            if !authenticated {
                return Err(not_logged_in(r));
            }
            data["auth"] = "oauth".into();
            data["client_id"] = client_id.clone().into();
            data["state_file"] = json!({"path": paths.file, "exists": true});
            data["login_pending"] = st.is_some_and(|s| s.pending.is_some()).into();
        }
    }
    Ok(json!({"ok": true, "data": data, "meta": {"operation": "auth.status"}}))
}

const DEFAULT_PENDING_SECS: u64 = 600;

fn oauth_profile(
    flag: &Option<String>,
    c: &Ctx,
    name: Option<String>,
    secrets: &mut Vec<Secret>,
) -> Rr<Resolved> {
    let name = match (name, flag) {
        (Some(a), Some(b)) if &a != b => {
            return Err(RobotError::usage(
                "profile given twice with different names",
            ))
        }
        (Some(a), _) => {
            profile::validate_name(&a).map_err(RobotError::usage)?;
            a
        }
        (None, _) => selected_profile(flag, c)?,
    };
    let r = resolve(c, &name, secrets)?;
    if matches!(r.cred, Cred::ApiKey(_)) {
        return Err(RobotError::config(
            format!("profile `{name}` uses an API key; login applies to OAuth profiles"),
            &format!(
                "unset {} and set {}",
                var("API_KEY", &r.suffix),
                var("CLIENT_ID", &r.suffix)
            ),
        ));
    }
    Ok(r)
}

fn redirect_of(r: &Resolved) -> Rr<(String, url::Url)> {
    let Cred::OAuth { redirect_uri, .. } = &r.cred else {
        unreachable!("redirect on an API-key profile");
    };
    let v = var("REDIRECT_URI", &r.suffix);
    let raw = redirect_uri.clone().ok_or_else(|| {
        RobotError::config(
            format!("{v} is not set"),
            &format!("set {v}=http://127.0.0.1:PORT/PATH (the registered loopback redirect)"),
        )
    })?;
    let u = oauth::validate_redirect(&raw)
        .map_err(|e| RobotError::config(format!("{v}: {e}"), "use an exact loopback URL"))?;
    Ok((raw, u))
}

fn authorize_doc(url: &url::Url, redirect: &str, secs: u64, mode: &str) -> Value {
    json!({"ok": true, "data": {
        "authorize_url": url.as_str(), "redirect_uri": redirect,
        "expires_in": secs, "mode": mode}, "meta": {"operation": "auth.login"}})
}

/// Start a login: persist a pending attempt, print the authorize URL, and (unless
/// `--no-listen`) wait for the loopback callback. Listen mode prints two JSON lines: the
/// authorize envelope first, the final result last.
fn login(
    c: &mut Ctx,
    r: &Resolved,
    no_listen: bool,
    timeout: Option<u64>,
    secrets: &mut Vec<Secret>,
) -> Rr<Value> {
    let (raw, redirect) = redirect_of(r)?;
    let secs = timeout.unwrap_or(if no_listen {
        DEFAULT_PENDING_SECS
    } else {
        oauth::DEFAULT_TIMEOUT_SECS
    });
    if !(1..=oauth::MAX_TIMEOUT_SECS).contains(&secs) {
        return Err(RobotError::usage(format!(
            "--timeout must be 1..={}",
            oauth::MAX_TIMEOUT_SECS
        )));
    }
    let ep = oauth::discover(&r.origin)
        .map_err(|m| RobotError::transport(format!("OAuth discovery: {m}"), true))?;
    let verifier = oauth::random_token().map_err(|m| RobotError::config(m, "retry"))?;
    let state = oauth::random_token().map_err(|m| RobotError::config(m, "retry"))?;
    secrets.push(Secret::new(&verifier));
    let cfg = oauth_cfg(r, &raw);
    let url = oauth::authorization_url(&ep, &cfg, &state, &oauth::s256(&verifier));
    let listener = if no_listen {
        None
    } else {
        Some(oauth::bind_callback(&redirect).map_err(|m| RobotError::config(m, "free the port"))?)
    };
    {
        let (paths, _lock) = locked(c, r)?;
        // Existing tokens stay usable until the new login completes.
        let mut st = read_state(r, &paths, secrets)?.unwrap_or(State {
            version: 1,
            issuer: r.origin.clone(),
            client_id: cfg.client_id.clone(),
            refresh_token: None,
            access_token: None,
            expires_at: None,
            pending: None,
        });
        st.pending = Some(Pending {
            state: state.clone(),
            verifier: verifier.clone(),
            redirect_uri: raw.clone(),
            scope: cfg.scope.clone(),
            expires_at: oauth::now() + secs,
        });
        save_state(&paths, &st)?;
    }
    let mode = if no_listen { "manual" } else { "listen" };
    let first = authorize_doc(&url, &raw, secs, mode);
    let Some(listener) = listener else {
        return Ok(first);
    };
    emit(c, &first, 0, secrets);
    let _ = c.out.flush();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let cb = listener
        .wait(&state, deadline)
        .map_err(|m| RobotError::transport(m, true))?;
    secrets.push(cb.code.clone());
    let res = match &cb.iss {
        Some(i) if i.trim_end_matches('/') != ep.issuer.trim_end_matches('/') => {
            Err(RobotError::config(
                "callback `iss` does not match the issuer",
                "retry the login",
            ))
        }
        None if ep.iss_required => Err(RobotError::config(
            "callback lacks the required `iss`",
            "retry the login",
        )),
        _ => finalize(c, r, &ep, &cb.code, &state, secrets),
    };
    cb.finish(res.is_ok());
    res
}

/// `auth complete`: validate the pasted redirect URL against the registered redirect.
fn complete(c: &Ctx, r: &Resolved, text: &str, secrets: &mut Vec<Secret>) -> Rr<Value> {
    let (_, registered) = redirect_of(r)?;
    let bad = |m: &str| RobotError::usage(format!("redirect URL rejected: {m}"));
    let u = url::Url::parse(text).map_err(|_| bad("not a valid URL"))?;
    if u.scheme() != registered.scheme()
        || u.host() != registered.host()
        || u.port_or_known_default() != registered.port_or_known_default()
        || u.path() != registered.path()
    {
        return Err(bad(
            "scheme, host, port or path differ from the registered redirect URI",
        ));
    }
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    if let Some(e) = q.get("error") {
        return Err(RobotError::new(
            "auth",
            CREDENTIALS,
            format!("authorization failed: {}", oauth::sanitize(e)),
            &format!(
                "run `grist --profile {} auth login --robot-mode` again",
                r.name
            ),
        ));
    }
    let state = q.get("state").ok_or_else(|| bad("no state parameter"))?;
    let code = q.get("code").ok_or_else(|| bad("no code parameter"))?;
    let code = Secret::new(code.clone());
    secrets.push(code.clone());
    let ep = oauth::discover(&r.origin)
        .map_err(|m| RobotError::transport(format!("OAuth discovery: {m}"), true))?;
    match q.get("iss") {
        Some(i) if i.trim_end_matches('/') != ep.issuer.trim_end_matches('/') => {
            return Err(bad("`iss` does not match the issuer"))
        }
        None if ep.iss_required => return Err(bad("lacks the required `iss`")),
        _ => {}
    }
    finalize(c, r, &ep, &code, state, secrets)
}

/// Consume the pending attempt (single use, persisted before the code is spent), exchange the
/// code and store the tokens atomically.
fn finalize(
    c: &Ctx,
    r: &Resolved,
    ep: &oauth::Endpoints,
    code: &Secret,
    state: &str,
    secrets: &mut Vec<Secret>,
) -> Rr<Value> {
    let (paths, _lock) = locked(c, r)?;
    let mut st = read_state(r, &paths, secrets)?;
    let pending = st.as_mut().and_then(|s| s.pending.take()).ok_or_else(|| {
        RobotError::config(
            "no login in progress (never started, already completed, or code replayed)",
            &format!("run `grist --profile {} auth login --robot-mode`", r.name),
        )
    })?;
    let mut st = st.unwrap_or_else(|| unreachable!("pending implies state"));
    secrets.push(Secret::new(&pending.verifier));
    if pending.state != state {
        st.pending = Some(pending);
        return Err(RobotError::config(
            "state mismatch: the redirect does not belong to the pending login",
            "restart with `auth login --robot-mode`",
        ));
    }
    // Consumed from here on: a failure below needs a fresh login.
    save_state(&paths, &st)?;
    if oauth::now() >= pending.expires_at {
        return Err(RobotError::config(
            "login attempt expired",
            &format!(
                "run `grist --profile {} auth login --robot-mode` again",
                r.name
            ),
        ));
    }
    let (_, client_secret) = oauth_parts(r);
    let cfg = oauth_cfg(r, &pending.redirect_uri);
    let tokens = oauth::exchange(
        ep,
        &cfg,
        client_secret,
        code,
        &Secret::new(pending.verifier.clone()),
    )
    .map_err(|m| RobotError::new("auth", CREDENTIALS, m, "start a new login"))?;
    let rt = tokens.refresh.ok_or_else(|| {
        RobotError::new(
            "auth",
            CREDENTIALS,
            "the server issued no refresh token",
            "check that the client may request offline_access",
        )
    })?;
    secrets.push(rt.clone());
    secrets.push(Secret::new(&tokens.access.access_token));
    st.refresh_token = Some(rt.expose().to_string());
    st.access_token = Some(tokens.access.access_token);
    st.expires_at = tokens.access.expires_at;
    save_state(&paths, &st)?;
    Ok(json!({"ok": true, "data": {
        "authenticated": true, "scope": tokens.access.scope,
        "state_file": paths.file}, "meta": {"operation": "auth.login"}}))
}

fn run_inner(cli: Cli, c: &mut Ctx, secrets: &mut Vec<Secret>) -> Rr<Value> {
    let reg = registry::load();
    let Cli {
        profile,
        doc,
        command,
        ..
    } = cli;
    match command {
        Command::Api {
            action: ApiAction::List { tag, .. },
        } => {
            let ops: Vec<_> = reg
                .operations
                .iter()
                .filter(|o| tag.as_deref().is_none_or(|t| o.tag == t))
                .collect();
            Ok(json!({"ok": true, "data": ops, "meta": {"operation": "api.list", "count": ops.len()}}))
        }
        Command::Api {
            action: ApiAction::Describe { id, .. },
        } => {
            let op = registry::find(&reg, &id).ok_or_else(|| {
                RobotError::usage(format!("unknown operation id `{id}`; see `grist api list`"))
            })?;
            Ok(json!({"ok": true, "data": op, "meta": {"operation": id}}))
        }
        Command::Api {
            action: ApiAction::Call { id, path, io },
        } => {
            let op = registry::find(&reg, &id).ok_or_else(|| {
                RobotError::usage(format!("unknown operation id `{id}`; see `grist api list`"))
            })?;
            let mut params = cli::build_params(&io, &path).map_err(RobotError::usage)?;
            let name = selected_profile(&profile, c)?;
            let r = resolve(c, &name, secrets)?;
            let tok = token(c, &r, secrets)?;
            secrets.push(tok.clone());
            let sess = session(&r, tok.clone());
            let prepared = cli::route_doc(op, &mut params, &doc, &sess)
                .and_then(|()| cli::build_body(c, &io))
                .and_then(|b| request::prepare_operation(op, &params, &b))
                .map_err(RobotError::usage)?;
            execute(&r, &tok, &io, &prepared, Some(&id))
        }
        Command::Request { method, path, io } => {
            if doc.is_some() {
                return Err(RobotError::usage(
                    "--doc applies to `api call`; put the doc id in the request path",
                ));
            }
            let prepared = cli::build_params(&io, &[])
                .and_then(|p| cli::build_body(c, &io).map(|b| (p, b)))
                .and_then(|(p, b)| request::prepare_raw(&method, &path, &p, &b))
                .map_err(RobotError::usage)?;
            let name = selected_profile(&profile, c)?;
            let r = resolve(c, &name, secrets)?;
            let tok = token(c, &r, secrets)?;
            secrets.push(tok.clone());
            execute(&r, &tok, &io, &prepared, None)
        }
        Command::Auth {
            action: AuthAction::Status,
        } => {
            let name = selected_profile(&profile, c)?;
            let r = resolve(c, &name, secrets)?;
            auth_status(c, &r, secrets)
        }
        Command::Auth {
            action:
                AuthAction::Login {
                    name,
                    timeout_secs,
                    no_listen,
                },
        } => {
            let r = oauth_profile(&profile, c, name, secrets)?;
            login(c, &r, no_listen, timeout_secs, secrets)
        }
        Command::Auth {
            action:
                AuthAction::Complete {
                    name,
                    redirect_url_file,
                    redirect_url_stdin,
                },
        } => {
            let r = oauth_profile(&profile, c, name, secrets)?;
            let text = match (redirect_url_file, redirect_url_stdin) {
                (Some(p), false) => std::fs::read_to_string(&p)
                    .map_err(|e| RobotError::usage(format!("cannot read {}: {e}", p.display())))?,
                (None, true) => {
                    let mut t = String::new();
                    c.stdin
                        .read_to_string(&mut t)
                        .map_err(|e| RobotError::usage(format!("reading stdin: {e}")))?;
                    t
                }
                _ => {
                    return Err(RobotError::usage(
                        "pass exactly one of --redirect-url-file or --redirect-url-stdin",
                    ))
                }
            };
            let text = text.trim().to_string();
            secrets.push(Secret::new(&text));
            complete(c, &r, &text, secrets)
        }
        Command::Auth { action } => Err(not_in_robot(
            match action {
                AuthAction::Create { .. } => "auth create",
                AuthAction::List { .. } => "auth list",
                _ => "auth logout",
            },
            "profile and keyring management is normal-mode only; robot mode reads GRIST_*_<PROFILE> env variables",
        )),
        Command::Mcp {
            site,
            action: Some(crate::relay::cmd::McpAction::Serve(a)),
        } => mcp_serve(c, &profile, &doc, site, &a, secrets),
        Command::Mcp { .. } => Err(not_in_robot(
            "mcp",
            "only `mcp serve` is available in robot mode; the stdio bridge and token management use keyring/config files",
        )),
    }
}

/// `mcp serve --robot-mode`: credentials from the namespaced environment, OAuth state file.
fn mcp_serve(
    c: &Ctx,
    profile: &Option<String>,
    doc: &Option<String>,
    site: bool,
    a: &crate::relay::cmd::ServeArgs,
    secrets: &mut Vec<Secret>,
) -> Rr<Value> {
    if site && doc.is_some() {
        return Err(RobotError::usage("--site and --doc are mutually exclusive"));
    }
    let name = selected_profile(profile, c)?;
    let r = resolve(c, &name, secrets)?;
    if matches!(r.cred, Cred::ApiKey(_)) {
        return Err(RobotError::config(
            "`mcp serve` requires an OAuth credential",
            "an API key is never sent to the MCP endpoint; configure OAuth for this profile",
        ));
    }
    let endpoint = transport::parse_origin(&r.origin)
        .map_err(|e| e.to_string())
        .and_then(|o| cli::mcp_endpoint(&o, &session(&r, Secret::new("")), doc, site))
        .map_err(RobotError::usage)?;
    let supplier = || oauth_access(c, &r, &mut Vec::new()).map_err(|e| e.message);
    let dir = crate::relay::cmd::token_dir(c);
    crate::relay::cmd::run_serve(dir, a, endpoint, &supplier, true).map_err(
        |(code, m)| match code {
            cli::USAGE => RobotError::usage(m),
            cli::CREDENTIALS => {
                RobotError::new("auth", code, m, "check the OAuth state and token file")
            }
            _ => RobotError::transport(m, false),
        },
    )?;
    Ok(json!({"ok": true, "data": {"stopped": true}, "meta": {"operation": "mcp.serve"}}))
}

/// Entry point for an invocation with `--robot-mode`.
pub(crate) fn run(cli: Cli, c: &mut Ctx) -> Code {
    let mut secrets = Vec::new();
    let r = run_inner(cli, c, &mut secrets);
    finish(c, r, &secrets)
}
