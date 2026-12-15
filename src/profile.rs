//! Non-secret profile metadata (origin, default doc). API keys are never stored here.

use crate::transport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// How a profile authenticates. Fixed per profile; never inferred or switched silently.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    #[default]
    ApiKey,
    Oauth,
}

impl AuthMode {
    fn is_default(&self) -> bool {
        *self == AuthMode::ApiKey
    }
}

/// Non-secret settings of a manually preconfigured OAuth client.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthConfig {
    pub client_id: String,
    /// Exact loopback callback, e.g. `http://127.0.0.1:8765/callback`.
    pub redirect_uri: String,
    /// Space-separated scopes requested at login.
    pub scope: String,
    /// Explicit opt-in: also request `offline_access` (with `prompt=consent`) and keep the
    /// refresh token in the OS credential store.
    #[serde(default, skip_serializing_if = "is_false")]
    pub offline_access: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    /// Bare origin, e.g. `https://docs.getgrist.com`.
    pub base_url: String,
    /// Default document id used by `api call` when `--doc` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// Absent in the file means `api-key`, so profiles written before OAuth keep working.
    #[serde(default, skip_serializing_if = "AuthMode::is_default")]
    pub auth: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthConfig>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid profile name `{name}`: use 1-64 of A-Z a-z 0-9 . _ -"
        ))
    }
}

pub fn validate_doc(doc: &str) -> Result<(), String> {
    if doc.is_empty() || doc.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Err("invalid doc id".into())
    } else {
        Ok(())
    }
}

/// Validate a profile origin: bare origin, https or loopback http. Returns normalized form.
pub fn normalize_origin(s: &str) -> Result<String, String> {
    let u = transport::parse_origin(s).map_err(|e| e.to_string())?;
    if u.scheme() != "https" && !transport::is_loopback(&u) {
        return Err("base URL must be https (plain http only for loopback)".into());
    }
    Ok(u.origin().ascii_serialization())
}

/// `$GRIST_CONFIG_DIR`, else `$XDG_CONFIG_HOME/grist-cli`, else `$HOME/.config/grist-cli`.
pub fn config_path(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let dir = if let Some(d) = get("GRIST_CONFIG_DIR") {
        PathBuf::from(d)
    } else if let Some(x) = get("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(x).join("grist-cli")
    } else if let Some(h) = get("HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(h).join(".config").join("grist-cli")
    } else {
        return Err("cannot locate config dir; set GRIST_CONFIG_DIR".into());
    };
    Ok(dir.join("profiles.json"))
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| format!("corrupt profile file {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap()).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }
}
