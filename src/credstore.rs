//! Secret storage. Keys live only in the OS credential store; there is no file fallback.

use std::collections::HashMap;
use std::sync::Mutex;

/// An API key. `Debug`/`Display` never reveal it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    /// Replace every occurrence of the secret in `text`.
    pub fn redact(&self, text: &str) -> String {
        if self.0.is_empty() {
            text.to_string()
        } else {
            text.replace(&self.0, "[REDACTED]")
        }
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// What a stored secret is. Each kind has its own keyring account, so an API key, an OAuth
/// token and an OAuth client secret for the same origin and profile never alias each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    ApiKey,
    OAuthToken,
    OAuthClient,
    /// Refresh token (JSON blob bound to issuer and client id). Present only after an
    /// explicit `--offline-access` opt-in.
    OAuthRefresh,
}

pub trait CredentialStore {
    // Every credential is bound to a normalized `origin` AND a `profile` name (and a `kind`),
    // so a secret can never be read for a different server than the one it was saved for.
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String>;
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String>;
    /// Returns whether a credential existed.
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String>;

    fn set(&self, origin: &str, profile: &str, key: &Secret) -> Result<(), String> {
        self.put(Kind::ApiKey, origin, profile, key)
    }
    fn get(&self, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        self.fetch(Kind::ApiKey, origin, profile)
    }
    fn delete(&self, origin: &str, profile: &str) -> Result<bool, String> {
        self.remove(Kind::ApiKey, origin, profile)
    }
}

const SERVICE: &str = "grist-cli";

/// Native OS store (Secret Service / Keychain / Credential Manager). Errors if unavailable.
pub struct OsStore;

/// Account name of a bound credential. The `v2` scheme differs from the old unbound
/// `profile:NAME` entries, which are therefore never found or used. API-key accounts keep
/// their `v2|origin|profile` shape; OAuth kinds add a fixed `oauth` / `oauth-client` segment
/// that no origin (always `http...`) can equal.
fn account(kind: Kind, origin: &str, profile: &str) -> String {
    match kind {
        Kind::ApiKey => format!("v2|{origin}|{profile}"),
        Kind::OAuthToken => format!("v2|oauth|{origin}|{profile}"),
        Kind::OAuthClient => format!("v2|oauth-client|{origin}|{profile}"),
        Kind::OAuthRefresh => format!("v2|oauth-refresh|{origin}|{profile}"),
    }
}

fn entry(kind: Kind, origin: &str, profile: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &account(kind, origin, profile))
        .map_err(|e| format!("OS credential store unavailable: {e}"))
}

impl CredentialStore for OsStore {
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String> {
        entry(kind, origin, profile)?
            .set_password(secret.expose())
            .map_err(|e| format!("OS credential store: cannot save secret: {e}"))
    }
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        match entry(kind, origin, profile)?.get_password() {
            Ok(p) => Ok(Some(Secret::new(p))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("OS credential store: cannot read secret: {e}")),
        }
    }
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String> {
        match entry(kind, origin, profile)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!("OS credential store: cannot delete secret: {e}")),
        }
    }
}

/// In-memory store for tests and mocks. Never persisted.
#[derive(Default)]
pub struct MemStore(Mutex<HashMap<String, Secret>>);

impl MemStore {
    /// Number of stored secrets of every kind (tests).
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl CredentialStore for MemStore {
    fn put(&self, kind: Kind, origin: &str, profile: &str, secret: &Secret) -> Result<(), String> {
        let k = account(kind, origin, profile);
        self.0.lock().unwrap().insert(k, secret.clone());
        Ok(())
    }
    fn fetch(&self, kind: Kind, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&account(kind, origin, profile))
            .cloned())
    }
    fn remove(&self, kind: Kind, origin: &str, profile: &str) -> Result<bool, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(&account(kind, origin, profile))
            .is_some())
    }
}
