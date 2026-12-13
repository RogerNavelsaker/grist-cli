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

pub trait CredentialStore {
    // Every credential is bound to a normalized `origin` AND a `profile` name, so a key can
    // never be read for a different server than the one it was saved for.
    fn set(&self, origin: &str, profile: &str, key: &Secret) -> Result<(), String>;
    fn get(&self, origin: &str, profile: &str) -> Result<Option<Secret>, String>;
    /// Returns whether a credential existed.
    fn delete(&self, origin: &str, profile: &str) -> Result<bool, String>;
}

const SERVICE: &str = "grist-cli";

/// Native OS store (Secret Service / Keychain / Credential Manager). Errors if unavailable.
pub struct OsStore;

/// Account name of a bound credential. The `v2` scheme differs from the old unbound
/// `profile:NAME` entries, which are therefore never found or used.
fn account(origin: &str, profile: &str) -> String {
    format!("v2|{origin}|{profile}")
}

fn entry(origin: &str, profile: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &account(origin, profile))
        .map_err(|e| format!("OS credential store unavailable: {e}"))
}

impl CredentialStore for OsStore {
    fn set(&self, origin: &str, profile: &str, key: &Secret) -> Result<(), String> {
        entry(origin, profile)?
            .set_password(key.expose())
            .map_err(|e| format!("OS credential store: cannot save key: {e}"))
    }
    fn get(&self, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        match entry(origin, profile)?.get_password() {
            Ok(p) => Ok(Some(Secret::new(p))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("OS credential store: cannot read key: {e}")),
        }
    }
    fn delete(&self, origin: &str, profile: &str) -> Result<bool, String> {
        match entry(origin, profile)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!("OS credential store: cannot delete key: {e}")),
        }
    }
}

/// In-memory store for tests and mocks. Never persisted.
#[derive(Default)]
pub struct MemStore(Mutex<HashMap<String, Secret>>);

impl CredentialStore for MemStore {
    fn set(&self, origin: &str, profile: &str, key: &Secret) -> Result<(), String> {
        let k = account(origin, profile);
        self.0.lock().unwrap().insert(k, key.clone());
        Ok(())
    }
    fn get(&self, origin: &str, profile: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&account(origin, profile))
            .cloned())
    }
    fn delete(&self, origin: &str, profile: &str) -> Result<bool, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(&account(origin, profile))
            .is_some())
    }
}
