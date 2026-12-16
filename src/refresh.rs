//! Access-token supply for OAuth profiles: use the stored token, or renew it with the stored
//! refresh token shortly before it expires. Called before a request is sent, never after a
//! failure, so no (possibly mutating) request is ever replayed.
//!
//! Concurrency: refresh tokens may rotate (single use), so renewals are serialized per
//! origin+profile with an exclusive file lock; a process that waited re-reads the keyring and
//! uses the token the winner stored. If the lock is not obtained in time the call fails clearly.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::oauth::{self, RefreshBlob, RefreshError, TokenBlob};
use crate::profile::OAuthConfig;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Renew when the access token has less than this many seconds left.
pub const SKEW_SECS: u64 = 60;
const LOCK_WAIT: Duration = Duration::from_secs(30);

pub struct Refresher<'a> {
    pub store: &'a dyn CredentialStore,
    pub origin: String,
    pub name: String,
    pub cfg: OAuthConfig,
    /// Directory holding the lock file (the profile config dir; no secrets are written there).
    pub lock_dir: PathBuf,
}

fn needs_refresh(t: &TokenBlob) -> bool {
    t.expires_at
        .is_some_and(|e| oauth::now().saturating_add(SKEW_SECS) >= e)
}

impl Refresher<'_> {
    fn relogin(&self) -> String {
        format!("run `grist --profile {} auth login`", self.name)
    }

    fn load_token(&self) -> Result<TokenBlob, String> {
        let t: TokenBlob = self
            .store
            .fetch(Kind::OAuthToken, &self.origin, &self.name)?
            .map(|s| {
                serde_json::from_str(s.expose()).map_err(|_| {
                    format!(
                        "stored OAuth token for `{}` is unreadable; {}",
                        self.name,
                        self.relogin()
                    )
                })
            })
            .transpose()?
            .ok_or_else(|| {
                format!(
                    "profile `{}` has no OAuth token for {}; {}",
                    self.name,
                    self.origin,
                    self.relogin()
                )
            })?;
        if t.issuer.trim_end_matches('/') != self.origin {
            return Err(format!(
                "stored token for `{}` was issued by another issuer; {}",
                self.name,
                self.relogin()
            ));
        }
        Ok(t)
    }

    fn load_refresh(&self) -> Result<Option<(Secret, RefreshBlob)>, String> {
        let Some(s) = self
            .store
            .fetch(Kind::OAuthRefresh, &self.origin, &self.name)?
        else {
            return Ok(None);
        };
        let b: RefreshBlob = serde_json::from_str(s.expose()).map_err(|_| {
            format!(
                "stored refresh token for `{}` is unreadable; {}",
                self.name,
                self.relogin()
            )
        })?;
        Ok(Some((Secret::new(b.refresh_token.clone()), b)))
    }

    /// A valid access token, renewed first if it is (nearly) expired and a refresh token exists.
    pub fn access_token(&self) -> Result<Secret, String> {
        let t = self.load_token()?;
        if !needs_refresh(&t) {
            return Ok(Secret::new(t.access_token));
        }
        if self.load_refresh()?.is_none() {
            return if t.expired(oauth::now()) {
                Err(format!(
                    "OAuth access token for `{}` expired and no refresh token is stored (create the profile with --offline-access); {}",
                    self.name,
                    self.relogin()
                ))
            } else {
                Ok(Secret::new(t.access_token))
            };
        }
        let _lock = self.lock()?;
        // Another process may have renewed while we waited.
        let t = self.load_token()?;
        if !needs_refresh(&t) {
            return Ok(Secret::new(t.access_token));
        }
        match self.renew() {
            Ok(fresh) => Ok(fresh),
            // A transient failure must not break a token that is still valid.
            Err(RenewError::Transient(_)) if !t.expired(oauth::now()) => {
                Ok(Secret::new(t.access_token))
            }
            Err(RenewError::Transient(m) | RenewError::Fatal(m)) => Err(m),
        }
    }

    fn lock(&self) -> Result<std::fs::File, String> {
        let fail = |e: &dyn std::fmt::Display| format!("cannot lock token refresh: {e}");
        std::fs::create_dir_all(&self.lock_dir).map_err(|e| fail(&e))?;
        let id = hex(&Sha256::digest(
            format!("{}|{}", self.origin, self.name).as_bytes(),
        ));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.lock_dir.join(format!("oauth-{}.lock", &id[..24])))
            .map_err(|e| fail(&e))?;
        lock_exclusive(&f, &self.name)?;
        Ok(f)
    }

    fn renew(&self) -> Result<Secret, RenewError> {
        use RenewError::{Fatal, Transient};
        let Some((rt, blob)) = self.load_refresh().map_err(Fatal)? else {
            return Err(Fatal(format!(
                "no refresh token stored; {}",
                self.relogin()
            )));
        };
        // The refresh token goes only to the issuer and client it was issued for.
        if blob.issuer.trim_end_matches('/') != self.origin || blob.client_id != self.cfg.client_id
        {
            return Err(Fatal(format!(
                "stored refresh token does not match the profile's issuer/client; {}",
                self.relogin()
            )));
        }
        let client_secret = self
            .store
            .fetch(Kind::OAuthClient, &self.origin, &self.name)
            .map_err(Fatal)?;
        let ep =
            oauth::discover(&self.origin).map_err(|m| Transient(format!("token refresh: {m}")))?;
        match oauth::refresh(&ep, &self.cfg, client_secret.as_ref(), &rt) {
            Ok(tokens) => {
                // Persist the rotated refresh token first: if saving the access token then
                // fails, the next call just refreshes again with the new one.
                if let Some(new_rt) = &tokens.refresh {
                    let b = RefreshBlob {
                        refresh_token: new_rt.expose().to_string(),
                        issuer: ep.issuer.clone(),
                        client_id: self.cfg.client_id.clone(),
                    };
                    let json = serde_json::to_string(&b).map_err(|e| Fatal(e.to_string()))?;
                    self.store
                        .put(
                            Kind::OAuthRefresh,
                            &self.origin,
                            &self.name,
                            &Secret::new(json),
                        )
                        .map_err(|e| {
                            Fatal(format!(
                                "{e}; the old refresh token may now be spent; {}",
                                self.relogin()
                            ))
                        })?;
                }
                let json =
                    serde_json::to_string(&tokens.access).map_err(|e| Fatal(e.to_string()))?;
                self.store
                    .put(
                        Kind::OAuthToken,
                        &self.origin,
                        &self.name,
                        &Secret::new(json),
                    )
                    .map_err(Fatal)?;
                Ok(Secret::new(tokens.access.access_token))
            }
            Err(RefreshError::InvalidGrant) => {
                // Dead grant: drop all local token material so state shows `missing`.
                let _ = self
                    .store
                    .remove(Kind::OAuthRefresh, &self.origin, &self.name);
                let _ = self
                    .store
                    .remove(Kind::OAuthToken, &self.origin, &self.name);
                Err(Fatal(format!(
                    "refresh token rejected (invalid_grant); {}",
                    self.relogin()
                )))
            }
            Err(RefreshError::Other(m)) => {
                // Server text is already reduced to a short code; still scrub known secrets.
                let m = client_secret
                    .iter()
                    .fold(rt.redact(&m), |m, s| s.redact(&m));
                Err(Transient(m))
            }
        }
    }
}

/// Take the exclusive advisory lock on `f`, waiting up to 30 s.
pub fn lock_exclusive(f: &std::fs::File, who: &str) -> Result<(), String> {
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "another grist process is refreshing the token for `{who}`; retry shortly"
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("cannot lock token refresh: {e}"))
            }
        }
    }
}

enum RenewError {
    Transient(String),
    Fatal(String),
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
