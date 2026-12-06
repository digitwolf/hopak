//! In-memory web sessions, CSRF protection, login brute-force rate limiting, and the zeroized
//! [`AuthorityVault`] for session-cached authority key unlocking.
//!
//! All locks are `std::sync::Mutex` guarding plain in-memory state and are never held across
//! `.await` points.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use hopak_trust::AuthoritySecretKey;
use zeroize::Zeroizing;

use crate::backend::AuthorityStatus;
use crate::error::{BackendError, WebError};
use crate::perms::PermissionSet;

/// Default web login session idle timeout (30 minutes).
pub const DEFAULT_SESSION_IDLE: Duration = Duration::from_mins(30);

/// Maximum lifetime of a single web login session regardless of activity (8 hours).
pub const DEFAULT_SESSION_MAX_AGE: Duration = Duration::from_hours(8);

/// Default idle timeout before the cached authority key is wiped from memory (15 minutes).
pub const DEFAULT_AUTHORITY_IDLE: Duration = Duration::from_mins(15);

/// Maximum concurrent active web sessions held in memory (prevents memory exhaustion).
const MAX_SESSIONS: usize = 64;

/// Maximum tracked rate-limit buckets (prevents memory exhaustion under source-IP spraying).
const MAX_RATE_BUCKETS: usize = 512;

/// Maximum failed login attempts within [`RATE_WINDOW`] before lockout.
const MAX_LOGIN_FAILURES: u32 = 5;

/// Sliding window for login failure counting and lockout duration (60 seconds).
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Active browser session record.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Authenticated username.
    pub username: String,
    /// Permissions granted to this user.
    pub permissions: PermissionSet,
    /// Session-bound CSRF token required on mutating web requests.
    pub csrf_token: String,
    created_at: Instant,
    last_seen: Instant,
}

/// Bounded in-memory manager for router-style browser login sessions.
#[derive(Debug)]
pub struct SessionManager {
    idle_timeout: Duration,
    max_age: Duration,
    sessions: Mutex<BTreeMap<String, SessionInfo>>,
}

impl SessionManager {
    /// Creates a new session manager with custom timeouts.
    pub const fn new(idle_timeout: Duration, max_age: Duration) -> Self {
        Self {
            idle_timeout,
            max_age,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Issues a fresh random session ID and CSRF token for `username`.
    pub fn create(
        &self,
        username: String,
        permissions: PermissionSet,
        now: Instant,
    ) -> Result<(Zeroizing<String>, String), WebError> {
        let session_id = random_token()?;
        let csrf_token = random_token()?.to_string();
        let mut guard = self.sessions.lock().map_err(|_err| WebError::Crypto {
            what: "locking session store",
        })?;
        self.prune_locked(&mut guard, now);
        if guard.len() >= MAX_SESSIONS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            session_id.to_string(),
            SessionInfo {
                username,
                permissions,
                csrf_token: csrf_token.clone(),
                created_at: now,
                last_seen: now,
            },
        );
        Ok((session_id, csrf_token))
    }

    /// Validates a session cookie token, refreshes `last_seen`, and returns the session info.
    pub fn validate(&self, token: &str, now: Instant) -> Option<SessionInfo> {
        let mut guard = self.sessions.lock().ok()?;
        let expired = guard.get(token).is_some_and(|s| self.is_expired(s, now));
        if expired {
            guard.remove(token);
            return None;
        }
        let session = guard.get_mut(token)?;
        session.last_seen = now;
        Some(session.clone())
    }

    /// Updates cached permissions or revokes sessions for a user after admin modification.
    pub fn invalidate_user(&self, username: &str) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|_, info| info.username != username);
        }
    }

    /// Removes one session on logout.
    pub fn revoke(&self, token: &str) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.remove(token);
        }
    }

    fn is_expired(&self, info: &SessionInfo, now: Instant) -> bool {
        now.saturating_duration_since(info.last_seen) >= self.idle_timeout
            || now.saturating_duration_since(info.created_at) >= self.max_age
    }

    fn prune_locked(&self, map: &mut BTreeMap<String, SessionInfo>, now: Instant) {
        map.retain(|_, info| !self.is_expired(info, now));
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_IDLE, DEFAULT_SESSION_MAX_AGE)
    }
}

#[derive(Debug, Clone, Copy)]
struct FailureBucket {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// Sliding-window rate limiter protecting `/api/v1/auth/login` against password brute-forcing.
#[derive(Debug, Default)]
pub struct LoginRateLimiter {
    buckets: Mutex<BTreeMap<String, FailureBucket>>,
}

impl LoginRateLimiter {
    /// Creates an empty rate limiter.
    pub const fn new() -> Self {
        Self {
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    /// Checks whether `key` is currently locked out.
    pub fn check(&self, key: &str, now: Instant) -> Result<(), WebError> {
        let Ok(mut guard) = self.buckets.lock() else {
            return Ok(());
        };
        if let Some(bucket) = guard.get(key)
            && let Some(until) = bucket.locked_until
        {
            if until > now {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Err(WebError::RateLimited {
                    retry_after_secs: remaining,
                });
            }
            guard.remove(key);
        }
        Ok(())
    }

    /// Records a failed login attempt for `key`.
    pub fn record_failure(&self, key: &str, now: Instant) {
        let Ok(mut guard) = self.buckets.lock() else {
            return;
        };
        if guard.len() >= MAX_RATE_BUCKETS {
            guard.retain(|_, b| {
                b.locked_until.is_some_and(|u| u > now)
                    || now.saturating_duration_since(b.window_start) < RATE_WINDOW
            });
            if guard.len() >= MAX_RATE_BUCKETS
                && let Some(first) = guard.keys().next().cloned()
            {
                guard.remove(&first);
            }
        }
        let entry = guard.entry(key.to_owned()).or_insert(FailureBucket {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.saturating_duration_since(entry.window_start) >= RATE_WINDOW {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= MAX_LOGIN_FAILURES {
            entry.locked_until = Some(now + RATE_WINDOW);
        }
    }

    /// Clears failure history after a successful login.
    pub fn record_success(&self, key: &str) {
        if let Ok(mut guard) = self.buckets.lock() {
            guard.remove(key);
        }
    }
}

struct UnlockedAuthority {
    key: AuthoritySecretKey,
    last_used: Instant,
}

/// Zeroized in-memory cache for the unsealed Hopak authority signing key.
///
/// The authority key is loaded only when an authenticated administrator unlocks it with its
/// passphrase and is automatically wiped from memory after `idle_timeout` of inactivity or on
/// explicit lock / server drop (`AuthoritySecretKey` implements `ZeroizeOnDrop`).
pub struct AuthorityVault {
    idle_timeout: Duration,
    state: Mutex<Option<UnlockedAuthority>>,
}

impl std::fmt::Debug for AuthorityVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityVault")
            .field("idle_timeout_secs", &self.idle_timeout.as_secs())
            .finish_non_exhaustive()
    }
}

impl AuthorityVault {
    /// Creates a new locked vault with the given idle timeout.
    pub const fn new(idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            state: Mutex::new(None),
        }
    }

    /// Installs an unsealed authority key into the vault, refreshing the idle timer.
    pub fn unlock(&self, key: AuthoritySecretKey, now: Instant) -> AuthorityStatus {
        let fingerprint = short_key_id(&key);
        if let Ok(mut guard) = self.state.lock() {
            *guard = Some(UnlockedAuthority { key, last_used: now });
        }
        AuthorityStatus {
            unlocked: true,
            remaining_secs: self.idle_timeout.as_secs(),
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: Some(fingerprint),
        }
    }

    /// Immediately locks the vault, dropping and zeroizing any cached authority key.
    pub fn lock(&self, pub_fingerprint: Option<String>) -> AuthorityStatus {
        if let Ok(mut guard) = self.state.lock() {
            *guard = None;
        }
        AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: pub_fingerprint,
        }
    }

    /// Reports current lock status, automatically wiping an expired key.
    pub fn status(&self, pub_fingerprint: Option<String>, now: Instant) -> AuthorityStatus {
        let Ok(mut guard) = self.state.lock() else {
            return AuthorityStatus {
                unlocked: false,
                remaining_secs: 0,
                idle_timeout_secs: self.idle_timeout.as_secs(),
                key_fingerprint: pub_fingerprint,
            };
        };
        if let Some(entry) = guard.as_ref() {
            let elapsed = now.saturating_duration_since(entry.last_used);
            if elapsed >= self.idle_timeout {
                *guard = None;
            } else {
                let remaining = self.idle_timeout.saturating_sub(elapsed).as_secs();
                let fp = short_key_id(&entry.key);
                return AuthorityStatus {
                    unlocked: true,
                    remaining_secs: remaining,
                    idle_timeout_secs: self.idle_timeout.as_secs(),
                    key_fingerprint: Some(fp),
                };
            }
        }
        AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: pub_fingerprint,
        }
    }

    /// Borrows the cached authority key synchronously for a signing operation, refreshing the idle
    /// timer. Returns [`BackendError::AuthorityLocked`] if locked or expired.
    pub fn with_key<R>(
        &self,
        now: Instant,
        op: impl FnOnce(&AuthoritySecretKey) -> R,
    ) -> Result<R, BackendError> {
        let mut guard = self.state.lock().map_err(|_err| BackendError::Internal {
            message: "authority vault lock poisoned".to_owned(),
        })?;
        let Some(entry) = guard.as_mut() else {
            return Err(BackendError::AuthorityLocked);
        };
        if now.saturating_duration_since(entry.last_used) >= self.idle_timeout {
            *guard = None;
            return Err(BackendError::AuthorityLocked);
        }
        entry.last_used = now;
        Ok(op(&entry.key))
    }
}

impl Default for AuthorityVault {
    fn default() -> Self {
        Self::new(DEFAULT_AUTHORITY_IDLE)
    }
}

fn short_key_id(key: &AuthoritySecretKey) -> String {
    key.public_key().key_id().to_string()
}

fn random_token() -> Result<Zeroizing<String>, WebError> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_err| WebError::Crypto {
        what: "generating session token",
    })?;
    Ok(Zeroizing::new(B64_URL.encode(bytes.as_slice())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_expires_after_idle_or_logout() {
        let mgr = SessionManager::new(Duration::from_secs(60), Duration::from_secs(300));
        let t0 = Instant::now();
        let (sid, csrf) = mgr.create("admin".to_owned(), PermissionSet::FULL, t0).unwrap();
        assert_ne!(csrf, "");

        let valid = mgr.validate(&sid, t0 + Duration::from_secs(30)).unwrap();
        assert_eq!(valid.username, "admin");

        // Expired after idle window past last_seen (t0 + 30 + 60 = t0 + 90).
        assert!(mgr.validate(&sid, t0 + Duration::from_secs(91)).is_none());
    }

    #[test]
    fn rate_limiter_locks_after_five_failures() {
        let rl = LoginRateLimiter::new();
        let t0 = Instant::now();
        for _ in 0..4 {
            rl.record_failure("192.0.2.5:admin", t0);
            rl.check("192.0.2.5:admin", t0).unwrap();
        }
        rl.record_failure("192.0.2.5:admin", t0);
        assert!(matches!(
            rl.check("192.0.2.5:admin", t0),
            Err(WebError::RateLimited { .. })
        ));
        // Unlocks after RATE_WINDOW.
        rl.check("192.0.2.5:admin", t0 + RATE_WINDOW + Duration::from_secs(1))
            .unwrap();
    }

    #[test]
    fn authority_vault_auto_locks_after_idle_timeout() {
        let vault = AuthorityVault::new(Duration::from_secs(120));
        let t0 = Instant::now();
        assert!(!vault.status(None, t0).unlocked);
        assert!(matches!(
            vault.with_key(t0, |_| ()),
            Err(BackendError::AuthorityLocked)
        ));

        let key = AuthoritySecretKey::from_bytes(&[7_u8; 32]);
        let st = vault.unlock(key, t0);
        assert!(st.unlocked);
        assert_eq!(st.remaining_secs, 120);

        let id = vault
            .with_key(t0 + Duration::from_secs(60), |k| k.public_key().key_id())
            .unwrap();
        assert_ne!(id.to_string(), "");

        // 121s after last_used (t0 + 60) -> auto-locked and wiped.
        assert!(!vault.status(None, t0 + Duration::from_secs(181)).unlocked);
        assert!(matches!(
            vault.with_key(t0 + Duration::from_secs(181), |_| ()),
            Err(BackendError::AuthorityLocked)
        ));
    }
}
