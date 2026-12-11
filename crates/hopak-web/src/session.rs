//! In-memory web sessions, CSRF protection, login and authority-unlock brute-force rate limiting,
//! and the zeroized principal-scoped [`AuthorityVault`] for session-cached authority key unlocking.
//!
//! All locks are `std::sync::Mutex` guarding plain in-memory state and are never held across
//! `.await` points.

use std::collections::BTreeMap;
#[cfg(test)]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use hopak_trust::AuthoritySecretKey;
use zeroize::Zeroizing;

use crate::backend::AuthorityStatus;
use crate::error::{BackendError, RateLimitKind, WebError};
use crate::perms::{PermissionSet, VaultScope};

/// Default web login session idle timeout (30 minutes).
pub const DEFAULT_SESSION_IDLE: Duration = Duration::from_mins(30);

/// Maximum lifetime of a single web login session regardless of activity (8 hours).
pub const DEFAULT_SESSION_MAX_AGE: Duration = Duration::from_hours(8);

/// Default idle timeout before a cached authority key is wiped from memory (15 minutes).
pub const DEFAULT_AUTHORITY_IDLE: Duration = Duration::from_mins(15);

/// Maximum concurrent Argon2id derivations allowed across `/auth/login` and `/authority/unlock`
/// (2 permits prevents OOM under `2 GiB` RFC 9106 authority unseal or `64 MiB` login bursts).
pub const MAX_CONCURRENT_ARGON2: usize = 2;

/// Maximum concurrent active web sessions held in memory (prevents memory exhaustion).
const MAX_SESSIONS: usize = 64;

/// Maximum concurrent principal-scoped unlocked authority keys held in memory.
const MAX_VAULT_ENTRIES: usize = 16;

/// Maximum tracked rate-limit buckets per dimension (prevents memory exhaustion under IP/user
/// spraying while keeping eviction O(N) over a tiny map).
const MAX_RATE_BUCKETS: usize = 512;

/// Maximum failed login attempts within [`RATE_WINDOW`] before lockout.
const MAX_LOGIN_FAILURES: u32 = 5;

/// Sliding window for login failure counting and lockout duration (60 seconds).
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Base exponential backoff for failed `/authority/unlock` attempts (2 seconds, doubling up to
/// [`VAULT_BACKOFF_MAX`]).
const VAULT_BACKOFF_BASE_SECS: u64 = 2;

/// Maximum exponential backoff delay for repeated failed `/authority/unlock` attempts (5 minutes).
const VAULT_BACKOFF_MAX_SECS: u64 = 300;

/// Quiet window after which failed `/authority/unlock` streak resets (15 minutes).
const VAULT_BACKOFF_RESET_WINDOW: Duration = Duration::from_mins(15);

/// Active browser session record.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Non-secret opaque session identifier (distinct from the bearer cookie) used to scope
    /// per-session [`AuthorityVault`] entries.
    pub session_id: String,
    /// Authenticated username.
    pub username: String,
    /// Permissions granted to this user.
    pub permissions: PermissionSet,
    /// Session-bound CSRF token required on mutating web requests.
    pub csrf_token: String,
    /// Snapshot of `web_users.updated_at` at login time so out-of-process CLI changes invalidate
    /// stale cookies.
    pub user_updated_at: u64,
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

    /// Issues a fresh random session cookie token, opaque session ID, and CSRF token for
    /// `username`.
    pub fn create(
        &self,
        username: String,
        permissions: PermissionSet,
        now: Instant,
    ) -> Result<(Zeroizing<String>, SessionInfo), WebError> {
        let (cookie, info, _evicted) = self.create_evicting(username, permissions, 0, now)?;
        Ok((cookie, info))
    }

    /// Issues a fresh session bound to `user_updated_at`, returning any expired or LRU-evicted
    /// `session_id`s so callers can immediately lock their [`AuthorityVault`] scopes.
    pub fn create_evicting(
        &self,
        username: String,
        permissions: PermissionSet,
        user_updated_at: u64,
        now: Instant,
    ) -> Result<(Zeroizing<String>, SessionInfo, Vec<String>), WebError> {
        let cookie_token = random_token()?;
        let session_id = random_session_id()?;
        let csrf_token = random_token()?.to_string();
        let mut guard = self.sessions.lock().map_err(|_err| WebError::Crypto {
            what: "locking session store",
        })?;
        let mut evicted_ids = self.prune_locked(&mut guard, now);
        if guard.len() >= MAX_SESSIONS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
            && let Some(removed) = guard.remove(&oldest_key)
        {
            evicted_ids.push(removed.session_id);
        }
        let info = SessionInfo {
            session_id,
            username,
            permissions,
            csrf_token,
            user_updated_at,
            created_at: now,
            last_seen: now,
        };
        guard.insert(cookie_token.to_string(), info.clone());
        Ok((cookie_token, info, evicted_ids))
    }

    /// Validates a session cookie token, refreshes `last_seen`, and returns the session info.
    pub fn validate(&self, token: &str, now: Instant) -> Option<SessionInfo> {
        self.validate_evicting(token, now).0
    }

    /// Validates `token` at `now`, returning `(Some(info), None)` when valid or
    /// `(None, Some(expired_session_id))` when an expired session was removed so its vault scope
    /// can be locked.
    pub fn validate_evicting(&self, token: &str, now: Instant) -> (Option<SessionInfo>, Option<String>) {
        let Ok(mut guard) = self.sessions.lock() else {
            return (None, None);
        };
        let expired = guard.get(token).is_some_and(|s| self.is_expired(s, now));
        if expired {
            let removed_sid = guard.remove(token).map(|info| info.session_id);
            return (None, removed_sid);
        }
        let Some(session) = guard.get_mut(token) else {
            return (None, None);
        };
        session.last_seen = now;
        (Some(session.clone()), None)
    }

    /// Revokes all sessions for `username` after admin modification and returns their opaque
    /// `session_id`s so callers can lock any associated [`AuthorityVault`] entries.
    pub fn invalidate_user(&self, username: &str) -> Vec<String> {
        let Ok(mut guard) = self.sessions.lock() else {
            return Vec::new();
        };
        let removed_ids: Vec<String> = guard
            .values()
            .filter(|info| info.username == username)
            .map(|info| info.session_id.clone())
            .collect();
        guard.retain(|_, info| info.username != username);
        removed_ids
    }

    /// Removes one session on logout and returns its opaque `session_id` if present.
    pub fn revoke(&self, token: &str) -> Option<String> {
        self.revoke_session(token).map(|info| info.session_id)
    }

    /// Removes one session (whether active or expired) and returns its full [`SessionInfo`].
    pub fn revoke_session(&self, token: &str) -> Option<SessionInfo> {
        let mut guard = self.sessions.lock().ok()?;
        guard.remove(token)
    }

    fn is_expired(&self, info: &SessionInfo, now: Instant) -> bool {
        now.saturating_duration_since(info.last_seen) >= self.idle_timeout
            || now.saturating_duration_since(info.created_at) >= self.max_age
    }

    fn prune_locked(&self, map: &mut BTreeMap<String, SessionInfo>, now: Instant) -> Vec<String> {
        let mut expired_ids = Vec::new();
        map.retain(|_, info| {
            if self.is_expired(info, now) {
                expired_ids.push(info.session_id.clone());
                false
            } else {
                true
            }
        });
        expired_ids
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_IDLE, DEFAULT_SESSION_MAX_AGE)
    }
}

/// Normalized source-IP bucket key: exact `/32` for IPv4 (including IPv4-mapped IPv6) and `/64`
/// prefix for IPv6 so attackers cannot rotate interface IDs within a single `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpRateKey {
    /// IPv4 `/32` address.
    V4(Ipv4Addr),
    /// IPv6 `/64` network prefix (lower 64 bits masked to zero).
    V6Prefix64([u16; 4]),
    /// Fallback when no TCP peer address is present (e.g., direct router unit tests).
    Local,
}

impl IpRateKey {
    /// Canonicalizes an optional peer [`IpAddr`] into a rate-limit bucket key.
    pub const fn from_ip(ip: Option<IpAddr>) -> Self {
        match ip {
            None => Self::Local,
            Some(IpAddr::V4(v4)) => Self::V4(v4),
            Some(IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    Self::V4(mapped)
                } else {
                    let segs = v6.segments();
                    Self::V6Prefix64([segs[0], segs[1], segs[2], segs[3]])
                }
            }
        }
    }

    /// Reconstructs the masked [`Ipv6Addr`] for display/diagnostics when needed.
    #[cfg(test)]
    pub const fn as_v6_prefix(self) -> Option<Ipv6Addr> {
        match self {
            Self::V6Prefix64([a, b, c, d]) => Some(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0)),
            Self::V4(_) | Self::Local => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FailureBucket {
    failures: u32,
    window_start: Instant,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

/// Sliding-window rate limiter protecting `/api/v1/auth/login` against password brute-forcing.
///
/// Tracks two independent bounded maps:
/// 1. Source IP (`/32` IPv4, `/64` IPv6) — prevents spraying usernames from one host.
/// 2. Per-username — prevents distributed brute-forcing against a single account.
///
/// Both maps evict the oldest/LRU unlocked entry when full (never lexicographic `keys().next()`),
/// so an attacker cannot purge an actively locked bucket by sending lexicographically larger keys.
#[derive(Debug, Default)]
pub struct LoginRateLimiter {
    state: Mutex<LoginRateState>,
}

#[derive(Debug, Default)]
struct LoginRateState {
    ip_buckets: BTreeMap<IpRateKey, FailureBucket>,
    user_buckets: BTreeMap<String, FailureBucket>,
}

impl LoginRateLimiter {
    /// Creates an empty login rate limiter.
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(LoginRateState {
                ip_buckets: BTreeMap::new(),
                user_buckets: BTreeMap::new(),
            }),
        }
    }

    /// Checks whether either the normalized source IP or the target username is currently locked
    /// out.
    pub fn check_login(
        &self,
        remote_ip: Option<IpAddr>,
        username: &str,
        now: Instant,
    ) -> Result<(), WebError> {
        let Ok(mut guard) = self.state.lock() else {
            return Ok(());
        };
        let ip_key = IpRateKey::from_ip(remote_ip);
        check_bucket(&mut guard.ip_buckets, &ip_key, now)?;
        let user_key = normalize_user_key(username);
        if !user_key.is_empty() {
            check_bucket(&mut guard.user_buckets, &user_key, now)?;
        }
        Ok(())
    }

    /// Records a failed login attempt for both the source IP bucket and the per-username bucket.
    pub fn record_login_failure(&self, remote_ip: Option<IpAddr>, username: &str, now: Instant) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let ip_key = IpRateKey::from_ip(remote_ip);
        record_bucket_failure(&mut guard.ip_buckets, ip_key, now);
        let user_key = normalize_user_key(username);
        if !user_key.is_empty() {
            record_bucket_failure(&mut guard.user_buckets, user_key, now);
        }
    }

    /// Clears failure history for the source IP and username after a successful authentication.
    pub fn record_login_success(&self, remote_ip: Option<IpAddr>, username: &str) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let ip_key = IpRateKey::from_ip(remote_ip);
        guard.ip_buckets.remove(&ip_key);
        let user_key = normalize_user_key(username);
        if !user_key.is_empty() {
            guard.user_buckets.remove(&user_key);
        }
    }
}

fn normalize_user_key(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

fn check_bucket<K: Ord>(map: &mut BTreeMap<K, FailureBucket>, key: &K, now: Instant) -> Result<(), WebError> {
    if let Some(bucket) = map.get(key)
        && let Some(until) = bucket.locked_until
    {
        if until > now {
            let remaining = until.saturating_duration_since(now).as_secs().max(1);
            return Err(WebError::RateLimited {
                kind: RateLimitKind::Login,
                retry_after_secs: remaining,
            });
        }
        map.remove(key);
    }
    Ok(())
}

fn record_bucket_failure<K: Ord + Clone>(map: &mut BTreeMap<K, FailureBucket>, key: K, now: Instant) {
    if !map.contains_key(&key) && map.len() >= MAX_RATE_BUCKETS {
        evict_lru_bucket(map, now);
    }
    let entry = map.entry(key).or_insert(FailureBucket {
        failures: 0,
        window_start: now,
        last_failure: now,
        locked_until: None,
    });
    if now.saturating_duration_since(entry.window_start) >= RATE_WINDOW {
        entry.failures = 0;
        entry.window_start = now;
        entry.locked_until = None;
    }
    entry.last_failure = now;
    entry.failures = entry.failures.saturating_add(1);
    if entry.failures >= MAX_LOGIN_FAILURES {
        entry.locked_until = Some(now + RATE_WINDOW);
    }
}

/// Evicts expired buckets first, then the oldest-used unlocked bucket, and only if every bucket is
/// actively locked, the bucket whose lockout expires soonest. Never evicts lexicographically.
fn evict_lru_bucket<K: Ord + Clone>(map: &mut BTreeMap<K, FailureBucket>, now: Instant) {
    map.retain(|_, b| {
        b.locked_until.is_some_and(|u| u > now) || now.saturating_duration_since(b.window_start) < RATE_WINDOW
    });
    if map.len() < MAX_RATE_BUCKETS {
        return;
    }
    // Prefer evicting the oldest-used unlocked bucket so an attacker cannot clear active lockouts.
    let victim = map
        .iter()
        .filter(|(_, b)| b.locked_until.is_none_or(|u| u <= now))
        .min_by_key(|(_, b)| (b.last_failure, b.window_start))
        .map(|(k, _)| k.clone())
        .or_else(|| {
            map.iter()
                .min_by_key(|(_, b)| (b.locked_until, b.last_failure))
                .map(|(k, _)| k.clone())
        });
    if let Some(k) = victim {
        map.remove(&k);
    }
}

#[derive(Debug, Clone, Copy)]
struct BackoffBucket {
    consecutive_failures: u32,
    last_failure: Instant,
    blocked_until: Instant,
}

/// Exponential-backoff rate limiter guarding `/api/v1/authority/unlock` both per-principal and
/// globally against online authority passphrase guessing.
#[derive(Debug, Default)]
pub struct VaultUnlockRateLimiter {
    state: Mutex<VaultRateState>,
}

#[derive(Debug, Default)]
struct VaultRateState {
    per_principal: BTreeMap<String, BackoffBucket>,
    global: Option<BackoffBucket>,
}

impl VaultUnlockRateLimiter {
    /// Creates an empty authority-unlock rate limiter.
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(VaultRateState {
                per_principal: BTreeMap::new(),
                global: None,
            }),
        }
    }

    /// Checks whether `actor` (or global unlock backoff) must wait before attempting Argon2id unseal.
    pub fn check(&self, actor: &str, now: Instant) -> Result<(), WebError> {
        let Ok(mut guard) = self.state.lock() else {
            return Ok(());
        };
        if let Some(global) = guard.global
            && global.blocked_until > now
        {
            let remaining = global
                .blocked_until
                .saturating_duration_since(now)
                .as_secs()
                .max(1);
            return Err(WebError::RateLimited {
                kind: RateLimitKind::AuthorityUnlock,
                retry_after_secs: remaining,
            });
        }
        if let Some(bucket) = guard.per_principal.get(actor) {
            if bucket.blocked_until > now {
                let remaining = bucket
                    .blocked_until
                    .saturating_duration_since(now)
                    .as_secs()
                    .max(1);
                return Err(WebError::RateLimited {
                    kind: RateLimitKind::AuthorityUnlock,
                    retry_after_secs: remaining,
                });
            }
            if now.saturating_duration_since(bucket.last_failure) >= VAULT_BACKOFF_RESET_WINDOW {
                guard.per_principal.remove(actor);
            }
        }
        Ok(())
    }

    /// Records a failed authority passphrase attempt, applying exponential backoff to both `actor`
    /// and the global bucket.
    pub fn record_failure(&self, actor: &str, now: Instant) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if !guard.per_principal.contains_key(actor) && guard.per_principal.len() >= MAX_RATE_BUCKETS {
            guard
                .per_principal
                .retain(|_, b| now.saturating_duration_since(b.last_failure) < VAULT_BACKOFF_RESET_WINDOW);
            if guard.per_principal.len() >= MAX_RATE_BUCKETS
                && let Some(oldest) = guard
                    .per_principal
                    .iter()
                    .min_by_key(|(_, b)| b.last_failure)
                    .map(|(k, _)| k.clone())
            {
                guard.per_principal.remove(&oldest);
            }
        }
        let next_actor = advance_backoff(guard.per_principal.get(actor).copied(), now);
        guard.per_principal.insert(actor.to_owned(), next_actor);
        let next_global = advance_backoff(guard.global, now);
        guard.global = Some(next_global);
    }

    /// Clears backoff state after a valid authority passphrase succeeds.
    pub fn record_success(&self, actor: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.per_principal.remove(actor);
            guard.global = None;
        }
    }
}

fn advance_backoff(prev: Option<BackoffBucket>, now: Instant) -> BackoffBucket {
    let failures = match prev {
        Some(b) if now.saturating_duration_since(b.last_failure) < VAULT_BACKOFF_RESET_WINDOW => {
            b.consecutive_failures.saturating_add(1)
        }
        _ => 1,
    };
    let shift = failures.saturating_sub(1).min(16);
    let delay_secs = VAULT_BACKOFF_BASE_SECS
        .saturating_mul(1_u64.checked_shl(shift).unwrap_or(u64::MAX))
        .min(VAULT_BACKOFF_MAX_SECS);
    BackoffBucket {
        consecutive_failures: failures,
        last_failure: now,
        blocked_until: now + Duration::from_secs(delay_secs),
    }
}

struct UnlockedAuthority {
    key: AuthoritySecretKey,
    last_used: Instant,
}

/// Zeroized in-memory cache for unsealed Hopak authority signing keys, strictly scoped to the
/// unlocking [`VaultScope`] (browser session or mTLS client certificate).
///
/// An authority key unlocked by one session or mTLS certificate is never shared with any other
/// session or certificate, and is automatically wiped from memory after `idle_timeout` of
/// inactivity or on explicit lock / logout / revocation / server drop (`AuthoritySecretKey`
/// implements `ZeroizeOnDrop`).
pub struct AuthorityVault {
    idle_timeout: Duration,
    entries: Mutex<BTreeMap<VaultScope, UnlockedAuthority>>,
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
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Installs an unsealed authority key bound exclusively to `scope`, refreshing its idle timer.
    pub fn unlock(&self, scope: &VaultScope, key: AuthoritySecretKey, now: Instant) -> AuthorityStatus {
        let fingerprint = short_key_id(&key);
        if let Ok(mut guard) = self.entries.lock() {
            self.prune_expired_locked(&mut guard, now);
            if !guard.contains_key(scope)
                && guard.len() >= MAX_VAULT_ENTRIES
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
            guard.insert(scope.clone(), UnlockedAuthority { key, last_used: now });
        }
        AuthorityStatus {
            unlocked: true,
            remaining_secs: self.idle_timeout.as_secs(),
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: Some(fingerprint),
            custody_mode: "software_v2".to_owned(),
            algorithm: Some("Ed25519".to_owned()),
            via_signerd: false,
            requires_secret: true,
        }
    }

    /// Immediately locks `scope`'s entry, dropping and zeroizing its cached authority key without
    /// affecting unrelated principals.
    pub fn lock(&self, scope: &VaultScope, pub_fingerprint: Option<String>) -> AuthorityStatus {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(scope);
        }
        AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: pub_fingerprint,
            custody_mode: "software_v2".to_owned(),
            algorithm: None,
            via_signerd: false,
            requires_secret: true,
        }
    }

    /// Reports current lock status for `scope`, automatically wiping any expired entry.
    pub fn status(
        &self,
        scope: &VaultScope,
        pub_fingerprint: Option<String>,
        now: Instant,
    ) -> AuthorityStatus {
        let Ok(mut guard) = self.entries.lock() else {
            return AuthorityStatus {
                unlocked: false,
                remaining_secs: 0,
                idle_timeout_secs: self.idle_timeout.as_secs(),
                key_fingerprint: pub_fingerprint,
                custody_mode: "software_v2".to_owned(),
                algorithm: None,
                via_signerd: false,
                requires_secret: true,
            };
        };
        if let Some(entry) = guard.get(scope) {
            let elapsed = now.saturating_duration_since(entry.last_used);
            if elapsed >= self.idle_timeout {
                guard.remove(scope);
            } else {
                let remaining = self.idle_timeout.saturating_sub(elapsed).as_secs();
                let fp = short_key_id(&entry.key);
                return AuthorityStatus {
                    unlocked: true,
                    remaining_secs: remaining,
                    idle_timeout_secs: self.idle_timeout.as_secs(),
                    key_fingerprint: Some(fp),
                    custody_mode: "software_v2".to_owned(),
                    algorithm: Some("Ed25519".to_owned()),
                    via_signerd: false,
                    requires_secret: true,
                };
            }
        }
        AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: self.idle_timeout.as_secs(),
            key_fingerprint: pub_fingerprint,
            custody_mode: "software_v2".to_owned(),
            algorithm: None,
            via_signerd: false,
            requires_secret: true,
        }
    }

    /// Borrows `scope`'s cached authority key synchronously for a signing operation, refreshing
    /// its idle timer. Returns [`BackendError::AuthorityLocked`] if locked, expired, or unlocked
    /// only by a different principal.
    pub fn with_key<R>(
        &self,
        scope: &VaultScope,
        now: Instant,
        op: impl FnOnce(&AuthoritySecretKey) -> R,
    ) -> Result<R, BackendError> {
        let mut guard = self.entries.lock().map_err(|_err| BackendError::Internal {
            message: "authority vault lock poisoned".to_owned(),
        })?;
        let Some(entry) = guard.get_mut(scope) else {
            return Err(BackendError::AuthorityLocked);
        };
        if now.saturating_duration_since(entry.last_used) >= self.idle_timeout {
            guard.remove(scope);
            return Err(BackendError::AuthorityLocked);
        }
        entry.last_used = now;
        Ok(op(&entry.key))
    }

    fn prune_expired_locked(&self, map: &mut BTreeMap<VaultScope, UnlockedAuthority>, now: Instant) {
        map.retain(|_, entry| now.saturating_duration_since(entry.last_used) < self.idle_timeout);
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

fn random_session_id() -> Result<String, WebError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_err| WebError::Crypto {
        what: "generating opaque session identifier",
    })?;
    let mut out = String::from("sess-");
    for byte in bytes {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{byte:02X}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_expires_after_idle_or_logout() {
        let mgr = SessionManager::new(Duration::from_secs(60), Duration::from_secs(300));
        let t0 = Instant::now();
        let (cookie, info) = mgr.create("admin".to_owned(), PermissionSet::FULL, t0).unwrap();
        assert_ne!(info.csrf_token, "");
        assert!(info.session_id.starts_with("sess-"));
        assert_ne!(info.session_id, cookie.as_str());

        let valid = mgr.validate(&cookie, t0 + Duration::from_secs(30)).unwrap();
        assert_eq!(valid.username, "admin");
        assert_eq!(valid.session_id, info.session_id);

        // Expired after idle window past last_seen (t0 + 30 + 60 = t0 + 90).
        assert!(mgr.validate(&cookie, t0 + Duration::from_secs(91)).is_none());
    }

    #[test]
    fn rate_limiter_locks_by_ip_and_ipv6_slash64_and_resists_lexicographic_eviction() {
        let rl = LoginRateLimiter::new();
        let t0 = Instant::now();
        let victim_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

        // 5 failures for admin lock both the IP and the username.
        for _ in 0..4 {
            rl.record_login_failure(Some(victim_ip), "admin", t0);
            rl.check_login(Some(victim_ip), "admin", t0).unwrap();
        }
        rl.record_login_failure(Some(victim_ip), "admin", t0);
        assert!(matches!(
            rl.check_login(Some(victim_ip), "admin", t0),
            Err(WebError::RateLimited { .. })
        ));
        // Switching username from the same IP is still locked by source IP.
        assert!(matches!(
            rl.check_login(Some(victim_ip), "other-user", t0),
            Err(WebError::RateLimited { .. })
        ));

        // Spraying 600 lexicographically larger usernames from other IPs MUST NOT evict the
        // actively locked `"admin"` username bucket!
        for i in 0..600_u32 {
            let spray_ip = IpAddr::V4(Ipv4Addr::new(198, 51, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8));
            let uname = format!("zzzz{i:04}");
            rl.record_login_failure(Some(spray_ip), &uname, t0 + Duration::from_millis(1));
        }
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
        assert!(
            matches!(
                rl.check_login(Some(fresh_ip), "admin", t0 + Duration::from_secs(1)),
                Err(WebError::RateLimited { .. })
            ),
            "spraying 600 usernames must not evict locked admin bucket"
        );

        // IPv6 /64 normalization: two hosts in the same /64 share one IP bucket.
        let v6_a = IpAddr::V6("2001:db8:abcd:1::1".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2001:db8:abcd:1::beef".parse::<Ipv6Addr>().unwrap());
        assert_eq!(IpRateKey::from_ip(Some(v6_a)), IpRateKey::from_ip(Some(v6_b)));
        assert_eq!(
            IpRateKey::from_ip(Some(v6_a)).as_v6_prefix(),
            Some("2001:db8:abcd:1::".parse::<Ipv6Addr>().unwrap())
        );
        for i in 0..5_u32 {
            rl.record_login_failure(Some(v6_a), &format!("u{i}"), t0);
        }
        assert!(matches!(
            rl.check_login(Some(v6_b), "completely-new", t0),
            Err(WebError::RateLimited { .. })
        ));

        // Unlocks after RATE_WINDOW.
        rl.check_login(
            Some(victim_ip),
            "admin",
            t0 + RATE_WINDOW + Duration::from_secs(1),
        )
        .unwrap();
    }

    #[test]
    fn authority_vault_isolates_principals_and_auto_locks_after_idle_timeout() {
        let vault = AuthorityVault::new(Duration::from_secs(120));
        let t0 = Instant::now();
        let owner = VaultScope::Session("sess-OWNER".to_owned());
        let delegated = VaultScope::ClientCert("adm-DELEGATED".to_owned());

        assert!(!vault.status(&owner, None, t0).unlocked);
        assert!(matches!(
            vault.with_key(&owner, t0, |_| ()),
            Err(BackendError::AuthorityLocked)
        ));

        let key = AuthoritySecretKey::from_bytes(&[7_u8; 32]);
        let st = vault.unlock(&owner, key, t0);
        assert!(st.unlocked);
        assert_eq!(st.remaining_secs, 120);

        // A different principal MUST NOT see or borrow the owner's unlocked key!
        assert!(!vault.status(&delegated, None, t0).unlocked);
        assert!(matches!(
            vault.with_key(&delegated, t0, |_| ()),
            Err(BackendError::AuthorityLocked)
        ));
        // Locking delegated scope MUST NOT lock owner's key.
        let _ = vault.lock(&delegated, None);
        let id = vault
            .with_key(&owner, t0 + Duration::from_secs(60), |k| k.public_key().key_id())
            .unwrap();
        assert_ne!(id.to_string(), "");

        // 121s after last_used (t0 + 60) -> auto-locked and wiped.
        assert!(!vault.status(&owner, None, t0 + Duration::from_secs(181)).unlocked);
        assert!(matches!(
            vault.with_key(&owner, t0 + Duration::from_secs(181), |_| ()),
            Err(BackendError::AuthorityLocked)
        ));
    }

    #[test]
    fn vault_unlock_rate_limiter_applies_exponential_backoff() {
        let rl = VaultUnlockRateLimiter::new();
        let t0 = Instant::now();

        rl.check("web:admin", t0).unwrap();
        rl.record_failure("web:admin", t0);
        // 1st failure -> 2s backoff.
        assert!(matches!(
            rl.check("web:admin", t0 + Duration::from_secs(1)),
            Err(WebError::RateLimited { .. })
        ));
        rl.check("web:admin", t0 + Duration::from_secs(2)).unwrap();

        // 2nd failure -> 4s backoff.
        rl.record_failure("web:admin", t0 + Duration::from_secs(2));
        assert!(matches!(
            rl.check("web:admin", t0 + Duration::from_secs(5)),
            Err(WebError::RateLimited { .. })
        ));
        // Global backoff also blocks a second actor during the backoff window.
        assert!(matches!(
            rl.check("cert:other", t0 + Duration::from_secs(5)),
            Err(WebError::RateLimited { .. })
        ));

        rl.record_success("web:admin");
        rl.check("web:admin", t0 + Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn evicting_session_lifecycle_returns_expired_and_lru_evicted_ids() {
        let mgr = SessionManager::new(Duration::from_secs(60), Duration::from_secs(300));
        let t0 = Instant::now();
        let (first_cookie, first_info, evicted) = mgr
            .create_evicting("alice".to_owned(), PermissionSet::OPERATOR, 1_700_000_100, t0)
            .expect("first session created");
        assert_eq!(evicted, Vec::<String>::new());
        assert_eq!(first_info.user_updated_at, 1_700_000_100);

        let (validated, expired_sid) = mgr.validate_evicting(&first_cookie, t0 + Duration::from_secs(10));
        assert_eq!(expired_sid, None);
        assert_eq!(
            validated.expect("session still active").user_updated_at,
            1_700_000_100
        );

        // Probing after idle timeout removes the session and returns its opaque session_id once.
        let (after_idle, expired_sid) = mgr.validate_evicting(&first_cookie, t0 + Duration::from_secs(71));
        assert!(after_idle.is_none());
        assert_eq!(expired_sid.as_deref(), Some(first_info.session_id.as_str()));
        assert!(matches!(
            mgr.validate_evicting(&first_cookie, t0 + Duration::from_secs(72)),
            (None, None)
        ));

        // Fill MAX_SESSIONS and verify creating one more evicts the oldest `last_seen` session
        // and reports its `session_id` so the caller locks its AuthorityVault scope.
        let mut oldest_sid = String::new();
        for idx in 0..MAX_SESSIONS {
            let ts = t0 + Duration::from_secs(100) + Duration::from_millis(100 * idx as u64);
            let (_tok, info, ev) = mgr
                .create_evicting(format!("u{idx}"), PermissionSet::VIEWER, 1, ts)
                .expect("session within cap");
            assert_eq!(ev, Vec::<String>::new());
            if idx == 0 {
                oldest_sid = info.session_id;
            }
        }
        let (_extra_tok, _extra_info, lru_evicted) = mgr
            .create_evicting(
                "overflow".to_owned(),
                PermissionSet::VIEWER,
                1,
                t0 + Duration::from_secs(120),
            )
            .expect("65th session evicts LRU");
        assert_eq!(lru_evicted, vec![oldest_sid]);
    }

    #[test]
    fn rate_limit_kind_formats_distinct_non_secret_messages() {
        let login = WebError::RateLimited {
            kind: RateLimitKind::Login,
            retry_after_secs: 12,
        };
        let unlock = WebError::RateLimited {
            kind: RateLimitKind::AuthorityUnlock,
            retry_after_secs: 4,
        };
        let busy = WebError::RateLimited {
            kind: RateLimitKind::KeyDerivationBusy,
            retry_after_secs: 3,
        };
        assert_eq!(login.to_string(), "too many login attempts; retry in 12s");
        assert_eq!(
            unlock.to_string(),
            "too many authority unlock attempts; retry in 4s"
        );
        assert_eq!(busy.to_string(), "key derivation is busy; retry in 3s");
    }
}
