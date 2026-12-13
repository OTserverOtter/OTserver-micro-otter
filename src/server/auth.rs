//! Application-level authentication (`none`, `password` HTTP Basic, `mtls_pq`).
//!
//! Password comparisons are strictly constant-time (`subtle::ConstantTimeEq`) and
//! passwords are never logged or exposed in `Debug` output.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use http::HeaderMap;
use http::header::AUTHORIZATION;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::config::{AuthMode, AuthenticationConfig};
use crate::server::access_control::normalize_ip;

/// Default maximum failed authentication attempts per IP within the sliding window.
const DEFAULT_MAX_AUTH_FAILURES: usize = 10;

/// Sliding window duration for per-IP failed authentication rate limiting.
const DEFAULT_AUTH_WINDOW: Duration = Duration::from_secs(60);

/// Hard upper bound on distinct client IPs tracked simultaneously in the auth rate limiter.
const MAX_TRACKED_AUTH_IPS: usize = 4096;

/// Errors initializing the authenticator.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("authentication.password_file is required in 'password' mode")]
    MissingPasswordFile,

    #[error("failed to read password file '{path}': {source}")]
    PasswordFileIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("password file '{path}' is empty")]
    EmptyPasswordFile { path: PathBuf },
}

/// Outcome of an authentication check for an incoming HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed,
    Unauthorized,
    RateLimited { retry_after_secs: u64 },
}

/// Request authenticator supporting `none`, `password`, and `mtls_pq` modes.
pub struct Authenticator {
    mode: AuthMode,
    username_digest: Option<[u8; 32]>,
    password_digest: Option<[u8; 32]>,
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    max_failures: usize,
    window: Duration,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("mode", &self.mode)
            .field("password_loaded", &self.password_digest.is_some())
            .field("max_failures", &self.max_failures)
            .field("window", &self.window)
            .finish()
    }
}

impl Authenticator {
    pub(crate) fn mode(&self) -> AuthMode {
        self.mode
    }

    /// Builds an [`Authenticator`] from the validated [`AuthenticationConfig`].
    pub fn from_config(cfg: &AuthenticationConfig) -> Result<Self, AuthError> {
        match cfg.mode {
            AuthMode::None | AuthMode::MtlsPq => Ok(Self {
                mode: cfg.mode,
                username_digest: None,
                password_digest: None,
                failures: Mutex::new(HashMap::new()),
                max_failures: DEFAULT_MAX_AUTH_FAILURES,
                window: DEFAULT_AUTH_WINDOW,
            }),
            AuthMode::Password => {
                let path = cfg
                    .password_file
                    .as_ref()
                    .ok_or(AuthError::MissingPasswordFile)?;
                let raw = fs::read_to_string(path).map_err(|source| AuthError::PasswordFileIo {
                    path: path.clone(),
                    source,
                })?;
                let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    return Err(AuthError::EmptyPasswordFile { path: path.clone() });
                }

                Ok(Self {
                    mode: AuthMode::Password,
                    username_digest: Some(sha256_bytes(cfg.username.as_bytes())),
                    password_digest: Some(sha256_bytes(trimmed.as_bytes())),
                    failures: Mutex::new(HashMap::new()),
                    max_failures: DEFAULT_MAX_AUTH_FAILURES,
                    window: DEFAULT_AUTH_WINDOW,
                })
            }
        }
    }

    /// Evaluates authentication for a single HTTP request.
    pub fn authenticate(&self, peer_ip: IpAddr, path: &str, headers: &HeaderMap) -> AuthDecision {
        match self.mode {
            AuthMode::None | AuthMode::MtlsPq => AuthDecision::Allowed,
            AuthMode::Password => {
                // Root identification endpoint `/` is accessible without app-level auth.
                if path == "/" {
                    return AuthDecision::Allowed;
                }

                let ip = normalize_ip(peer_ip);
                if let Some(retry_after_secs) = self.check_rate_limit(ip) {
                    return AuthDecision::RateLimited { retry_after_secs };
                }

                let (Some(expected_user), Some(expected_pass)) =
                    (&self.username_digest, &self.password_digest)
                else {
                    return AuthDecision::Unauthorized;
                };

                if verify_basic_auth(headers, expected_user, expected_pass) {
                    AuthDecision::Allowed
                } else {
                    self.record_failure(ip);
                    AuthDecision::Unauthorized
                }
            }
        }
    }

    fn check_rate_limit(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let mut guard = self.failures.lock().expect("auth rate limiter poisoned");
        let entries = guard.get_mut(&ip)?;
        entries.retain(|t| now.saturating_duration_since(*t) < self.window);
        if entries.is_empty() {
            guard.remove(&ip);
            return None;
        }
        if entries.len() >= self.max_failures {
            let oldest = entries.first().copied().unwrap_or(now);
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest));
            Some(remaining.as_secs().max(1))
        } else {
            None
        }
    }

    fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut guard = self.failures.lock().expect("auth rate limiter poisoned");
        if guard.len() >= MAX_TRACKED_AUTH_IPS && !guard.contains_key(&ip) {
            guard.retain(|_, v| {
                v.retain(|t| now.saturating_duration_since(*t) < self.window);
                !v.is_empty()
            });
            // Hard cap under distributed active brute-force: evict oldest tracked IP.
            if guard.len() >= MAX_TRACKED_AUTH_IPS
                && let Some(oldest_ip) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.last().copied().unwrap_or(now))
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest_ip);
            }
            if guard.capacity() > MAX_TRACKED_AUTH_IPS * 2
                && guard.len() <= MAX_TRACKED_AUTH_IPS / 2
            {
                guard.shrink_to_fit();
            }
        }
        let entries = guard.entry(ip).or_default();
        entries.retain(|t| now.saturating_duration_since(*t) < self.window);
        entries.push(now);
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn verify_basic_auth(
    headers: &HeaderMap,
    expected_user_digest: &[u8; 32],
    expected_pass_digest: &[u8; 32],
) -> bool {
    let Some(raw_header) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };

    let Some(encoded) = raw_header
        .strip_prefix("Basic ")
        .or_else(|| raw_header.strip_prefix("basic "))
    else {
        return false;
    };

    let Ok(decoded) = BASE64_STANDARD.decode(encoded.trim()) else {
        return false;
    };

    let Some(colon_pos) = decoded.iter().position(|&b| b == b':') else {
        return false;
    };

    let user_bytes = &decoded[..colon_pos];
    let pass_bytes = &decoded[colon_pos + 1..];

    let user_digest = sha256_bytes(user_bytes);
    let pass_digest = sha256_bytes(pass_bytes);

    let user_ok = user_digest.ct_eq(expected_user_digest);
    let pass_ok = pass_digest.ct_eq(expected_pass_digest);
    bool::from(user_ok & pass_ok)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use http::HeaderValue;
    use tempfile::NamedTempFile;

    use super::*;

    fn make_basic(user: &str, pass: &str) -> HeaderMap {
        let token = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {token}")).unwrap(),
        );
        h
    }

    #[test]
    fn password_auth_allows_root_and_checks_credentials_constant_time() {
        let mut pw_file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut pw_file, b"s3cr3t-pass\n").unwrap();

        let cfg = AuthenticationConfig {
            mode: AuthMode::Password,
            password_file: Some(pw_file.path().to_path_buf()),
            username: "otter".to_string(),
        };
        let auth = Authenticator::from_config(&cfg).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Root `/` requires no app-level auth
        assert_eq!(
            auth.authenticate(ip, "/", &HeaderMap::new()),
            AuthDecision::Allowed
        );
        // API requires valid Basic auth
        assert_eq!(
            auth.authenticate(ip, "/api/v1/all", &HeaderMap::new()),
            AuthDecision::Unauthorized
        );
        assert_eq!(
            auth.authenticate(ip, "/api/v1/all", &make_basic("otter", "wrong")),
            AuthDecision::Unauthorized
        );
        assert_eq!(
            auth.authenticate(ip, "/api/v1/all", &make_basic("otter", "s3cr3t-pass")),
            AuthDecision::Allowed
        );
    }

    #[test]
    fn password_auth_rate_limits_repeated_failures() {
        let mut pw_file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut pw_file, b"correct").unwrap();
        let cfg = AuthenticationConfig {
            mode: AuthMode::Password,
            password_file: Some(pw_file.path().to_path_buf()),
            username: "otter".to_string(),
        };
        let auth = Authenticator::from_config(&cfg).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        for _ in 0..DEFAULT_MAX_AUTH_FAILURES {
            assert_eq!(
                auth.authenticate(ip, "/api/v1/all", &make_basic("otter", "bad")),
                AuthDecision::Unauthorized
            );
        }
        assert!(matches!(
            auth.authenticate(ip, "/api/v1/all", &make_basic("otter", "correct")),
            AuthDecision::RateLimited { .. }
        ));
    }

    #[test]
    fn auth_rate_limiter_never_inserts_valid_ips_and_enforces_hard_cap() {
        let mut pw_file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut pw_file, b"correct").unwrap();
        let cfg = AuthenticationConfig {
            mode: AuthMode::Password,
            password_file: Some(pw_file.path().to_path_buf()),
            username: "otter".to_string(),
        };
        let auth = Authenticator::from_config(&cfg).unwrap();

        // Valid logins must not allocate entries in the failure map
        for i in 0..100u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0001 + i));
            assert_eq!(
                auth.authenticate(ip, "/api/v1/all", &make_basic("otter", "correct")),
                AuthDecision::Allowed
            );
        }
        assert_eq!(auth.failures.lock().unwrap().len(), 0);

        // Distributed failures must never exceed MAX_TRACKED_AUTH_IPS
        for i in 0..(MAX_TRACKED_AUTH_IPS as u32 + 50) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a01_0000 + i));
            auth.record_failure(ip);
        }
        assert!(auth.failures.lock().unwrap().len() <= MAX_TRACKED_AUTH_IPS);
    }
}
