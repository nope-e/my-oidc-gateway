use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::RwLock;

use crate::error::AppError;

#[derive(Debug, Clone, Copy, Default)]
pub struct GrantedScopes {
    pub profile: bool,
    pub email: bool,
}

#[derive(Debug, Clone)]
pub struct OidcUser {
    pub sub: String,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub picture: Option<String>,
    pub email: String,
    pub email_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopedUserInfo {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

impl OidcUser {
    pub fn scoped_userinfo(&self, scopes: GrantedScopes) -> ScopedUserInfo {
        ScopedUserInfo {
            sub: self.sub.clone(),
            name: if scopes.profile {
                self.name.clone()
            } else {
                None
            },
            preferred_username: if scopes.profile {
                self.preferred_username.clone()
            } else {
                None
            },
            picture: if scopes.profile {
                self.picture.clone()
            } else {
                None
            },
            email: if scopes.email {
                Some(self.email.clone())
            } else {
                None
            },
            email_verified: if scopes.email {
                Some(self.email_verified)
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub provider_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub client_state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub scopes: GrantedScopes,
    pub browser_nonce_hash: [u8; 32],
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct AuthCodeEntry {
    pub provider_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub scopes: GrantedScopes,
    pub user: OidcUser,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct AccessTokenEntry {
    pub provider_id: String,
    pub scopes: GrantedScopes,
    pub user: OidcUser,
    pub expires_at: Instant,
}

pub struct OidcStore {
    max_entries: usize,
    sessions: RwLock<HashMap<String, AuthSession>>,
    codes: RwLock<HashMap<String, AuthCodeEntry>>,
    tokens: RwLock<HashMap<String, AccessTokenEntry>>,
}

impl OidcStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            sessions: RwLock::new(HashMap::new()),
            codes: RwLock::new(HashMap::new()),
            tokens: RwLock::new(HashMap::new()),
        }
    }

    pub async fn insert_session(
        &self,
        upstream_state: String,
        session: AuthSession,
    ) -> Result<(), AppError> {
        let mut guard = self.sessions.write().await;
        if guard.len() >= self.max_entries {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= self.max_entries {
                return Err(AppError::TooManyRequests(
                    "auth session store capacity reached".into(),
                ));
            }
        }
        guard.insert(upstream_state, session);
        Ok(())
    }

    pub async fn take_session(&self, upstream_state: &str) -> Option<AuthSession> {
        let entry = self.sessions.write().await.remove(upstream_state)?;
        if Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry)
    }

    pub async fn insert_code(&self, code: String, entry: AuthCodeEntry) -> Result<(), AppError> {
        let mut guard = self.codes.write().await;
        if guard.len() >= self.max_entries {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= self.max_entries {
                return Err(AppError::TooManyRequests(
                    "auth code store capacity reached".into(),
                ));
            }
        }
        guard.insert(code, entry);
        Ok(())
    }

    pub async fn take_code(&self, code: &str) -> Option<AuthCodeEntry> {
        let entry = self.codes.write().await.remove(code)?;
        if Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry)
    }

    pub async fn insert_token(
        &self,
        token: String,
        entry: AccessTokenEntry,
    ) -> Result<(), AppError> {
        let mut guard = self.tokens.write().await;
        if guard.len() >= self.max_entries {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= self.max_entries {
                return Err(AppError::TooManyRequests(
                    "access token store capacity reached".into(),
                ));
            }
        }
        guard.insert(token, entry);
        Ok(())
    }

    pub async fn get_token(&self, token: &str) -> Option<AccessTokenEntry> {
        let guard = self.tokens.read().await;
        let entry = guard.get(token)?;
        if Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry.clone())
    }

    pub async fn cleanup_expired(&self) {
        let now = Instant::now();
        self.sessions.write().await.retain(|_, v| v.expires_at > now);
        self.codes.write().await.retain(|_, v| v.expires_at > now);
        self.tokens.write().await.retain(|_, v| v.expires_at > now);
    }

    pub fn expiry_from_secs(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }
}

/// Lightweight per-key fixed-window rate limiter with bounded memory.
pub struct RateLimiter {
    limit_per_minute: u32,
    max_keys: usize,
    buckets: std::sync::Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new(limit_per_minute: u32) -> Self {
        Self {
            limit_per_minute,
            max_keys: 20_000,
            buckets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> bool {
        if self.limit_per_minute == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if map.len() >= self.max_keys {
            map.retain(|_, (start, _)| now.duration_since(*start) < window);
            if map.len() >= self.max_keys {
                return false;
            }
        }

        let entry = map.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            entry.0 = now;
            entry.1 = 1;
            true
        } else if entry.1 < self.limit_per_minute {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}
