use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize)]
pub struct OidcUser {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    pub email: String,
    pub email_verified: bool,
}

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub provider_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub client_state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct AuthCodeEntry {
    pub provider_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub user: OidcUser,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct AccessTokenEntry {
    pub provider_id: String,
    pub user: OidcUser,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct OidcStore {
    sessions: RwLock<HashMap<String, AuthSession>>,
    codes: RwLock<HashMap<String, AuthCodeEntry>>,
    tokens: RwLock<HashMap<String, AccessTokenEntry>>,
}

impl OidcStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert_session(&self, upstream_state: String, session: AuthSession) {
        self.sessions.write().await.insert(upstream_state, session);
    }

    pub async fn take_session(&self, upstream_state: &str) -> Option<AuthSession> {
        let entry = self.sessions.write().await.remove(upstream_state)?;
        if Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry)
    }

    pub async fn insert_code(&self, code: String, entry: AuthCodeEntry) {
        self.codes.write().await.insert(code, entry);
    }

    pub async fn take_code(&self, code: &str) -> Option<AuthCodeEntry> {
        let entry = self.codes.write().await.remove(code)?;
        if Instant::now() > entry.expires_at {
            return None;
        }
        Some(entry)
    }

    pub async fn insert_token(&self, token: String, entry: AccessTokenEntry) {
        self.tokens.write().await.insert(token, entry);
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
