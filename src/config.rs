use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;

use crate::error::AppError;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    /// Publicly reachable base URL without trailing slash, e.g. "https://oidc-gw.example.com"
    pub public_base_url: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            public_base_url: "http://127.0.0.1:8080".to_string(),
        }
    }
}

fn default_listen_addr() -> String {
    "0.0.0.0:8080".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    /// Optional path to a PKCS#8 RSA PEM private key file.
    /// If omitted, an ephemeral RSA-2048 keypair is generated on startup.
    pub private_key_path: Option<String>,
    /// Optional JWK Key ID (`kid`). Auto-derived from public key thumbprint if omitted.
    pub key_id: Option<String>,
    /// ID token & access token lifetime in seconds (default: 300s).
    #[serde(default = "default_token_ttl_secs")]
    pub token_ttl_secs: u64,
    /// Auth session / authorization code lifetime in seconds (default: 300s).
    #[serde(default = "default_code_ttl_secs")]
    pub code_ttl_secs: u64,
    /// Default allowed redirect URIs for Logto callbacks (can be overridden per provider).
    #[serde(default)]
    pub allowed_redirect_uris: Vec<String>,
}

fn default_token_ttl_secs() -> u64 {
    300
}

fn default_code_ttl_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EmailFallbackMode {
    /// Use upstream email when present and non-empty; otherwise synthesize `{sub}@{email_domain}`.
    #[default]
    WhenMissing,
    /// Always synthesize `{sub}@{email_domain}`, ignoring any upstream email.
    Always,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderConfig {
    /// Unique URL slug for this provider instance, e.g. "wecom", "wechat", "qq".
    /// Exposed at `/{id}/.well-known/openid-configuration`, `/{id}/authorize`, etc.
    pub id: String,
    /// OIDC client_id configured in Logto for this provider.
    pub client_id: String,
    /// OIDC client_secret configured in Logto for this provider.
    pub client_secret: String,
    /// Email suffix domain used when synthesizing placeholder emails, e.g. "wecom.no-email.local".
    pub email_domain: String,
    /// Whether to synthesize email only when missing or always.
    #[serde(default)]
    pub email_fallback_mode: EmailFallbackMode,
    /// Whether to mark `email_verified = true` so Logto skips email verification (default: true).
    #[serde(default = "default_true")]
    pub force_email_verified: bool,
    /// Optional per-provider allowed redirect URIs. Falls back to `oidc.allowed_redirect_uris` when empty.
    #[serde(default)]
    pub allowed_redirect_uris: Vec<String>,
    /// Provider-specific upstream settings, discriminated by `type = "wecom" | ...`.
    #[serde(flatten)]
    pub upstream: UpstreamProviderConfig,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpstreamProviderConfig {
    Wecom(WecomConfig),
    // Future providers can be added here as new variants:
    // Wechat(WechatConfig),
    // Qq(QqConfig),
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WecomAuthMode {
    /// Newer WeCom Web QR login: `https://login.work.weixin.qq.com/wwlogin/sso/login`
    #[default]
    Wwlogin,
    /// Legacy WeCom Web QR login: `https://open.work.weixin.qq.com/wwopen/sso/qrConnect`
    QrConnect,
    /// WeCom in-app OAuth2: `https://open.weixin.qq.com/connect/oauth2/authorize`
    Oauth2,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WecomConfig {
    pub corp_id: String,
    pub agent_id: String,
    pub corp_secret: String,
    #[serde(default)]
    pub auth_mode: WecomAuthMode,
    /// Scope used only when `auth_mode = "oauth2"` (e.g. "snsapi_base" or "snsapi_privateinfo").
    #[serde(default = "default_wecom_oauth2_scope")]
    pub oauth2_scope: String,
    /// Optional custom WeCom API base URL (default: "https://qyapi.weixin.qq.com").
    #[serde(default = "default_wecom_api_base")]
    pub api_base_url: String,
}

fn default_wecom_oauth2_scope() -> String {
    "snsapi_privateinfo".to_string()
}

fn default_wecom_api_base() -> String {
    "https://qyapi.weixin.qq.com".to_string()
}

impl AppConfig {
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            AppError::Config(format!(
                "failed to read config file {}: {e}",
                path.as_ref().display()
            ))
        })?;
        Self::parse_toml(&raw)
    }

    pub fn parse_toml(raw: &str) -> Result<Self, AppError> {
        let mut cfg: Self =
            toml::from_str(raw).map_err(|e| AppError::Config(format!("invalid TOML config: {e}")))?;

        cfg.server.public_base_url = cfg.server.public_base_url.trim_end_matches('/').to_string();
        if cfg.server.public_base_url.is_empty() {
            return Err(AppError::Config("server.public_base_url cannot be empty".into()));
        }
        if cfg.providers.is_empty() {
            return Err(AppError::Config("at least one [[providers]] entry is required".into()));
        }

        let mut seen_ids = HashSet::new();
        for p in &mut cfg.providers {
            p.id = p.id.trim().to_string();
            p.email_domain = p.email_domain.trim().trim_start_matches('@').to_string();

            if p.id.is_empty()
                || !p
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(AppError::Config(format!(
                    "invalid provider id '{}': only [a-zA-Z0-9_-] allowed",
                    p.id
                )));
            }
            if !seen_ids.insert(p.id.clone()) {
                return Err(AppError::Config(format!("duplicate provider id '{}'", p.id)));
            }
            if p.client_id.trim().is_empty() || p.client_secret.trim().is_empty() {
                return Err(AppError::Config(format!(
                    "provider '{}' must set non-empty client_id and client_secret",
                    p.id
                )));
            }
            if p.email_domain.is_empty() {
                return Err(AppError::Config(format!(
                    "provider '{}' must set a non-empty email_domain",
                    p.id
                )));
            }
        }

        Ok(cfg)
    }

    pub fn effective_redirect_uris<'a>(&'a self, provider: &'a ProviderConfig) -> &'a [String] {
        if !provider.allowed_redirect_uris.is_empty() {
            &provider.allowed_redirect_uris
        } else {
            &self.oidc.allowed_redirect_uris
        }
    }
}
