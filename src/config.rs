use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;
use url::Url;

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
    /// Max requests per minute per client IP (0 disables rate limiting; default: 120).
    #[serde(default = "default_rate_limit_rpm")]
    pub rate_limit_rpm: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            public_base_url: "http://127.0.0.1:8080".to_string(),
            rate_limit_rpm: default_rate_limit_rpm(),
        }
    }
}

fn default_listen_addr() -> String {
    "0.0.0.0:8080".to_string()
}

fn default_rate_limit_rpm() -> u32 {
    120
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
    /// Max concurrent in-memory entries per store bucket (sessions / codes / tokens).
    #[serde(default = "default_max_store_entries")]
    pub max_store_entries: usize,
    /// Default allowed redirect URIs for Logto callbacks (can be overridden per provider).
    /// Must be non-empty either globally or on each provider.
    #[serde(default)]
    pub allowed_redirect_uris: Vec<String>,
}

fn default_token_ttl_secs() -> u64 {
    300
}

fn default_code_ttl_secs() -> u64 {
    300
}

fn default_max_store_entries() -> usize {
    10_000
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EmailFallbackMode {
    /// Use upstream email when present and non-empty; otherwise synthesize a collision-free placeholder.
    #[default]
    WhenMissing,
    /// Always synthesize a collision-free placeholder email, ignoring any upstream email.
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
    /// Dedicated non-routable email suffix domain used when synthesizing placeholder emails,
    /// e.g. "wecom.no-email.invalid".
    pub email_domain: String,
    /// Whether to synthesize email only when missing or always.
    #[serde(default)]
    pub email_fallback_mode: EmailFallbackMode,
    /// Whether to mark synthesized placeholder emails as `email_verified = true`
    /// so Logto skips email verification on SSO sign-up (default: true).
    /// Never applies to real upstream emails!
    #[serde(default = "default_true", alias = "force_email_verified")]
    pub verify_placeholder_email: bool,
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
    Wechat(WechatConfig),
    Qq(QqConfig),
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QqSubjectMode {
    /// Always use `openid` (default; works without applying for QQ UnionID permission).
    #[default]
    OpenidOnly,
    /// Request `unionid=1` and prefer `unionid:<id>`, falling back to `openid:<id>` if absent.
    UnionidOrOpenid,
    /// Request `unionid=1` and require `unionid` (reject login if QQ does not return `unionid`).
    UnionidOnly,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QqConfig {
    pub app_id: String,
    pub app_key: String,
    /// OAuth2 scope requested from QQ Connect (default: "get_user_info").
    #[serde(default = "default_qq_scope")]
    pub scope: String,
    /// Optional `display` parameter (e.g. "mobile" for mobile login page; omit for PC).
    pub display: Option<String>,
    /// Subject identifier strategy: "openid_only" (default), "unionid_or_openid", or "unionid_only".
    #[serde(default)]
    pub subject_mode: QqSubjectMode,
    /// Optional custom QQ Connect API base URL (default: "https://graph.qq.com").
    #[serde(default = "default_qq_api_base")]
    pub api_base_url: String,
}

fn default_qq_scope() -> String {
    "get_user_info".to_string()
}

fn default_qq_api_base() -> String {
    "https://graph.qq.com".to_string()
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WechatAuthMode {
    /// WeChat Open Platform Web QR login (`https://open.weixin.qq.com/connect/qrconnect`, scope `snsapi_login`).
    #[default]
    Qrconnect,
    /// WeChat in-app Official Account OAuth2 (`https://open.weixin.qq.com/connect/oauth2/authorize`).
    Oauth2,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WechatSubjectMode {
    /// Prefer `unionid` (namespaced `unionid:<id>`), falling back to `openid:<id>` if absent.
    #[default]
    UnionidOrOpenid,
    /// Require `unionid` (reject login if WeChat does not return `unionid`).
    UnionidOnly,
    /// Always use `openid`.
    OpenidOnly,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WechatConfig {
    pub app_id: String,
    pub app_secret: String,
    #[serde(default)]
    pub auth_mode: WechatAuthMode,
    /// Scope used only when `auth_mode = "oauth2"` (e.g. "snsapi_userinfo" or "snsapi_base").
    #[serde(default = "default_wechat_oauth2_scope")]
    pub oauth2_scope: String,
    /// Subject identifier strategy: "unionid_or_openid" (default), "unionid_only", or "openid_only".
    #[serde(default)]
    pub subject_mode: WechatSubjectMode,
    /// Language for `/sns/userinfo` (default: "zh_CN").
    #[serde(default = "default_wechat_lang")]
    pub lang: String,
    /// Optional custom WeChat API base URL (default: "https://api.weixin.qq.com").
    #[serde(default = "default_wechat_api_base")]
    pub api_base_url: String,
}

fn default_wechat_oauth2_scope() -> String {
    "snsapi_userinfo".to_string()
}

fn default_wechat_lang() -> String {
    "zh_CN".to_string()
}

fn default_wechat_api_base() -> String {
    "https://api.weixin.qq.com".to_string()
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
    /// Whether to allow non-corp external users (WeCom returns `openid` without `userid`).
    /// Defaults to `false` to prevent unauthorized access to internal systems.
    #[serde(default)]
    pub allow_external_users: bool,
    /// Whether to require `cgi-bin/user/get` to succeed and return an active member (`status == 1`).
    /// Defaults to `false` so apps without Contacts read permission still work, while still rejecting
    /// explicitly disabled (`status == 2`) or exited (`status == 5`) members when status is available.
    #[serde(default)]
    pub require_active_member: bool,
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
        let base_url = Url::parse(&cfg.server.public_base_url).map_err(|e| {
            AppError::Config(format!("server.public_base_url is not a valid URL: {e}"))
        })?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(AppError::Config(
                "server.public_base_url must use http or https".into(),
            ));
        }

        if cfg.oidc.max_store_entries == 0 {
            return Err(AppError::Config(
                "oidc.max_store_entries must be greater than 0".into(),
            ));
        }

        if cfg.providers.is_empty() {
            return Err(AppError::Config(
                "at least one [[providers]] entry is required".into(),
            ));
        }

        for uri in &cfg.oidc.allowed_redirect_uris {
            validate_configured_redirect_uri(uri, "oidc.allowed_redirect_uris")?;
        }

        let mut seen_ids = HashSet::new();
        for p in &mut cfg.providers {
            p.id = p.id.trim().to_string();
            p.email_domain = p.email_domain.trim().trim_start_matches('@').to_ascii_lowercase();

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
            if p.email_domain.is_empty() || p.email_domain.contains(char::is_whitespace) {
                return Err(AppError::Config(format!(
                    "provider '{}' must set a valid email_domain",
                    p.id
                )));
            }

            for uri in &p.allowed_redirect_uris {
                validate_configured_redirect_uri(
                    uri,
                    &format!("providers[id={}].allowed_redirect_uris", p.id),
                )?;
            }

            if p.allowed_redirect_uris.is_empty() && cfg.oidc.allowed_redirect_uris.is_empty() {
                return Err(AppError::Config(format!(
                    "provider '{}' has no allowed_redirect_uris configured (set global oidc.allowed_redirect_uris or per-provider allowed_redirect_uris)",
                    p.id
                )));
            }

            match &p.upstream {
                UpstreamProviderConfig::Wecom(w) => {
                    if w.corp_id.trim().is_empty()
                        || w.agent_id.trim().is_empty()
                        || w.corp_secret.trim().is_empty()
                    {
                        return Err(AppError::Config(format!(
                            "wecom provider '{}' must set non-empty corp_id, agent_id, and corp_secret",
                            p.id
                        )));
                    }
                }
                UpstreamProviderConfig::Wechat(w) => {
                    if w.app_id.trim().is_empty() || w.app_secret.trim().is_empty() {
                        return Err(AppError::Config(format!(
                            "wechat provider '{}' must set non-empty app_id and app_secret",
                            p.id
                        )));
                    }
                }
                UpstreamProviderConfig::Qq(q) => {
                    if q.app_id.trim().is_empty() || q.app_key.trim().is_empty() {
                        return Err(AppError::Config(format!(
                            "qq provider '{}' must set non-empty app_id and app_key",
                            p.id
                        )));
                    }
                }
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

    pub fn is_https(&self) -> bool {
        self.server.public_base_url.starts_with("https://")
    }
}

fn validate_configured_redirect_uri(uri: &str, field: &str) -> Result<(), AppError> {
    let parsed = Url::parse(uri)
        .map_err(|e| AppError::Config(format!("invalid URL in {field} ('{uri}'): {e}")))?;

    if parsed.fragment().is_some() {
        return Err(AppError::Config(format!(
            "redirect_uri in {field} must not contain a fragment: '{uri}'"
        )));
    }

    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(parsed.host_str()) => Ok(()),
        _ => Err(AppError::Config(format!(
            "redirect_uri in {field} must use https (http is only permitted for localhost/127.0.0.1/[::1]): '{uri}'"
        ))),
    }
}

pub fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
}
