pub mod wecom;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::{EmailFallbackMode, ProviderConfig, UpstreamProviderConfig};
use crate::error::AppError;
use crate::oidc::store::OidcUser;

/// Normalized user profile returned by any upstream identity provider (WeCom, WeChat, QQ, etc.).
#[derive(Debug, Clone)]
pub struct UpstreamUser {
    /// Stable unique identifier within this upstream provider (e.g. WeCom userid / openid, WeChat unionid/openid, QQ openid).
    pub sub: String,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub picture: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
}

/// Extension point for adding new upstream identity providers (WeCom, WeChat, QQ, ...).
#[async_trait]
pub trait IdentityProvider: Send + Sync {
    /// Provider kind name for logging/diagnostics (e.g. "wecom", "wechat", "qq").
    fn kind(&self) -> &'static str;

    /// Build the upstream authorization redirect URL.
    fn build_authorize_url(&self, callback_url: &str, state: &str) -> Result<String, AppError>;

    /// Exchange the upstream authorization code for a normalized user profile.
    async fn exchange_code(&self, code: &str, callback_url: &str) -> Result<UpstreamUser, AppError>;
}

pub struct RegisteredProvider {
    pub config: ProviderConfig,
    pub driver: Arc<dyn IdentityProvider>,
}

impl RegisteredProvider {
    /// Convert an `UpstreamUser` into an `OidcUser`, applying the provider's configured
    /// `email_domain`, `email_fallback_mode`, and `force_email_verified` policy.
    pub fn normalize_user(&self, upstream: UpstreamUser) -> OidcUser {
        let upstream_email = upstream
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.contains('@'))
            .map(ToString::to_string);

        let email = match (self.config.email_fallback_mode, upstream_email) {
            (EmailFallbackMode::WhenMissing, Some(real_email)) => real_email,
            (EmailFallbackMode::WhenMissing, None) | (EmailFallbackMode::Always, _) => {
                format!(
                    "{}@{}",
                    sanitize_email_local_part(&upstream.sub),
                    self.config.email_domain
                )
            }
        };

        let email_verified = if self.config.force_email_verified {
            true
        } else {
            upstream.email_verified.unwrap_or(false)
        };

        OidcUser {
            sub: upstream.sub,
            name: upstream.name,
            preferred_username: upstream.preferred_username,
            picture: upstream.picture,
            email,
            email_verified,
        }
    }
}

pub type ProviderRegistry = HashMap<String, Arc<RegisteredProvider>>;

pub fn build_registry(
    configs: &[ProviderConfig],
    http: reqwest::Client,
) -> Result<ProviderRegistry, AppError> {
    let mut registry = HashMap::with_capacity(configs.len());

    for cfg in configs {
        let driver: Arc<dyn IdentityProvider> = match &cfg.upstream {
            UpstreamProviderConfig::Wecom(wecom_cfg) => {
                Arc::new(wecom::WecomProvider::new(wecom_cfg.clone(), http.clone()))
            } // Future providers:
              // UpstreamProviderConfig::Wechat(wechat_cfg) => Arc::new(wechat::WechatProvider::new(...)),
              // UpstreamProviderConfig::Qq(qq_cfg) => Arc::new(qq::QqProvider::new(...)),
        };

        tracing::info!(
            provider_id = %cfg.id,
            provider_type = driver.kind(),
            email_domain = %cfg.email_domain,
            fallback_mode = ?cfg.email_fallback_mode,
            "registered OIDC provider"
        );

        registry.insert(
            cfg.id.clone(),
            Arc::new(RegisteredProvider {
                config: cfg.clone(),
                driver,
            }),
        );
    }

    Ok(registry)
}

/// Sanitize an arbitrary upstream `sub` into a valid RFC-safe email local-part.
pub fn sanitize_email_local_part(sub: &str) -> String {
    let sanitized: String = sub
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();

    let trimmed = sanitized.trim_matches('.');
    if !trimmed.is_empty() && trimmed.len() <= 64 {
        trimmed.to_string()
    } else {
        let digest = Sha256::digest(sub.as_bytes());
        let mut hex = String::with_capacity(24);
        for b in &digest[..12] {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!("u_{hex}")
    }
}
