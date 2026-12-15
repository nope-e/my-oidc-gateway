pub mod qq;
pub mod wechat;
pub mod wecom;

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::{EmailFallbackMode, ProviderConfig, UpstreamProviderConfig};
use crate::error::AppError;
use crate::oidc::store::OidcUser;

/// Normalized user profile returned by any upstream identity provider (WeCom, WeChat, QQ, etc.).
#[derive(Debug, Clone)]
pub struct UpstreamUser {
    /// Identity namespace within the upstream provider (e.g. "userid", "openid", "unionid").
    /// Used together with `provider_id` and `sub` to prevent cross-namespace collisions.
    pub subject_type: String,
    /// Stable unique identifier within this upstream provider.
    pub sub: String,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub picture: Option<String>,
    pub email: Option<String>,
    /// Whether the upstream provider cryptographically or authoritatively verified `email`.
    /// Must be `Some(true)` only when the upstream actually guarantees verification.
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
    /// `email_domain`, `email_fallback_mode`, and `verify_placeholder_email` policy.
    ///
    /// - Placeholder emails are synthesized deterministically from
    ///   `SHA-256(provider_id || "\0" || subject_type || "\0" || sub)` to eliminate
    ///   case/character normalization collisions.
    /// - `verify_placeholder_email` ONLY applies to synthesized placeholder emails;
    ///   real upstream emails are never forcibly upgraded to `email_verified = true`.
    pub fn normalize_user(&self, upstream: UpstreamUser) -> OidcUser {
        let upstream_email = upstream
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.contains('@'))
            .map(ToString::to_string);

        let (email, email_verified) = match (self.config.email_fallback_mode, upstream_email) {
            (EmailFallbackMode::WhenMissing, Some(real_email)) => {
                // Never forcibly mark an unverified real email as verified.
                let verified = upstream.email_verified.unwrap_or(false);
                (real_email, verified)
            }
            (EmailFallbackMode::WhenMissing, None) | (EmailFallbackMode::Always, _) => {
                let placeholder = synthesize_placeholder_email(
                    &self.config.id,
                    &upstream.subject_type,
                    &upstream.sub,
                    &self.config.email_domain,
                );
                (placeholder, self.config.verify_placeholder_email)
            }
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
            }
            UpstreamProviderConfig::Wechat(wechat_cfg) => {
                Arc::new(wechat::WechatProvider::new(wechat_cfg.clone(), http.clone()))
            }
            UpstreamProviderConfig::Qq(qq_cfg) => {
                Arc::new(qq::QqProvider::new(qq_cfg.clone(), http.clone()))
            }
        };

        tracing::info!(
            provider_id = %cfg.id,
            provider_type = driver.kind(),
            email_domain = %cfg.email_domain,
            fallback_mode = ?cfg.email_fallback_mode,
            verify_placeholder_email = cfg.verify_placeholder_email,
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

/// Collision-free deterministic placeholder email derived from
/// `SHA-256(provider_id + "\0" + subject_type + "\0" + raw_sub)`.
/// Uses 160 bits (40 hex chars) prefixed with `u_` (42 chars total, well within RFC 5321's 64-char limit).
pub fn synthesize_placeholder_email(
    provider_id: &str,
    subject_type: &str,
    raw_sub: &str,
    email_domain: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(provider_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(subject_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_sub.as_bytes());
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(40);
    for b in &digest[..20] {
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("u_{hex}@{email_domain}")
}
