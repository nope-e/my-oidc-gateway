use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use url::Url;

use crate::config::{WecomAuthMode, WecomConfig};
use crate::error::AppError;
use crate::providers::{IdentityProvider, UpstreamUser};

struct CachedAccessToken {
    token: String,
    expires_at: Instant,
}

pub struct WecomProvider {
    config: WecomConfig,
    http: reqwest::Client,
    token_cache: RwLock<Option<CachedAccessToken>>,
}

impl WecomProvider {
    pub fn new(config: WecomConfig, http: reqwest::Client) -> Self {
        Self {
            config,
            http,
            token_cache: RwLock::new(None),
        }
    }

    fn api_base(&self) -> &str {
        self.config.api_base_url.trim_end_matches('/')
    }

    async fn get_access_token(&self, force_refresh: bool) -> Result<String, AppError> {
        if !force_refresh {
            let guard = self.token_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && Instant::now() < cached.expires_at
            {
                return Ok(cached.token.clone());
            }
        }

        let mut url = Url::parse(&format!("{}/cgi-bin/gettoken", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid wecom api_base_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("corpid", &self.config.corp_id)
            .append_pair("corpsecret", &self.config.corp_secret);

        let resp: WecomTokenResp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| {
                // Always strip URL from reqwest::Error to prevent corpsecret leakage.
                AppError::Upstream(format!("wecom gettoken request failed: {}", e.without_url()))
            })?
            .json()
            .await
            .map_err(|e| {
                AppError::Upstream(format!("wecom gettoken parse failed: {}", e.without_url()))
            })?;

        if resp.errcode != 0 {
            return Err(AppError::Upstream(format!(
                "wecom gettoken error {}: {}",
                resp.errcode, resp.errmsg
            )));
        }

        let token = resp
            .access_token
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Upstream("wecom gettoken returned empty access_token".into()))?;

        // Refresh 5 minutes before actual expiration (minimum 30s).
        let ttl = resp.expires_in.unwrap_or(7200).saturating_sub(300).max(30);
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedAccessToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });

        Ok(token)
    }

    async fn fetch_user_identity(
        &self,
        access_token: &str,
        code: &str,
    ) -> Result<WecomUserInfoResp, AppError> {
        let mut url = Url::parse(&format!("{}/cgi-bin/auth/getuserinfo", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid wecom api_base_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("code", code);

        self.http
            .get(url)
            .send()
            .await
            .map_err(|e| {
                // Strip URL so access_token and authorization code are never logged or returned.
                AppError::Upstream(format!(
                    "wecom getuserinfo request failed: {}",
                    e.without_url()
                ))
            })?
            .json()
            .await
            .map_err(|e| {
                AppError::Upstream(format!(
                    "wecom getuserinfo parse failed: {}",
                    e.without_url()
                ))
            })
    }

    async fn fetch_member_profile(
        &self,
        access_token: &str,
        userid: &str,
    ) -> Result<Option<WecomUserGetResp>, AppError> {
        let mut url = Url::parse(&format!("{}/cgi-bin/user/get", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid wecom api_base_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("userid", userid);

        match self.http.get(url).send().await {
            Ok(resp) => match resp.json::<WecomUserGetResp>().await {
                Ok(data) if data.errcode == 0 => Ok(Some(data)),
                Ok(data) => {
                    tracing::warn!(
                        errcode = data.errcode,
                        errmsg = %data.errmsg,
                        "wecom user/get returned non-zero errcode"
                    );
                    if self.config.require_active_member {
                        Err(AppError::AccessDenied(
                            "corp member verification failed".into(),
                        ))
                    } else {
                        Ok(None)
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e.without_url(),
                        "failed to parse wecom user/get response"
                    );
                    if self.config.require_active_member {
                        Err(AppError::Upstream(
                            "wecom user/get parse failed".into(),
                        ))
                    } else {
                        Ok(None)
                    }
                }
            },
            Err(e) => {
                let sanitized = e.without_url();
                tracing::warn!(
                    error = %sanitized,
                    "wecom user/get request failed"
                );
                if self.config.require_active_member {
                    Err(AppError::Upstream(format!(
                        "wecom user/get request failed: {sanitized}"
                    )))
                } else {
                    Ok(None)
                }
            }
        }
    }

    async fn fetch_user_detail(
        &self,
        access_token: &str,
        user_ticket: &str,
    ) -> Option<WecomUserDetailResp> {
        let mut url = Url::parse(&format!("{}/cgi-bin/auth/getuserdetail", self.api_base())).ok()?;
        url.query_pairs_mut()
            .append_pair("access_token", access_token);

        match self
            .http
            .post(url)
            .json(&json!({ "user_ticket": user_ticket }))
            .send()
            .await
        {
            Ok(resp) => match resp.json::<WecomUserDetailResp>().await {
                Ok(data) if data.errcode == 0 => Some(data),
                Ok(data) => {
                    tracing::warn!(
                        errcode = data.errcode,
                        errmsg = %data.errmsg,
                        "wecom getuserdetail returned non-zero errcode"
                    );
                    None
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e.without_url(),
                        "failed to parse wecom getuserdetail response"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    error = %e.without_url(),
                    "wecom getuserdetail request failed"
                );
                None
            }
        }
    }
}

#[async_trait]
impl IdentityProvider for WecomProvider {
    fn kind(&self) -> &'static str {
        "wecom"
    }

    fn build_authorize_url(&self, callback_url: &str, state: &str) -> Result<String, AppError> {
        match self.config.auth_mode {
            WecomAuthMode::Wwlogin => {
                let mut url = Url::parse("https://login.work.weixin.qq.com/wwlogin/sso/login")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                url.query_pairs_mut()
                    .append_pair("login_type", "CorpApp")
                    .append_pair("appid", &self.config.corp_id)
                    .append_pair("agentid", &self.config.agent_id)
                    .append_pair("redirect_uri", callback_url)
                    .append_pair("state", state);
                Ok(url.to_string())
            }
            WecomAuthMode::QrConnect => {
                let mut url = Url::parse("https://open.work.weixin.qq.com/wwopen/sso/qrConnect")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                url.query_pairs_mut()
                    .append_pair("appid", &self.config.corp_id)
                    .append_pair("agentid", &self.config.agent_id)
                    .append_pair("redirect_uri", callback_url)
                    .append_pair("state", state);
                Ok(url.to_string())
            }
            WecomAuthMode::Oauth2 => {
                let mut url = Url::parse("https://open.weixin.qq.com/connect/oauth2/authorize")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                url.query_pairs_mut()
                    .append_pair("appid", &self.config.corp_id)
                    .append_pair("redirect_uri", callback_url)
                    .append_pair("response_type", "code")
                    .append_pair("scope", &self.config.oauth2_scope)
                    .append_pair("agentid", &self.config.agent_id)
                    .append_pair("state", state);
                url.set_fragment(Some("wechat_redirect"));
                Ok(url.to_string())
            }
        }
    }

    async fn exchange_code(&self, code: &str, _callback_url: &str) -> Result<UpstreamUser, AppError> {
        let mut access_token = self.get_access_token(false).await?;
        let mut info = self.fetch_user_identity(&access_token, code).await?;

        // Retry once if cached access_token was rejected as expired/invalid by WeCom.
        if matches!(info.errcode, 40014 | 42001) {
            access_token = self.get_access_token(true).await?;
            info = self.fetch_user_identity(&access_token, code).await?;
        }

        if info.errcode != 0 {
            return Err(AppError::Upstream(format!(
                "wecom getuserinfo error {}: {}",
                info.errcode, info.errmsg
            )));
        }

        if let Some(userid) = info.userid.filter(|s| !s.trim().is_empty()) {
            let member = self.fetch_member_profile(&access_token, &userid).await?;

            // WeCom member status: 1=activated, 2=disabled, 4=unactivated, 5=exited.
            if let Some(status) = member.as_ref().and_then(|m| m.status)
                && (matches!(status, 2 | 5) || (self.config.require_active_member && status != 1))
            {
                return Err(AppError::AccessDenied(
                    "corp member account is not active".into(),
                ));
            }

            let mut name = member
                .as_ref()
                .and_then(|m| non_empty(m.name.as_deref()));
            let preferred_username = member
                .as_ref()
                .and_then(|m| non_empty(m.alias.as_deref()))
                .or_else(|| Some(userid.clone()));
            let mut picture = member
                .as_ref()
                .and_then(|m| non_empty(m.avatar.as_deref()));
            let mut email = member.as_ref().and_then(|m| {
                non_empty(m.biz_mail.as_deref()).or_else(|| non_empty(m.email.as_deref()))
            });

            // Supplement missing email/avatar via user_ticket when available (oauth2 privateinfo mode).
            if (email.is_none() || picture.is_none())
                && let Some(ticket) = info.user_ticket.as_deref().filter(|s| !s.is_empty())
                && let Some(detail) = self.fetch_user_detail(&access_token, ticket).await
            {
                if email.is_none() {
                    email = non_empty(detail.biz_mail.as_deref())
                        .or_else(|| non_empty(detail.email.as_deref()));
                }
                if picture.is_none() {
                    picture = non_empty(detail.avatar.as_deref());
                }
            }

            if name.is_none() {
                name = Some(userid.clone());
            }

            // Namespace subject when external users are enabled so userid & openid can never collide.
            let sub = if self.config.allow_external_users {
                format!("userid:{userid}")
            } else {
                userid
            };

            return Ok(UpstreamUser {
                subject_type: "userid".to_string(),
                sub,
                name,
                preferred_username,
                picture,
                email,
                // Do not assume upstream email is verified unless explicitly guaranteed.
                email_verified: None,
            });
        }

        if let Some(openid) = info.openid.filter(|s| !s.trim().is_empty()) {
            if !self.config.allow_external_users {
                return Err(AppError::AccessDenied(
                    "external non-corp users are not permitted".into(),
                ));
            }
            return Ok(UpstreamUser {
                subject_type: "openid".to_string(),
                sub: format!("openid:{openid}"),
                name: None,
                preferred_username: None,
                picture: None,
                email: None,
                email_verified: None,
            });
        }

        Err(AppError::Upstream(
            "wecom getuserinfo returned neither userid nor openid".into(),
        ))
    }
}

fn non_empty(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

#[derive(Debug, Deserialize)]
struct WecomTokenResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct WecomUserInfoResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    #[serde(alias = "UserId")]
    userid: Option<String>,
    #[serde(alias = "OpenId")]
    openid: Option<String>,
    user_ticket: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WecomUserGetResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    status: Option<i64>,
    name: Option<String>,
    alias: Option<String>,
    email: Option<String>,
    biz_mail: Option<String>,
    avatar: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WecomUserDetailResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    email: Option<String>,
    biz_mail: Option<String>,
    avatar: Option<String>,
}
