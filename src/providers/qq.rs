use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::config::{QqConfig, QqSubjectMode};
use crate::error::AppError;
use crate::providers::{IdentityProvider, UpstreamUser};

pub struct QqProvider {
    config: QqConfig,
    http: reqwest::Client,
}

impl QqProvider {
    pub fn new(config: QqConfig, http: reqwest::Client) -> Self {
        Self { config, http }
    }

    fn api_base(&self) -> &str {
        self.config.api_base_url.trim_end_matches('/')
    }

    async fn exchange_access_token(
        &self,
        code: &str,
        callback_url: &str,
    ) -> Result<String, AppError> {
        let mut url = Url::parse(&format!("{}/oauth2.0/token", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid qq api_base_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &self.config.app_id)
            .append_pair("client_secret", &self.config.app_key)
            .append_pair("code", code)
            .append_pair("redirect_uri", callback_url)
            .append_pair("fmt", "json");

        let body = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| {
                // Always strip URL so client_secret (app_key) and code never leak.
                AppError::Upstream(format!("qq token request failed: {}", e.without_url()))
            })?
            .text()
            .await
            .map_err(|e| {
                AppError::Upstream(format!("qq token read failed: {}", e.without_url()))
            })?;

        parse_qq_token_response(&body)
    }

    async fn fetch_me(&self, access_token: &str) -> Result<QqMeResp, AppError> {
        let mut url = Url::parse(&format!("{}/oauth2.0/me", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid qq api_base_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("access_token", access_token)
                .append_pair("fmt", "json");
            if matches!(
                self.config.subject_mode,
                QqSubjectMode::UnionidOrOpenid | QqSubjectMode::UnionidOnly
            ) {
                pairs.append_pair("unionid", "1");
            }
        }

        let body = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| {
                // Strip URL so access_token never leaks.
                AppError::Upstream(format!("qq me request failed: {}", e.without_url()))
            })?
            .text()
            .await
            .map_err(|e| AppError::Upstream(format!("qq me read failed: {}", e.without_url())))?;

        let json_str = strip_jsonp(&body);
        let resp: QqMeResp = serde_json::from_str(json_str)
            .map_err(|e| AppError::Upstream(format!("qq me parse failed: {e}")))?;

        if let Some(err) = resp.error {
            return Err(AppError::Upstream(format!(
                "qq me error {err}: {}",
                resp.error_description.as_deref().unwrap_or("")
            )));
        }

        Ok(resp)
    }

    async fn fetch_user_info(&self, access_token: &str, openid: &str) -> Option<QqUserInfoResp> {
        let mut url = Url::parse(&format!("{}/user/get_user_info", self.api_base())).ok()?;
        url.query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("oauth_consumer_key", &self.config.app_id)
            .append_pair("openid", openid);

        match self.http.get(url).send().await {
            Ok(resp) => match resp.json::<QqUserInfoResp>().await {
                Ok(data) if data.ret == 0 => Some(data),
                Ok(data) => {
                    tracing::warn!(
                        ret = data.ret,
                        msg = %data.msg,
                        "qq get_user_info returned non-zero ret"
                    );
                    None
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e.without_url(),
                        "failed to parse qq get_user_info response"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    error = %e.without_url(),
                    "qq get_user_info request failed"
                );
                None
            }
        }
    }
}

#[async_trait]
impl IdentityProvider for QqProvider {
    fn kind(&self) -> &'static str {
        "qq"
    }

    fn build_authorize_url(&self, callback_url: &str, state: &str) -> Result<String, AppError> {
        let mut url = Url::parse(&format!("{}/oauth2.0/authorize", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid qq api_base_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.config.app_id)
                .append_pair("redirect_uri", callback_url)
                .append_pair("state", state)
                .append_pair("scope", &self.config.scope);
            if let Some(display) = self.config.display.as_deref().filter(|s| !s.trim().is_empty()) {
                pairs.append_pair("display", display.trim());
            }
        }
        Ok(url.to_string())
    }

    async fn exchange_code(&self, code: &str, callback_url: &str) -> Result<UpstreamUser, AppError> {
        let access_token = self.exchange_access_token(code, callback_url).await?;
        let me = self.fetch_me(&access_token).await?;

        let openid = non_empty(me.openid.as_deref())
            .ok_or_else(|| AppError::Upstream("qq me returned empty openid".into()))?;
        let unionid = non_empty(me.unionid.as_deref());

        let (subject_type, sub) = match self.config.subject_mode {
            QqSubjectMode::OpenidOnly => ("openid".to_string(), openid.clone()),
            QqSubjectMode::UnionidOrOpenid => match unionid {
                Some(uid) => ("unionid".to_string(), format!("unionid:{uid}")),
                None => ("openid".to_string(), format!("openid:{openid}")),
            },
            QqSubjectMode::UnionidOnly => {
                let uid = unionid.ok_or_else(|| {
                    AppError::Upstream(
                        "qq did not return unionid (required by subject_mode=unionid_only)".into(),
                    )
                })?;
                ("unionid".to_string(), uid)
            }
        };

        let profile = self.fetch_user_info(&access_token, &openid).await;
        let name = profile
            .as_ref()
            .and_then(|p| non_empty(p.nickname.as_deref()));
        let picture = profile.as_ref().and_then(|p| {
            non_empty(p.figureurl_qq_2.as_deref())
                .or_else(|| non_empty(p.figureurl_qq.as_deref()))
                .or_else(|| non_empty(p.figureurl_qq_1.as_deref()))
                .or_else(|| non_empty(p.figureurl_2.as_deref()))
                .or_else(|| non_empty(p.figureurl_1.as_deref()))
        });

        Ok(UpstreamUser {
            subject_type,
            sub,
            name,
            preferred_username: None,
            picture,
            email: None,
            email_verified: None,
        })
    }
}

/// Strip optional QQ JSONP wrapper `callback( {...} );`.
fn strip_jsonp(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("callback(") {
        let rest = rest.trim_end();
        let rest = rest.strip_suffix(';').unwrap_or(rest).trim_end();
        let rest = rest.strip_suffix(')').unwrap_or(rest);
        rest.trim()
    } else {
        trimmed
    }
}

/// Parse QQ `/oauth2.0/token` response, supporting JSON, JSONP, and form-urlencoded formats.
fn parse_qq_token_response(raw: &str) -> Result<String, AppError> {
    let candidate = strip_jsonp(raw);
    if candidate.starts_with('{') {
        let resp: QqTokenJsonResp = serde_json::from_str(candidate)
            .map_err(|e| AppError::Upstream(format!("qq token json parse failed: {e}")))?;
        if let Some(err) = resp.error {
            return Err(AppError::Upstream(format!(
                "qq token error {err}: {}",
                resp.error_description.as_deref().unwrap_or("")
            )));
        }
        return non_empty(resp.access_token.as_deref())
            .ok_or_else(|| AppError::Upstream("qq token json missing access_token".into()));
    }

    // Legacy form-urlencoded format: `access_token=...&expires_in=...&refresh_token=...`
    let mut access_token = None;
    let mut error = None;
    let mut error_description = None;
    for (k, v) in url::form_urlencoded::parse(candidate.as_bytes()) {
        match k.as_ref() {
            "access_token" => access_token = non_empty(Some(v.as_ref())),
            "error" => error = non_empty(Some(v.as_ref())),
            "error_description" => error_description = non_empty(Some(v.as_ref())),
            _ => {}
        }
    }

    if let Some(err) = error {
        return Err(AppError::Upstream(format!(
            "qq token error {err}: {}",
            error_description.as_deref().unwrap_or("")
        )));
    }

    access_token.ok_or_else(|| AppError::Upstream("qq token response missing access_token".into()))
}

fn non_empty(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

#[derive(Debug, Deserialize)]
struct QqTokenJsonResp {
    error: Option<serde_json::Value>,
    error_description: Option<String>,
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QqMeResp {
    error: Option<serde_json::Value>,
    error_description: Option<String>,
    openid: Option<String>,
    unionid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QqUserInfoResp {
    #[serde(default)]
    ret: i64,
    #[serde(default)]
    msg: String,
    nickname: Option<String>,
    figureurl_qq_2: Option<String>,
    figureurl_qq: Option<String>,
    figureurl_qq_1: Option<String>,
    figureurl_2: Option<String>,
    figureurl_1: Option<String>,
}
