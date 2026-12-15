use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::config::{WechatAuthMode, WechatConfig, WechatSubjectMode};
use crate::error::AppError;
use crate::providers::{IdentityProvider, UpstreamUser};

pub struct WechatProvider {
    config: WechatConfig,
    http: reqwest::Client,
}

impl WechatProvider {
    pub fn new(config: WechatConfig, http: reqwest::Client) -> Self {
        Self { config, http }
    }

    fn api_base(&self) -> &str {
        self.config.api_base_url.trim_end_matches('/')
    }

    async fn exchange_oauth_token(&self, code: &str) -> Result<WechatTokenResp, AppError> {
        let mut url = Url::parse(&format!("{}/sns/oauth2/access_token", self.api_base()))
            .map_err(|e| AppError::Config(format!("invalid wechat api_base_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("appid", &self.config.app_id)
            .append_pair("secret", &self.config.app_secret)
            .append_pair("code", code)
            .append_pair("grant_type", "authorization_code");

        let resp: WechatTokenResp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| {
                // Always strip URL to prevent app_secret and code leakage.
                AppError::Upstream(format!(
                    "wechat access_token request failed: {}",
                    e.without_url()
                ))
            })?
            .json()
            .await
            .map_err(|e| {
                AppError::Upstream(format!(
                    "wechat access_token parse failed: {}",
                    e.without_url()
                ))
            })?;

        if resp.errcode != 0 {
            return Err(AppError::Upstream(format!(
                "wechat access_token error {}: {}",
                resp.errcode, resp.errmsg
            )));
        }

        Ok(resp)
    }

    async fn fetch_userinfo(
        &self,
        access_token: &str,
        openid: &str,
    ) -> Option<WechatUserInfoResp> {
        let mut url = Url::parse(&format!("{}/sns/userinfo", self.api_base())).ok()?;
        url.query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("openid", openid)
            .append_pair("lang", &self.config.lang);

        match self.http.get(url).send().await {
            Ok(resp) => match resp.json::<WechatUserInfoResp>().await {
                Ok(data) if data.errcode == 0 => Some(data),
                Ok(data) => {
                    tracing::warn!(
                        errcode = data.errcode,
                        errmsg = %data.errmsg,
                        "wechat sns/userinfo returned non-zero errcode"
                    );
                    None
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e.without_url(),
                        "failed to parse wechat sns/userinfo response"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    error = %e.without_url(),
                    "wechat sns/userinfo request failed"
                );
                None
            }
        }
    }
}

#[async_trait]
impl IdentityProvider for WechatProvider {
    fn kind(&self) -> &'static str {
        "wechat"
    }

    fn build_authorize_url(&self, callback_url: &str, state: &str) -> Result<String, AppError> {
        match self.config.auth_mode {
            WechatAuthMode::Qrconnect => {
                let mut url = Url::parse("https://open.weixin.qq.com/connect/qrconnect")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                url.query_pairs_mut()
                    .append_pair("appid", &self.config.app_id)
                    .append_pair("redirect_uri", callback_url)
                    .append_pair("response_type", "code")
                    .append_pair("scope", "snsapi_login")
                    .append_pair("state", state);
                url.set_fragment(Some("wechat_redirect"));
                Ok(url.to_string())
            }
            WechatAuthMode::Oauth2 => {
                let mut url = Url::parse("https://open.weixin.qq.com/connect/oauth2/authorize")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                url.query_pairs_mut()
                    .append_pair("appid", &self.config.app_id)
                    .append_pair("redirect_uri", callback_url)
                    .append_pair("response_type", "code")
                    .append_pair("scope", &self.config.oauth2_scope)
                    .append_pair("state", state);
                url.set_fragment(Some("wechat_redirect"));
                Ok(url.to_string())
            }
        }
    }

    async fn exchange_code(&self, code: &str, _callback_url: &str) -> Result<UpstreamUser, AppError> {
        let token_resp = self.exchange_oauth_token(code).await?;

        let access_token = non_empty(token_resp.access_token.as_deref())
            .ok_or_else(|| AppError::Upstream("wechat returned empty access_token".into()))?;
        let openid = non_empty(token_resp.openid.as_deref())
            .ok_or_else(|| AppError::Upstream("wechat returned empty openid".into()))?;

        let skip_userinfo = self.config.auth_mode == WechatAuthMode::Oauth2
            && self.config.oauth2_scope.trim() == "snsapi_base";

        let profile = if skip_userinfo {
            None
        } else {
            self.fetch_userinfo(&access_token, &openid).await
        };

        let unionid = profile
            .as_ref()
            .and_then(|p| non_empty(p.unionid.as_deref()))
            .or_else(|| non_empty(token_resp.unionid.as_deref()));

        let (subject_type, sub) = match self.config.subject_mode {
            WechatSubjectMode::UnionidOrOpenid => match unionid {
                Some(uid) => ("unionid".to_string(), format!("unionid:{uid}")),
                None => ("openid".to_string(), format!("openid:{openid}")),
            },
            WechatSubjectMode::UnionidOnly => {
                let uid = unionid.ok_or_else(|| {
                    AppError::Upstream(
                        "wechat did not return unionid (required by subject_mode=unionid_only)"
                            .into(),
                    )
                })?;
                ("unionid".to_string(), uid)
            }
            WechatSubjectMode::OpenidOnly => ("openid".to_string(), openid),
        };

        let name = profile
            .as_ref()
            .and_then(|p| non_empty(p.nickname.as_deref()));
        let picture = profile
            .as_ref()
            .and_then(|p| non_empty(p.headimgurl.as_deref()));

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

fn non_empty(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

#[derive(Debug, Deserialize)]
struct WechatTokenResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    access_token: Option<String>,
    openid: Option<String>,
    unionid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WechatUserInfoResp {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: String,
    nickname: Option<String>,
    headimgurl: Option<String>,
    unionid: Option<String>,
}
