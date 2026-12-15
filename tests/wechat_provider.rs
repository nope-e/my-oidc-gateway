use std::collections::HashMap;

use axum::extract::Query;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use url::Url;

use my_oidc_gateway::config::{AppConfig, UpstreamProviderConfig, WechatAuthMode, WechatSubjectMode};
use my_oidc_gateway::providers::wechat::WechatProvider;
use my_oidc_gateway::providers::{IdentityProvider, build_registry, synthesize_placeholder_email};

async fn spawn_mock_wechat_api() -> String {
    let app = Router::new()
        .route(
            "/sns/oauth2/access_token",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                match q.get("code").map(String::as_str) {
                    Some("code_with_unionid") => Json(json!({
                        "access_token": "wx_at_1",
                        "expires_in": 7200,
                        "openid": "oid_123",
                        "unionid": "uid_abc"
                    })),
                    Some("code_openid_only") => Json(json!({
                        "access_token": "wx_at_2",
                        "expires_in": 7200,
                        "openid": "oid_only_456"
                    })),
                    _ => Json(json!({
                        "errcode": 40029,
                        "errmsg": "invalid code"
                    })),
                }
            }),
        )
        .route(
            "/sns/userinfo",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("openid").map(String::as_str) == Some("oid_123") {
                    Json(json!({
                        "openid": "oid_123",
                        "nickname": "微信用户A",
                        "headimgurl": "https://thirdwx.qlogo.cn/avatar.png",
                        "unionid": "uid_abc"
                    }))
                } else {
                    Json(json!({
                        "openid": "oid_only_456",
                        "nickname": "微信用户B",
                        "headimgurl": ""
                    }))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[test]
fn wechat_toml_config_and_authorize_urls() {
    let toml = r#"
[server]
public_base_url = "https://gw.example.com"

[oidc]
allowed_redirect_uris = ["https://logto.example.com/callback/wx"]

[[providers]]
id = "wechat"
type = "wechat"
client_id = "logto-wx"
client_secret = "logto-wx-secret"
email_domain = "wechat.no-email.invalid"
email_fallback_mode = "always"
verify_placeholder_email = true
app_id = "wx_app_123"
app_secret = "wx_secret_456"
auth_mode = "qrconnect"
subject_mode = "unionid_or_openid"

[[providers]]
id = "wechat-mp"
type = "wechat"
client_id = "logto-wx-mp"
client_secret = "logto-wx-mp-secret"
email_domain = "wxmp.no-email.invalid"
app_id = "wx_mp_789"
app_secret = "wx_mp_secret"
auth_mode = "oauth2"
oauth2_scope = "snsapi_base"
subject_mode = "openid_only"
"#;

    let cfg = AppConfig::parse_toml(toml).expect("valid wechat toml");
    assert_eq!(cfg.providers.len(), 2);

    let http = reqwest::Client::new();
    let registry = build_registry(&cfg.providers, http).expect("registry builds");

    // 1. qrconnect authorize URL
    let qr_provider = registry.get("wechat").unwrap();
    let qr_url = qr_provider
        .driver
        .build_authorize_url("https://gw.example.com/wechat/callback", "st1")
        .unwrap();
    let parsed = Url::parse(&qr_url).unwrap();
    assert_eq!(parsed.host_str(), Some("open.weixin.qq.com"));
    assert_eq!(parsed.path(), "/connect/qrconnect");
    assert_eq!(parsed.fragment(), Some("wechat_redirect"));
    let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(params.get("appid").map(String::as_str), Some("wx_app_123"));
    assert_eq!(params.get("scope").map(String::as_str), Some("snsapi_login"));
    assert_eq!(params.get("state").map(String::as_str), Some("st1"));

    // 2. oauth2 authorize URL
    let mp_provider = registry.get("wechat-mp").unwrap();
    let mp_url = mp_provider
        .driver
        .build_authorize_url("https://gw.example.com/wechat-mp/callback", "st2")
        .unwrap();
    let parsed_mp = Url::parse(&mp_url).unwrap();
    assert_eq!(parsed_mp.path(), "/connect/oauth2/authorize");
    let mp_params: HashMap<_, _> = parsed_mp.query_pairs().into_owned().collect();
    assert_eq!(mp_params.get("scope").map(String::as_str), Some("snsapi_base"));
}

#[tokio::test]
async fn wechat_exchange_code_and_email_normalization() {
    let api_base = spawn_mock_wechat_api().await;
    let toml = format!(
        r#"
[server]
public_base_url = "https://gw.example.com"
[oidc]
allowed_redirect_uris = ["https://logto.example.com/callback/wx"]
[[providers]]
id = "wechat"
type = "wechat"
client_id = "c"
client_secret = "s"
email_domain = "wechat.no-email.invalid"
email_fallback_mode = "always"
verify_placeholder_email = true
app_id = "wx_app_1"
app_secret = "SUPER_SECRET_APP_SECRET"
api_base_url = "{api_base}"
subject_mode = "unionid_or_openid"
"#
    );

    let cfg = AppConfig::parse_toml(&toml).unwrap();
    let http = reqwest::Client::new();
    let registry = build_registry(&cfg.providers, http.clone()).unwrap();
    let reg = registry.get("wechat").unwrap();

    // 1. User with unionid -> sub = "unionid:uid_abc"
    let u1 = reg
        .driver
        .exchange_code("code_with_unionid", "https://gw.example.com/wechat/callback")
        .await
        .unwrap();
    assert_eq!(u1.subject_type, "unionid");
    assert_eq!(u1.sub, "unionid:uid_abc");
    assert_eq!(u1.name.as_deref(), Some("微信用户A"));
    assert_eq!(
        u1.picture.as_deref(),
        Some("https://thirdwx.qlogo.cn/avatar.png")
    );
    let oidc1 = reg.normalize_user(u1);
    assert_eq!(
        oidc1.email,
        synthesize_placeholder_email("wechat", "unionid", "unionid:uid_abc", "wechat.no-email.invalid")
    );
    assert!(oidc1.email_verified);

    // 2. User without unionid -> falls back to "openid:oid_only_456"
    let u2 = reg
        .driver
        .exchange_code("code_openid_only", "https://gw.example.com/wechat/callback")
        .await
        .unwrap();
    assert_eq!(u2.subject_type, "openid");
    assert_eq!(u2.sub, "openid:oid_only_456");
    assert_eq!(u2.name.as_deref(), Some("微信用户B"));
    assert!(u2.picture.is_none());

    // 3. unionid_only rejects missing unionid
    let UpstreamProviderConfig::Wechat(mut strict_cfg) = cfg.providers[0].upstream.clone() else {
        unreachable!();
    };
    strict_cfg.subject_mode = WechatSubjectMode::UnionidOnly;
    strict_cfg.auth_mode = WechatAuthMode::Qrconnect;
    let strict_provider = WechatProvider::new(strict_cfg.clone(), http.clone());
    assert!(
        strict_provider
            .exchange_code("code_openid_only", "https://gw.example.com/wechat/callback")
            .await
            .is_err()
    );

    // 4. Transport failure never leaks app_secret in error text
    strict_cfg.api_base_url = "http://127.0.0.1:1".to_string();
    let failing_provider = WechatProvider::new(strict_cfg, http);
    let err = failing_provider
        .exchange_code("some_code", "https://gw.example.com/wechat/callback")
        .await
        .unwrap_err();
    let err_msg = err.to_string();
    assert!(!err_msg.contains("SUPER_SECRET_APP_SECRET"));
    assert!(!err_msg.contains("some_code"));
}
