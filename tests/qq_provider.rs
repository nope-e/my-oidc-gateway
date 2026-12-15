use std::collections::HashMap;

use axum::extract::Query;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use url::Url;

use my_oidc_gateway::config::{AppConfig, QqSubjectMode, UpstreamProviderConfig};
use my_oidc_gateway::providers::qq::QqProvider;
use my_oidc_gateway::providers::{IdentityProvider, build_registry, synthesize_placeholder_email};

async fn spawn_mock_qq_api() -> String {
    let app = Router::new()
        .route(
            "/oauth2.0/token",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                match q.get("code").map(String::as_str) {
                    Some("json_code") => {
                        r#"{"access_token":"qq_at_json","expires_in":"7776000","refresh_token":"rt"}"#
                            .to_string()
                    }
                    Some("legacy_form_code") => {
                        "access_token=qq_at_jsonp&expires_in=7776000&refresh_token=rt".to_string()
                    }
                    _ => r#"{"error":100020,"error_description":"code is reused error"}"#.to_string(),
                }
            }),
        )
        .route(
            "/oauth2.0/me",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let want_unionid = q.get("unionid").map(String::as_str) == Some("1");
                match q.get("access_token").map(String::as_str) {
                    Some("qq_at_json") if want_unionid => {
                        r#"{"client_id":"102000000","openid":"QQ_OPENID_1","unionid":"QQ_UID_1"}"#
                            .to_string()
                    }
                    Some("qq_at_json") => {
                        r#"{"client_id":"102000000","openid":"QQ_OPENID_1"}"#.to_string()
                    }
                    Some("qq_at_jsonp") => {
                        r#"callback( {"client_id":"102000000","openid":"QQ_OPENID_2"} );"#
                            .to_string()
                    }
                    _ => r#"{"error":100016,"error_description":"invalid token"}"#.to_string(),
                }
            }),
        )
        .route(
            "/user/get_user_info",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("openid").map(String::as_str) == Some("QQ_OPENID_1") {
                    Json(json!({
                        "ret": 0,
                        "msg": "",
                        "nickname": "QQ用户A",
                        "figureurl_qq_1": "https://q.qlogo.cn/40.png",
                        "figureurl_qq_2": "https://q.qlogo.cn/100.png"
                    }))
                } else {
                    Json(json!({
                        "ret": 0,
                        "msg": "",
                        "nickname": "QQ用户B",
                        "figureurl_qq_1": "https://q.qlogo.cn/b40.png",
                        "figureurl_qq_2": ""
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
fn qq_toml_config_and_authorize_url() {
    let toml = r#"
[server]
public_base_url = "https://gw.example.com"

[oidc]
allowed_redirect_uris = ["https://logto.example.com/callback/qq"]

[[providers]]
id = "qq"
type = "qq"
client_id = "logto-qq"
client_secret = "logto-qq-secret"
email_domain = "qq.no-email.invalid"
email_fallback_mode = "always"
verify_placeholder_email = true
app_id = "102000000"
app_key = "qq-app-key"
display = "mobile"
"#;

    let cfg = AppConfig::parse_toml(toml).expect("valid qq toml");
    let http = reqwest::Client::new();
    let registry = build_registry(&cfg.providers, http).expect("registry builds");
    let qq = registry.get("qq").unwrap();

    let auth_url = qq
        .driver
        .build_authorize_url("https://gw.example.com/qq/callback", "st-qq")
        .unwrap();
    let parsed = Url::parse(&auth_url).unwrap();
    assert_eq!(parsed.host_str(), Some("graph.qq.com"));
    assert_eq!(parsed.path(), "/oauth2.0/authorize");
    let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(params.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(params.get("client_id").map(String::as_str), Some("102000000"));
    assert_eq!(params.get("scope").map(String::as_str), Some("get_user_info"));
    assert_eq!(params.get("display").map(String::as_str), Some("mobile"));
    assert_eq!(params.get("state").map(String::as_str), Some("st-qq"));
}

#[tokio::test]
async fn qq_exchange_code_json_jsonp_unionid_and_secret_redaction() {
    let api_base = spawn_mock_qq_api().await;
    let toml = format!(
        r#"
[server]
public_base_url = "https://gw.example.com"
[oidc]
allowed_redirect_uris = ["https://logto.example.com/callback/qq"]
[[providers]]
id = "qq"
type = "qq"
client_id = "c"
client_secret = "s"
email_domain = "qq.no-email.invalid"
email_fallback_mode = "always"
verify_placeholder_email = true
app_id = "102000000"
app_key = "SUPER_SECRET_QQ_APP_KEY"
api_base_url = "{api_base}"
subject_mode = "openid_only"
"#
    );

    let cfg = AppConfig::parse_toml(&toml).unwrap();
    let http = reqwest::Client::new();
    let registry = build_registry(&cfg.providers, http.clone()).unwrap();
    let reg = registry.get("qq").unwrap();

    // 1. Default openid_only with JSON response
    let u1 = reg
        .driver
        .exchange_code("json_code", "https://gw.example.com/qq/callback")
        .await
        .unwrap();
    assert_eq!(u1.subject_type, "openid");
    assert_eq!(u1.sub, "QQ_OPENID_1");
    assert_eq!(u1.name.as_deref(), Some("QQ用户A"));
    assert_eq!(u1.picture.as_deref(), Some("https://q.qlogo.cn/100.png"));
    let oidc1 = reg.normalize_user(u1);
    assert_eq!(
        oidc1.email,
        synthesize_placeholder_email("qq", "openid", "QQ_OPENID_1", "qq.no-email.invalid")
    );
    assert!(oidc1.email_verified);

    // 2. Legacy form-urlencoded token + JSONP callback(...) /oauth2.0/me
    let u2 = reg
        .driver
        .exchange_code("legacy_form_code", "https://gw.example.com/qq/callback")
        .await
        .unwrap();
    assert_eq!(u2.subject_type, "openid");
    assert_eq!(u2.sub, "QQ_OPENID_2");
    assert_eq!(u2.name.as_deref(), Some("QQ用户B"));
    assert_eq!(u2.picture.as_deref(), Some("https://q.qlogo.cn/b40.png"));

    // 3. unionid_or_openid sends unionid=1 and uses namespaced unionid
    let UpstreamProviderConfig::Qq(mut union_cfg) = cfg.providers[0].upstream.clone() else {
        unreachable!();
    };
    union_cfg.subject_mode = QqSubjectMode::UnionidOrOpenid;
    let union_provider = QqProvider::new(union_cfg.clone(), http.clone());
    let u3 = union_provider
        .exchange_code("json_code", "https://gw.example.com/qq/callback")
        .await
        .unwrap();
    assert_eq!(u3.subject_type, "unionid");
    assert_eq!(u3.sub, "unionid:QQ_UID_1");

    // 4. unionid_only rejects when QQ does not return unionid
    union_cfg.subject_mode = QqSubjectMode::UnionidOnly;
    let strict_provider = QqProvider::new(union_cfg.clone(), http.clone());
    assert!(
        strict_provider
            .exchange_code("legacy_form_code", "https://gw.example.com/qq/callback")
            .await
            .is_err()
    );

    // 5. Transport failure never leaks app_key or code
    union_cfg.api_base_url = "http://127.0.0.1:1".to_string();
    let failing_provider = QqProvider::new(union_cfg, http);
    let err = failing_provider
        .exchange_code("secret_qq_code", "https://gw.example.com/qq/callback")
        .await
        .unwrap_err();
    let err_msg = err.to_string();
    assert!(!err_msg.contains("SUPER_SECRET_QQ_APP_KEY"));
    assert!(!err_msg.contains("secret_qq_code"));
}
