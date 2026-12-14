use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

use my_oidc_gateway::config::AppConfig;
use my_oidc_gateway::error::AppError;
use my_oidc_gateway::oidc::crypto::KeyManager;
use my_oidc_gateway::oidc::store::{OidcStore, RateLimiter};
use my_oidc_gateway::oidc::{AppState, build_router};
use my_oidc_gateway::providers::{
    IdentityProvider, RegisteredProvider, UpstreamUser, synthesize_placeholder_email,
};

struct MockProvider {
    user: UpstreamUser,
}

#[async_trait]
impl IdentityProvider for MockProvider {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn build_authorize_url(&self, callback_url: &str, state: &str) -> Result<String, AppError> {
        let mut url = Url::parse("https://upstream.example.test/authorize").unwrap();
        url.query_pairs_mut()
            .append_pair("redirect_uri", callback_url)
            .append_pair("state", state);
        Ok(url.to_string())
    }

    async fn exchange_code(&self, code: &str, _callback_url: &str) -> Result<UpstreamUser, AppError> {
        if code == "good_upstream_code" {
            Ok(self.user.clone())
        } else {
            Err(AppError::Upstream(
                "sensitive internal upstream detail with secret=SHOULD_NOT_LEAK".into(),
            ))
        }
    }
}

#[derive(Debug, Deserialize)]
struct DecodedIdToken {
    iss: String,
    sub: String,
    aud: String,
    nonce: Option<String>,
    name: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
}

fn sample_toml() -> &'static str {
    r#"
[server]
listen_addr = "127.0.0.1:0"
public_base_url = "https://gw.example.com/"
rate_limit_rpm = 1000

[oidc]
token_ttl_secs = 300
code_ttl_secs = 300
max_store_entries = 100
allowed_redirect_uris = ["https://logto.example.com/callback/test"]

[[providers]]
id = "wecom"
type = "wecom"
client_id = "logto-wecom"
client_secret = "secret-wecom"
email_domain = "wecom.no-email.invalid"
email_fallback_mode = "when_missing"
verify_placeholder_email = true
corp_id = "ww123"
agent_id = "1000001"
corp_secret = "corp-sec"

[[providers]]
id = "qq-corp"
type = "wecom"
client_id = "logto-qq"
client_secret = "secret-qq"
email_domain = "@qq.no-email.invalid"
email_fallback_mode = "always"
verify_placeholder_email = true
corp_id = "ww456"
agent_id = "1000002"
corp_secret = "corp-sec-2"
"#
}

fn extract_tx_cookie(set_cookie_header: &str) -> String {
    set_cookie_header
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string()
}

fn build_test_app(wecom_user: UpstreamUser, qq_user: UpstreamUser) -> (axum::Router, Arc<KeyManager>) {
    let config = Arc::new(AppConfig::parse_toml(sample_toml()).expect("valid toml"));
    let keys = Arc::new(KeyManager::from_config(None, Some("test-kid")).unwrap());
    let store = Arc::new(OidcStore::new(config.oidc.max_store_entries));
    let rate_limiter = Arc::new(RateLimiter::new(config.server.rate_limit_rpm));

    let mut providers = HashMap::new();
    providers.insert(
        "wecom".to_string(),
        Arc::new(RegisteredProvider {
            config: config.providers[0].clone(),
            driver: Arc::new(MockProvider { user: wecom_user }),
        }),
    );
    providers.insert(
        "qq-corp".to_string(),
        Arc::new(RegisteredProvider {
            config: config.providers[1].clone(),
            driver: Arc::new(MockProvider { user: qq_user }),
        }),
    );

    let app = build_router(AppState {
        config,
        keys: keys.clone(),
        store,
        providers: Arc::new(providers),
        rate_limiter,
    });
    (app, keys)
}

#[test]
fn config_rejects_empty_or_insecure_or_fragment_redirect_uris() {
    let empty_allowlist = r#"
[server]
public_base_url = "https://gw.example.com"
[oidc]
[[providers]]
id = "wecom"
type = "wecom"
client_id = "c"
client_secret = "s"
email_domain = "wecom.invalid"
corp_id = "1"
agent_id = "2"
corp_secret = "3"
"#;
    assert!(AppConfig::parse_toml(empty_allowlist).is_err());

    let insecure_http = r#"
[server]
public_base_url = "https://gw.example.com"
[oidc]
allowed_redirect_uris = ["http://logto.example.com/callback"]
[[providers]]
id = "wecom"
type = "wecom"
client_id = "c"
client_secret = "s"
email_domain = "wecom.invalid"
corp_id = "1"
agent_id = "2"
corp_secret = "3"
"#;
    assert!(AppConfig::parse_toml(insecure_http).is_err());

    let with_fragment = r#"
[server]
public_base_url = "https://gw.example.com"
[oidc]
allowed_redirect_uris = ["https://logto.example.com/callback#frag"]
[[providers]]
id = "wecom"
type = "wecom"
client_id = "c"
client_secret = "s"
email_domain = "wecom.invalid"
corp_id = "1"
agent_id = "2"
corp_secret = "3"
"#;
    assert!(AppConfig::parse_toml(with_fragment).is_err());

    // Loopback http is allowed for local development.
    let loopback_http = r#"
[server]
public_base_url = "http://localhost:8080"
[oidc]
allowed_redirect_uris = ["http://localhost:3001/callback"]
[[providers]]
id = "wecom"
type = "wecom"
client_id = "c"
client_secret = "s"
email_domain = "wecom.invalid"
corp_id = "1"
agent_id = "2"
corp_secret = "3"
"#;
    assert!(AppConfig::parse_toml(loopback_http).is_ok());
}

#[test]
fn placeholder_email_has_no_normalization_collisions() {
    let subs = ["User.A", "user.a", "user+a", "user_a"];
    let emails: HashSet<String> = subs
        .iter()
        .map(|s| synthesize_placeholder_email("wecom", "userid", s, "wecom.no-email.invalid"))
        .collect();
    assert_eq!(emails.len(), subs.len());

    // Different subject types or providers also never collide.
    let e_userid = synthesize_placeholder_email("wecom", "userid", "abc", "wecom.invalid");
    let e_openid = synthesize_placeholder_email("wecom", "openid", "abc", "wecom.invalid");
    let e_other_provider = synthesize_placeholder_email("wechat", "userid", "abc", "wecom.invalid");
    assert_ne!(e_userid, e_openid);
    assert_ne!(e_userid, e_other_provider);
}

#[tokio::test]
async fn full_oidc_flow_with_cookie_pkce_scopes_and_email_policies() {
    let (app, _keys) = build_test_app(
        UpstreamUser {
            subject_type: "userid".into(),
            sub: "ZhangSan_01".into(),
            name: Some("张三".into()),
            preferred_username: Some("zhangsan".into()),
            picture: Some("https://img.example.com/1.png".into()),
            email: None,
            email_verified: None,
        },
        UpstreamUser {
            subject_type: "openid".into(),
            sub: "openid:OpenID_999".into(),
            name: Some("QQ User".into()),
            preferred_username: None,
            picture: None,
            email: Some("real@qq.com".into()),
            email_verified: Some(false),
        },
    );

    // 1. Discovery endpoint advertises S256-only PKCE
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let disc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(disc["issuer"], "https://gw.example.com/wecom");
    assert_eq!(disc["code_challenge_methods_supported"], serde_json::json!(["S256"]));

    // 2. JWKS endpoint
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/jwks.json").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let jwks: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let n = jwks["keys"][0]["n"].as_str().unwrap();
    let e = jwks["keys"][0]["e"].as_str().unwrap();

    // 3. Authorize with PKCE S256 & full scopes -> sets __Host-oidc_gw_tx cookie
    let verifier = "super-secret-pkce-verifier-string-1234567890-abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let authorize_uri = format!(
        "/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid%20profile%20email&redirect_uri={}&state=logto-state-1&nonce=nonce-abc&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(b"https://logto.example.com/callback/test")
            .collect::<String>(),
        challenge
    );
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(authorize_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.starts_with("__Host-oidc_gw_tx="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = extract_tx_cookie(set_cookie);

    let upstream_loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let upstream_state = Url::parse(upstream_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // 4. Upstream callback with valid browser cookie
    let cb_uri = format!("/wecom/callback?code=good_upstream_code&state={upstream_state}");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(cb_uri)
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let logto_loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let gw_code = Url::parse(logto_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // 5. Token endpoint with mandatory redirect_uri, Basic auth, and PKCE verifier
    let basic = BASE64_STANDARD.encode("logto-wecom:secret-wecom");
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &gw_code)
        .append_pair("redirect_uri", "https://logto.example.com/callback/test")
        .append_pair("code_verifier", verifier)
        .finish();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/wecom/token")
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let token_json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();
    let access_token = token_json["access_token"].as_str().unwrap();

    let decoding_key = DecodingKey::from_rsa_components(n, e).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&["logto-wecom"]);
    validation.set_issuer(&["https://gw.example.com/wecom"]);
    let decoded = jsonwebtoken::decode::<DecodedIdToken>(id_token, &decoding_key, &validation)
        .expect("id_token must verify against /jwks.json");
    let expected_email =
        synthesize_placeholder_email("wecom", "userid", "ZhangSan_01", "wecom.no-email.invalid");
    assert_eq!(decoded.claims.iss, "https://gw.example.com/wecom");
    assert_eq!(decoded.claims.aud, "logto-wecom");
    assert_eq!(decoded.claims.sub, "ZhangSan_01");
    assert_eq!(decoded.claims.nonce.as_deref(), Some("nonce-abc"));
    assert_eq!(decoded.claims.name.as_deref(), Some("张三"));
    assert_eq!(decoded.claims.email.as_deref(), Some(expected_email.as_str()));
    assert_eq!(decoded.claims.email_verified, Some(true));

    // 6. UserInfo returns scoped claims
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/wecom/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ui: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ui["email"], expected_email);
    assert_eq!(ui["email_verified"], true);
}

#[tokio::test]
async fn security_regressions_are_enforced() {
    let (app, _keys) = build_test_app(
        // Real unverified email returned by upstream -> must NOT be force-verified!
        UpstreamUser {
            subject_type: "userid".into(),
            sub: "real_mail_user".into(),
            name: Some("Real Mail".into()),
            preferred_username: None,
            picture: None,
            email: Some("alice@corp.example.com".into()),
            email_verified: None,
        },
        UpstreamUser {
            subject_type: "openid".into(),
            sub: "openid:u2".into(),
            name: Some("U2".into()),
            preferred_username: None,
            picture: None,
            email: None,
            email_verified: None,
        },
    );

    // 1. Missing `openid` scope is rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=email&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. PKCE `plain` method is rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest&code_challenge=abc&code_challenge_method=plain")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Callback without browser cookie is rejected (login CSRF)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest&state=s1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let st = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wecom/callback?code=good_upstream_code&state={st}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. Upstream error never leaks internal details/secrets to HTTP response
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = extract_tx_cookie(resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let st = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wecom/callback?code=bad_code&state={st}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let err_body = String::from_utf8(
        resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(!err_body.contains("SHOULD_NOT_LEAK"));

    // 5. Token exchange without redirect_uri is rejected; spurious code_verifier without challenge is rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = extract_tx_cookie(resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let st = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wecom/callback?code=good_upstream_code&state={st}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let gw_code = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Missing redirect_uri -> rejected (before consuming code)
    let form_no_redir = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &gw_code)
        .append_pair("client_id", "logto-wecom")
        .append_pair("client_secret", "secret-wecom")
        .finish();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/wecom/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_no_redir))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Spurious code_verifier when no code_challenge was sent -> rejected
    let form_spurious_pkce = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &gw_code)
        .append_pair("redirect_uri", "https://logto.example.com/callback/test")
        .append_pair("client_id", "logto-wecom")
        .append_pair("client_secret", "secret-wecom")
        .append_pair("code_verifier", "spurious-verifier-value-1234567890123456789012345")
        .finish();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/wecom/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_spurious_pkce))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 6. Real unverified email stays email_verified=false, and `scope=openid` omits email/profile
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wecom/authorize?response_type=code&client_id=logto-wecom&scope=openid%20email&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = extract_tx_cookie(resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let st = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wecom/callback?code=good_upstream_code&state={st}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let gw_code = Url::parse(resp.headers().get(header::LOCATION).unwrap().to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let form_ok = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &gw_code)
        .append_pair("redirect_uri", "https://logto.example.com/callback/test")
        .append_pair("client_id", "logto-wecom")
        .append_pair("client_secret", "secret-wecom")
        .finish();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/wecom/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_ok))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tk: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/wecom/userinfo")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", tk["access_token"].as_str().unwrap()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ui: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ui["email"], "alice@corp.example.com");
    assert_eq!(ui["email_verified"], false);
    // `profile` scope was not requested -> `name` must be omitted
    assert!(ui.get("name").is_none());
}
