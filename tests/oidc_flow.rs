use std::collections::HashMap;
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
use my_oidc_gateway::oidc::store::OidcStore;
use my_oidc_gateway::oidc::{AppState, build_router};
use my_oidc_gateway::providers::{IdentityProvider, RegisteredProvider, UpstreamUser};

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
            Err(AppError::Upstream("bad code".into()))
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
    email: String,
    email_verified: bool,
}

fn sample_toml() -> &'static str {
    r#"
[server]
listen_addr = "127.0.0.1:0"
public_base_url = "https://gw.example.com/"

[oidc]
token_ttl_secs = 300
code_ttl_secs = 300
allowed_redirect_uris = ["https://logto.example.com/callback/test"]

[[providers]]
id = "wecom"
type = "wecom"
client_id = "logto-wecom"
client_secret = "secret-wecom"
email_domain = "wecom.no-email.local"
email_fallback_mode = "when_missing"
force_email_verified = true
corp_id = "ww123"
agent_id = "1000001"
corp_secret = "corp-sec"

[[providers]]
id = "qq-corp"
type = "wecom"
client_id = "logto-qq"
client_secret = "secret-qq"
email_domain = "@qq.no-email.local"
email_fallback_mode = "always"
force_email_verified = true
corp_id = "ww456"
agent_id = "1000002"
corp_secret = "corp-sec-2"
"#
}

#[tokio::test]
async fn full_oidc_flow_synthesizes_provider_email_and_verifies_jwt() {
    let config = Arc::new(AppConfig::parse_toml(sample_toml()).expect("valid toml"));
    assert_eq!(config.server.public_base_url, "https://gw.example.com");
    assert_eq!(config.providers[1].email_domain, "qq.no-email.local");

    let keys = Arc::new(KeyManager::from_config(None, Some("test-kid")).unwrap());
    let store = Arc::new(OidcStore::new());

    let mut providers = HashMap::new();
    // Provider 1 ("wecom"): upstream returns NO email -> should synthesize `{sub}@wecom.no-email.local`
    providers.insert(
        "wecom".to_string(),
        Arc::new(RegisteredProvider {
            config: config.providers[0].clone(),
            driver: Arc::new(MockProvider {
                user: UpstreamUser {
                    sub: "ZhangSan_01".into(),
                    name: Some("张三".into()),
                    preferred_username: Some("zhangsan".into()),
                    picture: Some("https://img.example.com/1.png".into()),
                    email: None,
                    email_verified: None,
                },
            }),
        }),
    );
    // Provider 2 ("qq-corp"): fallback_mode = always -> ignores upstream email, uses `qq.no-email.local`
    providers.insert(
        "qq-corp".to_string(),
        Arc::new(RegisteredProvider {
            config: config.providers[1].clone(),
            driver: Arc::new(MockProvider {
                user: UpstreamUser {
                    sub: "OpenID_999".into(),
                    name: Some("QQ User".into()),
                    preferred_username: None,
                    picture: None,
                    email: Some("real@qq.com".into()),
                    email_verified: Some(false),
                },
            }),
        }),
    );

    let app = build_router(AppState {
        config,
        keys: keys.clone(),
        store,
        providers: Arc::new(providers),
    });

    // 1. Discovery endpoint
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
    assert_eq!(disc["jwks_uri"], "https://gw.example.com/jwks.json");

    // 2. JWKS endpoint
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/jwks.json").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let jwks_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let jwks: serde_json::Value = serde_json::from_slice(&jwks_bytes).unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kid"], "test-kid");
    let n = jwk["n"].as_str().unwrap();
    let e = jwk["e"].as_str().unwrap();

    // 3. Authorize with PKCE S256
    let verifier = "super-secret-pkce-verifier-string-1234567890";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let authorize_uri = format!(
        "/wecom/authorize?response_type=code&client_id=logto-wecom&redirect_uri={}&state=logto-state-1&nonce=nonce-abc&code_challenge={}&code_challenge_method=S256",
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
    let upstream_loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let upstream_url = Url::parse(upstream_loc).unwrap();
    let upstream_state = upstream_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // 4. Upstream callback -> redirects back to Logto with gw_code
    let cb_uri = format!("/wecom/callback?code=good_upstream_code&state={upstream_state}");
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(cb_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let logto_loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let logto_url = Url::parse(logto_loc).unwrap();
    assert_eq!(logto_url.origin().ascii_serialization(), "https://logto.example.com");
    let gw_code = logto_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let returned_state = logto_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(returned_state, "logto-state-1");

    // 5. Token endpoint (using Basic auth + PKCE verifier)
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
    let token_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let token_json: serde_json::Value = serde_json::from_slice(&token_bytes).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();
    let access_token = token_json["access_token"].as_str().unwrap();

    // Verify RS256 JWT signature using the published JWKS (n, e)
    let decoding_key = DecodingKey::from_rsa_components(n, e).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&["logto-wecom"]);
    validation.set_issuer(&["https://gw.example.com/wecom"]);
    let decoded = jsonwebtoken::decode::<DecodedIdToken>(id_token, &decoding_key, &validation)
        .expect("id_token must verify against /jwks.json");
    assert_eq!(decoded.claims.sub, "ZhangSan_01");
    assert_eq!(decoded.claims.iss, "https://gw.example.com/wecom");
    assert_eq!(decoded.claims.aud, "logto-wecom");
    assert_eq!(decoded.claims.nonce.as_deref(), Some("nonce-abc"));
    assert_eq!(decoded.claims.name.as_deref(), Some("张三"));
    assert_eq!(decoded.claims.email, "zhangsan_01@wecom.no-email.local");
    assert!(decoded.claims.email_verified);

    // 6. UserInfo endpoint
    let resp = app
        .clone()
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
    let ui_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let ui: serde_json::Value = serde_json::from_slice(&ui_bytes).unwrap();
    assert_eq!(ui["sub"], "ZhangSan_01");
    assert_eq!(ui["email"], "zhangsan_01@wecom.no-email.local");
    assert_eq!(ui["email_verified"], true);

    // 7. Verify second provider's `always` email fallback mode with its own suffix
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/qq-corp/authorize?response_type=code&client_id=logto-qq&redirect_uri=https%3A%2F%2Flogto.example.com%2Fcallback%2Ftest&state=s2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let st = Url::parse(loc)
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
                .uri(format!("/qq-corp/callback?code=good_upstream_code&state={st}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let loc2 = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let code2 = Url::parse(loc2)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let form2 = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code2)
        .append_pair("client_id", "logto-qq")
        .append_pair("client_secret", "secret-qq")
        .finish();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/qq-corp/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tk2: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/qq-corp/userinfo")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", tk2["access_token"].as_str().unwrap()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ui2: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ui2["email"], "openid_999@qq.no-email.local");
    assert_eq!(ui2["email_verified"], true);
}
