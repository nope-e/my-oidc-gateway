pub mod crypto;
pub mod store;

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::oidc::crypto::{IdTokenClaims, KeyManager, now_unix_secs, random_token, verify_pkce};
use crate::oidc::store::{AccessTokenEntry, AuthCodeEntry, AuthSession, OidcStore};
use crate::providers::{ProviderRegistry, RegisteredProvider};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub keys: Arc<KeyManager>,
    pub store: Arc<OidcStore>,
    pub providers: Arc<ProviderRegistry>,
}

impl AppState {
    pub fn provider(&self, provider_id: &str) -> Result<Arc<RegisteredProvider>, AppError> {
        self.providers
            .get(provider_id)
            .cloned()
            .ok_or_else(|| AppError::UnknownProvider(format!("provider '{provider_id}' not found")))
    }

    pub fn issuer(&self, provider_id: &str) -> String {
        format!("{}/{}", self.config.server.public_base_url, provider_id)
    }

    pub fn callback_url(&self, provider_id: &str) -> String {
        format!(
            "{}/{}/callback",
            self.config.server.public_base_url, provider_id
        )
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/jwks.json", get(jwks))
        .route("/{provider}/jwks.json", get(provider_jwks))
        .route(
            "/{provider}/.well-known/openid-configuration",
            get(discovery),
        )
        .route("/{provider}/authorize", get(authorize))
        .route("/{provider}/callback", get(callback))
        .route("/{provider}/token", post(token))
        .route("/{provider}/userinfo", get(userinfo).post(userinfo))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn jwks(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.keys.jwks())
}

async fn provider_jwks(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let _ = state.provider(&provider_id)?;
    Ok(Json(state.keys.jwks()))
}

#[derive(Debug, Serialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    response_types_supported: &'static [&'static str],
    grant_types_supported: &'static [&'static str],
    subject_types_supported: &'static [&'static str],
    id_token_signing_alg_values_supported: &'static [&'static str],
    scopes_supported: &'static [&'static str],
    token_endpoint_auth_methods_supported: &'static [&'static str],
    claims_supported: &'static [&'static str],
    code_challenge_methods_supported: &'static [&'static str],
}

async fn discovery(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let _ = state.provider(&provider_id)?;
    let issuer = state.issuer(&provider_id);
    let doc = DiscoveryDocument {
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        jwks_uri: format!("{}/jwks.json", state.config.server.public_base_url),
        issuer,
        response_types_supported: &["code"],
        grant_types_supported: &["authorization_code"],
        subject_types_supported: &["public"],
        id_token_signing_alg_values_supported: &["RS256"],
        scopes_supported: &["openid", "profile", "email"],
        token_endpoint_auth_methods_supported: &["client_secret_basic", "client_secret_post"],
        claims_supported: &[
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "nonce",
            "name",
            "preferred_username",
            "picture",
            "email",
            "email_verified",
        ],
        code_challenge_methods_supported: &["S256", "plain"],
    };
    Ok(Json(doc))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    #[allow(dead_code)]
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

async fn authorize(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    let provider = state.provider(&provider_id)?;

    if query.response_type != "code" {
        return Err(AppError::InvalidRequest(
            "only response_type=code is supported".into(),
        ));
    }
    if query.client_id != provider.config.client_id {
        return Err(AppError::InvalidClient("unknown client_id".into()));
    }
    validate_redirect_uri(&state.config, &provider, &query.redirect_uri)?;

    if let Some(method) = query.code_challenge_method.as_deref()
        && !matches!(method, "S256" | "plain")
    {
        return Err(AppError::InvalidRequest(format!(
            "unsupported code_challenge_method '{method}'"
        )));
    }

    let upstream_state = random_token(24);
    let session = AuthSession {
        provider_id: provider_id.clone(),
        client_id: query.client_id,
        redirect_uri: query.redirect_uri,
        client_state: query.state,
        nonce: query.nonce,
        code_challenge: query.code_challenge,
        code_challenge_method: query.code_challenge_method,
        expires_at: OidcStore::expiry_from_secs(state.config.oidc.code_ttl_secs),
    };

    state
        .store
        .insert_session(upstream_state.clone(), session)
        .await;

    let cb = state.callback_url(&provider_id);
    let upstream_url = provider.driver.build_authorize_url(&cb, &upstream_state)?;
    tracing::debug!(provider_id = %provider_id, "redirecting user to upstream provider");
    Ok(Redirect::temporary(&upstream_url).into_response())
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let provider = state.provider(&provider_id)?;

    let upstream_state = query
        .state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidRequest("missing state parameter".into()))?;

    let session = state
        .store
        .take_session(upstream_state)
        .await
        .ok_or_else(|| AppError::InvalidGrant("invalid or expired auth session".into()))?;

    if session.provider_id != provider_id {
        return Err(AppError::InvalidGrant(
            "auth session does not match provider".into(),
        ));
    }

    if let Some(err) = query.error {
        return redirect_with_error(
            &session.redirect_uri,
            session.client_state.as_deref(),
            &err,
            query.error_description.as_deref(),
        );
    }

    let upstream_code = query
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidRequest("missing code parameter from upstream".into()))?;

    let cb = state.callback_url(&provider_id);
    let upstream_user = provider.driver.exchange_code(upstream_code, &cb).await?;
    let oidc_user = provider.normalize_user(upstream_user);

    tracing::info!(
        provider_id = %provider_id,
        sub = %oidc_user.sub,
        email = %oidc_user.email,
        email_verified = oidc_user.email_verified,
        "upstream authentication succeeded"
    );

    let gw_code = random_token(32);
    state
        .store
        .insert_code(
            gw_code.clone(),
            AuthCodeEntry {
                provider_id: provider_id.clone(),
                client_id: session.client_id,
                redirect_uri: session.redirect_uri.clone(),
                nonce: session.nonce,
                code_challenge: session.code_challenge,
                code_challenge_method: session.code_challenge_method,
                user: oidc_user,
                expires_at: OidcStore::expiry_from_secs(state.config.oidc.code_ttl_secs),
            },
        )
        .await;

    let mut target = Url::parse(&session.redirect_uri)
        .map_err(|e| AppError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &gw_code);
        if let Some(client_state) = session.client_state.as_deref() {
            pairs.append_pair("state", client_state);
        }
    }

    Ok(Redirect::temporary(target.as_str()).into_response())
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    id_token: String,
}

async fn token(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Result<Response, AppError> {
    let provider = state.provider(&provider_id)?;

    if form.grant_type != "authorization_code" {
        return Err(AppError::InvalidGrant(
            "only grant_type=authorization_code is supported".into(),
        ));
    }

    let (client_id, client_secret) = extract_client_credentials(&headers, &form)?;
    if client_id != provider.config.client_id || client_secret != provider.config.client_secret {
        return Err(AppError::InvalidClient(
            "invalid client_id or client_secret".into(),
        ));
    }

    let code_entry = state
        .store
        .take_code(&form.code)
        .await
        .ok_or_else(|| AppError::InvalidGrant("invalid or expired authorization code".into()))?;

    if code_entry.provider_id != provider_id || code_entry.client_id != client_id {
        return Err(AppError::InvalidGrant(
            "authorization code does not match client or provider".into(),
        ));
    }

    if let Some(redirect_uri) = form.redirect_uri.as_deref()
        && redirect_uri != code_entry.redirect_uri
    {
        return Err(AppError::InvalidGrant("redirect_uri mismatch".into()));
    }

    if let Some(challenge) = code_entry.code_challenge.as_deref() {
        let verifier = form
            .code_verifier
            .as_deref()
            .ok_or_else(|| AppError::InvalidGrant("missing PKCE code_verifier".into()))?;
        if !verify_pkce(
            challenge,
            code_entry.code_challenge_method.as_deref(),
            verifier,
        ) {
            return Err(AppError::InvalidGrant("invalid PKCE code_verifier".into()));
        }
    }

    let ttl = state.config.oidc.token_ttl_secs;
    let now = now_unix_secs();
    let claims = IdTokenClaims {
        iss: state.issuer(&provider_id),
        sub: code_entry.user.sub.clone(),
        aud: client_id,
        iat: now,
        exp: now + ttl,
        nonce: code_entry.nonce,
        name: code_entry.user.name.clone(),
        preferred_username: code_entry.user.preferred_username.clone(),
        picture: code_entry.user.picture.clone(),
        email: code_entry.user.email.clone(),
        email_verified: code_entry.user.email_verified,
    };
    let id_token = state.keys.sign_id_token(&claims)?;

    let access_token = random_token(32);
    state
        .store
        .insert_token(
            access_token.clone(),
            AccessTokenEntry {
                provider_id,
                user: code_entry.user,
                expires_at: OidcStore::expiry_from_secs(ttl),
            },
        )
        .await;

    let body = TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ttl,
        id_token,
    };

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

async fn userinfo(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let _ = state.provider(&provider_id)?;
    let bearer = extract_bearer_token(&headers)?;

    let entry = state
        .store
        .get_token(&bearer)
        .await
        .ok_or_else(|| AppError::InvalidToken("invalid or expired access token".into()))?;

    if entry.provider_id != provider_id {
        return Err(AppError::InvalidToken(
            "access token does not match provider".into(),
        ));
    }

    Ok(Json(entry.user))
}

fn validate_redirect_uri(
    config: &AppConfig,
    provider: &RegisteredProvider,
    redirect_uri: &str,
) -> Result<(), AppError> {
    let parsed = Url::parse(redirect_uri)
        .map_err(|_| AppError::InvalidRequest("redirect_uri must be a valid URL".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::InvalidRequest(
            "redirect_uri must use http or https".into(),
        ));
    }

    let allowed = config.effective_redirect_uris(&provider.config);
    if !allowed.is_empty() && !allowed.iter().any(|u| u == redirect_uri) {
        return Err(AppError::InvalidRequest(
            "redirect_uri is not in allowed_redirect_uris".into(),
        ));
    }

    Ok(())
}

fn redirect_with_error(
    redirect_uri: &str,
    client_state: Option<&str>,
    error: &str,
    error_description: Option<&str>,
) -> Result<Response, AppError> {
    let mut target = Url::parse(redirect_uri)
        .map_err(|e| AppError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("error", error);
        if let Some(desc) = error_description {
            pairs.append_pair("error_description", desc);
        }
        if let Some(s) = client_state {
            pairs.append_pair("state", s);
        }
    }
    Ok(Redirect::temporary(target.as_str()).into_response())
}

fn extract_client_credentials(
    headers: &HeaderMap,
    form: &TokenForm,
) -> Result<(String, String), AppError> {
    if let Some(auth_val) = headers.get(AUTHORIZATION)
        && let Ok(auth_str) = auth_val.to_str()
        && let Some(encoded) = auth_str
            .strip_prefix("Basic ")
            .or_else(|| auth_str.strip_prefix("basic "))
    {
        let decoded = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|_| AppError::InvalidClient("invalid Basic Authorization header".into()))?;
        let text = String::from_utf8(decoded)
            .map_err(|_| AppError::InvalidClient("invalid UTF-8 in Basic auth header".into()))?;
        let (raw_id, raw_secret) = text
            .split_once(':')
            .ok_or_else(|| AppError::InvalidClient("malformed Basic auth credentials".into()))?;
        return Ok((percent_decode_form(raw_id), percent_decode_form(raw_secret)));
    }

    let client_id = form
        .client_id
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidClient("missing client_id".into()))?;
    let client_secret = form
        .client_secret
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidClient("missing client_secret".into()))?;
    Ok((client_id, client_secret))
}

fn percent_decode_form(input: &str) -> String {
    url::form_urlencoded::parse(format!("v={input}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| input.to_string())
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<String, AppError> {
    let header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::InvalidToken("missing Authorization header".into()))?;

    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidToken("expected Bearer token".into()))?;

    Ok(token.to_string())
}
