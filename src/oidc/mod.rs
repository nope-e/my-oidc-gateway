pub mod crypto;
pub mod store;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Form, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::oidc::crypto::{
    IdTokenClaims, KeyManager, constant_time_eq, now_unix_secs, random_token, sha256_bytes,
    verify_pkce_s256,
};
use crate::oidc::store::{
    AccessTokenEntry, AuthCodeEntry, AuthSession, GrantedScopes, OidcStore, RateLimiter,
};
use crate::providers::{ProviderRegistry, RegisteredProvider};

const MAX_REDIRECT_URI_LEN: usize = 2048;
const MAX_STATE_LEN: usize = 512;
const MAX_NONCE_LEN: usize = 512;
const MAX_SCOPE_LEN: usize = 512;
const MAX_PKCE_LEN: usize = 128;
const MAX_CODE_LEN: usize = 512;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub keys: Arc<KeyManager>,
    pub store: Arc<OidcStore>,
    pub providers: Arc<ProviderRegistry>,
    pub rate_limiter: Arc<RateLimiter>,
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

    pub fn tx_cookie_name(&self) -> &'static str {
        if self.config.is_https() {
            "__Host-oidc_gw_tx"
        } else {
            "oidc_gw_tx"
        }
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
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .with_state(state)
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    if req.uri().path() == "/health" {
        return Ok(next.run(req).await);
    }

    let client_key = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .or_else(|| {
            req.headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "local".to_string());

    if !state.rate_limiter.check(&client_key) {
        return Err(AppError::TooManyRequests("rate limit exceeded".into()));
    }

    Ok(next.run(req).await)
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
        code_challenge_methods_supported: &["S256"],
    };
    Ok(Json(doc))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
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

    check_max_len("redirect_uri", &query.redirect_uri, MAX_REDIRECT_URI_LEN)?;
    if let Some(s) = query.state.as_deref() {
        check_max_len("state", s, MAX_STATE_LEN)?;
    }
    if let Some(n) = query.nonce.as_deref() {
        check_max_len("nonce", n, MAX_NONCE_LEN)?;
    }

    validate_redirect_uri(&state.config, &provider, &query.redirect_uri)?;

    let scope_str = query
        .scope
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::InvalidRequest("missing scope parameter".into()))?;
    check_max_len("scope", scope_str, MAX_SCOPE_LEN)?;
    let scopes = parse_and_validate_scopes(scope_str)?;

    // Enforce S256-only PKCE per RFC 9700 §4.8.2
    let code_challenge = match (
        query.code_challenge.as_deref(),
        query.code_challenge_method.as_deref(),
    ) {
        (Some(challenge), Some("S256")) => {
            check_max_len("code_challenge", challenge, MAX_PKCE_LEN)?;
            if challenge.is_empty() {
                return Err(AppError::InvalidRequest(
                    "code_challenge cannot be empty".into(),
                ));
            }
            Some(challenge.to_string())
        }
        (Some(_), _) => {
            return Err(AppError::InvalidRequest(
                "PKCE requires code_challenge_method=S256".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(AppError::InvalidRequest(
                "code_challenge_method provided without code_challenge".into(),
            ));
        }
        (None, None) => None,
    };

    let upstream_state = random_token(24);
    let browser_nonce = random_token(24);
    let browser_nonce_hash = sha256_bytes(browser_nonce.as_bytes());

    let session = AuthSession {
        provider_id: provider_id.clone(),
        client_id: query.client_id,
        redirect_uri: query.redirect_uri,
        client_state: query.state,
        nonce: query.nonce,
        code_challenge,
        scopes,
        browser_nonce_hash,
        expires_at: OidcStore::expiry_from_secs(state.config.oidc.code_ttl_secs),
    };

    state
        .store
        .insert_session(upstream_state.clone(), session)
        .await?;

    let cb = state.callback_url(&provider_id);
    let upstream_url = provider.driver.build_authorize_url(&cb, &upstream_state)?;
    tracing::debug!(provider_id = %provider_id, "redirecting user to upstream provider");

    let mut resp = Redirect::temporary(&upstream_url).into_response();
    let cookie_val = build_tx_cookie(
        state.tx_cookie_name(),
        &browser_nonce,
        state.config.oidc.code_ttl_secs,
        state.config.is_https(),
    );
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&cookie_val)
            .map_err(|e| AppError::Internal(format!("invalid set-cookie header: {e}")))?,
    );
    Ok(resp)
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
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let provider = state.provider(&provider_id)?;

    let upstream_state = query
        .state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidRequest("missing state parameter".into()))?;
    check_max_len("state", upstream_state, MAX_STATE_LEN)?;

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

    // Verify browser-bound HttpOnly cookie to prevent login CSRF.
    let cookie_nonce = extract_cookie(&headers, state.tx_cookie_name())
        .ok_or_else(|| AppError::InvalidGrant("missing browser session cookie".into()))?;
    let cookie_hash = sha256_bytes(cookie_nonce.as_bytes());
    if !constant_time_eq(&cookie_hash, &session.browser_nonce_hash) {
        return Err(AppError::InvalidGrant(
            "browser session cookie mismatch".into(),
        ));
    }

    let clear_cookie = build_tx_cookie(state.tx_cookie_name(), "", 0, state.config.is_https());

    if let Some(err) = query.error {
        let mut resp = redirect_with_error(
            &session.redirect_uri,
            session.client_state.as_deref(),
            &err,
            query.error_description.as_deref(),
        )?;
        append_cookie(&mut resp, &clear_cookie)?;
        return Ok(resp);
    }

    let upstream_code = query
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidRequest("missing code parameter from upstream".into()))?;
    check_max_len("code", upstream_code, MAX_CODE_LEN)?;

    let cb = state.callback_url(&provider_id);
    let upstream_user = provider.driver.exchange_code(upstream_code, &cb).await?;
    let subject_type = upstream_user.subject_type.clone();
    let oidc_user = provider.normalize_user(upstream_user);

    // Avoid logging raw PII (email / raw sub).
    tracing::info!(
        provider_id = %provider_id,
        subject_type = %subject_type,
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
                scopes: session.scopes,
                user: oidc_user,
                expires_at: OidcStore::expiry_from_secs(state.config.oidc.code_ttl_secs),
            },
        )
        .await?;

    let mut target = Url::parse(&session.redirect_uri)
        .map_err(|e| AppError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &gw_code);
        if let Some(client_state) = session.client_state.as_deref() {
            pairs.append_pair("state", client_state);
        }
    }

    let mut resp = Redirect::temporary(target.as_str()).into_response();
    append_cookie(&mut resp, &clear_cookie)?;
    Ok(resp)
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
    check_max_len("code", &form.code, MAX_CODE_LEN)?;

    let (client_id, client_secret) = extract_client_credentials(&headers, &form)?;
    if client_id != provider.config.client_id
        || !constant_time_eq(
            client_secret.as_bytes(),
            provider.config.client_secret.as_bytes(),
        )
    {
        return Err(AppError::InvalidClient(
            "invalid client_id or client_secret".into(),
        ));
    }

    // RFC 6749 §4.1.3: redirect_uri MUST be present and match the authorization request exactly.
    let redirect_uri = form
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::InvalidGrant("missing redirect_uri".into()))?;
    check_max_len("redirect_uri", redirect_uri, MAX_REDIRECT_URI_LEN)?;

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

    if redirect_uri != code_entry.redirect_uri {
        return Err(AppError::InvalidGrant("redirect_uri mismatch".into()));
    }

    // RFC 9700 §4.8.2: enforce PKCE strictly in both directions (no downgrade or spurious verifier).
    match (
        code_entry.code_challenge.as_deref(),
        form.code_verifier.as_deref(),
    ) {
        (Some(challenge), Some(verifier)) => {
            check_max_len("code_verifier", verifier, MAX_PKCE_LEN)?;
            if !verify_pkce_s256(challenge, verifier) {
                return Err(AppError::InvalidGrant("invalid PKCE code_verifier".into()));
            }
        }
        (Some(_), None) => {
            return Err(AppError::InvalidGrant("missing PKCE code_verifier".into()));
        }
        (None, Some(_)) => {
            return Err(AppError::InvalidGrant(
                "unexpected PKCE code_verifier without code_challenge".into(),
            ));
        }
        (None, None) => {}
    }

    let ttl = state.config.oidc.token_ttl_secs;
    let now = now_unix_secs();
    let scoped = code_entry.user.scoped_userinfo(code_entry.scopes);
    let claims = IdTokenClaims {
        iss: state.issuer(&provider_id),
        sub: scoped.sub,
        aud: client_id,
        iat: now,
        exp: now + ttl,
        nonce: code_entry.nonce,
        name: scoped.name,
        preferred_username: scoped.preferred_username,
        picture: scoped.picture,
        email: scoped.email,
        email_verified: scoped.email_verified,
    };
    let id_token = state.keys.sign_id_token(&claims)?;

    let access_token = random_token(32);
    state
        .store
        .insert_token(
            access_token.clone(),
            AccessTokenEntry {
                provider_id,
                scopes: code_entry.scopes,
                user: code_entry.user,
                expires_at: OidcStore::expiry_from_secs(ttl),
            },
        )
        .await?;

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

    Ok(Json(entry.user.scoped_userinfo(entry.scopes)))
}

fn check_max_len(name: &str, value: &str, max_len: usize) -> Result<(), AppError> {
    if value.len() > max_len {
        return Err(AppError::InvalidRequest(format!(
            "{name} exceeds maximum length"
        )));
    }
    Ok(())
}

fn parse_and_validate_scopes(scope_str: &str) -> Result<GrantedScopes, AppError> {
    let mut has_openid = false;
    let mut scopes = GrantedScopes::default();

    for token in scope_str.split_whitespace() {
        match token {
            "openid" => has_openid = true,
            "profile" => scopes.profile = true,
            "email" => scopes.email = true,
            _ => {}
        }
    }

    if !has_openid {
        return Err(AppError::InvalidRequest(
            "scope must include 'openid'".into(),
        ));
    }

    Ok(scopes)
}

fn validate_redirect_uri(
    config: &AppConfig,
    provider: &RegisteredProvider,
    redirect_uri: &str,
) -> Result<(), AppError> {
    let parsed = Url::parse(redirect_uri)
        .map_err(|_| AppError::InvalidRequest("redirect_uri must be a valid URL".into()))?;
    if parsed.fragment().is_some() {
        return Err(AppError::InvalidRequest(
            "redirect_uri must not contain a fragment".into(),
        ));
    }

    let allowed = config.effective_redirect_uris(&provider.config);
    if allowed.is_empty() || !allowed.iter().any(|u| u == redirect_uri) {
        return Err(AppError::InvalidRequest(
            "redirect_uri is not registered in allowed_redirect_uris".into(),
        ));
    }

    Ok(())
}

fn build_tx_cookie(name: &str, value: &str, max_age_secs: u64, secure: bool) -> String {
    if secure {
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}; Secure")
    } else {
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}")
    }
}

fn append_cookie(resp: &mut Response, cookie_val: &str) -> Result<(), AppError> {
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(cookie_val)
            .map_err(|e| AppError::Internal(format!("invalid set-cookie header: {e}")))?,
    );
    Ok(())
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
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
