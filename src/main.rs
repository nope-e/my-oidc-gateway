use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::Request;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use my_oidc_gateway::config::AppConfig;
use my_oidc_gateway::oidc::crypto::KeyManager;
use my_oidc_gateway::oidc::store::{OidcStore, RateLimiter};
use my_oidc_gateway::oidc::{AppState, build_router};
use my_oidc_gateway::providers::build_registry;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("my_oidc_gateway=info,tower_http=info")),
        )
        .init();

    let config_path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("CONFIG_PATH").ok())
        .unwrap_or_else(|| "config.toml".to_string());

    tracing::info!(config_path = %config_path, "loading configuration");
    let config = Arc::new(AppConfig::load_from_path(&config_path)?);

    let keys = Arc::new(KeyManager::from_config(
        config.oidc.private_key_path.as_deref(),
        config.oidc.key_id.as_deref(),
    )?);

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;

    let providers = Arc::new(build_registry(&config.providers, http)?);
    let store = Arc::new(OidcStore::new(config.oidc.max_store_entries));
    let rate_limiter = Arc::new(RateLimiter::new(config.server.rate_limit_rpm));

    // Periodic cleanup of expired sessions, authorization codes, and access tokens.
    let cleanup_store = store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            cleanup_store.cleanup_expired().await;
        }
    });

    let listen_addr = config.server.listen_addr.clone();
    for p in &config.providers {
        tracing::info!(
            provider = %p.id,
            discovery_url = %format!("{}/{}/.well-known/openid-configuration", config.server.public_base_url, p.id),
            upstream_callback_url = %format!("{}/{}/callback", config.server.public_base_url, p.id),
            "OIDC endpoints ready"
        );
    }

    let state = AppState {
        config,
        keys,
        store,
        providers,
        rate_limiter,
    };

    // Strip query strings from HTTP request spans so code/state/nonce are never logged.
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path(),
        )
    });

    let app = build_router(state).layer(trace_layer);

    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    tracing::info!(listen_addr = %listen_addr, "my-oidc-gateway listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
