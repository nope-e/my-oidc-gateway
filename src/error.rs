use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("unknown provider: {0}")]
    UnknownProvider(String),

    #[error("invalid_request: {0}")]
    InvalidRequest(String),

    #[error("invalid_client: {0}")]
    InvalidClient(String),

    #[error("invalid_grant: {0}")]
    InvalidGrant(String),

    #[error("invalid_token: {0}")]
    InvalidToken(String),

    #[error("upstream provider error: {0}")]
    Upstream(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, error_code, description) = match &self {
            AppError::UnknownProvider(msg) => {
                (StatusCode::NOT_FOUND, "not_found", msg.clone())
            }
            AppError::InvalidRequest(msg) => {
                (StatusCode::BAD_REQUEST, "invalid_request", msg.clone())
            }
            AppError::InvalidClient(msg) => {
                (StatusCode::UNAUTHORIZED, "invalid_client", msg.clone())
            }
            AppError::InvalidGrant(msg) => {
                (StatusCode::BAD_REQUEST, "invalid_grant", msg.clone())
            }
            AppError::InvalidToken(msg) => {
                (StatusCode::UNAUTHORIZED, "invalid_token", msg.clone())
            }
            AppError::Upstream(msg) => {
                (StatusCode::BAD_GATEWAY, "upstream_error", msg.clone())
            }
            AppError::Config(msg) | AppError::Internal(msg) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "server_error", msg.clone())
            }
        };

        tracing::warn!(error_code, %status, description = %description, "request failed");

        let body = json!({
            "error": error_code,
            "error_description": description,
        });
        (status, Json(body)).into_response()
    }
}
