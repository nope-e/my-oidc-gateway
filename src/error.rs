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

    #[error("access_denied: {0}")]
    AccessDenied(String),

    #[error("too_many_requests: {0}")]
    TooManyRequests(String),

    #[error("upstream provider error: {0}")]
    Upstream(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Separate internal diagnostic details from public error descriptions
        // so upstream errors, internal stack details, or secrets never leak to clients.
        let (status, error_code, public_description, internal_detail) = match &self {
            AppError::UnknownProvider(msg) => (
                StatusCode::NOT_FOUND,
                "not_found",
                "unknown provider",
                msg.as_str(),
            ),
            AppError::InvalidRequest(msg) => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                msg.as_str(),
                msg.as_str(),
            ),
            AppError::InvalidClient(msg) => (
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed",
                msg.as_str(),
            ),
            AppError::InvalidGrant(msg) => (
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                msg.as_str(),
                msg.as_str(),
            ),
            AppError::InvalidToken(msg) => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid or expired access token",
                msg.as_str(),
            ),
            AppError::AccessDenied(msg) => (
                StatusCode::FORBIDDEN,
                "access_denied",
                msg.as_str(),
                msg.as_str(),
            ),
            AppError::TooManyRequests(msg) => (
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
                "too many requests, please retry later",
                msg.as_str(),
            ),
            AppError::Upstream(msg) => (
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "upstream identity provider authentication failed",
                msg.as_str(),
            ),
            AppError::Config(msg) | AppError::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "internal server error",
                msg.as_str(),
            ),
        };

        tracing::warn!(
            error_code,
            %status,
            detail = %internal_detail,
            "request failed"
        );

        let body = json!({
            "error": error_code,
            "error_description": public_description,
        });
        (status, Json(body)).into_response()
    }
}
