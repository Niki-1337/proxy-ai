use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("request blocked by policy")]
    PolicyBlocked(serde_json::Value),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"error": {"type": "unauthorized", "message": "Invalid gateway token"}}),
                ),
            )
                .into_response(),
            Self::PolicyBlocked(body) => (StatusCode::FORBIDDEN, Json(body)).into_response(),
            Self::Forbidden(message) => (
                StatusCode::FORBIDDEN,
                Json(json!({"error": {"type": "forbidden", "message": message}})),
            )
                .into_response(),
            Self::BadRequest(message) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": {"type": "bad_request", "message": message}})),
            )
                .into_response(),
            err => {
                tracing::error!(error = ?err, "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": {"type": "internal_error", "message": "Internal gateway error"}})),
                )
                    .into_response()
            }
        }
    }
}
