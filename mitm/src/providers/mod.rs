pub mod anthropic;
pub mod openai;

use axum::http::StatusCode;
use serde_json::Value;

pub struct ProviderResponse {
    pub status: StatusCode,
    pub body: Value,
}
