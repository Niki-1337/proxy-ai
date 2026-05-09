use serde_json::Value;

use crate::{error::AppError, providers::ProviderResponse, state::AppState};

pub async fn forward_anthropic(
    state: &AppState,
    body: Value,
) -> Result<ProviderResponse, AppError> {
    if state.config.anthropic_api_key.is_empty() {
        return Err(AppError::BadRequest(
            "ANTHROPIC_API_KEY is not configured".to_string(),
        ));
    }
    let url = format!(
        "{}/v1/messages",
        state.config.anthropic_api_base.trim_end_matches('/')
    );
    let response = state
        .http
        .post(url)
        .header("x-api-key", &state.config.anthropic_api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    Ok(ProviderResponse {
        status,
        body: response.json::<Value>().await?,
    })
}
