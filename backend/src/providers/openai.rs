use serde_json::Value;

use crate::{error::AppError, providers::ProviderResponse, state::AppState};

pub async fn forward_openai(
    state: &AppState,
    path: &str,
    body: Value,
) -> Result<ProviderResponse, AppError> {
    if state.config.openai_api_key.is_empty() {
        return Err(AppError::BadRequest(
            "OPENAI_API_KEY is not configured".to_string(),
        ));
    }
    let url = format!(
        "{}{}",
        state.config.openai_api_base.trim_end_matches('/'),
        path
    );
    let response = state
        .http
        .post(url)
        .bearer_auth(&state.config.openai_api_key)
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    Ok(ProviderResponse {
        status,
        body: response.json::<Value>().await?,
    })
}
