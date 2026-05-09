use axum::{Json, extract::State};
use serde_json::Value;

use crate::{error::AppError, state::AppState};

pub async fn events(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    Ok(Json(state.audit.latest_events(100).await?))
}
