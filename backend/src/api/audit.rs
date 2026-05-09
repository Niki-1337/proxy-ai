use axum::{
    Json,
    extract::{Query, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    api::auth::{AdminRole, require_admin_role},
    audit::repository::retention_policy_json,
    error::AppError,
    state::AppState,
};

pub async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::Viewer)?;
    Ok(Json(state.audit.latest_events(100).await?))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    #[serde(default = "default_export_limit")]
    limit: i64,
}

pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Result<Json<Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::Auditor)?;

    let limit = query.limit.clamp(1, 500);
    let mut events = state.audit.latest_events(limit).await?;
    redact_export(&mut events);

    Ok(Json(json!({
        "level": "safe",
        "limit": limit,
        "events": events,
    })))
}

pub async fn self_check(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::Auditor)?;
    let summary = state.audit.self_check_summary().await?;
    let stored_sensitive = summary
        .get("stored_sensitive_matches")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let raw_previews = summary
        .get("raw_request_previews")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let missing_hashes = summary
        .get("events_missing_hash")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let identity = state.identity.health_summary().await;
    Ok(Json(json!({
        "status": if stored_sensitive == 0 && raw_previews == 0 && missing_hashes == 0 { "ok" } else { "review" },
        "summary": summary,
        "retention_policy": retention_policy_json(state.config.retention_policy()),
        "identity": identity,
        "recommendations": self_check_recommendations(stored_sensitive, raw_previews, missing_hashes),
    })))
}

pub async fn purge_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::SecurityAdmin)?;
    let result = state
        .audit
        .purge_expired_previews(state.config.retention_policy())
        .await?;
    Ok(Json(result))
}

fn redact_export(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for sensitive_key in [
                "raw_request_preview",
                "matched_text",
                "response_preview",
                "rehydrated_response_preview",
            ] {
                if map.contains_key(sensitive_key) {
                    map.insert(sensitive_key.to_string(), Value::Null);
                }
            }
            for child in map.values_mut() {
                redact_export(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_export(item);
            }
        }
        _ => {}
    }
}

fn self_check_recommendations(
    stored_sensitive: i64,
    raw_previews: i64,
    missing_hashes: i64,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if stored_sensitive > 0 {
        out.push("Disable sensitive audit mode before sharing audit data outside security admins.");
    }
    if raw_previews > 0 {
        out.push("Purge raw request previews before sharing audit data outside security-admins.");
    }
    if missing_hashes > 0 {
        out.push(
            "Backfill or archive pre-chain audit events before claiming tamper-evident coverage.",
        );
    }
    if out.is_empty() {
        out.push("Audit storage is currently safe for standard admin viewing.");
    }
    out
}

fn default_export_limit() -> i64 {
    100
}
