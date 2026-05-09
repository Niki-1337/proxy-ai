use axum::response::{IntoResponse, Response};
use axum::{Json, extract::State, http::header};
use serde_json::{Value, json};

use crate::state::AppState;

pub async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

pub async fn system_health(State(state): State<AppState>) -> Json<Value> {
    let policy = state.policy.summary();
    let identity = state.identity.health_summary().await;
    Json(json!({
        "status": "ok",
        "components": {
            "api": "ok",
            "database": "ok",
            "scanner": "ok",
            "identity": identity.get("mode").and_then(Value::as_str).unwrap_or("unknown"),
            "local_classifier": if state.config.local_classifier.enabled { "enabled" } else { "disabled" },
            "raw_audit_storage": if state.config.audit_store_sensitive_values { "enabled" } else { "disabled" },
            "shadow_mode": if state.config.shadow_mode { "enabled" } else { "disabled" }
        },
        "admin_auth": {
            "mode": if !state.config.admin_role_tokens.is_empty() {
                "role_bound_tokens"
            } else if state.config.admin_auth_token.is_some() {
                "shared_token"
            } else {
                "demo_header_role"
            },
            "role_tokens_count": state.config.admin_role_tokens.len(),
            "default_role": state.config.admin_default_role.clone(),
        },
        "edition": {
            "mode": "community",
            "edition": "community",
        },
        "policy": {
            "policy_id": policy.policy_id,
            "policy_version": policy.policy_version,
            "rules_count": policy.rules_count,
            "enabled_rules_count": policy.enabled_rules_count,
        },
        "allowlist": {
            "providers": state.config.provider_allowlist.clone(),
            "models": state.config.model_allowlist.clone(),
        },
        "retention": crate::audit::repository::retention_policy_json(state.config.retention_policy()),
        "identity": identity,
        "config_profile": std::env::var("GATEWAY_CONFIG_PROFILE").unwrap_or_else(|_| "local-demo".to_string()),
    }))
}

pub async fn metrics(State(state): State<AppState>) -> Response {
    match state.audit.prometheus_metrics().await {
        Ok(body) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response(),
        Err(err) => {
            tracing::error!(error = ?err, "failed to build prometheus metrics");
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "metrics unavailable\n".to_string(),
            )
                .into_response()
        }
    }
}
