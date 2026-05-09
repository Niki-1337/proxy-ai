pub mod anthropic;
pub mod audit;
pub mod auth;
pub mod health;
pub mod openai;
pub mod policy;

use axum::{
    Router,
    routing::{get, post},
};

use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/metrics", get(health::metrics))
        .route("/api/v1/system/health", get(health::system_health))
        .route("/api/v1/system/self-check", get(audit::self_check))
        .route(
            "/api/v1/system/retention/purge",
            post(audit::purge_retention),
        )
        .route("/api/v1/policy/current", get(policy::current))
        .route("/api/v1/policy/simulate", post(policy::simulate))
        .route(
            "/openai/v1/chat/completions",
            post(openai::chat_completions),
        )
        .route("/openai/v1/responses", post(openai::responses))
        .route("/anthropic/v1/messages", post(anthropic::messages))
        .route("/api/v1/audit/events", get(audit::events))
        .route("/api/v1/audit/export", get(audit::export))
        .with_state(state)
}

pub fn extract_texts(value: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_text(value, &mut out);
    out
}

fn collect_text(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => {
            if !is_internal_agent_context(s) {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_text(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values() {
                collect_text(value, out);
            }
        }
        _ => {}
    }
}

fn is_internal_agent_context(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("workspace folder (files to share with user)")
        || lower.contains("local-agent-mode-sessions")
        || lower.contains("computer://")
        || lower.contains("the following deferred tools are now available")
        || lower.contains("shell access is available via the")
        || lower.contains("claude should use it as a temporary scratchpad")
        || lower.contains("this folder is where claude should save all final outputs")
        || lower.contains("mcp__")
}

pub fn model_from_body(body: &serde_json::Value) -> Option<String> {
    body.get("model")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string)
}
