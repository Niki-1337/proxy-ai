use axum::{Json, extract::State, http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    api::auth::{AdminRole, require_admin_role},
    error::AppError,
    identity::RequestIdentity,
    policy::{engine::PolicyRequest, risk_score},
    sanitization::sanitizer::{request_hash, sanitize_json_strings},
    state::AppState,
};

pub async fn current(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::Auditor)?;
    let policy = state.policy.snapshot();
    Ok(Json(json!({
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "environment": policy.environment,
        "default_action": policy.default_action,
        "rules": policy.rules,
    })))
}

#[derive(Deserialize)]
pub struct SimulateRequest {
    pub text: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub actor_email: Option<String>,
    #[serde(default)]
    pub service_account_id: Option<String>,
}

pub async fn simulate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SimulateRequest>,
) -> Result<Json<Value>, AppError> {
    require_admin_role(&state, &headers, AdminRole::Auditor)?;
    let identity = RequestIdentity::from_simulator_input(
        &headers,
        "admin_policy_simulator",
        request.actor_id.clone(),
        request.actor_email.clone(),
        request.user_groups.clone(),
        request.service_account_id.clone(),
        request.app.clone(),
    );
    let input_hash = request_hash(&request.text);
    let mut findings = state.scanner.scan(&request.text);
    if state.local_classifier.should_classify(&findings) {
        findings.extend(
            state
                .local_classifier
                .classify_findings(&request.text)
                .await,
        );
    }
    findings = state
        .local_classifier
        .adjudicate_findings(&request.text, findings)
        .await;

    let original_body = json!({ "text": request.text.clone() });
    let sanitized_result = sanitize_json_strings(original_body.clone(), &state.scanner)?;
    let sanitized_text = sanitized_result
        .body
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let risk_score = risk_score::score(&findings);
    let request_groups = identity.groups.clone();
    let group_refs = request_groups
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let app = request
        .app
        .as_deref()
        .unwrap_or_else(|| identity.app_label("admin_policy_simulator"));
    let mode = request
        .mode
        .as_deref()
        .unwrap_or(if state.config.shadow_mode {
            "shadow"
        } else {
            "enforce"
        });
    let policy = state.policy.evaluate(PolicyRequest {
        findings: &findings,
        risk_score,
        allow_threshold: state.config.policy_allow_threshold,
        block_threshold: state.config.policy_block_threshold,
        provider: &request.provider,
        model: request.model.as_deref(),
        app,
        mode,
        environment: state.config.policy_environment.as_deref(),
        user_groups: &group_refs,
        content_type: request.content_type.as_deref(),
        sanitized_changed: sanitized_result.body != original_body,
    });
    Ok(Json(json!({
        "stored": false,
        "sent_to_provider": false,
        "input_hash": input_hash,
        "provider": request.provider,
        "model": request.model,
        "app": app,
        "mode": mode,
        "user_groups": request_groups,
        "actor_id": identity.actor_id,
        "actor_email": identity.actor_email,
        "service_account_id": identity.service_account_id,
        "identity_source": identity.identity_source,
        "risk_score": risk_score,
        "decision": policy.decision,
        "policy": policy,
        "mutation_score": sanitized_result.mutation,
        "sanitized_preview": sanitized_text.chars().take(20_000).collect::<String>(),
        "findings": findings.iter().map(|finding| json!({
            "finding_type": &finding.finding_type,
            "subtype": &finding.subtype,
            "severity": &finding.severity,
            "start": finding.start,
            "end": finding.end,
            "replacement": finding.replacement,
            "confidence": finding.confidence,
            "matched_text_hash": request_hash(&finding.matched_text),
        })).collect::<Vec<_>>(),
    })))
}

fn default_provider() -> String {
    "anthropic".to_string()
}
