use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde_json::Value;

use crate::{
    api::{extract_texts, model_from_body},
    audit::event::AuditEventInput,
    error::AppError,
    policy::decision::PolicyDecision,
    providers::openai::forward_openai,
    sanitization::{
        reversible_map::ReversibleMap,
        sanitizer::{rehydrate_json_strings, sanitize_json_strings},
    },
    scanner::Finding,
    state::AppState,
};

pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    handle_openai(state, headers, body, "/v1/chat/completions").await
}

pub async fn responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    handle_openai(state, headers, body, "/v1/responses").await
}

async fn handle_openai(
    state: AppState,
    headers: HeaderMap,
    body: Value,
    path: &str,
) -> Result<(StatusCode, Json<Value>), AppError> {
    authorize(&state, &headers)?;
    let (
        body,
        original_body,
        replacements,
        decision,
        risk_score,
        findings,
        mutation_score,
        mutation_warnings,
    ) = inspect_body(&state, body).await?;
    write_audit(
        &state,
        "codex",
        "openai",
        model_from_body(&body),
        &decision,
        risk_score,
        &findings,
        &body,
        &original_body,
        mutation_score,
        mutation_warnings,
    )
    .await?;

    if decision == PolicyDecision::Block {
        return Err(AppError::PolicyBlocked(
            crate::policy::decision::block_response(risk_score, &findings),
        ));
    }

    let response = forward_openai(&state, path, body).await?;
    let response_body = rehydrate_json_strings(response.body, &replacements);
    Ok((response.status, Json(response_body)))
}

async fn inspect_body(
    state: &AppState,
    body: Value,
) -> Result<
    (
        Value,
        Value,
        ReversibleMap,
        PolicyDecision,
        i32,
        Vec<Finding>,
        Option<Value>,
        i32,
    ),
    AppError,
> {
    let text = extract_texts(&body).join("\n");
    let mut findings = state.scanner.scan(&text);
    if state.local_classifier.should_classify(&findings) {
        findings.extend(state.local_classifier.classify_findings(&text).await);
    }
    findings = state
        .local_classifier
        .adjudicate_findings(&text, findings)
        .await;
    let risk_score = crate::policy::risk_score::score(&findings);
    let mut decision = crate::policy::rules::decide(
        &findings,
        risk_score,
        state.config.policy_allow_threshold,
        state.config.policy_block_threshold,
    );
    let original_body = body.clone();
    let result = sanitize_json_strings(body, &state.scanner)?;
    let mutation_score = serde_json::to_value(&result.mutation).ok();
    let mutation_warnings = result.mutation.warnings();
    if decision == PolicyDecision::Allow && result.body != original_body {
        decision = PolicyDecision::Sanitize;
    }
    let replacements = if decision == PolicyDecision::Allow {
        ReversibleMap::default()
    } else {
        result.replacements
    };
    let body = result.body;
    Ok((
        body,
        original_body,
        replacements,
        decision,
        risk_score,
        findings,
        mutation_score,
        mutation_warnings,
    ))
}

fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| headers.get("x-api-key").and_then(|h| h.to_str().ok()));
    if token == Some(state.config.gateway_auth_token.as_str()) {
        Ok(())
    } else {
        Err(AppError::Unauthorized)
    }
}

async fn write_audit(
    state: &AppState,
    client_type: &str,
    provider: &str,
    model: Option<String>,
    decision: &PolicyDecision,
    risk_score: i32,
    findings: &[Finding],
    body: &Value,
    original_body: &Value,
    mutation_score: Option<Value>,
    mutation_warnings: i32,
) -> Result<(), AppError> {
    state
        .audit
        .insert_event(AuditEventInput {
            client_type,
            provider,
            model: model.as_deref(),
            user_identifier: None,
            project_path: None,
            decision,
            risk_score,
            findings,
            sanitized_preview: Some(crate::sanitization::sanitizer::preview(body)),
            raw_request_preview: Some(crate::sanitization::sanitizer::preview(original_body)),
            outbound_validation_status: None,
            outbound_validation_warnings: None,
            mutation_score,
            mutation_warnings: Some(mutation_warnings),
            store_sensitive_values: state.config.audit_store_sensitive_values,
        })
        .await?;
    Ok(())
}

pub(crate) fn authorize_for_provider(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), AppError> {
    authorize(state, headers)
}
