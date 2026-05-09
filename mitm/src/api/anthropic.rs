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
    providers::anthropic::forward_anthropic,
    sanitization::{
        reversible_map::ReversibleMap,
        sanitizer::{rehydrate_json_strings, sanitize_json_strings},
    },
    state::AppState,
};

pub async fn messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    crate::api::openai::authorize_for_provider(&state, &headers)?;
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
    let outbound = result.body;

    state
        .audit
        .insert_event(AuditEventInput {
            client_type: "claude_code",
            provider: "anthropic",
            model: model_from_body(&outbound).as_deref(),
            user_identifier: None,
            project_path: None,
            decision: &decision,
            risk_score,
            findings: &findings,
            sanitized_preview: Some(crate::sanitization::sanitizer::preview(&outbound)),
            raw_request_preview: Some(crate::sanitization::sanitizer::preview(&original_body)),
            outbound_validation_status: None,
            outbound_validation_warnings: None,
            mutation_score,
            mutation_warnings: Some(mutation_warnings),
            store_sensitive_values: state.config.audit_store_sensitive_values,
        })
        .await?;

    if decision == PolicyDecision::Block {
        return Err(AppError::PolicyBlocked(
            crate::policy::decision::block_response(risk_score, &findings),
        ));
    }

    let response = forward_anthropic(&state, outbound).await?;
    let response_body = rehydrate_json_strings(response.body, &replacements);
    Ok((response.status, Json(response_body)))
}
