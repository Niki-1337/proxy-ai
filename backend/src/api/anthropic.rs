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
    policy::{decision::PolicyDecision, engine::PolicyRequest},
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
    crate::api::openai::authorize_for_provider(
        &state,
        &headers,
        "anthropic",
        model_from_body(&body).as_deref(),
    )?;
    let identity = state.identity.resolve(&headers, "claude_code").await?;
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
    let original_body = body.clone();
    let result = sanitize_json_strings(body, &state.scanner)?;
    let mutation_score = serde_json::to_value(&result.mutation).ok();
    let mutation_warnings = result.mutation.warnings();
    let original_model = model_from_body(&original_body);
    let group_refs = identity.group_refs();
    let policy = state.policy.evaluate(PolicyRequest {
        findings: &findings,
        risk_score,
        allow_threshold: state.config.policy_allow_threshold,
        block_threshold: state.config.policy_block_threshold,
        provider: "anthropic",
        model: original_model.as_deref(),
        app: identity.app_label("claude_code"),
        mode: if state.config.shadow_mode {
            "shadow"
        } else {
            "enforce"
        },
        environment: state.config.policy_environment.as_deref(),
        user_groups: &group_refs,
        content_type: None,
        sanitized_changed: result.body != original_body,
    });
    let audit_body = result.body.clone();
    let effective_shadow = state.config.shadow_mode || policy.effective_shadow;
    let replacements = if policy.decision == PolicyDecision::Allow || effective_shadow {
        ReversibleMap::default()
    } else {
        result.replacements
    };
    let outbound = if effective_shadow {
        original_body.clone()
    } else {
        result.body
    };
    let outbound_model = model_from_body(&outbound);

    let audit_input = AuditEventInput {
        client_type: "claude_code",
        provider: "anthropic",
        model: outbound_model.as_deref(),
        user_identifier: identity.actor_label(),
        project_path: None,
        actor_id: identity.actor_id.as_deref(),
        actor_email: identity.actor_email.as_deref(),
        actor_groups: identity.groups.clone(),
        app: identity.app.as_deref(),
        source: identity.source.as_deref(),
        source_host: identity.source_host.as_deref(),
        service_account_id: identity.service_account_id.as_deref(),
        identity_source: Some(&identity.identity_source),
        policy: &policy,
        risk_score,
        findings: &findings,
        sanitized_preview: Some(crate::sanitization::sanitizer::preview(&audit_body)),
        raw_request_preview: Some(crate::sanitization::sanitizer::preview(&original_body)),
        outbound_validation_status: None,
        outbound_validation_warnings: None,
        mutation_score,
        mutation_warnings: Some(mutation_warnings),
        store_sensitive_values: state.config.audit_store_sensitive_values,
    };
    state.audit.insert_event(&audit_input).await?;

    if policy.decision == PolicyDecision::Block {
        return Err(AppError::PolicyBlocked(
            crate::policy::decision::block_response(risk_score, &findings),
        ));
    }

    let response = forward_anthropic(&state, outbound).await?;
    let response_body = if policy.disable_rehydration {
        response.body
    } else {
        rehydrate_json_strings(response.body, &replacements)
    };
    Ok((response.status, Json(response_body)))
}
