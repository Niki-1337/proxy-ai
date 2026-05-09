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
    identity::RequestIdentity,
    policy::{
        decision::PolicyDecision,
        engine::{PolicyOutcome, PolicyRequest},
    },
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
    enforce_provider_model(&state, "openai", model_from_body(&body).as_deref())?;
    let identity = state.identity.resolve(&headers, "codex").await?;
    let (
        body,
        audit_body,
        original_body,
        replacements,
        policy,
        risk_score,
        findings,
        mutation_score,
        mutation_warnings,
    ) = inspect_body(&state, body, &identity).await?;
    write_audit(
        &state,
        "codex",
        "openai",
        model_from_body(&body),
        &identity,
        &policy,
        risk_score,
        &findings,
        &audit_body,
        &original_body,
        mutation_score,
        mutation_warnings,
    )
    .await?;

    if policy.decision == PolicyDecision::Block {
        return Err(AppError::PolicyBlocked(
            crate::policy::decision::block_response(risk_score, &findings),
        ));
    }

    let response = forward_openai(&state, path, body).await?;
    let response_body = if policy.disable_rehydration {
        response.body
    } else {
        rehydrate_json_strings(response.body, &replacements)
    };
    Ok((response.status, Json(response_body)))
}

async fn inspect_body(
    state: &AppState,
    body: Value,
    identity: &RequestIdentity,
) -> Result<
    (
        Value,
        Value,
        Value,
        ReversibleMap,
        PolicyOutcome,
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
        provider: "openai",
        model: original_model.as_deref(),
        app: identity.app_label("codex"),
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
    let body = if effective_shadow {
        original_body.clone()
    } else {
        result.body
    };
    Ok((
        body,
        audit_body,
        original_body,
        replacements,
        policy,
        risk_score,
        findings,
        mutation_score,
        mutation_warnings,
    ))
}

fn authorize(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let api_key = headers.get("x-api-key").and_then(|h| h.to_str().ok());
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if api_key == Some(state.config.gateway_auth_token.as_str())
        || bearer == Some(state.config.gateway_auth_token.as_str())
    {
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
    identity: &RequestIdentity,
    policy: &PolicyOutcome,
    risk_score: i32,
    findings: &[Finding],
    body: &Value,
    original_body: &Value,
    mutation_score: Option<Value>,
    mutation_warnings: i32,
) -> Result<(), AppError> {
    let input = AuditEventInput {
        client_type,
        provider,
        model: model.as_deref(),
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
        policy,
        risk_score,
        findings,
        sanitized_preview: Some(crate::sanitization::sanitizer::preview(body)),
        raw_request_preview: Some(crate::sanitization::sanitizer::preview(original_body)),
        outbound_validation_status: None,
        outbound_validation_warnings: None,
        mutation_score,
        mutation_warnings: Some(mutation_warnings),
        store_sensitive_values: state.config.audit_store_sensitive_values,
    };
    state.audit.insert_event(&input).await?;
    Ok(())
}

pub(crate) fn authorize_for_provider(
    state: &AppState,
    headers: &HeaderMap,
    provider: &str,
    model: Option<&str>,
) -> Result<(), AppError> {
    authorize(state, headers)?;
    enforce_provider_model(state, provider, model)
}

fn enforce_provider_model(
    state: &AppState,
    provider: &str,
    model: Option<&str>,
) -> Result<(), AppError> {
    if !state.config.provider_allowed(provider) {
        return Err(AppError::Forbidden(format!(
            "AI provider `{provider}` is not allowed by gateway configuration"
        )));
    }
    if !state.config.model_allowed(model) {
        return Err(AppError::Forbidden(format!(
            "AI model `{}` is not allowed by gateway configuration",
            model.unwrap_or("unknown")
        )));
    }
    Ok(())
}
