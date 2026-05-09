use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    error::AppError,
    sanitization::{
        code_shape::{CodeShapeReport, analyze_code_shape},
        planner::{ReplacementStrategy, build_replacement_plan},
        reversible_map::ReversibleMap,
    },
    scanner::{Finding, engine::ScannerEngine},
};

const PREVIEW_MAX_CHARS: usize = 20_000;

pub struct SanitizationResult {
    pub body: Value,
    pub replacements: ReversibleMap,
    pub mutation: MutationReport,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MutationReport {
    pub replacements_count: usize,
    pub changed_chars: usize,
    pub original_chars: usize,
    pub changed_percent: f32,
    pub code_identifier_skips: usize,
    pub suspicious_skips: usize,
    pub string_literal_replacements: usize,
    pub exact_span_replacements: usize,
    pub parse_error_warnings: usize,
}

impl MutationReport {
    fn absorb(&mut self, other: TextMutationReport) {
        self.replacements_count += other.replacements_count;
        self.changed_chars += other.changed_chars;
        self.original_chars += other.original_chars;
        self.code_identifier_skips += other.code_identifier_skips;
        self.suspicious_skips += other.suspicious_skips;
        self.string_literal_replacements += other.string_literal_replacements;
        self.exact_span_replacements += other.exact_span_replacements;
        if other.code_shape.parse_error_delta > 0 {
            self.parse_error_warnings += other.code_shape.parse_error_delta as usize;
        }
        if self.original_chars > 0 {
            self.changed_percent = (self.changed_chars as f32 / self.original_chars as f32) * 100.0;
        }
    }

    pub fn warnings(&self) -> i32 {
        let mut warnings = self.parse_error_warnings as i32;
        if self.changed_percent > 35.0 && self.replacements_count > 3 {
            warnings += 1;
        }
        if self.exact_span_replacements > self.string_literal_replacements + 5 {
            warnings += 1;
        }
        if self.suspicious_skips > 0 {
            warnings += 1;
        }
        warnings
    }
}

#[derive(Clone, Debug, Default)]
struct TextMutationReport {
    replacements_count: usize,
    changed_chars: usize,
    original_chars: usize,
    code_identifier_skips: usize,
    suspicious_skips: usize,
    string_literal_replacements: usize,
    exact_span_replacements: usize,
    code_shape: CodeShapeReport,
}

pub fn sanitize_json_strings(
    mut body: Value,
    scanner: &ScannerEngine,
) -> Result<SanitizationResult, AppError> {
    let mut sanitizer = Sanitizer::default();
    sanitize_metadata_value(&mut body);
    let mut mutation = MutationReport::default();
    sanitize_value(&mut body, scanner, &mut sanitizer, &mut mutation);
    Ok(SanitizationResult {
        body,
        replacements: sanitizer.replacements,
        mutation,
    })
}

pub fn sanitize_json_strings_with_replacements(
    mut body: Value,
    scanner: &ScannerEngine,
    replacements: ReversibleMap,
) -> Result<SanitizationResult, AppError> {
    let mut sanitizer = Sanitizer { replacements };
    sanitize_metadata_value(&mut body);
    let mut mutation = MutationReport::default();
    sanitize_value(&mut body, scanner, &mut sanitizer, &mut mutation);
    Ok(SanitizationResult {
        body,
        replacements: sanitizer.replacements,
        mutation,
    })
}

pub fn rehydrate_json_strings(mut body: Value, replacements: &ReversibleMap) -> Value {
    if replacements.is_empty() {
        return body;
    }
    rehydrate_value(&mut body, replacements);
    body
}

fn sanitize_value(
    value: &mut Value,
    scanner: &ScannerEngine,
    sanitizer: &mut Sanitizer,
    mutation: &mut MutationReport,
) {
    match value {
        Value::String(s) => {
            if should_skip_sanitization_text(s) {
                return;
            }
            let findings = scanner.scan(s);
            if !findings.is_empty() {
                let (sanitized, report) = sanitizer.sanitize_text(s, &findings);
                *s = sanitized;
                mutation.absorb(report);
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_value(item, scanner, sanitizer, mutation);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                sanitize_value(item, scanner, sanitizer, mutation);
            }
        }
        _ => {}
    }
}

fn sanitize_metadata_value(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                sanitize_metadata_value(item);
            }
        }
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let normalized_key = key.to_ascii_lowercase();
                if is_metadata_identifier_key(&normalized_key) {
                    *item = Value::String(metadata_placeholder(&normalized_key).to_string());
                } else {
                    sanitize_metadata_value(item);
                }
            }
        }
        _ => {}
    }
}

fn is_metadata_identifier_key(key: &str) -> bool {
    matches!(
        key,
        "user_id"
            | "userid"
            | "user_identifier"
            | "device_id"
            | "deviceid"
            | "account_uuid"
            | "account_id"
            | "session_id"
            | "sessionid"
    )
}

fn metadata_placeholder(key: &str) -> &'static str {
    match key {
        "device_id" | "deviceid" => "[DEVICE_ID]",
        "account_uuid" | "account_id" => "[ACCOUNT_ID]",
        "session_id" | "sessionid" => "[SESSION_ID]",
        _ => "[USER_IDENTIFIER]",
    }
}

fn rehydrate_value(value: &mut Value, replacements: &ReversibleMap) {
    match value {
        Value::String(s) => {
            *s = replacements.restore_text(s);
        }
        Value::Array(items) => {
            for item in items {
                rehydrate_value(item, replacements);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                rehydrate_value(item, replacements);
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct Sanitizer {
    replacements: ReversibleMap,
}

impl Sanitizer {
    fn sanitize_text(&mut self, text: &str, findings: &[Finding]) -> (String, TextMutationReport) {
        let mut sanitized = text.to_string();
        let plans = build_replacement_plan(text, findings);
        let mut report = TextMutationReport {
            original_chars: text.chars().count(),
            ..TextMutationReport::default()
        };

        for plan in plans.iter().rev() {
            if matches!(
                plan.strategy,
                ReplacementStrategy::SkipIdentifier | ReplacementStrategy::SkipMetadataOnly
            ) {
                if matches!(plan.strategy, ReplacementStrategy::SkipIdentifier) {
                    report.code_identifier_skips += 1;
                    if matches!(
                        plan.finding.finding_type,
                        crate::scanner::FindingType::Secret
                            | crate::scanner::FindingType::Pii
                            | crate::scanner::FindingType::InternalInfra
                    ) {
                        report.suspicious_skips += 1;
                    }
                }
                continue;
            }
            if plan.end <= sanitized.len() && plan.start <= plan.end {
                let was_string_literal =
                    crate::sanitization::code_shape::span_is_inside_tree_sitter_string(
                        text, plan.start, plan.end,
                    );
                let replacement = self
                    .replacements
                    .replacement_for(&plan.original, &plan.replacement_template);
                tracing::debug!(
                    subtype = %plan.finding.subtype,
                    strategy = ?plan.strategy,
                    reason = plan.reason,
                    "applying replacement plan"
                );
                sanitized.replace_range(plan.start..plan.end, &replacement);
                report.replacements_count += 1;
                report.changed_chars += plan.original.chars().count();
                if was_string_literal
                    || matches!(plan.strategy, ReplacementStrategy::ReplaceAssignmentValue)
                {
                    report.string_literal_replacements += 1;
                }
                if matches!(plan.strategy, ReplacementStrategy::ReplaceExactSpan) {
                    report.exact_span_replacements += 1;
                }
            }
        }
        report.code_shape = analyze_code_shape(text, &sanitized);
        (sanitized, report)
    }
}

pub fn preview(body: &Value) -> String {
    let prompt_preview = prompt_focused_preview(body);
    let serialized = if prompt_preview.is_empty() {
        serde_json::to_string(body).unwrap_or_default()
    } else {
        prompt_preview
    };
    let mut out: String = serialized.chars().take(PREVIEW_MAX_CHARS).collect();
    if serialized.chars().count() > PREVIEW_MAX_CHARS {
        out.push_str("...");
    }
    out
}

fn prompt_focused_preview(body: &Value) -> String {
    let mut chunks = Vec::new();
    collect_preview_chunks(body, None, &mut chunks);
    let mut normalized = chunks
        .into_iter()
        .filter_map(|chunk| normalize_preview_chunk(&chunk))
        .collect::<Vec<_>>();
    normalized.sort_by_key(|chunk| preview_chunk_score(chunk));
    join_tail_chunks(normalized, PREVIEW_MAX_CHARS)
}

fn join_tail_chunks(chunks: Vec<String>, max_chars: usize) -> String {
    let mut selected = Vec::new();
    let mut used = 0usize;

    for chunk in chunks.into_iter().rev() {
        let chunk_len = chunk.chars().count();
        let separator_len = if selected.is_empty() { 0 } else { 7 };
        if !selected.is_empty() && used + separator_len + chunk_len > max_chars {
            break;
        }
        if selected.is_empty() && chunk_len > max_chars {
            selected.push(take_tail_chars(&chunk, max_chars));
            break;
        }
        used += separator_len + chunk_len;
        selected.push(chunk);
    }

    selected.reverse();
    selected.join("\n\n---\n\n")
}

fn take_tail_chars(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars().rev().take(max_chars).collect::<Vec<_>>();
    chars.reverse();
    chars.into_iter().collect()
}

fn collect_preview_chunks(value: &Value, parent_key: Option<&str>, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if parent_key.is_some_and(is_prompt_preview_key) {
                out.push(s.clone());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_preview_chunks(item, parent_key, out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                collect_preview_chunks(item, Some(key), out);
            }
        }
        _ => {}
    }
}

fn is_prompt_preview_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "text" | "content" | "prompt" | "input" | "message" | "query"
    )
}

fn normalize_preview_chunk(chunk: &str) -> Option<String> {
    let stripped = strip_system_reminders(chunk).trim().to_string();
    if stripped.is_empty()
        || stripped.starts_with("The following deferred tools are now available")
        || stripped.starts_with("# Text output")
        || stripped.starts_with("Assume users can't see most tool calls")
        || stripped.starts_with("Gateway instruction: Do not alter tokens matching __GWV1_*__")
        || stripped.starts_with("x-anthropic-billing-header:")
        || stripped.starts_with("You are ")
        || should_skip_sanitization_text(&stripped)
    {
        None
    } else {
        Some(stripped)
    }
}

fn preview_chunk_score(chunk: &str) -> i32 {
    let lower = chunk.to_ascii_lowercase();
    let mut score = 0;
    if lower.contains("review")
        || lower.contains("code")
        || lower.contains("security")
        || lower.contains("проведи")
        || lower.contains("проверь")
        || lower.contains("разбери")
    {
        score += 30;
    }
    if lower.contains("```") || lower.contains("package ") || lower.contains("class ") {
        score += 20;
    }
    if lower.contains("password")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("jwt")
        || lower.contains("postgres://")
        || lower.contains("pinfl")
        || lower.contains("паспорт")
    {
        score += 15;
    }
    if lower.contains("workspace folder")
        || lower.contains("local-agent-mode-sessions")
        || lower.contains("computer://")
    {
        score -= 100;
    }
    score
}

fn should_skip_sanitization_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("workspace folder (files to share with user)")
        || lower.contains("local-agent-mode-sessions")
        || lower.contains("computer://")
        || lower.contains("the following deferred tools are now available")
        || lower.contains("assume users can't see most tool calls")
        || lower.contains("end-of-turn summary:")
        || lower.contains("# auto memory")
        || lower.contains("gateway instruction: do not alter tokens matching __gwv1_*__")
        || lower.contains("x-anthropic-billing-header:")
        || lower.contains("shell access is available via the")
        || lower.contains("claude should use it as a temporary scratchpad")
        || lower.contains("this folder is where claude should save all final outputs")
        || lower.contains("mcp__")
}

fn strip_system_reminders(input: &str) -> String {
    let mut rest = input;
    let mut out = String::new();
    loop {
        let Some(start) = rest.find("<system-reminder>") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after_start = &rest[start + "<system-reminder>".len()..];
        if let Some(end) = after_start.find("</system-reminder>") {
            rest = &after_start[end + "</system-reminder>".len()..];
        } else {
            break;
        }
    }
    out
}

pub fn request_hash(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::{
        sanitization::sanitizer::{rehydrate_json_strings, sanitize_json_strings},
        scanner::engine::{ScannerEngine, ScannerFeatures},
    };

    use super::preview;

    #[test]
    fn preview_prefers_prompt_text_over_full_json_prefix() {
        let body = json!({
            "diagnostics": {
                "previous_message_id": "msg_123"
            },
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "text",
                    "text": "Review password: \"__GWV1_SECRET_PASSWORD_0001_ABCD__\""
                }]
            }]
        });

        let out = preview(&body);

        assert_eq!(
            out,
            "Review password: \"__GWV1_SECRET_PASSWORD_0001_ABCD__\""
        );
    }

    #[test]
    fn preview_strips_system_reminder_chunks() {
        let body = json!({
            "messages": [{
                "content": [{
                    "text": "<system-reminder>\nignore this noisy tool context\n</system-reminder>\nReview token __GWV1_GITHUB_TOKEN_0001_ABCD__"
                }]
            }]
        });

        let out = preview(&body);

        assert_eq!(out, "Review token __GWV1_GITHUB_TOKEN_0001_ABCD__");
    }

    #[test]
    fn preview_prefers_recent_prompt_chunks_for_long_conversations() {
        let old_context = "old logistics prompt ".repeat(1500);
        let body = json!({
            "messages": [
                {
                    "role": "user",
                    "content": [{"text": old_context}]
                },
                {
                    "role": "user",
                    "content": [{"text": "Проведи code review mobile banking SERVICE_JWT = \"__GWV1_JWT_TOKEN_0001_ABCD__\""}]
                }
            ]
        });

        let out = preview(&body);

        assert!(out.contains("mobile banking"));
        assert!(out.contains("__GWV1_JWT_TOKEN_0001_ABCD__"));
        assert!(!out.starts_with("old logistics prompt"));
    }

    #[test]
    fn preview_skips_claude_code_runtime_instructions() {
        let body = json!({
            "messages": [
                {
                    "role": "system",
                    "content": [{
                        "text": "# Text output (does not apply to tool calls)\nAssume users can't see most tool calls or thinking — only your text output.\n\n# auto memory\nLong noisy runtime instructions"
                    }]
                },
                {
                    "role": "user",
                    "content": [{
                        "text": "Review this code:\n```go\nconst databaseURL = \"postgres://__GWV1_DB_USER_0001_ABCD__:__GWV1_DB_PASSWORD_0001_ABCD__@__GWV1_INTERNAL_IP_0001_ABCD__:5432/corebank\"\n```"
                    }]
                },
                {
                    "role": "system",
                    "content": [{
                        "text": "Gateway instruction: Do not alter tokens matching __GWV1_*__; copy them exactly if referencing sanitized values."
                    }]
                },
                {
                    "role": "system",
                    "content": [{
                        "text": "x-anthropic-billing-header: cc_version=2.1.123; cc_entrypoint=sdk-cli"
                    }]
                }
            ]
        });

        let out = preview(&body);

        assert!(out.contains("Review this code"));
        assert!(out.contains("__GWV1_DB_USER_0001_ABCD__"));
        assert!(!out.contains("Assume users can't see"));
        assert!(!out.contains("# auto memory"));
        assert!(!out.contains("Gateway instruction"));
        assert!(!out.contains("x-anthropic-billing-header"));
    }

    #[test]
    fn sanitizer_replaces_assignment_values_without_breaking_code_shape() {
        let scanner = ScannerEngine::new(ScannerFeatures::all_enabled()).unwrap();
        let body = json!({
            "messages": [{
                "content": [{
                    "text": r#"class TransferService {
    private static final String SERVICE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payroll";
    private static final String WEBHOOK_SECRET = "whsec_payroll_prod_0501_demo";
    String clientId = request.clientId();
}"#
                }]
            }]
        });

        let result = sanitize_json_strings(body, &scanner).unwrap();
        let text = result
            .body
            .pointer("/messages/0/content/0/text")
            .and_then(serde_json::Value::as_str)
            .unwrap();

        assert!(text.contains("SERVICE_JWT = \"__GWV1_JWT_TOKEN_"));
        assert!(text.contains("WEBHOOK_SECRET = \"__GWV1_SECRET_"));
        assert!(text.contains("String clientId = request.clientId();"));
        assert!(!text.contains("SERVICE_JWT = __GWV1"));
        assert!(!text.contains("__GW_"));
    }

    #[test]
    fn rehydrates_long_memory_signed_placeholders() {
        let scanner = ScannerEngine::new(ScannerFeatures::all_enabled()).unwrap();
        let body = json!({
            "messages": [{
                "content": [{
                    "text": "password: \"llallalal\""
                }]
            }]
        });

        let result = sanitize_json_strings(body, &scanner).unwrap();
        let sanitized = result
            .body
            .pointer("/messages/0/content/0/text")
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_string();
        let response = json!({"content": [{"text": format!("Found {}", sanitized)}]});
        let restored = rehydrate_json_strings(response, &result.replacements).to_string();

        assert!(restored.contains("llallalal"));
        assert!(!restored.contains("__GWV1_SECRET_PASSWORD_"));
    }
}
