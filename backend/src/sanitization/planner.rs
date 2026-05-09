use crate::{
    sanitization::code_shape::{
        looks_like_source_code, span_is_inside_tree_sitter_comment,
        span_is_inside_tree_sitter_string, span_is_protected_code_shape,
    },
    scanner::{Finding, FindingType},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplacementStrategy {
    ReplaceExactSpan,
    ReplaceAssignmentValue,
    SkipIdentifier,
    SkipMetadataOnly,
}

#[derive(Clone, Debug)]
pub struct ReplacementPlan {
    pub finding: Finding,
    pub strategy: ReplacementStrategy,
    pub start: usize,
    pub end: usize,
    pub original: String,
    pub replacement_template: String,
    pub reason: &'static str,
}

pub fn build_replacement_plan(text: &str, findings: &[Finding]) -> Vec<ReplacementPlan> {
    let mut candidates = findings
        .iter()
        .filter_map(|finding| plan_finding(text, finding))
        .collect::<Vec<_>>();

    candidates.sort_by_key(|plan| {
        (
            std::cmp::Reverse(finding_priority(&plan.finding)),
            std::cmp::Reverse(plan.end.saturating_sub(plan.start)),
        )
    });

    let mut selected: Vec<ReplacementPlan> = Vec::new();
    for candidate in candidates {
        let overlaps = selected
            .iter()
            .any(|kept| candidate.start < kept.end && candidate.end > kept.start);
        if !overlaps {
            selected.push(candidate);
        }
    }

    selected.sort_by_key(|plan| plan.start);
    selected
}

fn plan_finding(text: &str, finding: &Finding) -> Option<ReplacementPlan> {
    if finding.start > finding.end || finding.end > text.len() {
        return None;
    }

    match (finding.finding_type.clone(), finding.subtype.as_str()) {
        (FindingType::SourceCode, "code_fragment") => {
            return skip_plan(
                text,
                finding,
                ReplacementStrategy::SkipMetadataOnly,
                "code marker",
            );
        }
        (FindingType::Document, "document_content" | "financial_document") => {
            return skip_plan(
                text,
                finding,
                ReplacementStrategy::SkipMetadataOnly,
                "document marker",
            );
        }
        (FindingType::Pii, "subject_id")
            if planner_source_like(text)
                && !span_is_inside_tree_sitter_string(text, finding.start, finding.end)
                && !span_is_inside_string_literal(text, finding.start) =>
        {
            return skip_plan(
                text,
                finding,
                ReplacementStrategy::SkipIdentifier,
                "code identifier",
            );
        }
        _ => {}
    }

    if matches!(finding.subtype.as_str(), "database_url" | "redis_url") {
        if let Some((start, end, original)) = url_value_span(text, finding) {
            return Some(ReplacementPlan {
                finding: finding.clone(),
                strategy: ReplacementStrategy::ReplaceExactSpan,
                start,
                end,
                original,
                replacement_template: finding.replacement.clone(),
                reason: "url value",
            });
        }
    }

    if let Some((start, end, original)) = assignment_value_span(text, finding) {
        return Some(ReplacementPlan {
            finding: finding.clone(),
            strategy: ReplacementStrategy::ReplaceAssignmentValue,
            start,
            end,
            original,
            replacement_template: finding.replacement.clone(),
            reason: "assignment value",
        });
    }

    if let Some((start, end, original)) = string_literal_value_span(text, finding) {
        return Some(ReplacementPlan {
            finding: finding.clone(),
            strategy: ReplacementStrategy::ReplaceAssignmentValue,
            start,
            end,
            original,
            replacement_template: finding.replacement.clone(),
            reason: "string literal value",
        });
    }

    if planner_source_like(text)
        && span_is_protected_code_shape(text, finding.start, finding.end)
        && !span_is_inside_tree_sitter_comment(text, finding.start, finding.end)
    {
        return skip_plan(
            text,
            finding,
            ReplacementStrategy::SkipIdentifier,
            "preserve code shape",
        );
    }

    Some(ReplacementPlan {
        finding: finding.clone(),
        strategy: ReplacementStrategy::ReplaceExactSpan,
        start: finding.start,
        end: finding.end,
        original: finding.matched_text.clone(),
        replacement_template: finding.replacement.clone(),
        reason: "exact span",
    })
}

fn url_value_span(text: &str, finding: &Finding) -> Option<(usize, usize, String)> {
    let matched = text.get(finding.start..finding.end)?;
    let scheme_index = matched.find("://")?;
    let before_scheme = &matched[..scheme_index];
    let start_offset = before_scheme.rfind('=').map(|index| index + 1).unwrap_or(0);
    let leading_ws = matched[start_offset..].len() - matched[start_offset..].trim_start().len();
    let start = finding.start + start_offset + leading_ws;
    let end = finding.end;
    let original = text.get(start..end)?.trim().to_string();
    if original.is_empty() {
        return None;
    }
    Some((start, end, original))
}

fn skip_plan(
    text: &str,
    finding: &Finding,
    strategy: ReplacementStrategy,
    reason: &'static str,
) -> Option<ReplacementPlan> {
    Some(ReplacementPlan {
        finding: finding.clone(),
        strategy,
        start: finding.start,
        end: finding.end,
        original: text.get(finding.start..finding.end)?.to_string(),
        replacement_template: finding.replacement.clone(),
        reason,
    })
}

fn assignment_value_span(text: &str, finding: &Finding) -> Option<(usize, usize, String)> {
    if !matches!(
        finding.finding_type,
        FindingType::Secret | FindingType::Pii | FindingType::InternalInfra | FindingType::Document
    ) {
        return None;
    }

    let matched = text.get(finding.start..finding.end)?;
    let operator_index = matched.find('=').or_else(|| matched.find(':'))?;
    let after_operator = &matched[operator_index + 1..];
    let leading_ws = after_operator.len() - after_operator.trim_start().len();
    let value_offset = operator_index + 1 + leading_ws;
    let value = &matched[value_offset..];

    if let Some((relative_start, relative_end)) = quoted_value_bounds(value) {
        let start = finding.start + value_offset + relative_start;
        let end = finding.start + value_offset + relative_end;
        let original = text.get(start..end)?.to_string();
        if should_replace_value(&original) {
            return Some((start, end, original));
        }
    }

    let trimmed = value.trim_end_matches([';', ',', ')', '}']).trim_end();
    let trailing = value.len() - trimmed.len();
    let start = finding.start + value_offset;
    let end = finding.end.saturating_sub(trailing);
    let original = text.get(start..end)?.trim().to_string();
    if original.is_empty() || !should_replace_value(&original) {
        return None;
    }
    let left_trim = text.get(start..end)?.len() - text.get(start..end)?.trim_start().len();
    Some((start + left_trim, end, original))
}

fn string_literal_value_span(text: &str, finding: &Finding) -> Option<(usize, usize, String)> {
    if !planner_source_like(text) {
        return None;
    }
    let matched = text.get(finding.start..finding.end)?;
    let (relative_start, relative_end) = quoted_value_bounds(matched)?;
    let start = finding.start + relative_start;
    let end = finding.start + relative_end;
    let original = text.get(start..end)?.to_string();
    if should_replace_value(&original) {
        Some((start, end, original))
    } else {
        None
    }
}

fn quoted_value_bounds(value: &str) -> Option<(usize, usize)> {
    let quote_pos = value.find(['"', '\''])?;
    let quote = value.as_bytes()[quote_pos] as char;
    let rest = &value[quote_pos + 1..];
    let mut escaped = false;
    for (offset, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some((quote_pos + 1, quote_pos + 1 + offset));
        }
    }
    None
}

fn should_replace_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if is_identifier_like(trimmed) && !trimmed.chars().any(|ch| ch.is_ascii_digit()) {
        return false;
    }
    true
}

fn is_identifier_like(value: &str) -> bool {
    value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn span_is_inside_string_literal(text: &str, index: usize) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in text[..index.min(text.len())].chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            _ => {}
        }
    }

    in_single || in_double
}

fn planner_source_like(text: &str) -> bool {
    if looks_like_source_code(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("request.")
        || lower.contains(" = ")
        || lower.contains("();")
        || lower.contains(":=")
        || lower.contains("=>")
}

fn finding_priority(finding: &Finding) -> i32 {
    match finding.subtype.as_str() {
        "generic_secret" | "document_content" => 10,
        "code_fragment" => 5,
        "github_token" | "gitlab_token" | "npm_token" | "jwt" | "bearer_token" | "database_url"
        | "redis_url" | "private_key" | "password" | "ast_password" | "ast_token"
        | "ast_authorization" => 100,
        "prompt_injection" | "reveal_secrets" | "bypass_security_policy" => 95,
        _ => 50,
    }
}

#[cfg(test)]
mod tests {
    use crate::scanner::{Finding, FindingType, Severity};

    use super::{ReplacementStrategy, build_replacement_plan};

    #[test]
    fn plans_assignment_value_only_for_sensitive_literals() {
        let text = r#"private static final String SERVICE_JWT = "eyJhbGciOiJIUzI1NiJ9.payroll";"#;
        let start = text.find("SERVICE_JWT").unwrap();
        let end = text.find(';').unwrap();
        let finding = Finding::new(
            FindingType::Secret,
            "jwt",
            Severity::High,
            start,
            end,
            &text[start..end],
            "[JWT_TOKEN]",
            0.92,
        );

        let plans = build_replacement_plan(text, &[finding]);

        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].strategy,
            ReplacementStrategy::ReplaceAssignmentValue
        );
        assert_eq!(plans[0].original, "eyJhbGciOiJIUzI1NiJ9.payroll");
    }

    #[test]
    fn skips_code_identifier_subject_ids() {
        let text = "clientId = request.clientId();";
        let start = text.find("clientId").unwrap();
        let finding = Finding::new(
            FindingType::Pii,
            "subject_id",
            Severity::Medium,
            start,
            start + "clientId".len(),
            "clientId",
            "[CLIENT_ID]",
            0.8,
        );

        let plans = build_replacement_plan(text, &[finding]);

        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].strategy, ReplacementStrategy::SkipIdentifier);
    }

    #[test]
    fn preserves_code_shape_for_false_positive_identifiers() {
        let text = r#"package uz.bank.mobile;
import java.util.List;
public class TransferService {
    private String passport;
}"#;
        let start = text.find("TransferService").unwrap();
        let finding = Finding::new(
            FindingType::Secret,
            "high_entropy_secret",
            Severity::High,
            start,
            start + "TransferService".len(),
            "TransferService",
            "[HIGH_ENTROPY_SECRET]",
            0.7,
        );

        let plans = build_replacement_plan(text, &[finding]);

        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].strategy, ReplacementStrategy::SkipIdentifier);
        assert_eq!(plans[0].reason, "preserve code shape");
    }
}
