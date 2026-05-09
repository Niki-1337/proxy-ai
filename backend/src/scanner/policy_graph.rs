use crate::scanner::{Finding, FindingType, Severity, context::ContextSignals};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AstSecretKind {
    Password,
    Token,
    AuthorizationHeader,
    DatabaseUrl,
    HighEntropyCredential,
}

impl AstSecretKind {
    pub fn from_context(identifier_context: &str, literal_value: &str) -> Option<Self> {
        let lower = identifier_context.to_lowercase();
        let literal_lower = literal_value.to_lowercase();

        if looks_like_code_identifier(literal_value) || looks_like_framework_symbol(literal_value) {
            return None;
        }

        if literal_lower.starts_with("postgres://")
            || literal_lower.starts_with("postgresql://")
            || literal_lower.starts_with("mysql://")
            || literal_lower.starts_with("mongodb://")
            || literal_lower.starts_with("redis://")
        {
            return Some(Self::DatabaseUrl);
        }
        if lower.contains("bearer_auth") {
            return sensitive_token_literal(literal_value).then_some(Self::Token);
        }
        if lower.contains("authorization") || literal_lower.starts_with("bearer ") {
            return sensitive_token_literal(literal_value).then_some(Self::AuthorizationHeader);
        }
        if lower.contains("password") || lower.contains("passwd") || lower.contains("pwd") {
            return Some(Self::Password);
        }
        if lower.contains("token")
            || lower.contains("secret")
            || lower.contains("api_key")
            || lower.contains("apikey")
        {
            return sensitive_token_literal(literal_value).then_some(Self::Token);
        }
        if crate::scanner::entropy::looks_like_high_entropy_secret(literal_value)
            && ContextSignals::from_window(identifier_context).credential
        {
            return Some(Self::HighEntropyCredential);
        }
        None
    }
}

fn sensitive_token_literal(value: &str) -> bool {
    if looks_like_code_identifier(value) || looks_like_framework_symbol(value) {
        return false;
    }
    if value.len() < 8 {
        return value.len() >= 6
            && value.chars().any(|ch| ch.is_ascii_alphabetic())
            && value.chars().any(|ch| ch.is_ascii_digit());
    }
    let lower = value.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("ghp_")
        || lower.starts_with("glpat-")
        || lower.starts_with("npm_")
        || lower.starts_with("whsec_")
        || lower.starts_with("eyj")
        || value.len() >= 16
            && value
                .chars()
                .any(|ch| ch.is_ascii_digit() || matches!(ch, '_' | '-' | '.' | '/' | '+' | '='))
}

fn looks_like_code_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if value.chars().any(|ch| ch.is_ascii_digit()) {
        return false;
    }
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.'))
}

fn looks_like_framework_symbol(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with('@')
        || trimmed.ends_with("()")
        || trimmed.contains("::")
        || trimmed.contains("->")
}

pub fn ast_secret_finding(
    kind: AstSecretKind,
    start: usize,
    end: usize,
    matched_text: &str,
    context: &ContextSignals,
) -> Finding {
    let (subtype, replacement, base_confidence) = match kind {
        AstSecretKind::Password => ("ast_password", "[SECRET_PASSWORD]", 0.9),
        AstSecretKind::Token => ("ast_token", "[SECRET_TOKEN]", 0.85),
        AstSecretKind::AuthorizationHeader => ("ast_authorization", "[AUTHORIZATION_SECRET]", 0.9),
        AstSecretKind::DatabaseUrl => (
            "database_url",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
            0.95,
        ),
        AstSecretKind::HighEntropyCredential => {
            ("high_entropy_secret", "[HIGH_ENTROPY_SECRET]", 0.8)
        }
    };
    let severity = if context.production || context.internal || context.database {
        Severity::High
    } else {
        Severity::Medium
    };
    let confidence = (base_confidence + (context.risk_bonus() as f32 / 200.0)).min(0.99);

    Finding::new(
        FindingType::Secret,
        subtype,
        severity,
        start,
        end,
        matched_text,
        replacement,
        confidence,
    )
}
