use std::collections::HashMap;

pub fn shannon_entropy(value: &str) -> f32 {
    if value.is_empty() {
        return 0.0;
    }

    let mut counts = HashMap::new();
    for byte in value.bytes() {
        *counts.entry(byte).or_insert(0usize) += 1;
    }

    let len = value.len() as f32;
    counts
        .values()
        .map(|count| {
            let p = *count as f32 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn looks_like_high_entropy_secret(value: &str) -> bool {
    let trimmed = value.trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
    if trimmed.len() > 256
        || looks_like_url_or_path(trimmed)
        || looks_like_identifier_or_symbol(trimmed)
    {
        return false;
    }
    trimmed.len() >= 24
        && trimmed.chars().any(|c| c.is_ascii_alphabetic())
        && trimmed.chars().any(|c| c.is_ascii_digit())
        && shannon_entropy(trimmed) >= 3.8
}

fn looks_like_url_or_path(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("//")
        || lower.starts_with("s3://")
        || lower.contains("://")
        || lower.starts_with("/users/")
        || lower.starts_with("/var/")
        || lower.starts_with("/tmp/")
        || lower.contains("/library/application support/")
        || lower.contains(".app/")
        || lower.contains("local-agent-mode-sessions")
}

fn looks_like_identifier_or_symbol(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if value.chars().any(|ch| ch.is_ascii_digit()) {
        return false;
    }
    if !(first.is_ascii_alphabetic() || first == '_' || first == '@') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '(' | ')' | '@'))
}
