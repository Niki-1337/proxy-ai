use regex::Regex;

use crate::sanitization::placeholders::PRIVATE_KEY_REMOVED;

use super::{
    Finding, FindingType, Severity, context::ContextSignals, engine::scan_regex,
    entropy::looks_like_high_entropy_secret,
};

#[derive(Clone)]
pub struct SecretsScanner {
    patterns: Vec<(Regex, &'static str, Severity, &'static str, f32)>,
    password_assignment: Regex,
    contextual_secret_assignment: Regex,
    env_secret_assignment: Regex,
    entropy_candidate: Regex,
}

impl SecretsScanner {
    pub fn new() -> anyhow::Result<Self> {
        let specs = [
            (
                r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |)?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |)?PRIVATE KEY-----",
                "private_key",
                Severity::Critical,
                PRIVATE_KEY_REMOVED,
                0.99,
            ),
            (
                r"(?i)\bAWS_SECRET_ACCESS_KEY\s*=\s*[A-Za-z0-9/+=]{32,}",
                "aws_secret_access_key",
                Severity::High,
                "AWS_SECRET_ACCESS_KEY=[AWS_SECRET_ACCESS_KEY]",
                0.95,
            ),
            (
                r"\bAKIA[0-9A-Z]{16}\b",
                "aws_access_key_id",
                Severity::High,
                "[API_KEY]",
                0.95,
            ),
            (
                r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b",
                "github_token",
                Severity::High,
                "[GITHUB_TOKEN]",
                0.95,
            ),
            (
                r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
                "gitlab_token",
                Severity::High,
                "[GITLAB_TOKEN]",
                0.9,
            ),
            (
                r"\bnpm_[A-Za-z0-9]{20,}\b",
                "npm_token",
                Severity::High,
                "[NPM_TOKEN]",
                0.9,
            ),
            (
                r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}",
                "bearer_token",
                Severity::High,
                "Bearer [TOKEN]",
                0.85,
            ),
            (
                r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}",
                "basic_auth",
                Severity::High,
                "[SECRET]",
                0.85,
            ),
            (
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b",
                "jwt",
                Severity::High,
                "[JWT_TOKEN]",
                0.95,
            ),
            (
                r#"(?i)\b(?:DATABASE_URL=)?(?:(?:postgres|postgresql|mysql|mongodb):)?(?:postgres|postgresql|mysql|mongodb)://[^\s'"<>]+"#,
                "database_url",
                Severity::High,
                "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
                0.95,
            ),
            (
                r#"(?i)\b(?:REDIS_URL=)?redis://[^\s'"<>]+"#,
                "redis_url",
                Severity::High,
                "[DATABASE_URL]",
                0.9,
            ),
        ];
        let mut patterns = Vec::new();
        for (pattern, subtype, severity, replacement, confidence) in specs {
            patterns.push((
                Regex::new(pattern)?,
                subtype,
                severity,
                replacement,
                confidence,
            ));
        }
        Ok(Self {
            patterns,
            password_assignment: Regex::new(
                r#"(?i)\b(?P<key>password|passwd|pwd)\s*(?P<op>[:=])\s*(?P<quote>["']?)[^"'\s,;]{4,}["']?"#,
            )?,
            contextual_secret_assignment: Regex::new(
                r#"(?i)\b(?P<key>[A-Za-z_][A-Za-z0-9_]*(?:password|passwd|pwd|pass|secret|token|jwt|key)[A-Za-z0-9_]*)\s*[:=]\s*["'](?P<value>[^"'\n]{4,})["']"#,
            )?,
            env_secret_assignment: Regex::new(
                r#"(?m)\b(?P<key>[A-Z][A-Z0-9_]*(?:PASSWORD|PASS|TOKEN|SECRET|JWT|KEY)|PGPASSWORD)\s*=\s*(?P<quote>["']?)(?P<value>[^\s"'`;#]+)(?:["']?)"#,
            )?,
            entropy_candidate: Regex::new(r#"[A-Za-z0-9_./+=-]{24,}"#)?,
        })
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        for (regex, subtype, severity, replacement, confidence) in &self.patterns {
            scan_regex(
                regex,
                text,
                |start, end, matched| {
                    Finding::new(
                        FindingType::Secret,
                        subtype,
                        severity.clone(),
                        start,
                        end,
                        matched,
                        replacement,
                        *confidence,
                    )
                },
                findings,
            );
        }
        self.scan_password_assignments(text, findings);
        self.scan_line_labeled_secret_assignments(text, findings);
        self.scan_contextual_secret_assignments(text, findings);
        self.scan_env_secret_assignments(text, findings);
        self.scan_entropy_candidates(text, findings);
    }

    fn scan_password_assignments(&self, text: &str, findings: &mut Vec<Finding>) {
        for captures in self.password_assignment.captures_iter(text) {
            let Some(m) = captures.get(0) else {
                continue;
            };
            let Some(value) = assignment_value_span(m.as_str(), m.start()) else {
                continue;
            };
            if findings
                .iter()
                .any(|finding| value.0 < finding.end && value.1 > finding.start)
            {
                continue;
            }
            findings.push(Finding::new(
                FindingType::Secret,
                "password",
                Severity::High,
                value.0,
                value.1,
                &text[value.0..value.1],
                "[SECRET_PASSWORD]",
                0.9,
            ));
        }
    }

    fn scan_line_labeled_secret_assignments(&self, text: &str, findings: &mut Vec<Finding>) {
        let mut line_start = 0;
        for line in text.split_inclusive('\n') {
            let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
            if let Some((key, key_start, value_start, value_end)) =
                labeled_line_value_span(line_without_newline)
            {
                let start = line_start + value_start;
                let end = line_start + value_end;
                if !findings
                    .iter()
                    .any(|finding| start < finding.end && end > finding.start)
                {
                    let value = &text[start..end];
                    let (subtype, replacement, severity) =
                        contextual_secret_replacement(&key, value);
                    let finding_start = line_start + key_start;
                    findings.push(Finding::new(
                        FindingType::Secret,
                        subtype,
                        severity,
                        finding_start,
                        end,
                        &text[finding_start..end],
                        replacement,
                        0.9,
                    ));
                }
            }
            line_start += line.len();
        }
    }

    fn scan_contextual_secret_assignments(&self, text: &str, findings: &mut Vec<Finding>) {
        for captures in self.contextual_secret_assignment.captures_iter(text) {
            let Some(value) = captures.name("value") else {
                continue;
            };
            if findings
                .iter()
                .any(|finding| value.start() < finding.end && value.end() > finding.start)
            {
                continue;
            }
            let key = captures
                .name("key")
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let (subtype, replacement, severity) =
                contextual_secret_replacement(&key, value.as_str());
            findings.push(Finding::new(
                FindingType::Secret,
                subtype,
                severity,
                value.start(),
                value.end(),
                value.as_str(),
                replacement,
                0.92,
            ));
        }
    }

    fn scan_env_secret_assignments(&self, text: &str, findings: &mut Vec<Finding>) {
        for captures in self.env_secret_assignment.captures_iter(text) {
            let Some(value) = captures.name("value") else {
                continue;
            };
            if findings
                .iter()
                .any(|finding| value.start() < finding.end && value.end() > finding.start)
            {
                continue;
            }
            let key = captures
                .name("key")
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let (subtype, replacement, severity) =
                contextual_secret_replacement(&key, value.as_str());
            findings.push(Finding::new(
                FindingType::Secret,
                subtype,
                severity,
                value.start(),
                value.end(),
                value.as_str(),
                replacement,
                0.93,
            ));
        }
    }

    fn scan_entropy_candidates(&self, text: &str, findings: &mut Vec<Finding>) {
        for m in self.entropy_candidate.find_iter(text) {
            if findings
                .iter()
                .any(|finding| m.start() < finding.end && m.end() > finding.start)
            {
                continue;
            }
            let value = m.as_str();
            let context = ContextSignals::from_text_at(text, m.start(), m.end());
            if !context.credential || !looks_like_high_entropy_secret(value) {
                continue;
            }
            let severity = if context.production || context.internal || context.database {
                Severity::High
            } else {
                Severity::Medium
            };
            findings.push(Finding::new(
                FindingType::Secret,
                "high_entropy_secret",
                severity,
                m.start(),
                m.end(),
                value,
                "[HIGH_ENTROPY_SECRET]",
                (0.75 + (context.risk_bonus() as f32 / 200.0)).min(0.95),
            ));
        }
    }
}

fn assignment_value_span(matched: &str, absolute_start: usize) -> Option<(usize, usize)> {
    let separator = matched.find([':', '='])?;
    let mut value_start = separator + 1;
    while matched[value_start..].starts_with(char::is_whitespace) {
        value_start += matched[value_start..].chars().next()?.len_utf8();
    }
    let quote = matched[value_start..].chars().next()?;
    if quote == '"' || quote == '\'' {
        value_start += quote.len_utf8();
    }
    let mut value_end = matched.len();
    while value_end > value_start {
        let ch = matched[..value_end].chars().next_back()?;
        if ch == '"' || ch == '\'' || ch == ',' || ch == ';' || ch.is_whitespace() {
            value_end -= ch.len_utf8();
        } else {
            break;
        }
    }
    Some((absolute_start + value_start, absolute_start + value_end))
}

fn labeled_line_value_span(line: &str) -> Option<(String, usize, usize, usize)> {
    let separator = line.find('=').or_else(|| line.find(':'))?;
    let separator_char = line.as_bytes().get(separator).copied()? as char;
    let raw_key = line[..separator].trim_start();
    let key_trimmed = raw_key.trim_start_matches(['-', '*']).trim_start();
    let key_start = separator - raw_key.len() + raw_key.len().saturating_sub(key_trimmed.len());
    let key = key_trimmed.trim_end().to_ascii_lowercase();
    if !is_sensitive_label_key(&key) {
        return None;
    }

    let mut value_start = separator + 1;
    while value_start < line.len() {
        let ch = line[value_start..].chars().next()?;
        if !ch.is_whitespace() {
            break;
        }
        value_start += ch.len_utf8();
    }

    let quote = line[value_start..].chars().next();
    if separator_char == '=' && matches!(quote, Some('"') | Some('\'')) {
        let quoted_value = &line[value_start + 1..];
        if !quoted_value.contains(':') {
            return None;
        }
    }
    if matches!(quote, Some('"') | Some('\'')) {
        value_start += 1;
    }

    let mut value_end = line.len();
    while value_end > value_start {
        let ch = line[..value_end].chars().next_back()?;
        if ch == '"' || ch == '\'' || ch == ',' || ch == ';' || ch.is_whitespace() {
            value_end -= ch.len_utf8();
        } else {
            break;
        }
    }

    if value_end <= value_start {
        return None;
    }
    let value = &line[value_start..value_end];
    if value.starts_with("__GWV1_") || value.starts_with('[') || value.len() < 4 {
        return None;
    }
    Some((key, key_start, value_start, value_end))
}

fn is_sensitive_label_key(key: &str) -> bool {
    key == "pgpassword"
        || key.contains("password")
        || key.contains("passwd")
        || key.contains("pwd")
        || key.contains("secret")
        || key.contains("token")
        || key.contains("jwt")
        || key.contains("api_key")
        || key.contains("access key")
        || key.contains("secret key")
        || key.contains("serverkey")
        || key.contains("server key")
        || key.contains("webhook")
        || key.ends_with("key")
}

fn contextual_secret_replacement(key: &str, value: &str) -> (&'static str, &'static str, Severity) {
    if key.contains("password")
        || key.contains("passwd")
        || key.contains("pwd")
        || key.contains("pass")
    {
        return ("password", "[SECRET_PASSWORD]", Severity::High);
    }
    if key.contains("token") {
        return ("contextual_token", "[SECRET_TOKEN]", Severity::High);
    }
    if key.contains("jwt") {
        return ("jwt", "[JWT_TOKEN]", Severity::High);
    }
    if key.contains("webhook") {
        return ("contextual_secret", "[SECRET]", Severity::High);
    }
    if key.contains("secret") {
        return ("contextual_secret", "[SECRET]", Severity::High);
    }
    if key.contains("key") {
        let severity = if value.len() >= 16 {
            Severity::High
        } else {
            Severity::Medium
        };
        return ("contextual_key", "[API_KEY]", severity);
    }
    ("contextual_secret", "[SECRET]", Severity::Medium)
}
