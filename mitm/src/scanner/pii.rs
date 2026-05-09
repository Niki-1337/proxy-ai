use regex::Regex;

use super::{Finding, FindingType, Severity, engine::scan_regex};

#[derive(Clone)]
pub struct PiiScanner {
    patterns: Vec<(Regex, &'static str, Severity, &'static str, f32)>,
}

impl PiiScanner {
    pub fn new() -> anyhow::Result<Self> {
        let specs = [
            (
                r"(?i)\b(?:Клиент|Сотрудник|Customer|Client):\s*[А-ЯA-Z][а-яa-z]+(?:\s+[А-ЯA-Z][а-яa-z]+){1,2}",
                "person_name",
                Severity::Medium,
                "Клиент: [PERSON_NAME]",
                0.7,
            ),
            (
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "email",
                Severity::Low,
                "[EMAIL]",
                0.95,
            ),
            (
                r"\+998\s?\d{2}\s?\d{3}\s?\d{2}\s?\d{2}\b",
                "uz_phone",
                Severity::Medium,
                "[PHONE]",
                0.95,
            ),
            (r"\b\d{14}\b", "pinfl", Severity::High, "[PINFL]", 0.8),
            (r"\b\d{9}\b", "inn", Severity::Medium, "[INN]", 0.75),
            (
                r"\b[A-ZА-Я]{2}\d{7}\b",
                "passport",
                Severity::High,
                "[PASSPORT]",
                0.9,
            ),
            (
                r"\b(?:8600|9860)\d{12}\b",
                "uzcard_humo",
                Severity::High,
                "[CARD_NUMBER]",
                0.9,
            ),
            (
                r"\bUZ\d{2}[A-Z0-9]{24}\b",
                "iban",
                Severity::High,
                "[ACCOUNT_NUMBER]",
                0.9,
            ),
            (
                r#"(?i)\b(?:client|customer|employee)[_-]?id\s*[:=]\s*["'][A-Za-z0-9_-]{3,}["']|\b(?:client|customer|employee)[_-]?id\s*[:=]\s*[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*|\b(?:client|customer|employee)-\d{3,}\b"#,
                "subject_id",
                Severity::Medium,
                "[CLIENT_ID]",
                0.75,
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
        Ok(Self { patterns })
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        for (regex, subtype, severity, replacement, confidence) in &self.patterns {
            scan_regex(
                regex,
                text,
                |start, end, matched| {
                    Finding::new(
                        FindingType::Pii,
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
    }
}
