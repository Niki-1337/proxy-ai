use regex::Regex;

use super::{Finding, FindingType, Severity, engine::scan_regex};

#[derive(Clone)]
pub struct InfraScanner {
    patterns: Vec<(Regex, &'static str, Severity, &'static str, f32)>,
}

impl InfraScanner {
    pub fn new() -> anyhow::Result<Self> {
        let specs = [
            (
                r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2})\b",
                "internal_ip",
                Severity::Medium,
                "[INTERNAL_IP]",
                0.95,
            ),
            (
                r"\b(?:[a-z0-9-]+\.)+(?:local|internal|corp|lan)\b",
                "internal_hostname",
                Severity::Medium,
                "[INTERNAL_HOST]",
                0.9,
            ),
            (
                r"(?i)\b(?:prod|stage|dev)-[a-z0-9-]+-(?:service|api|db)\b",
                "service_name",
                Severity::Medium,
                "[SERVICE_NAME]",
                0.75,
            ),
            (
                r"(?i)\b(?:jenkins|gitlab|nexus|harbor)\.[a-z0-9.-]+\b",
                "internal_tool_url",
                Severity::Medium,
                "[INTERNAL_HOST]",
                0.85,
            ),
            (
                r"\bkube-system\b|\b[a-z0-9-]+-namespace\b",
                "kubernetes_namespace",
                Severity::Low,
                "[K8S_NAMESPACE]",
                0.75,
            ),
            (
                r"\bs3://[a-z0-9][a-z0-9.-]{2,63}\b",
                "s3_bucket",
                Severity::Medium,
                "[S3_BUCKET]",
                0.8,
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
                        FindingType::InternalInfra,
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
