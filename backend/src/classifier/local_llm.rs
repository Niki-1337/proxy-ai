use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::scanner::{Finding, FindingType, Severity};

#[derive(Clone, Debug)]
pub struct LocalClassifierConfig {
    pub enabled: bool,
    pub url: String,
    pub model: String,
    pub timeout_ms: u64,
    pub max_chars: usize,
    pub only_on_uncertain: bool,
    pub adjudicate_replacements: bool,
}

#[derive(Clone)]
pub struct LocalClassifier {
    config: LocalClassifierConfig,
    http: Client,
}

#[derive(Debug, Deserialize, Serialize)]
struct Classification {
    contains_secret: bool,
    contains_pii: bool,
    contains_internal_infra: bool,
    contains_customer_data: bool,
    contains_security_sensitive_code: bool,
    risk: RiskLabel,
    reason: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ReplacementAdjudication {
    sensitive_value: bool,
    safe_to_replace_value_only: bool,
    reason: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum RiskLabel {
    Low,
    Medium,
    High,
}

impl LocalClassifier {
    pub fn new(config: LocalClassifierConfig) -> anyhow::Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms))
            .build()?;
        Ok(Self { config, http })
    }

    pub fn should_classify(&self, deterministic_findings: &[Finding]) -> bool {
        if !self.config.enabled {
            return false;
        }
        if !self.config.only_on_uncertain {
            return true;
        }

        let has_strong_secret = deterministic_findings.iter().any(|finding| {
            finding.finding_type == FindingType::Secret
                && finding.confidence >= 0.9
                && finding.severity == Severity::High
        });
        if has_strong_secret {
            return false;
        }

        deterministic_findings.is_empty()
            || deterministic_findings.iter().any(|finding| {
                matches!(
                    finding.finding_type,
                    FindingType::SourceCode | FindingType::Document | FindingType::InternalInfra
                ) && finding.confidence < 0.85
            })
    }

    pub async fn classify_findings(&self, text: &str) -> Vec<Finding> {
        if !self.config.enabled || text.trim().is_empty() {
            return Vec::new();
        }
        let excerpt: String = text.chars().take(self.config.max_chars).collect();
        match self.classify_excerpt(&excerpt).await {
            Ok(classification) => semantic_findings(&excerpt, classification),
            Err(err) => {
                tracing::debug!(error = ?err, "local classifier skipped");
                Vec::new()
            }
        }
    }

    pub async fn adjudicate_findings(&self, text: &str, findings: Vec<Finding>) -> Vec<Finding> {
        if !self.config.enabled || !self.config.adjudicate_replacements || findings.is_empty() {
            return findings;
        }

        let mut adjudicated = Vec::with_capacity(findings.len());
        for finding in findings {
            if !needs_replacement_adjudication(&finding) {
                adjudicated.push(finding);
                continue;
            }
            match self.adjudicate_finding(text, &finding).await {
                Ok(verdict) if !verdict.sensitive_value => {
                    tracing::debug!(
                        subtype = %finding.subtype,
                        reason = ?verdict.reason,
                        "local classifier dropped non-sensitive replacement candidate"
                    );
                }
                Ok(verdict) => {
                    tracing::debug!(
                        subtype = %finding.subtype,
                        value_only = verdict.safe_to_replace_value_only,
                        reason = ?verdict.reason,
                        "local classifier kept replacement candidate"
                    );
                    adjudicated.push(finding);
                }
                Err(err) => {
                    tracing::debug!(
                        subtype = %finding.subtype,
                        error = ?err,
                        "local classifier adjudication failed; keeping deterministic finding"
                    );
                    adjudicated.push(finding);
                }
            }
        }
        adjudicated
    }

    async fn classify_excerpt(&self, excerpt: &str) -> anyhow::Result<Classification> {
        let prompt = classifier_prompt(excerpt);
        let request = json!({
            "model": self.config.model,
            "temperature": 0,
            "max_tokens": 160,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a local data-leakage classifier. Return compact JSON only."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ]
        });

        let response = self
            .http
            .post(&self.config.url)
            .json(&request)
            .send()
            .await?;
        let body = response.json::<Value>().await?;
        let content = body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let json_text = extract_json_object(content)?;
        Ok(serde_json::from_str::<Classification>(json_text)?)
    }

    async fn adjudicate_finding(
        &self,
        text: &str,
        finding: &Finding,
    ) -> anyhow::Result<ReplacementAdjudication> {
        let excerpt = excerpt_around(text, finding.start, finding.end, self.config.max_chars);
        let request = json!({
            "model": self.config.model,
            "temperature": 0,
            "max_tokens": 120,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a local replacement planner arbiter. Return compact JSON only."
                },
                {
                    "role": "user",
                    "content": adjudication_prompt(&excerpt, finding)
                }
            ]
        });

        let response = self
            .http
            .post(&self.config.url)
            .json(&request)
            .send()
            .await?;
        let body = response.json::<Value>().await?;
        let content = body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let json_text = extract_json_object(content)?;
        Ok(serde_json::from_str::<ReplacementAdjudication>(json_text)?)
    }
}

fn classifier_prompt(excerpt: &str) -> String {
    format!(
        r#"Classify this excerpt for data leakage risk.
Return JSON only with this exact shape:
{{
  "contains_secret": boolean,
  "contains_pii": boolean,
  "contains_internal_infra": boolean,
  "contains_customer_data": boolean,
  "contains_security_sensitive_code": boolean,
  "risk": "low" | "medium" | "high",
  "reason": "short reason"
}}

Excerpt:
{excerpt}"#
    )
}

fn adjudication_prompt(excerpt: &str, finding: &Finding) -> String {
    format!(
        r#"Decide whether this candidate is a sensitive runtime value or just code structure.
Return JSON only with this exact shape:
{{
  "sensitive_value": boolean,
  "safe_to_replace_value_only": boolean,
  "reason": "short reason"
}}

Rules:
- Return sensitive_value=false for variable names, method names, DTO field names, enum names, and framework identifiers.
- Return sensitive_value=true for credentials, tokens, database URLs, hostnames, IPs, PAN/card numbers, passport/PINFL/INN, phone, email, bank account, and real-looking customer data.
- safe_to_replace_value_only=true when the sensitive data is the value in an assignment, annotation, JSON field, struct field, or string literal and replacing only the value preserves code shape.

Candidate:
- type: {:?}
- subtype: {}
- text: {}

Excerpt:
{}"#,
        finding.finding_type, finding.subtype, finding.matched_text, excerpt
    )
}

fn needs_replacement_adjudication(finding: &Finding) -> bool {
    matches!(
        finding.subtype.as_str(),
        "subject_id"
            | "high_entropy_secret"
            | "ast_password"
            | "ast_token"
            | "ast_authorization"
            | "semantic_secret"
            | "semantic_pii"
            | "semantic_internal_infra"
    ) || finding.confidence < 0.85
}

fn excerpt_around(text: &str, start: usize, end: usize, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let half = max_chars / 2;
    let prefix = text[..start.min(text.len())]
        .chars()
        .rev()
        .take(half)
        .collect::<Vec<_>>();
    let mut prefix = prefix.into_iter().rev().collect::<String>();
    let suffix = text[end.min(text.len())..]
        .chars()
        .take(half)
        .collect::<String>();
    prefix.push_str(
        text.get(start.min(text.len())..end.min(text.len()))
            .unwrap_or(""),
    );
    prefix.push_str(&suffix);
    prefix
}

fn extract_json_object(content: &str) -> anyhow::Result<&str> {
    let start = content
        .find('{')
        .ok_or_else(|| anyhow::anyhow!("classifier response did not contain JSON object"))?;
    let end = content
        .rfind('}')
        .ok_or_else(|| anyhow::anyhow!("classifier response did not contain JSON object end"))?;
    Ok(&content[start..=end])
}

fn semantic_findings(excerpt: &str, classification: Classification) -> Vec<Finding> {
    let mut findings = Vec::new();
    let severity = match classification.risk {
        RiskLabel::Low => Severity::Low,
        RiskLabel::Medium => Severity::Medium,
        RiskLabel::High => Severity::High,
    };
    let matched_text: String = excerpt.chars().take(120).collect();
    let end = matched_text.len();

    if classification.contains_customer_data {
        findings.push(Finding::new(
            FindingType::Document,
            "semantic_customer_data",
            severity.clone(),
            0,
            end,
            &matched_text,
            "[CLIENT_DATA]",
            0.7,
        ));
    }
    if classification.contains_security_sensitive_code {
        findings.push(Finding::new(
            FindingType::SourceCode,
            "semantic_security_sensitive_code",
            severity.clone(),
            0,
            end,
            &matched_text,
            "[SECURITY_SENSITIVE_CODE]",
            0.65,
        ));
    }
    if classification.contains_internal_infra {
        findings.push(Finding::new(
            FindingType::InternalInfra,
            "semantic_internal_infra",
            severity.clone(),
            0,
            end,
            &matched_text,
            "[INTERNAL_INFRA]",
            0.65,
        ));
    }
    if classification.contains_pii {
        findings.push(Finding::new(
            FindingType::Pii,
            "semantic_pii",
            severity.clone(),
            0,
            end,
            &matched_text,
            "[PII]",
            0.65,
        ));
    }
    if classification.contains_secret {
        findings.push(Finding::new(
            FindingType::Secret,
            "semantic_secret",
            severity,
            0,
            end,
            &matched_text,
            "[SECRET]",
            0.65,
        ));
    }

    findings
}
