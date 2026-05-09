use std::{fs, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::{
    policy::decision::PolicyDecision,
    scanner::{Finding, FindingType, Severity},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Redact,
    Sanitize,
    Block,
    Shadow,
    Warn,
    RequireApproval,
    RouteToLocalModel,
    DisableRehydration,
}

impl std::fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::Allow => "allow",
            Self::Redact => "redact",
            Self::Sanitize => "sanitize",
            Self::Block => "block",
            Self::Shadow => "shadow",
            Self::Warn => "warn",
            Self::RequireApproval => "require_approval",
            Self::RouteToLocalModel => "route_to_local_model",
            Self::DisableRehydration => "disable_rehydration",
        };
        write!(f, "{value}")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicySet {
    pub policy_id: String,
    pub policy_version: String,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub default_action: Option<PolicyAction>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Default for PolicySet {
    fn default() -> Self {
        Self {
            policy_id: "builtin-default".to_string(),
            policy_version: "2026-05-05.1".to_string(),
            environment: None,
            default_action: None,
            rules: vec![
                PolicyRule {
                    id: "block-critical-prompt-injection".to_string(),
                    name: "Block critical prompt injection".to_string(),
                    enabled: true,
                    priority: 1000,
                    when: PolicyCondition {
                        finding_type: Some(vec!["prompt_injection".to_string()]),
                        severity: Some(vec!["critical".to_string()]),
                        ..PolicyCondition::default()
                    },
                    action: PolicyAction::Block,
                    reason: Some("critical prompt injection requires blocking".to_string()),
                    disable_rehydration: false,
                },
                PolicyRule {
                    id: "sanitize-sensitive-findings".to_string(),
                    name: "Sanitize detected sensitive data".to_string(),
                    enabled: true,
                    priority: 100,
                    when: PolicyCondition {
                        finding_type: Some(vec![
                            "secret".to_string(),
                            "pii".to_string(),
                            "internal_infra".to_string(),
                            "document".to_string(),
                        ]),
                        ..PolicyCondition::default()
                    },
                    action: PolicyAction::Sanitize,
                    reason: Some("sensitive data detected in outbound AI request".to_string()),
                    disable_rehydration: false,
                },
            ],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub name: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub when: PolicyCondition,
    pub action: PolicyAction,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub disable_rehydration: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PolicyCondition {
    #[serde(default)]
    pub finding_type: Option<Vec<String>>,
    #[serde(default)]
    pub finding_subtype: Option<Vec<String>>,
    #[serde(default)]
    pub severity: Option<Vec<String>>,
    #[serde(default)]
    pub environment: Option<Vec<String>>,
    #[serde(default)]
    pub destination_provider: Option<Vec<String>>,
    #[serde(default)]
    pub model: Option<Vec<String>>,
    #[serde(default)]
    pub user_group: Option<Vec<String>>,
    #[serde(default)]
    pub app: Option<Vec<String>>,
    #[serde(default)]
    pub content_type: Option<Vec<String>>,
    #[serde(default)]
    pub mode: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct PolicyEngine {
    set: PolicySet,
}

impl PolicyEngine {
    pub fn load(path: Option<&str>) -> Result<Self> {
        let Some(path) = path.filter(|value| !value.trim().is_empty()) else {
            return Ok(Self::default());
        };

        let raw =
            fs::read_to_string(path).with_context(|| format!("reading policy file {path}"))?;
        let extension = Path::new(path)
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let set = if matches!(extension.as_str(), "yaml" | "yml") {
            serde_yaml::from_str(&raw).with_context(|| format!("parsing YAML policy {path}"))?
        } else {
            serde_json::from_str(&raw).with_context(|| format!("parsing JSON policy {path}"))?
        };

        Ok(Self { set })
    }

    pub fn evaluate(&self, request: PolicyRequest<'_>) -> PolicyOutcome {
        let mut rules = self
            .set
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .collect::<Vec<_>>();
        rules.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));

        if let Some(rule) = rules
            .into_iter()
            .find(|rule| rule.when.matches(&request, &self.set))
        {
            return PolicyOutcome::from_rule(&self.set, rule, &request);
        }

        let fallback = self
            .set
            .default_action
            .clone()
            .unwrap_or_else(|| threshold_action(&request));

        PolicyOutcome::from_action(
            &self.set,
            fallback,
            None,
            None,
            "no policy rule matched; using default threshold decision".to_string(),
            request.sanitized_changed,
            false,
        )
    }

    pub fn summary(&self) -> PolicySummary {
        PolicySummary {
            policy_id: self.set.policy_id.clone(),
            policy_version: self.set.policy_version.clone(),
            rules_count: self.set.rules.len(),
            enabled_rules_count: self.set.rules.iter().filter(|rule| rule.enabled).count(),
        }
    }

    pub fn snapshot(&self) -> PolicySet {
        self.set.clone()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self {
            set: PolicySet::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PolicySummary {
    pub policy_id: String,
    pub policy_version: String,
    pub rules_count: usize,
    pub enabled_rules_count: usize,
}

#[derive(Clone, Debug)]
pub struct PolicyRequest<'a> {
    pub findings: &'a [Finding],
    pub risk_score: i32,
    pub allow_threshold: i32,
    pub block_threshold: i32,
    pub provider: &'a str,
    pub model: Option<&'a str>,
    pub app: &'a str,
    pub mode: &'a str,
    pub environment: Option<&'a str>,
    pub user_groups: &'a [&'a str],
    pub content_type: Option<&'a str>,
    pub sanitized_changed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PolicyOutcome {
    pub policy_id: String,
    pub policy_version: String,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub action: PolicyAction,
    pub decision: PolicyDecision,
    pub reason: String,
    pub effective_shadow: bool,
    pub disable_rehydration: bool,
}

impl PolicyOutcome {
    fn from_rule(set: &PolicySet, rule: &PolicyRule, request: &PolicyRequest<'_>) -> Self {
        let reason = rule
            .reason
            .clone()
            .unwrap_or_else(|| format!("matched policy rule {}", rule.id));
        Self::from_action(
            set,
            rule.action.clone(),
            Some(rule.id.clone()),
            Some(rule.name.clone()),
            reason,
            request.sanitized_changed,
            rule.disable_rehydration,
        )
    }

    fn from_action(
        set: &PolicySet,
        action: PolicyAction,
        rule_id: Option<String>,
        rule_name: Option<String>,
        reason: String,
        sanitized_changed: bool,
        rule_disable_rehydration: bool,
    ) -> Self {
        let decision = match action {
            PolicyAction::Block | PolicyAction::RequireApproval => PolicyDecision::Block,
            PolicyAction::Allow | PolicyAction::Warn => {
                if sanitized_changed {
                    PolicyDecision::Sanitize
                } else {
                    PolicyDecision::Allow
                }
            }
            PolicyAction::Redact | PolicyAction::Sanitize | PolicyAction::RouteToLocalModel => {
                PolicyDecision::Sanitize
            }
            PolicyAction::Shadow => PolicyDecision::Sanitize,
            PolicyAction::DisableRehydration => PolicyDecision::Sanitize,
        };
        let effective_shadow = matches!(action, PolicyAction::Shadow);
        let disable_rehydration =
            rule_disable_rehydration || matches!(action, PolicyAction::DisableRehydration);
        Self {
            policy_id: set.policy_id.clone(),
            policy_version: set.policy_version.clone(),
            rule_id,
            rule_name,
            action,
            decision,
            reason,
            effective_shadow,
            disable_rehydration,
        }
    }
}

impl PolicyCondition {
    fn matches(&self, request: &PolicyRequest<'_>, set: &PolicySet) -> bool {
        self.matches_context(request, set) && self.matches_findings(request.findings)
    }

    fn matches_context(&self, request: &PolicyRequest<'_>, set: &PolicySet) -> bool {
        matches_optional(
            &self.environment,
            set.environment.as_deref().or(request.environment),
        ) && matches_optional(&self.destination_provider, Some(request.provider))
            && matches_optional(&self.model, request.model)
            && matches_optional(&self.app, Some(request.app))
            && matches_optional(&self.mode, Some(request.mode))
            && matches_optional(&self.content_type, request.content_type)
            && matches_any_optional(&self.user_group, request.user_groups)
    }

    fn matches_findings(&self, findings: &[Finding]) -> bool {
        let has_finding_condition = self.finding_type.is_some()
            || self.finding_subtype.is_some()
            || self.severity.is_some();
        if !has_finding_condition {
            return true;
        }

        findings.iter().any(|finding| {
            matches_optional(
                &self.finding_type,
                Some(finding_type_label(&finding.finding_type)),
            ) && matches_optional(&self.finding_subtype, Some(finding.subtype.as_str()))
                && matches_optional(&self.severity, Some(severity_label(&finding.severity)))
        })
    }
}

fn threshold_action(request: &PolicyRequest<'_>) -> PolicyAction {
    if request.risk_score >= request.block_threshold {
        PolicyAction::Sanitize
    } else if request.risk_score >= request.allow_threshold || request.sanitized_changed {
        PolicyAction::Sanitize
    } else {
        PolicyAction::Allow
    }
}

fn matches_optional(expected: &Option<Vec<String>>, actual: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(actual) = actual else {
        return false;
    };
    expected.iter().any(|value| wildcard_match(value, actual))
}

fn matches_any_optional(expected: &Option<Vec<String>>, actual: &[&str]) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    actual.iter().any(|candidate| {
        expected
            .iter()
            .any(|expected| wildcard_match(expected, candidate))
    })
}

fn wildcard_match(expected: &str, actual: &str) -> bool {
    let expected = expected.trim().to_ascii_lowercase();
    let actual = actual.trim().to_ascii_lowercase();
    expected == "*"
        || expected == actual
        || expected.ends_with('*') && actual.starts_with(&expected[..expected.len() - 1])
}

fn finding_type_label(finding_type: &FindingType) -> &'static str {
    match finding_type {
        FindingType::Secret => "secret",
        FindingType::Pii => "pii",
        FindingType::SourceCode => "source_code",
        FindingType::InternalInfra => "internal_infra",
        FindingType::Document => "document",
        FindingType::PromptInjection => "prompt_injection",
    }
}

fn severity_label(severity: &Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn enabled_by_default() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{Finding, FindingType, Severity};

    fn finding(finding_type: FindingType, subtype: &str, severity: Severity) -> Finding {
        Finding::new(
            finding_type,
            subtype,
            severity,
            0,
            4,
            "test",
            "__GWV1_TEST_0001_ABCD__",
            0.9,
        )
    }

    fn request<'a>(findings: &'a [Finding]) -> PolicyRequest<'a> {
        PolicyRequest {
            findings,
            risk_score: 90,
            allow_threshold: 20,
            block_threshold: 90,
            provider: "anthropic",
            model: Some("claude-opus-4-7"),
            app: "claude_code",
            mode: "enforce",
            environment: Some("production"),
            user_groups: &["engineering"],
            content_type: Some("source_code"),
            sanitized_changed: true,
        }
    }

    #[test]
    fn default_policy_sanitizes_secrets() {
        let findings = vec![finding(FindingType::Secret, "github_token", Severity::High)];
        let outcome = PolicyEngine::default().evaluate(request(&findings));
        assert_eq!(outcome.decision, PolicyDecision::Sanitize);
        assert_eq!(outcome.action, PolicyAction::Sanitize);
        assert_eq!(
            outcome.rule_id.as_deref(),
            Some("sanitize-sensitive-findings")
        );
    }

    #[test]
    fn default_policy_blocks_critical_prompt_injection() {
        let findings = vec![finding(
            FindingType::PromptInjection,
            "bypass_security_policy",
            Severity::Critical,
        )];
        let outcome = PolicyEngine::default().evaluate(request(&findings));
        assert_eq!(outcome.decision, PolicyDecision::Block);
        assert_eq!(
            outcome.rule_id.as_deref(),
            Some("block-critical-prompt-injection")
        );
    }

    #[test]
    fn provider_condition_must_match() {
        let engine = PolicyEngine {
            set: PolicySet {
                policy_id: "test".to_string(),
                policy_version: "1".to_string(),
                environment: None,
                default_action: Some(PolicyAction::Allow),
                rules: vec![PolicyRule {
                    id: "openai-only".to_string(),
                    name: "OpenAI only".to_string(),
                    enabled: true,
                    priority: 1,
                    when: PolicyCondition {
                        destination_provider: Some(vec!["openai".to_string()]),
                        ..PolicyCondition::default()
                    },
                    action: PolicyAction::Block,
                    reason: None,
                    disable_rehydration: false,
                }],
            },
        };
        let findings = vec![finding(FindingType::Secret, "api_key", Severity::High)];
        let outcome = engine.evaluate(request(&findings));
        assert_eq!(outcome.action, PolicyAction::Allow);
    }

    #[test]
    fn group_condition_matches_any_user_group() {
        let engine = PolicyEngine {
            set: PolicySet {
                policy_id: "test".to_string(),
                policy_version: "1".to_string(),
                environment: None,
                default_action: Some(PolicyAction::Allow),
                rules: vec![PolicyRule {
                    id: "contractors-shadow".to_string(),
                    name: "Contractors shadow".to_string(),
                    enabled: true,
                    priority: 10,
                    when: PolicyCondition {
                        user_group: Some(vec!["engineering".to_string()]),
                        ..PolicyCondition::default()
                    },
                    action: PolicyAction::Shadow,
                    reason: None,
                    disable_rehydration: false,
                }],
            },
        };
        let findings = vec![];
        let outcome = engine.evaluate(request(&findings));
        assert_eq!(outcome.action, PolicyAction::Shadow);
        assert!(outcome.effective_shadow);
    }

    #[test]
    fn disable_rehydration_action_sets_flag() {
        let engine = PolicyEngine {
            set: PolicySet {
                policy_id: "test".to_string(),
                policy_version: "1".to_string(),
                environment: None,
                default_action: Some(PolicyAction::DisableRehydration),
                rules: vec![],
            },
        };
        let findings = vec![finding(FindingType::Secret, "api_key", Severity::High)];
        let outcome = engine.evaluate(request(&findings));
        assert!(outcome.disable_rehydration);
        assert_eq!(outcome.decision, PolicyDecision::Sanitize);
    }
}
