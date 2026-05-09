use crate::{policy::decision::PolicyDecision, scanner::Finding};

pub struct AuditEventInput<'a> {
    pub client_type: &'a str,
    pub provider: &'a str,
    pub model: Option<&'a str>,
    pub user_identifier: Option<&'a str>,
    pub project_path: Option<&'a str>,
    pub decision: &'a PolicyDecision,
    pub risk_score: i32,
    pub findings: &'a [Finding],
    pub sanitized_preview: Option<String>,
    pub raw_request_preview: Option<String>,
    pub outbound_validation_status: Option<&'a str>,
    pub outbound_validation_warnings: Option<i32>,
    pub mutation_score: Option<serde_json::Value>,
    pub mutation_warnings: Option<i32>,
    pub store_sensitive_values: bool,
}
