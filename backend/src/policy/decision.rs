use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::scanner::Finding;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    Sanitize,
    Block,
}

impl std::fmt::Display for PolicyDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allow => write!(f, "allow"),
            Self::Sanitize => write!(f, "sanitize"),
            Self::Block => write!(f, "block"),
        }
    }
}

pub fn block_response(risk_score: i32, findings: &[Finding]) -> serde_json::Value {
    json!({
        "error": {
            "type": "ai_gateway_policy_block",
            "message": "Request blocked because it contains data that cannot be safely sanitized",
            "risk_score": risk_score,
            "findings": findings.iter().map(|f| json!({
                "type": f.finding_type.clone(),
                "subtype": f.subtype,
                "severity": f.severity.clone(),
            })).collect::<Vec<_>>()
        }
    })
}
