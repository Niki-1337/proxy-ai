pub mod ast;
pub mod context;
pub mod documents;
pub mod engine;
pub mod entropy;
pub mod infra;
pub mod pii;
pub mod policy_graph;
pub mod prompt_injection;
pub mod secrets;
pub mod source_code;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingType {
    Secret,
    Pii,
    SourceCode,
    InternalInfra,
    Document,
    PromptInjection,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub finding_type: FindingType,
    pub subtype: String,
    pub severity: Severity,
    pub start: usize,
    pub end: usize,
    pub matched_text: String,
    pub replacement: String,
    pub confidence: f32,
}

impl Finding {
    pub fn new(
        finding_type: FindingType,
        subtype: &str,
        severity: Severity,
        start: usize,
        end: usize,
        matched_text: &str,
        replacement: &str,
        confidence: f32,
    ) -> Self {
        Self {
            finding_type,
            subtype: subtype.to_string(),
            severity,
            start,
            end,
            matched_text: matched_text.to_string(),
            replacement: replacement.to_string(),
            confidence,
        }
    }
}
