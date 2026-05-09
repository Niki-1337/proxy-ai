use regex::Regex;

use super::{Finding, FindingType, Severity};

#[derive(Clone)]
pub struct SourceCodeScanner {
    code_pattern: Regex,
}

impl SourceCodeScanner {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            code_pattern: Regex::new(
                r"(?m)\b(fn|function|class|struct|impl|package\.json|Cargo\.toml|Dockerfile|apiVersion:|CREATE TABLE|ALTER TABLE)\b",
            )?,
        })
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        let matches = self.code_pattern.find_iter(text).count();
        if matches >= 2 || (matches == 1 && text.len() > 500) {
            findings.push(Finding::new(
                FindingType::SourceCode,
                "code_fragment",
                Severity::Low,
                0,
                text.len().min(120),
                text.chars().take(120).collect::<String>().as_str(),
                "[SOURCE_CODE]",
                0.65,
            ));
        }
    }
}
