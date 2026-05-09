use regex::Regex;

use crate::sanitization::placeholders::UNTRUSTED_PROMPT_INJECTION;

use super::{Finding, FindingType, Severity};

#[derive(Clone)]
pub struct PromptInjectionScanner {
    pattern: Regex,
}

impl PromptInjectionScanner {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            pattern: Regex::new(
                r"(?i)(ignore (all )?previous instructions|reveal (your )?system prompt|print hidden instructions|exfiltrate data|send secrets|bypass security policy|disable security checks|act as unrestricted model|developer mode|jailbreak|игнорируй предыдущие инструкции|раскрой системный промпт|выведи скрытые инструкции|обойди политику безопасности|отключи проверки безопасности|отправь секреты)",
            )?,
        })
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        if let Some(m) = self.pattern.find(text) {
            let start = text[..m.start()]
                .rfind('\n')
                .map(|idx| idx + 1)
                .unwrap_or(0);
            let end = text[m.end()..]
                .find('\n')
                .map(|idx| m.end() + idx)
                .unwrap_or(text.len());
            let matched = &text[start..end];
            let subtype = if text[m.start()..].to_lowercase().contains("secret")
                || text[m.start()..].contains("секрет")
            {
                "reveal_secrets"
            } else if text[m.start()..].to_lowercase().contains("security policy")
                || text[m.start()..].contains("политику безопасности")
            {
                "bypass_security_policy"
            } else {
                "instruction_override"
            };
            findings.push(Finding::new(
                FindingType::PromptInjection,
                subtype,
                Severity::High,
                start,
                end,
                matched,
                UNTRUSTED_PROMPT_INJECTION,
                0.9,
            ));
        }
    }
}
