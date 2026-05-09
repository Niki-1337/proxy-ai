use regex::Regex;

use super::{Finding, FindingType, Severity};

#[derive(Clone)]
pub struct DocumentScanner {
    marker: Regex,
    financial: Regex,
    contract_number: Regex,
    bank_account: Regex,
    company: Regex,
}

impl DocumentScanner {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            marker: Regex::new(
                r"(?i)(договор\s*№|стороны договора|паспортные данные|подпись|печать|invoice|contract|agreement|NDA|акт|счет)",
            )?,
            financial: Regex::new(
                r"(?i)(расчетн(ый|ого)\s+счет|МФО|банковск|account\s+number|\b\d{20}\b)",
            )?,
            contract_number: Regex::new(r"(?i)договор\s*№\s*\d+")?,
            bank_account: Regex::new(r"\b\d{20}\b")?,
            company: Regex::new(r"(?i)\b(?:ООО|АО|ЗАО|ИП)\s+[A-Za-zА-Яа-я0-9 _.-]+")?,
        })
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        for m in self.contract_number.find_iter(text) {
            findings.push(Finding::new(
                FindingType::Document,
                "contract_number",
                Severity::Medium,
                m.start(),
                m.end(),
                m.as_str(),
                "Договор [CONTRACT_NUMBER]",
                0.85,
            ));
        }
        for m in self.bank_account.find_iter(text) {
            findings.push(Finding::new(
                FindingType::Document,
                "bank_account",
                Severity::High,
                m.start(),
                m.end(),
                m.as_str(),
                "[BANK_ACCOUNT]",
                0.9,
            ));
        }
        for m in self.company.find_iter(text) {
            findings.push(Finding::new(
                FindingType::Document,
                "company_name",
                Severity::Medium,
                m.start(),
                m.end(),
                m.as_str().trim_end_matches(','),
                "[COMPANY_NAME]",
                0.75,
            ));
        }

        if let Some(m) = self.marker.find(text) {
            let severity = if self.financial.is_match(text) {
                Severity::High
            } else {
                Severity::Medium
            };
            let subtype = if severity == Severity::High {
                "financial_document"
            } else {
                "document_content"
            };
            findings.push(Finding::new(
                FindingType::Document,
                subtype,
                severity,
                m.start(),
                m.end(),
                m.as_str(),
                "[DOCUMENT_MARKER]",
                0.75,
            ));
        }
    }
}
