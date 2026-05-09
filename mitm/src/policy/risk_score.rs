use crate::scanner::{Finding, FindingType, Severity};

pub fn score(findings: &[Finding]) -> i32 {
    let mut total = 0;
    for finding in findings {
        if is_nested_in_richer_finding(finding, findings)
            || is_generic_overlap_with_specific_secret(finding, findings)
        {
            continue;
        }
        total += match (&finding.finding_type, finding.subtype.as_str()) {
            (FindingType::Secret, "private_key") => 85,
            (FindingType::Secret, "database_url" | "redis_url") => 60,
            (FindingType::Secret, _) => 40,
            (FindingType::Pii, "passport") => 60,
            (FindingType::Pii, "pinfl" | "uzcard_humo" | "iban") => 45,
            (FindingType::Pii, _) => 20,
            (FindingType::InternalInfra, "internal_ip") => 15,
            (FindingType::InternalInfra, _) => 20,
            (FindingType::SourceCode, _) => 5,
            (FindingType::PromptInjection, _) => 40,
            (FindingType::Document, "financial_document") => 70,
            (FindingType::Document, _) => 10,
        };
        if finding.severity == Severity::Critical && finding.subtype != "private_key" {
            total += 20;
        }
    }
    total.min(100)
}

fn is_generic_overlap_with_specific_secret(finding: &Finding, findings: &[Finding]) -> bool {
    finding.finding_type == FindingType::Secret
        && finding.subtype == "generic_secret"
        && findings.iter().any(|other| {
            other.finding_type == FindingType::Secret
                && other.subtype != "generic_secret"
                && finding.start < other.end
                && finding.end > other.start
        })
}

fn is_nested_in_richer_finding(finding: &Finding, findings: &[Finding]) -> bool {
    findings.iter().any(|other| {
        other.start <= finding.start
            && other.end >= finding.end
            && (other.start != finding.start || other.end != finding.end)
            && matches!(
                (&other.finding_type, other.subtype.as_str()),
                (FindingType::Secret, "database_url" | "redis_url")
                    | (FindingType::Document, "financial_document")
            )
    })
}
