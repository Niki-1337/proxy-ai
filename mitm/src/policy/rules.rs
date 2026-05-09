use crate::{policy::decision::PolicyDecision, scanner::Finding};

pub fn decide(
    _findings: &[Finding],
    risk_score: i32,
    allow_threshold: i32,
    block_threshold: i32,
) -> PolicyDecision {
    let _ = block_threshold;

    if risk_score >= allow_threshold {
        PolicyDecision::Sanitize
    } else {
        PolicyDecision::Allow
    }
}
