use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{audit::event::AuditEventInput, sanitization::sanitizer::request_hash};

#[derive(Clone)]
pub struct AuditRepository {
    pool: PgPool,
}

impl AuditRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn insert_event(&self, input: AuditEventInput<'_>) -> Result<Uuid, sqlx::Error> {
        let id = Uuid::new_v4();
        let preview = input.sanitized_preview.unwrap_or_default();
        let raw_request_preview = input
            .raw_request_preview
            .filter(|_| input.store_sensitive_values);
        let hash = request_hash(&preview);
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            r#"
            INSERT INTO audit_events (
                id, client_type, provider, model, user_identifier, project_path,
                decision, risk_score, findings_count, sanitized_preview, raw_request_preview,
                outbound_validation_status, outbound_validation_warnings,
                mutation_score, mutation_warnings, request_hash
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            "#,
        )
        .bind(id)
        .bind(input.client_type)
        .bind(input.provider)
        .bind(input.model)
        .bind(input.user_identifier)
        .bind(input.project_path)
        .bind(input.decision.to_string())
        .bind(input.risk_score)
        .bind(input.findings.len() as i32)
        .bind(preview)
        .bind(raw_request_preview)
        .bind(input.outbound_validation_status)
        .bind(input.outbound_validation_warnings)
        .bind(input.mutation_score)
        .bind(input.mutation_warnings)
        .bind(hash)
        .execute(&mut *tx)
        .await?;

        for finding in input.findings {
            sqlx::query(
                r#"
                INSERT INTO audit_findings (
                    id, event_id, finding_type, subtype, severity, replacement, confidence,
                    matched_text
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(finding.finding_type_string())
            .bind(&finding.subtype)
            .bind(finding.severity_string())
            .bind(&finding.replacement)
            .bind(finding.confidence)
            .bind(
                input
                    .store_sensitive_values
                    .then_some(&finding.matched_text),
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(id)
    }

    pub async fn update_event_response(
        &self,
        event_id: Uuid,
        response_status: i32,
        response_preview: Option<String>,
        rehydrated_response_preview: Option<String>,
        response_rehydration_status: Option<&str>,
        unrestored_placeholders_count: Option<i32>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE audit_events
            SET response_status = $2,
                response_preview = $3,
                rehydrated_response_preview = $4,
                response_rehydration_status = $5,
                unrestored_placeholders_count = $6
            WHERE id = $1
            "#,
        )
        .bind(event_id)
        .bind(response_status)
        .bind(response_preview)
        .bind(rehydrated_response_preview)
        .bind(response_rehydration_status)
        .bind(unrestored_placeholders_count)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn latest_events(&self, limit: i64) -> Result<Value, sqlx::Error> {
        let rows = sqlx::query(
            r#"
            SELECT
                e.id,
                e.created_at,
                e.client_type,
                e.provider,
                e.model,
                e.decision,
                e.risk_score,
                e.findings_count,
                e.sanitized_preview,
                e.raw_request_preview,
                e.outbound_validation_status,
                e.outbound_validation_warnings,
                e.mutation_score,
                e.mutation_warnings,
                e.response_status,
                e.response_preview,
                e.rehydrated_response_preview,
                e.response_rehydration_status,
                e.unrestored_placeholders_count,
                e.request_hash,
                COALESCE(
                    jsonb_agg(
                        jsonb_build_object(
                            'finding_type', f.finding_type,
                            'subtype', f.subtype,
                            'severity', f.severity,
                            'replacement', f.replacement,
                            'confidence', f.confidence,
                            'matched_text', f.matched_text
                        )
                        ORDER BY f.severity DESC, f.finding_type, f.subtype
                    ) FILTER (WHERE f.id IS NOT NULL),
                    '[]'::jsonb
                ) AS findings
            FROM audit_events e
            LEFT JOIN audit_findings f ON f.event_id = e.id
            GROUP BY e.id
            ORDER BY created_at DESC
            LIMIT $1
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(Value::Array(
            rows.into_iter()
                .map(|row| {
                    json!({
                        "id": row.get::<Uuid, _>("id"),
                        "created_at": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "client_type": row.get::<String, _>("client_type"),
                        "provider": row.get::<String, _>("provider"),
                        "model": row.get::<Option<String>, _>("model"),
                        "decision": row.get::<String, _>("decision"),
                        "risk_score": row.get::<i32, _>("risk_score"),
                        "findings_count": row.get::<i32, _>("findings_count"),
                        "sanitized_preview": row.get::<Option<String>, _>("sanitized_preview"),
                        "raw_request_preview": row.get::<Option<String>, _>("raw_request_preview"),
                        "outbound_validation_status": row.get::<Option<String>, _>("outbound_validation_status"),
                        "outbound_validation_warnings": row.get::<Option<i32>, _>("outbound_validation_warnings"),
                        "mutation_score": row.get::<Option<Value>, _>("mutation_score"),
                        "mutation_warnings": row.get::<Option<i32>, _>("mutation_warnings"),
                        "response_status": row.get::<Option<i32>, _>("response_status"),
                        "response_preview": row.get::<Option<String>, _>("response_preview"),
                        "rehydrated_response_preview": row.get::<Option<String>, _>("rehydrated_response_preview"),
                        "response_rehydration_status": row.get::<Option<String>, _>("response_rehydration_status"),
                        "unrestored_placeholders_count": row.get::<Option<i32>, _>("unrestored_placeholders_count"),
                        "request_hash": row.get::<String, _>("request_hash"),
                        "findings": row.get::<Value, _>("findings"),
                    })
                })
                .collect(),
        ))
    }
}

trait FindingLabels {
    fn finding_type_string(&self) -> &'static str;
    fn severity_string(&self) -> &'static str;
}

impl FindingLabels for crate::scanner::Finding {
    fn finding_type_string(&self) -> &'static str {
        match self.finding_type {
            crate::scanner::FindingType::Secret => "secret",
            crate::scanner::FindingType::Pii => "pii",
            crate::scanner::FindingType::SourceCode => "source_code",
            crate::scanner::FindingType::InternalInfra => "internal_infra",
            crate::scanner::FindingType::Document => "document",
            crate::scanner::FindingType::PromptInjection => "prompt_injection",
        }
    }

    fn severity_string(&self) -> &'static str {
        match self.severity {
            crate::scanner::Severity::Low => "low",
            crate::scanner::Severity::Medium => "medium",
            crate::scanner::Severity::High => "high",
            crate::scanner::Severity::Critical => "critical",
        }
    }
}
