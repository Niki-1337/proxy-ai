use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{audit::event::AuditEventInput, sanitization::sanitizer::request_hash};

#[derive(Clone, Copy, Debug)]
pub struct RetentionPolicy {
    pub raw_preview_hours: i32,
    pub response_preview_days: i32,
    pub sanitized_preview_days: i32,
    pub batch_size: i64,
}

#[derive(Clone)]
pub struct AuditRepository {
    pool: PgPool,
}

impl AuditRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn insert_event(&self, input: &AuditEventInput<'_>) -> Result<Uuid, sqlx::Error> {
        let id = Uuid::new_v4();
        let created_at = Utc::now();
        let preview = input.sanitized_preview.clone().unwrap_or_default();
        let raw_request_preview = input
            .raw_request_preview
            .clone()
            .filter(|_| input.store_sensitive_values);
        let hash = request_hash(&preview);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(7100505003)")
            .execute(&mut *tx)
            .await?;
        let previous_event_hash = sqlx::query_scalar::<_, Option<String>>(
            r#"
            SELECT event_hash
            FROM audit_events
            WHERE event_hash IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let finding_hashes = input
            .findings
            .iter()
            .map(|finding| finding.matched_text_hash())
            .collect::<Vec<_>>();
        let event_hash = audit_event_hash(AuditEventHashInput {
            id,
            created_at,
            client_type: input.client_type,
            provider: input.provider,
            model: input.model,
            actor_id: input.actor_id,
            actor_email: input.actor_email,
            actor_groups: &input.actor_groups,
            app: input.app,
            identity_source: input.identity_source,
            decision: input.policy.decision.to_string(),
            risk_score: input.risk_score,
            findings_count: input.findings.len() as i32,
            request_hash: &hash,
            policy_id: &input.policy.policy_id,
            policy_version: &input.policy.policy_version,
            policy_rule_id: input.policy.rule_id.as_deref(),
            policy_action: input.policy.action.to_string(),
            decision_reason: &input.policy.reason,
            previous_event_hash: previous_event_hash.as_deref(),
            finding_hashes: &finding_hashes,
        });

        sqlx::query(
            r#"
            INSERT INTO audit_events (
                id, created_at, client_type, provider, model, user_identifier, project_path,
                decision, risk_score, findings_count, sanitized_preview, raw_request_preview,
                outbound_validation_status, outbound_validation_warnings,
                mutation_score, mutation_warnings, request_hash,
                policy_id, policy_version, policy_rule_id, policy_rule_name,
                policy_action, decision_reason, disable_rehydration,
                actor_id, actor_email, actor_groups, app, source, source_host, service_account_id,
                identity_source,
                previous_event_hash, event_hash
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24,
                $25, $26, $27, $28, $29, $30, $31, $32, $33, $34
            )
            "#,
        )
        .bind(id)
        .bind(created_at)
        .bind(input.client_type)
        .bind(input.provider)
        .bind(input.model)
        .bind(input.user_identifier)
        .bind(input.project_path)
        .bind(input.policy.decision.to_string())
        .bind(input.risk_score)
        .bind(input.findings.len() as i32)
        .bind(preview)
        .bind(raw_request_preview)
        .bind(input.outbound_validation_status)
        .bind(input.outbound_validation_warnings)
        .bind(input.mutation_score.clone())
        .bind(input.mutation_warnings)
        .bind(hash)
        .bind(&input.policy.policy_id)
        .bind(&input.policy.policy_version)
        .bind(&input.policy.rule_id)
        .bind(&input.policy.rule_name)
        .bind(input.policy.action.to_string())
        .bind(&input.policy.reason)
        .bind(input.policy.disable_rehydration)
        .bind(input.actor_id)
        .bind(input.actor_email)
        .bind(input.actor_groups.clone())
        .bind(input.app)
        .bind(input.source)
        .bind(input.source_host)
        .bind(input.service_account_id)
        .bind(input.identity_source)
        .bind(&previous_event_hash)
        .bind(&event_hash)
        .execute(&mut *tx)
        .await?;

        for (finding, matched_text_hash) in input.findings.iter().zip(finding_hashes.iter()) {
            sqlx::query(
                r#"
                INSERT INTO audit_findings (
                    id, event_id, finding_type, subtype, severity, replacement, confidence,
                    matched_text, matched_text_hash
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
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
            .bind(matched_text_hash)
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
                e.policy_id,
                e.policy_version,
                e.policy_rule_id,
                e.policy_rule_name,
                e.policy_action,
                e.decision_reason,
                e.disable_rehydration,
                e.actor_id,
                e.actor_email,
                e.actor_groups,
                e.app,
                e.source,
                e.source_host,
                e.service_account_id,
                e.identity_source,
                e.previous_event_hash,
                e.event_hash,
                COALESCE(
                    jsonb_agg(
                        jsonb_build_object(
                            'finding_type', f.finding_type,
                            'subtype', f.subtype,
                            'severity', f.severity,
                            'replacement', f.replacement,
                            'confidence', f.confidence,
                            'matched_text', f.matched_text,
                            'matched_text_hash', f.matched_text_hash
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
                        "policy_id": row.get::<Option<String>, _>("policy_id"),
                        "policy_version": row.get::<Option<String>, _>("policy_version"),
                        "policy_rule_id": row.get::<Option<String>, _>("policy_rule_id"),
                        "policy_rule_name": row.get::<Option<String>, _>("policy_rule_name"),
                        "policy_action": row.get::<Option<String>, _>("policy_action"),
                        "decision_reason": row.get::<Option<String>, _>("decision_reason"),
                        "disable_rehydration": row.get::<bool, _>("disable_rehydration"),
                        "actor_id": row.get::<Option<String>, _>("actor_id"),
                        "actor_email": row.get::<Option<String>, _>("actor_email"),
                        "actor_groups": row.get::<Vec<String>, _>("actor_groups"),
                        "app": row.get::<Option<String>, _>("app"),
                        "source": row.get::<Option<String>, _>("source"),
                        "source_host": row.get::<Option<String>, _>("source_host"),
                        "service_account_id": row.get::<Option<String>, _>("service_account_id"),
                        "identity_source": row.get::<Option<String>, _>("identity_source"),
                        "previous_event_hash": row.get::<Option<String>, _>("previous_event_hash"),
                        "event_hash": row.get::<Option<String>, _>("event_hash"),
                        "findings": row.get::<Value, _>("findings"),
                    })
                })
                .collect(),
        ))
    }

    pub async fn self_check_summary(&self) -> Result<Value, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT
                COUNT(*)::bigint AS total_events,
                COUNT(*) FILTER (WHERE raw_request_preview IS NOT NULL)::bigint AS raw_request_previews,
                COUNT(*) FILTER (WHERE response_preview IS NOT NULL)::bigint AS ai_response_previews,
                COUNT(*) FILTER (WHERE rehydrated_response_preview IS NOT NULL)::bigint AS delivered_response_previews,
                COALESCE(SUM(unrestored_placeholders_count), 0)::bigint AS unrestored_placeholders,
                COALESCE(SUM(mutation_warnings), 0)::bigint AS mutation_warnings,
                COUNT(*) FILTER (WHERE event_hash IS NULL)::bigint AS events_missing_hash,
                COUNT(*) FILTER (WHERE event_hash IS NOT NULL)::bigint AS events_with_hash
            FROM audit_events
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        let findings = sqlx::query(
            r#"
            SELECT
                COUNT(*)::bigint AS total_findings,
                COUNT(*) FILTER (WHERE matched_text IS NOT NULL)::bigint AS stored_sensitive_matches
            FROM audit_findings
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(json!({
            "total_events": row.get::<i64, _>("total_events"),
            "raw_request_previews": row.get::<i64, _>("raw_request_previews"),
            "ai_response_previews": row.get::<i64, _>("ai_response_previews"),
            "delivered_response_previews": row.get::<i64, _>("delivered_response_previews"),
            "unrestored_placeholders": row.get::<i64, _>("unrestored_placeholders"),
            "mutation_warnings": row.get::<i64, _>("mutation_warnings"),
            "events_missing_hash": row.get::<i64, _>("events_missing_hash"),
            "events_with_hash": row.get::<i64, _>("events_with_hash"),
            "total_findings": findings.get::<i64, _>("total_findings"),
            "stored_sensitive_matches": findings.get::<i64, _>("stored_sensitive_matches"),
        }))
    }

    pub async fn purge_expired_previews(
        &self,
        policy: RetentionPolicy,
    ) -> Result<Value, sqlx::Error> {
        let mut tx = self.pool.begin().await?;

        let raw_request_previews = purge_column(
            &mut tx,
            "raw_request_preview",
            policy.raw_preview_hours,
            "hours",
            policy.batch_size,
        )
        .await?;
        let response_previews = purge_column(
            &mut tx,
            "response_preview",
            policy.response_preview_days,
            "days",
            policy.batch_size,
        )
        .await?;
        let delivered_response_previews = purge_column(
            &mut tx,
            "rehydrated_response_preview",
            policy.response_preview_days,
            "days",
            policy.batch_size,
        )
        .await?;
        let sanitized_previews = purge_column(
            &mut tx,
            "sanitized_preview",
            policy.sanitized_preview_days,
            "days",
            policy.batch_size,
        )
        .await?;

        tx.commit().await?;

        Ok(json!({
            "purged": {
                "raw_request_previews": raw_request_previews,
                "ai_response_previews": response_previews,
                "delivered_response_previews": delivered_response_previews,
                "sanitized_previews": sanitized_previews,
            },
            "retention_policy": retention_policy_json(policy),
            "hash_chain_preserved": true,
        }))
    }

    pub async fn prometheus_metrics(&self) -> Result<String, sqlx::Error> {
        let summary = self.self_check_summary().await?;
        let mut out = String::new();
        push_gauge(
            &mut out,
            "ai_gateway_audit_events_total",
            "Total audit events stored by the gateway.",
            metric_i64(&summary, "total_events"),
        );
        push_gauge(
            &mut out,
            "ai_gateway_audit_events_with_hash_total",
            "Audit events covered by tamper-evident hash chain.",
            metric_i64(&summary, "events_with_hash"),
        );
        push_gauge(
            &mut out,
            "ai_gateway_audit_events_missing_hash_total",
            "Audit events not covered by tamper-evident hash chain.",
            metric_i64(&summary, "events_missing_hash"),
        );
        push_gauge(
            &mut out,
            "ai_gateway_raw_request_previews_total",
            "Stored raw request previews. Should be zero outside temporary debug/demo mode.",
            metric_i64(&summary, "raw_request_previews"),
        );
        push_gauge(
            &mut out,
            "ai_gateway_unrestored_placeholders_total",
            "Total unrestored placeholders reported after response rehydration.",
            metric_i64(&summary, "unrestored_placeholders"),
        );
        let decisions = sqlx::query(
            r#"
            SELECT decision, COUNT(*)::bigint AS count
            FROM audit_events
            GROUP BY decision
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        out.push_str(
            "# HELP ai_gateway_decisions_total Audit decisions by gateway action.\n# TYPE ai_gateway_decisions_total counter\n",
        );
        for row in decisions {
            out.push_str(&format!(
                "ai_gateway_decisions_total{{decision=\"{}\"}} {}\n",
                prometheus_label(&row.get::<String, _>("decision")),
                row.get::<i64, _>("count")
            ));
        }

        let finding_types = sqlx::query(
            r#"
            SELECT finding_type, severity, COUNT(*)::bigint AS count
            FROM audit_findings
            GROUP BY finding_type, severity
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        out.push_str(
            "# HELP ai_gateway_findings_total Findings detected by type and severity.\n# TYPE ai_gateway_findings_total counter\n",
        );
        for row in finding_types {
            out.push_str(&format!(
                "ai_gateway_findings_total{{finding_type=\"{}\",severity=\"{}\"}} {}\n",
                prometheus_label(&row.get::<String, _>("finding_type")),
                prometheus_label(&row.get::<String, _>("severity")),
                row.get::<i64, _>("count")
            ));
        }

        Ok(out)
    }
}

fn metric_i64(value: &Value, key: &str) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or_default()
}

fn push_gauge(out: &mut String, name: &str, help: &str, value: i64) {
    out.push_str(&format!(
        "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"
    ));
}

fn prometheus_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

async fn purge_column(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    column: &str,
    age: i32,
    unit: &str,
    batch_size: i64,
) -> Result<u64, sqlx::Error> {
    let interval = match unit {
        "hours" => "hours",
        "days" => "days",
        _ => "days",
    };
    let sql = format!(
        r#"
        WITH expired AS (
            SELECT id
            FROM audit_events
            WHERE {column} IS NOT NULL
              AND created_at < now() - ($1::int * interval '1 {interval}')
            ORDER BY created_at
            LIMIT $2
        )
        UPDATE audit_events
        SET {column} = NULL
        WHERE id IN (SELECT id FROM expired)
        "#
    );
    let result = sqlx::query(&sql)
        .bind(age)
        .bind(batch_size)
        .execute(&mut **tx)
        .await?;
    Ok(result.rows_affected())
}

pub fn retention_policy_json(policy: RetentionPolicy) -> Value {
    json!({
        "raw_preview_hours": policy.raw_preview_hours,
        "response_preview_days": policy.response_preview_days,
        "sanitized_preview_days": policy.sanitized_preview_days,
        "purge_batch_size": policy.batch_size,
    })
}

trait FindingLabels {
    fn finding_type_string(&self) -> &'static str;
    fn severity_string(&self) -> &'static str;
    fn matched_text_hash(&self) -> String;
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

    fn matched_text_hash(&self) -> String {
        sha256_hex(self.matched_text.as_bytes())
    }
}

struct AuditEventHashInput<'a> {
    id: Uuid,
    created_at: DateTime<Utc>,
    client_type: &'a str,
    provider: &'a str,
    model: Option<&'a str>,
    actor_id: Option<&'a str>,
    actor_email: Option<&'a str>,
    actor_groups: &'a [String],
    app: Option<&'a str>,
    identity_source: Option<&'a str>,
    decision: String,
    risk_score: i32,
    findings_count: i32,
    request_hash: &'a str,
    policy_id: &'a str,
    policy_version: &'a str,
    policy_rule_id: Option<&'a str>,
    policy_action: String,
    decision_reason: &'a str,
    previous_event_hash: Option<&'a str>,
    finding_hashes: &'a [String],
}

fn audit_event_hash(input: AuditEventHashInput<'_>) -> String {
    let canonical = json!({
        "id": input.id,
        "created_at": input.created_at,
        "client_type": input.client_type,
        "provider": input.provider,
        "model": input.model,
        "actor_id": input.actor_id,
        "actor_email": input.actor_email,
        "actor_groups": input.actor_groups,
        "app": input.app,
        "identity_source": input.identity_source,
        "decision": input.decision,
        "risk_score": input.risk_score,
        "findings_count": input.findings_count,
        "request_hash": input.request_hash,
        "policy_id": input.policy_id,
        "policy_version": input.policy_version,
        "policy_rule_id": input.policy_rule_id,
        "policy_action": input.policy_action,
        "decision_reason": input.decision_reason,
        "previous_event_hash": input.previous_event_hash,
        "finding_hashes": input.finding_hashes,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
