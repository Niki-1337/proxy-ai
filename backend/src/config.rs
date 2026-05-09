use std::env;

use anyhow::{Context, Result};

use crate::{classifier::local_llm::LocalClassifierConfig, scanner::engine::ScannerFeatures};

#[derive(Clone)]
pub struct Config {
    pub app_host: String,
    pub app_port: u16,
    pub database_url: String,
    pub anthropic_api_key: String,
    pub anthropic_api_base: String,
    pub openai_api_key: String,
    pub openai_api_base: String,
    pub gateway_auth_token: String,
    pub admin_auth_token: Option<String>,
    pub admin_default_role: String,
    pub admin_role_tokens: Vec<(String, String)>,
    pub policy_file: Option<String>,
    pub policy_environment: Option<String>,
    pub policy_allow_threshold: i32,
    pub policy_block_threshold: i32,
    pub provider_allowlist: Vec<String>,
    pub model_allowlist: Vec<String>,
    pub scanner_features: ScannerFeatures,
    pub local_classifier: LocalClassifierConfig,
    pub audit_store_sensitive_values: bool,
    pub shadow_mode: bool,
    pub retention_raw_preview_hours: i32,
    pub retention_response_preview_days: i32,
    pub retention_sanitized_preview_days: i32,
    pub retention_purge_batch_size: i64,
    pub log_level: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            app_host: get("APP_HOST", "0.0.0.0"),
            app_port: get("APP_PORT", "3000")
                .parse()
                .context("APP_PORT must be u16")?,
            database_url: required("DATABASE_URL")?,
            anthropic_api_key: get("ANTHROPIC_API_KEY", ""),
            anthropic_api_base: get("ANTHROPIC_API_BASE", "https://api.anthropic.com"),
            openai_api_key: get("OPENAI_API_KEY", ""),
            openai_api_base: get("OPENAI_API_BASE", "https://api.openai.com"),
            gateway_auth_token: required("GATEWAY_AUTH_TOKEN")?,
            admin_auth_token: env::var("ADMIN_AUTH_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            admin_default_role: get("ADMIN_DEFAULT_ROLE", "security-admin"),
            admin_role_tokens: get_role_tokens("ADMIN_ROLE_TOKENS"),
            policy_file: env::var("POLICY_FILE")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            policy_environment: env::var("POLICY_ENVIRONMENT")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            policy_allow_threshold: get("POLICY_ALLOW_THRESHOLD", "20")
                .parse()
                .context("POLICY_ALLOW_THRESHOLD must be i32")?,
            policy_block_threshold: get("POLICY_BLOCK_THRESHOLD", "90")
                .parse()
                .context("POLICY_BLOCK_THRESHOLD must be i32")?,
            provider_allowlist: get_list("PROVIDER_ALLOWLIST", "anthropic,openai"),
            model_allowlist: get_list("MODEL_ALLOWLIST", "*"),
            scanner_features: ScannerFeatures {
                secrets: get_bool("SCANNER_ENABLE_SECRETS", true)?,
                pii: get_bool("SCANNER_ENABLE_PII", true)?,
                infra: get_bool("SCANNER_ENABLE_INFRA", true)?,
                prompt_injection: get_bool("SCANNER_ENABLE_PROMPT_INJECTION", true)?,
                source_code: get_bool("SCANNER_ENABLE_SOURCE_CODE", true)?,
                ast: get_bool("SCANNER_ENABLE_AST", true)?,
                documents: get_bool("SCANNER_ENABLE_DOCUMENTS", true)?,
            },
            local_classifier: LocalClassifierConfig {
                enabled: get_bool("LOCAL_CLASSIFIER_ENABLED", false)?,
                url: get(
                    "LOCAL_CLASSIFIER_URL",
                    "http://127.0.0.1:8088/v1/chat/completions",
                ),
                model: get("LOCAL_CLASSIFIER_MODEL", "qwen2.5-0.5b-instruct-q4_k_m"),
                timeout_ms: get("LOCAL_CLASSIFIER_TIMEOUT_MS", "500")
                    .parse()
                    .context("LOCAL_CLASSIFIER_TIMEOUT_MS must be u64")?,
                max_chars: get("LOCAL_CLASSIFIER_MAX_CHARS", "2000")
                    .parse()
                    .context("LOCAL_CLASSIFIER_MAX_CHARS must be usize")?,
                only_on_uncertain: get_bool("LOCAL_CLASSIFIER_ONLY_ON_UNCERTAIN", true)?,
                adjudicate_replacements: get_bool(
                    "LOCAL_CLASSIFIER_ADJUDICATE_REPLACEMENTS",
                    false,
                )?,
            },
            audit_store_sensitive_values: get_bool("AUDIT_STORE_SENSITIVE_VALUES", false)?,
            shadow_mode: get_bool("GATEWAY_SHADOW_MODE", false)?,
            retention_raw_preview_hours: get("RETENTION_RAW_PREVIEW_HOURS", "24")
                .parse()
                .context("RETENTION_RAW_PREVIEW_HOURS must be i32")?,
            retention_response_preview_days: get("RETENTION_RESPONSE_PREVIEW_DAYS", "30")
                .parse()
                .context(
                "RETENTION_RESPONSE_PREVIEW_DAYS must be i32",
            )?,
            retention_sanitized_preview_days: get("RETENTION_SANITIZED_PREVIEW_DAYS", "90")
                .parse()
                .context("RETENTION_SANITIZED_PREVIEW_DAYS must be i32")?,
            retention_purge_batch_size: get("RETENTION_PURGE_BATCH_SIZE", "500")
                .parse()
                .context("RETENTION_PURGE_BATCH_SIZE must be i64")?,
            log_level: env::var("RUST_LOG").unwrap_or_else(|_| get("LOG_LEVEL", "info")),
        })
    }

    pub fn retention_policy(&self) -> crate::audit::repository::RetentionPolicy {
        crate::audit::repository::RetentionPolicy {
            raw_preview_hours: self.retention_raw_preview_hours.max(1),
            response_preview_days: self.retention_response_preview_days.max(1),
            sanitized_preview_days: self.retention_sanitized_preview_days.max(1),
            batch_size: self.retention_purge_batch_size.clamp(1, 10_000),
        }
    }

    pub fn provider_allowed(&self, provider: &str) -> bool {
        matches_any(&self.provider_allowlist, provider)
    }

    pub fn model_allowed(&self, model: Option<&str>) -> bool {
        match model {
            Some(value) => matches_any(&self.model_allowlist, value),
            None => true,
        }
    }
}

fn get(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn required(key: &str) -> Result<String> {
    let value = env::var(key)
        .with_context(|| format!("{key} is required and has no community runtime default"))?;
    let value = value.trim().to_string();
    if value.is_empty() {
        anyhow::bail!("{key} is required and cannot be empty");
    }
    Ok(value)
}

fn get_bool(key: &str, default: bool) -> Result<bool> {
    let value = env::var(key).unwrap_or_else(|_| default.to_string());
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Ok(true),
        "0" | "false" | "no" | "off" | "disabled" => Ok(false),
        _ => anyhow::bail!("{key} must be a boolean"),
    }
}

fn get_list(key: &str, default: &str) -> Vec<String> {
    get(key, default)
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase())
        .collect()
}

fn matches_any(patterns: &[String], value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    patterns
        .iter()
        .any(|pattern| wildcard_match(pattern, &value))
}

fn get_role_tokens(key: &str) -> Vec<(String, String)> {
    env::var(key)
        .unwrap_or_default()
        .split(',')
        .filter_map(|entry| {
            let (role, token) = entry.split_once('=')?;
            let role = role.trim();
            let token = token.trim();
            if role.is_empty() || token.is_empty() {
                None
            } else {
                Some((role.to_ascii_lowercase(), token.to_string()))
            }
        })
        .collect()
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(inner) = pattern.strip_prefix('*').and_then(|s| s.strip_suffix('*')) {
        return value.contains(inner);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}
