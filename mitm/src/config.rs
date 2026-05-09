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
    pub policy_allow_threshold: i32,
    pub policy_block_threshold: i32,
    pub scanner_features: ScannerFeatures,
    pub local_classifier: LocalClassifierConfig,
    pub audit_store_sensitive_values: bool,
    pub shadow_mode: bool,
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
            policy_allow_threshold: get("POLICY_ALLOW_THRESHOLD", "20")
                .parse()
                .context("POLICY_ALLOW_THRESHOLD must be i32")?,
            policy_block_threshold: get("POLICY_BLOCK_THRESHOLD", "90")
                .parse()
                .context("POLICY_BLOCK_THRESHOLD must be i32")?,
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
            log_level: env::var("RUST_LOG").unwrap_or_else(|_| get("LOG_LEVEL", "info")),
        })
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
