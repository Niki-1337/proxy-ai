use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::error::AppError;

#[derive(Clone, Debug, Default)]
pub struct RequestIdentity {
    pub actor_id: Option<String>,
    pub actor_email: Option<String>,
    pub groups: Vec<String>,
    pub app: Option<String>,
    pub source: Option<String>,
    pub source_host: Option<String>,
    pub service_account_id: Option<String>,
    pub identity_source: String,
}

impl RequestIdentity {
    pub fn from_trusted_headers(headers: &HeaderMap, default_app: &str) -> Self {
        Self {
            actor_id: header_value(headers, "x-ai-gateway-actor-id"),
            actor_email: header_value(headers, "x-ai-gateway-actor-email"),
            groups: header_value(headers, "x-ai-gateway-groups")
                .map(|value| split_groups(&value))
                .unwrap_or_default(),
            app: header_value(headers, "x-ai-gateway-app")
                .or_else(|| Some(default_app.to_string())),
            source: header_value(headers, "x-ai-gateway-source"),
            source_host: header_value(headers, "x-ai-gateway-source-host"),
            service_account_id: header_value(headers, "x-ai-gateway-service-account-id"),
            identity_source: "trusted_headers".to_string(),
        }
    }

    pub fn from_simulator_input(
        headers: &HeaderMap,
        default_app: &str,
        actor_id: Option<String>,
        actor_email: Option<String>,
        groups: Vec<String>,
        service_account_id: Option<String>,
        app: Option<String>,
    ) -> Self {
        let mut identity = Self::from_trusted_headers(headers, default_app);
        identity.actor_id = actor_id.or(identity.actor_id);
        identity.actor_email = actor_email.or(identity.actor_email);
        if !groups.is_empty() {
            identity.groups = groups;
        }
        identity.service_account_id = service_account_id.or(identity.service_account_id);
        identity.app = app.or(identity.app);
        identity.identity_source = "simulator".to_string();
        identity
    }

    pub fn group_refs(&self) -> Vec<&str> {
        self.groups.iter().map(String::as_str).collect()
    }

    pub fn actor_label(&self) -> Option<&str> {
        self.actor_id
            .as_deref()
            .or(self.actor_email.as_deref())
            .or(self.service_account_id.as_deref())
    }

    pub fn app_label<'a>(&'a self, fallback: &'a str) -> &'a str {
        self.app.as_deref().unwrap_or(fallback)
    }
}

#[derive(Clone, Debug, Default)]
pub struct IdentityResolver;

impl IdentityResolver {
    pub fn new() -> Self {
        Self
    }

    pub async fn resolve(
        &self,
        headers: &HeaderMap,
        default_app: &str,
    ) -> Result<RequestIdentity, AppError> {
        Ok(RequestIdentity::from_trusted_headers(headers, default_app))
    }

    pub async fn health_summary(&self) -> Value {
        json!({
            "mode": "trusted_headers",
            "external_identity_configured": false,
            "jwks_status": "not_available_in_community",
            "identity_source": "trusted_headers",
        })
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn split_groups(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}
