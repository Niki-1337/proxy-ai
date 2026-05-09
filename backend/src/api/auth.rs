use axum::http::HeaderMap;

use crate::{error::AppError, state::AppState};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdminRole {
    Viewer,
    Auditor,
    SecurityAdmin,
}

impl AdminRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Auditor => "auditor",
            Self::SecurityAdmin => "security-admin",
        }
    }

    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "security-admin" | "security_admin" | "admin" => Self::SecurityAdmin,
            "auditor" | "audit" => Self::Auditor,
            _ => Self::Viewer,
        }
    }
}

pub fn require_admin_role(
    state: &AppState,
    headers: &HeaderMap,
    required: AdminRole,
) -> Result<AdminRole, AppError> {
    let role = authenticated_role(state, headers)?;
    if role >= required {
        Ok(role)
    } else {
        Err(AppError::Forbidden(format!(
            "admin role `{}` is required",
            required.as_str()
        )))
    }
}

fn authenticated_role(state: &AppState, headers: &HeaderMap) -> Result<AdminRole, AppError> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| headers.get("x-admin-token").and_then(|h| h.to_str().ok()));

    if !state.config.admin_role_tokens.is_empty() {
        let Some(token) = token else {
            return Err(AppError::Unauthorized);
        };
        let Some((role, _)) = state
            .config
            .admin_role_tokens
            .iter()
            .find(|(_, expected)| expected == token)
        else {
            return Err(AppError::Unauthorized);
        };
        return Ok(AdminRole::parse(role));
    }

    if let Some(expected) = state.config.admin_auth_token.as_deref() {
        if token != Some(expected) {
            return Err(AppError::Unauthorized);
        }
    }

    let role = headers
        .get("x-admin-role")
        .and_then(|h| h.to_str().ok())
        .map(AdminRole::parse)
        .unwrap_or_else(|| AdminRole::parse(&state.config.admin_default_role));
    Ok(role)
}
