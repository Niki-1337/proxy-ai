use std::{
    collections::{HashMap, hash_map::Entry},
    fs::Permissions,
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, rand_core::RngCore},
};
use ai_sanitization_gateway::{
    audit::event::AuditEventInput,
    config::Config,
    policy::decision::PolicyDecision,
    sanitization::{
        reversible_map::ReversibleMap,
        sanitizer::{rehydrate_json_strings, sanitize_json_strings_with_replacements},
    },
    scanner::Finding,
    state::AppState,
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_rustls::TlsAcceptor;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

const DEFAULT_REPLACEMENT_TTL_SECONDS: i64 = 24 * 60 * 60;
const LEAF_CERT_VALID_DAYS: i64 = 397;
const GENERATED_CA_VALID_DAYS: i64 = 3650;
const API_SESSION_ID: &str = "api:anthropic";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RehydrationStatus {
    NotNeeded,
    JsonSafe,
    EventStreamSafe,
    PlainText,
    SkippedInvalidJson,
    SkippedInvalidUtf8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MitmFailMode {
    Open,
    Closed,
}

impl MitmFailMode {
    fn from_env() -> Result<Self> {
        let value = std::env::var("MITM_FAIL_MODE").unwrap_or_else(|_| "open".to_string());
        Self::parse(&value)
    }

    fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "open" | "fail_open" | "fail-open" | "pass" | "passthrough" => Ok(Self::Open),
            "closed" | "fail_closed" | "fail-closed" | "block" => Ok(Self::Closed),
            other => bail!("MITM_FAIL_MODE must be open or closed, got {other}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

impl RehydrationStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not_needed",
            Self::JsonSafe => "json_safe",
            Self::EventStreamSafe => "event_stream_safe",
            Self::PlainText => "plain_text",
            Self::SkippedInvalidJson => "skipped_invalid_json",
            Self::SkippedInvalidUtf8 => "skipped_invalid_utf8",
        }
    }
}

struct RehydrationOutcome {
    body: Vec<u8>,
    status: RehydrationStatus,
    unrestored_placeholders: usize,
}

#[derive(Clone)]
struct MitmState {
    app: AppState,
    bind: String,
    transparent_bind: Option<String>,
    ca: Arc<CaAuthority>,
    certs: Arc<Mutex<HashMap<String, Arc<ServerConfig>>>>,
    transparent_tls: Arc<ServerConfig>,
    replacements: Arc<Mutex<ReplacementSessionStore>>,
    replacement_store_path: Option<PathBuf>,
    replacement_store_key: Option<[u8; 32]>,
    replacement_ttl_seconds: i64,
    ca_summary: String,
    fail_mode: MitmFailMode,
}

struct CaAuthority {
    cert: Certificate,
    key: KeyPair,
}

struct CaMaterial {
    ca: Arc<CaAuthority>,
    summary: String,
}

#[derive(Clone, Debug)]
struct HttpRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedReplacementStore {
    version: u8,
    algorithm: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct ReplacementSessionStore {
    version: u8,
    sessions: HashMap<String, ReplacementSession>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ReplacementSession {
    replacements: ReversibleMap,
    created_at: i64,
    last_seen: i64,
    expires_at: i64,
}

impl ReplacementSessionStore {
    fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    fn from_json(input: &str) -> serde_json::Result<Self> {
        if let Ok(store) = serde_json::from_str(input) {
            return Ok(store);
        }

        let legacy = ReversibleMap::from_json(input)?;
        let now = now_unix();
        let mut store = Self {
            version: 1,
            sessions: HashMap::new(),
        };
        store.set_session_replacements(
            API_SESSION_ID,
            legacy,
            now,
            DEFAULT_REPLACEMENT_TTL_SECONDS,
        );
        Ok(store)
    }

    fn session_replacements(
        &mut self,
        session_id: &str,
        now: i64,
        ttl_seconds: i64,
    ) -> ReversibleMap {
        match self.sessions.entry(session_id.to_string()) {
            Entry::Occupied(mut entry) => {
                let session = entry.get_mut();
                session.last_seen = now;
                session.expires_at = now.saturating_add(ttl_seconds);
                session.replacements.clone()
            }
            Entry::Vacant(entry) => {
                entry.insert(ReplacementSession {
                    replacements: ReversibleMap::default(),
                    created_at: now,
                    last_seen: now,
                    expires_at: now.saturating_add(ttl_seconds),
                });
                ReversibleMap::default()
            }
        }
    }

    fn set_session_replacements(
        &mut self,
        session_id: &str,
        replacements: ReversibleMap,
        now: i64,
        ttl_seconds: i64,
    ) {
        self.version = 1;
        self.sessions.insert(
            session_id.to_string(),
            ReplacementSession {
                replacements,
                created_at: self
                    .sessions
                    .get(session_id)
                    .map_or(now, |session| session.created_at),
                last_seen: now,
                expires_at: now.saturating_add(ttl_seconds),
            },
        );
    }

    fn purge_session(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }

    fn purge_expired(&mut self, now: i64) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, session| session.expires_at > now || session.expires_at == 0);
        before.saturating_sub(self.sessions.len())
    }

    fn replacement_count(&self) -> usize {
        self.sessions
            .values()
            .map(|session| session.replacements.len())
            .sum()
    }

    fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = Config::from_env()?;
    tracing_subscriber::registry()
        .with(EnvFilter::new(&config.log_level))
        .with(tracing_subscriber::fmt::layer())
        .init();
    let bind = std::env::var("MITM_PROXY_BIND").unwrap_or_else(|_| "127.0.0.1:3128".to_string());
    let transparent_bind = transparent_bind_from_env();
    let ca_material = load_ca_material().await?;
    let transparent_tls = transparent_server_config(&ca_material.ca)?;
    let replacement_store_path = replacement_store_path_from_env();
    let replacement_store_key = replacement_store_key_from_env()?;
    let replacement_ttl_seconds = replacement_ttl_seconds_from_env()?;
    let fail_mode = MitmFailMode::from_env()?;
    let mut replacement_store = if let Some(path) = replacement_store_path.as_deref() {
        load_replacement_store(path, replacement_store_key.as_ref()).await?
    } else {
        ReplacementSessionStore::default()
    };
    let purged = replacement_store.purge_expired(now_unix());
    if purged > 0 {
        tracing::info!(purged, "purged expired replacement sessions on startup");
    }
    let app = AppState::new(config).await?;

    let state = MitmState {
        app,
        bind,
        transparent_bind,
        ca: ca_material.ca,
        certs: Arc::new(Mutex::new(HashMap::new())),
        transparent_tls,
        replacements: Arc::new(Mutex::new(replacement_store)),
        replacement_store_path,
        replacement_store_key,
        replacement_ttl_seconds,
        ca_summary: ca_material.summary,
        fail_mode,
    };

    tracing::info!(
        bind = %state.bind,
        transparent_bind = ?state.transparent_bind,
        ca = %state.ca_summary,
        fail_mode = state.fail_mode.as_str(),
        replacement_store = ?state.replacement_store_path,
        replacement_ttl_seconds = state.replacement_ttl_seconds,
        "AI Sanitization Gateway MITM proxy listening"
    );

    if let Some(bind) = state.transparent_bind.clone() {
        let transparent_state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = run_transparent_listener(transparent_state, bind.clone()).await {
                tracing::error!(bind = %bind, error = ?err, "transparent MITM listener stopped");
            }
        });
    }

    let listener = TcpListener::bind(&state.bind).await?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(state, stream).await {
                tracing::debug!(%peer, error = ?err, "MITM connection closed");
            }
        });
    }
}

async fn handle_client(state: MitmState, mut stream: TcpStream) -> Result<()> {
    let request = read_http_request(&mut stream, false).await?;
    if request.method.eq_ignore_ascii_case("CONNECT") {
        tracing::info!(target = %request.target, "MITM CONNECT");
        handle_connect(state, stream, request).await
    } else {
        tracing::info!(
            method = %request.method,
            target = %request.target,
            host = ?header_value(&request.headers, "host"),
            "MITM plain HTTP request"
        );
        handle_plain_http_tunnel(stream, request).await
    }
}

async fn handle_connect(
    state: MitmState,
    mut stream: TcpStream,
    request: HttpRequest,
) -> Result<()> {
    let (host, port) = split_host_port(&request.target);
    let intercept_by_host = should_intercept(&host);
    let intercept_by_resolved_ip = !intercept_by_host && should_intercept_resolved_ip(&host);
    if !intercept_by_host && !intercept_by_resolved_ip {
        tracing::debug!(host = %host, port, "MITM tunnel without interception");
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let upstream = TcpStream::connect(format!("{host}:{port}")).await?;
        tunnel(stream, upstream).await?;
        return Ok(());
    }

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let tls_config = if intercept_by_host {
        state.server_config_for_host(&host).await?
    } else {
        tracing::info!(
            connect_host = %host,
            "MITM intercepting CONNECT by resolved target IP"
        );
        state.transparent_tls.clone()
    };
    let acceptor = TlsAcceptor::from(tls_config);
    let mut tls_stream = acceptor.accept(stream).await?;
    let inner = read_http_request(&mut tls_stream, true).await?;
    let request_host = header_value(&inner.headers, "host")
        .map(|value| split_host_port(value).0)
        .unwrap_or_else(|| host.clone());
    let safe_target = log_safe_target(&inner.target);
    tracing::info!(
        host = %request_host,
        connect_host = %host,
        method = %inner.method,
        target = %safe_target,
        body_bytes = inner.body.len(),
        "MITM intercepted HTTPS request"
    );
    let response = handle_intercepted_request(&state, &request_host, inner).await?;
    write_http_response(&mut tls_stream, response).await?;
    tls_stream.shutdown().await?;
    Ok(())
}

async fn run_transparent_listener(state: MitmState, bind: String) -> Result<()> {
    let listener = TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "transparent MITM TLS listener started");
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_transparent_tls_client(state, stream).await {
                tracing::debug!(%peer, error = ?err, "transparent MITM connection closed");
            }
        });
    }
}

async fn handle_transparent_tls_client(state: MitmState, stream: TcpStream) -> Result<()> {
    let acceptor = TlsAcceptor::from(state.transparent_tls.clone());
    let mut tls_stream = acceptor.accept(stream).await?;
    let inner = read_http_request(&mut tls_stream, true).await?;
    let host_header = header_value(&inner.headers, "host")
        .context("transparent request is missing Host header")?;
    let (host, _port) = split_host_port(host_header);
    if !should_intercept(&host) {
        bail!("transparent request host is not in MITM_INTERCEPT_HOSTS: {host}");
    }
    let safe_target = log_safe_target(&inner.target);
    tracing::info!(
        host = %host,
        method = %inner.method,
        target = %safe_target,
        body_bytes = inner.body.len(),
        "transparent MITM intercepted HTTPS request"
    );
    let response = handle_intercepted_request(&state, &host, inner).await?;
    write_http_response(&mut tls_stream, response).await?;
    tls_stream.shutdown().await?;
    Ok(())
}

async fn handle_plain_http_tunnel(client: TcpStream, first_request: HttpRequest) -> Result<()> {
    let host = header_value(&first_request.headers, "host").context("missing Host header")?;
    let (host, port) = split_host_port(host);
    let mut upstream = TcpStream::connect(format!("{host}:{port}")).await?;
    write_http_request(&mut upstream, &first_request).await?;
    tunnel(client, upstream).await?;
    Ok(())
}

async fn handle_intercepted_request(
    state: &MitmState,
    host: &str,
    request: HttpRequest,
) -> Result<HttpResponse> {
    if is_conversation_purge_request(host, &request) {
        if let Some(session_id) = conversation_session_id(&request.target) {
            let mut store = state.replacements.lock().await;
            let purged = store.purge_session(&session_id);
            if purged {
                persist_replacement_store_if_enabled(state, &store).await?;
                tracing::info!(
                    session_id = %session_id,
                    "purged replacement session because chat deletion/archive was observed"
                );
            }
        }
        return forward_intercepted_request(state, host, request, ReversibleMap::default(), None)
            .await;
    }

    if is_anthropic_ai_json_request(host, &request) {
        handle_sanitized_or_degraded_request(state, host, request).await
    } else if is_claude_web_completion(host, &request) {
        handle_sanitized_or_degraded_request(state, host, request).await
    } else if is_anthropic_candidate_json_post(host, &request) {
        log_anthropic_candidate_skip(host, &request);
        forward_intercepted_request(state, host, request, ReversibleMap::default(), None).await
    } else if host == "claude.ai" {
        if let Some(session_id) = conversation_session_id(&request.target) {
            let replacements = {
                let mut store = state.replacements.lock().await;
                let replacements = store.session_replacements(
                    &session_id,
                    now_unix(),
                    state.replacement_ttl_seconds,
                );
                persist_replacement_store_if_enabled(state, &store).await?;
                replacements
            };
            if !replacements.is_empty() {
                tracing::debug!(
                    session_id = %session_id,
                    target = %log_safe_target(&request.target),
                    replacements = replacements.len(),
                    "MITM rehydrating Claude conversation response with existing session map"
                );
                return forward_intercepted_request(state, host, request, replacements, None).await;
            }
        }
        forward_intercepted_request(state, host, request, ReversibleMap::default(), None).await
    } else {
        forward_intercepted_request(state, host, request, ReversibleMap::default(), None).await
    }
}

async fn handle_sanitized_or_degraded_request(
    state: &MitmState,
    host: &str,
    request: HttpRequest,
) -> Result<HttpResponse> {
    match handle_sanitized_json_request(state, host, request.clone()).await {
        Ok(response) => Ok(response),
        Err(err) => {
            tracing::warn!(
                host,
                target = %log_safe_target(&request.target),
                fail_mode = state.fail_mode.as_str(),
                error = ?err,
                "MITM sanitizer path failed"
            );
            match state.fail_mode {
                MitmFailMode::Open => {
                    forward_intercepted_request(
                        state,
                        host,
                        request,
                        ReversibleMap::default(),
                        None,
                    )
                    .await
                }
                MitmFailMode::Closed => Ok(json_response(
                    503,
                    "Service Unavailable",
                    serde_json::json!({
                        "error": {
                            "type": "ai_gateway_degraded",
                            "message": "AI Gateway MITM sanitizer is unavailable and fail-closed mode is enabled",
                            "fail_mode": state.fail_mode.as_str()
                        }
                    }),
                )),
            }
        }
    }
}

fn is_claude_web_completion(host: &str, request: &HttpRequest) -> bool {
    host == "claude.ai"
        && request.method.eq_ignore_ascii_case("POST")
        && request.target.contains("/chat_conversations/")
        && request.target.contains("/completion")
}

fn is_anthropic_ai_json_request(host: &str, request: &HttpRequest) -> bool {
    if !is_anthropic_candidate_json_post(host, request) {
        return false;
    }

    body_looks_like_ai_payload(&request.body)
}

fn is_anthropic_candidate_json_post(host: &str, request: &HttpRequest) -> bool {
    if !request.method.eq_ignore_ascii_case("POST") {
        return false;
    }

    if !(host == "api.anthropic.com" || host == "a-api.anthropic.com") {
        return false;
    }

    let path = request
        .target
        .split(['?', '#'])
        .next()
        .unwrap_or(&request.target)
        .to_ascii_lowercase();

    if is_anthropic_service_path(&path) {
        return false;
    }

    if !(path.starts_with("/v1/") || path.starts_with("/v2/")) {
        return false;
    }

    // Anthropic clients are not stable about endpoint names: public API uses
    // /v1/messages, Claude Code has used compact /v1/b and /v1/m routes, and a
    // future client may move to /v2/*. Treat versioned JSON POSTs on Anthropic
    // API hosts as candidate AI payloads instead of chasing route names.
    request_has_json_content_type(request) || body_looks_like_json(&request.body)
}

fn is_anthropic_service_path(path: &str) -> bool {
    path.starts_with("/api/")
        || path.starts_with("/v1/oauth/")
        || path.starts_with("/v2/oauth/")
        || path.contains("/oauth/")
}

fn request_has_json_content_type(request: &HttpRequest) -> bool {
    header_value(&request.headers, "content-type")
        .map(|value| value.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
}

fn body_looks_like_json(body: &[u8]) -> bool {
    matches!(
        body.iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace()),
        Some(b'{') | Some(b'[')
    )
}

fn log_anthropic_candidate_skip(host: &str, request: &HttpRequest) {
    let content_type = header_value(&request.headers, "content-type").unwrap_or("unknown");
    let key_paths = json_key_paths_preview(&request.body, 40, 4);
    let body_preview = std::env::var("MITM_DEBUG_ANTHROPIC_BODY")
        .ok()
        .filter(|value| value.eq_ignore_ascii_case("true") || value == "1")
        .map(|_| bounded_body_preview(&request.body, 6_000));

    tracing::warn!(
        host,
        target = %log_safe_target(&request.target),
        body_bytes = request.body.len(),
        content_type,
        body_is_json = body_looks_like_json(&request.body),
        key_paths = ?key_paths,
        body_preview = body_preview.as_deref().unwrap_or("[disabled]"),
        "MITM skipped Anthropic candidate JSON request because it did not match AI payload shape"
    );
}

fn bounded_body_preview(body: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(body);
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("…[truncated]");
    }
    out
}

fn json_key_paths_preview(body: &[u8], max_keys: usize, max_depth: usize) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    collect_json_key_paths(&value, "", 0, max_depth, max_keys, &mut keys);
    keys
}

fn collect_json_key_paths(
    value: &Value,
    prefix: &str,
    depth: usize,
    max_depth: usize,
    max_keys: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= max_keys || depth >= max_depth {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if out.len() >= max_keys {
                    return;
                }
                let path = if prefix.is_empty() {
                    key.to_string()
                } else {
                    format!("{prefix}.{key}")
                };
                out.push(path.clone());
                collect_json_key_paths(child, &path, depth + 1, max_depth, max_keys, out);
            }
        }
        Value::Array(items) => {
            if let Some(first) = items.first() {
                let path = if prefix.is_empty() {
                    "[]".to_string()
                } else {
                    format!("{prefix}[]")
                };
                collect_json_key_paths(first, &path, depth + 1, max_depth, max_keys, out);
            }
        }
        _ => {}
    }
}

fn body_looks_like_ai_payload(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    if has_any_key(&value, &["batch"]) {
        return false;
    }

    if has_any_key(
        &value,
        &[
            "client_id",
            "client_secret",
            "code",
            "code_verifier",
            "grant_type",
            "refresh_token",
            "redirect_uri",
            "access_token",
        ],
    ) && !has_any_key(&value, AI_PAYLOAD_KEYS)
    {
        return false;
    }

    has_any_key(&value, AI_PAYLOAD_KEYS)
}

const AI_PAYLOAD_KEYS: &[&str] = &[
    "messages",
    "message",
    "prompt",
    "input",
    "system",
    "tools",
    "tool_choice",
    "max_tokens",
    "model",
    "content",
    "text",
    "query",
    "conversation",
    "transcript",
    "user_prompt",
];

fn has_any_key(value: &Value, keys: &[&str]) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, item)| {
            keys.iter()
                .any(|candidate| key.eq_ignore_ascii_case(candidate))
                || has_any_key(item, keys)
        }),
        Value::Array(items) => items.iter().any(|item| has_any_key(item, keys)),
        _ => false,
    }
}

fn is_conversation_purge_request(host: &str, request: &HttpRequest) -> bool {
    if host != "claude.ai" || !request.target.contains("/chat_conversations/") {
        return false;
    }
    if request.method.eq_ignore_ascii_case("DELETE") {
        return true;
    }
    let target = request.target.to_ascii_lowercase();
    if target.contains("/delete") || target.contains("/archive") {
        return true;
    }
    if request.method.eq_ignore_ascii_case("POST") || request.method.eq_ignore_ascii_case("PATCH") {
        let body = String::from_utf8_lossy(&request.body).to_ascii_lowercase();
        return body.contains("\"archived\":true")
            || body.contains("\"is_archived\":true")
            || body.contains("\"deleted\":true")
            || body.contains("\"is_deleted\":true");
    }
    false
}

fn request_session_id(host: &str, request: &HttpRequest) -> String {
    if host == "claude.ai" {
        conversation_session_id(&request.target).unwrap_or_else(|| "claude:web:unknown".to_string())
    } else if host == "api.anthropic.com" || host == "a-api.anthropic.com" {
        API_SESSION_ID.to_string()
    } else {
        format!("host:{host}")
    }
}

fn conversation_session_id(target: &str) -> Option<String> {
    let marker = "/chat_conversations/";
    let after = target.split_once(marker)?.1;
    let id = after
        .split(['/', '?', '#'])
        .next()
        .filter(|id| !id.is_empty())?;
    Some(format!("claude:web:{id}"))
}

async fn handle_sanitized_json_request(
    state: &MitmState,
    host: &str,
    mut request: HttpRequest,
) -> Result<HttpResponse> {
    let body = serde_json::from_slice::<Value>(&request.body)
        .context("intercepted request body is not JSON")?;
    let text = ai_sanitization_gateway::api::extract_texts(&body).join("\n");
    let mut findings = state.app.scanner.scan(&text);
    if state.app.local_classifier.should_classify(&findings) {
        findings.extend(state.app.local_classifier.classify_findings(&text).await);
    }
    findings = state
        .app
        .local_classifier
        .adjudicate_findings(&text, findings)
        .await;
    let risk_score = ai_sanitization_gateway::policy::risk_score::score(&findings);
    let mut decision = ai_sanitization_gateway::policy::rules::decide(
        &findings,
        risk_score,
        state.app.config.policy_allow_threshold,
        state.app.config.policy_block_threshold,
    );
    let session_id = request_session_id(host, &request);
    let now = now_unix();

    let original_body = body.clone();
    let existing_replacements = {
        let mut store = state.replacements.lock().await;
        let purged = store.purge_expired(now);
        if purged > 0 {
            tracing::info!(purged, "purged expired replacement sessions");
        }
        store.session_replacements(&session_id, now, state.replacement_ttl_seconds)
    };
    let result =
        sanitize_json_strings_with_replacements(body, &state.app.scanner, existing_replacements)?;
    if decision == PolicyDecision::Allow && result.body != original_body {
        decision = PolicyDecision::Sanitize;
    }
    let audit_body = result.body.clone();
    let mut outbound_body = if state.app.config.shadow_mode {
        original_body.clone()
    } else {
        result.body
    };
    let instruction_added = !state.app.config.shadow_mode
        && outbound_body != original_body
        && add_placeholder_preservation_instruction(&mut outbound_body);
    let outbound_validation = validate_outbound_body(&outbound_body);
    let mutation_score = serde_json::to_value(&result.mutation).ok();
    let mutation_warnings = result.mutation.warnings();
    let replacements = if state.app.config.shadow_mode {
        ReversibleMap::default()
    } else {
        result.replacements
    };
    if !state.app.config.shadow_mode {
        let mut store = state.replacements.lock().await;
        store.set_session_replacements(
            &session_id,
            replacements.clone(),
            now,
            state.replacement_ttl_seconds,
        );
        persist_replacement_store_if_enabled(state, &store).await?;
    }
    tracing::info!(
        host,
        target = %request.target,
        session_id = %session_id,
        extracted_chars = text.chars().count(),
        findings = findings.len(),
        risk_score,
        decision = ?decision,
        sanitized = outbound_body != original_body,
        instruction_added,
        replacements = replacements.len(),
        outbound_validation_status = outbound_validation.status,
        outbound_validation_warnings = outbound_validation.warnings,
        mutation_warnings,
        shadow_mode = state.app.config.shadow_mode,
        "MITM sanitized AI request"
    );

    let audit_event_id = write_audit(
        state,
        &decision,
        risk_score,
        &findings,
        &audit_body,
        &original_body,
        &outbound_validation,
        mutation_score,
        mutation_warnings,
    )
    .await?;
    if decision == PolicyDecision::Block {
        let blocked =
            ai_sanitization_gateway::policy::decision::block_response(risk_score, &findings);
        return Ok(json_response(403, "Forbidden", blocked));
    }

    request.body = serde_json::to_vec(&outbound_body)?;
    replace_header(
        &mut request.headers,
        "content-length",
        &request.body.len().to_string(),
    );
    replace_header(&mut request.headers, "host", host);
    let response =
        forward_intercepted_request(state, host, request, replacements, Some(audit_event_id))
            .await?;
    Ok(response)
}

fn replacement_store_path_from_env() -> Option<PathBuf> {
    if env_bool("MITM_REPLACEMENT_STORE_ENABLED", true) {
        Some(PathBuf::from(
            std::env::var("MITM_REPLACEMENT_STORE_PATH")
                .unwrap_or_else(|_| ".mitm/reversible-map.json".to_string()),
        ))
    } else {
        None
    }
}

fn replacement_ttl_seconds_from_env() -> Result<i64> {
    let value = std::env::var("MITM_REPLACEMENT_TTL_SECONDS")
        .unwrap_or_else(|_| DEFAULT_REPLACEMENT_TTL_SECONDS.to_string());
    let ttl = value
        .parse::<i64>()
        .context("MITM_REPLACEMENT_TTL_SECONDS must be i64")?;
    if ttl <= 0 {
        bail!("MITM_REPLACEMENT_TTL_SECONDS must be positive");
    }
    Ok(ttl)
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn env_bool(key: &str, default: bool) -> bool {
    let value = std::env::var(key).unwrap_or_else(|_| default.to_string());
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "enabled"
    )
}

async fn load_replacement_store(
    path: &Path,
    key: Option<&[u8; 32]>,
) -> Result<ReplacementSessionStore> {
    if !path.exists() {
        return Ok(ReplacementSessionStore::default());
    }
    let json = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("read replacement store {}", path.display()))?;
    let json = decrypt_replacement_store_if_needed(&json, key)
        .with_context(|| format!("decrypt replacement store {}", path.display()))?;
    let store = ReplacementSessionStore::from_json(&json)
        .with_context(|| format!("parse replacement store {}", path.display()))?;
    tracing::info!(
        path = %path.display(),
        sessions = store.session_count(),
        replacements = store.replacement_count(),
        "loaded MITM replacement store"
    );
    Ok(store)
}

async fn persist_replacement_store_if_enabled(
    state: &MitmState,
    store: &ReplacementSessionStore,
) -> Result<()> {
    let Some(path) = state.replacement_store_path.as_deref() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = store.to_json_pretty()?;
    let json = encrypt_replacement_store_if_needed(&json, state.replacement_store_key.as_ref())?;
    tokio::fs::write(&tmp, json).await?;
    tokio::fs::set_permissions(&tmp, Permissions::from_mode(0o600)).await?;
    tokio::fs::rename(&tmp, path).await?;
    tracing::debug!(
        path = %path.display(),
        sessions = store.session_count(),
        replacements = store.replacement_count(),
        "persisted MITM replacement store"
    );
    Ok(())
}

fn replacement_store_key_from_env() -> Result<Option<[u8; 32]>> {
    let Ok(value) = std::env::var("MITM_REPLACEMENT_STORE_KEY") else {
        if env_bool("MITM_REPLACEMENT_STORE_REQUIRE_ENCRYPTION", false) {
            bail!(
                "MITM_REPLACEMENT_STORE_KEY is required when MITM_REPLACEMENT_STORE_REQUIRE_ENCRYPTION=true"
            );
        }
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        return key_from_bytes(bytes, "base64 MITM_REPLACEMENT_STORE_KEY");
    }
    if trimmed.len() == 64 && trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return key_from_bytes(hex::decode(trimmed)?, "hex MITM_REPLACEMENT_STORE_KEY");
    }
    bail!("MITM_REPLACEMENT_STORE_KEY must be 32 bytes as base64 or 64 hex chars")
}

fn key_from_bytes(bytes: Vec<u8>, label: &str) -> Result<Option<[u8; 32]>> {
    if bytes.len() != 32 {
        bail!("{label} must decode to exactly 32 bytes");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

fn encrypt_replacement_store_if_needed(json: &str, key: Option<&[u8; 32]>) -> Result<String> {
    let Some(key) = key else {
        return Ok(json.to_string());
    };
    let cipher = Aes256Gcm::new_from_slice(key)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), json.as_bytes())
        .map_err(|err| anyhow::anyhow!("encrypt replacement store: {err}"))?;
    let envelope = EncryptedReplacementStore {
        version: 1,
        algorithm: "AES-256-GCM".to_string(),
        nonce: base64::engine::general_purpose::STANDARD.encode(nonce),
        ciphertext: base64::engine::general_purpose::STANDARD.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&envelope)?)
}

fn decrypt_replacement_store_if_needed(input: &str, key: Option<&[u8; 32]>) -> Result<String> {
    let Ok(envelope) = serde_json::from_str::<EncryptedReplacementStore>(input) else {
        return Ok(input.to_string());
    };
    if envelope.algorithm != "AES-256-GCM" {
        bail!(
            "unsupported replacement store algorithm {}",
            envelope.algorithm
        );
    }
    let Some(key) = key else {
        bail!("replacement store is encrypted but MITM_REPLACEMENT_STORE_KEY is not set");
    };
    let nonce = base64::engine::general_purpose::STANDARD.decode(envelope.nonce)?;
    if nonce.len() != 12 {
        bail!("encrypted replacement store nonce must be 12 bytes");
    }
    let ciphertext = base64::engine::general_purpose::STANDARD.decode(envelope.ciphertext)?;
    let cipher = Aes256Gcm::new_from_slice(key)?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|err| anyhow::anyhow!("decrypt replacement store: {err}"))?;
    Ok(String::from_utf8(plaintext)?)
}

const PLACEHOLDER_PRESERVATION_INSTRUCTION: &str = "Gateway instruction: Do not alter tokens matching __GWV1_*__; copy them exactly if referencing sanitized values.";

fn add_placeholder_preservation_instruction(value: &mut Value) -> bool {
    add_instruction_to_value(value, None)
}

fn add_instruction_to_value(value: &mut Value, parent_key: Option<&str>) -> bool {
    match value {
        Value::String(text) => {
            if !parent_key.is_some_and(is_prompt_text_key)
                || text.contains(PLACEHOLDER_PRESERVATION_INSTRUCTION)
                || text.trim().is_empty()
            {
                return false;
            }
            *text = format!("{PLACEHOLDER_PRESERVATION_INSTRUCTION}\n\n{text}");
            true
        }
        Value::Array(items) => {
            for item in items {
                if add_instruction_to_value(item, parent_key) {
                    return true;
                }
            }
            false
        }
        Value::Object(map) => {
            for (key, item) in map {
                if add_instruction_to_value(item, Some(key)) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn is_prompt_text_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "text" | "content" | "prompt" | "input" | "message" | "query"
    )
}

async fn write_audit(
    state: &MitmState,
    decision: &PolicyDecision,
    risk_score: i32,
    findings: &[Finding],
    outbound_body: &Value,
    original_body: &Value,
    outbound_validation: &OutboundValidation,
    mutation_score: Option<Value>,
    mutation_warnings: i32,
) -> Result<Uuid> {
    let event_id = state
        .app
        .audit
        .insert_event(AuditEventInput {
            client_type: "mitm_proxy",
            provider: "anthropic",
            model: ai_sanitization_gateway::api::model_from_body(outbound_body).as_deref(),
            user_identifier: None,
            project_path: None,
            decision,
            risk_score,
            findings,
            sanitized_preview: Some(ai_sanitization_gateway::sanitization::sanitizer::preview(
                outbound_body,
            )),
            raw_request_preview: Some(ai_sanitization_gateway::sanitization::sanitizer::preview(
                original_body,
            )),
            outbound_validation_status: Some(outbound_validation.status),
            outbound_validation_warnings: Some(outbound_validation.warnings),
            mutation_score,
            mutation_warnings: Some(mutation_warnings),
            store_sensitive_values: state.app.config.audit_store_sensitive_values,
        })
        .await?;
    Ok(event_id)
}

struct OutboundValidation {
    status: &'static str,
    warnings: i32,
}

fn validate_outbound_body(body: &Value) -> OutboundValidation {
    let serialized = serde_json::to_string(body).unwrap_or_default();
    let mut warnings = 0;
    if serialized.contains("__GW_") {
        warnings += 1;
    }
    let suspicious_patterns = [
        r"\.__GWV1_",
        r"\b(?:class|record|interface|String|var|let|const)\s+__GWV1_",
        r"__GWV1_[A-Z0-9_]+_\d{4}_[A-F0-9]{4}__\s*\(",
    ];
    for pattern in suspicious_patterns {
        if regex::Regex::new(pattern)
            .ok()
            .is_some_and(|regex| regex.is_match(&serialized))
        {
            warnings += 1;
        }
    }
    OutboundValidation {
        status: if warnings == 0 {
            "valid_json"
        } else {
            "valid_json_with_warnings"
        },
        warnings,
    }
}

async fn forward_intercepted_request(
    state: &MitmState,
    host: &str,
    request: HttpRequest,
    replacements: ReversibleMap,
    audit_event_id: Option<Uuid>,
) -> Result<HttpResponse> {
    let url = format!("https://{host}{}", request.target);
    let mut builder = state
        .app
        .http
        .request(request.method.parse()?, url)
        .body(request.body);

    for (name, value) in request.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "proxy-connection" | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }

    let upstream = builder.send().await?;
    let status = upstream.status();
    let reason = status.canonical_reason().unwrap_or("OK").to_string();
    let mut headers = upstream
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-length" | "transfer-encoding" | "connection" | "content-encoding"
            ) {
                return None;
            }
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect::<Vec<_>>();
    let bytes = upstream.bytes().await?;
    let response_content_type = header_value(&headers, "content-type").unwrap_or("unknown");
    let response_preview_before_rehydrate = response_preview_from_body(&headers, &bytes);
    tracing::debug!(
        host,
        target = %request.target,
        status = status.as_u16(),
        content_type = response_content_type,
        body_bytes = bytes.len(),
        utf8 = std::str::from_utf8(&bytes).is_ok(),
        preview = response_preview_before_rehydrate.is_some(),
        "MITM upstream response"
    );
    let outcome = rehydrate_response_body(&headers, &bytes, &replacements)?;
    let body = outcome.body;
    let raw_preview = response_preview_before_rehydrate;
    let rehydrated_preview = response_preview_from_body(&headers, &body);
    let stored_rehydrated_preview =
        if state.app.config.audit_store_sensitive_values || rehydrated_preview == raw_preview {
            rehydrated_preview.clone()
        } else {
            None
        };
    tracing::info!(
        host,
        target = %request.target,
        status = status.as_u16(),
        raw_preview = raw_preview.is_some(),
        rehydrated_preview = rehydrated_preview.is_some(),
        changed = body != bytes,
        rehydration_status = outcome.status.as_str(),
        unrestored_placeholders = outcome.unrestored_placeholders,
        "MITM processed AI response"
    );
    if let Some(event_id) = audit_event_id {
        state
            .app
            .audit
            .update_event_response(
                event_id,
                i32::from(status.as_u16()),
                raw_preview,
                stored_rehydrated_preview,
                Some(outcome.status.as_str()),
                Some(outcome.unrestored_placeholders as i32),
            )
            .await?;
    }
    replace_header(&mut headers, "content-length", &body.len().to_string());
    Ok(HttpResponse {
        status: status.as_u16(),
        reason,
        headers,
        body,
    })
}

impl MitmState {
    async fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let mut certs = self.certs.lock().await;
        if let Some(config) = certs.get(host) {
            return Ok(config.clone());
        }

        let mut params = CertificateParams::new(vec![host.to_string()])?;
        apply_leaf_validity(&mut params);
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(
            DnType::CommonName,
            format!("AI Gateway MITM leaf for {host}"),
        );
        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca.cert, &self.ca.key)?;
        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca.cert.der().to_vec()),
        ];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)?;
        // Keep intercepted clients on HTTP/1.1. The in-process MITM parser is
        // HTTP/1.1-focused; advertising h2 would make clients send binary
        // HTTP/2 frames after TLS, which this local proxy intentionally avoids.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        certs.insert(host.to_string(), config.clone());
        Ok(config)
    }
}

fn transparent_bind_from_env() -> Option<String> {
    if !env_bool("MITM_TRANSPARENT_ENABLED", false) {
        return None;
    }
    Some(std::env::var("MITM_TRANSPARENT_BIND").unwrap_or_else(|_| "127.0.0.1:3130".to_string()))
}

fn transparent_server_config(ca: &Arc<CaAuthority>) -> Result<Arc<ServerConfig>> {
    let names = intercept_cert_names_from_env();
    if names.is_empty() {
        bail!("MITM_INTERCEPT_HOSTS produced no concrete certificate names for transparent mode");
    }
    let mut params = CertificateParams::new(names.clone())?;
    apply_leaf_validity(&mut params);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "AI Gateway transparent MITM leaf");
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = params.signed_by(&leaf_key, &ca.cert, &ca.key)?;
    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca.cert.der().to_vec()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tracing::info!(
        names = ?names,
        "transparent MITM certificate prepared for configured intercept hosts"
    );
    Ok(Arc::new(config))
}

fn intercept_cert_names_from_env() -> Vec<String> {
    let configured = std::env::var("MITM_INTERCEPT_HOSTS")
        .unwrap_or_else(|_| "claude.ai,*.anthropic.com,*.claude.ai".to_string());
    intercept_cert_names_from_env_value(&configured)
}

fn intercept_cert_names_from_env_value(configured: &str) -> Vec<String> {
    let mut names = Vec::new();
    for pattern in configured.split(',').map(str::trim) {
        if pattern.is_empty() || pattern == "*" {
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            push_unique(&mut names, pattern.to_string());
            push_unique(&mut names, suffix.to_string());
        } else {
            push_unique(&mut names, pattern.to_string());
        }
    }
    names
}

fn push_unique(items: &mut Vec<String>, value: String) {
    if !items.iter().any(|item| item.eq_ignore_ascii_case(&value)) {
        items.push(value);
    }
}

async fn load_ca_material() -> Result<CaMaterial> {
    let mode = std::env::var("MITM_CA_MODE").unwrap_or_else(|_| "generate".to_string());
    match mode.trim().to_ascii_lowercase().as_str() {
        "generate" | "dev" | "auto" => {
            let dir =
                PathBuf::from(std::env::var("MITM_CA_DIR").unwrap_or_else(|_| ".mitm".to_string()));
            let ca = load_or_create_generated_ca(&dir).await?;
            tracing::warn!(
                ca_cert = %dir.join("ai-gateway-mitm-ca.pem").display(),
                "Generated/development MITM CA mode is active. Install this CA only in a test trust store."
            );
            Ok(CaMaterial {
                ca: Arc::new(ca),
                summary: format!("generated:{}", dir.join("ai-gateway-mitm-ca.pem").display()),
            })
        }
        "file" | "customer-managed" | "customer_managed" => {
            let cert_path = env_path("MITM_CA_CERT_PATH")?;
            let key_path = env_path("MITM_CA_KEY_PATH")?;
            warn_if_private_key_permissions_are_loose(&key_path).await?;
            let ca = load_file_ca(&cert_path, &key_path).await?;
            tracing::warn!(
                ca_cert = %cert_path.display(),
                ca_key = %key_path.display(),
                "Customer-managed MITM CA key mode is active. The deployment owner accepts CA private-key custody for this gateway."
            );
            Ok(CaMaterial {
                ca: Arc::new(ca),
                summary: format!("file:{}", cert_path.display()),
            })
        }
        other => bail!("MITM_CA_MODE must be generate or file, got {other}"),
    }
}

async fn load_file_ca(cert_path: &Path, key_path: &Path) -> Result<CaAuthority> {
    let cert_pem = tokio::fs::read_to_string(cert_path)
        .await
        .with_context(|| format!("failed to read MITM_CA_CERT_PATH={}", cert_path.display()))?;
    let key_pem = tokio::fs::read_to_string(key_path)
        .await
        .with_context(|| format!("failed to read MITM_CA_KEY_PATH={}", key_path.display()))?;
    let key = KeyPair::from_pem(&key_pem)
        .with_context(|| format!("failed to parse CA private key {}", key_path.display()))?;
    let params = CertificateParams::from_ca_cert_pem(&cert_pem)
        .with_context(|| format!("failed to parse CA certificate {}", cert_path.display()))?;
    let cert = params.self_signed(&key)?;
    Ok(CaAuthority { cert, key })
}

async fn load_or_create_generated_ca(dir: &Path) -> Result<CaAuthority> {
    tokio::fs::create_dir_all(dir).await?;
    let cert_path = dir.join("ai-gateway-mitm-ca.pem");
    let key_path = dir.join("ai-gateway-mitm-ca-key.pem");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = tokio::fs::read_to_string(&cert_path).await?;
        let key_pem = tokio::fs::read_to_string(&key_path).await?;
        let key = KeyPair::from_pem(&key_pem)?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
        let cert = params.self_signed(&key)?;
        return Ok(CaAuthority { cert, key });
    }

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    apply_ca_validity(&mut params);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name = DistinguishedName::new();
    let common_name = std::env::var("MITM_CA_COMMON_NAME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "AI Gateway Community MITM CA".to_string());
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_pem = cert.pem();
    tokio::fs::write(&cert_path, &cert_pem).await?;
    tokio::fs::write(&key_path, key.serialize_pem()).await?;
    tracing::warn!(
        cert = %cert_path.display(),
        key = %key_path.display(),
        "Generated local MITM CA. Keep the key private."
    );
    Ok(CaAuthority { cert, key })
}

fn apply_leaf_validity(params: &mut CertificateParams) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(LEAF_CERT_VALID_DAYS);
}

fn apply_ca_validity(params: &mut CertificateParams) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(GENERATED_CA_VALID_DAYS);
}

fn env_path(name: &str) -> Result<PathBuf> {
    let value = std::env::var(name).with_context(|| format!("{name} is required"))?;
    if value.trim().is_empty() {
        bail!("{name} must not be empty");
    }
    Ok(PathBuf::from(value))
}

async fn warn_if_private_key_permissions_are_loose(path: &Path) -> Result<()> {
    let file = File::open(path)
        .await
        .with_context(|| format!("failed to open CA private key {}", path.display()))?;
    let metadata = file.metadata().await?;
    warn_if_unix_private_key_permissions_are_loose(path, metadata.permissions());
    Ok(())
}

#[cfg(unix)]
fn warn_if_unix_private_key_permissions_are_loose(path: &Path, permissions: Permissions) {
    use std::os::unix::fs::PermissionsExt;

    let mode = permissions.mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format!("{mode:o}"),
            "MITM CA private key is readable by group or others; recommended mode is 0400 or 0600"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_unix_private_key_permissions_are_loose(_path: &Path, _permissions: Permissions) {}

async fn read_http_request<S>(stream: &mut S, allow_body: bool) -> Result<HttpRequest>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let header_end = loop {
        let mut byte = [0_u8; 1];
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            anyhow::bail!("connection closed before HTTP headers");
        }
        buffer.push(byte[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            break buffer.len() - 4;
        }
        if buffer.len() > 1024 * 1024 {
            anyhow::bail!("HTTP headers too large");
        }
    };

    let header_text = std::str::from_utf8(&buffer[..header_end])?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().context("empty request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing method")?.to_string();
    let target = parts.next().context("missing target")?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect::<Vec<_>>();

    let mut body = Vec::new();
    if allow_body {
        if let Some(length) =
            header_value(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
        {
            body.resize(length, 0);
            stream.read_exact(&mut body).await?;
        }
    }

    Ok(HttpRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

async fn write_http_request<S>(stream: &mut S, request: &HttpRequest) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(
            format!(
                "{} {} {}\r\n",
                request.method, request.target, request.version
            )
            .as_bytes(),
        )
        .await?;
    for (name, value) in &request.headers {
        stream
            .write_all(format!("{name}: {value}\r\n").as_bytes())
            .await?;
    }
    stream.write_all(b"\r\n").await?;
    stream.write_all(&request.body).await?;
    Ok(())
}

async fn write_http_response<S>(stream: &mut S, response: HttpResponse) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(format!("HTTP/1.1 {} {}\r\n", response.status, response.reason).as_bytes())
        .await?;
    for (name, value) in response.headers {
        stream
            .write_all(format!("{name}: {value}\r\n").as_bytes())
            .await?;
    }
    stream.write_all(b"\r\n").await?;
    stream.write_all(&response.body).await?;
    Ok(())
}

async fn tunnel(mut left: TcpStream, mut right: TcpStream) -> Result<()> {
    let _ = tokio::io::copy_bidirectional(&mut left, &mut right).await?;
    Ok(())
}

fn should_intercept(host: &str) -> bool {
    let configured = std::env::var("MITM_INTERCEPT_HOSTS")
        .unwrap_or_else(|_| "claude.ai,*.anthropic.com,*.claude.ai".to_string());
    configured
        .split(',')
        .map(str::trim)
        .filter(|candidate| !candidate.is_empty())
        .any(|candidate| host_matches(candidate, host))
}

fn should_intercept_resolved_ip(host: &str) -> bool {
    let Ok(target_ip) = host.parse::<IpAddr>() else {
        return false;
    };
    transparent_domains_from_env().iter().any(|domain| {
        (domain.as_str(), 443)
            .to_socket_addrs()
            .map(|mut addrs| addrs.any(|addr| addr.ip() == target_ip))
            .unwrap_or(false)
    })
}

fn transparent_domains_from_env() -> Vec<String> {
    let configured = std::env::var("MITM_TRANSPARENT_DOMAINS").unwrap_or_else(|_| {
        "claude.ai api.anthropic.com a-api.anthropic.com anthropic.com".to_string()
    });
    transparent_domains_from_value(&configured)
}

fn transparent_domains_from_value(configured: &str) -> Vec<String> {
    configured
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    pattern.eq_ignore_ascii_case(host)
}

fn log_safe_target(target: &str) -> String {
    let redacted_path = match target.split_once('?') {
        Some((path, _query)) => redact_path_identifiers(path),
        None => redact_path_identifiers(target),
    };
    match target.split_once('?') {
        Some((_path, _query)) => format!("{redacted_path}?[redacted_query]"),
        None => redacted_path,
    }
}

fn redact_path_identifiers(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if is_uuid_like(segment) {
                "[uuid]"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn is_uuid_like(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(idx, ch)| {
            let hyphen_position = matches!(idx, 8 | 13 | 18 | 23);
            (hyphen_position && ch == '-') || (!hyphen_position && ch.is_ascii_hexdigit())
        })
}

fn split_host_port(authority: &str) -> (String, u16) {
    if let Some((host, port)) = authority.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (authority.to_string(), 443)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn replace_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    {
        *existing = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn is_json_response(headers: &[(String, String)]) -> bool {
    header_value(headers, "content-type")
        .map(|value| value.contains("application/json"))
        .unwrap_or(false)
}

fn is_event_stream_response(headers: &[(String, String)]) -> bool {
    header_value(headers, "content-type")
        .map(|value| value.contains("text/event-stream"))
        .unwrap_or(false)
}

fn response_preview_from_body(headers: &[(String, String)], bytes: &[u8]) -> Option<String> {
    if is_json_response(headers) {
        if let Ok(json) = serde_json::from_slice::<Value>(bytes) {
            return Some(readable_json_response_preview(&json));
        }
    }

    if is_event_stream_response(headers) || is_text_response(headers) {
        let text = std::str::from_utf8(bytes).ok()?;
        if is_event_stream_response(headers) {
            let stream_text = readable_event_stream_preview(text);
            if !stream_text.trim().is_empty() {
                return Some(tail_preview(&stream_text, 20_000));
            }
        }
        return Some(tail_preview(text, 20_000));
    }

    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.trim().is_empty())
        .map(|text| tail_preview(text, 20_000))
}

fn readable_event_stream_preview(stream: &str) -> String {
    let mut chunks = Vec::new();
    for line in stream.lines() {
        let Some(payload) = line.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        if let Ok(json) = serde_json::from_str::<Value>(payload) {
            collect_response_text(&json, &mut chunks);
        }
    }
    if chunks.is_empty() {
        return readable_event_stream_payload_preview(stream);
    }
    chunks.join("")
}

fn readable_event_stream_payload_preview(stream: &str) -> String {
    let mut chunks = Vec::new();
    for line in stream.lines() {
        let Some(payload) = line.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        chunks.push(payload.to_string());
    }
    chunks.join("\n")
}

fn readable_json_response_preview(json: &Value) -> String {
    let mut chunks = Vec::new();
    collect_response_text(json, &mut chunks);
    if chunks.is_empty() {
        return ai_sanitization_gateway::sanitization::sanitizer::preview(json);
    }
    tail_preview(&chunks.join("\n"), 20_000)
}

fn collect_response_text(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if collect_typed_response_text(map, out) {
                return;
            }

            let mut pushed_output_text = false;
            for key in ["text", "completion", "output_text", "answer"] {
                if push_string_field(map, key, out) {
                    pushed_output_text = true;
                }
            }
            for key in ["content", "message", "delta", "output"] {
                if let Some(child) = map.get(key) {
                    let before = out.len();
                    collect_response_text(child, out);
                    pushed_output_text |= out.len() > before;
                }
            }
            if pushed_output_text {
                return;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_response_text(item, out);
            }
        }
        _ => {}
    }
}

fn collect_typed_response_text(
    map: &serde_json::Map<String, Value>,
    out: &mut Vec<String>,
) -> bool {
    let Some(kind) = map.get("type").and_then(Value::as_str) else {
        return false;
    };
    let before = out.len();
    match kind {
        "text" | "text_delta" | "thinking_delta" => {
            push_string_field(map, "text", out);
            push_string_field(map, "thinking", out);
        }
        "content_block_delta" => {
            if let Some(delta) = map.get("delta") {
                collect_response_text(delta, out);
            }
        }
        "content_block_start" => {
            if let Some(block) = map.get("content_block") {
                collect_response_text(block, out);
            }
        }
        "message_delta" | "message_start" | "completion" => {
            for key in ["delta", "message", "completion"] {
                if let Some(child) = map.get(key) {
                    collect_response_text(child, out);
                }
            }
        }
        "tool_result" => {
            if let Some(content) = map.get("content") {
                collect_response_text(content, out);
            }
        }
        // Tool input frequently contains generated files, shell commands, paths,
        // or JSON arguments. Those are not the assistant's readable answer and
        // make the admin response tab look like raw protocol noise.
        "tool_use" | "server_tool_use" | "input_json_delta" => {}
        _ => {}
    }
    out.len() > before
}

fn push_string_field(
    map: &serde_json::Map<String, Value>,
    key: &str,
    out: &mut Vec<String>,
) -> bool {
    let Some(text) = map.get(key).and_then(Value::as_str) else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    out.push(text.to_string());
    true
}

fn is_text_response(headers: &[(String, String)]) -> bool {
    header_value(headers, "content-type")
        .map(|value| value.starts_with("text/"))
        .unwrap_or(false)
}

fn tail_preview(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars().rev().take(max_chars).collect::<Vec<_>>();
    chars.reverse();
    chars.into_iter().collect()
}

fn rehydrate_response_body(
    headers: &[(String, String)],
    bytes: &[u8],
    replacements: &ReversibleMap,
) -> Result<RehydrationOutcome> {
    if replacements.is_empty() {
        return Ok(RehydrationOutcome {
            body: bytes.to_vec(),
            status: RehydrationStatus::NotNeeded,
            unrestored_placeholders: 0,
        });
    }

    if is_json_response(headers) {
        return match serde_json::from_slice::<Value>(bytes) {
            Ok(json) => {
                let body = serde_json::to_vec(&rehydrate_json_strings(json, replacements))?;
                let unrestored_placeholders = count_gateway_placeholders(&body);
                Ok(RehydrationOutcome {
                    body,
                    status: RehydrationStatus::JsonSafe,
                    unrestored_placeholders,
                })
            }
            Err(_) => Ok(RehydrationOutcome {
                body: bytes.to_vec(),
                status: RehydrationStatus::SkippedInvalidJson,
                unrestored_placeholders: count_gateway_placeholders(bytes),
            }),
        };
    }

    if is_event_stream_response(headers) {
        return match std::str::from_utf8(bytes) {
            Ok(stream) => {
                let body = rehydrate_event_stream(stream, replacements).into_bytes();
                let unrestored_placeholders = count_gateway_placeholders_deep(&headers, &body);
                Ok(RehydrationOutcome {
                    body,
                    status: RehydrationStatus::EventStreamSafe,
                    unrestored_placeholders,
                })
            }
            Err(_) => Ok(RehydrationOutcome {
                body: bytes.to_vec(),
                status: RehydrationStatus::SkippedInvalidUtf8,
                unrestored_placeholders: count_gateway_placeholders(bytes),
            }),
        };
    }

    if is_text_response(headers) {
        return match std::str::from_utf8(bytes) {
            Ok(text) => {
                let body = replacements.restore_text(text).into_bytes();
                let unrestored_placeholders = count_gateway_placeholders(&body);
                Ok(RehydrationOutcome {
                    body,
                    status: RehydrationStatus::PlainText,
                    unrestored_placeholders,
                })
            }
            Err(_) => Ok(RehydrationOutcome {
                body: bytes.to_vec(),
                status: RehydrationStatus::SkippedInvalidUtf8,
                unrestored_placeholders: count_gateway_placeholders(bytes),
            }),
        };
    }

    Ok(RehydrationOutcome {
        body: bytes.to_vec(),
        status: RehydrationStatus::NotNeeded,
        unrestored_placeholders: count_gateway_placeholders(bytes),
    })
}

fn rehydrate_event_stream(stream: &str, replacements: &ReversibleMap) -> String {
    let mut out = String::with_capacity(stream.len());
    let mut stream_rehydrator = StreamTextRehydrator::default();
    let original_preview = readable_event_stream_preview(stream);
    let restored_original_preview = replacements.restore_text(&original_preview);
    for line in stream.split_inclusive('\n') {
        let (line_without_newline, newline) = line
            .strip_suffix('\n')
            .map_or((line, ""), |stripped| (stripped, "\n"));
        if let Some(payload) = line_without_newline.strip_prefix("data:") {
            let leading_ws_len = payload.len() - payload.trim_start().len();
            let leading_ws = &payload[..leading_ws_len];
            let trimmed_payload = payload.trim();
            if trimmed_payload.is_empty() || trimmed_payload == "[DONE]" {
                out.push_str(line);
                continue;
            }
            if let Ok(json) = serde_json::from_str::<Value>(trimmed_payload) {
                let mut rehydrated = json;
                rehydrate_event_stream_json_strings(
                    &mut rehydrated,
                    replacements,
                    &mut stream_rehydrator,
                );
                if let Ok(serialized) = serde_json::to_string(&rehydrated) {
                    out.push_str("data:");
                    out.push_str(leading_ws);
                    out.push_str(&serialized);
                    out.push_str(newline);
                    continue;
                }
            }
            out.push_str("data:");
            out.push_str(leading_ws);
            out.push_str(&replacements.restore_text(trimmed_payload));
            out.push_str(newline);
        } else {
            out.push_str(line);
        }
    }
    let preview = readable_event_stream_preview(&out);
    if preview.contains("__GWV1_")
        || restored_original_preview != original_preview
        || replacements.restore_text(&preview) != preview
    {
        return rehydrate_event_stream_as_assembled_text(stream, replacements);
    }
    out
}

#[derive(Default)]
struct StreamTextRehydrator {
    carry: String,
}

impl StreamTextRehydrator {
    fn restore_fragment(&mut self, fragment: &str, replacements: &ReversibleMap) -> String {
        let combined = format!("{}{}", self.carry, fragment);
        let (safe, carry) = split_trailing_gateway_placeholder_fragment(&combined);
        self.carry = carry;
        replacements.restore_text(&safe)
    }
}

fn rehydrate_event_stream_json_strings(
    value: &mut Value,
    replacements: &ReversibleMap,
    stream_rehydrator: &mut StreamTextRehydrator,
) {
    match value {
        Value::Object(map) => {
            for key in ["text", "partial_json", "completion"] {
                if let Some(Value::String(text)) = map.get_mut(key) {
                    *text = stream_rehydrator.restore_fragment(text, replacements);
                }
            }
            for (key, child) in map.iter_mut() {
                if matches!(key.as_str(), "text" | "partial_json" | "completion") {
                    continue;
                }
                rehydrate_event_stream_json_strings(child, replacements, stream_rehydrator);
            }
        }
        Value::Array(items) => {
            for item in items {
                rehydrate_event_stream_json_strings(item, replacements, stream_rehydrator);
            }
        }
        Value::String(text) => {
            if text.contains("__GWV1_") || !stream_rehydrator.carry.is_empty() {
                *text = stream_rehydrator.restore_fragment(text, replacements);
            }
        }
        _ => {}
    }
}

fn split_trailing_gateway_placeholder_fragment(input: &str) -> (String, String) {
    let Some(start) = input.rfind("__GWV1_") else {
        return (input.to_string(), String::new());
    };
    let tail = &input[start..];
    if is_complete_gateway_placeholder(tail) || !is_gateway_placeholder_prefix(tail) {
        return (input.to_string(), String::new());
    }
    (input[..start].to_string(), tail.to_string())
}

fn is_complete_gateway_placeholder(value: &str) -> bool {
    regex::Regex::new(r"^__GWV1_[A-Z0-9_]+_\d{4}_[A-F0-9]{4}__$")
        .map(|regex| regex.is_match(value))
        .unwrap_or(false)
}

fn is_gateway_placeholder_prefix(value: &str) -> bool {
    value.starts_with("__GWV1_")
        && value
            .chars()
            .all(|ch| ch == '_' || ch.is_ascii_uppercase() || ch.is_ascii_digit())
}

fn rehydrate_event_stream_as_assembled_text(stream: &str, replacements: &ReversibleMap) -> String {
    let assembled = readable_event_stream_preview(stream);
    let restored = replacements.restore_text(&assembled);
    let mut injected = false;
    let mut out = String::with_capacity(stream.len().max(restored.len()));

    for line in stream.split_inclusive('\n') {
        let (line_without_newline, newline) = line
            .strip_suffix('\n')
            .map_or((line, ""), |stripped| (stripped, "\n"));
        let Some(payload) = line_without_newline.strip_prefix("data:") else {
            out.push_str(line);
            continue;
        };
        let leading_ws_len = payload.len() - payload.trim_start().len();
        let leading_ws = &payload[..leading_ws_len];
        let trimmed_payload = payload.trim();
        if trimmed_payload.is_empty() || trimmed_payload == "[DONE]" {
            out.push_str(line);
            continue;
        }
        if let Ok(mut json) = serde_json::from_str::<Value>(trimmed_payload) {
            if replace_stream_text_fields_with_assembled(&mut json, &restored, &mut injected) {
                if let Ok(serialized) = serde_json::to_string(&json) {
                    out.push_str("data:");
                    out.push_str(leading_ws);
                    out.push_str(&serialized);
                    out.push_str(newline);
                    continue;
                }
            }
        }
        out.push_str("data:");
        out.push_str(leading_ws);
        out.push_str(&replacements.restore_text(trimmed_payload));
        out.push_str(newline);
    }
    out
}

fn replace_stream_text_fields_with_assembled(
    value: &mut Value,
    assembled: &str,
    injected: &mut bool,
) -> bool {
    match value {
        Value::Object(map) => {
            let mut changed = false;
            for key in ["text", "completion", "partial_json"] {
                if let Some(Value::String(text)) = map.get_mut(key) {
                    if !text.is_empty() {
                        if !*injected {
                            *text = assembled.to_string();
                            *injected = true;
                        } else {
                            text.clear();
                        }
                        changed = true;
                    }
                }
            }
            for child in map.values_mut() {
                changed |= replace_stream_text_fields_with_assembled(child, assembled, injected);
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= replace_stream_text_fields_with_assembled(item, assembled, injected);
            }
            changed
        }
        _ => false,
    }
}

fn count_gateway_placeholders(bytes: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return 0;
    };
    let Ok(regex) = regex::Regex::new(r"_?GWV1_[A-Z0-9_]+_\d{4}_[A-F0-9]{4}__") else {
        return 0;
    };
    regex.find_iter(text).count()
}

fn count_gateway_placeholders_deep(headers: &[(String, String)], bytes: &[u8]) -> usize {
    let direct = count_gateway_placeholders(bytes);
    if !is_event_stream_response(headers) {
        return direct;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return direct;
    };
    direct + count_gateway_placeholders(readable_event_stream_preview(text).as_bytes())
}

fn json_response(status: u16, reason: &str, body: Value) -> HttpResponse {
    let body = serde_json::to_vec(&body).unwrap_or_default();
    HttpResponse {
        status,
        reason: reason.to_string(),
        headers: vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("content-length".to_string(), body.len().to_string()),
        ],
        body,
    }
}

#[allow(dead_code)]
fn basic_auth_header(username: &str, password: &str) -> String {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    format!("Basic {encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fail_open_aliases() {
        assert_eq!(MitmFailMode::parse("open").unwrap(), MitmFailMode::Open);
        assert_eq!(
            MitmFailMode::parse("fail-open").unwrap(),
            MitmFailMode::Open
        );
        assert_eq!(
            MitmFailMode::parse("passthrough").unwrap(),
            MitmFailMode::Open
        );
    }

    #[test]
    fn parses_fail_closed_aliases() {
        assert_eq!(MitmFailMode::parse("closed").unwrap(), MitmFailMode::Closed);
        assert_eq!(
            MitmFailMode::parse("fail_closed").unwrap(),
            MitmFailMode::Closed
        );
        assert_eq!(MitmFailMode::parse("block").unwrap(), MitmFailMode::Closed);
    }

    #[test]
    fn rejects_unknown_fail_mode() {
        assert!(MitmFailMode::parse("mystery").is_err());
    }

    #[test]
    fn rehydrates_json_response_body() {
        let mut replacements = ReversibleMap::default();
        let password = replacements.replacement_for("llallalal", "[SECRET_PASSWORD]");
        let headers = vec![("content-type".to_string(), "application/json".to_string())];
        let body = format!(r#"{{"content":[{{"text":"password: \"{password}\""}}]}}"#);

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::JsonSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();

        assert!(rehydrated.contains("password: \\\"llallalal\\\""));
        assert!(!rehydrated.contains("__GWV1_SECRET_PASSWORD_"));
    }

    #[test]
    fn rehydrates_event_stream_response_body() {
        let mut replacements = ReversibleMap::default();
        let password = replacements.replacement_for("llallalal", "[SECRET_PASSWORD]");
        let db_url = replacements.replacement_for(
            "postgres://admin:SuperSecret123@10.10.10.5:5432/corebank",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let data = serde_json::json!({
            "delta": {
                "text": format!("password: \"{password}\" DATABASE_URL={db_url}")
            }
        });
        let body = format!("event: content_block_delta\ndata: {data}\n\n");

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();

        assert!(rehydrated.contains("password: \\\"llallalal\\\""));
        assert!(
            rehydrated
                .contains("DATABASE_URL=postgres://admin:SuperSecret123@10.10.10.5:5432/corebank")
        );
        assert!(!rehydrated.contains("__GWV1_SECRET_PASSWORD_"));
    }

    #[test]
    fn rehydrates_event_stream_placeholders_split_across_chunks() {
        let mut replacements = ReversibleMap::default();
        let token = replacements.replacement_for("tok_live_abc123", "[SECRET_TOKEN]");
        let db_url = replacements.replacement_for(
            "postgres://ledger:LedgerPass_0502@10.30.40.50:5432/ledger_prod",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let token_split = token.split_at(12);
        let db_split = db_url.split_at(24);
        let chunks = [
            token_split.0,
            token_split.1,
            " dsn=",
            db_split.0,
            db_split.1,
        ];
        let body = chunks
            .iter()
            .map(|chunk| {
                let data = serde_json::json!({ "delta": { "text": chunk } });
                format!("event: content_block_delta\ndata: {data}\n\n")
            })
            .collect::<String>();

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();
        let preview = readable_event_stream_preview(&rehydrated);

        assert!(preview.contains("tok_live_abc123"));
        assert!(
            preview.contains("dsn=postgres://ledger:LedgerPass_0502@10.30.40.50:5432/ledger_prod"),
            "{preview}"
        );
        assert!(!rehydrated.contains("__GWV1_"));
    }

    #[test]
    fn assembled_event_stream_fallback_removes_placeholders_from_preview() {
        let mut replacements = ReversibleMap::default();
        let db_url = replacements.replacement_for(
            "postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let chunks = [
            "```diff\n-",
            db_url.as_str(),
            "\n+postgres://",
            "__GWV1_DB_USER_0001_5735__:LocalBill_0502@10.12.3.44:5432/__GWV1_DB_NAME_0001_B61F__",
            "\n```",
        ];
        let body = chunks
            .iter()
            .map(|chunk| {
                let data = serde_json::json!({ "delta": { "text": chunk } });
                format!("event: content_block_delta\ndata: {data}\n\n")
            })
            .collect::<String>();

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();
        let preview = readable_event_stream_preview(&rehydrated);

        assert!(!preview.contains("__GWV1_"), "{preview}");
        assert!(preview.contains("LocalBill_0502"));
        assert!(preview.contains("10.12.3.44"));
    }

    #[test]
    fn event_stream_fallback_restores_semantic_partial_database_urls() {
        let mut replacements = ReversibleMap::default();
        replacements.replacement_for(
            "DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local",
            "DATABASE_URL=postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let chunks = [
            "```diff\n-export postgres://B379__:LocalBill_0502@10.12.3.44:5432/\n",
            "+export DATABASE_URL=postgres://billing_local:_E2FB__@10.12.3.44:5432/billing_local\n```",
        ];
        let body = chunks
            .iter()
            .map(|chunk| {
                let data = serde_json::json!({ "delta": { "text": chunk } });
                format!("event: content_block_delta\ndata: {data}\n\n")
            })
            .collect::<String>();

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();
        let preview = readable_event_stream_preview(&rehydrated);

        assert!(!preview.contains("__GWV1_"), "{preview}");
        assert!(!preview.contains("postgres://:"), "{preview}");
        assert!(!preview.contains("billing_local:@"), "{preview}");
        assert_eq!(
            preview
                .matches("postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local")
                .count(),
            2,
            "{preview}"
        );
    }

    #[test]
    fn event_stream_fallback_restores_split_non_database_placeholders() {
        let mut replacements = ReversibleMap::default();
        let inn = replacements.replacement_for("302145678", "[INN]");
        let host = replacements.replacement_for("corp-core.prod.local", "[INTERNAL_HOST]");
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let (host_left, host_right) = host.split_at(10);
        let (inn_left, inn_right) = inn.split_at(12);
        let chunks = [
            "CORE_API=https://",
            host_left,
            host_right,
            "/v1 INN ",
            inn_left,
            inn_right,
        ];
        let body = chunks
            .iter()
            .map(|chunk| {
                let data = serde_json::json!({ "delta": { "text": chunk } });
                format!("event: content_block_delta\ndata: {data}\n\n")
            })
            .collect::<String>();

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();
        let preview = readable_event_stream_preview(&rehydrated);

        assert_eq!(
            preview,
            "CORE_API=https://corp-core.prod.local/v1 INN 302145678"
        );
        assert!(!preview.contains("ERNAL"), "{preview}");
        assert!(!preview.contains("0001"), "{preview}");
        assert!(!preview.contains("__GWV1_"), "{preview}");
    }

    #[test]
    fn event_stream_fallback_restores_single_leading_underscore_placeholders() {
        let mut replacements = ReversibleMap::default();
        let aws_access_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let api_key = replacements.replacement_for(&aws_access_key, "[API_KEY]");
        let secret = replacements.replacement_for("whsec_support_case_9021", "[SECRET]");
        let headers = vec![(
            "content-type".to_string(),
            "text/event-stream; charset=utf-8".to_string(),
        )];
        let mutated_api_key = api_key.replacen("__GWV1_", "_GWV1_", 1);
        let mutated_secret = secret.replacen("__GWV1_", "_GWV1_", 1);
        let chunks = [
            format!("S3 access key {mutated_api_key}\n"),
            format!("Webhook secret {mutated_secret}"),
        ];
        let body = chunks
            .iter()
            .map(|chunk| {
                let data = serde_json::json!({ "delta": { "text": chunk } });
                format!("event: content_block_delta\ndata: {data}\n\n")
            })
            .collect::<String>();

        let outcome = rehydrate_response_body(&headers, body.as_bytes(), &replacements).unwrap();
        assert_eq!(outcome.status, RehydrationStatus::EventStreamSafe);
        assert_eq!(outcome.unrestored_placeholders, 0);
        let rehydrated = String::from_utf8(outcome.body).unwrap();
        let preview = readable_event_stream_preview(&rehydrated);

        assert!(
            preview.contains(&format!("S3 access key {aws_access_key}")),
            "{preview}"
        );
        assert!(
            preview.contains("Webhook secret whsec_support_case_9021"),
            "{preview}"
        );
        assert!(!preview.contains("GWV1_"), "{preview}");
    }

    #[test]
    fn extracts_readable_text_from_event_stream() {
        let body = "event: content_block_delta\ndata: {\"delta\":{\"text\":\"Привет, \"}}\n\nevent: content_block_delta\ndata: {\"delta\":{\"text\":\"мир\"}}\n\n";

        assert_eq!(readable_event_stream_preview(body), "Привет, мир");
    }

    #[test]
    fn extracts_readable_text_from_claude_web_content_arrays() {
        let body = "event: message_delta\ndata: {\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"Первый \"},{\"type\":\"text\",\"text\":\"кусок\"}]}}\n\nevent: completion\ndata: {\"completion\":\" и completion\"}\n\n";

        assert_eq!(
            readable_event_stream_preview(body),
            "Первый кусок и completion"
        );
    }

    #[test]
    fn event_stream_preview_ignores_tool_input_file_text() {
        let tool_input = serde_json::json!({
            "type": "content_block_start",
            "content_block": {
                "type": "tool_use",
                "name": "create_file",
                "input": {
                    "path": "/tmp/generated.rs",
                    "file_text": "fn leaked_protocol_noise() {}"
                }
            }
        });
        let text_delta = serde_json::json!({
            "type": "content_block_delta",
            "delta": {
                "type": "text_delta",
                "text": "Готово: файл создан и проект собран."
            }
        });
        let body = format!(
            "event: content_block_start\ndata: {tool_input}\n\nevent: content_block_delta\ndata: {text_delta}\n\n"
        );

        assert_eq!(
            readable_event_stream_preview(&body),
            "Готово: файл создан и проект собран."
        );
    }

    #[test]
    fn falls_back_to_sse_payload_when_text_shape_is_unknown() {
        let body = "event: mystery\ndata: {\"unknown\":{\"value\":\"abc\"}}\n\n";

        assert_eq!(
            readable_event_stream_preview(body),
            "{\"unknown\":{\"value\":\"abc\"}}"
        );
    }

    #[test]
    fn detects_claude_web_completion_endpoint() {
        let request = HttpRequest {
            method: "POST".to_string(),
            target: "/api/organizations/org/chat_conversations/chat/completion".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };

        assert!(is_claude_web_completion("claude.ai", &request));
        assert!(!is_claude_web_completion("api.anthropic.com", &request));
    }

    #[test]
    fn detects_versioned_anthropic_json_posts_without_endpoint_hardcoding() {
        let messages = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/messages".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        };
        assert!(is_anthropic_ai_json_request("api.anthropic.com", &messages));

        let claude_code_compact = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/b".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: br#"{"model":"claude-test","messages":[{"role":"user","content":"DATABASE_URL=postgres://u:p@10.0.0.1:5432/db"}]}"#.to_vec(),
        };
        assert!(is_anthropic_ai_json_request(
            "a-api.anthropic.com",
            &claude_code_compact
        ));

        let claude_code_text_payload = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/b".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"payload":{"text":"create scanner with DATABASE_URL=postgres://u:p@10.0.0.1:5432/db"}}"#
                .to_vec(),
        };
        assert!(is_anthropic_ai_json_request(
            "a-api.anthropic.com",
            &claude_code_text_payload
        ));

        let future_v2_route = HttpRequest {
            method: "POST".to_string(),
            target: "/v2/responses".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"input":"hi"}"#.to_vec(),
        };
        assert!(is_anthropic_ai_json_request(
            "a-api.anthropic.com",
            &future_v2_route
        ));
    }

    #[test]
    fn skips_non_versioned_anthropic_service_routes() {
        let settings = HttpRequest {
            method: "GET".to_string(),
            target: "/api/claude_code/settings".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(!is_anthropic_ai_json_request(
            "api.anthropic.com",
            &settings
        ));

        let oauth_token = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/oauth/token".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"client_id":"cid","grant_type":"authorization_code","code":"secret-code"}"#
                .to_vec(),
        };
        assert!(!is_anthropic_ai_json_request(
            "api.anthropic.com",
            &oauth_token
        ));

        let telemetry_batch = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/b".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"batch":[{"event":"Loaded Claude Code","properties":{"token":"not-a-prompt"}}]}"#
                .to_vec(),
        };
        assert!(!is_anthropic_ai_json_request(
            "a-api.anthropic.com",
            &telemetry_batch
        ));

        let non_json_upload = HttpRequest {
            method: "POST".to_string(),
            target: "/v1/files".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: vec![0, 1, 2, 3],
        };
        assert!(!is_anthropic_ai_json_request(
            "api.anthropic.com",
            &non_json_upload
        ));
    }

    #[test]
    fn wildcard_host_matches_are_suffix_bounded() {
        assert!(host_matches("*.anthropic.com", "api.anthropic.com"));
        assert!(host_matches("*.anthropic.com", "a-api.anthropic.com"));
        assert!(host_matches("*.anthropic.com", "anthropic.com"));
        assert!(!host_matches("*.anthropic.com", "evil-anthropic.com"));
        assert!(!host_matches("*.anthropic.com", "anthropic.com.evil.test"));
    }

    #[test]
    fn intercept_cert_names_include_wildcard_and_base_domain() {
        let names = intercept_cert_names_from_env_value("claude.ai,*.anthropic.com,*.claude.ai,*");
        assert_eq!(
            names,
            vec![
                "claude.ai".to_string(),
                "*.anthropic.com".to_string(),
                "anthropic.com".to_string(),
                "*.claude.ai".to_string(),
            ]
        );
    }

    #[test]
    fn transparent_domains_split_commas_and_whitespace() {
        let domains = transparent_domains_from_value(
            "claude.ai api.anthropic.com,\na-api.anthropic.com\tanthropic.com",
        );
        assert_eq!(
            domains,
            vec![
                "claude.ai".to_string(),
                "api.anthropic.com".to_string(),
                "a-api.anthropic.com".to_string(),
                "anthropic.com".to_string(),
            ]
        );
    }

    #[test]
    fn extracts_conversation_session_id_from_claude_target() {
        assert_eq!(
            conversation_session_id(
                "/api/organizations/org/chat_conversations/abc-123/completion?x=1"
            )
            .as_deref(),
            Some("claude:web:abc-123")
        );
    }

    #[test]
    fn detects_conversation_purge_requests() {
        let delete_request = HttpRequest {
            method: "DELETE".to_string(),
            target: "/api/organizations/org/chat_conversations/abc-123".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(is_conversation_purge_request("claude.ai", &delete_request));

        let archive_request = HttpRequest {
            method: "PATCH".to_string(),
            target: "/api/organizations/org/chat_conversations/abc-123".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: br#"{"archived":true}"#.to_vec(),
        };
        assert!(is_conversation_purge_request("claude.ai", &archive_request));
    }

    #[test]
    fn replacement_session_store_scopes_and_purges_sessions() {
        let mut store = ReplacementSessionStore::default();
        let mut first = ReversibleMap::default();
        let secret = first.replacement_for("alpha-secret", "[SECRET_TOKEN]");
        store.set_session_replacements("chat-a", first, 100, 10);
        store.set_session_replacements("chat-b", ReversibleMap::default(), 100, 10);

        assert_eq!(store.session_count(), 2);
        assert!(
            store
                .session_replacements("chat-a", 105, 10)
                .restore_text(&secret)
                .contains("alpha-secret")
        );
        assert_eq!(store.purge_expired(111), 1);
        assert_eq!(store.session_count(), 1);
        assert!(store.purge_session("chat-a"));
        assert_eq!(store.session_count(), 0);
    }

    #[test]
    fn encrypted_replacement_store_round_trips() {
        let key = [7u8; 32];
        let mut store = ReplacementSessionStore::default();
        let mut replacements = ReversibleMap::default();
        let token = replacements.replacement_for("secret-value", "[SECRET_TOKEN]");
        store.set_session_replacements("chat-a", replacements, 100, 60);

        let json = store.to_json_pretty().unwrap();
        let encrypted = encrypt_replacement_store_if_needed(&json, Some(&key)).unwrap();
        assert!(!encrypted.contains("secret-value"));
        assert!(!encrypted.contains(&token));

        let decrypted = decrypt_replacement_store_if_needed(&encrypted, Some(&key)).unwrap();
        let restored = ReplacementSessionStore::from_json(&decrypted).unwrap();
        assert_eq!(restored.session_count(), 1);
        assert_eq!(restored.replacement_count(), 1);
    }
}
