use std::net::SocketAddr;

use ai_sanitization_gateway::{api::router, config::Config, state::AppState};
use http::{
    HeaderName, HeaderValue, Method,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use tokio::net::TcpListener;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let config = Config::from_env()?;

    tracing_subscriber::registry()
        .with(EnvFilter::new(&config.log_level))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let state = AppState::new(config.clone()).await?;
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            is_allowed_admin_origin(origin)
        }))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("x-admin-role"),
            HeaderName::from_static("x-admin-token"),
            HeaderName::from_static("x-ai-gateway-id-token"),
            HeaderName::from_static("x-ai-gateway-user"),
            HeaderName::from_static("x-ai-gateway-email"),
            HeaderName::from_static("x-ai-gateway-groups"),
            HeaderName::from_static("x-ai-gateway-app"),
            HeaderName::from_static("x-ai-gateway-source"),
            HeaderName::from_static("x-ai-gateway-source-host"),
            HeaderName::from_static("x-ai-gateway-service-account"),
        ]);
    let app = router(state).layer(cors).layer(TraceLayer::new_for_http());
    let addr: SocketAddr = format!("{}:{}", config.app_host, config.app_port).parse()?;
    let listener = TcpListener::bind(addr).await?;

    tracing::info!(%addr, "AI Sanitization Gateway listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn is_allowed_admin_origin(origin: &HeaderValue) -> bool {
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    matches!(
        origin,
        "http://127.0.0.1:5173"
            | "http://localhost:5173"
            | "http://[::1]:5173"
            | "http://127.0.0.1:4173"
            | "http://localhost:4173"
            | "http://[::1]:4173"
    )
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
