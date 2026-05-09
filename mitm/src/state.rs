use reqwest::Client;
use sqlx::postgres::PgPoolOptions;
use std::path::Path;

use crate::{
    audit::repository::AuditRepository, classifier::local_llm::LocalClassifier, config::Config,
    scanner::engine::ScannerEngine,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub http: Client,
    pub scanner: ScannerEngine,
    pub local_classifier: LocalClassifier,
    pub audit: AuditRepository,
}

impl AppState {
    pub async fn new(config: Config) -> anyhow::Result<Self> {
        let db = PgPoolOptions::new()
            .max_connections(5)
            .connect(&config.database_url)
            .await?;
        sqlx::migrate::Migrator::new(Path::new("./migrations"))
            .await?
            .run(&db)
            .await?;

        let scanner = ScannerEngine::new(config.scanner_features.clone())?;
        let local_classifier = LocalClassifier::new(config.local_classifier.clone())?;
        let http = Client::builder().no_proxy().build()?;

        Ok(Self {
            config,
            http,
            scanner,
            local_classifier,
            audit: AuditRepository::new(db.clone()),
        })
    }
}
