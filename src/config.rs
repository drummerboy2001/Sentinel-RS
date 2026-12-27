use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub application: ApplicationConfig,
    pub ai: AiConfig,
    pub scanner: ScannerConfig,
    pub security: SecurityConfig,
    pub scope: ScopeConfig,
}

#[derive(Debug, Deserialize)]
pub struct ApplicationConfig {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
pub struct AiConfig {
    pub provider: String,
    pub base_url: String,
    pub model: String,
    pub temperature: f32,
    pub context_size: u32,
    pub max_tokens: u32,
}

#[derive(Debug, Deserialize)]
pub struct ScannerConfig {
    pub timeout_seconds: u64,
    pub max_concurrent_scans: usize,
}

#[derive(Debug, Deserialize)]
pub struct SecurityConfig {
    pub passive_mode: bool,
}

#[derive(Debug, Deserialize)]
pub struct ScopeConfig {
    pub allowed_hosts: Vec<String>,
    pub allowed_ports: Vec<u16>,
}

impl AppConfig {
    pub fn load(path: &str) -> Result<Self> {
        let content =
            fs::read_to_string(path).context("Impossible de lire le fichier de configuration")?;

        let config: Self = toml::from_str(&content).context("Configuration TOML invalide")?;

        Ok(config)
    }
}
