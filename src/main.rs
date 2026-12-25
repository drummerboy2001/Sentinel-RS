use anyhow::Result;

use sentinel_rs::analyzer::ai::AiAnalyzer;
use sentinel_rs::config::AppConfig;
use sentinel_rs::integrations::ollama::OllamaClient;
use sentinel_rs::scanner::http::HttpScanner;
use sentinel_rs::security::scope::ScopeValidator;

#[tokio::main]
async fn main() -> Result<()> {
    // Chargement de la configuration
    let config = AppConfig::load("config/config.toml")?;

    println!("=================================");
    println!("       SENTINEL-RS v0.1.0");
    println!("=================================");

    // Initialisation du client Ollama
    let ollama = OllamaClient::new(
        config.ai.base_url.clone(),
        config.ai.model.clone(),
        config.ai.temperature,
        config.ai.context_size,
        config.ai.max_tokens,
    )?;

    // Initialisation de l'analyseur IA
    let analyzer = AiAnalyzer::new(ollama);

    // Initialisation du contrôle de périmètre
    let scope = ScopeValidator::new(config.scope.allowed_hosts.clone());

    // Initialisation du scanner HTTP
    let _scanner = HttpScanner::new(config.scanner.timeout_seconds, scope)?;

    println!("\nConfiguration chargée avec succès.");
    println!("Modèle IA : {}", config.ai.model);
    println!("Mode passif : {}", config.security.passive_mode);
    println!("Scanner HTTP : initialisé");
    println!("Contrôle de périmètre : actif");

    // Données de démonstration pour l'analyse IA
    let findings = r#"
    {
        "target": "staging.example.com",
        "endpoint": "/api/users",
        "method": "GET",
        "observation": "SQL error returned after an apostrophe"
    }
    "#;

    println!("\nAnalyse de sécurité en cours...\n");

    let result = analyzer.analyze(findings).await?;

    println!("========== ANALYSE IA ==========\n");
    println!("{}", result);

    Ok(())
}
