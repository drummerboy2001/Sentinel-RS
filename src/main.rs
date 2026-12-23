use anyhow::Result;

use sentinel_rs::analyzer::ai::AiAnalyzer;
use sentinel_rs::config::AppConfig;
use sentinel_rs::integrations::ollama::OllamaClient;

#[tokio::main]
async fn main() -> Result<()> {
    let config = AppConfig::load("config/config.toml")?;

    println!("=================================");
    println!("       SENTINEL-RS v0.1.0");
    println!("=================================");

    let ollama = OllamaClient::new(
        config.ai.base_url.clone(),
        config.ai.model.clone(),
        config.ai.temperature,
        config.ai.context_size,
        config.ai.max_tokens,
    )?;

    let analyzer = AiAnalyzer::new(ollama);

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
