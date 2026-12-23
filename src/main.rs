use anyhow::Result;

use sentinel_rs::analyzer::ai::AiAnalyzer;
use sentinel_rs::integrations::ollama::OllamaClient;

#[tokio::main]
async fn main() -> Result<()> {
    println!("=================================");
    println!("       SENTINEL-RS v0.1.0");
    println!("=================================");

    let ollama = OllamaClient::new(
        "http://127.0.0.1:11434".to_string(),
        "qwen3.5:4b".to_string(),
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
