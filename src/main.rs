use anyhow::{Context, Result};

use sentinel_rs::analyzer::ai::AiAnalyzer;
use sentinel_rs::analyzer::models::http_results_to_findings;
use sentinel_rs::config::AppConfig;
use sentinel_rs::integrations::ollama::OllamaClient;
use sentinel_rs::reporting::json::generate_json_report;
use sentinel_rs::scanner::http::HttpScanner;
use sentinel_rs::security::scope::ScopeValidator;

use std::fs;
use std::path::Path;

#[tokio::main]
async fn main() -> Result<()> {
    // Chargement de la configuration
    let config = AppConfig::load("config/config.toml")?;

    println!("=================================");
    println!("       SENTINEL-RS v0.1.0");
    println!("=================================");

    println!("\nConfiguration chargée avec succès.");
    println!("Modèle IA : {}", config.ai.model);
    println!("Mode passif : {}", config.security.passive_mode);

    // Refuser le scan si le mode passif est désactivé.
    if !config.security.passive_mode {
        anyhow::bail!("Le mode passif doit être activé pour ce premier audit.");
    }

    // Initialisation du contrôle de périmètre
    let scope = ScopeValidator::new(
        config.scope.allowed_hosts.clone(),
        config.scope.allowed_ports.clone(),
    );

    // Cible locale de démonstration
    let target = "http://127.0.0.1:8000";

    // Vérification préalable de la cible
    scope.validate(target)?;

    println!("\nCible autorisée : {}", target);

    // Initialisation du scanner HTTP
    let scanner = HttpScanner::new(config.scanner.timeout_seconds, scope)?;

    println!("Scanner HTTP : initialisé");
    println!("\n========== SCAN HTTP ==========");

    // Exécution du scan réel
    let scan_result = scanner
        .scan(target)
        .await
        .context("Le scan HTTP a échoué")?;

    println!("URL finale : {}", scan_result.final_url);
    println!("Statut HTTP : {}", scan_result.status);
    println!("HTTPS : {}", scan_result.https);
    println!("Serveur : {:?}", scan_result.server);

    // Conversion des résultats en observations structurées
    let findings = http_results_to_findings(&scan_result);

    println!("\nObservations détectées : {}", findings.len());

    // Création du dossier de rapports
    let reports_dir = Path::new("reports");

    fs::create_dir_all(reports_dir).context("Impossible de créer le dossier reports")?;

    // Génération du rapport JSON
    let report = generate_json_report(&findings)?;

    let report_path = reports_dir.join("latest.json");

    fs::write(&report_path, &report).context("Impossible d'écrire le rapport JSON")?;

    println!("\n========== RAPPORT JSON ==========");
    println!("Rapport enregistré : {}", report_path.display());

    // Préparation des observations pour l'analyse IA
    let findings_json = serde_json::to_string_pretty(&findings)?;

    println!("\n========== ANALYSE IA ==========");

    // Initialisation du client Ollama
    let ai_result = OllamaClient::new(
        config.ai.base_url.clone(),
        config.ai.model.clone(),
        config.ai.temperature,
        config.ai.context_size,
        config.ai.max_tokens,
    )
      .map(AiAnalyzer::new);

    match ai_result {
        Ok(analyzer) => match analyzer.analyze(&findings_json).await {
            Ok(analysis) => {
                println!("{}", analysis);
            }
            Err(error) => {
                eprintln!("Analyse IA indisponible : {:#}", error);
                eprintln!("Le rapport JSON reste disponible.");
            }
        },
        Err(error) => {
            eprintln!("Initialisation Ollama impossible : {:#}", error);
            eprintln!("Le rapport JSON reste disponible.");
        }
    }

    println!("\n=================================");
    println!("       AUDIT TERMINÉ      ");
    println!("=================================");

    Ok(())
}
