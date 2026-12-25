use crate::analyzer::models::Finding;
use anyhow::{Context, Result};

/// Génère un rapport JSON à partir des résultats de sécurité.
pub fn generate_json_report(findings: &[Finding]) -> Result<String> {
    serde_json::to_string_pretty(findings).context("Impossible de générer le rapport JSON")
}
