use anyhow::Result;

use crate::integrations::ollama::OllamaClient;

pub struct AiAnalyzer {
    ollama: OllamaClient,
}

impl AiAnalyzer {
    pub fn new(ollama: OllamaClient) -> Self {
        Self { ollama }
    }

    pub async fn analyze(&self, findings: &str) -> Result<String> {
        let prompt = format!(
            "Analyse les résultats de sécurité suivants :\n\n{}\n\n\
            Identifie les risques potentiels, \
            les éléments qui nécessitent une vérification, \
            les preuves disponibles et les recommandations. \
            Ne considère jamais une hypothèse comme une vulnérabilité confirmée.",
            findings
        );

        self.ollama.ask(&prompt).await
    }
}
