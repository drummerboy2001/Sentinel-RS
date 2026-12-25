use serde::{Deserialize, Serialize};

use crate::scanner::http::HttpScanResult;

/// Niveau de sévérité d'un résultat de sécurité.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

/// État de validation d'un résultat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FindingStatus {
    Observation,
    NeedsVerification,
    Confirmed,
}

/// Élément de preuve technique associé à un résultat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingEvidence {
    pub source: String,
    pub description: String,
    pub observed_value: Option<String>,
}

/// Résultat de sécurité standardisé.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub status: FindingStatus,
    pub evidence: Vec<FindingEvidence>,
    pub recommendation: Option<String>,
}

/// Convertit les résultats HTTP en observations structurées.
pub fn http_results_to_findings(result: &HttpScanResult) -> Vec<Finding> {
    let mut findings = Vec::new();

    let headers = &result.security_headers;

    let security_headers = [
        (
            "strict_transport_security",
            "Strict-Transport-Security",
            headers.strict_transport_security,
        ),
        (
            "content_security_policy",
            "Content-Security-Policy",
            headers.content_security_policy,
        ),
        (
            "x_content_type_options",
            "X-Content-Type-Options",
            headers.x_content_type_options,
        ),
        (
            "x_frame_options",
            "X-Frame-Options",
            headers.x_frame_options,
        ),
        (
            "referrer_policy",
            "Referrer-Policy",
            headers.referrer_policy,
        ),
    ];

    for (id, header_name, present) in security_headers {
        if !present {
            findings.push(Finding {
                id: id.to_string(),
                title: format!("En-tête HTTP absent : {}", header_name),
                description: format!("Le serveur ne renvoie pas l'en-tête HTTP {}.", header_name),
                severity: Severity::Info,
                status: FindingStatus::NeedsVerification,
                evidence: vec![FindingEvidence {
                    source: "HTTP Scanner".to_string(),
                    description: format!(
                        "Absence de l'en-tête {} dans la réponse HTTP.",
                        header_name
                    ),
                    observed_value: Some("Absent".to_string()),
                }],
                recommendation: Some(format!(
                    "Vérifier si l'en-tête {} est nécessaire pour cette application.",
                    header_name
                )),
            });
        }
    }

    findings
}
