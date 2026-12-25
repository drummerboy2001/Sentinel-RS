use serde::{Deserialize, Serialize};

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