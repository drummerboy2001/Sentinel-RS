use sentinel_rs::analyzer::models::{Finding, FindingEvidence, FindingStatus, Severity};
use sentinel_rs::reporting::json::generate_json_report;

#[test]
fn generates_valid_json_report() {
    let findings = vec![Finding {
        id: "test-001".to_string(),
        title: "Test de sécurité".to_string(),
        description: "Observation de test".to_string(),
        severity: Severity::Info,
        status: FindingStatus::NeedsVerification,
        evidence: vec![FindingEvidence {
            source: "HTTP Scanner".to_string(),
            description: "En-tête absent".to_string(),
            observed_value: Some("Absent".to_string()),
        }],
        recommendation: Some("Vérifier la configuration".to_string()),
    }];

    let report = generate_json_report(&findings).expect("La génération JSON devrait réussir");

    let parsed: serde_json::Value =
        serde_json::from_str(&report).expect("Le rapport devrait être un JSON valide");

    assert_eq!(parsed[0]["id"], "test-001");
    assert_eq!(parsed[0]["title"], "Test de sécurité");
    assert_eq!(parsed[0]["status"], "NeedsVerification");
    assert_eq!(parsed[0]["severity"], "Info");
}
