use sentinel_rs::analyzer::models::{FindingStatus, Severity, http_results_to_findings};
use sentinel_rs::scanner::http::{HttpScanResult, SecurityHeaders};

#[test]
fn detects_missing_security_headers() {
    let result = HttpScanResult {
        target: "http://127.0.0.1:8080".to_string(),
        final_url: "http://127.0.0.1:8080".to_string(),
        status: 200,
        server: Some("TestServer".to_string()),
        https: false,
        security_headers: SecurityHeaders {
            strict_transport_security: false,
            content_security_policy: false,
            x_content_type_options: true,
            x_frame_options: true,
            referrer_policy: true,
        },
    };

    let findings = http_results_to_findings(&result);

    assert_eq!(findings.len(), 2);

    for finding in &findings {
        assert!(matches!(finding.severity, Severity::Info));
        assert!(matches!(finding.status, FindingStatus::NeedsVerification));
        assert!(!matches!(finding.status, FindingStatus::Confirmed));
        assert!(!finding.evidence.is_empty());
    }
}

#[test]
fn returns_no_findings_when_all_headers_are_present() {
    let result = HttpScanResult {
        target: "http://127.0.0.1:8080".to_string(),
        final_url: "http://127.0.0.1:8080".to_string(),
        status: 200,
        server: Some("TestServer".to_string()),
        https: false,
        security_headers: SecurityHeaders {
            strict_transport_security: true,
            content_security_policy: true,
            x_content_type_options: true,
            x_frame_options: true,
            referrer_policy: true,
        },
    };

    let findings = http_results_to_findings(&result);

    assert!(findings.is_empty());
}
