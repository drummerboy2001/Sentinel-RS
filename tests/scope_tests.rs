use sentinel_rs::security::scope::ScopeValidator;

#[test]
fn allows_authorized_localhost() {
    let scope = ScopeValidator::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]);

    assert!(scope.validate("http://localhost:8080").is_ok());
    assert!(scope.validate("http://127.0.0.1:3000").is_ok());
}

#[test]
fn rejects_unauthorized_host() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()]);

    assert!(scope.validate("https://example.com").is_err());
}

#[test]
fn rejects_unsupported_protocol() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()]);

    assert!(scope.validate("ftp://localhost").is_err());
}

#[test]
fn rejects_credentials_in_url() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()]);

    assert!(scope.validate("http://user:password@localhost").is_err());
}

#[test]
fn rejects_subdomain_not_explicitly_authorized() {
    let scope = ScopeValidator::new(vec!["example.com".to_string()]);

    assert!(scope.validate("https://api.example.com").is_err());
}
