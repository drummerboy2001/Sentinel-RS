use sentinel_rs::security::scope::{ScopeValidator, is_ip_allowed};
use std::net::IpAddr;

#[test]
fn allows_authorized_localhost() {
    let scope = ScopeValidator::new(
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
        vec![80, 443, 8080, 3000],
    );

    assert!(scope.validate("http://localhost:8080").is_ok());
    assert!(scope.validate("http://127.0.0.1:3000").is_ok());
    assert!(scope.validate("https://localhost").is_ok());
}

#[test]
fn rejects_unauthorized_host() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()], vec![80, 443, 8080, 3000]);

    assert!(scope.validate("https://example.com").is_err());
}

#[test]
fn rejects_unsupported_protocol() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()], vec![80, 443, 8080, 3000]);

    assert!(scope.validate("ftp://localhost").is_err());
}

#[test]
fn rejects_credentials_in_url() {
    let scope = ScopeValidator::new(vec!["localhost".to_string()], vec![80, 443, 8080, 3000]);

    assert!(scope.validate("http://user:password@localhost").is_err());
}

#[test]
fn rejects_subdomain_not_explicitly_authorized() {
    let scope = ScopeValidator::new(vec!["example.com".to_string()], vec![80, 443, 8080, 3000]);

    assert!(scope.validate("https://api.example.com").is_err());
}

#[test]
fn rejects_unauthorized_port() {
    let scope = ScopeValidator::new(vec!["127.0.0.1".to_string()], vec![80, 443, 8000]);

    assert!(scope.validate("http://127.0.0.1:9000").is_err());
}

#[test]
fn rejects_private_ipv4_for_non_localhost() {
    let ip: IpAddr = "192.168.1.10".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_cgnat_ipv4_for_non_localhost() {
    let ip: IpAddr = "100.64.0.1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn allows_public_ipv4_for_non_localhost() {
    let ip: IpAddr = "8.8.8.8".parse().unwrap();

    assert!(is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_mapped_private_ipv4_address() {
    let ip: IpAddr = "::ffff:192.168.1.10".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn allows_mapped_public_ipv4_address() {
    let ip: IpAddr = "::ffff:8.8.8.8".parse().unwrap();

    assert!(is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_loopback() {
    let ip: IpAddr = "::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_unique_local() {
    let ip: IpAddr = "fc00::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_link_local() {
    let ip: IpAddr = "fe80::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_multicast() {
    let ip: IpAddr = "ff02::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_documentation_address() {
    let ip: IpAddr = "2001:db8::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_special_protocol_assignment() {
    let ip: IpAddr = "2001::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_6to4_address() {
    let ip: IpAddr = "2002::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_benchmarking_address() {
    let ip: IpAddr = "2001:2::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[test]
fn rejects_ipv6_documentation_3fff() {
    let ip: IpAddr = "3fff::1".parse().unwrap();

    assert!(!is_ip_allowed(ip, "example.com"));
}

#[tokio::test]
async fn rejects_unresolvable_host() {
    let scope = ScopeValidator::new(vec!["sentinel-test.invalid".to_string()], vec![80]);

    let result = scope
        .resolve_and_validate("http://sentinel-test.invalid/")
        .await;

    assert!(result.is_err());
}
