use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use tokio::net::lookup_host;
use url::Url;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

trait DnsResolver: Send + Sync {
  fn resolve<'a>(
    &'a self,
    host: &'a str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;
}

struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
  fn resolve<'a>(
    &'a self,
    host: &'a str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async move {
      Ok(lookup_host((host, port)).await?.collect())
    })
  }
}

pub struct ScopeValidator {
  allowed_hosts: HashSet<String>,
  allowed_ports: HashSet<u16>,
  dns_resolver: Arc<dyn DnsResolver>,
}

impl ScopeValidator {
  pub fn new(hosts: Vec<String>, ports: Vec<u16>) -> Self {
    Self::with_resolver(hosts, ports, Arc::new(SystemDnsResolver))
  }

  fn with_resolver(
    hosts: Vec<String>,
    ports: Vec<u16>,
    dns_resolver: Arc<dyn DnsResolver>,
  ) -> Self {
    Self {
      allowed_hosts: hosts
        .into_iter()
        .map(|host| host.trim().to_lowercase())
        .collect(),
      allowed_ports: ports.into_iter().collect(),
      dns_resolver,
    }
  }

  pub fn validate(&self, target: &str) -> Result<()> {
    let url = Url::parse(target)?;

    if !matches!(url.scheme(), "http" | "https") {
      bail!("Protocole non autorisé");
    }

    if !url.username().is_empty() || url.password().is_some() {
      bail!("Les identifiants dans l'URL sont interdits");
    }

    let host = url
      .host_str()
      .ok_or_else(|| anyhow::anyhow!("Hôte manquant"))?
      .to_lowercase();

    if !self.allowed_hosts.contains(&host) {
      bail!("Cible hors périmètre : {}", host);
    }

    let port = url
      .port_or_known_default()
      .ok_or_else(|| anyhow::anyhow!("Port impossible à déterminer"))?;

    if !self.allowed_ports.contains(&port) {
      bail!("Port hors périmètre : {}", port);
    }

    Ok(())
  }

  pub async fn resolve_and_validate(&self, target: &str) -> Result<Vec<SocketAddr>> {
    self.validate(target)?;

    let url = Url::parse(target)?;

    let host = url
      .host_str()
      .ok_or_else(|| anyhow::anyhow!("Hôte manquant"))?;

    let port = url
      .port_or_known_default()
      .ok_or_else(|| anyhow::anyhow!("Port impossible à déterminer"))?;

    let addresses = self
      .dns_resolver
      .resolve(host, port)
      .await
      .context("Échec de la résolution DNS")?;

    validate_resolved_addresses(addresses, host)
  }
}

fn validate_resolved_addresses(addresses: Vec<SocketAddr>, host: &str) -> Result<Vec<SocketAddr>> {
  if addresses.is_empty() {
    bail!("Aucune adresse IP obtenue pour {}", host);
  }

  for address in &addresses {
    let ip = address.ip();

    if !is_ip_allowed(ip, host) {
      bail!("Adresse IP interdite pour {} : {}", host, ip);
    }
  }

  Ok(addresses)
}

fn is_ip_in_blocked_ranges(ip: IpAddr) -> bool {
  let blocked_ranges = [
    // IPv4
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",

    // IPv6
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
  ];

  blocked_ranges.iter().any(|range| {
    let network: IpNet = range.parse().expect("CIDR valide");
    network.contains(&ip)
  })
}

pub fn is_ip_allowed(ip: IpAddr, host: &str) -> bool {
  if host == "localhost" || host == "127.0.0.1" {
    return ip.is_loopback();
  }

  match ip {
    IpAddr::V4(_) => !is_ip_in_blocked_ranges(ip),
    IpAddr::V6(ipv6) => {
      if let Some(mapped_ipv4) = ipv6.to_ipv4_mapped() {
        !is_ip_in_blocked_ranges(IpAddr::V4(mapped_ipv4))
      } else {
        let global_unicast = Ipv6NetCheck::is_global_unicast(ipv6);
        global_unicast && !is_ip_in_blocked_ranges(ip)
      }
    }
  }
}

struct Ipv6NetCheck;

impl Ipv6NetCheck {
  fn is_global_unicast(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
  }
}


#[cfg(test)]
mod tests {
  use super::{is_ip_allowed, validate_resolved_addresses};
  use std::net::{IpAddr, SocketAddr};

  #[test]
  fn rejects_empty_address_list() {
    assert!(validate_resolved_addresses(Vec::new(), "example.com").is_err());
  }

  #[test]
  fn accepts_public_ipv4() {
    assert!(is_ip_allowed("8.8.8.8".parse().unwrap(), "example.com"));
  }

  #[test]
  fn rejects_private_ipv4() {
    for ip in ["10.0.0.1", "172.16.0.1", "192.168.1.1"] {
      assert!(!is_ip_allowed(ip.parse().unwrap(), "example.com"), "{ip}");
    }
  }

  #[test]
  fn rejects_special_ipv4() {
    for ip in [
      "127.0.0.1",
      "169.254.1.1",
      "100.64.0.1",
      "192.0.2.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
    ] {
      assert!(!is_ip_allowed(ip.parse().unwrap(), "example.com"), "{ip}");
    }
  }

  #[test]
  fn accepts_public_ipv6() {
    assert!(is_ip_allowed(
      "2606:4700:4700::1111".parse().unwrap(),
      "example.com"
    ));
  }

  #[test]
  fn rejects_special_ipv6() {
    for ip in [
      "::1",
      "::",
      "fe80::1",
      "fc00::1",
      "ff02::1",
      "2001:db8::1",
      "2002::1",
    ] {
      assert!(!is_ip_allowed(ip.parse().unwrap(), "example.com"), "{ip}");
    }
  }

  #[test]
  fn rejects_ipv4_mapped_private_ipv6() {
    let ip: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
    assert!(!is_ip_allowed(ip, "example.com"));
  }

  #[test]
  fn allows_loopback_only_for_explicit_localhost() {
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();

    assert!(is_ip_allowed(loopback, "localhost"));
    assert!(!is_ip_allowed(loopback, "example.com"));
  }

  #[test]
  fn rejects_mixed_public_and_private_dns_answers() {
    let addresses: Vec<SocketAddr> = vec![
      "8.8.8.8:80".parse().unwrap(),
      "192.168.1.10:80".parse().unwrap(),
    ];

    assert!(validate_resolved_addresses(addresses, "example.com").is_err());
  }

  #[test]
  fn rejects_ipv6_non_global_special_ranges() {
    for ip in [
      "2001:1::1",       // Protocol assignments
      "2001:20::1",      // ORCHIDv2
      "2001:db8::1",     // Documentation
      "2002::1",         // 6to4
      "3fff::1",         // Documentation
      "64:ff9b:1::1",    // Local-use translation
      "100::1",          // Discard-only
      "fc00::1",         // Unique local
      "fe80::1",         // Link-local
      "ff02::1",         // Multicast
    ] {
      let address = ip.parse().unwrap();

      assert!(
        !is_ip_allowed(address, "example.com"),
        "Adresse IPv6 spéciale acceptée par erreur : {ip}"
      );
    }
  }

  #[test]
  fn accepts_public_ipv6_address() {
    let address = "2606:4700:4700::1111".parse().unwrap();

    assert!(is_ip_allowed(address, "example.com"));
  }

  #[test]
  fn rejects_well_known_nat64_prefix() {
    for ip in [
      "64:ff9b::192.168.1.1",
      "64:ff9b::10.0.0.1",
    ] {
      let address = ip.parse().unwrap();

      assert!(
        !is_ip_allowed(address, "example.com"),
        "Adresse NAT64 interdite acceptée : {ip}"
      );
    }
  }
}

#[cfg(test)]
mod dns_rebinding_tests {
  use super::{DnsResolver, ScopeValidator};
  use std::collections::VecDeque;
  use std::future::Future;
  use std::io;
  use std::net::SocketAddr;
  use std::pin::Pin;
  use std::sync::{Arc, Mutex};
  use crate::scanner::http::HttpScanner;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  struct SequenceDnsResolver {
    responses: Mutex<VecDeque<Vec<SocketAddr>>>,
  }

  impl SequenceDnsResolver {
    fn new(responses: Vec<Vec<SocketAddr>>) -> Self {
      Self {
        responses: Mutex::new(responses.into()),
      }
    }
  }

  impl DnsResolver for SequenceDnsResolver {
    fn resolve<'a>(
      &'a self,
      _host: &'a str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
      Box::pin(async move {
        self.responses
          .lock()
          .unwrap()
          .pop_front()
          .ok_or_else(|| io::Error::other("Plus de réponses DNS disponibles"))
      })
    }
  }

  #[tokio::test]
  async fn rejects_dns_rebinding_to_private_ip() {
    let resolver = Arc::new(SequenceDnsResolver::new(vec![
      vec!["8.8.8.8:80".parse().unwrap()],
      vec!["192.168.1.10:80".parse().unwrap()],
    ]));

    let validator = ScopeValidator::with_resolver(
      vec!["example.com".to_string()],
      vec![80],
      resolver,
    );

    // Première résolution : adresse publique autorisée.
    let first = validator
      .resolve_and_validate("http://example.com")
      .await
      .unwrap();

    assert_eq!(first[0].ip().to_string(), "8.8.8.8");

    // Deuxième résolution : adresse privée interdite.
    let second = validator
      .resolve_and_validate("http://example.com")
      .await;

    assert!(second.is_err());

    let error = second.unwrap_err().to_string();
    assert!(error.contains("192.168.1.10"));
  }

  #[tokio::test]
  async fn http_scanner_rejects_dns_rebinding_during_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();

    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
      let (mut socket, _) = listener.accept().await.unwrap();

      let mut buffer = [0u8; 1024];
      let _ = socket.read(&mut buffer).await;

      let response = concat!(
      "HTTP/1.1 302 Found\r\n",
      "Location: /\r\n",
      "Content-Length: 0\r\n",
      "Connection: close\r\n",
      "\r\n"
      );

      socket.write_all(response.as_bytes()).await.unwrap();
    });

    let resolver = Arc::new(SequenceDnsResolver::new(vec![
      vec![address],
      vec![SocketAddr::new(
        "192.168.1.10".parse().unwrap(),
        address.port(),
      )],
    ]));

    let validator = ScopeValidator::with_resolver(
      vec!["localhost".to_string()],
      vec![address.port()],
      resolver,
    );

    let scanner = HttpScanner::new(5, validator).unwrap();

    let url = format!("http://localhost:{}/", address.port());

    let result = scanner.scan(&url).await;

    assert!(result.is_err());

    let error = result.unwrap_err().to_string();

    assert!(
      error.contains("192.168.1.10"),
      "Erreur inattendue : {error}"
    );

    server.await.unwrap();
  }
}
