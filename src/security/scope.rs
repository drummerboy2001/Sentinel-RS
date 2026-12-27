use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use tokio::net::lookup_host;
use url::Url;

pub struct ScopeValidator {
  allowed_hosts: HashSet<String>,
  allowed_ports: HashSet<u16>,
}

impl ScopeValidator {
  pub fn new(hosts: Vec<String>, ports: Vec<u16>) -> Self {
    Self {
      allowed_hosts: hosts
        .into_iter()
        .map(|host| host.trim().to_lowercase())
        .collect(),
      allowed_ports: ports.into_iter().collect(),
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

  pub async fn resolve_and_validate(
    &self,
    target: &str,
  ) -> Result<Vec<SocketAddr>> {
    self.validate(target)?;

    let url = Url::parse(target)?;

    let host = url
      .host_str()
      .ok_or_else(|| anyhow::anyhow!("Hôte manquant"))?;

    let port = url
      .port_or_known_default()
      .ok_or_else(|| anyhow::anyhow!("Port impossible à déterminer"))?;

    let addresses: Vec<SocketAddr> = lookup_host((host, port))
      .await
      .context("Échec de la résolution DNS")?
      .collect();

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
}

fn is_ipv4_special(ip: std::net::Ipv4Addr) -> bool {
  let octets = ip.octets();

  ip.is_private()
    || ip.is_loopback()
    || ip.is_link_local()
    || ip.is_broadcast()
    || ip.is_unspecified()
    || ip.is_documentation()
    || ip.is_multicast()
    || octets[0] == 0
    || octets[0] >= 240
    || (octets[0] == 100 && (64..=127).contains(&octets[1]))
    || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
    || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
    || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
    || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
    || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

pub fn is_ip_allowed(ip: IpAddr, host: &str) -> bool {
  if host == "localhost" || host == "127.0.0.1" {
    return ip.is_loopback();
  }

  match ip {
    IpAddr::V4(ipv4) => !is_ipv4_special(ipv4),
    IpAddr::V6(ipv6) => {
      if let Some(mapped_ipv4) = ipv6.to_ipv4_mapped() {
        !is_ipv4_special(mapped_ipv4)
      } else {
        let segments = ipv6.segments();

        !ipv6.is_loopback()
          && !(segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000)
          && !(segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000)
          && !ipv6.is_unspecified()
          && !ipv6.is_multicast()
          && !ipv6.is_unique_local()
          && !ipv6.is_unicast_link_local()
          && (segments[0] & 0xe000) == 0x2000
          && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
          && !(segments[0] == 0x2001 && segments[1] == 0x0000)
          && segments[0] != 0x2002
      }
    }
  }
}
