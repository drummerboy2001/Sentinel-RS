use anyhow::{Result, bail};
use std::collections::HashSet;
use url::Url;

pub struct ScopeValidator {
    allowed_hosts: HashSet<String>,
}

impl ScopeValidator {
    pub fn new(hosts: Vec<String>) -> Self {
        Self {
            allowed_hosts: hosts
                .into_iter()
                .map(|host| host.trim().to_lowercase())
                .collect(),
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

        Ok(())
    }
}
