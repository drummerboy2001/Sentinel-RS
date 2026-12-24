use anyhow::{Context, Result};
use reqwest::{Client, Url};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct HttpScanResult {
    pub target: String,
    pub final_url: String,
    pub status: u16,
    pub server: Option<String>,
    pub https: bool,
    pub security_headers: SecurityHeaders,
}

#[derive(Debug, Serialize)]
pub struct SecurityHeaders {
    pub strict_transport_security: bool,
    pub content_security_policy: bool,
    pub x_content_type_options: bool,
    pub x_frame_options: bool,
    pub referrer_policy: bool,
}

pub struct HttpScanner {
    client: Client,
}

impl HttpScanner {
    pub fn new(timeout_seconds: u64) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_seconds))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .context("Impossible de créer le client HTTP")?;

        Ok(Self { client })
    }

    pub async fn scan(&self, target: &str) -> Result<HttpScanResult> {
        let url = Url::parse(target).context("URL cible invalide")?;

        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("Seuls HTTP et HTTPS sont autorisés");
        }

        let response = self
            .client
            .get(url.clone())
            .send()
            .await
            .context("Échec de la requête HTTP")?;

        let status = response.status().as_u16();

        let final_url = response.url().to_string();

        let headers = response.headers();

        let server = headers
            .get("server")
            .and_then(|value| value.to_str().ok())
            .map(String::from);

        let security_headers = SecurityHeaders {
            strict_transport_security: headers.contains_key("strict-transport-security"),

            content_security_policy: headers.contains_key("content-security-policy"),

            x_content_type_options: headers.contains_key("x-content-type-options"),

            x_frame_options: headers.contains_key("x-frame-options"),

            referrer_policy: headers.contains_key("referrer-policy"),
        };

        Ok(HttpScanResult {
            target: url.to_string(),
            final_url,
            status,
            server,
            https: response.url().scheme() == "https",
            security_headers,
        })
    }
}
