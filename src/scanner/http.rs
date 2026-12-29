use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;
use std::time::Duration;

use crate::security::scope::ScopeValidator;

fn validate_redirect_scheme(current_url: &Url, next_url: &Url) -> Result<()> {
    if current_url.scheme() == "https" && next_url.scheme() == "http" {
        bail!("Redirection HTTPS vers HTTP interdite");
    }

    Ok(())
}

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
    timeout: Duration,
    scope: ScopeValidator,
}

impl HttpScanner {
    pub fn new(timeout_seconds: u64, scope: ScopeValidator) -> Result<Self> {
        Ok(Self {
            timeout: Duration::from_secs(timeout_seconds),
            scope,
        })
    }

    async fn client_for(&self, url: &Url) -> Result<Client> {
        let addresses = self.scope.resolve_and_validate(url.as_str()).await?;

        let host = url.host_str().context("Hôte manquant")?;

        Client::builder()
            .timeout(self.timeout)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &addresses)
            .build()
            .context("Impossible de créer le client HTTP")
    }

    pub async fn scan(&self, target: &str) -> Result<HttpScanResult> {
        self.scope.validate(target)?;

        let original_url = Url::parse(target)?;
        let mut current_url = original_url.clone();
        let mut redirects = 0;

        let response = loop {
            let client = self.client_for(&current_url).await?;

            let response = client
                .get(current_url.clone())
                .send()
                .await
                .context("Échec de la requête HTTP")?;

            let status = response.status();

            let is_redirect = matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            );

            if !is_redirect {
                break response;
            }

            let location = match response.headers().get(reqwest::header::LOCATION) {
                Some(value) => value
                    .to_str()
                    .context("En-tête Location invalide")?
                    .to_string(),
                None => break response,
            };

            if redirects >= 5 {
                bail!("Nombre maximal de redirections atteint");
            }

            let next_url = current_url
                .join(&location)
                .context("URL de redirection invalide")?;

            validate_redirect_scheme(&current_url, &next_url)?;

            self.scope.validate(next_url.as_str())?;

            current_url = next_url;
            redirects += 1;
        };

        let status = response.status().as_u16();
        let final_url = response.url().to_string();

        let server = response
            .headers()
            .get("server")
            .and_then(|value| value.to_str().ok())
            .map(String::from);

        let headers = response.headers();

        let security_headers = SecurityHeaders {
            strict_transport_security: headers.contains_key("strict-transport-security"),
            content_security_policy: headers.contains_key("content-security-policy"),
            x_content_type_options: headers.contains_key("x-content-type-options"),
            x_frame_options: headers.contains_key("x-frame-options"),
            referrer_policy: headers.contains_key("referrer-policy"),
        };

        Ok(HttpScanResult {
            target: original_url.to_string(),
            final_url: final_url.clone(),
            status,
            server,
            https: Url::parse(&final_url)?.scheme() == "https",
            security_headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::validate_redirect_scheme;
    use reqwest::Url;

    #[test]
    fn rejects_https_to_http_downgrade() {
        let current = Url::parse("https://example.com/").unwrap();
        let next = Url::parse("http://example.com/").unwrap();

        let result = validate_redirect_scheme(&current, &next);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Redirection HTTPS vers HTTP interdite")
        );
    }

    #[test]
    fn allows_http_to_https_redirect() {
        let current = Url::parse("http://example.com/").unwrap();
        let next = Url::parse("https://example.com/").unwrap();

        assert!(validate_redirect_scheme(&current, &next).is_ok());
    }
}
