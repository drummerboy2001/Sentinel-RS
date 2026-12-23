use anyhow::{Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct OllamaClient {
    client: Client,
    base_url: String,
    model: String,
}

#[derive(Serialize)]
struct ChatRequest {
    model: String,
    messages: Vec<Message>,
    stream: bool,
    options: ModelOptions,
}

#[derive(Serialize)]
struct Message {
    role: String,
    content: String,
}

#[derive(Serialize)]
struct ModelOptions {
    temperature: f32,
    num_ctx: u32,
    num_predict: u32,
}

#[derive(Deserialize)]
struct ChatResponse {
    message: ResponseMessage,
    done: bool,
}

#[derive(Deserialize)]
struct ResponseMessage {
    content: String,
}

impl OllamaClient {
    pub fn new(base_url: String, model: String) -> Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(180))
            .build()?;

        Ok(Self {
            client,
            base_url,
            model,
        })
    }

    pub async fn ask(&self, prompt: &str) -> Result<String> {
        let request = ChatRequest {
            model: self.model.clone(),
            messages: vec![
                Message {
                    role: "system".into(),
                    content: "Tu es Sentinel, un analyste en cybersécurité. \
                    Distingue toujours les faits des hypothèses. \
                    N'invente jamais de vulnérabilité."
                        .into(),
                },
                Message {
                    role: "user".into(),
                    content: prompt.to_string(),
                },
            ],
            stream: false,
            options: ModelOptions {
                temperature: 0.1,
                num_ctx: 8192,
                num_predict: 1500,
            },
        };

        let url = format!("{}/api/chat", self.base_url.trim_end_matches('/'));

        let response = self
            .client
            .post(url)
            .json(&request)
            .send()
            .await
            .context("Erreur de connexion à Ollama")?
            .error_for_status()
            .context("Erreur HTTP Ollama")?;

        let result: ChatResponse = response.json().await.context("Réponse Ollama invalide")?;

        if !result.done {
            anyhow::bail!("Génération Ollama incomplète");
        }

        Ok(result.message.content)
    }
}
