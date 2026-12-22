# 🛡️ Sentinel-RS

### AI-Powered Automated Security Testing Platform

Sentinel-RS is an autonomous security testing platform written in Rust. It combines native security analysis, external vulnerability scanners and local AI intelligence to continuously assess the security posture of web applications and APIs.

Its objective is to automate recurring security assessments, identify vulnerabilities, analyze findings using a local LLM and generate actionable security reports.

> **Project status:** Early development — v0.1.0

---

## ✨ Features

### Security scanning
- HTTP and HTTPS endpoint analysis.
- Security headers verification.
- TLS configuration inspection.
- Endpoint discovery.
- Integration with OWASP ZAP.
- Integration with ProjectDiscovery Nuclei.
- Integration with Nmap.

### AI-powered analysis
- Local AI inference through Ollama.
- Vulnerability classification.
- Finding deduplication.
- False-positive assessment.
- Risk prioritization.
- Technical remediation recommendations.

### Reporting
- Structured JSON reports.
- HTML security reports.
- PDF report generation.
- Historical scan comparison.
- Discord notifications.

### Automation
- Scheduled nightly security assessments.
- Asynchronous execution with Tokio.
- Configurable scan targets.
- Rate limiting and scope enforcement.

---

## 🏗️ Architecture

Sentinel-RS follows a modular architecture.

```text
                    ┌──────────────────────┐
                    │     Scheduler        │
                    │   Tokio + Cron       │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │    Scanner Engine    │
                    │                      │
                    │  HTTP / TLS / Ports  │
                    │  ZAP / Nuclei / Nmap │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │   Analysis Engine    │
                    │                      │
                    │ Normalization        │
                    │ Deduplication        │
                    │ Severity Assessment  │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │   AI Analyst         │
                    │                      │
                    │ Ollama + Qwen        │
                    │ Local LLM Inference  │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │   Reporting Engine   │
                    │                      │
                    │ JSON / HTML / PDF    │
                    │ Discord Notifications│
                    └──────────────────────┘
```

---

## 📁 Project Structure

```text
sentinel-rs/
│
├── Cargo.toml
├── Cargo.lock
├── README.md
├── .gitignore
├── .env.example
│
├── config/
│   ├── config.toml
│   └── targets.toml
│
├── src/
│   ├── main.rs
│   ├── lib.rs
│   ├── config.rs
│   │
│   ├── cli/
│   │   ├── mod.rs
│   │   └── commands.rs
│   │
│   ├── scheduler/
│   │   └── mod.rs
│   │
│   ├── scanner/
│   │   ├── mod.rs
│   │   ├── http.rs
│   │   ├── tls.rs
│   │   ├── ports.rs
│   │   └── external.rs
│   │
│   ├── analyzer/
│   │   ├── mod.rs
│   │   ├── deduplication.rs
│   │   ├── severity.rs
│   │   └── ai.rs
│   │
│   ├── integrations/
│   │   ├── mod.rs
│   │   ├── ollama.rs
│   │   ├── zap.rs
│   │   ├── nuclei.rs
│   │   └── nmap.rs
│   │
│   ├── storage/
│   │   ├── mod.rs
│   │   └── database.rs
│   │
│   ├── reporting/
│   │   ├── mod.rs
│   │   ├── json.rs
│   │   ├── html.rs
│   │   ├── pdf.rs
│   │   └── discord.rs
│   │
│   └── security/
│       ├── mod.rs
│       ├── scope.rs
│       └── rate_limit.rs
│
├── migrations/
│   └── 001_initial.sql
│
├── templates/
│   └── report.html
│
├── tests/
│   ├── ollama_test.rs
│   ├── scanner_test.rs
│   └── analyzer_test.rs
│
├── docs/
│   ├── architecture.md
│   └── security.md
│
└── reports/
    └── .gitkeep
```

*Note: This is the intended target structure. Some modules are planned and have not yet been implemented.*

---

## ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| Rust | Core application |
| Tokio | Asynchronous runtime |
| Reqwest | HTTP communication |
| Serde | Serialization and deserialization |
| SQLite | Scan history |
| Ollama | Local AI inference |
| Qwen | AI analysis |
| OWASP ZAP | Web application security testing |
| Nuclei | Vulnerability detection |
| Nmap | Network service discovery |
| Docker | Scanner isolation |

---

## 💻 Requirements

### Development environment

- macOS, Linux or Windows with WSL2.
- Rust stable toolchain.
- Cargo.
- Ollama.
- Docker Desktop or Docker Engine (for external scanners).

### Recommended AI configuration

The initial development environment uses:

| Component | Configuration |
|---|---|
| Hardware | MacBook Pro M4 Pro |
| RAM | 16 GB |
| AI runtime | Ollama |
| AI model | Qwen 3.5 4B |
| Context window | 8192 tokens |
| Inference | Local |

---

## 🚀 Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/sentinel-rs.git

cd sentinel-rs
```

### 2. Verify Rust

```bash
rustc --version
cargo --version
```

### 3. Install Ollama

```bash
brew install ollama
```

### 4. Start Ollama

```bash
ollama serve
```

### 5. Download the AI model

In another terminal:

```bash
ollama pull qwen3.5:4b
```

### 6. Verify Ollama

```bash
ollama list
```

Check the local API:

```bash
curl http://localhost:11434/api/tags
```

### 7. Build Sentinel-RS

```bash
cargo check
cargo build
```

### 8. Run Sentinel-RS

```bash
cargo run
```

---

## 🧠 AI Integration

Sentinel-RS uses Ollama's local HTTP API to communicate with its language model.

Default configuration:

```toml
[ai]
provider = "ollama"
base_url = "http://127.0.0.1:11434"
model = "qwen3.5:4b"
temperature = 0.1
context_size = 8192
max_tokens = 1500
```

The AI analyst is responsible for:

1. Interpreting scanner results.
2. Identifying potential vulnerabilities.
3. Assessing confidence levels.
4. Explaining security implications.
5. Suggesting remediation strategies.
6. Producing structured analysis.

AI-generated conclusions are advisory and must remain traceable to technical evidence.

---

## 🔐 Security & Responsible Usage

Sentinel-RS is designed for authorized security testing only.

Users must:

- Own the applications being tested or have explicit authorization.
- Define permitted targets and network boundaries.
- Use rate limits to prevent service disruption.
- Avoid destructive testing on production systems.
- Protect scan artifacts and sensitive information.
- Review potentially critical findings manually.

The AI analyst must never be treated as the sole authority for confirming vulnerabilities.

---

## 🗺️ Roadmap

### Phase 1 — Core Infrastructure
- [x] Initial Rust project.
- [x] Ollama installation.
- [x] Initial Rust-to-Ollama HTTP client.
- [ ] Modular application architecture.
- [ ] Configuration management.
- [ ] Structured logging.

### Phase 2 — Security Scanner
- [ ] HTTP security headers analysis.
- [ ] TLS inspection.
- [ ] Endpoint discovery.
- [ ] OWASP ZAP integration.
- [ ] Nuclei integration.
- [ ] Nmap integration.
- [ ] Scope enforcement.

### Phase 3 — AI Analysis
- [ ] Structured vulnerability analysis.
- [ ] Finding normalization.
- [ ] Duplicate detection.
- [ ] False-positive assessment.
- [ ] Risk prioritization.
- [ ] Remediation recommendations.

### Phase 4 — Storage & Reporting
- [ ] SQLite integration.
- [ ] Historical scan tracking.
- [ ] JSON reports.
- [ ] HTML reports.
- [ ] PDF reports.
- [ ] Discord notifications.

### Phase 5 — Automation
- [ ] Nightly scheduler.
- [ ] Automated security assessments.
- [ ] Scan comparison.
- [ ] Docker deployment.
- [ ] Dashboard.

---

## 🛠️ Development

Check the project:

```bash
cargo check
```

Run tests:

```bash
cargo test
```

Format the code:

```bash
cargo fmt
```

Run Clippy:

```bash
cargo clippy --all-targets --all-features
```

Build release:

```bash
cargo build --release
```

---

## 🤝 Contributing

Contributions, suggestions and security improvements are welcome.

Please open an issue before submitting major architectural changes.

Security vulnerabilities should be reported privately to the project maintainers rather than disclosed publicly.

---

## 📜 License

License: To be determined.

---

**Sentinel-RS — Automating security. Empowering developers.**
