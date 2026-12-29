use sentinel_rs::scanner::http::HttpScanner;
use sentinel_rs::security::scope::ScopeValidator;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

async fn start_mock_server(response: &'static str) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Impossible de démarrer le serveur de test");

    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();

        let mut buffer = [0u8; 1024];
        let _ = socket.read(&mut buffer).await;

        socket.write_all(response.as_bytes()).await.unwrap();
    });

    (format!("http://{}/", address), server)
}

#[tokio::test]
async fn detects_http_security_headers() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Server: sentinel-test\r\n",
        "Strict-Transport-Security: max-age=31536000\r\n",
        "Content-Security-Policy: default-src 'self'\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "X-Frame-Options: DENY\r\n",
        "Referrer-Policy: no-referrer\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n",
        "\r\n"
    );

    let (url, server) = start_mock_server(response).await;

    let port = Url::parse(&url).unwrap().port().unwrap();

    let scope = ScopeValidator::new(vec!["127.0.0.1".to_string()], vec![port]);

    let scanner = HttpScanner::new(5, scope).unwrap();
    let result = scanner.scan(&url).await.unwrap();

    assert_eq!(result.status, 200);
    assert_eq!(result.server.as_deref(), Some("sentinel-test"));
    assert!(result.security_headers.strict_transport_security);
    assert!(result.security_headers.content_security_policy);
    assert!(result.security_headers.x_content_type_options);
    assert!(result.security_headers.x_frame_options);
    assert!(result.security_headers.referrer_policy);

    server.await.unwrap();
}

#[tokio::test]
async fn rejects_redirect_outside_scope() {
    let response = concat!(
        "HTTP/1.1 302 Found\r\n",
        "Location: https://example.com/\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n",
        "\r\n"
    );

    let (url, server) = start_mock_server(response).await;

    let port = Url::parse(&url).unwrap().port().unwrap();

    let scope = ScopeValidator::new(vec!["127.0.0.1".to_string()], vec![port]);

    let scanner = HttpScanner::new(5, scope).unwrap();
    let result = scanner.scan(&url).await;

    assert!(result.is_err());

    let error = result.unwrap_err().to_string();
    assert!(error.contains("Cible hors périmètre"));

    server.await.unwrap();
}

#[tokio::test]
async fn reqwest_uses_pinned_ip_address() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Impossible de démarrer le serveur");

    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();

        let mut buffer = [0u8; 1024];
        let _ = socket.read(&mut buffer).await;

        let response = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Length: 0\r\n",
            "Connection: close\r\n",
            "\r\n"
        );

        socket.write_all(response.as_bytes()).await.unwrap();
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs("sentinel-test.invalid", &[address])
        .build()
        .unwrap();

    let response = client
        .get(format!("http://sentinel-test.invalid:{}/", address.port()))
        .send()
        .await
        .expect("La requête utilisant l'IP épinglée a échoué");

    assert_eq!(response.status(), reqwest::StatusCode::OK);

    server.await.unwrap();
}

#[tokio::test]
async fn rejects_too_many_redirects() {
    let response = concat!(
        "HTTP/1.1 302 Found\r\n",
        "Location: /\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n",
        "\r\n"
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Impossible de démarrer le serveur");

    let address = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..6 {
            let (mut socket, _) = listener.accept().await.unwrap();

            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer).await;

            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let url = format!("http://{address}/");
    let scope = ScopeValidator::new(vec!["127.0.0.1".to_string()], vec![address.port()]);

    let scanner = HttpScanner::new(5, scope).unwrap();
    let result = scanner.scan(&url).await;

    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Nombre maximal de redirections atteint")
    );

    server.await.unwrap();
}

#[tokio::test]
async fn rejects_redirect_to_private_ip() {
    let response = concat!(
        "HTTP/1.1 302 Found\r\n",
        "Location: http://192.168.1.10/\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n",
        "\r\n"
    );

    let (url, server) = start_mock_server(response).await;
    let port = Url::parse(&url).unwrap().port().unwrap();

    let scope = ScopeValidator::new(
        vec!["127.0.0.1".to_string(), "192.168.1.10".to_string()],
        vec![port, 80],
    );

    let scanner = HttpScanner::new(5, scope).unwrap();
    let result = scanner.scan(&url).await;

    assert!(result.is_err());

    server.await.unwrap();
}
