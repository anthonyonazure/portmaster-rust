//! Security regression, end to end: with Development Mode off, a local client
//! that is not a trusted Portmaster binary must not get admin rights just by
//! sending a trusted-looking `Origin` header. Before the fix the Rust core
//! granted full rights to such requests, so any local program could, for
//! example, restart the core or change the Xray binary that the root service
//! starts.

use std::sync::Arc;

use pm_core::cli::Options;
use pm_core::service::Service;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn options(data_dir: &std::path::Path) -> Options {
    Options {
        data_dir: data_dir.to_path_buf(),
        // The test binary does not live here, so it is not a trusted client.
        bin_dir: data_dir.join("bin"),
        log_dir: data_dir.join("logs"),
        log_to_stdout: true,
        log_level: "debug".to_string(),
        api_address: "127.0.0.1:0".to_string(),
        nameserver_address: "127.0.0.1:0".to_string(),
        dev_mode: false,
        allowed_clients: Vec::new(),
        packet_metrics_file: None,
        print_version: false,
        help: false,
        ..Options::default()
    }
}

async fn request(address: std::net::SocketAddr, method: &str, path: &str, headers: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let message = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n{headers}\r\n"
    );
    stream.write_all(message.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn trusted_origin_header_does_not_grant_admin() {
    let data_dir = std::env::temp_dir().join(format!("pm-core-auth-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(data_dir.join("bin")).unwrap();

    let service = Arc::new(Service::start(&options(&data_dir)).await.unwrap());
    let address = service.local_addr();
    let server = tokio::spawn(Arc::clone(&service).run());

    // Public endpoint stays open.
    let response = request(address, "GET", "/api/v1/ping", "").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // Admin endpoint with an Origin the router accepts for this Host.
    for origin in ["http://127.0.0.1", "chrome-extension://anything"] {
        let response = request(
            address,
            "POST",
            "/api/v1/core/restart",
            &format!("Origin: {origin}\r\n"),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403"),
            "Origin {origin} must not grant admin rights, got: {response}"
        );
    }

    // The core did not restart: it still answers.
    let response = request(address, "GET", "/api/v1/ping", "").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    server.abort();
    service.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}
