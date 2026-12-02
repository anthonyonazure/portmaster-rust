//! Security regression: nothing unsigned can replace the UI or the binaries.
//!
//! The upstream fork downloaded UI bundles (`ui/install`) and announced binary
//! updates from a third-party GitHub repository, checked only against a digest
//! served by the same page. Both are disabled in this build.

use std::sync::Arc;

use pm_core::cli::Options;
use pm_core::service::Service;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn options(data_dir: &std::path::Path) -> Options {
    Options {
        data_dir: data_dir.to_path_buf(),
        bin_dir: data_dir.join("bin"),
        log_dir: data_dir.join("logs"),
        log_to_stdout: true,
        log_level: "debug".to_string(),
        api_address: "127.0.0.1:0".to_string(),
        nameserver_address: "127.0.0.1:0".to_string(),
        // Full API rights, so the endpoint itself must refuse.
        dev_mode: true,
        allowed_clients: Vec::new(),
        packet_metrics_file: None,
        print_version: false,
        help: false,
        ..Options::default()
    }
}

async fn post(address: std::net::SocketAddr, path: &str, body: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let message = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(message.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn ui_install_and_binary_updates_are_disabled() {
    let data_dir = std::env::temp_dir().join(format!("pm-core-unsigned-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(data_dir.join("bin")).unwrap();

    let service = Arc::new(Service::start(&options(&data_dir)).await.unwrap());
    let address = service.local_addr();
    let server = tokio::spawn(Arc::clone(&service).run());

    for flavor in ["angular", "rust-wasm"] {
        let response = post(address, "/api/v1/ui/install", &format!(r#"{{"flavor":"{flavor}"}}"#)).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("disabled"), "{response}");
    }
    assert!(!data_dir.join("bin").join("portmaster.zip").exists());
    assert!(!data_dir.join("rust-ui").exists());

    // The binary updater is switched off and has no third-party source.
    let config = service.binary_updater.config();
    assert!(config.disabled);
    assert!(config.github_repo.is_none());
    assert!(service.binary_updater.update_check().is_err());
    // Filter list updates stay on and signature-checked.
    assert!(!service.intel_updater.config().disabled);
    assert!(service.intel_updater.config().verify.is_some());

    server.abort();
    service.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}
