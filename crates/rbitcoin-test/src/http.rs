//! Minimal HTTP/1.1 helpers for Esplora/health/metrics journeys.

use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Send a raw HTTP/1.1 request and return `(status_code, trimmed_body)`.
pub async fn http_exchange(addr: SocketAddr, req: &str) -> (u16, String) {
    let (status, _text, body) = http_exchange_full(addr, req).await;
    (status, body)
}

/// Send a raw HTTP/1.1 request and return `(status_code, full_response_text, trimmed_body)`.
async fn http_exchange_full(addr: SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("http connect");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string();
    (status, text, body)
}

/// HTTP GET returning `(status_code, raw_body_bytes)`.
pub async fn http_get_raw(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("http connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let status = buf
        .split(|&b| b == b'\n')
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    (status, buf[sep + 4..].to_vec())
}

/// HTTP GET returning `(status_code, trimmed_body)`.
pub async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    http_exchange(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
    .await
}

/// HTTP GET returning `(status_code, full_response_text, trimmed_body)`.
pub async fn http_get_full(addr: SocketAddr, path: &str) -> (u16, String, String) {
    http_exchange_full(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
    .await
}

/// Poll HTTP GET until `status_code == want` or 5s elapse.
pub async fn http_get_status(addr: SocketAddr, path: &str, want: u16) -> (u16, String) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let got = http_get(addr, path).await;
        if got.0 == want {
            return got;
        }
        if Instant::now() >= deadline {
            panic!(
                "GET {path} wanted {want}, last status {} body {}",
                got.0, got.1
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// HTTP POST with `Content-Type: text/plain`.
pub async fn http_post(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    http_exchange(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}

/// HTTP POST with `Content-Type: application/json`.
pub async fn http_post_json(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    http_exchange(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}
