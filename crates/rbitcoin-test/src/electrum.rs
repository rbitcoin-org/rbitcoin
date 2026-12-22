//! Shared Electrum JSON-RPC line framing helpers for `rbitcoin-test` journeys.

use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One JSON line, read a byte at a time so pipelined lines remain unread.
pub async fn read_json_line<R: AsyncRead + Unpin>(stream: &mut R, label: &str) -> Value {
    let mut line = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read_u8().await? {
                b'\n' => return Ok::<_, std::io::Error>(()),
                b => line.push(b),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("electrum {label}: read_line timed out"))
    .unwrap_or_else(|e| panic!("electrum {label}: io {e}"));
    serde_json::from_slice(&line).unwrap_or_else(|e| panic!("electrum {label}: {e}"))
}

/// Write one JSON-RPC 2.0 request line on `stream`.
pub async fn send_rpc(stream: &mut TcpStream, id: u64, method: &str, params: Value) {
    let req = json!({"jsonrpc":"2.0","id": id, "method": method, "params": params});
    let mut line = serde_json::to_string(&req).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).await.unwrap();
}

/// Send one JSON-RPC 2.0 request on `stream` and read one JSON response line.
pub async fn electrum_rpc(stream: &mut TcpStream, id: u64, method: &str, params: Value) -> Value {
    send_rpc(stream, id, method, params).await;
    read_json_line(stream, &format!("rpc {method}")).await
}

/// Connect to `addr`, send one JSON-RPC 2.0 request, and return the response JSON.
pub async fn electrum_rpc_once(addr: SocketAddr, method: &str, params: Value) -> Value {
    let mut stream = TcpStream::connect(addr).await.expect("electrum connect");
    electrum_rpc(&mut stream, 1, method, params).await
}
