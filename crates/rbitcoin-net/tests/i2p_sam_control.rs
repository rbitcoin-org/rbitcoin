use rbitcoin_net::i2p_sam::{I2pBackoff, I2pKeeper, I2pSam, SamControl, SAM_RETRY_TEST};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const LIMIT: Duration = Duration::from_secs(3);

async fn wire_line(socket: &mut TcpStream) -> Vec<u8> {
    tokio::time::timeout(LIMIT, async {
        let mut line = Vec::new();
        loop {
            let byte = socket.read_u8().await.expect("SAM socket stays open");
            line.push(byte);
            if byte == b'\n' {
                return line;
            }
        }
    })
    .await
    .expect("SAM response arrives")
}

async fn session_request(socket: &mut TcpStream) {
    assert_eq!(wire_line(socket).await, b"HELLO VERSION MIN=3.1 MAX=3.3\n");
    socket
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
        .await
        .unwrap();
    assert!(wire_line(socket).await.starts_with(b"SESSION CREATE "));
}

#[tokio::test]
async fn session_creation_answers_keepalives_before_the_status() {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        session_request(&mut socket).await;
        socket.write_all(b"PI").await.unwrap();
        tokio::task::yield_now().await;
        socket
            .write_all(b"NG creating\rprivate tunnel\n")
            .await
            .unwrap();
        assert_eq!(
            wire_line(&mut socket).await,
            b"PONG creating\rprivate tunnel\n"
        );
        socket.write_all(b"PONG unsolicited\nPING\n").await.unwrap();
        assert_eq!(wire_line(&mut socket).await, b"PONG\n");
        socket
            .write_all(b"SESSION STATUS RESULT=OK DESTINATION=saved-key\n")
            .await
            .unwrap();
        socket
    });
    let result = tokio::time::timeout(
        LIMIT,
        I2pSam::connect_session_dest_once(addr, Some("saved-key"), SAM_RETRY_TEST),
    )
    .await
    .expect("session setup completes");
    let _held_control = server.await.unwrap();
    let (_, destination) =
        result.unwrap_or_else(|e| panic!("keepalive is not a status error: {e}"));
    assert_eq!(destination, "saved-key");
}

#[tokio::test]
async fn wallet_control_answers_keepalives_without_rebuilding() {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let (begin, ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        session_request(&mut socket).await;
        socket
            .write_all(b"SESSION STATUS RESULT=OK DESTINATION=wallet-key\n")
            .await
            .unwrap();
        ready.await.unwrap();
        for (ping, pong) in [
            (
                b"PING alive\r payload  \n".as_slice(),
                b"PONG alive\r payload  \n".as_slice(),
            ),
            (b"PING\n", b"PONG\n"),
            (b"PING utf8-\xc3\xa9\n", b"PONG utf8-\xc3\xa9\n"),
        ] {
            socket.write_all(&ping[..2]).await.unwrap();
            tokio::task::yield_now().await;
            socket.write_all(&ping[2..]).await.unwrap();
            assert_eq!(wire_line(&mut socket).await, pong);
        }
        socket
    });
    let sam = I2pSam::connect_session(addr, Some("wallet-key"), SAM_RETRY_TEST)
        .await
        .unwrap();
    let _keeper = I2pKeeper::spawn_wallet(sam, I2pBackoff::CORE);
    begin.send(()).unwrap();
    let mut held_control = server.await.unwrap();
    held_control.write_all(b"PING final\n").await.unwrap();
    assert_eq!(wire_line(&mut held_control).await, b"PONG final\n");
}

#[tokio::test]
async fn sam_line_limit_counts_carriage_returns() {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(&vec![b'\r'; 16 * 1024 + 1]).await.unwrap();
        let _ = socket.write_all(b"\n").await;
    });
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let result = tokio::time::timeout(LIMIT, SamControl::default().read_line(&mut socket))
        .await
        .expect("line reader is bounded");
    assert!(result.is_err(), "raw wire bytes exceed the SAM line limit");
    server.await.unwrap();
}
