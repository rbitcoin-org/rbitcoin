use rbitcoin_net::error::NetError;
use rbitcoin_net::i2p_sam::{hello, session_invalid, stream_retry, I2pSam, SAM_RETRY_TEST};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

const PRIVATE_DEST: &str = "samPrivateDestinationKeyMaterial";
const PEER: &str = "peer.b32.i2p";
const DEADLINE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug)]
enum Request {
    Session,
    Transient,
    Forward,
    Connect,
}

async fn wire_line(socket: &mut TcpStream) -> String {
    tokio::time::timeout(DEADLINE, async {
        let mut bytes = Vec::new();
        loop {
            let byte = socket.read_u8().await.expect("SAM command byte");
            bytes.push(byte);
            assert!(bytes.len() <= 4096, "unframed SAM command");
            if byte == b'\n' {
                return String::from_utf8(bytes).expect("ASCII SAM command");
            }
        }
    })
    .await
    .expect("SAM command newline deadline")
}

async fn router_hello(socket: &mut TcpStream) {
    assert_eq!(wire_line(socket).await, "HELLO VERSION MIN=3.1 MAX=3.3\n");
    socket
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
        .await
        .unwrap();
}

async fn session_command(socket: &mut TcpStream, destination: &str) -> String {
    let command = wire_line(socket).await;
    let (id, rest) = command
        .strip_prefix("SESSION CREATE STYLE=STREAM ID=")
        .expect("SESSION CREATE command")
        .split_once(' ')
        .expect("session id and destination");
    assert!(!id.is_empty(), "session id");
    let signature = if destination == "TRANSIENT" {
        " SIGNATURE_TYPE=7"
    } else {
        ""
    };
    assert_eq!(
        rest,
        format!(
            "DESTINATION={destination}{signature} i2cp.leaseSetEncType=6,4 inbound.quantity=1 outbound.quantity=1\n"
        )
    );
    id.to_owned()
}

async fn scripted_status(request: Request, reply: String) -> Result<(), NetError> {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let router = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        router_hello(&mut control).await;
        let destination = if matches!(request, Request::Transient) {
            "TRANSIENT"
        } else {
            PRIVATE_DEST
        };
        let id = session_command(&mut control, destination).await;
        if matches!(request, Request::Session | Request::Transient) {
            control.write_all(reply.as_bytes()).await.unwrap();
            return;
        }
        control
            .write_all(format!("SESSION STATUS RESULT=OK DESTINATION={PRIVATE_DEST}\n").as_bytes())
            .await
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        router_hello(&mut stream).await;
        let expected = match request {
            Request::Forward => {
                format!("STREAM FORWARD ID={id} PORT=9 HOST=127.0.0.1 SILENT=true\n")
            }
            Request::Connect => format!("STREAM CONNECT ID={id} DESTINATION={PEER}\n"),
            Request::Session | Request::Transient => unreachable!(),
        };
        assert_eq!(wire_line(&mut stream).await, expected);
        stream.write_all(reply.as_bytes()).await.unwrap();
    });
    let result = tokio::time::timeout(DEADLINE, async {
        let destination = (!matches!(request, Request::Transient)).then_some(PRIVATE_DEST);
        let (sam, _) = I2pSam::connect_session_dest_once(addr, destination, SAM_RETRY_TEST).await?;
        match request {
            Request::Session | Request::Transient => Ok(()),
            Request::Forward => sam.stream_forward_once(9).await.map(drop),
            Request::Connect => sam.dialer().stream_connect_once(PEER).await.map(drop),
        }
    })
    .await
    .expect("SAM status deadline");
    router.await.unwrap();
    result
}

async fn hello_reply(reply: String) -> (SocketAddr, JoinHandle<()>) {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let router = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            wire_line(&mut socket).await,
            "HELLO VERSION MIN=3.1 MAX=3.3\n"
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
    });
    (addr, router)
}

#[tokio::test]
async fn hello_accepts_each_advertised_version() {
    for version in ["3.1", "3.2", "3.3"] {
        let (addr, router) =
            hello_reply(format!("HELLO REPLY RESULT=OK VERSION={version}\n")).await;
        let mut socket = TcpStream::connect(addr).await.unwrap();
        hello(&mut socket, rbitcoin_net::i2p_sam::SamMode::Wallet)
            .await
            .unwrap();
        router.await.unwrap();
    }
}

#[tokio::test]
async fn persistent_session_does_not_require_its_known_private_key_to_be_echoed() {
    scripted_status(Request::Session, "SESSION STATUS RESULT=OK\n".into())
        .await
        .expect("the saved private destination is authoritative, as in Core");
}

#[tokio::test]
async fn hello_rejects_spoofed_results_and_invalid_negotiation() {
    for reply in [
        "HELLO REPLYING RESULT=OK VERSION=3.1\n",
        "STREAM STATUS RESULT=OK VERSION=3.1\n",
        "HELLO REPLY RESULT=OKAY VERSION=3.1\n",
        "HELLO REPLY XRESULT=OK VERSION=3.1\n",
        "HELLO REPLY MESSAGE=\"RESULT=OK\" VERSION=3.1\n",
        "HELLO REPLY RESULT=OK RESULT=NOVERSION VERSION=3.1\n",
        "HELLO REPLY RESULT=NOVERSION RESULT=OK VERSION=3.1\n",
        "HELLO REPLY RESULT=OK\n",
        "HELLO REPLY RESULT=OK VERSION=3.0\n",
        "HELLO REPLY RESULT=OK VERSION=3.4\n",
        "HELLO REPLY RESULT=OK VERSION=4.0\n",
        "HELLO REPLY RESULT=OK VERSION=3.10\n",
        "HELLO REPLY RESULT=OK VERSION=3.2extra\n",
        "HELLO REPLY RESULT=OK VERSION=3.1 VERSION=3.3\n",
    ] {
        let (addr, router) = hello_reply(reply.into()).await;
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let result = hello(&mut socket, rbitcoin_net::i2p_sam::SamMode::Wallet).await;
        router.await.unwrap();
        assert!(result.is_err(), "accepted {reply:?}");
    }
}

#[tokio::test]
async fn session_status_requires_its_command_status_and_single_result() {
    for reply in [
        "STREAM STATUS RESULT=OK DESTINATION=public",
        "SESSION REPLY RESULT=OK DESTINATION=public",
        "SESSION STATUSING RESULT=OK DESTINATION=public",
        "SESSION STATUS RESULT=OKAY DESTINATION=public",
        "SESSION STATUS XRESULT=OK DESTINATION=public",
        "SESSION STATUS MESSAGE=\"RESULT=OK\" DESTINATION=public",
        "SESSION STATUS RESULT=OK RESULT=I2P_ERROR DESTINATION=public",
        "SESSION STATUS RESULT=I2P_ERROR RESULT=OK DESTINATION=public",
        "SESSION STATUS DESTINATION=public",
        "SESSION STATUS RESULT=OK DESTINATION=",
        "SESSION STATUS RESULT=OK DESTINATION=first DESTINATION=second",
    ] {
        assert!(
            scripted_status(Request::Session, format!("{reply}\n"))
                .await
                .is_err(),
            "accepted {reply:?}"
        );
    }
}

#[tokio::test]
async fn stream_status_requires_its_command_status_and_single_result() {
    for request in [Request::Forward, Request::Connect] {
        for reply in [
            "SESSION STATUS RESULT=OK",
            "STREAM REPLY RESULT=OK",
            "STREAM STATUSING RESULT=OK",
            "STREAM STATUS RESULT=OKAY",
            "STREAM STATUS XRESULT=OK",
            "STREAM STATUS MESSAGE=\"RESULT=OK\"",
            "STREAM STATUS RESULT=OK RESULT=I2P_ERROR",
            "STREAM STATUS RESULT=I2P_ERROR RESULT=OK",
            "STREAM STATUS MESSAGE=missing",
        ] {
            assert!(
                scripted_status(request, format!("{reply}\n"))
                    .await
                    .is_err(),
                "{request:?} accepted {reply:?}"
            );
        }
    }
}

#[tokio::test]
async fn sam_reply_errors_never_expose_private_destination_material() {
    for request in [Request::Session, Request::Forward, Request::Connect] {
        let prefix = match request {
            Request::Session | Request::Transient => "SESSION STATUS",
            Request::Forward | Request::Connect => "STREAM STATUS",
        };
        for fields in [
            format!("RESULT=I2P_ERROR DESTINATION={PRIVATE_DEST}"),
            format!("RESULT={PRIVATE_DEST} DESTINATION={PRIVATE_DEST}"),
            format!("RESULT=OK RESULT={PRIVATE_DEST} DESTINATION={PRIVATE_DEST}"),
            format!("DESTINATION={PRIVATE_DEST}"),
            format!("RESULT=I2P_ERROR MESSAGE=\"{PRIVATE_DEST}\""),
        ] {
            let error = scripted_status(request, format!("{prefix} {fields}\n"))
                .await
                .expect_err("router reply must be rejected");
            assert!(
                !error.to_string().contains(PRIVATE_DEST)
                    && !format!("{error:?}").contains(PRIVATE_DEST),
                "{request:?} error exposed destination material"
            );
        }
    }
    let error = scripted_status(
        Request::Transient,
        format!("SESSION STATUS RESULT=OK MESSAGE=\"{PRIVATE_DEST}\"\n"),
    )
    .await
    .expect_err("missing session destination");
    assert!(!error.to_string().contains(PRIVATE_DEST));

    let (addr, router) = hello_reply(format!(
        "HELLO REPLY RESULT=NOVERSION DESTINATION={PRIVATE_DEST}\n"
    ))
    .await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let error = hello(&mut socket, rbitcoin_net::i2p_sam::SamMode::Wallet)
        .await
        .unwrap_err();
    router.await.unwrap();
    assert!(!error.to_string().contains(PRIVATE_DEST));
}

#[tokio::test]
async fn stream_error_classification_uses_the_result_field() {
    for (fields, dead, retry) in [
        ("RESULT=INVALID_ID", true, false),
        ("RESULT=CANT_REACH_PEER", false, true),
        ("RESULT=TIMEOUT", false, true),
        (
            "RESULT=CANT_REACH_PEER MESSAGE=\"INVALID_ID CONNECTION CLOSED STREAM CONNECT:\"",
            false,
            true,
        ),
        (
            "RESULT=I2P_ERROR MESSAGE=\"INVALID_ID CONNECTION CLOSED STREAM CONNECT: TIMEOUT\"",
            false,
            false,
        ),
    ] {
        let error = scripted_status(Request::Connect, format!("STREAM STATUS {fields}\n"))
            .await
            .unwrap_err();
        assert_eq!(session_invalid(&error), dead, "{fields}");
        assert_eq!(stream_retry(&error), retry, "{fields}");
    }
}

#[tokio::test]
async fn outbound_stream_preserves_bytes_coalesced_with_status() {
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let router = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        router_hello(&mut control).await;
        let id = session_command(&mut control, PRIVATE_DEST).await;
        control
            .write_all(format!("SESSION STATUS RESULT=OK DESTINATION={PRIVATE_DEST}\n").as_bytes())
            .await
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        router_hello(&mut stream).await;
        assert_eq!(
            wire_line(&mut stream).await,
            format!("STREAM CONNECT ID={id} DESTINATION={PEER}\n")
        );
        stream
            .write_all(b"STREAM STATUS RESULT=OK\n\x00\xff\r\nwallet")
            .await
            .unwrap();
        let mut response = [0; 5];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"reply");
    });
    tokio::time::timeout(DEADLINE, async {
        let (sam, _) = I2pSam::connect_session_dest_once(addr, Some(PRIVATE_DEST), SAM_RETRY_TEST)
            .await
            .unwrap();
        let mut stream = sam.dialer().stream_connect_once(PEER).await.unwrap();
        let mut payload = [0; 10];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"\x00\xff\r\nwallet");
        stream.write_all(b"reply").await.unwrap();
        router.await.unwrap();
    })
    .await
    .expect("outbound payload deadline");
}

#[tokio::test]
async fn wallet_forward_delivers_silent_loopback_bytes() {
    let (wallet, wallet_addr) = rbitcoin_net::testutil::bind_loopback().await;
    let (listener, addr) = rbitcoin_net::testutil::bind_loopback().await;
    let router = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        router_hello(&mut control).await;
        let id = session_command(&mut control, PRIVATE_DEST).await;
        control
            .write_all(format!("SESSION STATUS RESULT=OK DESTINATION={PRIVATE_DEST}\n").as_bytes())
            .await
            .unwrap();
        let (mut forward, _) = listener.accept().await.unwrap();
        router_hello(&mut forward).await;
        assert_eq!(
            wire_line(&mut forward).await,
            format!(
                "STREAM FORWARD ID={id} PORT={} HOST=127.0.0.1 SILENT=true\n",
                wallet_addr.port()
            )
        );
        forward
            .write_all(b"STREAM STATUS RESULT=OK\n")
            .await
            .unwrap();
        let mut incoming = TcpStream::connect(wallet_addr).await.unwrap();
        incoming.write_all(b"\x00\xff\r\nwallet").await.unwrap();
        let mut response = [0; 5];
        incoming.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"reply");
    });
    tokio::time::timeout(DEADLINE, async {
        let (sam, destination) =
            I2pSam::connect_session_dest_once(addr, Some(PRIVATE_DEST), SAM_RETRY_TEST)
                .await
                .unwrap();
        assert_eq!(destination, PRIVATE_DEST);
        let _forward = sam.stream_forward_once(wallet_addr.port()).await.unwrap();
        let (mut incoming, _) = wallet.accept().await.unwrap();
        let mut payload = [0; 10];
        incoming.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"\x00\xff\r\nwallet");
        incoming.write_all(b"reply").await.unwrap();
        router.await.unwrap();
    })
    .await
    .expect("forwarded wallet deadline");
}
