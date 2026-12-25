//! Noise_NX transport over one TCP stream: handshake, then encrypted SV2 frames.

use binary_sv2::{GetSize, Serialize};
use codec_sv2::{
    Decoded, Decrypted, Handshake, MessageFrame, NoiseDecoder, NoiseEncoder, TransportDecryptState,
    TransportEncryptState, ENCRYPTED_SV2_FRAME_HEADER_SIZE, SV2_FRAME_PLAINTEXT_CHUNK_SIZE,
};
use noise_sv2::{Initiator, Responder, AEAD_MAC_LEN};
use rbitcoin_net::write_deadline::{ResponseBudget, WriteDeadline, DEFAULT_MIN_DRAIN_RATE};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// One decrypted SV2 frame: header message type and owned payload.
pub struct Frame {
    pub msg_type: u8,
    pub payload: Vec<u8>,
}

/// Largest client→TP payload. The largest TDP client message is
/// `SubmitSolution`: 20 fixed bytes plus a `B064K` coinbase (2-byte length,
/// ≤ 65535 bytes). The 24-bit frame length would otherwise let a client
/// make the session buffer ~16 MB per frame.
pub const MAX_CLIENT_PAYLOAD: usize = 20 + 2 + u16::MAX as usize;

/// Encrypted bytes on the wire for a frame carrying `payload` bytes.
#[doc(hidden)]
pub const fn encrypted_frame_len(payload: usize) -> usize {
    ENCRYPTED_SV2_FRAME_HEADER_SIZE
        + payload
        + payload.div_ceil(SV2_FRAME_PLAINTEXT_CHUNK_SIZE) * AEAD_MAC_LEN
}

pub struct NoiseConn {
    pub reader: NoiseReader,
    pub writer: NoiseWriter,
}

/// Receive half. `recv` is not cancel-safe: a dropped call loses a partly
/// read frame, so a session that selects over input reads from a task.
pub struct NoiseReader {
    pub stream: OwnedReadHalf,
    pub decoder: NoiseDecoder,
    // `next_transport_frame` consumes the state; a failed round leaves `None`
    // and the connection must close (codec_sv2 nonce rule).
    pub rx: Option<TransportDecryptState>,
    /// Encrypted bytes one frame may take; see [`MAX_CLIENT_PAYLOAD`].
    pub max_frame: usize,
    /// Encrypted bytes read so far for the frame being decoded.
    pub frame_read: usize,
}

pub struct NoiseWriter {
    /// Closes a frame that makes no progress for the write timeout, or that
    /// drains below [`DEFAULT_MIN_DRAIN_RATE`].
    stream: WriteDeadline<OwnedWriteHalf>,
    /// Started once per frame.
    budget: Arc<ResponseBudget>,
    pub encoder: NoiseEncoder,
    pub tx: TransportEncryptState,
}

#[doc(hidden)]
pub fn codec_err(e: codec_sv2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("sv2 codec: {e:?}"))
}

/// Reads the bytes the decoder is waiting for: the rest of one handshake
/// message, encrypted header, or encrypted chunk.
async fn fill<R: AsyncReadExt + Unpin>(
    stream: &mut R,
    decoder: &mut NoiseDecoder,
) -> io::Result<()> {
    let n = stream.read_exact(decoder.read_buf()).await?;
    decoder.advance(n).map_err(codec_err)
}

impl NoiseConn {
    pub async fn accept(
        mut stream: TcpStream,
        responder: Box<Responder>,
        write_timeout: Duration,
    ) -> io::Result<Self> {
        let mut decoder = NoiseDecoder::new();
        let mut encoder = NoiseEncoder::new();
        let first = loop {
            match decoder
                .next_handshake_frame::<Responder>()
                .map_err(codec_err)?
            {
                Decoded::Frame(m) => break m,
                Decoded::Incomplete => fill(&mut stream, &mut decoder).await?,
            };
        };
        let re_pub = first
            .payload()
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sv2: handshake size"))?;
        let (reply, transport) = Handshake::responder(responder)
            .step_1(re_pub)
            .map_err(codec_err)?;
        stream
            .write_all(encoder.encode_handshake(reply).as_ref())
            .await?;
        let (tx, rx) = transport.split();
        let max_frame = encrypted_frame_len(MAX_CLIENT_PAYLOAD);
        Ok(Self::new(
            stream,
            encoder,
            decoder,
            tx,
            rx,
            write_timeout,
            max_frame,
        ))
    }

    pub async fn connect(
        mut stream: TcpStream,
        initiator: Box<Initiator>,
        write_timeout: Duration,
    ) -> io::Result<Self> {
        let mut decoder = NoiseDecoder::new();
        let mut encoder = NoiseEncoder::new();
        let (first, sent) = Handshake::initiator(initiator)
            .step_0()
            .map_err(codec_err)?;
        stream
            .write_all(encoder.encode_handshake(first).as_ref())
            .await?;
        let reply = loop {
            match decoder
                .next_handshake_frame::<codec_sv2::InitiatorSent>()
                .map_err(codec_err)?
            {
                Decoded::Frame(m) => break m,
                Decoded::Incomplete => fill(&mut stream, &mut decoder).await?,
            };
        };
        let reply = reply
            .payload()
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sv2: handshake size"))?;
        let (tx, rx) = sent.step_2(reply).map_err(codec_err)?.split();
        // TP→client frames are bounded by the 24-bit frame length only.
        Ok(Self::new(
            stream,
            encoder,
            decoder,
            tx,
            rx,
            write_timeout,
            usize::MAX,
        ))
    }

    #[doc(hidden)]
    pub fn new(
        stream: TcpStream,
        encoder: NoiseEncoder,
        decoder: NoiseDecoder,
        tx: TransportEncryptState,
        rx: TransportDecryptState,
        write_timeout: Duration,
        max_frame: usize,
    ) -> Self {
        let (read, write) = stream.into_split();
        let budget = Arc::new(ResponseBudget::default());
        Self {
            reader: NoiseReader {
                stream: read,
                decoder,
                rx: Some(rx),
                max_frame,
                frame_read: 0,
            },
            writer: NoiseWriter {
                stream: WriteDeadline::new(
                    write,
                    write_timeout,
                    DEFAULT_MIN_DRAIN_RATE,
                    Arc::clone(&budget),
                ),
                budget,
                encoder,
                tx,
            },
        }
    }

    pub fn into_split(self) -> (NoiseReader, NoiseWriter) {
        (self.reader, self.writer)
    }

    pub async fn send<T: Serialize + GetSize>(&mut self, msg_type: u8, msg: T) -> io::Result<()> {
        self.writer.send(msg_type, msg).await
    }

    pub async fn recv(&mut self) -> io::Result<Frame> {
        self.reader.recv().await
    }
}

impl NoiseWriter {
    pub async fn send<T: Serialize + GetSize>(&mut self, msg_type: u8, msg: T) -> io::Result<()> {
        let frame = MessageFrame::from_message(msg, msg_type, 0, false).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("sv2 frame: {e:?}"))
        })?;
        let bytes = self
            .encoder
            .encode_transport(frame, &mut self.tx)
            .map_err(codec_err)?;
        // The allowance grows with the bytes written: a slow reader still gets
        // a multi-MB RequestTransactionData.Success. One that stops, or takes a
        // few bytes before each deadline, does not hold the session.
        self.budget.start();
        self.stream.write_all(bytes.as_ref()).await
    }
}

impl NoiseReader {
    pub async fn recv(&mut self) -> io::Result<Frame> {
        loop {
            let state = self
                .rx
                .take()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "sv2: decrypt failed"))?;
            match self
                .decoder
                .next_transport_frame(state)
                .map_err(codec_err)?
            {
                Decrypted::Frame(mut frame, state) => {
                    self.rx = Some(state);
                    self.frame_read = 0;
                    return Ok(Frame {
                        msg_type: frame.header().msg_type(),
                        payload: frame.payload().to_vec(),
                    });
                }
                Decrypted::Incomplete(state) => {
                    self.rx = Some(state);
                    // codec_sv2 keeps the decrypted header private and asks
                    // for at most one chunk per read, so the declared length
                    // is not visible. Reads never cross a frame boundary, so
                    // the running count closes an oversized frame before the
                    // chunk that would exceed the cap is read.
                    self.frame_read += self.decoder.read_len();
                    if self.frame_read > self.max_frame {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sv2: frame over the size cap",
                        ));
                    }
                    fill(&mut self.stream, &mut self.decoder).await?;
                }
            }
        }
    }
}
