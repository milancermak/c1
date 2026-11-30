#![no_main]

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use arbitrary::Arbitrary;
use c1_proto::core::{C1Request, C1Response};
use c1_proto::exec::{ExecRequest, ExecResponse};
use c1_proto::identity::{ComponentKeypair, ComponentPublicKey};
use c1_proto::ticket::{TicketClaims, TicketVerifier};
use c1_proto::transport::{BoundedLine, read_bounded_line};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, BufReader, ReadBuf};

#[derive(Debug, Arbitrary)]
struct FrameFuzzInput {
    max_bytes_raw: u8,
    chunk_size_raw: u8,
    stream_bytes: Vec<u8>,
    json_bytes: Vec<u8>,
    hex_str: String,
    ticket_str: String,
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk: usize,
}

impl AsyncRead for ChunkedReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let end = (self.pos + self.chunk)
            .min(self.data.len())
            .min(self.pos + buf.remaining());
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        Poll::Ready(Ok(()))
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-thread tokio runtime")
    })
}

fn fixed_verifier() -> &'static TicketVerifier {
    static VERIFIER: OnceLock<TicketVerifier> = OnceLock::new();
    VERIFIER.get_or_init(|| {
        let kp = ComponentKeypair::from_seed([0x42; 32]);
        TicketVerifier::new(
            kp.public_key(),
            "fuzz-exec".to_owned(),
            "gen-1".to_owned(),
            "/ws".to_owned(),
        )
    })
}

fuzz_target!(|input: FrameFuzzInput| {
    let max_bytes = usize::from(input.max_bytes_raw).max(1);
    let chunk = usize::from(input.chunk_size_raw % 32).max(1);

    // 1. Bounded line reader: arbitrary chunk splits, never panics, never buffers past max_bytes.
    runtime().block_on(async {
        let mut reader = BufReader::with_capacity(
            chunk,
            ChunkedReader {
                data: &input.stream_bytes,
                pos: 0,
                chunk,
            },
        );
        let mut buf = Vec::new();
        let mut discarding = false;
        let mut iterations = 0usize;
        loop {
            iterations += 1;
            assert!(
                iterations <= input.stream_bytes.len() + 16,
                "read_bounded_line failed to make progress"
            );
            match read_bounded_line(&mut reader, &mut buf, max_bytes, &mut discarding).await {
                Ok(BoundedLine::Eof) => break,
                Ok(BoundedLine::TooLarge) => {
                    assert!(buf.is_empty(), "buffer must be cleared on TooLarge");
                }
                Ok(BoundedLine::Line(line)) => {
                    assert!(
                        line.chars().count() <= max_bytes,
                        "line exceeded max_bytes ({max_bytes})"
                    );
                }
                Err(_) => break,
            }
        }
    });

    // 2. Wire protocol JSON decoders + round-trip serialization.
    if let Ok(req) = serde_json::from_slice::<C1Request>(&input.json_bytes) {
        let _ = serde_json::to_vec(&req);
    }
    if let Ok(resp) = serde_json::from_slice::<C1Response>(&input.json_bytes) {
        let _ = serde_json::to_vec(&resp);
    }
    if let Ok(req) = serde_json::from_slice::<ExecRequest>(&input.json_bytes) {
        let _ = serde_json::to_vec(&req);
    }
    if let Ok(resp) = serde_json::from_slice::<ExecResponse>(&input.json_bytes) {
        let _ = serde_json::to_vec(&resp);
    }

    // 3. Identity & ticket parsing: forged/malformed inputs must never panic or verify.
    let _ = ComponentPublicKey::from_hex(&input.hex_str);
    let _ = ComponentPublicKey::from_slice(&input.json_bytes);
    let _ = ComponentKeypair::from_seed_hex(&input.hex_str);

    let claims = TicketClaims {
        project_id: "proj-fuzz",
        epoch: 1,
        executor_id: "fuzz-exec",
        generation: "gen-1",
        workspace_root: "/ws",
        action: "fs.read",
        idempotency_key: "README.md",
        payload_digest: "00",
        expires_at_ms: 4_102_444_800_000,
        capabilities_digest: None,
    };
    let verify_res = fixed_verifier().verify_claims(&input.ticket_str, &claims);
    assert!(
        verify_res.is_err(),
        "forged fuzz ticket unexpectedly verified: {:?}",
        input.ticket_str
    );
});
