#![no_main]

use std::cell::RefCell;
use std::io::{self, Read, Write as IoWrite};
use std::net::TcpStream;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use testcontainers::GenericImage;
use testcontainers::runners::AsyncRunner;
use tiny_resp3::Frame;
use tiny_resp3::types::Value;
use tiny_resp3_fuzz::OwnedValue;

// ─── Static container state ───────────────────────────────────────────────────

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static REDIS_PORT: OnceLock<u16> = OnceLock::new();
// Mutex ensures the static is Sync regardless of ContainerAsync's own Sync impl.
// We never lock it after initialisation — the sole purpose is to prevent Drop.
static CONTAINER: OnceLock<Mutex<testcontainers::ContainerAsync<GenericImage>>> = OnceLock::new();

// ─── Per-thread connection + scratch buffer ───────────────────────────────────

struct ConnState {
    stream: TcpStream,
    buf: Vec<u8>,
}

thread_local! {
    static CONN: RefCell<Option<ConnState>> = const { RefCell::new(None) };
}

// ─── VecWriter ────────────────────────────────────────────────────────────────

struct VecWriter(Vec<u8>);

impl tiny_resp3::Write for VecWriter {
    type Error = core::convert::Infallible;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
}

// ─── Lazy container startup ───────────────────────────────────────────────────

fn redis_port() -> u16 {
    *REDIS_PORT.get_or_init(|| {
        let rt = TOKIO_RT.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime")
        });
        rt.block_on(async {
            let container = GenericImage::new("redis", "7-alpine")
                .with_exposed_port(6379.into())
                .start()
                .await
                .expect("redis container start");
            let port = container
                .get_host_port_ipv4(6379)
                .await
                .expect("redis port");
            CONTAINER.set(Mutex::new(container)).ok();
            port
        })
    })
}

// ─── Connection management ────────────────────────────────────────────────────

fn connect_and_negotiate(port: u16) -> io::Result<ConnState> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    // Hardcoded HELLO 3 bytes — intentionally not via our encoder so that setup
    // failures are not caused by bugs under test.
    stream.write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")?;
    let mut buf = Vec::with_capacity(4096);
    read_full_frame(&mut stream, &mut buf)?;
    Ok(ConnState { stream, buf })
}

// ─── Partial-read loop ────────────────────────────────────────────────────────

const MAX_RESPONSE_LEN: usize = 64 * 1024;

fn read_full_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut tmp = [0u8; 4096];
    loop {
        // Decode inside a block so the borrow on `buf` ends before we extend it.
        let outcome: Result<Option<usize>, _> = {
            match Value::decode(buf.as_slice()) {
                Ok(Frame::Complete(_, consumed)) => Ok(Some(consumed)),
                Ok(Frame::Incomplete) => Ok(None),
                Err(e) => {
                    // Real Redis must never send malformed RESP3.  If our decoder
                    // rejects a genuine Redis response that is a decoder bug —
                    // surface it as a panic so libfuzzer captures the artifact.
                    panic!(
                        "Value::decode returned an error on a real Redis response: {e:?}\n\
                         raw bytes: {buf:?}"
                    );
                }
            }
        };

        match outcome {
            Ok(Some(consumed)) => return Ok(consumed),
            Ok(None) => {
                if buf.len() >= MAX_RESPONSE_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response too large",
                    ));
                }
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) => return Err(e),
        }
    }
}

// ─── Round-trip re-encoder (mirrors roundtrip.rs) ────────────────────────────

fn reencode(buf: &[u8], out: &mut Vec<u8>) -> usize {
    let (v, header_consumed) = Value::decode(buf)
        .expect("reencode: decode failed")
        .complete()
        .expect("reencode: expected Complete, got Incomplete");

    let mut w = VecWriter(std::mem::take(out));
    tiny_resp3::encode(&v, &mut w).unwrap();
    *out = w.0;

    let (tail, child_count): (&[u8], usize) = match &v {
        Value::Array { tail, len } => (tail, *len),
        Value::Set { tail, len } => (tail, *len),
        Value::Push { tail, len } => (tail, *len),
        Value::Map { tail, len } => (tail, len * 2),
        Value::Attribute { tail, len } => (tail, len * 2 + 1),
        _ => return header_consumed,
    };

    let mut children_buf: &[u8] = tail;
    let mut children_total = 0usize;
    for _ in 0..child_count {
        let child_consumed = reencode(children_buf, out);
        children_buf = &children_buf[child_consumed..];
        children_total += child_consumed;
    }
    header_consumed + children_total
}

// ─── Fuzz target ──────────────────────────────────────────────────────────────

/// Known-good RESP3 commands pipelined alongside the fuzz input.
/// They exercise common Redis response types (SimpleString, Integer, BulkString)
/// and keep the corpus useful even when the fuzz input triggers a disconnect.
const KNOWN_GOOD: &[&[u8]] = &[
    b"*1\r\n$4\r\nPING\r\n",
    b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n",
    b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n",
];

fuzz_target!(|owned: OwnedValue| {
    let port = redis_port();

    CONN.with(|cell| {
        let mut guard = cell.borrow_mut();

        // Reconnect if the connection is absent or was dropped after an error.
        if guard.is_none() {
            match connect_and_negotiate(port) {
                Ok(state) => *guard = Some(state),
                Err(_) => return, // container not ready; skip this iteration
            }
        }

        let state = guard.as_mut().unwrap();
        let fuzz_bytes = owned.to_bytes();

        // ── Phase 1: pipeline all writes before reading any response ──────────
        // Send the fuzz input first, then the known-good commands.  Redis
        // processes commands in order, so we collect all responses in order too.
        let cmds: &[&[u8]] = &[&fuzz_bytes, KNOWN_GOOD[0], KNOWN_GOOD[1], KNOWN_GOOD[2]];
        let mut sent = 0usize;
        for cmd in cmds {
            if state.stream.write_all(cmd).is_err() {
                *guard = None;
                return;
            }
            sent += 1;
        }

        // ── Phase 2: read & verify each response ──────────────────────────────
        let mut reencoded = Vec::new();
        for _ in 0..sent {
            state.buf.clear();
            let consumed = match read_full_frame(&mut state.stream, &mut state.buf) {
                Ok(n) => n,
                Err(_) => {
                    *guard = None;
                    return;
                }
            };

            reencoded.clear();
            let re_consumed = reencode(&state.buf[..consumed], &mut reencoded);

            assert_eq!(
                re_consumed,
                consumed,
                "reencode consumed {re_consumed} bytes but response frame was {consumed}\n\
                 raw response: {:?}",
                &state.buf[..consumed],
            );
            assert_eq!(
                reencoded,
                &state.buf[..consumed],
                "response round-trip mismatch\n\
                 response:  {:?}\n\
                 reencoded: {reencoded:?}",
                &state.buf[..consumed],
            );
        }
    });
});
