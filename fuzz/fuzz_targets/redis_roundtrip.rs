#![no_main]

use std::cell::RefCell;
use std::io::{self, Read, Write as IoWrite};
use std::net::TcpStream;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use testcontainers::GenericImage;
use testcontainers::runners::AsyncRunner;
use tiny_resp3_fuzz::{OwnedValue, full_consumed, reencode};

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
        match full_consumed(buf.as_slice()) {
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
            Err(e) => {
                // Real Redis must never send malformed RESP3.
                panic!(
                    "full_consumed returned an error on a real Redis response: {e:?}\n\
                     raw bytes: {buf:?}"
                );
            }
        }
    }
}

// ─── Fuzz target ──────────────────────────────────────────────────────────────

/// Known-good RESP3 commands pipelined alongside the fuzz input.
/// They exercise common Redis response types (SimpleString, Integer, BulkString)
/// and keep the corpus useful even when the fuzz input triggers a disconnect.
const KNOWN_GOOD: &[&[u8]] = &[
    b"*1\r\n$4\r\nPING\r\n",
    b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n",
    b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n",
    // Set operations (Set type in RESP3)
    b"*3\r\n$4\r\nSADD\r\n$5\r\nmyset\r\n$1\r\n1\r\n",
    b"*2\r\n$8\r\nSMEMBERS\r\n$5\r\nmyset\r\n",
    // Hash operations (Map type in RESP3)
    b"*4\r\n$4\r\nHSET\r\n$6\r\nmyhash\r\n$2\r\nk1\r\n$2\r\nv1\r\n",
    b"*2\r\n$7\r\nHGETALL\r\n$6\r\nmyhash\r\n",
    // ECHO of a nested structure (Array of Integers)
    b"*2\r\n$4\r\nECHO\r\n*2\r\n:1\r\n:2\r\n",
    // HELLO 3 to get a Map response with attributes
    b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n",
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
        let mut sent = 0usize;
        if state.stream.write_all(&fuzz_bytes).is_err() {
            *guard = None;
            return;
        }
        sent += 1;

        for cmd in KNOWN_GOOD {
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
