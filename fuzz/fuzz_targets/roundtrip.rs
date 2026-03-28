#![no_main]

use libfuzzer_sys::fuzz_target;
use tiny_resp3::types::Value;
use tiny_resp3_fuzz::OwnedValue;

// ---------------------------------------------------------------------------
// VecWriter: a Write impl that appends to a Vec<u8>.
// ---------------------------------------------------------------------------

struct VecWriter(Vec<u8>);

impl tiny_resp3::Write for VecWriter {
    type Error = core::convert::Infallible;

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// reencode: decode one frame from `buf`, re-encode it to `out`, and return
// the total number of bytes consumed from `buf` (header + all children for
// aggregates). This recursive design correctly advances past entire subtrees,
// not just aggregate headers.
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Fuzz target
// ---------------------------------------------------------------------------

fuzz_target!(|owned: OwnedValue| {
    let bytes = owned.to_bytes();

    // First verify decode succeeds on what we generated
    match Value::decode(&bytes) {
        Ok(tiny_resp3::Frame::Complete(_, _)) => {}
        Ok(tiny_resp3::Frame::Incomplete) => {
            panic!("decode returned Incomplete on valid input\nbytes={bytes:?}")
        }
        Err(e) => panic!("decode failed on valid input: {e:?}\nbytes={bytes:?}"),
    }

    // Re-encode by decoding and re-encoding every frame recursively
    let mut re_encoded = Vec::new();
    let consumed = reencode(&bytes, &mut re_encoded);

    assert_eq!(
        consumed,
        bytes.len(),
        "not all bytes consumed: consumed={consumed}, total={}",
        bytes.len()
    );
    assert_eq!(
        re_encoded, bytes,
        "roundtrip mismatch\noriginal:   {bytes:?}\nre-encoded: {re_encoded:?}"
    );
});
