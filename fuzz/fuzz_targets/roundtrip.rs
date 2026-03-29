#![no_main]

use libfuzzer_sys::fuzz_target;
use tiny_resp3::types::Value;
use tiny_resp3_fuzz::{OwnedValue, reencode};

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
