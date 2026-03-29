#![no_main]

use libfuzzer_sys::fuzz_target;
use tiny_resp3::{BumpArena, Frame, decode_tree, error::Resp3Error};
use tiny_resp3_fuzz::{tree_to_owned, OwnedValue};

// ---------------------------------------------------------------------------
// Fuzz target
// ---------------------------------------------------------------------------

fuzz_target!(|owned: OwnedValue| {
    let bytes = owned.to_bytes();

    // Verify decode_tree succeeds on what we generated
    // We use a large enough arena and depth limit for the generated OwnedValue
    let mut backing = vec![0u8; 65536];
    let mut bump = BumpArena::new(&mut backing);

    match decode_tree(&bytes, &mut bump, 32) {
        Ok(Frame::Complete(tree, consumed)) => {
            assert_eq!(
                consumed,
                bytes.len(),
                "decode_tree did not consume all bytes"
            );

            // Convert back to OwnedValue and re-encode to verify semantic equivalence
            let roundtripped_owned = tree_to_owned(&tree);
            let roundtripped_bytes = roundtripped_owned.to_bytes();

            assert_eq!(
                roundtripped_bytes, bytes,
                "Tree roundtrip mismatch\noriginal:   {bytes:?}\nroundtrip: {roundtripped_bytes:?}"
            );
        }
        Ok(Frame::Incomplete) => {
            panic!("decode_tree returned Incomplete on valid input\nbytes={bytes:?}");
        }
        Err(Resp3Error::ArenaFull) => {} // Expected for dense trees
        Err(e) => {
            panic!("decode_tree failed on valid input: {e:?}\nbytes={bytes:?}");
        }
    }
});
