#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tiny_resp3::{BumpArena, Frame, decode_tree};
use tiny_resp3_fuzz::{OwnedValue, tree_to_owned};

fuzz_target!(|data: &[u8]| {
    // 1. Unstructured fuzzing (current behavior)
    let mut u = Unstructured::new(data);

    if let Ok(max_depth) = u.int_in_range(0..=64) {
        if let Ok(arena_size) = u.int_in_range(0..=65536) {
            if let Ok(remaining) = u.bytes(u.len()) {
                let mut backing = vec![0u8; arena_size];
                let mut bump = BumpArena::new(&mut backing);

                // Must never panic
                let _ = decode_tree(remaining, &mut bump, max_depth);
            }
        }
    }

    // 2. Structured fuzzing (improved coverage)
    let mut u2 = Unstructured::new(data);
    if let Ok(owned) = <OwnedValue as Arbitrary>::arbitrary(&mut u2) {
        let bytes = owned.to_bytes();

        // Use a generous arena and depth for the structured case
        let mut backing = vec![0u8; 65536];
        let mut bump = BumpArena::new(&mut backing);

        match decode_tree(&bytes, &mut bump, 32) {
            Ok(Frame::Complete(tree, consumed)) => {
                assert_eq!(consumed, bytes.len());
                let roundtripped = tree_to_owned(&tree);
                let round_bytes = roundtripped.to_bytes();
                assert_eq!(
                    round_bytes, bytes,
                    "Tree roundtrip mismatch in structured decode_tree fuzz"
                );
            }
            Ok(Frame::Incomplete) => {
                panic!("decode_tree returned Incomplete on valid OwnedValue bytes");
            }
            Err(tiny_resp3::error::Resp3Error::ArenaFull) => {} // Acceptable
            Err(e) => {
                panic!("decode_tree failed on valid OwnedValue: {:?}", e);
            }
        }
    }
});
