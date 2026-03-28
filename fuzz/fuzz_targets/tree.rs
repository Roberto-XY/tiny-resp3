#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use tiny_resp3::{BumpArena, decode_tree};

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    let max_depth = match u.int_in_range(0..=64) {
        Ok(d) => d,
        Err(_) => return,
    };

    let arena_size = match u.int_in_range(0..=8192) {
        Ok(s) => s,
        Err(_) => return,
    };

    let remaining = match u.bytes(u.len()) {
        Ok(b) => b,
        Err(_) => return,
    };
    let mut backing = vec![0u8; arena_size];
    let mut bump = BumpArena::new(&mut backing);

    // Must never panic — ArenaFull and DepthLimitExceeded are recoverable errors
    let _ = decode_tree(remaining, &mut bump, max_depth);
});
