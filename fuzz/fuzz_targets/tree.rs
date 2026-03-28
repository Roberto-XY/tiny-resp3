#![no_main]
use libfuzzer_sys::fuzz_target;
use tiny_resp3::{BumpArena, decode_tree};

fuzz_target!(|data: &[u8]| {
    let mut backing = [0u8; 4096];
    let mut bump = BumpArena::new(&mut backing);
    // Must never panic — ArenaFull and DepthLimitExceeded are recoverable errors
    let _ = decode_tree(data, &mut bump, 16);
});
