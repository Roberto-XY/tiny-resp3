#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tiny_resp3::types::Value;
use tiny_resp3_fuzz::OwnedValue;

fuzz_target!(|data: &[u8]| {
    // 1. Unstructured fuzzing (current behavior)
    // This is good for finding parser bugs on malformed input.
    let _ = Value::decode(data);

    // 2. Structured fuzzing (improved coverage)
    // Use the data as a seed for OwnedValue to generate valid-ish RESP3.
    let mut u = Unstructured::new(data);
    if let Ok(owned) = <OwnedValue as Arbitrary>::arbitrary(&mut u) {
        let bytes = owned.to_bytes();

        // Verify that the bytes we generated form a complete frame.
        // We use full_consumed because Value::decode only consumes headers for aggregates.
        match tiny_resp3_fuzz::full_consumed(&bytes) {
            Ok(Some(n)) => {
                assert_eq!(n, bytes.len(), "full_consumed did not match bytes.len()");
            }
            Ok(None) => {
                panic!(
                    "full_consumed returned Incomplete on valid OwnedValue bytes: {:?}",
                    bytes
                );
            }
            Err(e) => {
                panic!(
                    "full_consumed failed on valid OwnedValue: {:?}\nBytes: {:?}",
                    e, bytes
                );
            }
        }
    }
});
