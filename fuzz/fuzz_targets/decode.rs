#![no_main]

use libfuzzer_sys::fuzz_target;
use tiny_resp3::types::Value;

fuzz_target!(|data: &[u8]| {
    let _ = Value::decode(data);
});
