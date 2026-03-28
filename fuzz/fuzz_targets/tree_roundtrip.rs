#![no_main]

use libfuzzer_sys::fuzz_target;
use tiny_resp3::{BumpArena, Frame, Tree, decode_tree, error::Resp3Error};
use tiny_resp3_fuzz::OwnedValue;

// ---------------------------------------------------------------------------
// tree_to_owned: Recursively convert a materialized Tree back into an
// OwnedValue so we can use its to_bytes() for comparison.
// ---------------------------------------------------------------------------

fn tree_to_owned(tree: &Tree<'_, '_>) -> OwnedValue {
    match tree {
        Tree::Leaf(v) => match v {
            tiny_resp3::types::Value::SimpleString(s) => OwnedValue::SimpleString(s.to_vec()),
            tiny_resp3::types::Value::SimpleError(s) => OwnedValue::SimpleError(s.to_vec()),
            tiny_resp3::types::Value::Integer(n) => OwnedValue::Integer(*n),
            tiny_resp3::types::Value::BulkString(d) => OwnedValue::BulkString(d.to_vec()),
            tiny_resp3::types::Value::Null => OwnedValue::Null,
            tiny_resp3::types::Value::Boolean(b) => OwnedValue::Boolean(*b),
            tiny_resp3::types::Value::Double(d) => {
                if d.is_infinite() {
                    if d.is_sign_positive() {
                        OwnedValue::Double(tiny_resp3_fuzz::OwnedDouble::PosInf)
                    } else {
                        OwnedValue::Double(tiny_resp3_fuzz::OwnedDouble::NegInf)
                    }
                } else {
                    OwnedValue::Double(tiny_resp3_fuzz::OwnedDouble::Whole(*d as i32))
                }
            }
            tiny_resp3::types::Value::BigNumber(n) => {
                OwnedValue::BigNumber(tiny_resp3_fuzz::OwnedBigNumber(n.to_vec()))
            }
            tiny_resp3::types::Value::BulkError(d) => OwnedValue::BulkError(d.to_vec()),
            tiny_resp3::types::Value::VerbatimString { encoding, data } => {
                OwnedValue::VerbatimString {
                    encoding: **encoding,
                    data: data.to_vec(),
                }
            }
            tiny_resp3::types::Value::StreamedString => OwnedValue::StreamedString,
            tiny_resp3::types::Value::Chunk(d) => OwnedValue::Chunk(d.to_vec()),
            tiny_resp3::types::Value::EndOfStream => OwnedValue::EndOfStream,
            tiny_resp3::types::Value::StreamedArray => OwnedValue::StreamedArray,
            tiny_resp3::types::Value::StreamedMap => OwnedValue::StreamedMap,
            tiny_resp3::types::Value::StreamedSet => OwnedValue::StreamedSet,
            _ => unreachable!("Value::decode should not return other variants in this context"),
        },
        Tree::Array(children) => OwnedValue::Array(children.iter().map(tree_to_owned).collect()),
        Tree::Set(children) => OwnedValue::Set(children.iter().map(tree_to_owned).collect()),
        Tree::Push(children) => OwnedValue::Push(children.iter().map(tree_to_owned).collect()),
        Tree::Map(pairs) => OwnedValue::Map(
            pairs
                .iter()
                .map(|(k, v)| (tree_to_owned(k), tree_to_owned(v)))
                .collect(),
        ),
        Tree::Attribute { attribs, inner } => OwnedValue::Attribute {
            attribs: attribs
                .iter()
                .map(|(k, v)| (tree_to_owned(k), tree_to_owned(v)))
                .collect(),
            inner: Box::new(tree_to_owned(inner)),
        },
    }
}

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
