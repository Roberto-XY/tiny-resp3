use core::mem::MaybeUninit;

use crate::arena::BumpArena;
use crate::error::Resp3Error;
use crate::types::{Frame, Value};

/// A fully-resolved RESP3 value tree.
///
/// Two lifetimes:
/// - `'src`: leaf data is zero-copy from the wire buffer (bulk strings, etc.)
/// - `'bump`: tree structure nodes (slices of children) live in the arena
///
/// Streaming variants (`StreamedArray`, `StreamedMap`, etc.) are wrapped as
/// `Tree::Leaf` — this decoder does not attempt to flatten streamed data.
/// Use [`Value::decode`] + [`AggregateIter`](crate::AggregateIter) directly
/// for streamed frames.
#[derive(Debug)]
pub enum Tree<'src, 'bump> {
    Leaf(Value<'src>),
    Array(&'bump [Tree<'src, 'bump>]),
    Map(&'bump [(Tree<'src, 'bump>, Tree<'src, 'bump>)]),
    Set(&'bump [Tree<'src, 'bump>]),
    Attribute {
        attribs: &'bump [(Tree<'src, 'bump>, Tree<'src, 'bump>)],
        inner: &'bump Tree<'src, 'bump>,
    },
    Push(&'bump [Tree<'src, 'bump>]),
}

/// Decode a single RESP3 frame from `src` into a fully-resolved [`Tree`],
/// recursing into nested aggregates up to `max_depth` levels.
///
/// Returns [`Frame::Complete`]`(tree, bytes_consumed)` on success, or
/// [`Frame::Incomplete`] when the buffer does not yet hold a full frame.
///
/// # Errors
///
/// - [`Resp3Error::InvalidProtocol`] — the bytes violate the RESP3 spec
/// - [`Resp3Error::DepthLimitExceeded`] — nesting exceeded `max_depth`
/// - [`Resp3Error::ArenaFull`] — the arena's backing buffer is exhausted
///
/// # Note on stack depth
///
/// This function recurses up to `max_depth` Rust stack frames. On embedded
/// targets with small stacks, keep `max_depth` ≤ 8.
pub fn decode_tree<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    max_depth: usize,
) -> Result<Frame<Tree<'src, 'bump>>, Resp3Error> {
    match decode_tree_inner(src, bump, 0, max_depth) {
        Ok((tree, n)) => Ok(Frame::Complete(tree, n)),
        Err(Resp3Error::Incomplete) => Ok(Frame::Incomplete),
        Err(e) => Err(e),
    }
}

fn decode_tree_inner<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
) -> Result<(Tree<'src, 'bump>, usize), Resp3Error> {
    let (value, mut consumed) = Value::decode_raw(src)?;

    match value {
        Value::Array { len, .. } => {
            let children = decode_children(src, bump, depth, max_depth, &mut consumed, len)?;
            Ok((Tree::Array(children), consumed))
        }
        Value::Set { len, .. } => {
            let children = decode_children(src, bump, depth, max_depth, &mut consumed, len)?;
            Ok((Tree::Set(children), consumed))
        }
        Value::Push { len, .. } => {
            let children = decode_children(src, bump, depth, max_depth, &mut consumed, len)?;
            Ok((Tree::Push(children), consumed))
        }
        Value::Map { len, .. } => {
            let pairs = decode_pairs(src, bump, depth, max_depth, &mut consumed, len)?;
            Ok((Tree::Map(pairs), consumed))
        }
        Value::Attribute { len, .. } => {
            // depth guard covers both the pairs and the mandatory inner reply
            if depth >= max_depth {
                return Err(Resp3Error::DepthLimitExceeded);
            }
            let attribs = decode_pairs(src, bump, depth, max_depth, &mut consumed, len)?;
            // The attribute is always followed by the actual reply value.
            let (inner_tree, ni) = decode_tree_inner(&src[consumed..], bump, depth + 1, max_depth)?;
            consumed += ni;
            let inner_slot = bump.alloc_one::<Tree<'src, 'bump>>()?;
            inner_slot.write(inner_tree);
            let inner: &'bump Tree<'src, 'bump> = unsafe { inner_slot.assume_init_ref() };
            Ok((Tree::Attribute { attribs, inner }, consumed))
        }
        scalar => Ok((Tree::Leaf(scalar), consumed)),
    }
}

/// Decode `len` sequential child trees and return them as an arena-allocated slice.
fn decode_children<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
    consumed: &mut usize,
    len: usize,
) -> Result<&'bump [Tree<'src, 'bump>], Resp3Error> {
    if depth >= max_depth && len > 0 {
        return Err(Resp3Error::DepthLimitExceeded);
    }
    let slots: &'bump mut [MaybeUninit<Tree<'src, 'bump>>] =
        bump.alloc_slice_uninit::<Tree<'src, 'bump>>(len)?;
    for slot in slots.iter_mut() {
        let (child, n) = decode_tree_inner(&src[*consumed..], bump, depth + 1, max_depth)?;
        slot.write(child);
        *consumed += n;
    }
    // Safety: every slot was written in the loop above.
    // MaybeUninit<T> has the same memory layout as T, so the cast is valid.
    let ptr = slots.as_ptr() as *const Tree<'src, 'bump>;
    Ok(unsafe { core::slice::from_raw_parts(ptr, slots.len()) })
}

/// Decode `len` key-value pairs and return them as an arena-allocated slice of tuples.
fn decode_pairs<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
    consumed: &mut usize,
    len: usize,
) -> Result<&'bump [(Tree<'src, 'bump>, Tree<'src, 'bump>)], Resp3Error> {
    if depth >= max_depth && len > 0 {
        return Err(Resp3Error::DepthLimitExceeded);
    }
    type Pair<'a, 'b> = (Tree<'a, 'b>, Tree<'a, 'b>);
    let slots: &'bump mut [MaybeUninit<Pair<'src, 'bump>>] =
        bump.alloc_slice_uninit::<Pair<'src, 'bump>>(len)?;
    for slot in slots.iter_mut() {
        let (k, nk) = decode_tree_inner(&src[*consumed..], bump, depth + 1, max_depth)?;
        *consumed += nk;
        let (v, nv) = decode_tree_inner(&src[*consumed..], bump, depth + 1, max_depth)?;
        *consumed += nv;
        slot.write((k, v));
    }
    // Safety: every slot was written in the loop above.
    let ptr = slots.as_ptr() as *const Pair<'src, 'bump>;
    Ok(unsafe { core::slice::from_raw_parts(ptr, slots.len()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scalar_simple_string() {
        let mut backing = [0u8; 64];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"+OK\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, 5);
        assert!(matches!(tree, Tree::Leaf(Value::SimpleString(b"OK"))));
    }

    #[test]
    fn test_scalar_integer() {
        let mut backing = [0u8; 64];
        let mut bump = BumpArena::new(&mut backing);
        let src = b":42\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, 5);
        assert!(matches!(tree, Tree::Leaf(Value::Integer(42))));
    }

    #[test]
    fn test_flat_array_of_integers() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"*3\r\n:1\r\n:2\r\n:3\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Array(children) = tree else {
            panic!("expected Array")
        };
        assert_eq!(children.len(), 3);
        assert!(matches!(children[0], Tree::Leaf(Value::Integer(1))));
        assert!(matches!(children[1], Tree::Leaf(Value::Integer(2))));
        assert!(matches!(children[2], Tree::Leaf(Value::Integer(3))));
    }

    #[test]
    fn test_nested_array() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // *2\r\n  *2\r\n  :1\r\n  :2\r\n  :3\r\n
        let src = b"*2\r\n*2\r\n:1\r\n:2\r\n:3\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Array(outer) = tree else {
            panic!("expected outer Array")
        };
        assert_eq!(outer.len(), 2);
        let Tree::Array(inner) = &outer[0] else {
            panic!("expected inner Array")
        };
        assert_eq!(inner.len(), 2);
        assert!(matches!(inner[0], Tree::Leaf(Value::Integer(1))));
        assert!(matches!(inner[1], Tree::Leaf(Value::Integer(2))));
        assert!(matches!(outer[1], Tree::Leaf(Value::Integer(3))));
    }

    #[test]
    fn test_map() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // %2\r\n  +key1\r\n  :1\r\n  +key2\r\n  :2\r\n
        let src = b"%2\r\n+key1\r\n:1\r\n+key2\r\n:2\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Map(pairs) = tree else {
            panic!("expected Map")
        };
        assert_eq!(pairs.len(), 2);
        assert!(matches!(
            pairs[0].0,
            Tree::Leaf(Value::SimpleString(b"key1"))
        ));
        assert!(matches!(pairs[0].1, Tree::Leaf(Value::Integer(1))));
        assert!(matches!(
            pairs[1].0,
            Tree::Leaf(Value::SimpleString(b"key2"))
        ));
        assert!(matches!(pairs[1].1, Tree::Leaf(Value::Integer(2))));
    }

    #[test]
    fn test_set() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"~3\r\n:1\r\n:2\r\n:3\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Set(elems) = tree else {
            panic!("expected Set")
        };
        assert_eq!(elems.len(), 3);
    }

    #[test]
    fn test_push() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let src = b">3\r\n+subscribe\r\n+channel\r\n:1\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Push(elems) = tree else {
            panic!("expected Push")
        };
        assert_eq!(elems.len(), 3);
    }

    #[test]
    fn test_attribute() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // |1\r\n  +ttl\r\n  :100\r\n  +payload\r\n
        let src = b"|1\r\n+ttl\r\n:100\r\n+payload\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs, inner } = tree else {
            panic!("expected Attribute")
        };
        assert_eq!(attribs.len(), 1);
        assert!(matches!(
            attribs[0].0,
            Tree::Leaf(Value::SimpleString(b"ttl"))
        ));
        assert!(matches!(attribs[0].1, Tree::Leaf(Value::Integer(100))));
        assert!(matches!(
            *inner,
            Tree::Leaf(Value::SimpleString(b"payload"))
        ));
    }

    #[test]
    fn test_depth_limit_exceeded() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // Array at depth 0 with max_depth 0 — cannot recurse into children
        let src = b"*1\r\n:1\r\n";
        let err = decode_tree(src, &mut bump, 0).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_arena_full() {
        let mut backing = [0u8; 0];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"*1\r\n:1\r\n";
        let err = decode_tree(src, &mut bump, 8).unwrap_err();
        assert_eq!(err, Resp3Error::ArenaFull);
    }

    #[test]
    fn test_consumed_bytes_match_total_wire_length() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // An array followed by extra data; consumed must be exactly the array's wire length
        let src = b"*2\r\n:1\r\n:2\r\n+extra\r\n";
        let (_, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        // "*2\r\n:1\r\n:2\r\n" = 12 bytes
        assert_eq!(consumed, 12);
    }

    #[test]
    fn test_leaf_data_is_zero_copy() {
        let src = b"$5\r\nhello\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let (tree, _) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        let Tree::Leaf(Value::BulkString(data)) = tree else {
            panic!("expected BulkString")
        };
        // The data slice must point into the original src buffer
        let src_start = src.as_ptr() as usize;
        let src_end = src_start + src.len();
        let data_ptr = data.as_ptr() as usize;
        assert!(data_ptr >= src_start && data_ptr + data.len() <= src_end);
    }

    #[test]
    fn test_streaming_variant_is_leaf() {
        let mut backing = [0u8; 64];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"*?\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, 4);
        assert!(matches!(tree, Tree::Leaf(Value::StreamedArray)));
    }

    #[test]
    fn test_incomplete() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let frame = decode_tree(b"*3\r\n:1\r\n", &mut bump, 8).unwrap();
        assert!(matches!(frame, Frame::Incomplete));
    }

    // --- Gap 1: Attribute with aggregate inner values ---

    #[test]
    fn test_attribute_with_array_inner() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // |1\r\n  +meta\r\n  :42\r\n  *2\r\n  :1\r\n  :2\r\n
        let src = b"|1\r\n+meta\r\n:42\r\n*2\r\n:1\r\n:2\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs, inner } = tree else {
            panic!("expected Attribute")
        };
        assert_eq!(attribs.len(), 1);
        assert!(matches!(
            attribs[0].0,
            Tree::Leaf(Value::SimpleString(b"meta"))
        ));
        assert!(matches!(attribs[0].1, Tree::Leaf(Value::Integer(42))));
        let Tree::Array(elems) = *inner else {
            panic!("expected Array inner")
        };
        assert_eq!(elems.len(), 2);
        assert!(matches!(elems[0], Tree::Leaf(Value::Integer(1))));
        assert!(matches!(elems[1], Tree::Leaf(Value::Integer(2))));
    }

    #[test]
    fn test_attribute_with_map_inner() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        // |1\r\n  +meta\r\n  :1\r\n  %1\r\n  +k\r\n  :99\r\n
        let src = b"|1\r\n+meta\r\n:1\r\n%1\r\n+k\r\n:99\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs: _, inner } = tree else {
            panic!("expected Attribute")
        };
        let Tree::Map(pairs) = *inner else {
            panic!("expected Map inner")
        };
        assert_eq!(pairs.len(), 1);
        assert!(matches!(pairs[0].0, Tree::Leaf(Value::SimpleString(b"k"))));
        assert!(matches!(pairs[0].1, Tree::Leaf(Value::Integer(99))));
    }

    #[test]
    fn test_nested_attribute() {
        // Outer Attribute whose inner reply is itself an Attribute.
        // Exercises the inner_slot.write + assume_init_ref path with a non-leaf inner.
        // |1\r\n  +a\r\n  :1\r\n  |1\r\n  +b\r\n  :2\r\n  +payload\r\n
        let src = b"|1\r\n+a\r\n:1\r\n|1\r\n+b\r\n:2\r\n+payload\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs, inner } = tree else {
            panic!("expected outer Attribute")
        };
        assert_eq!(attribs.len(), 1);
        assert!(matches!(
            attribs[0].0,
            Tree::Leaf(Value::SimpleString(b"a"))
        ));
        let Tree::Attribute {
            attribs: inner_attribs,
            inner: innermost,
        } = *inner
        else {
            panic!("expected inner Attribute")
        };
        assert_eq!(inner_attribs.len(), 1);
        assert!(matches!(
            inner_attribs[0].0,
            Tree::Leaf(Value::SimpleString(b"b"))
        ));
        assert!(matches!(
            *innermost,
            Tree::Leaf(Value::SimpleString(b"payload"))
        ));
    }

    // --- Gap 2: depth boundary interactions for Attribute ---

    #[test]
    fn test_attribute_itself_rejected_at_max_depth_zero() {
        // Attribute is at depth=0; max_depth=0 → 0 >= 0 → DepthLimitExceeded
        // before decoding any pairs or the inner reply.
        let src = b"|1\r\n+ttl\r\n:100\r\n+payload\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let err = decode_tree(src, &mut bump, 0).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_attribute_scalar_inner_at_depth_boundary_succeeds() {
        // max_depth=1: Attribute at depth=0 passes the guard (0 < 1).
        // Its pairs and the scalar inner reply are all decoded at depth=1, which
        // decode_pairs / decode_tree_inner accept for leaf values.
        let src = b"|1\r\n+ttl\r\n:100\r\n+payload\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let (tree, consumed) = decode_tree(src, &mut bump, 1).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        assert!(matches!(tree, Tree::Attribute { .. }));
    }

    #[test]
    fn test_attribute_aggregate_inner_exceeds_depth_limit() {
        // max_depth=1: Attribute at depth=0 passes the guard.
        // The inner reply is an Array decoded at depth=1; decode_children then
        // checks `1 >= 1 && len > 0` → DepthLimitExceeded.
        let src = b"|1\r\n+ttl\r\n:100\r\n*1\r\n:1\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let err = decode_tree(src, &mut bump, 1).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_attribute_aggregate_pairs_exceed_depth_limit() {
        // max_depth=1: Attribute at depth=0 passes the guard.
        // A pair value is itself an Array decoded at depth=1; that Array's children
        // are at depth=2 > max_depth=1 → DepthLimitExceeded inside decode_pairs.
        // |1\r\n  +ttl\r\n  *1\r\n:1\r\n  +payload\r\n
        let src = b"|1\r\n+ttl\r\n*1\r\n:1\r\n+payload\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let err = decode_tree(src, &mut bump, 1).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_arena_reuse_via_drop() {
        let mut backing = [0u8; 4096];
        {
            let mut bump = BumpArena::new(&mut backing);
            let src = b"*2\r\n:1\r\n:2\r\n";
            let _ = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        } // bump drops here, releasing the borrow on `backing`

        // After drop the backing is free to be used by a new arena
        let mut bump = BumpArena::new(&mut backing);
        let src = b":99\r\n";
        let (tree, _) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert!(matches!(tree, Tree::Leaf(Value::Integer(99))));
    }

    // --- RESP3 Spec Examples (Tree) ---

    #[test]
    fn test_spec_tree_nested_array() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"*2\r\n*3\r\n:1\r\n$5\r\nhello\r\n:2\r\n#f\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        let Tree::Array(outer) = tree else {
            panic!("Expected array")
        };
        assert_eq!(outer.len(), 2);
        let Tree::Array(inner) = &outer[0] else {
            panic!("Expected inner array")
        };
        assert_eq!(inner.len(), 3);
        assert!(matches!(inner[0], Tree::Leaf(Value::Integer(1))));
        assert!(matches!(inner[1], Tree::Leaf(Value::BulkString(b"hello"))));
        assert!(matches!(inner[2], Tree::Leaf(Value::Integer(2))));
        assert!(matches!(outer[1], Tree::Leaf(Value::Boolean(false))));
    }

    #[test]
    fn test_spec_tree_map() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        let Tree::Map(pairs) = tree else {
            panic!("Expected map")
        };
        assert_eq!(pairs.len(), 2);
        assert!(matches!(
            pairs[0].0,
            Tree::Leaf(Value::SimpleString(b"first"))
        ));
        assert!(matches!(pairs[0].1, Tree::Leaf(Value::Integer(1))));
    }

    #[test]
    fn test_spec_tree_set() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"~5\r\n+orange\r\n+apple\r\n#t\r\n:100\r\n:999\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        let Tree::Set(elems) = tree else {
            panic!("Expected set")
        };
        assert_eq!(elems.len(), 5);
        assert!(matches!(
            elems[0],
            Tree::Leaf(Value::SimpleString(b"orange"))
        ));
        assert!(matches!(elems[2], Tree::Leaf(Value::Boolean(true))));
    }

    #[test]
    fn test_spec_tree_attribute() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"|1\r\n+key-popularity\r\n%2\r\n$1\r\na\r\n,0.1923\r\n$1\r\nb\r\n,0.0012\r\n*2\r\n:2039123\r\n:9543892\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        let Tree::Attribute { attribs, inner } = tree else {
            panic!("Expected attribute")
        };
        assert_eq!(attribs.len(), 1);
        let Tree::Map(pop_map) = &attribs[0].1 else {
            panic!("Expected map in attribute")
        };
        assert_eq!(pop_map.len(), 2);
        let Tree::Array(data) = *inner else {
            panic!("Expected array inner")
        };
        assert_eq!(data.len(), 2);
    }

    #[test]
    fn test_spec_tree_push() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b">4\r\n+pubsub\r\n+message\r\n+somechannel\r\n+this is the message\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        let Tree::Push(elems) = tree else {
            panic!("Expected push")
        };
        assert_eq!(elems.len(), 4);
        assert!(matches!(
            elems[0],
            Tree::Leaf(Value::SimpleString(b"pubsub"))
        ));
    }

    #[test]
    fn test_spec_tree_blob_error() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"!21\r\nSYNTAX invalid syntax\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        assert!(matches!(
            tree,
            Tree::Leaf(Value::BulkError(b"SYNTAX invalid syntax"))
        ));
    }

    #[test]
    fn test_spec_tree_verbatim_string() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let input = b"=15\r\ntxt:Some string\r\n";
        let (tree, consumed) = decode_tree(input, &mut bump, 8)
            .unwrap()
            .complete()
            .unwrap();
        assert_eq!(consumed, input.len());
        assert!(matches!(
            tree,
            Tree::Leaf(Value::VerbatimString {
                encoding: b"txt",
                data: b"Some string"
            })
        ));
    }

    #[test]
    fn test_tree_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<Tree<'static, 'static>>();
        assert_sync::<Tree<'static, 'static>>();
    }
}
