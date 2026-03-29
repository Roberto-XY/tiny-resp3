use core::mem::MaybeUninit;

use crate::arena::BumpArena;
use crate::error::Resp3Error;
use crate::parser::{Parser, Token};
use crate::types::{Frame, Value};

/// A fully-resolved RESP3 value tree.
///
/// Two lifetimes:
/// - `'src`: leaf data is zero-copy from the wire buffer (bulk strings, etc.)
/// - `'bump`: tree structure nodes (slices of children) live in the arena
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
pub fn decode_tree<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    max_depth: usize,
) -> Result<Frame<Tree<'src, 'bump>>, Resp3Error> {
    let mut parser = Parser::new(src);
    match decode_tree_inner(&mut parser, bump, 0, max_depth) {
        Ok(tree) => Ok(Frame::Complete(tree, parser.consumed())),
        Err(Resp3Error::Incomplete) => Ok(Frame::Incomplete),
        Err(e) => Err(e),
    }
}

fn decode_tree_inner<'src, 'bump>(
    parser: &mut Parser<'src>,
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
) -> Result<Tree<'src, 'bump>, Resp3Error> {
    let token = parser
        .next_token()?
        .complete()
        .ok_or(Resp3Error::Incomplete)?
        .0;

    match token {
        Token::ArrayStart(len) => {
            let children = decode_children(parser, bump, depth, max_depth, len)?;
            Ok(Tree::Array(children))
        }
        Token::SetStart(len) => {
            let children = decode_children(parser, bump, depth, max_depth, len)?;
            Ok(Tree::Set(children))
        }
        Token::PushStart(len) => {
            let children = decode_children(parser, bump, depth, max_depth, len)?;
            Ok(Tree::Push(children))
        }
        Token::MapStart(len) => {
            let pairs = decode_pairs(parser, bump, depth, max_depth, len)?;
            Ok(Tree::Map(pairs))
        }
        Token::AttributeStart(len) => {
            if depth >= max_depth {
                return Err(Resp3Error::DepthLimitExceeded);
            }
            let attribs = decode_pairs(parser, bump, depth, max_depth, len)?;
            let inner_tree = decode_tree_inner(parser, bump, depth + 1, max_depth)?;
            let inner_slot = bump.alloc_one::<Tree<'src, 'bump>>()?;
            inner_slot.write(inner_tree);
            let inner: &'bump Tree<'src, 'bump> = unsafe { inner_slot.assume_init_ref() };
            Ok(Tree::Attribute { attribs, inner })
        }
        // Leaf tokens: convert back to Value for the Leaf variant.
        Token::SimpleString(s) => Ok(Tree::Leaf(Value::SimpleString(s))),
        Token::SimpleError(s) => Ok(Tree::Leaf(Value::SimpleError(s))),
        Token::Integer(i) => Ok(Tree::Leaf(Value::Integer(i))),
        Token::BulkString(b) => Ok(Tree::Leaf(Value::BulkString(b))),
        Token::Null => Ok(Tree::Leaf(Value::Null)),
        Token::Boolean(b) => Ok(Tree::Leaf(Value::Boolean(b))),
        Token::Double(d) => Ok(Tree::Leaf(Value::Double(d))),
        Token::BigNumber(b) => Ok(Tree::Leaf(Value::BigNumber(b))),
        Token::BulkError(b) => Ok(Tree::Leaf(Value::BulkError(b))),
        Token::VerbatimString { encoding, data } => {
            Ok(Tree::Leaf(Value::VerbatimString { encoding, data }))
        }
        Token::StreamedStringStart => Ok(Tree::Leaf(Value::StreamedString)),
        Token::StreamedArrayStart => Ok(Tree::Leaf(Value::StreamedArray)),
        Token::StreamedMapStart => Ok(Tree::Leaf(Value::StreamedMap)),
        Token::StreamedSetStart => Ok(Tree::Leaf(Value::StreamedSet)),
        Token::Chunk(b) => Ok(Tree::Leaf(Value::Chunk(b))),
        Token::EndOfStream => Ok(Tree::Leaf(Value::EndOfStream)),
    }
}

fn decode_children<'src, 'bump>(
    parser: &mut Parser<'src>,
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
    len: usize,
) -> Result<&'bump [Tree<'src, 'bump>], Resp3Error> {
    if depth >= max_depth && len > 0 {
        return Err(Resp3Error::DepthLimitExceeded);
    }
    let slots: &'bump mut [MaybeUninit<Tree<'src, 'bump>>] =
        bump.alloc_slice_uninit::<Tree<'src, 'bump>>(len)?;
    for slot in slots.iter_mut() {
        let child = decode_tree_inner(parser, bump, depth + 1, max_depth)?;
        slot.write(child);
    }
    let ptr = slots.as_ptr() as *const Tree<'src, 'bump>;
    Ok(unsafe { core::slice::from_raw_parts(ptr, slots.len()) })
}

fn decode_pairs<'src, 'bump>(
    parser: &mut Parser<'src>,
    bump: &mut BumpArena<'bump>,
    depth: usize,
    max_depth: usize,
    len: usize,
) -> Result<&'bump [(Tree<'src, 'bump>, Tree<'src, 'bump>)], Resp3Error> {
    if depth >= max_depth && len > 0 {
        return Err(Resp3Error::DepthLimitExceeded);
    }
    type Pair<'a, 'b> = (Tree<'a, 'b>, Tree<'a, 'b>);
    let slots: &'bump mut [MaybeUninit<Pair<'src, 'bump>>] =
        bump.alloc_slice_uninit::<Pair<'src, 'bump>>(len)?;
    for slot in slots.iter_mut() {
        let k = decode_tree_inner(parser, bump, depth + 1, max_depth)?;
        let v = decode_tree_inner(parser, bump, depth + 1, max_depth)?;
        slot.write((k, v));
    }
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
        let src = b"*2\r\n:1\r\n:2\r\n+extra\r\n";
        let (_, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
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
        let src_start = src.as_ptr() as usize;
        let data_ptr = data.as_ptr() as usize;
        assert!(data_ptr >= src_start && data_ptr + data.len() <= src_start + src.len());
    }

    #[test]
    fn test_incomplete() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let frame = decode_tree(b"*3\r\n:1\r\n", &mut bump, 8).unwrap();
        assert!(matches!(frame, Frame::Incomplete));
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
    fn test_attribute_with_array_inner() {
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"|1\r\n+meta\r\n:42\r\n*2\r\n:1\r\n:2\r\n";
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs, inner } = tree else {
            panic!("expected Attribute")
        };
        assert_eq!(attribs.len(), 1);
        let Tree::Array(elems) = *inner else {
            panic!("expected Array inner")
        };
        assert_eq!(elems.len(), 2);
    }

    #[test]
    fn test_nested_attribute() {
        let src = b"|1\r\n+a\r\n:1\r\n|1\r\n+b\r\n:2\r\n+payload\r\n";
        let mut backing = [0u8; 4096];
        let mut bump = BumpArena::new(&mut backing);
        let (tree, consumed) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        assert_eq!(consumed, src.len());
        let Tree::Attribute { attribs: _, inner } = tree else {
            panic!("expected outer Attribute")
        };
        assert!(matches!(*inner, Tree::Attribute { .. }));
    }

    #[test]
    fn test_arena_reuse_via_drop() {
        let mut backing = [0u8; 4096];
        {
            let mut bump = BumpArena::new(&mut backing);
            let src = b"*2\r\n:1\r\n:2\r\n";
            let _ = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
        }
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
    }

    #[test]
    fn test_tree_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<Tree<'static, 'static>>();
        assert_sync::<Tree<'static, 'static>>();
    }

    #[test]
    fn test_all_leaf_variants() {
        let cases: &[(&[u8], Tree<'_, '_>)] = &[
            (b"-ERR\r\n", Tree::Leaf(Value::SimpleError(b"ERR"))),
            (b"$5\r\nhello\r\n", Tree::Leaf(Value::BulkString(b"hello"))),
            (b"_\r\n", Tree::Leaf(Value::Null)),
            (b"#t\r\n", Tree::Leaf(Value::Boolean(true))),
            (b",1.23\r\n", Tree::Leaf(Value::Double(1.23))),
            (b"(123\r\n", Tree::Leaf(Value::BigNumber(b"123"))),
            (b"!5\r\nerror\r\n", Tree::Leaf(Value::BulkError(b"error"))),
            (
                b"=7\r\ntxt:abc\r\n",
                Tree::Leaf(Value::VerbatimString {
                    encoding: b"txt",
                    data: b"abc",
                }),
            ),
            (b"$?\r\n", Tree::Leaf(Value::StreamedString)),
            (b"*?\r\n", Tree::Leaf(Value::StreamedArray)),
            (b"%?\r\n", Tree::Leaf(Value::StreamedMap)),
            (b"~?\r\n", Tree::Leaf(Value::StreamedSet)),
            (b";5\r\nchunk\r\n", Tree::Leaf(Value::Chunk(b"chunk"))),
            (b".\r\n", Tree::Leaf(Value::EndOfStream)),
        ];
        let mut backing = [0u8; 1024];
        for (src, expected) in cases {
            let mut bump = BumpArena::new(&mut backing);
            let (tree, _) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();
            match (tree, expected) {
                (Tree::Leaf(v1), Tree::Leaf(v2)) => assert_eq!(&v1, v2),
                _ => panic!("Expected Leaf for {:?}", src),
            }
        }
    }

    #[test]
    fn test_map_depth_limit() {
        let mut backing = [0u8; 1024];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"%1\r\n+key\r\n+val\r\n";
        let err = decode_tree(src, &mut bump, 0).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_attribute_depth_limit() {
        let mut backing = [0u8; 1024];
        let mut bump = BumpArena::new(&mut backing);
        // Attribute header |1\r\n
        let src = b"|1\r\n+key\r\n+val\r\n+payload\r\n";
        let err = decode_tree(src, &mut bump, 0).unwrap_err();
        assert_eq!(err, Resp3Error::DepthLimitExceeded);
    }

    #[test]
    fn test_arena_full_map() {
        let mut backing = [0u8; 1];
        let mut bump = BumpArena::new(&mut backing);
        let src = b"%1\r\n+key\r\n+val\r\n";
        assert_eq!(
            decode_tree(src, &mut bump, 8).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }

    #[test]
    fn test_arena_full_attribute() {
        let mut backing = [0u8; 1];
        let mut bump = BumpArena::new(&mut backing);
        // Attribute requires some space for pairs slice.
        let src = b"|1\r\n+ttl\r\n:100\r\n+payload\r\n";
        assert_eq!(
            decode_tree(src, &mut bump, 8).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }
}
